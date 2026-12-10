// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// Facts files are write-once (M2R-9, M2R-12): facts/<xx>/<object id in
// lower-case hex>, xx being the object id's first byte, in two copies for
// an own segment and one for another device's. The manifest does not list
// them, since own lines and seen entries name them; so state cannot tell
// a facts file that was never written from a lost one, and reports a
// missing one as ErrFactsMissing for the engine to judge [judgement].
var (
	// ErrFactsMissing: no copy of the facts file exists. The engine knows
	// whether an own line or a seen entry names it, and so whether it is
	// lost (M2R-9's residual: "versions unknown") or was never written.
	ErrFactsMissing = errors.New("state: no facts file for this segment")
	// ErrFactsDamaged: a copy exists and none decodes. A copy that cannot
	// be opened or read now is not damage: LoadFacts then returns that
	// error, wrapped, as loadTwo does (unreadable). It is not
	// ErrDamaged: the engine may write the file again from the segment
	// while that is present, and otherwise names the segment as having
	// versions unknown (M2R-9) [judgement: the design gives a damaged facts
	// file no stop].
	ErrFactsDamaged = errors.New("state: the facts file of this segment is damaged")
	// ErrFactsDiffer: SaveFacts with other facts than the file already
	// holds. A facts file is never rewritten.
	ErrFactsDiffer = errors.New("state: a facts file is written once, and this one already holds other facts")
)

// decodeFactsOf returns the decoder of the facts file of object id id: a
// copy that holds another object id is damaged.
func decodeFactsOf(id [16]byte) func([]byte) (*Facts, error) {
	return func(body []byte) (*Facts, error) {
		got, f, err := decodeFacts(body)
		if err == nil && got != id {
			return nil, &DecodeError{Kind: kindFacts.name(), Offset: headerSize, Reason: "the object id is not the file name's"}
		}
		return f, err
	}
}

// LoadFacts loads the facts file of the segment whose object id is id. A
// damaged copy beside a good one is written again from it, as for a
// durable file, unless the Dir is read-only.
func (d *Dir) LoadFacts(id [16]byte) (*Facts, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	p1 := d.file(factsName(id))
	p2 := p1 + secondSuffix
	decode := decodeFactsOf(id)
	c1, c2 := readCopy(p1, kindFacts), readCopy(p2, kindFacts)
	// The second copy is decoded only when it differs, as in loadTwo.
	f1, e1 := decodeCopy(c1, kindFacts, decode)
	f2, e2 := f1, e1
	if c1.data == nil || !bytes.Equal(c1.data, c2.data) {
		f2, e2 = decodeCopy(c2, kindFacts, decode)
	}
	switch {
	case errors.Is(e1, ErrNewer), errors.Is(e2, ErrNewer):
		return nil, fmt.Errorf("%w (facts of %x); it is not written", ErrNewer, id)
	case e1 == nil:
		// <name> wins, as for a durable file. Another device's facts have
		// no second copy, and a stray one is left as it is.
		if f1.Own && (e2 != nil || !bytes.Equal(c1.data, c2.data)) {
			if err := d.repair(p2, c1.data); err != nil {
				return nil, err
			}
		}
		return f1, nil
	case e2 == nil:
		if err := d.repair(p1, c2.data); err != nil {
			return nil, err
		}
		return f2, nil
	case errors.Is(e1, fs.ErrNotExist) && errors.Is(e2, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %x", ErrFactsMissing, id)
	}
	if err := unreadable(factsName(id), c1, c2, e1, e2); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %x: %v; second copy: %v", ErrFactsDamaged, id, e1, e2)
}

// SaveFacts writes the facts file of the segment whose object id is id:
// <name>, then <name>.2 for an own segment (f.Own). A facts file is
// written once. If a readable copy already holds these exact facts, the
// call writes only a copy that is missing or damaged, and nothing at all
// when every copy is in place; if it holds other facts, it returns
// ErrFactsDiffer and writes nothing.
func (d *Dir) SaveFacts(id [16]byte, f *Facts) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if f == nil {
		return errNotValue
	}
	data, err := encodeFacts(id, f)
	if err != nil {
		return err
	}
	decode := decodeFactsOf(id)
	if err := checkWritten(kindFacts, data, decode); err != nil {
		return err
	}
	p1 := d.file(factsName(id))
	p2 := p1 + secondSuffix
	c1, c2 := readCopy(p1, kindFacts), readCopy(p2, kindFacts)
	_, e1 := decodeCopy(c1, kindFacts, decode)
	e2 := e1
	if c1.data == nil || !bytes.Equal(c1.data, c2.data) {
		_, e2 = decodeCopy(c2, kindFacts, decode)
	}
	switch {
	case errors.Is(e1, ErrNewer), errors.Is(e2, ErrNewer):
		return fmt.Errorf("%w (facts of %x); it is not written", ErrNewer, id)
	case e1 == nil && !bytes.Equal(c1.data, data), e1 != nil && e2 == nil && !bytes.Equal(c2.data, data):
		return fmt.Errorf("%w: %x", ErrFactsDiffer, id)
	}
	for _, p := range []string{p1, p2} {
		if newer, err := copyNewer(p, kindFacts); err != nil {
			return err
		} else if newer {
			return fmt.Errorf("%w (facts of %x); it is not written", ErrNewer, id)
		}
	}
	if e1 != nil {
		if err := writeFileAtomic(p1, data, fileMode); err != nil {
			return fmt.Errorf("state: writing %s: %w", p1, err)
		}
	}
	if f.Own && (e2 != nil || !bytes.Equal(c2.data, data)) {
		if err := writeFileAtomic(p2, data, fileMode); err != nil {
			return fmt.Errorf("state: writing %s: %w", p2, err)
		}
	}
	return nil
}

// FactsIDs calls fn with the object id of each facts file in the state
// folder, in order of object id, and whether it is own: whether its second
// copy, <name>.2, is present, which as this build writes them only an own
// segment's facts file has (M2R-9, M2R-12). So own is false for an own file
// whose second write a crash cut, until LoadFacts or SaveFacts writes that
// copy again. A file whose first copy is lost is listed by its second. It
// lists the folders facts/xx/ and reads no file, so it costs a listing; an
// entry that is not a copy of a facts file at its own name (another name, a
// folder, a temporary file) is skipped. The engine removes, with
// RemoveFacts, a facts file that no own line and no seen entry names
// (M2R-12). An error of fn stops the listing and is returned; fn must not
// call the Dir.
func (d *Dir) FactsIDs(fn func(id [16]byte, own bool) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return err
	}
	root := d.file("facts")
	shards, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("state: listing the facts files: %w", err)
	}
	// os.ReadDir sorts by name, and lower-case hex sorts as the bytes it
	// spells, with <name>.2 right after <name>: so ids come in order.
	for _, sh := range shards {
		if !sh.IsDir() || !isLowerHex(sh.Name(), 2) {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, sh.Name()))
		if err != nil {
			return fmt.Errorf("state: listing the facts files: %w", err)
		}
		var ids [][16]byte
		own := map[[16]byte]bool{}
		for _, e := range entries {
			name, second := strings.CutSuffix(e.Name(), secondSuffix)
			if !e.Type().IsRegular() || !isLowerHex(name, 32) || name[:2] != sh.Name() {
				continue
			}
			var id [16]byte
			hex.Decode(id[:], []byte(name))
			if _, listed := own[id]; !listed {
				ids = append(ids, id)
			}
			own[id] = own[id] || second
		}
		for _, id := range ids {
			if err := fn(id, own[id]); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemoveFacts removes both copies of the facts file of the segment whose
// object id is id; a copy not present is no error. The engine calls it for
// a facts file that no own line and no seen entry names (M2R-12): state
// does not check that. A copy of a newer schema is never removed (ErrNewer),
// as no such file is ever written (6.1). A removal that a crash undoes
// leaves the file for the engine to remove again. A read-only Dir returns
// ErrReadOnly.
func (d *Dir) RemoveFacts(id [16]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	p1 := d.file(factsName(id))
	p2 := p1 + secondSuffix
	for _, p := range []string{p1, p2} {
		if newer, err := copyNewer(p, kindFacts); err != nil {
			return err
		} else if newer {
			return fmt.Errorf("%w (facts of %x); it is not removed", ErrNewer, id)
		}
	}
	for _, p := range []string{p1, p2} {
		if err := platform.RemoveWithRetry(p); err != nil {
			return fmt.Errorf("state: removing %s: %w", p, err)
		}
	}
	return nil
}
