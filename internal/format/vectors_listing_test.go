// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// vecVaultNames are the vault vectors of F-149.
var vecVaultNames = []string{"vault-small", "vault-conflict", "vault-replaced-key", "vault-merge"}

// vecRead reads one file of a vault folder through the store, at most max
// bytes (F-007).
func vecRead(f *store.Folder, kind store.Kind, name string, max int) ([]byte, error) {
	rc, err := f.Get(context.Background(), kind, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, max)
}

// vecPackFile is one pack of a decoded vault: its header and its bytes.
type vecPackFile struct {
	header format.ObjectHeader
	file   []byte
}

// vecDecoded is a vault folder read through store.Folder and decoded by
// internal/format: every segment and every pack by object id, and the vault
// keys by key id.
type vecDecoded struct {
	segs  map[wire.ObjectID]*format.Segment
	packs map[wire.ObjectID]vecPackFile
	keys  map[[seal.IDSize]byte]*seal.Key
}

// vecDecodeVault reads the vault folder at root with keys: each segment and
// pack is checked against its name (F-161), and must authenticate and
// decode fully under the key its header names (F-042), a pack with its
// footer and every frame. Any failure fails the whole read, since a golden
// vault has none.
func vecDecodeVault(root string, keys map[[seal.IDSize]byte]*seal.Key) (*vecDecoded, error) {
	f, err := store.OpenFolder(root)
	if err != nil {
		return nil, err
	}
	d := &vecDecoded{segs: make(map[wire.ObjectID]*format.Segment), packs: make(map[wire.ObjectID]vecPackFile), keys: keys}
	key := func(rel string, id [seal.IDSize]byte) (*seal.Key, error) {
		if k := keys[id]; k != nil {
			return k, nil
		}
		return nil, fmt.Errorf("%s: no vault key with id %x", rel, id)
	}
	ctx := context.Background()
	items, err := f.List(ctx, store.KindSegment, "")
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		rel := "log/" + it.Name
		b, err := vecRead(f, store.KindSegment, it.Name, format.SegmentMaxSize)
		if err != nil {
			return nil, err
		}
		id, _, err := format.IdentifySegment(rel, b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		h, _, err := format.ParseSegment(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		k, err := key(rel, h.KeyID)
		if err != nil {
			return nil, err
		}
		if d.segs[id], err = format.OpenSegment(b, k); err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
	}
	if items, err = f.List(ctx, store.KindPack, ""); err != nil {
		return nil, err
	}
	for _, it := range items {
		rel := "packs/" + it.Name
		b, err := vecRead(f, store.KindPack, it.Name, format.PackMaxSize)
		if err != nil {
			return nil, err
		}
		id, _, err := format.IdentifyPack(rel, b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		layout, err := format.ParsePack(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		k, err := key(rel, layout.Header.KeyID)
		if err != nil {
			return nil, err
		}
		if _, err := format.OpenPack(b, k); err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		d.packs[id] = vecPackFile{header: layout.Header, file: b}
	}
	return d, nil
}

// chunk returns the plaintext of the chunk that entry c, of a record in
// seg, names: inline in seg, inline in another segment (F-176), or read
// from its pack by offset (F-094).
func (d *vecDecoded) chunk(seg *format.Segment, c format.ChunkRef) ([]byte, error) {
	switch c.Location {
	case format.InlineHere:
		return seg.InlineData(c)
	case format.InlineElsewhere:
		other := d.segs[c.Object]
		if other == nil {
			return nil, fmt.Errorf("chunk %x: segment %s is not in the vault", c.ChunkID, c.Object)
		}
		return other.InlineData(c)
	case format.InPack:
		p, ok := d.packs[c.Object]
		if !ok {
			return nil, fmt.Errorf("chunk %x: pack %s is not in the vault", c.ChunkID, c.Object)
		}
		end := c.Offset + uint64(c.SealedLen)
		if end > uint64(len(p.file)) {
			return nil, fmt.Errorf("chunk %x: pack %s is too short for the frame", c.ChunkID, c.Object)
		}
		return format.OpenPackFrame(p.header, d.keys[p.header.KeyID], c.ChunkID, c.SealedLen, p.file[c.Offset:end])
	}
	return nil, fmt.Errorf("chunk %x: unknown location %#x", c.ChunkID, byte(c.Location))
}

// listing returns the listing of F-180: one line per segment, per record,
// per field of a record of a known kind, and per distinct chunk named by a
// chunk-list entry; fields separated by one space, hex in lower case, the
// lines in ascending byte order with none twice, each ended by a line feed.
// A chunk it cannot read fails the listing, since in a golden vault every
// chunk resolves.
func (d *vecDecoded) listing() ([]byte, error) {
	var lines []string
	for id, seg := range d.segs {
		lines = append(lines, fmt.Sprintf("segment %s %s %d", id, hex.EncodeToString(seg.DeviceTag[:]), seg.Seq))
		for i, rec := range seg.Records() {
			vid := hex.EncodeToString(rec.VersionID[:])
			lines = append(lines, fmt.Sprintf("record %s %s %d %02x", vid, id, i, byte(rec.Kind)))
			if !rec.Known() {
				continue
			}
			for _, f := range rec.Fields {
				value := "-"
				if len(f.Value) > 0 {
					value = hex.EncodeToString(f.Value)
				}
				lines = append(lines, fmt.Sprintf("field %s %02x %s", vid, f.Tag, value))
			}
			for _, c := range rec.Chunks {
				plain, err := d.chunk(seg, c)
				if err != nil {
					return nil, fmt.Errorf("segment %s, record %d: %w", id, i, err)
				}
				if len(plain) != int(c.PlainLen) {
					return nil, fmt.Errorf("segment %s, record %d: chunk %x has %d bytes, its entry says %d", id, i, c.ChunkID, len(plain), c.PlainLen)
				}
				sum := sha256.Sum256(plain)
				lines = append(lines, fmt.Sprintf("chunk %s %d %s", hex.EncodeToString(c.ChunkID[:]), len(plain), hex.EncodeToString(sum[:])))
			}
		}
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

// vecListing returns the listing of F-180 for the vault folder at root,
// decoded with keys, the vault keys by key id.
func vecListing(root string, keys map[[seal.IDSize]byte]*seal.Key) ([]byte, error) {
	d, err := vecDecodeVault(root, keys)
	if err != nil {
		return nil, err
	}
	return d.listing()
}

// vecListingLine matches each of the four line forms of F-180.
var vecListingLine = regexp.MustCompile(`^(` +
	`segment [0-9a-f]{32} [0-9a-f]{32} (0|[1-9][0-9]*)|` +
	`record [0-9a-f]{64} [0-9a-f]{32} (0|[1-9][0-9]*) [0-9a-f]{2}|` +
	`field [0-9a-f]{64} [0-9a-f]{2} (-|([0-9a-f]{2})+)|` +
	`chunk [0-9a-f]{64} (0|[1-9][0-9]*) [0-9a-f]{64}` +
	`)$`)

// TestVectorsListingForm checks every vault vector's golden listing,
// expected.txt, against the form of F-180: lines of one of the four forms,
// with one space between fields and lower-case hex, each ended by a line
// feed, in ascending byte order with none twice; one segment line for each
// segment file of the vault folder and no other; and every record line's
// segment and every field line's record listed.
// Rules: F-180.
// Break it by: in vecDecoded.listing, leave out the sort of the lines, then
// run make vectors.
func TestVectorsListingForm(t *testing.T) {
	for _, name := range vecVaultNames {
		b, err := os.ReadFile(filepath.Join(vecRoot, name, "expected.txt"))
		if err != nil {
			t.Fatalf("%v (run make vectors)", err)
		}
		text, ok := strings.CutSuffix(string(b), "\n")
		if !ok || text == "" {
			t.Errorf("%s/expected.txt: empty, or its last line has no line feed", name)
			continue
		}
		lines := strings.Split(text, "\n")
		segments, records := make(map[string]bool), make(map[string]bool)
		for i, line := range lines {
			if !vecListingLine.MatchString(line) {
				t.Errorf("%s/expected.txt:%d: %q is not a line of F-180", name, i+1, line)
				continue
			}
			if i > 0 && lines[i-1] >= line {
				t.Errorf("%s/expected.txt:%d: not after line %d in byte order, or the same line twice", name, i+1, i)
			}
			switch f := strings.Fields(line); f[0] {
			case "segment":
				segments[f[1]] = true
			case "record":
				records[f[1]] = true
			}
		}
		for i, line := range lines {
			switch f := strings.Fields(line); f[0] {
			case "record":
				if !segments[f[2]] {
					t.Errorf("%s/expected.txt:%d: record of segment %s, which has no segment line", name, i+1, f[2])
				}
			case "field":
				if !records[f[1]] {
					t.Errorf("%s/expected.txt:%d: field of record %s, which has no record line", name, i+1, f[1])
				}
			}
		}
		files, err := vecReadTree(filepath.Join(vecRoot, name, "vault", "log"))
		if err != nil {
			t.Fatal(err)
		}
		var onDisk []string
		for p := range files {
			onDisk = append(onDisk, strings.TrimSuffix(filepath.Base(p), ".ccj"))
		}
		slices.Sort(onDisk)
		if listed := slices.Sorted(maps.Keys(segments)); !slices.Equal(listed, onDisk) {
			t.Errorf("%s/expected.txt lists segments %v, the vault folder holds %v", name, listed, onDisk)
		}
	}
}

// TestVectorsDecodeFromInputs reads the golden vectors with only what their
// inputs.txt states, as the independent decoder of F-153 will. Every key
// file's password slot is refused at the production floor; the file opens
// there with the stated recovery key, and at the test floor with the stated
// password, and both give the stated vault key. For each vault vector, the
// listing that the reference code reads from the golden vault, with the
// keys of its key files opened by recovery key alone, equals expected.txt
// byte for byte, so the inputs are all a decoder needs.
// Rules: F-150, F-151.
// Break it by: in vecVault.files, state each key's vault key as its
// recovery_key, then run make vectors.
func TestVectorsDecodeFromInputs(t *testing.T) {
	for _, c := range []struct {
		vector string
		files  []string
	}{
		{"key-file", []string{"key-file.cck"}},
		{"key-file-cutoff", []string{"key-file.1.cck", "key-file.2.cck"}},
	} {
		in := vecReadInputs(t, c.vector)
		for _, name := range c.files {
			b, err := os.ReadFile(filepath.Join(vecRoot, c.vector, name))
			if err != nil {
				t.Fatalf("%v (run make vectors)", err)
			}
			vecOpenFromInputs(t, c.vector+"/"+name, in, b)
		}
	}
	for _, name := range vecVaultNames {
		in := vecReadInputs(t, name)
		root := filepath.Join(vecRoot, name, "vault")
		files, err := vecReadTree(filepath.Join(root, "keys"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no key files: %v (run make vectors)", name, err)
		}
		keys := make(map[[seal.IDSize]byte]*seal.Key)
		for p, b := range files {
			o := vecOpenFromInputs(t, name+"/vault/keys/"+p, in, b)
			keys[o.Header.KeyID] = &o.VaultKey
			for _, h := range o.History {
				keys[h.KeyID] = &h.Key
			}
		}
		got, err := vecListing(root, keys)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want, err := os.ReadFile(filepath.Join(vecRoot, name, "expected.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if at := vecFirstDiff(got, want); at >= 0 {
			t.Errorf("%s: the listing read with the stated recovery keys differs from expected.txt at byte offset %d", name, at)
		}
	}
}

// vecOpenFromInputs opens the key file b with only the inputs in: those of
// the suffix whose key_id is the file's key id. It fails t unless the
// password slot is refused at the production floor (F-150, F-076), the
// recovery key opens the file at that floor, and the password opens it at
// the test floor, each giving the stated vault key (F-063). It returns the
// file opened by recovery key.
func vecOpenFromInputs(t *testing.T, what string, in map[string]string, b []byte) *format.OpenedKeyFile {
	t.Helper()
	test, err := format.ParseKeyFile(b, vecFloor)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	suffix, found := "", false
	for name := range in {
		s, ok := strings.CutPrefix(name, "key_id")
		if ok && (s == "" || s[0] == '.') && vecInputID(t, in, name) == test.Unverified.KeyID {
			suffix, found = s, true
		}
	}
	if !found {
		t.Fatalf("%s: no key_id input names the key file's key id", what)
	}
	vaultID := vecInputID(t, in, "vault_id")
	vk := vecInputKey(t, in, "vault_key"+suffix)
	rk := vecInputKey(t, in, "recovery_key"+suffix)
	password := vecInputBytes(t, in, "password"+suffix, -1)

	prod, err := format.ParseKeyFile(b, seal.ProductionFloor())
	if err != nil {
		t.Fatalf("%s at the production floor: %v", what, err)
	}
	if err := prod.PasswordRefused(); !errors.Is(err, wire.PasswordCostRefused) {
		t.Errorf("%s: password slot at the production floor: %v, want it refused (F-150)", what, err)
	}
	typed, err := format.ParseRecoveryKey(format.FormatRecoveryKey(&rk, vaultID))
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	opened, err := prod.UnlockRecovery(typed)
	if err != nil {
		t.Fatalf("%s: the stated recovery key does not open the file: %v", what, err)
	}
	if opened.VaultKey != vk {
		t.Errorf("%s: the recovery slot holds another vault key than the stated one", what)
	}
	byPassword, err := test.UnlockPassword(password)
	if err != nil {
		t.Fatalf("%s: the stated password does not open the file at the test floor: %v", what, err)
	}
	if byPassword.VaultKey != vk {
		t.Errorf("%s: the password slot holds another vault key than the stated one", what)
	}
	return opened
}
