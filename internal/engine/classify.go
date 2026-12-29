// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// segClass is what a delivered file of log/ is (design 5.5; the slice 4
// plan's 3.2 step 4), as the listing remembers it of a file it read.
type segClass uint8

const (
	// segUnclassified: an identification of a misnamed file that timers
	// gave back after a restart, with no class yet.
	segUnclassified segClass = iota
	// segRefused: refused by its header (F-161 step 3, F-020, F-025,
	// F-029) or past it, by its body under a key that authenticated it
	// (F-116), so not merged; doctor lists it.
	segRefused
	// segNewer: of another format minor (F-028) or for a newer reader
	// (F-030): refused per file, counted in Status.NewerFiles, warn-only
	// (M2-D51).
	segNewer
	// segNoKey: under a key id the device does not hold: waiting for its
	// key (F-187), until the keys held change.
	segNoKey
	// segNotAuthentic: no key the device holds for its key id opens it:
	// not merged, tried again whenever the keys held change (M2-D52).
	segNotAuthentic
	// segHeld: it holds an unknown must-understand item (F-036): not
	// merged at all; under a current key it is admitted, so held, and stops
	// writes (StopNewerFormat).
	segHeld
	// segRetired: it opens under a key the device holds that is not
	// current, a retired one, and is not in the seen set: it waits until
	// slice 6 judges it (S4-2).
	segRetired
	// segAdmitted: it opens under a current key and is merged; while it is
	// not in the seen set yet, the refresh that admitted it merges it.
	segAdmitted
	// segMerged: it is in the seen set.
	segMerged
	// segSeenWaiting: it is in the seen set, the tree does not hold its
	// records, and no key the device holds opens it now, as a segment under
	// a key that this session was not given: merged once the keys held
	// change and it opens (the main Claude session's decision on finding
	// unmerged-seen-rows-reread-every-refresh, which the owner will
	// confirm).
	segSeenWaiting
)

// keyBound reports whether a file of class c may change class when the keys
// the device holds, or which of them are current, change, so it is read
// again then (the plan's 2.3, segClass).
func (c segClass) keyBound() bool {
	return c == segNoKey || c == segNotAuthentic || c == segHeld || c == segRetired || c == segSeenWaiting
}

// refusal reports whether a file of class c is refused, which a misnamed
// file's listing remembers only by its object id past a full listing
// (F-162).
func (c segClass) refusal() bool {
	return c == segRefused || c == segNewer || c == segNotAuthentic
}

// openSegment opens the segment b, whose header names the key id keyID,
// under each key the ring holds for it, the proven keys first (design 5.5
// steps 2 and 3): no key held for the id gives segNoKey, and no key that
// authenticates it gives segNotAuthentic. A key that authenticates it
// decides: a body refused past its seal is segRefused (F-116), one holding
// an unknown must-understand item is segHeld (F-036), returned with what
// format gives of it, its header and body fields with no record, whose
// chain fields the listing keeps (segChain), and one that opens is
// returned with segAdmitted, which here says only that it opened: whether
// it is admitted or waits under a retired key is the caller's to decide
// (design 5.5 steps 4 and 5). The ring's candidate keys are tried as its
// proven ones are, since a key that authenticates a segment's sealed body is
// that key (F-048) [judgement]; whether such a candidate becomes proven (the
// plan's 4.2) is left to the key-file pass. For a key id whose recorded key
// files, or those a pass records, authenticated in the session, the ring
// holds only the keys they authenticated under (keyPass.trim, B3 of the
// binding of a key id to its key, the owner's decision on question Q24 of
// the plan), so a segment of that id opens only under its bound key.
func openSegment(ring *keyRing, keyID [16]byte, b []byte) (*format.Segment, segClass) {
	proven, cands := ring.held(keyID)
	keys := append(proven, cands...)
	defer wipeKeys(keys)
	if len(keys) == 0 {
		return nil, segNoKey
	}
	for i := range keys {
		seg, held, err := format.OpenSegmentChain(b, &keys[i])
		switch {
		case wire.ClassOf(err) == wire.NotAuthentic:
			continue
		case err != nil:
			return nil, segRefused
		case held:
			return seg, segHeld
		}
		return seg, segAdmitted
	}
	return nil, segNotAuthentic
}

// headerClass returns the class of a segment whose header format refused
// with err (F-161 step 3): of another minor or for a newer reader, segNewer
// (F-028, F-030); any other refusal, segRefused.
func headerClass(err error) segClass {
	if errors.Is(err, format.ErrObjectOtherBuild) || errors.Is(err, format.ErrNewerReader) {
		return segNewer
	}
	return segRefused
}

// entriesOf copies the records of seg, of object id id, into tree.Entry
// values the tree keeps nothing of seg in (design 3.1; the plan's 3.3):
// format.Record's Raw and Fields alias the segment's body, and its Chunks
// and Base are cloned. Home names the segment, the record's index, the
// segment's key id, tag, label and time. Records of a kind the tree does
// not merge are passed on too, and the tree ignores them (F-199, F-037).
func entriesOf(id wire.ObjectID, seg *format.Segment) []tree.Entry {
	ents := make([]tree.Entry, 0, seg.RecordCount())
	for i, rec := range seg.Records() {
		ents = append(ents, tree.Entry{
			Version: rec.VersionID, Kind: rec.Kind, Node: rec.NodeID, Parent: rec.ParentID, Name: rec.Name,
			NodeKind: rec.NodeKind, Size: rec.Size, Modified: rec.Modified, Executable: rec.Executable,
			Chunks: slices.Clone(rec.Chunks), Base: slices.Clone(rec.Base), Written: rec.Written,
			Target: rec.Target, Level: rec.Level,
			Home: tree.Home{Segment: id, Index: i, KeyID: seg.Header.KeyID, Tag: seg.DeviceTag, Label: seg.Label, Time: seg.Time},
		})
	}
	return ents
}

// entriesSize is about what ents holds in memory, to bound the records a
// refresh keeps between its listing and its merge [judgement: the Entry
// itself and what its slices and name hold].
func entriesSize(ents []tree.Entry) int {
	n := 0
	for i := range ents {
		n += 256 + len(ents[i].Name) + 64*len(ents[i].Chunks) + 32*len(ents[i].Base)
	}
	return n
}

// factsOf returns the facts file of seg, another device's segment: per
// record its version id, node id and kind, one copy (M2R-9).
func factsOf(seg *format.Segment) *state.Facts {
	f := &state.Facts{Records: make([]state.RecordFact, 0, seg.RecordCount())}
	for _, rec := range seg.Records() {
		f.Records = append(f.Records, state.RecordFact{Version: rec.VersionID, Node: rec.NodeID, Kind: uint8(rec.Kind)})
	}
	return f
}

// seenEntryOf returns the seen set's row of the segment b, of object id id,
// opened as seg, with the modification time mtime of the file it was read
// from (design 6.2; the notes of 2026-12-09 beside its seen row). The row
// records the segment's correct name (F-014), whatever name the file was
// read under, so that no row records a name a writer of the folder chose:
// a seen segment whose file sits under another name is read again at each
// Open, whose rebuild finds no file at its correct name, and identified at
// listings as any misnamed file is (F-019, F-021; the slice 4 plan's
// question Q29, (b), as the owner decided on 2026-12-13, which also keeps
// a name longer than this device's state keeps, state.MaxName, out of each
// seen/xx file, finding long-misnamed-path-over-state-name-cap of the
// review of slice 4's part B1).
func seenEntryOf(b []byte, id wire.ObjectID, seg *format.Segment, mtime int64) state.SeenEntry {
	return state.SeenEntry{
		SHA256: sha256.Sum256(b), Size: uint64(len(b)), ModTime: mtime, Name: format.SegmentPath(id),
		Tag: seg.DeviceTag, Seq: seg.Seq, Prev: seg.Prev, KeyID: seg.Header.KeyID,
	}
}

// errSegmentChanged: a segment the merge read again no longer hashes to the
// object id the refresh read it as.
var errSegmentChanged = errors.New("engine: a segment changed since it was read")

// loadEntries reads the segment of p again and copies its records out, for
// a merge that kept none (the plan's 3.3), or for a row of the seen set
// whose records the tree does not hold (LR-10), as loadSegment reads it. It
// reports false, with no error, when the segment cannot be read or opened
// now; the row then stays unmerged. Only the context's end is an error.
func (v *Vault) loadEntries(ctx context.Context, p *pendingSeg) (ents []tree.Entry, ok bool, err error) {
	seg, ok, err := v.loadSegment(ctx, p)
	if !ok || err != nil {
		return nil, false, err
	}
	return entriesOf(p.id, seg), true, nil
}

// loadSegment reads the segment of p again, at p.rel, and opens it: for a
// row of the seen set, its correct name, which the row records, or the name
// a listing found it under. It reads at most the segment's length,
// p.size, and one byte, so a file there past that length, which cannot be
// the segment (F-012), is not read whole (the main Claude session's
// decision on finding rebuild-reads-junk-at-row-name of the third fix round
// of the review of slice 4's part B1). Its bytes must have the object id p
// names (F-012), its header must name p.key, and it must open under a key
// the ring holds for it, as when it merged; a segment of the seen set is
// read whatever its key is now (S4-2). It reports false, with no error,
// when the segment cannot be read or opened now. Only the context's end is
// an error.
func (v *Vault) loadSegment(ctx context.Context, p *pendingSeg) (*format.Segment, bool, error) {
	b, rerr := readSegment(ctx, v.s, trimLog(p.rel), int(min(p.size, format.SegmentMaxSize)))
	if rerr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, false, cerr
		}
		return nil, false, nil
	}
	if wire.ObjectIDOf(b) != p.id {
		return nil, false, nil
	}
	h, _, herr := format.ParseSegment(b)
	if herr != nil || h.KeyID != p.key {
		return nil, false, nil
	}
	seg, class := openSegment(v.ring, p.key, b)
	if class != segAdmitted {
		return nil, false, nil
	}
	return seg, true, nil
}

// trimLog returns rel, a name of log/ relative to the vault folder, as the
// store names it, relative to log/.
func trimLog(rel string) string {
	if len(rel) > len("log/") && rel[:len("log/")] == "log/" {
		return rel[len("log/"):]
	}
	return rel
}

// saveFacts writes the facts file of a segment admitted now (M2R-9; the
// plan's 3.3), one copy, before its row joins the seen set. A facts file
// that already holds other facts, as an own segment's would, is kept as it
// is (state.ErrFactsDiffer) [judgement: a facts file is written once, and
// slice 5's own facts hold more]. A failed write stops the refresh before
// it publishes a view that shows the segment, the views of the listing's
// earlier batches staying published (design 6.3; Refresh).
func (ss *sessionState) saveFacts(id wire.ObjectID, f *state.Facts) error {
	err := ss.dir.SaveFacts(id, f)
	if err == nil || errors.Is(err, state.ErrFactsDiffer) {
		return nil
	}
	return failed(fmt.Errorf("engine: saving the facts of a segment: %w", err), false)
}

// wipeKeys wipes the copies of keys a caller took from the ring (design
// 5.3, best effort).
func wipeKeys(keys []seal.Key) {
	for i := range keys {
		keys[i].Wipe()
	}
}
