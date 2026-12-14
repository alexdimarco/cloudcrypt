// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Version ids in tests come from labels, and every id made from a label is
// remembered, so failures name labels rather than hex.
var (
	labelMu sync.Mutex
	labelOf = map[format.VersionID]string{}
)

// vid returns the version id of label.
func vid(label string) format.VersionID {
	id := format.VersionID(sha256.Sum256([]byte("version " + label)))
	labelMu.Lock()
	labelOf[id] = label
	labelMu.Unlock()
	return id
}

// rawVid returns a version id whose first byte is first, named label, for
// tests of the order of ids.
func rawVid(label string, first byte) format.VersionID {
	id := vid(label)
	id[0] = first
	labelMu.Lock()
	labelOf[id] = label
	labelMu.Unlock()
	return id
}

// lbl names id by its label, or by hex when it has none.
func lbl(id format.VersionID) string {
	labelMu.Lock()
	defer labelMu.Unlock()
	if l, ok := labelOf[id]; ok {
		return l
	}
	return hex.EncodeToString(id[:4])
}

// vids returns the version ids of labels.
func vids(labels ...string) []format.VersionID {
	out := make([]format.VersionID, len(labels))
	for i, l := range labels {
		out[i] = vid(l)
	}
	return out
}

// baseIDs returns the version ids of labels as a record's base list holds
// them: in ascending order, each once (F-172), so that the entries the
// helpers make are ones a decoded record can be (checkEntry; finding
// merge/equivalence/move-of-two-bases-still-diverges).
func baseIDs(labels ...string) []format.VersionID {
	return baseList(vids(labels...))
}

// baseList returns ids in ascending order, each once: a base list as a
// record holds it (F-172).
func baseList(ids []format.VersionID) []format.VersionID {
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// nid returns a node id, never the root's.
func nid(b byte) format.NodeID { return format.NodeID{0x4e, b} }

// sid returns a segment or pack id.
func sid(b byte) wire.ObjectID { return wire.ObjectID{0x53, b} }

// cid returns a chunk id.
func cid(label string) format.ChunkID { return sha256.Sum256([]byte("chunk " + label)) }

// home returns the Home of record index in segment sid(seg), with facts
// that differ by segment.
func home(seg byte, index int) Home {
	return Home{
		Segment: sid(seg), Index: index, KeyID: [16]byte{0x4b, 1}, Tag: [16]byte{0x54, seg},
		Label: fmt.Sprintf("device %d", seg), Time: 1000 * int64(seg),
	}
}

// root is the root folder's id.
var root = format.NodeID{}

// content is a file's content, as a put states it.
type content struct {
	size   uint64
	exec   bool
	chunks []format.ChunkRef
}

// inline returns content of one inline chunk made from label, of n bytes.
func inline(label string, n uint32) content {
	return content{size: uint64(n), chunks: []format.ChunkRef{{Location: format.InlineHere, ChunkID: cid(label), PlainLen: n}}}
}

// filePut returns a put of file node n named name in parent p, written at
// w, holding c, with the given bases.
func filePut(v string, n, p format.NodeID, name string, w int64, c content, bases ...string) Entry {
	return Entry{
		Version: vid(v), Kind: format.KindPut, Node: n, Parent: p, Name: name,
		NodeKind: format.NodeFile, Size: c.size, Modified: w, Executable: c.exec,
		Chunks: slices.Clone(c.chunks), Base: baseIDs(bases...), Written: w, Home: home(1, 0),
	}
}

// edit returns a put of file node n named "f.txt" in the root, written at
// w, with content made from v, and the given bases.
func edit(v string, n format.NodeID, w int64, bases ...string) Entry {
	return filePut(v, n, root, "f.txt", w, inline("content "+v, 10), bases...)
}

// folderPut returns a put of folder node n named name in parent p.
func folderPut(v string, n, p format.NodeID, name string, w int64, bases ...string) Entry {
	return Entry{
		Version: vid(v), Kind: format.KindPut, Node: n, Parent: p, Name: name,
		NodeKind: format.NodeFolder, Modified: w, Base: baseIDs(bases...), Written: w, Home: home(1, 0),
	}
}

// move returns a move of node n to name in parent p, based on base.
func move(v string, n, p format.NodeID, name string, w int64, base string) Entry {
	return Entry{
		Version: vid(v), Kind: format.KindMove, Node: n, Parent: p, Name: name,
		Base: vids(base), Written: w, Home: home(1, 0),
	}
}

// del returns a delete of node n with the given bases.
func del(v string, n format.NodeID, w int64, bases ...string) Entry {
	return Entry{Version: vid(v), Kind: format.KindDelete, Node: n, Base: baseIDs(bases...), Written: w, Home: home(1, 0)}
}

// discard returns a discard of node n's version target.
func discard(v string, n format.NodeID, w int64, target string) Entry {
	return Entry{Version: vid(v), Kind: format.KindDiscard, Node: n, Target: vid(target), Written: w, Home: home(1, 0)}
}

// in returns e read at index in segment sid(seg).
func in(e Entry, seg byte, index int) Entry {
	e.Home = home(seg, index)
	return e
}

// build makes the fresh merge of entries with the refused-version map
// refused, failing the test on any error.
func build(t *testing.T, refused map[format.VersionID]Refused, entries ...Entry) *Snapshot {
	t.Helper()
	b := NewBuilder(newMemStore())
	if err := b.Add(entries); err != nil {
		t.Fatalf("Add: %v", err)
	}
	s, err := b.Finish(refused, nil)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return s
}

// slotNames names the slots in test output.
var slotNames = map[Slot]string{
	SlotNotHead: "not-head", SlotWinner: "winner", SlotWinnerMember: "winner-member",
	SlotConflict: "conflict", SlotConflictMember: "conflict-member",
	SlotLosingPlacement: "losing", SlotDiscarded: "discarded", SlotDeleteHead: "delete",
}

// headSlots returns node n's heads as "label:slot" in ascending order of
// label, joined by spaces.
func headSlots(t *testing.T, s *Snapshot, n format.NodeID) string {
	t.Helper()
	heads, err := s.Heads(n)
	if err != nil {
		t.Fatalf("Heads: %v", err)
	}
	var out []string
	for _, h := range heads {
		out = append(out, lbl(h.ID)+":"+slotNames[h.Slot])
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// wantHeads fails the test unless node n's heads are want, as headSlots
// writes them.
func wantHeads(t *testing.T, s *Snapshot, n format.NodeID, want string) {
	t.Helper()
	if got := headSlots(t, s, n); got != want {
		t.Errorf("heads of node %x: got %q, want %q", n[:2], got, want)
	}
}

// labels returns the labels of ids, sorted, joined by spaces.
func labels(ids []format.VersionID) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = lbl(id)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// present fails the test unless Present(n, v) is want.
func present(t *testing.T, s *Snapshot, n format.NodeID, v string, want bool) {
	t.Helper()
	got, err := s.Present(n, vid(v))
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	if got != want {
		t.Errorf("Present(%x, %s) = %v, want %v", n[:2], v, got, want)
	}
}

// version returns Version(n, v), failing the test when v is not a version
// of n.
func version(t *testing.T, s *Snapshot, n format.NodeID, v string) VersionView {
	t.Helper()
	view, ok, err := s.Version(n, vid(v))
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if !ok {
		t.Fatalf("Version(%x, %s): not a version", n[:2], v)
	}
	return view
}

// node returns Node(n), failing the test when n is not shown.
func node(t *testing.T, s *Snapshot, n format.NodeID) NodeView {
	t.Helper()
	v, ok := s.Node(n)
	if !ok {
		t.Fatalf("Node(%x): not found", n[:2])
	}
	return v
}

// orders returns entries in several orders and splits that a fresh merge
// must not tell apart: as given, reversed, one Add per entry, and every
// entry twice (F-199).
func orders(entries []Entry) map[string][][]Entry {
	rev := slices.Clone(entries)
	slices.Reverse(rev)
	var single [][]Entry
	for _, e := range entries {
		single = append(single, []Entry{e})
	}
	return map[string][][]Entry{
		"as given":     {entries},
		"reversed":     {rev},
		"one by one":   single,
		"twice":        {entries, rev},
		"tiny buffers": {entries}, // built with a buffer that flushes at every row
	}
}

// buildEach makes the fresh merge of entries in every order of orders and
// calls check with each result.
func buildEach(t *testing.T, refused map[format.VersionID]Refused, entries []Entry, check func(t *testing.T, s *Snapshot)) {
	t.Helper()
	for name, calls := range orders(entries) {
		t.Run(name, func(t *testing.T) {
			b := NewBuilder(newMemStore())
			if name == "tiny buffers" {
				b.limit = 1
			}
			for _, call := range calls {
				if err := b.Add(call); err != nil {
					t.Fatalf("Add: %v", err)
				}
			}
			s, err := b.Finish(refused, nil)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			check(t, s)
		})
	}
}
