// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"errors"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestDescendsNeedsEveryRecord checks Descends (M2 design 3.4, design
// 7.2): h descends from b when h is b, or when a chain of counted bases
// leads from h back to b with every version on it present; one chain is
// enough. An absent version on the path breaks it until it arrives; a
// refused version of the node that is not present is skipped through its
// own bases (R7-16), but a refused version of another node is not
// (condition LR-6). Only the node's own versions count, and a failed read
// of the history is an error wrapping ErrStore.
// Scenario: SC-27 (partial).
// Break it by: in Descends, answer true when the walk meets a base id that
// names no present version.
func TestDescendsNeedsEveryRecord(t *testing.T) {
	a, other := nid(1), nid(2)
	entries := []Entry{
		edit("b0", a, 1), edit("h", a, 3, "x"),
		edit("p1", a, 4), edit("p2", a, 5, "b0"), edit("h2", a, 6, "p1", "p2"),
		edit("o1", other, 1),
	}
	descends := func(t *testing.T, s *Snapshot, n format.NodeID, h, b string, want bool) {
		t.Helper()
		got, err := s.Descends(n, vid(h), vid(b))
		if err != nil {
			t.Fatalf("Descends(%s, %s): %v", h, b, err)
		}
		if got != want {
			t.Errorf("Descends(%x, %s, %s) = %v, want %v", n[:2], h, b, got, want)
		}
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		descends(t, s, a, "h", "b0", false)
		descends(t, s, a, "h", "h", true)
		descends(t, s, a, "h2", "b0", true)
		descends(t, s, a, "h2", "p1", true)
		descends(t, s, a, "b0", "h2", false)
		descends(t, s, a, "h", "nothing", false)
		descends(t, s, other, "o1", "b0", false)
		descends(t, s, nid(50), "h", "b0", false)
	})

	s := build(t, nil, append(slices.Clone(entries), edit("x", a, 2, "b0"))...)
	descends(t, s, a, "h", "b0", true)

	refused := map[format.VersionID]Refused{vid("x"): {Node: a, Base: vids("b0")}}
	descends(t, build(t, refused, entries...), a, "h", "b0", true)
	refused = map[format.VersionID]Refused{vid("x"): {Node: other, Base: vids("b0")}}
	descends(t, build(t, refused, entries...), a, "h", "b0", false)

	st := newMemStore()
	bl := NewBuilder(st)
	if err := bl.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := bl.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.failRead = 1
	if _, err := s.Descends(a, vid("h2"), vid("b0")); !errors.Is(err, ErrStore) {
		t.Errorf("Descends with a failing read: %v, want ErrStore", err)
	}
}

// TestHistory checks History as condition LR-20 shapes it: an iterator
// over every present version of the node, oldest first by written time and
// then version id, with counted bases and slots, which carries chunk lists
// only when asked; discards, ids no record has and other nodes' versions
// are not in it; it stops when the caller stops; and a failed read of the
// history is yielded once as an error wrapping ErrStore.
// Break it by: in History, order the versions by version id alone.
func TestHistory(t *testing.T) {
	a, b := nid(1), nid(2)
	p1 := filePut("p1", a, root, "f.txt", 5, inline("p1", 4))
	p1.Version = rawVid("p1", 0xf0)
	entries := []Entry{
		p1,
		in(edit("p2", a, 7, "p1"), 2, 0),
		move("m", a, root, "g.txt", 7, "p2"),
		del("d", a, 9, "m"),
		discard("x", a, 9, "m"),
		edit("q", a, 2, "never"),
		edit("b1", b, 1),
	}
	entries[1].Base = []format.VersionID{p1.Version}
	entries[1].Version = rawVid("p2", 0x01)
	entries[2].Version = rawVid("m", 0x80)
	entries[2].Base = []format.VersionID{entries[1].Version}
	entries[3].Base = []format.VersionID{entries[2].Version}
	entries[4].Target = entries[2].Version
	s := build(t, nil, entries...)

	type row struct {
		id     string
		bases  string
		slot   Slot
		chunks int
	}
	collect := func(chunks bool) []row {
		var out []row
		for v, err := range s.History(a, chunks) {
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, row{lbl(v.ID), labels(v.Bases), v.Slot, len(v.Chunks)})
		}
		return out
	}
	want := []row{
		{"q", "", SlotWinner, 0},
		{"p1", "", SlotNotHead, 0},
		{"p2", "p1", SlotNotHead, 0},
		{"m", "p2", SlotNotHead, 0},
		{"d", "m", SlotDeleteHead, 0},
	}
	if got := collect(false); !slices.Equal(got, want) {
		t.Errorf("History without chunks:\n got %+v\nwant %+v", got, want)
	}
	for i := range want {
		if want[i].id != "d" {
			want[i].chunks = 1
		}
	}
	if got := collect(true); !slices.Equal(got, want) {
		t.Errorf("History with chunks:\n got %+v\nwant %+v", got, want)
	}

	n := 0
	for range s.History(a, false) {
		n++
		if n == 2 {
			break
		}
	}
	if n != 2 {
		t.Errorf("History went on after the caller stopped: %d", n)
	}
	for v, err := range s.History(nid(50), false) {
		t.Errorf("History of a node with no version yielded %+v, %v", v, err)
	}

	st := newMemStore()
	bl := NewBuilder(st)
	if err := bl.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := bl.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.failRead = 1
	var errs []error
	for _, err := range s.History(a, false) {
		errs = append(errs, err)
	}
	if len(errs) != 1 || !errors.Is(errs[0], ErrStore) {
		t.Errorf("History with a failing read yielded %v, want one ErrStore", errs)
	}
}
