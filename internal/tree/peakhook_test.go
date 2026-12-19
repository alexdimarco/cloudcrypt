// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"slices"
	"testing"
)

// hookCall is one call of peakHook, with the Store's reads and length at
// that moment, and the rows the slow path's working set held then
// (peakRows).
type hookCall struct {
	at    peakPoint
	reads int
	size  int64
	rows  int
}

// recordHook sets peakHook, until the test ends, to append each call to
// *calls with st's reads and length at that moment.
func recordHook(t *testing.T, st *memStore, calls *[]hookCall) {
	t.Helper()
	peakHook = func(at peakPoint) {
		st.mu.Lock()
		defer st.mu.Unlock()
		*calls = append(*calls, hookCall{at: at, reads: st.reads, size: int64(len(st.data)), rows: peakRows})
	}
	t.Cleanup(func() { peakHook = nil })
}

// TestPeakHookPlaces checks that the tree calls peakHook at the places of
// layout condition LR-15, each once its transient is built and before it
// is gone. Finish calls it once, after the largest node's chain is read and
// before any other chain is. The slow path calls it once for each node it
// derives, after the node's chain is read from the Store and while its
// working set still holds the chain: its 2,999 rows and the late version
// (peakRows; finding
// cuts-memory-tests/tests/peakhook-places-slow-path-before-gone); the fast
// path never does. Merge calls it once per call, after every other call.
// Spill calls it once for each batch of blocks it hands the Store and once
// for a node whose blocks go to the Store one at a time, each time before
// the Store has those blocks.
// Break it by: delete the call to peakHook at any one of its places, such
// as the one in appender.send; or, in merger.node, move the slow path's
// call after the working set's reset (ws.reset and d.reset).
func TestPeakHookPlaces(t *testing.T) {
	a, b, c := nid(0x61), nid(0x62), nid(0x63)
	year, late := autosaved(a, 3000, 10)
	year = append(year, in(edit("b0", b, 5), 251, 0), in(edit("b1", b, 6, "b0"), 251, 1))
	st := newMemStore()
	var calls []hookCall
	recordHook(t, st, &calls)
	state := func() (reads int, size int64) {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.reads, int64(len(st.data))
	}
	expect := func(what string, want ...peakPoint) {
		t.Helper()
		var got []peakPoint
		for _, c := range calls {
			got = append(got, c.at)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: peakHook was called at %q, want %q", what, got, want)
		}
	}

	// Finish: node a, the largest, has 2,999 rows in three blocks, and b
	// has two rows in one.
	bld := NewBuilder(st)
	if err := bld.Add(year); err != nil {
		t.Fatal(err)
	}
	reads0, _ := state()
	s, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect("Finish", peakFinish)
	if reads, _ := state(); calls[0].reads <= reads0 || calls[0].reads >= reads {
		t.Fatalf("Finish called peakHook after %d of its %d Store reads, want after the largest node's chain and before the other's", calls[0].reads-reads0, reads-reads0)
	}

	// The slow path: the version of a that the version after it names
	// arrives late, so a's chain is read from the Store.
	calls = nil
	reads0, _ = state()
	next, _, err := Merge(s, Input{Add: []Entry{late}})
	if err != nil {
		t.Fatal(err)
	}
	expect("a late version", peakSlowPath, peakMerge)
	if calls[0].reads <= reads0 {
		t.Fatal("the slow path called peakHook before it read the node's chain")
	}
	if calls[0].rows != len(year)-2+1 {
		t.Fatalf("the slow path called peakHook while its working set held %d rows, want the chain's %d and the late version", calls[0].rows, len(year)-2)
	}

	// The fast path: an edit of b's head.
	calls = nil
	if next, _, err = Merge(next, Input{Add: []Entry{in(edit("b2", b, 7, "b1"), 251, 2)}}); err != nil {
		t.Fatal(err)
	}
	expect("an edit on the fast path", peakMerge)

	// Spill: a's and b's new rows go in one batch, and c's 1,100 rows in two
	// blocks, which go to the Store one at a time.
	var cs []Entry
	for k := range 1100 {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint("c", k-1)}
		}
		cs = append(cs, in(filePut(fmt.Sprint("c", k), c, root, "c.txt", int64(100+k), inline(fmt.Sprint("c-c", k), 10), bases...), 252, k))
	}
	if next, _, err = Merge(next, Input{Add: cs}); err != nil {
		t.Fatal(err)
	}
	calls = nil
	_, size0 := state()
	spilled, err := next.Spill()
	if err != nil {
		t.Fatal(err)
	}
	expect("Spill", peakSpill, peakSpill)
	if _, size := state(); calls[0].size != size0 || calls[1].size >= size {
		t.Fatalf("Spill called peakHook with the Store %d and %d bytes longer than before it, and it ended %d bytes longer; want each call before the Store has the blocks", calls[0].size-size0, calls[1].size-size0, size-size0)
	}
	if spilled.OverlayBytes() != 0 {
		t.Fatalf("after Spill, the overlay holds %d bytes", spilled.OverlayBytes())
	}
}

// TestPeakHookSetterNamesPlaces checks TestOnlyPeakHook, the test-only
// setter through which internal/engine's memory benchmark samples at the
// places of layout condition LR-15, which only this package's tests could
// reach before (finding lr15-tree-hook-not-sampled of the review of parts
// 12.4 and 12.5 of the slice 4 plan; the main Claude session's decision
// J67 of 2026-12-19), so that those samples cannot stop unseen: the
// function it is given is called where peakHook is (TestPeakHookPlaces),
// at Finish, at the slow path and at Merge's return for a late version, at
// Merge's return for an edit on the fast path, at the slow path and at
// Merge's return for 1,100 versions of a new file, and at Spill, once for
// a batch of blocks and once for a node whose blocks go one at a time,
// each call naming its place; and the function it returns sets peakHook
// back to nil, after which a merge calls nothing. F-201, the heads that
// the slow path derives from the chain it reads, is the closest rule, a
// weak citation as decision Q7 allows: no rule of the specification names
// a test seam.
// Rules: F-201.
// Break it by: in TestOnlyPeakHook, leave peakHook as it was (nothing is
// called); or give every place one name; or have the function it returns
// leave peakHook set (peakHook is still set after it).
func TestPeakHookSetterNamesPlaces(t *testing.T) {
	a, b, c := nid(0x61), nid(0x62), nid(0x63)
	year, late := autosaved(a, 3000, 10)
	year = append(year, in(edit("b0", b, 5), 251, 0), in(edit("b1", b, 6, "b0"), 251, 1))
	var got []string
	restore := TestOnlyPeakHook(func(place string) { got = append(got, place) })
	t.Cleanup(func() { peakHook = nil })
	bld := NewBuilder(newMemStore())
	if err := bld.Add(year); err != nil {
		t.Fatal(err)
	}
	s, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: []Entry{late}}); err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: []Entry{in(edit("b2", b, 7, "b1"), 251, 2)}}); err != nil {
		t.Fatal(err)
	}
	var cs []Entry
	for k := range 1100 {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint("c", k-1)}
		}
		cs = append(cs, in(filePut(fmt.Sprint("c", k), c, root, "c.txt", int64(100+k), inline(fmt.Sprint("c-c", k), 10), bases...), 252, k))
	}
	if s, _, err = Merge(s, Input{Add: cs}); err != nil {
		t.Fatal(err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	const (
		finish = "Finish, the largest node derived"
		slow   = "the slow path, a chain decoded and derived from"
		merge  = "Merge, before it returns"
		spill  = "Spill, blocks built for the Store"
	)
	if want := []string{finish, slow, merge, merge, slow, merge, spill, spill}; !slices.Equal(got, want) {
		t.Fatalf("the function TestOnlyPeakHook was given was called at %q, want %q", got, want)
	}
	restore()
	if peakHook != nil {
		t.Fatal("after the function TestOnlyPeakHook returned was called, peakHook is still set")
	}
	got = nil
	if _, _, err = Merge(s, Input{Add: []Entry{in(edit("b3", b, 8, "b2"), 251, 3)}}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("after the restore, a merge called the function at %q", got)
	}
}
