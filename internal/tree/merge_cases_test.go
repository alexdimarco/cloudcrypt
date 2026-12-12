// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The incremental merge's cases that the layout review's conditions name
// (layout 3.1, 3.5, sections 4 and 6), each merged one record at a time and
// compared with the fresh merge of the same set.

// mergeEach merges entries one per call into a new Store's empty snapshot,
// spilling after each when spill is true, and returns the snapshot.
func mergeEach(t *testing.T, spill bool, entries ...Entry) *Snapshot {
	t.Helper()
	s := Empty(newMemStore())
	for _, e := range entries {
		var err error
		if s, _, err = Merge(s, Input{Add: []Entry{e}}); err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if spill {
			if s, err = s.Spill(); err != nil {
				t.Fatalf("Spill: %v", err)
			}
		}
	}
	return s
}

// TestMergeKeptPlacementWhateverDeleteOrder checks condition LR-3: a folder
// moved by two devices and then deleted by each, while a third adds a file
// inside it, is kept for its child at the placement its chain gives (the
// later move, /C), whichever delete arrives last; the node that becomes
// deleted takes the slow path, which derives its kept placement and kind
// from all its rows, not from the heads it had.
// Break it by: in merger.node, store the fast path's result even when it
// makes the node deleted.
func TestMergeKeptPlacementWhateverDeleteOrder(t *testing.T) {
	f, g := nid(1), nid(2)
	p := folderPut("p", f, root, "A", 1)
	m1, m2 := move("m1", f, root, "B", 10, "p"), move("m2", f, root, "C", 20, "p")
	d1, d2 := del("d1", f, 30, "m1"), del("d2", f, 40, "m2")
	gp := filePut("g", g, f, "g.txt", 50, inline("g", 1))
	want := build(t, nil, p, m1, m2, d1, d2, gp)
	wantPath(t, want, g, "/C/g.txt")
	for _, order := range [][]Entry{{p, m1, m2, d2, gp, d1}, {p, m1, m2, d1, gp, d2}} {
		for _, spill := range []bool{false, true} {
			s := mergeEach(t, spill, order...)
			wantPath(t, s, g, "/C/g.txt")
			wantState(t, s, f, StateKept)
			if got, w := canonical(t, s), canonical(t, want); got != w {
				t.Errorf("order %s %s, spilled %v:\n%s\nwant:\n%s", lbl(order[3].Version), lbl(order[5].Version), spill, got, w)
			}
		}
	}
}

// TestMergeNamesInTouchedFolders checks that the incremental merge names
// again every folder a node enters or leaves, and keeps the names of the
// others (M2 design 3.6, 3.3 step 9): a file whose name an earlier file
// then takes gets a suffix though nothing about it changed; it gives the
// suffix back when the earlier file moves away; a folder renamed keeps its
// children's names; and a merge in another folder changes no name. Each
// step is merged alone, and answers as the fresh merge of the set so far.
// Break it by: in incPlacer.write, keep the suffix of every node outside
// the region, even in a folder a node entered or left.
func TestMergeNamesInTouchedFolders(t *testing.T) {
	A, B, F, c1, c2, x := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)
	steps := []struct {
		e     Entry
		paths map[format.NodeID]string
	}{
		{folderPut("F", F, root, "Folder", 1), map[format.NodeID]string{F: "/Folder"}},
		{filePut("c1", c1, F, "c.txt", 1, inline("c1", 1)), nil},
		{filePut("c2", c2, F, "C.TXT", 2, inline("c2", 1)), map[format.NodeID]string{c2: "/Folder/C (" + hexN(c2, 8) + ").TXT"}},
		{filePut("b", B, root, "a.TXT", 5, inline("b", 1)), map[format.NodeID]string{B: "/a.TXT"}},
		{filePut("a", A, root, "A.txt", 3, inline("a", 1)), map[format.NodeID]string{A: "/A.txt", B: "/a (" + hexN(B, 8) + ").TXT"}},
		{filePut("x", x, F, "x.txt", 6, inline("x", 1)), map[format.NodeID]string{B: "/a (" + hexN(B, 8) + ").TXT", c2: "/Folder/C (" + hexN(c2, 8) + ").TXT"}},
		{move("Fm", F, root, "Renamed", 7, "F"), map[format.NodeID]string{c1: "/Renamed/c.txt", c2: "/Renamed/C (" + hexN(c2, 8) + ").TXT"}},
		{move("am", A, F, "A.txt", 8, "a"), map[format.NodeID]string{A: "/Renamed/A.txt", B: "/a.TXT"}},
	}
	for _, spill := range []bool{false, true} {
		s := Empty(newMemStore())
		var set []Entry
		for i, st := range steps {
			var err error
			if s, _, err = Merge(s, Input{Add: []Entry{st.e}}); err != nil {
				t.Fatal(err)
			}
			if spill {
				if s, err = s.Spill(); err != nil {
					t.Fatal(err)
				}
			}
			set = append(set, st.e)
			for n, p := range st.paths {
				wantPath(t, s, n, p)
			}
			if got, w := canonical(t, s), canonical(t, build(t, nil, set...)); got != w {
				t.Fatalf("spilled %v, step %d:\n%s\nwant:\n%s", spill, i, got, w)
			}
		}
	}
}

// TestMergeLateDeleteEndsWaitingMove checks condition LR-7: a move whose
// base has not arrived is a head whose content waits, and it wins; when its
// base arrives and is a delete, the move is no version and the node is
// deleted. The delete's id is a name the move's node holds pending, which
// sends the node down the slow path.
// Break it by: in merger.fastOK, leave out the check that a new id is a
// pending name of the node.
func TestMergeLateDeleteEndsWaitingMove(t *testing.T) {
	n := nid(1)
	p, m, d := edit("p", n, 1), move("m", n, root, "moved", 5, "d"), del("d", n, 3, "p")
	for _, spill := range []bool{false, true} {
		s := mergeEach(t, spill, p, m)
		wantHeads(t, s, n, "m:winner p:conflict")
		if v := node(t, s, n); !v.ContentWaiting {
			t.Errorf("before the delete: %+v; want the winner's content waiting", v)
		}
		s, _, err := Merge(s, Input{Add: []Entry{d}})
		if err != nil {
			t.Fatal(err)
		}
		wantHeads(t, s, n, "d:delete")
		wantState(t, s, n, StateDeleted)
		present(t, s, n, "m", false)
		if got, w := canonical(t, s), canonical(t, build(t, nil, p, m, d)); got != w {
			t.Errorf("spilled %v:\n%s\nwant:\n%s", spill, got, w)
		}
	}
}

// TestMergeCrossNodeIDs checks condition LR-11: ids are looked up within
// their node. A base naming another node's head counts for neither node
// and ends no head; a discard naming another node's version waits and
// applies to nothing; two nodes naming one absent id each keep it pending,
// and when it arrives as a version of one node only that node counts it;
// and Present answers for a version of the node asked only.
// Break it by: in Snapshot.isHead, match the version id alone, not the
// head's node.
func TestMergeCrossNodeIDs(t *testing.T) {
	a, b := nid(1), nid(2)
	entries := []Entry{
		edit("a1", a, 1), edit("b1", b, 1),
		edit("a2", a, 2, "a1", "b1"),
		discard("ax", a, 3, "b1"),
		edit("a3", a, 4, "a2", "x"), edit("b2", b, 4, "x"),
		edit("x", a, 5),
	}
	want := build(t, nil, entries...)
	for _, spill := range []bool{false, true} {
		s := mergeEach(t, spill, entries...)
		wantHeads(t, s, a, "a3:winner")
		wantHeads(t, s, b, "b1:conflict b2:winner")
		present(t, s, a, "b1", false)
		present(t, s, b, "x", false)
		present(t, s, a, "x", true)
		if got, w := summary(t, s, entries, []format.NodeID{a, b}), summary(t, want, entries, []format.NodeID{a, b}); got != w {
			t.Errorf("spilled %v:\n%s\nwant:\n%s", spill, got, w)
		}
	}
}

// TestMergeSegmentFactsPastOldCaps checks condition LR-12 on the
// incremental path: a merge never fails for a full table of tags, labels or
// key ids, so 66,000 segments, each with its own tag, label and key id and
// more than 16 bits can number, merged over several calls and spilled,
// each keep their own facts, also after a round trip through the cache.
// Break it by: in internValue, keep the number in 16 bits.
func TestMergeSegmentFactsPastOldCaps(t *testing.T) {
	const n, calls = 66000, 4
	segHome := func(i int) Home {
		var h Home
		h.Segment = wire.ObjectID{0x53, byte(i >> 16), byte(i >> 8), byte(i)}
		h.Tag = [16]byte{0x54, byte(i >> 16), byte(i >> 8), byte(i)}
		h.KeyID = [16]byte{0x4b, byte(i >> 16), byte(i >> 8), byte(i)}
		h.Label = fmt.Sprint("label ", i)
		h.Time = int64(i)
		return h
	}
	st := newMemStore()
	s := Empty(st)
	for c := range calls {
		var add []Entry
		for i := c * n / calls; i < (c+1)*n/calls; i++ {
			e := edit(fmt.Sprint("seg", i), nid(byte(1+i%8)), int64(i))
			e.Home = segHome(i)
			add = append(add, e)
		}
		var err error
		if s, _, err = Merge(s, Input{Add: add}); err != nil {
			t.Fatal(err)
		}
		if s, err = s.Spill(); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
	if err != nil {
		t.Fatal(err)
	}
	for _, snap := range []*Snapshot{s, d} {
		total := 0
		for k := range 8 {
			heads, err := snap.Heads(nid(byte(1 + k)))
			if err != nil {
				t.Fatal(err)
			}
			total += len(heads)
			for _, h := range heads {
				var i int
				if _, err := fmt.Sscanf(lbl(h.ID), "seg%d", &i); err != nil {
					t.Fatal(err)
				}
				if h.Home != segHome(i) {
					t.Fatalf("head %d's Home: %+v, want %+v", i, h.Home, segHome(i))
				}
			}
		}
		if total != n {
			t.Fatalf("%d heads, want %d", total, n)
		}
	}
}

// tableSizes counts what a snapshot holds in memory per record: rows of
// every table and entries of every small table.
func tableSizes(s *Snapshot) string {
	t := s.small
	count := func(m map[uint32][]namedID) (n int) {
		for _, l := range m {
			n += len(l)
		}
		return n
	}
	return fmt.Sprintf("nodes %d heads %d chunks %d segments %d names %d pending %d waiting %d kept %d sources %d",
		s.nodes.len(), s.heads.len(), s.chunks.len(), s.segs.len(), len(s.names.pages),
		count(t.pending), count(t.waiting), len(t.kept), len(t.moveSrc))
}

// TestMergeRemovalKeepsNoTombstones checks condition LR-19: removing a
// segment of 2,000 records, spilled to the Store, keeps nothing in memory
// per record: every row of a record says which segment holds it, so the
// segment's row, marked removed, stands for all of them, and no table
// grows. The records are then gone; merged again, the segment holds them
// again, and both answer as the fresh merge does.
// Break it by: in Snapshot.allocHead, always add a new row instead of
// reusing a free one.
func TestMergeRemovalKeepsNoTombstones(t *testing.T) {
	var big, rest []Entry
	for i := range 2000 {
		n := nid(byte(1 + i%200))
		big = append(big, in(edit(fmt.Sprint("big", i), n, int64(10+i), fmt.Sprint("rest", i%200)), 9, i))
	}
	for i := range 200 {
		rest = append(rest, in(edit(fmt.Sprint("rest", i), nid(byte(1+i)), int64(i)), 1, i))
	}
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: rest})
	if err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: big}); err != nil {
		t.Fatal(err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	before := tableSizes(s)
	gone, _, err := Merge(s, Input{Remove: []wire.ObjectID{sid(9)}})
	if err != nil {
		t.Fatal(err)
	}
	if after := tableSizes(gone); after != before {
		t.Errorf("tables after removing 2,000 records:\n%s\nbefore:\n%s", after, before)
	}
	all := append(slices.Clone(rest), big...)
	// answers renders each node's heads and the tree listing.
	answers := func(s *Snapshot) string {
		var b strings.Builder
		for i := range 200 {
			b.WriteString(headSlots(t, s, nid(byte(1+i))) + "\n")
		}
		return b.String() + canonical(t, s)
	}
	present(t, gone, nid(1), "big0", false)
	present(t, gone, nid(1), "rest0", true)
	if got, w := answers(gone), answers(fresh(t, rest, nil, nil)); got != w {
		t.Fatalf("after the removal:\n%s\nwant:\n%s", got, w)
	}
	back, _, err := Merge(gone, Input{Add: big})
	if err != nil {
		t.Fatal(err)
	}
	present(t, back, nid(1), "big0", true)
	if got, w := answers(back), answers(fresh(t, all, nil, nil)); got != w {
		t.Fatalf("merged again:\n%s\nwant:\n%s", got, w)
	}
}

// TestMergeReusesFreedRows checks that a merge reuses the head and chunk
// rows it frees (layout 2.2): a file whose chunk list grows by one at each
// of 300 edits keeps the chunk table near its last list's length, not the
// sum of all of them; files whose lists change length at random keep the
// head table to one row each; and every answer, chunk lists included,
// equals the fresh merge's, also after a round trip through the cache,
// which leaves the free rows out.
// Break it by: in Snapshot.allocChunks, leave out the free range that ends
// where the table ends.
func TestMergeReusesFreedRows(t *testing.T) {
	chunks := func(v string, k int) content {
		c := content{size: uint64(k)}
		for i := range k {
			c.chunks = append(c.chunks, format.ChunkRef{Location: format.InlineHere, ChunkID: cid(fmt.Sprint(v, "/", i)), PlainLen: 1})
		}
		return c
	}
	logf, f1, f2, f3 := nid(1), nid(2), nid(3), nid(4)
	st := newMemStore()
	s := Empty(st)
	var all []Entry
	prev := map[format.NodeID]string{}
	merge := func(e Entry) {
		t.Helper()
		var err error
		if s, _, err = Merge(s, Input{Add: []Entry{e}}); err != nil {
			t.Fatal(err)
		}
		all = append(all, e)
		prev[e.Node] = lbl(e.Version)
	}
	put := func(n format.NodeID, i, k int) {
		v := fmt.Sprint("v", n[1], "-", i)
		var bases []string
		if p, ok := prev[n]; ok {
			bases = []string{p}
		}
		merge(filePut(v, n, root, fmt.Sprint("file ", n[1]), int64(i), chunks(v, k), bases...))
	}
	for i := 1; i <= 300; i++ {
		put(logf, i, i)
	}
	if got := s.chunks.len(); got > 2*300 {
		t.Errorf("the chunk table holds %d rows after 300 edits of a list growing to 300", got)
	}
	lengths := []int{3, 1, 8, 2, 5, 5, 1, 7, 4, 6, 2, 8}
	for i := range 240 {
		put([]format.NodeID{f1, f2, f3}[i%3], 1000+i, lengths[(i*7)%len(lengths)])
	}
	if got := s.heads.len(); got > 1+4+4 {
		t.Errorf("the head table holds %d rows for 4 files of one head each", got)
	}
	nodes := []format.NodeID{logf, f1, f2, f3}
	want := build(t, nil, all...)
	if got, w := summary(t, s, all[len(all)-20:], nodes), summary(t, want, all[len(all)-20:], nodes); got != w {
		t.Fatalf("answers:\n%s\nwant:\n%s", got, w)
	}
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
	if err != nil {
		t.Fatal(err)
	}
	if got, w := summary(t, d, all[len(all)-20:], nodes), summary(t, want, all[len(all)-20:], nodes); got != w {
		t.Fatalf("answers after a round trip:\n%s\nwant:\n%s", got, w)
	}
}

// TestMergeFastPathReadsNothing checks the fast path (layout 3.1): with
// every row spilled to the Store, an edit, a move and a discard that name
// current heads, and a new node, merge without reading the Store; an edit
// whose base is no longer a head (a stale view) and a delete of a node read
// its chain, as does every node with the test-only switch set. Each result
// equals the fresh merge.
// Break it by: in merger.fastOK, refuse every node.
func TestMergeFastPathReadsNothing(t *testing.T) {
	t.Cleanup(func() { forceSlow = false })
	a, b, c := nid(1), nid(2), nid(3)
	setup := []Entry{edit("a0", a, 1), edit("b0", b, 1), edit("b1", b, 2, "b0"), edit("b2", b, 3, "b0")}
	for _, tc := range []struct {
		name  string
		e     Entry
		slow  bool
		reads bool
	}{
		{"an edit of the head", edit("a1", a, 5, "a0"), false, false},
		{"a move of the head", move("am", a, root, "moved", 5, "a0"), false, false},
		{"a discard of a conflict head", discard("bx", b, 5, "b1"), false, false},
		{"an edit naming both heads", edit("b3", b, 5, "b1", "b2"), false, false},
		{"a new node", edit("c0", c, 5), false, false},
		{"a stale edit", edit("b4", b, 5, "b0"), false, true},
		{"a delete", del("ad", a, 5, "a0"), false, true},
		{"an edit with the switch set", edit("a1", a, 5, "a0"), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newMemStore()
			s, _, err := Merge(Empty(st), Input{Add: setup})
			if err != nil {
				t.Fatal(err)
			}
			if s, err = s.Spill(); err != nil {
				t.Fatal(err)
			}
			forceSlow = tc.slow
			reads := st.reads
			s, _, err = Merge(s, Input{Add: []Entry{tc.e}})
			forceSlow = false
			if err != nil {
				t.Fatal(err)
			}
			if got := st.reads > reads; got != tc.reads {
				t.Errorf("read the Store: %v, want %v", got, tc.reads)
			}
			all := append(slices.Clone(setup), tc.e)
			nodes := []format.NodeID{a, b, c}
			if got, w := summary(t, s, all, nodes)+canonical(t, s), summary(t, build(t, nil, all...), all, nodes)+canonical(t, build(t, nil, all...)); got != w {
				t.Errorf("answers:\n%s\nwant:\n%s", got, w)
			}
		})
	}
}

// TestMergeStoreErrors checks layout decision L-5: when the k-th read of
// the Store fails, in the Scan of a removal or in a slow path, Merge
// returns an error wrapping ErrStore and nothing else, and prev answers as
// before; a merge that reads without failing, and a rebuild of the set
// into a new Store, give the fresh result. A failed Append or Scan makes
// Spill fail the same way, leaving the snapshot as it was.
// Break it by: in merger.node, ignore the error readChain returns.
func TestMergeStoreErrors(t *testing.T) {
	entries, refused, release, nodes := cacheSet(3)
	u := newRunner(t, spillEach, 3)
	steps := partition(u.r, entries, 6)
	withInputs(u.r, steps, refused, release)
	for _, st := range steps[:len(steps)-1] {
		u.merge(st)
	}
	last := steps[len(steps)-1]
	last.remove = segmentsOf(entries)[:2]
	in := Input{Add: last.add, Remove: last.remove, Refused: last.refused, Release: last.release}
	prev := u.s
	before := summary(t, prev, entries, nodes) + canonical(t, prev)
	var got *Snapshot
	failures := 0
	for k := 1; got == nil; k++ {
		u.st.failRead = k
		s, ch, err := Merge(prev, in)
		u.st.failRead = 0
		if err == nil {
			got = s
			break
		}
		failures++
		if !errors.Is(err, ErrStore) || !errors.Is(err, errMemRead) || s != nil || ch.Nodes != nil {
			t.Fatalf("read %d failing: Merge gave %v, %v, %v; want only an error wrapping ErrStore", k, s != nil, ch, err)
		}
		if after := summary(t, prev, entries, nodes) + canonical(t, prev); after != before {
			t.Fatalf("read %d failing: prev answers otherwise", k)
		}
	}
	if failures < 2 {
		t.Fatalf("only %d reads could fail: the merge read too little to test", failures)
	}
	u.m.apply(last)
	want := everything(t, fresh(t, u.m.entries, refused, release), entries, nodes)
	if g := everything(t, got, entries, nodes); g != want {
		t.Fatalf("the merge that read without failing answers otherwise:\n%s\nwant:\n%s", g, want)
	}
	rebuilt := NewBuilder(newMemStore())
	if err := rebuilt.Add(u.m.entries); err != nil {
		t.Fatal(err)
	}
	r, err := rebuilt.Finish(refused, release)
	if err != nil {
		t.Fatal(err)
	}
	if g := everything(t, r, entries, nodes); g != want {
		t.Fatal("the rebuild answers otherwise")
	}

	overlay := got.OverlayBytes()
	u.st.failAppend = true
	if s, err := got.Spill(); !errors.Is(err, ErrStore) || s != nil {
		t.Errorf("Spill with a failing Append: %v, %v; want ErrStore", s != nil, err)
	}
	u.st.failAppend = false
	if got.OverlayBytes() != overlay || everything(t, got, entries, nodes) != want {
		t.Error("a failed Spill changed the snapshot")
	}
	full := got.fork()
	full.bloom.count = full.bloom.capacity + 1
	u.st.failRead = 1
	if s, err := full.Spill(); !errors.Is(err, ErrStore) || s != nil {
		t.Errorf("Spill with a failing Scan: %v, %v; want ErrStore", s != nil, err)
	}
	u.st.failRead = 0
}

// TestMergeRefusesEntries checks that Merge refuses with ErrEntry each
// entry no decoded record can be (refusedEntries), and each refused-version
// map that holds a base list no decoded record holds (refusedMaps), merging
// nothing of the call, and refuses no snapshot at all.
// Break it by: in Merge, skip checkEntry; or skip checkRefused.
func TestMergeRefusesEntries(t *testing.T) {
	s := mergeEach(t, false, edit("a0", nid(1), 1))
	want := canonical(t, s)
	for _, tc := range refusedEntries(nid(1)) {
		got, _, err := Merge(s, Input{Add: []Entry{edit("a1", nid(1), 2, "a0"), tc.e}})
		if !errors.Is(err, ErrEntry) || got != nil {
			t.Errorf("Merge of %s: %v, %v; want ErrEntry", tc.name, got != nil, err)
		}
	}
	for _, tc := range refusedMaps(nid(1)) {
		got, _, err := Merge(s, Input{Add: []Entry{edit("a1", nid(1), 2, "a0")}, Refused: tc.refused})
		if !errors.Is(err, ErrEntry) || got != nil {
			t.Errorf("Merge with %s: %v, %v; want ErrEntry", tc.name, got != nil, err)
		}
	}
	if canonical(t, s) != want {
		t.Error("a refused Merge changed prev")
	}
	if _, _, err := Merge(nil, Input{}); err == nil {
		t.Error("Merge of no snapshot succeeded")
	}
}

// TestMergeBranches checks that merges of one snapshot never change it or
// each other (layout 4): two merges of one snapshot, each adding segments
// with new device labels and spilling to the one Store, then a removal on
// one branch, whose Scan meets the other branch's blocks; and merges of one
// snapshot from several goroutines at once, which the race detector
// watches. Each answers as the fresh merge of its own set.
// Break it by: in internValue, append to the value tables without owning
// them first.
func TestMergeBranches(t *testing.T) {
	a, b := nid(1), nid(2)
	st := newMemStore()
	base := []Entry{in(edit("a0", a, 1), 1, 0), in(edit("b0", b, 1), 1, 1)}
	s0, _, err := Merge(Empty(st), Input{Add: base})
	if err != nil {
		t.Fatal(err)
	}
	if s0, err = s0.Spill(); err != nil {
		t.Fatal(err)
	}
	labelled := func(e Entry, seg byte, label string) Entry {
		e = in(e, seg, 0)
		e.Home.Label = label
		return e
	}
	x := []Entry{labelled(edit("x1", a, 5, "a0"), 2, "laptop"), labelled(edit("x2", b, 5, "b0"), 3, "phone")}
	y := []Entry{labelled(edit("y1", a, 6, "a0"), 4, "desktop"), labelled(edit("y2", b, 6, "b0"), 5, "tablet")}
	sx, _, err := Merge(s0, Input{Add: x})
	if err != nil {
		t.Fatal(err)
	}
	sy, _, err := Merge(s0, Input{Add: y})
	if err != nil {
		t.Fatal(err)
	}
	if sx, err = sx.Spill(); err != nil {
		t.Fatal(err)
	}
	if sy, err = sy.Spill(); err != nil {
		t.Fatal(err)
	}
	sy2, _, err := Merge(sy, Input{Remove: []wire.ObjectID{sid(4)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(s0.small.labelAt) != len(s0.small.labels) || len(s0.small.labels) != 1 {
		t.Errorf("the merges changed their snapshot's table of labels: %q, %v", s0.small.labels, s0.small.labelAt)
	}
	all := append(append(slices.Clone(base), x...), y...)
	nodes := []format.NodeID{a, b}
	for _, tc := range []struct {
		name string
		s    *Snapshot
		set  []Entry
	}{
		{"base", s0, base},
		{"x", sx, append(slices.Clone(base), x...)},
		{"y", sy, append(slices.Clone(base), y...)},
		{"y less segment 4", sy2, append(slices.Clone(base), y[1])},
	} {
		if got, w := everything(t, tc.s, all, nodes), everything(t, fresh(t, tc.set, nil, nil), all, nodes); got != w {
			t.Errorf("branch %s answers otherwise:\n%s\nwant:\n%s", tc.name, got, w)
		}
	}

	// The concurrent merges add segments with s0's device facts, so the
	// value tables stay as they are and the race detector watches the rest.
	known := func(i int) Entry {
		e := edit(fmt.Sprint("z", i), a, 9, "a0")
		e.Home = home(1, 0)
		e.Home.Segment, e.Home.Time = sid(byte(10+i)), int64(i)
		return e
	}
	results := make([]*Snapshot, 8)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			e := known(i)
			s, _, err := Merge(s0, Input{Add: []Entry{e}})
			if err == nil {
				s, err = s.Spill()
			}
			if err != nil {
				t.Error(err)
				return
			}
			results[i] = s
		})
	}
	wg.Wait()
	for i, s := range results {
		set := append(slices.Clone(base), known(i))
		if got, w := everything(t, s, set, nodes), everything(t, fresh(t, set, nil, nil), set, nodes); got != w {
			t.Errorf("concurrent merge %d answers otherwise:\n%s\nwant:\n%s", i, got, w)
		}
	}
}

// TestOverlayLogOlderSnapshotCopiesTail checks the overlay's byte log
// (layout 4): a log forked from an older snapshot, appended to after a
// newer one wrote in the shared tail page, copies the tail instead of
// writing where the newer one wrote, and a block may cross pages.
// Break it by: in byteLog.append, write in place without the
// compare-and-swap of the page's high-water mark.
func TestOverlayLogOlderSnapshotCopiesTail(t *testing.T) {
	var older byteLog
	older.append(bytes.Repeat([]byte{1}, 100))
	newer := older.fork()
	at := newer.append([]byte("newer"))
	other := older.fork()
	at2 := other.append([]byte("older"))
	if string(newer.read(at, 5)) != "newer" || string(other.read(at2, 5)) != "older" {
		t.Errorf("got %q and %q", newer.read(at, 5), other.read(at2, 5))
	}
	big := bytes.Repeat([]byte("0123456789"), 20000)
	off := other.append(big)
	if !bytes.Equal(other.read(off, uint32(len(big))), big) || string(newer.read(at, 5)) != "newer" {
		t.Error("a block across pages came back otherwise")
	}
}

// TestCacheDecodeRefusesOverlay checks that Decode refuses with ErrCache an
// overlay that a merge cannot have made (layout section 7, condition
// LR-9): a block whose bytes do not decode, or hold another node's rows,
// or name a segment row out of range; a block on two nodes' chains, or on
// none; a node naming a block past the overlay; and a block naming a later
// block as the one before it.
// Break it by: in checker.overlay, skip the decoding of each block's
// bytes.
func TestCacheDecodeRefusesOverlay(t *testing.T) {
	a, b := nid(1), nid(2)
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: []Entry{edit("a0", a, 1), edit("b0", b, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: []Entry{edit("a1", a, 2, "a0"), edit("b1", b, 2, "b0")}}); err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: []Entry{edit("a2", a, 3, "a1")}}); err != nil {
		t.Fatal(err)
	}
	key := CacheKey{StoreLen: st.size()}
	ra, _ := s.nodeRowOf(a)
	rb, _ := s.nodeRowOf(b)
	// blocks 0 and 2 are a's, block 1 is b's.
	if s.ov.blocks.len() != 3 || s.ov.blocks.at(0).node != ra || s.ov.blocks.at(1).node != rb || s.ov.blocks.at(2).node != ra {
		t.Fatal("the overlay is not as the test expects")
	}
	encode := func(c *Snapshot) []byte {
		var buf bytes.Buffer
		if err := c.Encode(&buf, key); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	if _, _, err := Decode(bytes.NewReader(encode(s)), 1<<30, st); err != nil {
		t.Fatalf("Decode of a valid overlay: %v", err)
	}
	reblock := func(c *Snapshot, i uint32, data []byte) {
		blocks := c.ov.blocks.fork()
		ob := *blocks.at(i)
		ob.off, ob.n = c.ov.log.append(data), uint32(len(data))
		*blocks.mut(i) = ob
		c.ov.blocks = blocks
	}
	for _, tc := range []struct {
		name string
		do   func(c *Snapshot)
	}{
		{"a block that does not decode", func(c *Snapshot) { reblock(c, 1, []byte("CCTB")) }},
		{"a block of another node's rows", func(c *Snapshot) { reblock(c, 1, c.ov.bytesOf(0)) }},
		{"a segment row out of range", func(c *Snapshot) {
			var rs rowSet
			if _, err := decodeBlock(c.ov.bytesOf(1), b, Ref{Len: c.ov.blocks.at(1).n}, c.segs.len(), &rs); err != nil {
				t.Fatal(err)
			}
			rs.row(0).seg = 99
			reblock(c, 1, encodeBlock(b, &rs, []int{0}))
		}},
		{"a block on two chains", func(c *Snapshot) { *c.hist.mut(rb) = ovTag(2) }},
		{"a block on no chain", func(c *Snapshot) { *c.hist.mut(rb) = s.ov.blocks.at(1).prev }},
		{"a node naming a block past the overlay", func(c *Snapshot) { *c.hist.mut(rb) = ovTag(7) }},
		{"a block naming a later block", func(c *Snapshot) {
			blocks := c.ov.blocks.fork()
			blocks.mut(0).prev = ovTag(2)
			c.ov.blocks = blocks
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := corrupt(s)
			c.ov = s.ov.fork()
			tc.do(c)
			if got, _, err := Decode(bytes.NewReader(encode(c)), 1<<30, st); !errors.Is(err, ErrCache) || got != nil {
				t.Errorf("Decode gave %v, %v; want ErrCache", got != nil, err)
			}
		})
	}
}
