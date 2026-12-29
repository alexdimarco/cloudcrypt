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
	"maps"
	"reflect"
	"slices"
	"testing"
	"unsafe"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// releaseSet is a record set of the release mode's tests, with its
// refused-version map.
type releaseSet struct {
	name    string
	entries []Entry
	refused map[format.VersionID]Refused
}

// releaseSets returns the record sets of the release mode's tests: the
// fixed set of TestCodeVersionPinned, which holds a node whose winner and
// conflict copy wait for different parents, and three of the cache's sets,
// which hold orphan roots that are nodes and conflict copies.
func releaseSets() []releaseSet {
	g, gr, _ := goldenSet()
	out := []releaseSet{{"the fixed set", g, gr}}
	for _, seed := range []uint64{1, 2, 3} {
		e, r, _, _ := cacheSet(seed)
		out = append(out, releaseSet{fmt.Sprintf("cacheSet(%d)", seed), e, r})
	}
	return out
}

// allRoots returns the orphan roots s holds, each once, in the order of
// compareRoots.
func allRoots(s *Snapshot) []Root {
	var out []Root
	for _, o := range s.Orphans() {
		out = append(out, o.Root())
	}
	slices.SortFunc(out, compareRoots)
	return slices.Compact(out)
}

// nodeIDs returns the id of every node row of s but the root's and
// Recovered's.
func nodeIDs(s *Snapshot) []format.NodeID {
	var out []format.NodeID
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		out = append(out, s.nodes.at(r).id)
	}
	return out
}

// strayRoot names a root that no set of these tests holds.
var strayRoot = Root{Node: nid(0xf9), Missing: nid(0xfa)}

// heldSets returns the sets of roots the tests hold back, by name: none,
// every root, the odd ones in order, and the even ones with a root the
// snapshot does not hold.
func heldSets(roots []Root) map[string]map[Root]bool {
	every, odd, even := map[Root]bool{}, map[Root]bool{}, map[Root]bool{strayRoot: true}
	for i, rt := range roots {
		every[rt] = true
		if i%2 == 1 {
			odd[rt] = true
		} else {
			even[rt] = true
		}
	}
	return map[string]map[Root]bool{"none": {}, "every root": every, "the odd roots": odd, "the even roots and a stray": even}
}

// others returns the roots of roots that held does not name, as the set of
// the mode "only these".
func others(roots []Root, held map[Root]bool) map[Root]bool {
	out := map[Root]bool{}
	for _, rt := range roots {
		if !held[rt] {
			out[rt] = true
		}
	}
	return out
}

// finishAllBut makes the fresh merge of entries in the release set's mode
// "every orphan root but these", held naming those it holds back.
func finishAllBut(t *testing.T, entries []Entry, refused map[format.VersionID]Refused, held map[Root]bool) *Snapshot {
	t.Helper()
	b := NewBuilder(newMemStore())
	if err := b.Add(entries); err != nil {
		t.Fatalf("Add: %v", err)
	}
	s, err := b.FinishAllBut(refused, held)
	if err != nil {
		t.Fatalf("FinishAllBut: %v", err)
	}
	return s
}

// TestReleaseAllBut checks the release set's mode "every orphan root but
// these" (Input.ReleaseAllBut, Builder.FinishAllBut), which the engine's
// orphan clock gives while the spell of roots past its share is due, so
// that the set names at most that share (the main Claude session's
// decision G1 of 2026-12-15, on findings f1-release-set-names-every-root
// and release-set-peak-past-q3-margin): it releases every orphan root that
// its set does not name, a node's own and a conflict copy's, and a root the
// set names that the snapshot does not hold changes nothing. So, for each
// record set and each set held back (none, every root, the odd roots, the
// even roots and a stray one), the fresh merge in that mode, and a merge
// of the same records into the empty snapshot in that mode, answer every
// query as the fresh merge of the records does in the mode "only these"
// with the snapshot's other roots, and the merge places every node as the
// full placement does: placement stays a function of the records and the
// release state alone (M2 design 3.5).
// Break it by: in Snapshot.releases, ignore the mode, releasing only the
// roots the set names.
func TestReleaseAllBut(t *testing.T) {
	for _, set := range releaseSets() {
		t.Run(set.name, func(t *testing.T) {
			all := fresh(t, set.entries, set.refused, nil)
			roots, ids := allRoots(all), nodeIDs(all)
			if len(roots) < 2 {
				t.Fatalf("the set holds %d orphan roots; want at least 2", len(roots))
			}
			for name, held := range heldSets(roots) {
				want := treeOf(t, fresh(t, set.entries, set.refused, others(roots, held)), ids)
				if got := treeOf(t, finishAllBut(t, set.entries, set.refused, held), ids); got != want {
					t.Errorf("%s held, FinishAllBut: the snapshot answers otherwise than the mode \"only these\" with the other roots:\n%s\nwant:\n%s", name, got, want)
				}
				merged, _, err := Merge(Empty(newMemStore()), Input{Add: set.entries, Refused: set.refused, Release: held, ReleaseAllBut: true})
				if err != nil {
					t.Fatalf("%s held, Merge: %v", name, err)
				}
				wantPlacedAsFull(t, name+" held, Merge", merged)
				if got := treeOf(t, merged, ids); got != want {
					t.Errorf("%s held, Merge: the snapshot answers otherwise than the mode \"only these\" with the other roots:\n%s\nwant:\n%s", name, got, want)
				}
			}
		})
	}
}

// TestReleaseModeSwitch checks merges that change the release set's mode or
// its set (decision G1): from "only these" to "every orphan root but
// these", a change of the set within that mode, and back; a switch with the
// second half of the records added in the same merge; and, in the mode
// "every orphan root but these", a merge of records whose new roots the
// set does not name, which it releases at once. After each the snapshot
// answers every query as the fresh merge of its records in the mode "only
// these" with the roots the new state releases, Changes lists exactly the
// nodes whose rendering changed, a conflict copy's root included, and the
// incremental placement is the full placement's.
// Break it by: in incPlacer.releases, join no row on a change of mode (the
// first switch's placement differs from the full placement); or, in
// merger.changes, mark no node on a change of mode.
func TestReleaseModeSwitch(t *testing.T) {
	for _, set := range releaseSets() {
		t.Run(set.name, func(t *testing.T) {
			entries, refused := set.entries, set.refused
			all := fresh(t, entries, refused, nil)
			roots, ids := allRoots(all), nodeIDs(all)
			held := heldSets(roots)
			odd, even := held["the odd roots"], held["the even roots and a stray"]
			merge := func(what string, prev *Snapshot, in Input, records []Entry, released map[Root]bool) *Snapshot {
				t.Helper()
				in.Refused = refused
				s, ch, err := Merge(prev, in)
				if err != nil {
					t.Fatalf("%s: Merge: %v", what, err)
				}
				wantPlacedAsFull(t, what, s)
				if want := changedNodes(prev, s); !slices.Equal(ch.Nodes, want) {
					t.Errorf("%s: Changes lists %x; want %x", what, ch.Nodes, want)
				}
				if got, want := treeOf(t, s, ids), treeOf(t, fresh(t, records, refused, released), ids); got != want {
					t.Errorf("%s: the snapshot answers otherwise than the fresh merge:\n%s\nwant:\n%s", what, got, want)
				}
				return s
			}
			s := fresh(t, entries, refused, odd)
			s = merge("from only the odd roots to every root but the odd ones", s, Input{Release: odd, ReleaseAllBut: true}, entries, others(roots, odd))
			s = merge("every root but the even ones and a stray", s, Input{Release: even, ReleaseAllBut: true}, entries, others(roots, even))
			s = merge("back to only the even roots and a stray", s, Input{Release: even}, entries, even)
			s = merge("to every root but none", s, Input{Release: map[Root]bool{}, ReleaseAllBut: true}, entries, others(roots, nil))
			merge("back to only none", s, Input{Release: map[Root]bool{}}, entries, nil)

			half := len(entries) / 2
			first := slices.Clip(entries[:half])
			p := fresh(t, first, refused, odd)
			merge("the second half and a switch to every root but the even ones, in one merge", p, Input{Add: entries[half:], Release: even, ReleaseAllBut: true}, entries, others(roots, even))
			q := finishAllBut(t, first, refused, odd)
			merge("the second half in the mode every root but the odd ones, its new roots released", q, Input{Add: entries[half:], Release: odd, ReleaseAllBut: true}, entries, others(roots, odd))
		})
	}
}

// sameMap reports whether a and b are one map, not two with equal entries.
func sameMap(a, b map[Root]bool) bool {
	return reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}

// TestReleaseSetShared checks that the tree keeps the release set it is
// given and works only on the roots whose release changed (decision G1):
// Finish, FinishAllBut and Merge keep the caller's map itself, never a
// copy, so the engine's session and the tree share one copy, which neither
// changes; and a merge whose release state is unchanged costs what the same
// merge costs with no orphan root. A merge of 16 records into a snapshot of
// 20,000 orphan roots under 100 folders that have no version, each root
// released, given the same release state again, allocates at most 256 KiB
// more than the merge of the same records into a snapshot of the same
// folders under folders that have a version, with no release set
// (runtime.MemStats.TotalAlloc), in either mode: with a set that names
// every root, and in the mode "every orphan root but these" with an empty
// set [judgement: the bound; the review of sub-step 8's fixes measured
// 73.2 MiB against 18.0 MiB for such a step at 200,000 roots, most of it
// the sort of both whole sets and the copy of the set].
// Break it by: in Merge, keep a copy of in.Release (maps.Clone); or, in
// incPlacer.releases, sort both whole sets (slices.SortedFunc over
// maps.Keys) before comparing them.
func TestReleaseSetShared(t *testing.T) {
	const n, folders = 20_000, 100
	var orphans, parented []Entry
	every := map[Root]bool{}
	for i := range folders {
		parented = append(parented, in(folderPut(fmt.Sprint("parent ", i), format.NodeID{0x50, byte(i)}, root, fmt.Sprint("p", i), 1), 1, i))
	}
	for i := range n {
		id, parent := format.NodeID{0x52, byte(i >> 16), byte(i >> 8), byte(i)}, format.NodeID{0x50, byte(i % folders)}
		e := in(folderPut(fmt.Sprint("root ", i), id, parent, fmt.Sprintf("f%05d", i), 1), byte(2+i/1000), i%1000)
		orphans, parented = append(orphans, e), append(parented, e)
		every[Root{Node: id, Missing: parent}] = true
	}
	step := make([]Entry, 16)
	for i := range step {
		step[i] = in(folderPut(fmt.Sprint("step ", i), format.NodeID{0x53, byte(i)}, root, fmt.Sprint("s", i), 2), 0xf0, i)
	}

	only := fresh(t, orphans, nil, every)
	if !sameMap(only.small.release, every) {
		t.Error("Finish keeps a copy of the release set; want the map it was given")
	}
	none := map[Root]bool{}
	allBut := finishAllBut(t, orphans, nil, none)
	if !sameMap(allBut.small.release, none) || !allBut.small.releaseAllBut {
		t.Error("FinishAllBut keeps a copy of its set, or not its mode; want the map it was given, in the mode every orphan root but these")
	}
	for _, s := range []*Snapshot{only, allBut} {
		if o := s.Orphans(); len(o) != n || !o[0].Released || !o[n-1].Released {
			t.Fatalf("the snapshot holds %d orphan roots, the first and last released %v; want %d, all released", len(o), len(o) > 0 && o[0].Released && o[len(o)-1].Released, n)
		}
	}
	baseline := fresh(t, parented, nil, nil)

	var next *Snapshot
	cost := func(what string, prev *Snapshot, in Input) uint64 {
		t.Helper()
		var err error
		got := allocatedBy(func() { next, _, err = Merge(prev, in) })
		if err != nil {
			t.Fatalf("%s: Merge: %v", what, err)
		}
		return got
	}
	base := cost("no orphan root", baseline, Input{Add: step})
	for _, c := range []struct {
		what string
		prev *Snapshot
		in   Input
	}{
		{"a set that names every root", only, Input{Add: step, Release: every}},
		{"every orphan root but none", allBut, Input{Add: step, Release: none, ReleaseAllBut: true}},
	} {
		got := cost(c.what, c.prev, c.in)
		t.Logf("a merge of 16 records over %d orphan roots, %s: %d bytes allocated; with no orphan root, %d", n, c.what, got, base)
		if got > base+256<<10 {
			t.Errorf("a merge of 16 records over %d released orphan roots, %s, allocated %d bytes; want at most %d, 256 KiB over the same merge with no orphan root", n, c.what, got, base+256<<10)
		}
		if !sameMap(next.small.release, c.in.Release) || next.small.releaseAllBut != c.in.ReleaseAllBut {
			t.Errorf("%s: Merge keeps a copy of the release set, or not its mode; want the map it was given", c.what)
		}
	}
}

// waitingRoots returns the records of n orphan roots, folders that wait
// under 100 folders that have no version, as TestReleaseSetShared makes
// them, and their fresh merge in the mode "only these" with an empty set,
// in which every root waits.
func waitingRoots(t *testing.T, n int) (*Snapshot, []Entry) {
	t.Helper()
	const folders = 100
	entries := make([]Entry, 0, n)
	for i := range n {
		id, parent := format.NodeID{0x52, byte(i >> 16), byte(i >> 8), byte(i)}, format.NodeID{0x50, byte(i % folders)}
		entries = append(entries, in(folderPut(fmt.Sprint("root ", i), id, parent, fmt.Sprintf("f%05d", i), 1), byte(2+i/1000), i%1000))
	}
	return fresh(t, entries, nil, map[Root]bool{}), entries
}

// TestReleaseModeSwitchAllocation checks what the incremental placement of
// a merge that switches the release set's mode allocates over many orphan
// roots, as the release merge of the memory benchmark's orphans case does
// (decision G1; the main Claude session's decision J79 of 2026-12-26, on
// the orphans profile's findings D1 to D7 and E1): what placing the roots
// again needs, and no map, copy or index of an entry for each root that
// nothing reads. Over 20,000 orphan roots that wait under 100 folders that
// have no version, the switch to the mode "every orphan root but these"
// with an empty set, which releases every root, places them allocating at
// most switchRootBytes a root (runtime.MemStats.TotalAlloc), 256, or 296
// in a build with the race detector, which allocates more (decision J80);
// and the same switch over one root places it allocating at most the copy
// of one page of node rows, 32 KiB, and 16 KiB more, so that the region's
// results, kept in blocks, cost a small merge no large block [judgement:
// the bounds; at commit 5e12f67 the 20,000 roots' placement allocated 377
// bytes a root and the one root's 37,888 bytes; with these changes 207 and
// 37,792, and 38,080 with a first block of 16 results (decision J80); with
// blocks of 1,024 results from the first, 62,272 for the one root]. The
// placement runs as Merge runs it for a call with no records, on a fork of
// the snapshot with the new release state and no row derived again; it
// gives what Merge gives, and what the full placement gives, in every
// build.
// Break it by: in Snapshot.folderEntries, append the entries to a nil
// slice, and in incPlacer.indexWaitsIn build waitsPlaced too (the 20,000
// roots' placement allocates 303 bytes a root, 335 with the race
// detector); or keep each row's result in the region on its own, in a map
// of pointers, as commit 5e12f67 did, and append Snapshot.folderEntries'
// entries to a nil slice (298; 330); or, in incPlacer.join, make every
// block of results spotBlock long (the one root's placement allocates
// 62,272 bytes; 62,400).
func TestReleaseModeSwitchAllocation(t *testing.T) {
	// place runs the switch's placement on a fork of prev, as Merge does,
	// and returns the snapshot it placed and what it allocated.
	place := func(prev *Snapshot) (*Snapshot, uint64) {
		s := prev.fork()
		s.small.release, s.small.releaseAllBut = map[Root]bool{}, true
		got := allocatedBy(func() { s.placeIncremental(prev, map[uint32]bool{}) })
		return s, got
	}
	for _, c := range []struct {
		n     int
		bound uint64 // bytes a root for 20,000 roots, bytes in all for one
	}{
		{n: 20_000, bound: switchRootBytes},
		{n: 1, bound: pageRows*uint64(unsafe.Sizeof(nodeRow{})) + 16<<10},
	} {
		prev, _ := waitingRoots(t, c.n)
		s, placed := place(prev)
		var merged *Snapshot
		var err error
		all := allocatedBy(func() { merged, _, err = Merge(prev, Input{Release: map[Root]bool{}, ReleaseAllBut: true}) })
		if err != nil {
			t.Fatalf("%d roots: Merge: %v", c.n, err)
		}
		what := fmt.Sprintf("the switch over %d orphan roots", c.n)
		wantPlacedAsFull(t, what+", placed on a fork", s)
		wantPlacedAsFull(t, what+", merged", merged)
		for r := range merged.nodes.len() {
			if got, want := *s.nodes.at(r), *merged.nodes.at(r); got != want {
				t.Fatalf("%s: node row %d placed on a fork %+v; Merge gives %+v", what, r, got, want)
			}
		}
		if o := merged.Orphans(); len(o) != c.n || !o[0].Released || !o[c.n-1].Released {
			t.Fatalf("%s: %d orphan roots after the switch, the first and last released %v; want %d, all released", what, len(o), len(o) > 0 && o[0].Released && o[len(o)-1].Released, c.n)
		}
		t.Logf("%s: the placement allocated %d bytes (%.1f a root); the whole Merge, Changes included, %d (%.1f a root)", what, placed, float64(placed)/float64(c.n), all, float64(all)/float64(c.n))
		switch {
		case c.n == 1 && placed > c.bound:
			t.Errorf("%s: the placement allocated %d bytes; want at most %d, one page of node rows and 16 KiB", what, placed, c.bound)
		case c.n > 1 && placed > c.bound*uint64(c.n):
			t.Errorf("%s: the placement allocated %d bytes, %.1f a root; want at most %d a root", what, placed, float64(placed)/float64(c.n), c.bound)
		}
	}
}

// TestRootMemoSkipsOrphanRoots checks that the memo of missingOf (rootMemo),
// which Changes keeps for a pass over many rows that wait, holds no entry for
// an orphan root itself: a walk that reaches a root ends there at once, so
// such an entry saves no walk, and Changes kept one for each of the 200,000
// roots of the orphans case's release merge, 5.35 MiB (the orphans
// profile's finding D3; decision J79). Over 2,000 orphan roots that wait
// under 100 folders that have no version, each holding a folder that waits
// in it, a pass over the roots leaves the memo empty; a pass over the
// folders below them then leaves an entry for each; and every answer is the
// one a walk without a memo gives.
// Rules: F-211.
// Break it by: in Snapshot.missingOf, add each row to the memo's path before
// asking whether it is an orphan root, as commit 5e12f67 did.
func TestRootMemoSkipsOrphanRoots(t *testing.T) {
	const n = 2_000
	_, entries := waitingRoots(t, n)
	rootID := func(i int) format.NodeID { return format.NodeID{0x52, byte(i >> 16), byte(i >> 8), byte(i)} }
	belowID := func(i int) format.NodeID { return format.NodeID{0x55, byte(i >> 8), byte(i)} }
	for i := range n {
		entries = append(entries, in(folderPut(fmt.Sprint("below ", i), belowID(i), rootID(i), "below", 1), 100, i))
	}
	s := fresh(t, entries, nil, map[Root]bool{})
	rowOf := func(id format.NodeID) uint32 {
		t.Helper()
		r, ok := s.nodeRowOf(id)
		if !ok || s.nodes.at(r).flags&nfWaits == 0 {
			t.Fatalf("node %x: a row %v, waiting %v; want a row that waits", id[:4], ok, ok && s.nodes.at(r).flags&nfWaits != 0)
		}
		return r
	}
	var roots, below []uint32
	for i := range n {
		roots, below = append(roots, rowOf(rootID(i))), append(below, rowOf(belowID(i)))
	}
	var memo rootMemo
	pass := func(what string, rs []uint32) {
		t.Helper()
		for i, r := range rs {
			want := format.NodeID{0x50, byte(i % 100)}
			if got, walked := s.missingOf(r, &memo), s.missingOf(r, nil); got != walked || got != want {
				t.Fatalf("%s %d: missing parent %x with the memo, %x without; want %x", what, i, got[:2], walked[:2], want[:2])
			}
		}
	}
	pass("root", roots)
	if len(memo.ids) != 0 {
		t.Errorf("after a pass over %d orphan roots the memo holds %d entries; want none", n, len(memo.ids))
	}
	pass("folder below a root", below)
	if len(memo.ids) != n {
		t.Errorf("after a pass over the %d folders below the roots the memo holds %d entries; want one for each", n, len(memo.ids))
	}
}

// TestCacheKeepsReleaseMode checks that the merged-tree cache keeps the
// release set's mode (decision G1; CodeVersion 11), one byte after the
// set's roots, the last of the cache: a snapshot built in the mode "every
// orphan root but these" decodes and answers every query as it did, and
// encodes again to the same bytes; Decode refuses the same cache with the
// other mode, which its placement does not hold, and a mode byte other than
// 0 and 1.
// Break it by: in Snapshot.Encode, write the mode byte 0 whatever the
// mode; or, in cacheReader.smallTables, accept a mode byte of 2 as 1.
func TestCacheKeepsReleaseMode(t *testing.T) {
	entries, refused, _, nodes := cacheSet(1)
	roots := allRoots(fresh(t, entries, refused, nil))
	held := heldSets(roots)["the odd roots"]
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := b.FinishAllBut(refused, held)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey(entries, st)
	encode := func(c *Snapshot) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := c.Encode(&buf, key); err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return buf.Bytes()
	}
	enc := encode(s)
	got, _, err := Decode(bytes.NewReader(enc), int64(len(enc)), st)
	if err != nil {
		t.Fatalf("Decode of a cache in the mode every orphan root but these: %v", err)
	}
	if g, w := everything(t, got, entries, nodes), everything(t, s, entries, nodes); g != w {
		t.Fatalf("the decoded snapshot answers otherwise:\n%s\nwant:\n%s", g, w)
	}
	if !got.small.releaseAllBut || !maps.Equal(got.small.release, held) {
		t.Errorf("the decoded snapshot's release state: every orphan root but these %v, set of %d; want true, the %d held", got.small.releaseAllBut, len(got.small.release), len(held))
	}
	if again := encode(got); !bytes.Equal(again, enc) {
		t.Error("encoding the decoded snapshot gave other bytes")
	}
	if enc[len(enc)-1] != 1 {
		t.Errorf("the cache's last byte is %d; want 1, the mode every orphan root but these", enc[len(enc)-1])
	}
	refused2 := func(what string, b []byte) {
		t.Helper()
		if d, _, err := Decode(bytes.NewReader(b), int64(len(b)), st); !errors.Is(err, ErrCache) || d != nil {
			t.Errorf("%s: Decode gave %v, %v; want ErrCache", what, d != nil, err)
		}
	}
	c := corrupt(s)
	c.small.releaseAllBut = false
	refused2("the mode only these, which the placement does not hold", encode(c))
	bad := slices.Clone(enc)
	bad[len(bad)-1] = 2
	refused2("a mode byte of 2", bad)
}
