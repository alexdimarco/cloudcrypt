// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// autosaved returns the versions of a file saved again and again, as a
// file autosaved every minute is (layout 2.1's table): n puts of node a in
// the root, each naming the one before, each read from a segment of its
// own; version gap is left out, to arrive late.
func autosaved(a format.NodeID, n, gap int) (year []Entry, late Entry) {
	return autosavedRange(a, 0, n, gap)
}

// autosavedRange returns versions from to to-1 of autosaved's file, version
// gap left out; late is that version when the range holds it.
func autosavedRange(a format.NodeID, from, to, gap int) (year []Entry, late Entry) {
	for k := from; k < to; k++ {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint("as", k-1)}
		}
		e := in(filePut(fmt.Sprint("as", k), a, root, "autosaved.txt", int64(10+k), inline(fmt.Sprint("as-c", k), 2000), bases...), byte(1+k%250), k/250)
		if k == gap {
			late = e
			continue
		}
		year = append(year, e)
	}
	return year, late
}

// slowPathRowBytes bounds what the slow path allocates per row of the
// chain it derives, the block bytes the Store returns included
// [judgement: about two times a row as a block stores it, the test's rows
// taking about 125 bytes there, which leaves room for the block read and
// the working form of about 64 bytes (layout condition LR-17), with the
// about 12 bytes more that a build with the race detector allocates, and
// nothing that grows by copying]. It was 384 before the working form, when
// a row was decoded whole.
const slowPathRowBytes = 272

// historyViewBytes is what History keeps per row of the chain beside the
// working form: the Home, size and modified time of the row, for the views
// of the versions it holds (rowView).
const historyViewBytes = 24

// TestSlowPathAllocation checks the slow path's working form (layout
// condition LR-17): with a file's 20,000 versions in the Store, each
// naming the one before, a version that arrives late sends the node down
// the slow path, which derives it from its whole chain; that merge, and
// Descends, Version and History, which read the chain the same way,
// allocate at most slowPathRowBytes per row of the chain, History with the
// 32 bytes more of each version's base id it hands the caller and the
// historyViewBytes it keeps of each row; and they answer as the fresh merge
// does.
// Break it by: in readChainFrom, keep every row in full, whatever eagerRows
// says.
func TestSlowPathAllocation(t *testing.T) {
	const n, gap = 20000, 10
	a := nid(0x61)
	year, late := autosaved(a, n, gap)
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(year); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	perRow := func(what string, extra uint64, fn func()) {
		t.Helper()
		got := mergeAllocated(fn)
		bound := slowPathRowBytes + extra
		t.Logf("%s: %d bytes, %.0f per row of the chain; bound %d", what, got, float64(got)/n, bound)
		if got > bound*n {
			t.Errorf("%s allocated %d bytes, %.0f per row of the chain; bound %d per row", what, got, float64(got)/n, bound)
		}
	}
	var next *Snapshot
	perRow("the merge of the late version", 0, func() {
		if next, _, err = Merge(s, Input{Add: []Entry{late}}); err != nil {
			t.Fatal(err)
		}
	})
	top, old := vid(fmt.Sprint("as", n-1)), vid(fmt.Sprint("as", gap))
	perRow("Descends", 0, func() {
		if ok, err := next.Descends(a, top, old); err != nil || !ok {
			t.Fatalf("Descends: %v, %v", ok, err)
		}
	})
	perRow("Version of the late version", 0, func() {
		if _, ok, err := next.Version(a, old); err != nil || !ok {
			t.Fatalf("Version: %v, %v", ok, err)
		}
	})
	perRow("History", uint64(len(format.VersionID{}))+historyViewBytes, func() {
		count := 0
		for _, err := range next.History(a, false) {
			if err != nil {
				t.Fatal(err)
			}
			count++
		}
		if count != n {
			t.Fatalf("History gave %d versions, want %d", count, n)
		}
	})
	heads, err := next.Heads(a)
	if err != nil || len(heads) != 1 || heads[0].ID != top {
		t.Fatalf("heads after the late version: %+v, %v; want %s alone", heads, err, lbl(top))
	}
	// Every pair Descends could be asked is too many at this size: the
	// tree listing, the node, its head and the version that came late are
	// compared with the fresh merge's.
	all := append(year, late)
	want := fresh(t, all, nil, nil)
	if got, w := canonical(t, next), canonical(t, want); got != w {
		t.Fatalf("the tree listing differs from the fresh merge's: %s", firstDiff(got, w))
	}
	for _, v := range []format.VersionID{top, old, vid(fmt.Sprint("as", gap+1))} {
		got, ok1, err1 := next.Version(a, v)
		w, ok2, err2 := want.Version(a, v)
		if err1 != nil || err2 != nil || !ok1 || !ok2 || fmt.Sprint(got) != fmt.Sprint(w) {
			t.Fatalf("Version %s: %+v %v %v; the fresh merge %+v %v %v", lbl(v), got, ok1, err1, w, ok2, err2)
		}
	}
	if g, w := fmt.Sprint(next.Node(a)), fmt.Sprint(want.Node(a)); g != w {
		t.Fatalf("Node: %s; the fresh merge %s", g, w)
	}
}

// slowPathFormBytes bounds the slow path's working form per row of the
// chain it derives (layout condition LR-17: "sorted arrays of ids, about
// 64 bytes per row of the chain"): what stays alive per row while a node
// is derived from its whole chain.
const slowPathFormBytes = 64

// slowPathHeld merges the late version of a file of n versions in the
// Store, each naming the one before, which sends the file down the slow
// path, and returns how far the live heap stood above the live heap before
// the merge when the merge called peakHook at the slow path's place, the
// chain's rows and what is derived from them alive, and at Merge's place,
// before it returns (condition LR-15).
func slowPathHeld(t *testing.T, n int) (slow, merge uint64) {
	t.Helper()
	a := nid(0x61)
	year, late := autosaved(a, n, 10)
	b := NewBuilder(newMemStore())
	if err := b.Add(year); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	year = nil
	var at [peakPoints]uint64
	var calls [peakPoints]int
	peakHook = func(p peakPoint) {
		calls[p]++
		at[p] = liveAfterGC()
	}
	defer func() { peakHook = nil }()
	base := liveAfterGC()
	next, _, err := Merge(s, Input{Add: []Entry{late}})
	if err != nil {
		t.Fatal(err)
	}
	peakHook = nil
	if heads, err := next.Heads(a); err != nil || len(heads) != 1 || heads[0].ID != vid(fmt.Sprint("as", n-1)) {
		t.Fatalf("%d versions: heads after the late version %+v, %v", n, heads, err)
	}
	if calls[peakSlowPath] != 1 || calls[peakMerge] != 1 {
		t.Fatalf("%d versions: the hook was called %v times at its places, want once at the slow path's and at Merge's", n, calls)
	}
	runtime.KeepAlive(s)
	return at[peakSlowPath] - min(at[peakSlowPath], base), at[peakMerge] - min(at[peakMerge], base)
}

// The two files slowPathHeld merges a late version of, so that the growth
// from the one to the other, per row of the chain, leaves out what does not
// grow with the chain, such as the pages a merge copies and the chain's
// newest rows that the read keeps in full (eagerRows).
const slowPathSmall, slowPathLarge = 8000, 24000

// TestSlowPathWorkingForm checks the slow path's working form (layout
// condition LR-17): what a merge holds while the slow path derives a node
// from its chain, sampled through peakHook at the slow path's place
// (condition LR-15) with the chain's rows and what is derived from them
// alive, grows by at most slowPathFormBytes per row of the chain: the live
// heap there less the live heap before the merge, for a file of 8,000 and
// of 24,000 versions in the Store (slowPathHeld).
// Break it by: in readChainFrom, keep every row in full, whatever eagerRows
// says.
func TestSlowPathWorkingForm(t *testing.T) {
	a, _ := slowPathHeld(t, slowPathSmall)
	b, _ := slowPathHeld(t, slowPathLarge)
	per := (float64(b) - float64(a)) / (slowPathLarge - slowPathSmall)
	t.Logf("live heap at the slow path's hook above the heap before the merge: %d bytes at %d versions, %d at %d; %.1f bytes per row of the chain",
		a, slowPathSmall, b, slowPathLarge, per)
	if per > slowPathFormBytes {
		t.Errorf("the slow path's working form holds %.1f bytes per row of the chain; want at most %d", per, slowPathFormBytes)
	}
}

// TestMergeLetsTheWorkingFormGo checks that a merge lets the slow path's
// working form of a large node go once the node is stored, not when Merge
// returns (layout condition LR-17), so that a large node's rows do not
// stand beside the rest of the merge: for a file of 40,000 versions in the
// Store, whose working form takes more than workSetKeep, the live heap
// above the live heap before the merge, sampled through peakHook at
// Merge's place, before it returns, is at most half what it was at the
// slow path's place (slowPathHeld). What stays is the pages the merge
// copied and the rows a working set keeps for the next node.
// Break it by: in merger.node, leave out the reset of the working set once
// the slow path's node is stored.
func TestMergeLetsTheWorkingFormGo(t *testing.T) {
	const n = 40000
	slow, merge := slowPathHeld(t, n)
	t.Logf("live heap above the heap before the merge, for a file of %d versions: %d bytes at the slow path's hook, %d at Merge's, before it returns", n, slow, merge)
	if merge > slow/2 {
		t.Errorf("for a file of %d versions, the live heap stands %d bytes above the heap before the merge when Merge returns, %d at the slow path; want at most half", n, merge, slow)
	}
}

// chunkHeavy returns the versions of a file of large chunk lists, as the
// memory benchmark's file of 500 chunks a version is: n puts of node a in
// the root, each naming the one before, each of chunks entries in packs,
// read from 250 segments in turn; version gap is left out, to arrive late.
func chunkHeavy(a format.NodeID, n, chunks, gap int) (year []Entry, late Entry) {
	for k := range n {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint("ch", k-1)}
		}
		var c content
		for i := range chunks {
			c.chunks = append(c.chunks, format.ChunkRef{
				Location: format.InPack, ChunkID: cid(fmt.Sprint("ch", k, "-", i)), Object: sid(byte(1 + i%200)),
				Offset: 42, SealedLen: 50, PlainLen: 10,
			})
			c.size += 10
		}
		e := in(filePut(fmt.Sprint("ch", k), a, root, "chunky.bin", int64(10+k), c, bases...), byte(1+k%250), k/250)
		if k == gap {
			late = e
			continue
		}
		year = append(year, e)
	}
	return year, late
}

// chunkCapSlack is what TestChainReadCapsChunkEntries allows the slow path
// to hold beside the chunk-list entries of the cap [judgement: the working
// form of the chain, about 60 bytes a row, the rows in full beside their
// entries, the room their slice grows into, the pages the merge copies and
// its block reads; 3.45 MiB in all was measured with the cap, by the
// analysis's probe, against the cap's 3 MiB].
const chunkCapSlack = 2 << 20

// TestChainReadCapsChunkEntries checks the cap on the chunk-list entries a
// chain read keeps in full (eagerChunks; cause H4 of the analysis of the
// history case at 1.2 million versions of 2026-12-26, the main Claude
// session's decision J80 of that date): with a file's 1,200 versions of 500
// chunks each in the Store (chunkHeavy), each naming the one before, a
// version that arrives late sends the node down the slow path, and the
// live heap there, sampled through peakHook at the slow path's place
// (condition LR-15), stands at most the cap's entries, at chunkBytes each,
// and chunkCapSlack above the live heap before the merge, where the newest
// eagerRows rows kept whole held about 25 MiB [measured: the analysis's
// probe, 24.99 MiB]; and the node's heads, with their chunk lists, and the
// version that came late are the fresh merge's.
// Break it by: in chainRows.add, keep a row in full whatever the set's
// chunk-list entries.
func TestChainReadCapsChunkEntries(t *testing.T) {
	const n, chunks, gap = 1200, 500, 10
	a := nid(0x62)
	year, late := chunkHeavy(a, n, chunks, gap)
	b := NewBuilder(newMemStore())
	if err := b.Add(year); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	year = nil
	var at uint64
	calls := 0
	peakHook = func(p peakPoint) {
		if p == peakSlowPath {
			calls++
			at = liveAfterGC()
		}
	}
	defer func() { peakHook = nil }()
	base := liveAfterGC()
	next, _, err := Merge(s, Input{Add: []Entry{late}})
	peakHook = nil
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("the slow path's place was reached %d times; want once", calls)
	}
	runtime.KeepAlive(s)
	held, bound := at-min(at, base), uint64(eagerChunks*chunkBytes+chunkCapSlack)
	t.Logf("a file of %d versions of %d chunks each: the slow path held %d bytes (%.2f MiB) above the heap before the merge; bound %d (%.2f MiB)",
		n, chunks, held, float64(held)/(1<<20), bound, float64(bound)/(1<<20))
	if held > bound {
		t.Errorf("the slow path on a file of %d versions of %d chunks each held %.2f MiB above the heap before the merge; want at most %.2f MiB, the cap's %d entries and %.2f MiB",
			n, chunks, float64(held)/(1<<20), float64(bound)/(1<<20), eagerChunks, float64(chunkCapSlack)/(1<<20))
	}
	all, _ := chunkHeavy(a, n, chunks, -1)
	want := fresh(t, all, nil, nil)
	gh, err1 := next.Heads(a)
	wh, err2 := want.Heads(a)
	if err1 != nil || err2 != nil || len(gh) != 1 || len(gh[0].Chunks) != chunks || fmt.Sprint(gh) != fmt.Sprint(wh) {
		t.Fatalf("heads after the late version: %+v, %v; the fresh merge's %+v, %v", gh, err1, wh, err2)
	}
	got, ok1, err1 := next.Version(a, late.Version)
	w, ok2, err2 := want.Version(a, late.Version)
	if err1 != nil || err2 != nil || !ok1 || !ok2 || fmt.Sprint(got) != fmt.Sprint(w) {
		t.Fatalf("Version of the late version: %+v %v %v; the fresh merge's %+v %v %v", got, ok1, err1, w, ok2, err2)
	}
}

// TestLazyChunkListsChangeNothing checks that reading a chain with no row
// kept in full, only in its working form (layout condition LR-17), so that
// every row the result needs whole, with its Home, size, modified time and
// chunk list, is read again from its block (workSet.need, workSet.peek), or
// for History taken from what it keeps of each row (rowView) unless it
// gives chunk lists, changes no answer: with every chain read so
// (eagerRows 0), the property tests' record sets (propertySets), merged in
// random steps the three ways of layout 3.5 and with some segments then
// removed, steps written from each node's heads (liveSteps), FuzzMerge's
// seeds, and each set given to the Builder, answer every query, chunk lists
// included, as the fresh merge read with every row in full does; and so
// does a set of 3,000 records over a few nodes, whose chains pass the
// default eagerRows.
// Break it by: in versionView, give the chunk list only of a row that the
// chain read kept in full.
func TestLazyChunkListsChangeNothing(t *testing.T) {
	saved := eagerRows
	t.Cleanup(func() { eagerRows = saved })
	eagerRows = 0
	readsAnswerAsInFull(t)
	// Chains past the default eagerRows, read as Merge reads them.
	eagerRows = saved
	largeReadsAnswerAsInFull(t)
}

// TestChunkCapChangesNothing checks that the cap on the chunk-list entries
// a chain read keeps in full (eagerChunks; cause H4 of the analysis of the
// history case at 1.2 million versions of 2026-12-26, the main Claude
// session's decision J80 of that date) changes no answer, the rows in full
// staying the set's first rows across a chain's blocks: with the cap at one
// entry, so that a chain read keeps in full the rows before the first chunk
// list it meets and that row, or none when the rows in full before it hold
// one, and the default eagerRows, the property tests' record sets, merged
// in random steps the three ways of layout 3.5 and with some segments then
// removed, steps written from each node's heads, FuzzMerge's seeds, each
// set given to the Builder, and a set of 3,000 records over a few nodes
// answer every query, chunk lists included, as the fresh merge read with
// every row in full does (readsAnswerAsInFull, largeReadsAnswerAsInFull).
// The cap's first trial, which tested it on the chainRows readChainFrom
// makes for each block, passed the tree's tests at the default cap and
// panicked, in workSet.refID, in the memory benchmark's merge of a file of
// 500 chunks a version [the analysis's runs].
// Break it by: in chainRows.add, test the cap on c, not on the set: keep a
// row in full while ws.len() < c.full, and once a row in full brings the
// set's chunk-list entries to eagerChunks, set c.full to ws.len().
func TestChunkCapChangesNothing(t *testing.T) {
	saved := eagerChunks
	t.Cleanup(func() { eagerChunks = saved })
	eagerChunks = 1
	readsAnswerAsInFull(t)
	largeReadsAnswerAsInFull(t)
}

// inFull runs fn, which makes and asks the reference, with every row of
// every chain read kept in full: eagerRows and eagerChunks as high as no
// chain reaches.
func inFull(fn func() string) string {
	rows, chunks := eagerRows, eagerChunks
	eagerRows, eagerChunks = 1<<30, 1<<30
	defer func() { eagerRows, eagerChunks = rows, chunks }()
	return fn()
}

// readsAnswerAsInFull fails the test unless, with chains read as eagerRows
// and eagerChunks say, the property tests' record sets (propertySets),
// merged in random steps the three ways of layout 3.5 and with some
// segments then removed, steps written from each node's heads (liveSteps),
// FuzzMerge's seeds, and each set given to the Builder, answer every query,
// chunk lists included, as the fresh merge read with every row in full
// does (inFull).
func readsAnswerAsInFull(t *testing.T) {
	t.Helper()
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			for _, gen := range propertySets {
				for seed := range gen.seeds {
					entries, refused, release, nodes := gen.make(seed)
					u := newRunner(t, mode, seed)
					steps := partition(u.r, entries, 6)
					withInputs(u.r, steps, refused, release)
					for _, st := range steps {
						u.merge(st)
					}
					var gone []wire.ObjectID
					for _, id := range segmentsOf(entries) {
						if u.r.IntN(3) == 0 {
							gone = append(gone, id)
						}
					}
					u.merge(step{remove: gone, refused: refused, release: release})
					want := inFull(func() string { return answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes) })
					if got := answers(t, u.s, u.all, refused, nodes); got != want {
						t.Fatalf("%s %d, merged: %s", gen.name, seed, firstDiff(got, want))
					}
					if got := answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes); got != want {
						t.Fatalf("%s %d, the Builder: %s", gen.name, seed, firstDiff(got, want))
					}
				}
			}
			for seed := range uint64(6) {
				u := newRunner(t, mode, seed)
				for _, st := range liveSteps(t, seed) {
					u.merge(st)
				}
				nodes := []format.NodeID{nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)}
				want := inFull(func() string { return everything(t, fresh(t, u.m.entries, nil, nil), u.all, nodes) })
				if got := everything(t, u.s, u.all, nodes); got != want {
					t.Fatalf("live steps %d: %s", seed, firstDiff(got, want))
				}
			}
			for k, data := range fuzzMergeSeeds() {
				fs := decodeFuzzMergeSet(data)
				u := newRunner(t, mode, uint64(k))
				for _, in := range fs.steps {
					u.merge(step{add: in.Add, remove: in.Remove, refused: in.Refused, release: in.Release})
				}
				want := inFull(func() string {
					return answers(t, fresh(t, fs.kept, fs.refused, fs.release), fs.all, fs.refused, fs.nodes)
				})
				if got := answers(t, u.s, fs.all, fs.refused, fs.nodes); got != want {
					t.Fatalf("fuzz seed %d: %s", k, firstDiff(got, want))
				}
			}
		})
	}
}

// largeReadsAnswerAsInFull fails the test unless, with chains read as
// eagerRows and eagerChunks say, a set of 3,000 records over a few nodes
// (largeFuzzSet), merged as FuzzMerge's steps give it and spilled after
// each merge, answers as the fresh merge read with every row in full does:
// its tree listing, and each node's heads and History with chunk lists.
func largeReadsAnswerAsInFull(t *testing.T) {
	t.Helper()
	fs := largeFuzzSet(4, 3000)
	u := newRunner(t, spillEach, 4)
	for _, in := range fs.steps {
		u.merge(step{add: in.Add, remove: in.Remove, refused: in.Refused, release: in.Release})
	}
	// Its answers but Descends of every pair, too many here.
	tell := func(s *Snapshot) string {
		out := canonical(t, s)
		for _, n := range fs.nodes {
			heads, err := s.Heads(n)
			out += fmt.Sprintf("heads %x %v %+v\n", n[:2], err, heads)
			for v, err := range s.History(n, true) {
				out += fmt.Sprintf("history %x %v %+v\n", n[:2], err, v)
			}
		}
		return out
	}
	want := inFull(func() string { return tell(fresh(t, fs.kept, fs.refused, fs.release)) })
	if got := tell(u.s); got != want {
		t.Fatalf("a set of 3,000 records: %s", firstDiff(got, want))
	}
}
