// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// autosaved returns the versions of a file saved again and again, as a
// file autosaved every minute is (layout 2.1's table): n puts of node a in
// the root, each naming the one before, each read from a segment of its
// own; version gap is left out, to arrive late.
func autosaved(a format.NodeID, n, gap int) (year []Entry, late Entry) {
	for k := range n {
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
// [judgement: about two and a half times a row as a block stores it, which
// leaves room for the block read, one decoded row with its base ids and
// the derivation's own record, and nothing that grows by copying].
const slowPathRowBytes = 384

// TestSlowPathAllocation checks the slow path's working form (layout
// condition LR-17): with a file's 20,000 versions in the Store, each
// naming the one before, a version that arrives late sends the node down
// the slow path, which derives it from its whole chain; that merge, and
// Descends, Version and History, which read the chain the same way,
// allocate at most slowPathRowBytes per row of the chain, History with the
// 32 bytes more of each version's base id it hands the caller; and they
// answer as the fresh merge does.
// Break it by: in decodeRow, keep every row's chunk list, whatever lazy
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
	perRow("History", uint64(len(format.VersionID{})), func() {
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

// TestLazyChunkListsChangeNothing checks that reading a chain with its
// rows' chunk lists left in their blocks (layout condition LR-17; rowSet.load)
// changes no answer: with every chain read so (eagerRows 0), the property
// tests' record sets (propertySets), merged in random steps the three ways
// of layout 3.5 and with some segments then removed, steps written from
// each node's heads (liveSteps), FuzzMerge's seeds, and each set given to
// the Builder, answer every query, chunk lists included, as the fresh merge
// read with every list does; and so does a set of 3,000 records over a
// few nodes, whose chains pass the default eagerRows.
// Break it by: in versionView, give the chunk list only of a row whose
// list is loaded already.
func TestLazyChunkListsChangeNothing(t *testing.T) {
	saved := eagerRows
	t.Cleanup(func() { eagerRows = saved })
	// eagerly runs fn, which makes and asks the reference, with every
	// chunk list read.
	eagerly := func(fn func() string) string {
		was := eagerRows
		eagerRows = 1 << 30
		defer func() { eagerRows = was }()
		return fn()
	}
	eagerRows = 0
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
					want := eagerly(func() string { return answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes) })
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
				want := eagerly(func() string { return everything(t, fresh(t, u.m.entries, nil, nil), u.all, nodes) })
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
				want := eagerly(func() string {
					return answers(t, fresh(t, fs.kept, fs.refused, fs.release), fs.all, fs.refused, fs.nodes)
				})
				if got := answers(t, u.s, fs.all, fs.refused, fs.nodes); got != want {
					t.Fatalf("fuzz seed %d: %s", k, firstDiff(got, want))
				}
			}
		})
	}
	// Chains past the default eagerRows, read as Merge reads them.
	eagerRows = saved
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
	want := eagerly(func() string { return tell(fresh(t, fs.kept, fs.refused, fs.release)) })
	if got := tell(u.s); got != want {
		t.Fatalf("a set of 3,000 records: %s", firstDiff(got, want))
	}
}
