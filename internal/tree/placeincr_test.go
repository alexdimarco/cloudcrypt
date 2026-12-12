// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The tests of the incremental placement (M2 design 3.3 steps 7 to 9 run
// again only where a merge can change them: 3.5's incremental paragraph and
// 3.6).

// folderVault is a vault of folders folder(i) in the root, each holding
// files file(i, j) put by version "fv<i>-<j>-0".
type folderVault struct {
	folders, files int
}

func (v folderVault) folder(i int) format.NodeID { return format.NodeID{0x46, byte(i >> 8), byte(i)} }

func (v folderVault) file(i, j int) format.NodeID {
	return format.NodeID{0x66, byte(i >> 8), byte(i), byte(j >> 8), byte(j)}
}

// entries returns the vault's records, each folder and its files in a
// segment of their own.
func (v folderVault) entries() []Entry {
	var out []Entry
	for i := range v.folders {
		seg := byte(1 + i%200)
		out = append(out, in(folderPut(fmt.Sprint("fd", i), v.folder(i), root, fmt.Sprint("Folder ", i), 1), seg, 0))
		for j := range v.files {
			out = append(out, in(filePut(fmt.Sprint("fv", i, "-", j, "-0"), v.file(i, j), v.folder(i), fmt.Sprint("file ", j, ".txt"), 2, inline(fmt.Sprint("c", i, "-", j), 10)), seg, 1+j))
		}
	}
	return out
}

// owner returns the folder number a node row of s belongs to: a folder's
// own, or that of the folder whose files it is; -1 for the root, Recovered
// and any other node.
func (v folderVault) owner(s *Snapshot, r uint32) int {
	if r <= rowRecovered {
		return -1
	}
	id := s.nodes.at(r).id
	switch id[0] {
	case 0x46, 0x66:
		return int(id[1])<<8 | int(id[2])
	}
	return -1
}

// TestMergeVisitsOnlyTouchedFolders checks that a merge runs 3.3 steps 7 to
// 9, and finds the nodes whose rendering changed, only where its records
// can change them (M2 design 3.5's incremental paragraph, 3.6; layout 3.1):
// the folders it touches, their ancestors and their collision groups. Over
// a vault of 40 folders of 25 files each, an edit of a file, a new file, a
// rename that makes a collision, a delete, a move to another folder and a
// new folder each read, through the counting hook, no node row of a folder
// they do not touch, nor of its files, while they do read the touched
// one; and the result answers every query as the fresh merge does.
// Break it by: in Merge, run the placement over every node row instead of
// the incremental one.
func TestMergeVisitsOnlyTouchedFolders(t *testing.T) {
	v := folderVault{folders: 40, files: 25}
	base := v.entries()
	s0 := fresh(t, base, nil, nil)
	file := func(i, j int, name string, w int64, c string, bases ...string) Entry {
		return in(filePut(fmt.Sprint("fv", i, "-", j, "-", w), v.file(i, j), v.folder(i), name, w, inline(c, 10), bases...), 220, int(w))
	}
	steps := []struct {
		name    string
		add     []Entry
		touched []int
	}{
		{"an edit", []Entry{file(7, 3, "file 3.txt", 10, "edited", "fv7-3-0")}, []int{7}},
		{"a new file", []Entry{in(filePut("fv7-new", v.file(7, 100), v.folder(7), "new.txt", 11, inline("new", 10)), 221, 0)}, []int{7}},
		{"a rename that collides", []Entry{in(move("fv7-4-m", v.file(7, 4), v.folder(7), "FILE 5.TXT", 12, "fv7-4-0"), 222, 0)}, []int{7}},
		{"a delete", []Entry{in(del("fv7-6-d", v.file(7, 6), 13, "fv7-6-0"), 223, 0)}, []int{7}},
		{"a move to another folder", []Entry{in(move("fv7-8-m", v.file(7, 8), v.folder(9), "moved.txt", 14, "fv7-8-0"), 224, 0)}, []int{7, 9}},
		{"a new folder holding a file", []Entry{
			in(folderPut("fd-new", v.folder(300), v.folder(7), "Sub", 15), 225, 0),
			in(filePut("fv300-0", v.file(300, 0), v.folder(300), "in sub.txt", 15, inline("sub", 10)), 225, 1),
		}, []int{7, 300}},
	}
	s, all := s0, slices.Clone(base)
	for _, st := range steps {
		var next *Snapshot
		var err error
		seen := visitsDuring(func() { next, _, err = Merge(s, Input{Add: st.add}) })
		if err != nil {
			t.Fatalf("%s: Merge: %v", st.name, err)
		}
		touched := map[int]bool{-1: true}
		for _, f := range st.touched {
			touched[f] = true
		}
		var others []string
		sawTouched := false
		for r := range seen {
			switch f := v.owner(next, r); {
			case !touched[f]:
				others = append(others, fmt.Sprint(f))
			case f >= 0:
				sawTouched = true
			}
		}
		slices.Sort(others)
		if others = slices.Compact(others); len(others) > 0 {
			t.Errorf("%s: read %d node rows, among them some of the untouched folders %v", st.name, len(seen), others)
		}
		if !sawTouched {
			t.Errorf("%s: read no node row of the folders it touches %v (%d rows read)", st.name, st.touched, len(seen))
		}
		all = append(all, st.add...)
		s = next
		nodes := []format.NodeID{v.folder(7), v.folder(9), v.folder(300), v.file(7, 3), v.file(7, 4), v.file(7, 5), v.file(7, 6), v.file(7, 8), v.file(7, 100), v.file(300, 0)}
		if got, want := everything(t, s, all, nodes), everything(t, fresh(t, all, nil, nil), all, nodes); got != want {
			t.Fatalf("%s: the merge answers otherwise than the fresh merge: %s", st.name, firstDiff(got, want))
		}
		if got, want := canonical(t, s), canonical(t, fresh(t, all, nil, nil)); got != want {
			t.Fatalf("%s: the tree listing differs from the fresh merge's: %s", st.name, firstDiff(got, want))
		}
	}
}

// wantPlacedAsFull fails the test unless s, which merges made, holds what
// the full placement gives over the same rows (place, as the Builder runs
// it): every node row, the folder index's entries, recShown, Recovered's
// name (finding hostile/recovered-name-per-stat), and the lists of
// waiting rows and of rows with two or more heads.
func wantPlacedAsFull(t *testing.T, what string, s *Snapshot) {
	t.Helper()
	full := s.fork()
	full.place()
	for r := range s.nodes.len() {
		if got, want := *s.nodes.at(r), *full.nodes.at(r); got != want {
			t.Fatalf("%s: node row %d (%x): incremental %+v, full %+v", what, r, got.id[:3], got, want)
		}
	}
	if s.folders.len() != full.folders.len() {
		t.Fatalf("%s: %d folder entries, full %d", what, s.folders.len(), full.folders.len())
	}
	for i := range s.folders.len() {
		if got, want := *s.folders.at(i), *full.folders.at(i); got != want {
			t.Fatalf("%s: folder entry %d: incremental %+v, full %+v", what, i, got, want)
		}
	}
	for i, pg := range s.folders.pages {
		if pg.n == 0 || pg.n > folderPageRows || s.folders.starts[i+1]-s.folders.starts[i] != uint32(pg.n) {
			t.Fatalf("%s: folder page %d holds %d entries, starts say %d", what, i, pg.n, s.folders.starts[i+1]-s.folders.starts[i])
		}
	}
	if s.recShown != full.recShown {
		t.Fatalf("%s: recShown %v, full %v", what, s.recShown, full.recShown)
	}
	if s.recName != full.recName {
		t.Fatalf("%s: Recovered's name %q, full %q", what, s.recName, full.recName)
	}
	if !slices.Equal(s.waits, full.waits) || !slices.Equal(s.multi, full.multi) {
		t.Fatalf("%s: waits %v multi %v, full %v %v", what, s.waits, s.multi, full.waits, full.multi)
	}
}

// TestPlaceIncrementalEqualsFull checks that the incremental placement
// gives exactly what the full one gives (M2 design 3.5's incremental
// paragraph): after every merge of the property tests' record sets
// (propertySets), merged in random steps with the refused-version map and
// the release set changing between them, then with some segments removed
// and part of them merged again; of steps written from each node's heads
// (liveSteps); and of FuzzMerge's seeds; the three ways of layout 3.5 —
// every node row, the folder index, recShown and the row lists equal
// those the full placement gives over the same rows.
// Break it by: in incPlacer.statuses, leave out the rows below a folder
// whose status changed, so they keep the status they had.
func TestPlaceIncrementalEqualsFull(t *testing.T) {
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			for _, gen := range propertySets {
				for seed := range gen.seeds {
					entries, refused, release, _ := gen.make(seed)
					u := newRunner(t, mode, seed)
					steps := partition(u.r, entries, 6)
					withInputs(u.r, steps, refused, release)
					for i, st := range steps {
						u.merge(st)
						wantPlacedAsFull(t, fmt.Sprintf("%s %d, step %d", gen.name, seed, i), u.s)
					}
					var gone []wire.ObjectID
					for _, id := range segmentsOf(entries) {
						if u.r.IntN(3) == 0 {
							gone = append(gone, id)
						}
					}
					u.merge(step{remove: gone, refused: refused, release: release})
					wantPlacedAsFull(t, fmt.Sprintf("%s %d, removal", gen.name, seed), u.s)
					var again []Entry
					for _, e := range entries {
						if slices.Contains(gone, e.Home.Segment) && u.r.IntN(2) == 0 {
							again = append(again, e)
						}
					}
					u.merge(step{add: again, refused: refused, release: release})
					wantPlacedAsFull(t, fmt.Sprintf("%s %d, merged again", gen.name, seed), u.s)
				}
			}
			for seed := range uint64(12) {
				u := newRunner(t, mode, seed)
				for i, st := range liveSteps(t, seed) {
					u.merge(st)
					wantPlacedAsFull(t, fmt.Sprintf("live steps %d, step %d", seed, i), u.s)
				}
			}
			for k, data := range fuzzMergeSeeds() {
				fs := decodeFuzzMergeSet(data)
				u := newRunner(t, mode, uint64(k))
				for i, in := range fs.steps {
					u.merge(step{add: in.Add, remove: in.Remove, refused: in.Refused, release: in.Release})
					wantPlacedAsFull(t, fmt.Sprintf("fuzz seed %d, step %d", k, i), u.s)
				}
			}
		})
	}
}

// TestFolderIndexPages checks the folder index's pages (layout 2.2: pages
// that split in two when full): random batches of entries removed and
// added keep it equal to a sorted list of them, with no page empty or over
// folderPageRows entries; the snapshot the index was forked from keeps its
// entries; and a batch that changes a few entries copies only the pages
// they fall in, sharing every other page with the index it changed.
// Break it by: in folderIndex.apply, copy every page, not only those the
// batch changes.
func TestFolderIndexPages(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 9))
	cmpE := func(a, b folderEntry) int {
		return cmp.Or(cmp.Compare(a.folder, b.folder), cmp.Compare(a.hash, b.hash), cmp.Compare(a.node, b.node))
	}
	var model []folderEntry
	var x folderIndex
	for round := range 60 {
		before, saved := x.fork(), slices.Clone(model)
		var removes, adds []folderEntry
		for _, e := range model {
			if r.IntN(20) == 0 {
				removes = append(removes, e)
			}
		}
		for range r.IntN(400) {
			e := folderEntry{folder: uint32(r.IntN(30)), node: uint32(r.IntN(1 << 20)), hash: r.Uint64() >> 60}
			if _, found := slices.BinarySearchFunc(model, e, cmpE); !found && !slices.Contains(adds, e) {
				adds = append(adds, e)
			}
		}
		slices.SortFunc(adds, cmpE)
		x.apply(removes, adds, cmpE)
		model = slices.DeleteFunc(model, func(e folderEntry) bool { return slices.Contains(removes, e) })
		model = append(model, adds...)
		slices.SortFunc(model, cmpE)
		if x.len() != uint32(len(model)) {
			t.Fatalf("round %d: %d entries, want %d", round, x.len(), len(model))
		}
		for i, e := range model {
			if *x.at(uint32(i)) != e {
				t.Fatalf("round %d: entry %d is %+v, want %+v", round, i, *x.at(uint32(i)), e)
			}
		}
		for i, pg := range x.pages {
			if pg.n < 1 || pg.n > folderPageRows || x.starts[i+1]-x.starts[i] != uint32(pg.n) {
				t.Fatalf("round %d: page %d holds %d entries", round, i, pg.n)
			}
		}
		for i, e := range saved {
			if *before.at(uint32(i)) != e {
				t.Fatalf("round %d: the index forked before the change lost entry %d", round, i)
			}
		}
	}
	// One entry added and one removed copy at most the two pages they fall
	// in, and a split one more.
	shared := func(a, b *folderIndex) int {
		in := make(map[*folderPage]bool)
		for _, pg := range a.pages {
			in[pg] = true
		}
		n := 0
		for _, pg := range b.pages {
			if in[pg] {
				n++
			}
		}
		return n
	}
	before := x.fork()
	e := folderEntry{folder: 31, node: 7, hash: 1}
	x.apply([]folderEntry{model[len(model)/2]}, []folderEntry{e}, cmpE)
	if got, want := shared(&before, &x), len(before.pages)-2; got < want {
		t.Fatalf("one removal and one addition shared %d of %d pages, want at least %d", got, len(before.pages), want)
	}
}

// TestFolderIndexMovesUnsuffixedFirst checks that a merge keeps each hash's
// folder entries whose nodes show with no collision suffix first, as the
// full placement orders them (folderEntryCompare; finding
// tests/hostile/recovered-name-per-stat-unsuffixed-member), when a node
// starts or stops keeping its stored name without its own entry changing:
// file a (written at 5) keeps x.txt beside b's X.TXT (6); then c (1), whose
// node id lies between theirs, arrives and takes the plain name, so a's
// entry moves behind c's; then c's segment is removed and a takes the name
// back. After each merge, in each of the three ways of layout 3.5, the
// index and the node rows are the full placement's, and Stat of x.txt
// finds the node that keeps the name.
// Break it by: in incPlacer.write, leave out the moves of the entries whose
// node starts or stops showing with a suffix (moved).
// Rules: F-209.
func TestFolderIndexMovesUnsuffixedFirst(t *testing.T) {
	a, b, c := format.NodeID{0x4e, 0x10}, format.NodeID{0x4e, 0x30}, format.NodeID{0x4e, 0x20}
	steps := []struct {
		st   step
		keep format.NodeID
	}{
		{step{add: []Entry{in(filePut("uf-a", a, root, "x.txt", 5, inline("uf-a", 3)), 1, 0), in(filePut("uf-b", b, root, "X.TXT", 6, inline("uf-b", 3)), 1, 1)}}, a},
		{step{add: []Entry{in(filePut("uf-c", c, root, "x.txt", 1, inline("uf-c", 3)), 2, 0)}}, c},
		{step{remove: []wire.ObjectID{sid(2)}}, a},
	}
	for mode, name := range modeNames {
		u := newRunner(t, mode, 1)
		for i, st := range steps {
			u.merge(st.st)
			what := fmt.Sprintf("%s, step %d", name, i)
			wantPlacedAsFull(t, what, u.s)
			if v, ok := u.s.Stat("/x.txt"); !ok || v.ID != st.keep {
				t.Fatalf("%s: Stat(/x.txt) gave %x, %v; want %x", what, v.ID[:2], ok, st.keep[:2])
			}
		}
	}
}
