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

// placementChecker checks, from beforePlacement, each merge's incremental
// placement run again on a fork of the merge's snapshot before it
// (TestPlaceIncrementalWritesWhatChanged).
type placementChecker struct {
	t *testing.T
	// what names the merge going on, for the messages.
	what string
	// placed is what the last merge's placement gave on a fork, copied by
	// value, since the fork shares with the merge's snapshot every page
	// the fork's placement did not copy, which the merge's own placement
	// then writes in place (note difftest-fork-shares-merge-pages of the
	// review of the orphans placement; decision J80); count the placements
	// checked and most the most rows one of them wrote.
	placed      *forkPlacement
	count, most int
}

// forkPlacement is what a placement gave on a fork, copied by value: every
// node row, the folder index's entries, recShown, Recovered's name, and
// the lists of waiting rows and of rows with two or more heads.
type forkPlacement struct {
	nodes        []nodeRow
	folders      []folderEntry
	recShown     bool
	recName      string
	waits, multi []uint32
}

// copyPlacement copies what s holds of its placement by value.
func copyPlacement(s *Snapshot) *forkPlacement {
	f := &forkPlacement{
		nodes:    make([]nodeRow, s.nodes.len()),
		folders:  make([]folderEntry, s.folders.len()),
		recShown: s.recShown, recName: s.recName,
		waits: slices.Clone(s.waits), multi: slices.Clone(s.multi),
	}
	for r := range f.nodes {
		f.nodes[r] = *s.nodes.at(uint32(r))
	}
	for i := range f.folders {
		f.folders[i] = *s.folders.at(uint32(i))
	}
	return f
}

// check runs the placement on a fork of s, which a merge made from prev by
// deriving the rows of derived again, and fails the test unless it returns,
// ascending and each once, exactly the node rows whose placement fields it
// changed, changes no other field, and gives what the full placement gives,
// with every waiting row's missing parent id the same with a memo as
// without (wantMemoAnswers). It is no test helper: Merge calls it, so
// its failures name its own lines, not merge.go's.
func (c *placementChecker) check(prev, s *Snapshot, derived map[uint32]bool) {
	t := c.t
	a := s.fork()
	written := a.placeIncremental(prev, derived)
	if a.nodes.len() != s.nodes.len() {
		t.Fatalf("%s: the placement made %d node rows of %d", c.what, a.nodes.len(), s.nodes.len())
	}
	var want []uint32
	for r := range s.nodes.len() {
		was, now := *s.nodes.at(r), *a.nodes.at(r)
		if was.id != now.id || was.head != now.head || was.winner != now.winner || was.nheads != now.nheads {
			t.Fatalf("%s: node row %d: the placement changed a field it does not own, %+v to %+v", c.what, r, was, now)
		}
		if was.flags != now.flags || was.rparent != now.rparent || was.suffix != now.suffix {
			want = append(want, r)
		}
	}
	if !slices.Equal(written, want) {
		t.Fatalf("%s: the placement says it wrote the rows %v; it changed the placement fields of %v", c.what, written, want)
	}
	wantPlacedAsFull(t, c.what+", placed on a fork", a)
	wantMemoAnswers(t, c.what, a)
	c.placed, c.count, c.most = copyPlacement(a), c.count+1, max(c.most, len(written))
}

// wantSamePlacement fails the test unless s, which a merge returned, holds
// what the placement on a fork of its snapshot before it gave, as check
// copied it: every node row, the folder index's entries, recShown,
// Recovered's name, and the lists of waiting rows and of rows with two or
// more heads.
func (c *placementChecker) wantSamePlacement(s *Snapshot) {
	t := c.t
	t.Helper()
	a := c.placed
	if a == nil || len(a.nodes) != int(s.nodes.len()) || len(a.folders) != int(s.folders.len()) {
		t.Fatalf("%s: the merge's snapshot is not the one its placement gave on a fork", c.what)
	}
	for r := range s.nodes.len() {
		if got, want := *s.nodes.at(r), a.nodes[r]; got != want {
			t.Fatalf("%s: node row %d: the merge gives %+v, its placement on a fork %+v", c.what, r, got, want)
		}
	}
	for i := range s.folders.len() {
		if got, want := *s.folders.at(i), a.folders[i]; got != want {
			t.Fatalf("%s: folder entry %d: the merge gives %+v, its placement on a fork %+v", c.what, i, got, want)
		}
	}
	if s.recShown != a.recShown || s.recName != a.recName || !slices.Equal(s.waits, a.waits) || !slices.Equal(s.multi, a.multi) {
		t.Fatalf("%s: recShown %v, Recovered's name %q, waits %v, multi %v; its placement on a fork gives %v, %q, %v, %v", c.what, s.recShown, s.recName, s.waits, s.multi, a.recShown, a.recName, a.waits, a.multi)
	}
	c.placed = nil
}

// wantMemoAnswers fails the test unless missingOf gives each waiting row of
// s the missing parent id a walk without a memo gives, with one memo for a
// pass over the rows in their order, and with another for a pass in the
// reverse order.
func wantMemoAnswers(t *testing.T, what string, s *Snapshot) {
	t.Helper()
	var up, down rootMemo
	for i, r := range s.waits {
		walked := s.missingOf(r, nil)
		if got := s.missingOf(r, &up); got != walked {
			t.Fatalf("%s: waiting row %d: missing parent %x with the memo of a pass in order, %x without", what, r, got[:3], walked[:3])
		}
		q := s.waits[len(s.waits)-1-i]
		if got, walked := s.missingOf(q, &down), s.missingOf(q, nil); got != walked {
			t.Fatalf("%s: waiting row %d: missing parent %x with the memo of a pass in the reverse order, %x without", what, q, got[:3], walked[:3])
		}
	}
}

// rootForest returns the records of a random forest of orphan roots: n
// nodes, each in a parent no record has, drawn from eight such parents,
// each a folder or, one in five, a file, named from a few names, two of
// which differ only in case, so that they collide where they show (F-209);
// below about a third of the folders a folder, half of them holding a file;
// for one root in ten a second put, of a folder whatever the root is,
// concurrent with its first, under one of the eight parents, a conflict
// copy that waits apart or beside it; and for one in twenty of the folders
// with a folder below them a delete, which keeps the folder for the one
// below (F-206). It also returns, each in a segment of its own, the puts
// that bring the eight parents into the root.
func rootForest(seed uint64, n int) (entries, parents []Entry) {
	r := rand.New(rand.NewPCG(seed, 0x46))
	ghost := func(j int) format.NodeID { return format.NodeID{0x47, byte(j)} }
	names := []string{"a", "A", "b", "c", "d"}
	name := func() string { return names[r.IntN(len(names))] }
	k := 0
	add := func(e Entry) {
		entries = append(entries, in(e, byte(1+k/400), k%400))
		k++
	}
	for i := range n {
		id, v := format.NodeID{0x52, byte(i >> 8), byte(i)}, fmt.Sprint("forest ", i)
		g := ghost(r.IntN(8))
		if r.IntN(5) == 0 {
			add(filePut(v, id, g, name(), 1, inline(v, 4)))
		} else {
			add(folderPut(v, id, g, name(), 1))
			if r.IntN(3) == 0 {
				sub := format.NodeID{0x53, byte(i >> 8), byte(i)}
				add(folderPut(fmt.Sprint("forest sub ", i), sub, id, name(), 1))
				if r.IntN(2) == 0 {
					label := fmt.Sprint("forest file ", i)
					add(filePut(label, format.NodeID{0x54, byte(i >> 8), byte(i)}, sub, name(), 1, inline(label, 4)))
				}
				if r.IntN(20) == 0 {
					add(del(fmt.Sprint("forest delete ", i), id, 2, v))
				}
			}
		}
		if r.IntN(10) == 0 {
			add(folderPut(fmt.Sprint("forest twin ", i), id, ghost(r.IntN(8)), name(), 1))
		}
	}
	for j := range 8 {
		parents = append(parents, in(folderPut(fmt.Sprint("forest parent ", j), ghost(j), root, fmt.Sprint("p", j), 3), byte(200+j), 0))
	}
	return entries, parents
}

// TestPlaceIncrementalWritesWhatChanged is the differential test of the
// changes of the main Claude session's decision J79 of 2026-12-26 to the
// incremental placement, on the orphans profile's findings D1 to D7 and
// E1, which change what the placement holds while it runs and not what it
// gives. At every merge of many random trees the placement runs again,
// from beforePlacement, on a fork of the merge's snapshot before it, and
// must return, ascending and each once, exactly the node rows whose
// placement fields (flags, rendered parent, suffix) it changed, which
// Changes compares as placed again; change no other field of a node row;
// give what the full placement gives (wantPlacedAsFull) and what the merge
// gives; and leave a snapshot in which missingOf gives each waiting row the
// missing parent id that a walk without a memo gives, with one memo for a
// pass over the rows in their order and another for the reverse order.
// Each merge's Changes must list exactly the nodes whose rendering
// changed. The trees: the property tests' record sets, the steps written
// from each node's heads and FuzzMerge's seeds, merged as
// TestPlaceIncrementalEqualsFull merges them; and forests of 2,000 orphan
// roots (rootForest) whose release state switches between its two modes
// and changes its set while the roots' parents arrive and leave (decision
// G1), then releases every root at once, as the orphans case's release
// merge does, and makes every root wait again; in the three ways of layout
// 3.5. Commit 5e12f67's placement, before those changes, passes it too,
// run through this hook with its map of rows written sorted [measured,
// 2026-12-26].
// Break it by: in incPlacer.write, leave out of the rows it returns those
// whose suffix alone changed; or, in spotPlace, give the results from
// spotFirst to 2*spotFirst-1 the places of those from 0 (two rows of a
// region then share a result); or, in Snapshot.missingOf, leave in the memo
// the orphan root's own id for the rows it walked, in place of their
// missing parent id.
func TestPlaceIncrementalWritesWhatChanged(t *testing.T) {
	c := &placementChecker{t: t}
	beforePlacement = c.check
	defer func() { beforePlacement = nil }()
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			c.t = t
			merge := func(u *runner, what string, in Input) {
				t.Helper()
				c.what = what
				prev := u.s
				s, ch, err := Merge(prev, in)
				if err != nil {
					t.Fatalf("%s: Merge: %v", what, err)
				}
				c.wantSamePlacement(s)
				wantChanges(t, prev, s, ch)
				switch {
				case mode == spillEach:
					s = u.spill(s)
				case mode == spillRandom:
					if u.r.IntN(3) == 0 {
						s = u.spill(s)
					}
					if u.r.IntN(4) == 0 {
						s = u.roundTrip(s)
					}
				}
				u.s = s
			}
			mergeStep := func(u *runner, what string, st step) {
				t.Helper()
				merge(u, what, Input{Add: st.add, Remove: st.remove, Refused: st.refused, Release: st.release})
			}
			for _, gen := range propertySets {
				for seed := range gen.seeds {
					entries, refused, release, _ := gen.make(seed)
					u := newRunner(t, mode, seed)
					steps := partition(u.r, entries, 6)
					withInputs(u.r, steps, refused, release)
					for i, st := range steps {
						mergeStep(u, fmt.Sprintf("%s %d, step %d", gen.name, seed, i), st)
					}
					var gone []wire.ObjectID
					for _, id := range segmentsOf(entries) {
						if u.r.IntN(3) == 0 {
							gone = append(gone, id)
						}
					}
					mergeStep(u, fmt.Sprintf("%s %d, removal", gen.name, seed), step{remove: gone, refused: refused, release: release})
					var again []Entry
					for _, e := range entries {
						if slices.Contains(gone, e.Home.Segment) && u.r.IntN(2) == 0 {
							again = append(again, e)
						}
					}
					mergeStep(u, fmt.Sprintf("%s %d, merged again", gen.name, seed), step{add: again, refused: refused, release: release})
				}
			}
			for seed := range uint64(12) {
				u := newRunner(t, mode, seed)
				// liveSteps merges as it writes the steps; its merges are
				// checked too.
				c.what = fmt.Sprintf("live steps %d, a merge that writes them", seed)
				for i, st := range liveSteps(t, seed) {
					mergeStep(u, fmt.Sprintf("live steps %d, step %d", seed, i), st)
				}
			}
			for k, data := range fuzzMergeSeeds() {
				fs := decodeFuzzMergeSet(data)
				u := newRunner(t, mode, uint64(k))
				for i, in := range fs.steps {
					mergeStep(u, fmt.Sprintf("fuzz seed %d, step %d", k, i), step{add: in.Add, remove: in.Remove, refused: in.Refused, release: in.Release})
				}
			}
			for seed := range uint64(3) {
				entries, parents := rootForest(seed, 2_000)
				u := newRunner(t, mode, seed)
				what := func(i int, s string) string { return fmt.Sprintf("forest %d, step %d: %s", seed, i, s) }
				last := len(entries) - 100
				merge(u, what(0, "the records but the last 100, every root waiting"), Input{Add: entries[:last], Release: map[Root]bool{}})
				merge(u, what(1, "the last 100 records"), Input{Add: entries[last:], Release: map[Root]bool{}})
				arrived := make([]bool, len(parents))
				allBut := false
				for i := 2; i < 20; i++ {
					roots := allRoots(u.s)
					held := map[Root]bool{strayRoot: true}
					for _, rt := range roots {
						if u.r.IntN(2) == 0 {
							held[rt] = true
						}
					}
					in := Input{Release: held, ReleaseAllBut: allBut}
					desc := "the set changed"
					if u.r.IntN(3) != 0 {
						allBut = !allBut
						in.ReleaseAllBut, desc = allBut, fmt.Sprintf("the mode switched to every orphan root but these %v", allBut)
					}
					switch j := u.r.IntN(len(parents)); {
					case u.r.IntN(3) != 0:
					case arrived[j]:
						in.Remove, desc = []wire.ObjectID{parents[j].Home.Segment}, desc+", a parent left"
						arrived[j] = false
					default:
						in.Add, desc = []Entry{parents[j]}, desc+", a parent arrived"
						arrived[j] = true
					}
					merge(u, what(i, desc), in)
				}
				// The orphans case's release merge, and back: every root
				// released at once, then every root waiting again.
				merge(u, what(20, "every root released, in the mode every orphan root but these"), Input{Release: map[Root]bool{}, ReleaseAllBut: true})
				merge(u, what(21, "every root waiting, in the mode only these"), Input{Release: map[Root]bool{}})
			}
		})
	}
	t.Logf("%d placements checked, the most rows one wrote %d", c.count, c.most)
	if c.count == 0 || c.most < 2*spotBlock {
		t.Errorf("%d placements checked, the most rows one wrote %d; want one that wrote at least %d, so that its region filled the growing blocks of results and then blocks of spotBlock", c.count, c.most, 2*spotBlock)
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
// Rules: F-209.
// Break it by: in incPlacer.write, leave out the moves of the entries whose
// node starts or stops showing with a suffix (moved).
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
