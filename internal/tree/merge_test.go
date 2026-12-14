// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The property tests of the incremental merge (M2 design 11.4; layout
// 3.5): for any record set, the result of any sequence of merges,
// removals, spills, encodes and decodes answers every query as the fresh
// merge of the same set does. Each runs three ways: rows never spilled, a
// spill after every merge, and random spills and round trips through the
// cache; and over two kinds of random set (propertySets): cacheSet, which
// fills every table the cache holds, and wideSet, which makes the cases
// the merge must keep independent of order often. None cites a rule: each
// compares with the Builder, whose own tests check the rules.

// propertySets are the record-set generators the property tests run over,
// each with the seeds the incremental and removal tests run, and those the
// cache round trip runs in each of the three ways.
var propertySets = []struct {
	name         string
	make         func(seed uint64) ([]Entry, map[format.VersionID]Refused, map[Root]bool, []format.NodeID)
	seeds, trips uint64
}{{"cache set", cacheSet, 16, 20}, {"wide set", wideSet, 10, 10}}

// TestMergeIncrementalEqualsFresh merges random record sets (every kind of
// record and placement, propertySets) in random steps, some delivering a
// record again, with the refused-version map and the release set changing
// between steps, and requires every query to answer as the fresh merge of
// the set does (answers); and each merge's Changes to list exactly the
// nodes whose rendering changed.
// Scenario: SC-09 (partial).
// Break it by: in merger.fastOK, leave out the check that a new id is a
// pending name of the node.
func TestMergeIncrementalEqualsFresh(t *testing.T) {
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			for _, gen := range propertySets {
				for seed := range gen.seeds {
					entries, refused, release, nodes := gen.make(seed)
					u := newRunner(t, mode, seed)
					u.checkChanges = true
					steps := partition(u.r, entries, 6)
					withInputs(u.r, steps, refused, release)
					for _, st := range steps {
						u.merge(st)
					}
					want := answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes)
					if got := answers(t, u.s, u.all, refused, nodes); got != want {
						t.Fatalf("%s %d: the incremental merge answers otherwise: %s", gen.name, seed, firstDiff(got, want))
					}
				}
			}
		})
	}
}

// TestMergeLargeSetsEachStep merges wide sets of about 1,500 random records
// (largeWideSet) in steps of 1 to 12 records with about 8% of them moved
// later, each step under the whole refused-version map and release set, in
// the three ways of layout 3.5; and after every step the tree (treeOf:
// each node's view, heads and their digest, the listing, conflicts and
// orphans) must be the fresh merge's, and each merge's Changes must list
// the nodes whose rendering changed. A later step can derive a node again
// and hide what an earlier one got wrong, so the tree is compared after
// every step; the other queries are compared on the smaller sets
// (propertySets), on which they take milliseconds, where on these they
// would take minutes. Each run also merges, at fixed steps, a fixed
// sequence of a node no generated record names (lateBaseSteps): the case
// of finding equivalence/nonversion-move-late-base, a move that is no
// version gaining, from a late arrival, a candidate that the base list of
// a refused version names. Whether the random records reach that case
// depends on the generator: they did at seed 1, step 235, until commit
// c9f1db7 appended records and shifted every step after them, and at this
// test's change they reach it at seed 24, never spilled, and at four other
// seeds of the first 32 in one way each [measured], but at neither seed
// here (finding merge/tests/large-sets-break-it-by-false-since-c9f1db7).
// So the same steps run again with fastOK's check of those ids switched
// off (skipRefusedNames), and in each way of each seed they must show
// otherwise than the fresh merge after some step: the test fails if its
// steps stop reaching the case.
// Break it by: in merger.fastOK, leave out the check that a new id is one
// that a refused version's base list names; the merge then shows otherwise
// than the fresh merge after the step that merges the fixed sequence's
// late put (seed 0, never spilled, step 174 of 261).
func TestMergeLargeSetsEachStep(t *testing.T) {
	t.Cleanup(func() { skipRefusedNames = false })
	for seed := range uint64(2) {
		entries, refused, release, nodes := largeWideSet(seed)
		late, lateRefused, lateNode := lateBaseSteps()
		refused = maps.Clone(refused)
		maps.Copy(refused, lateRefused)
		nodes = append(slices.Clone(nodes), lateNode)
		several := 0
		for _, rf := range refused {
			if len(rf.Base) >= 2 {
				several++
			}
		}
		if several == 0 {
			t.Fatalf("seed %d: no refused version has two or more bases", seed)
		}
		for mode, name := range modeNames {
			r := rand.New(rand.NewPCG(seed, uint64(mode)))
			steps := chop(r, lateOrder(r, entries, 80), 12)
			for i, at := range []int{0, len(steps) / 3, 2 * len(steps) / 3} {
				steps[at].add = append(steps[at].add, late[i]...)
			}
			u := newRunner(t, mode, seed)
			u.checkChanges = true
			// v merges the same steps with the check switched off, until
			// it first shows otherwise than the fresh merge.
			v := newRunner(t, mode, seed)
			reached := -1
			for i, st := range steps {
				st.refused, st.release = refused, release
				u.merge(st)
				want := treeOf(t, fresh(t, u.m.entries, refused, release), nodes)
				if got := treeOf(t, u.s, nodes); got != want {
					t.Fatalf("seed %d, %s: after step %d of %d, the merge shows otherwise than the fresh merge: %s", seed, name, i, len(steps), firstDiff(got, want))
				}
				if reached < 0 {
					skipRefusedNames = true
					v.merge(st)
					skipRefusedNames = false
					if treeOf(t, v.s, nodes) != want {
						reached = i
					}
				}
			}
			if reached < 0 {
				t.Errorf("seed %d, %s: the steps never reach the case that fastOK's check of the ids a refused version's base list names guards: with it switched off, every step shows as the fresh merge does", seed, name)
			}
			t.Logf("seed %d, %s: with the check switched off, the merge first shows otherwise after step %d of %d", seed, name, reached, len(steps))
		}
	}
}

// lateBaseSteps returns the fixed sequence TestMergeLargeSetsEachStep
// merges into each run, in three parts for three steps, its refused
// version and its node: node n's put p (written at 1), delete d of p (3)
// and put e of p (4); then move m (6), whose base is the refused version r
// of bases d and y, which no record has; then y, a put of d written at 5.
// Until y arrives m's chain reaches only d, so m is no version; y is the
// later of its candidates and makes it a version that wins (as in
// TestMergeNonVersionMoveLateBase).
func lateBaseSteps() ([3][]Entry, map[format.VersionID]Refused, format.NodeID) {
	n := nid(0x60)
	return [3][]Entry{
			{in(edit("lb-p", n, 1), 0x30, 0), in(del("lb-d", n, 3, "lb-p"), 0x31, 0), in(edit("lb-e", n, 4, "lb-p"), 0x32, 0)},
			{in(move("lb-m", n, root, "moved.txt", 6, "lb-r"), 0x33, 0)},
			{in(edit("lb-y", n, 5, "lb-d"), 0x34, 0)},
		}, map[format.VersionID]Refused{vid("lb-r"): {Node: n, Base: baseIDs("lb-d", "lb-y")}},
		n
}

// TestMergeRemovalEqualsFresh merges random record sets (propertySets),
// removes some of their segments, and requires every query to answer as
// the fresh merge of what is left does (answers); then merges part of a
// removed segment again, which holds only what came again (layout section
// 6), in a step that may also remove a segment, which applies first. Fixed
// sequences add a removed segment that holds only a discard of a winner,
// which stops applying (condition LR-1); a removed segment that holds only
// a discard whose target has not arrived, which leaves the node's waiting
// discards, so the target, arriving after the removal, is kept (LR-1); a
// version whose smallest holder leaves, which stays with the next as its
// Home; and a base naming another node's refused version, whose segment is
// then refused and removed (LR-6).
// Break it by: in chainRows.add, keep the rows whose segment left the
// set.
func TestMergeRemovalEqualsFresh(t *testing.T) {
	n, p := nid(1), nid(2)
	m, c := nid(3), nid(4)
	fixed := []struct {
		name    string
		entries []Entry
		remove  []wire.ObjectID
		refused map[format.VersionID]Refused
		after   []Entry // merged one at a time after the removal
		check   func(t *testing.T, s *Snapshot)
	}{
		{"a discard-only segment", []Entry{
			in(edit("p1", n, 20), 1, 0), in(edit("p2", n, 10), 2, 0), in(discard("x", n, 30, "p1"), 9, 0),
		}, []wire.ObjectID{sid(9)}, nil, nil, func(t *testing.T, s *Snapshot) {
			wantHeads(t, s, n, "p1:winner p2:conflict")
		}},
		{"a waiting discard's segment", []Entry{
			in(edit("p1", n, 20), 1, 0), in(discard("x", n, 30, "t"), 9, 0),
		}, []wire.ObjectID{sid(9)}, nil, []Entry{in(edit("t", n, 10), 2, 0)}, func(t *testing.T, s *Snapshot) {
			wantHeads(t, s, n, "p1:winner t:conflict")
		}},
		{"the smallest holder leaves", []Entry{
			in(edit("q", p, 10), 3, 4), in(edit("q", p, 10), 5, 1), in(edit("q2", p, 20, "q"), 6, 0),
		}, []wire.ObjectID{sid(3)}, nil, nil, func(t *testing.T, s *Snapshot) {
			if v := version(t, s, p, "q"); v.Home != home(5, 1) {
				t.Errorf("Home of q: %+v, want segment 5's copy", v.Home)
			}
		}},
		{"a refused base of another node", []Entry{
			in(edit("c", n, 10), 1, 0), in(edit("b", m, 20, "c"), 7, 0), in(edit("v", n, 30, "b"), 2, 0), in(edit("w", c, 5), 7, 1),
		}, []wire.ObjectID{sid(7)}, map[format.VersionID]Refused{vid("b"): {Node: m, Base: vids("c")}}, nil, func(t *testing.T, s *Snapshot) {
			wantHeads(t, s, n, "c:conflict v:winner")
			present(t, s, c, "w", false)
		}},
	}
	for _, tc := range fixed {
		for mode, name := range modeNames {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				u := newRunner(t, mode, 1)
				for _, e := range tc.entries {
					u.merge(step{add: []Entry{e}})
				}
				u.merge(step{remove: tc.remove, refused: tc.refused})
				for _, e := range tc.after {
					u.merge(step{add: []Entry{e}, refused: tc.refused})
				}
				want := fresh(t, u.m.entries, tc.refused, nil)
				tc.check(t, want)
				tc.check(t, u.s)
				nodes := []format.NodeID{n, p, m, c}
				if got, w := everything(t, u.s, u.all, nodes), everything(t, want, u.all, nodes); got != w {
					t.Fatalf("after the removal:\n%s\nwant:\n%s", got, w)
				}
			})
		}
	}

	for mode, name := range modeNames {
		t.Run("random, "+name, func(t *testing.T) {
			for _, gen := range propertySets {
				for seed := range gen.seeds {
					removeAndMergeAgain(t, gen.name, gen.make, mode, seed)
				}
			}
		})
	}
}

// removeAndMergeAgain is TestMergeRemovalEqualsFresh's random case for one
// set, which gen made from seed: it merges the set in steps, removes some
// of its segments, then merges part of them again in a step that may also
// remove a segment.
func removeAndMergeAgain(t *testing.T, name string, gen func(uint64) ([]Entry, map[format.VersionID]Refused, map[Root]bool, []format.NodeID), mode int, seed uint64) {
	t.Helper()
	entries, refused, release, nodes := gen(seed)
	u := newRunner(t, mode, seed)
	u.checkChanges = true
	steps := partition(u.r, entries, 8)
	withInputs(u.r, steps, refused, release)
	for _, st := range steps {
		u.merge(st)
	}
	segs := segmentsOf(entries)
	var gone []wire.ObjectID
	for _, id := range segs {
		if u.r.IntN(3) == 0 {
			gone = append(gone, id)
		}
	}
	u.merge(step{remove: append(gone, sid(200)), refused: refused, release: release})
	want := answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes)
	if got := answers(t, u.s, u.all, refused, nodes); got != want {
		t.Fatalf("%s %d, %d segments removed: the merge answers otherwise: %s", name, seed, len(gone), firstDiff(got, want))
	}
	var again []Entry
	for _, e := range entries {
		if slices.Contains(gone, e.Home.Segment) && u.r.IntN(2) == 0 {
			again = append(again, e)
		}
	}
	// One step may remove a segment as it adds records, which Merge
	// applies in that order.
	var also []wire.ObjectID
	if u.r.IntN(2) == 0 {
		also = append(also, segs[u.r.IntN(len(segs))])
	}
	u.merge(step{add: again, remove: also, refused: refused, release: release})
	want = answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes)
	if got := answers(t, u.s, u.all, refused, nodes); got != want {
		t.Fatalf("%s %d: merged again in part, with %x removed, the merge answers otherwise: %s", name, seed, also, firstDiff(got, want))
	}
}

// liveSteps makes steps the way devices write: each record names some of
// the heads its node has at that time, read from the snapshot the steps so
// far give, so most take the fast path; and now and then a stale base, a
// late arrival, a delete, a discard, a move, a folder placement or a
// removal. It merges them as it goes and returns them.
func liveSteps(t *testing.T, seed uint64) []step {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 17))
	nodes := []format.NodeID{nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)}
	folders := []format.NodeID{root, nid(5), nid(6)}
	s := Empty(newMemStore())
	var steps []step
	var held []Entry // records kept back, to arrive late
	count := 0
	for range 60 {
		var add []Entry
		for range 1 + r.IntN(3) {
			n := nodes[r.IntN(4)]
			if r.IntN(5) == 0 {
				n = nodes[4+r.IntN(2)]
			}
			heads, err := s.Heads(n)
			if err != nil {
				t.Fatal(err)
			}
			var bases []string
			for _, h := range heads {
				if r.IntN(3) != 0 {
					bases = append(bases, lbl(h.ID))
				}
			}
			if r.IntN(8) == 0 && count > 0 {
				bases = append(bases, fmt.Sprint("l", seed, "-", r.IntN(count)))
			}
			count++
			v := fmt.Sprint("l", seed, "-", count-1)
			w := int64(count)
			if r.IntN(6) == 0 {
				w -= 3
			}
			var e Entry
			switch k := r.IntN(10); {
			case n == nid(5) || n == nid(6):
				e = folderPut(v, n, folders[r.IntN(len(folders))], fmt.Sprint("F", r.IntN(2)), w, bases...)
				if k < 3 && len(bases) > 0 {
					e = move(v, n, folders[r.IntN(len(folders))], fmt.Sprint("G", r.IntN(2)), w, bases[0])
				}
			case k < 4:
				e = filePut(v, n, folders[r.IntN(len(folders))], fmt.Sprint("f", r.IntN(3)), w, inline(fmt.Sprint("c", r.IntN(4)), 10), bases...)
			case k < 6 && len(bases) > 0:
				e = move(v, n, folders[r.IntN(len(folders))], fmt.Sprint("m", r.IntN(3)), w, bases[r.IntN(len(bases))])
			case k < 7:
				if len(bases) == 0 {
					// A delete names one base at least (F-172's table).
					bases = []string{fmt.Sprint("l", seed, "-absent")}
				}
				e = del(v, n, w, bases...)
			case k < 9 && len(heads) > 0:
				e = discard(v, n, w, lbl(heads[r.IntN(len(heads))].ID))
			default:
				e = edit(v, n, w, bases...)
			}
			e = in(e, byte(1+r.IntN(6)), r.IntN(4))
			if r.IntN(10) == 0 {
				held = append(held, e)
				continue
			}
			add = append(add, e)
		}
		if len(held) > 0 && r.IntN(4) == 0 {
			add = append(add, held...)
			held = nil
		}
		st := step{add: add}
		if r.IntN(15) == 0 {
			st.remove = []wire.ObjectID{sid(byte(1 + r.IntN(6)))}
		}
		next, _, err := Merge(s, Input{Add: st.add, Remove: st.remove})
		if err != nil {
			t.Fatal(err)
		}
		s = next
		steps = append(steps, st)
	}
	steps = append(steps, step{add: held})
	return steps
}

// TestMergeFastPathAgreesWithSlowPath runs the same steps with every node
// sent down the slow path (the test-only switch forceSlow) and without,
// spilling after each merge so the slow path reads the Store, and requires
// every query to answer alike, and as the fresh merge of the set does; on
// steps written from each node's current heads, and on random record sets.
// The fast path reads nothing but, for a new head whose chunk list ties
// with a head's in memory on the chunk ids' first 8 bytes, that head's
// block (layout section 8, cut 1), so the run without the switch reads the
// Store at least a quarter fewer times, which shows it ran.
// Break it by: in deriveSeeded, leave out the seeds' placement-since, so
// the fast path derives a head's placement-since from the rows it has.
func TestMergeFastPathAgreesWithSlowPath(t *testing.T) {
	t.Cleanup(func() { forceSlow = false })
	run := func(t *testing.T, steps []step, slow bool) (*runner, int) {
		forceSlow = slow
		defer func() { forceSlow = false }()
		u := newRunner(t, spillEach, 1)
		for _, st := range steps {
			u.merge(st)
		}
		return u, u.st.reads
	}
	var fastReads, slowReads int
	for seed := range uint64(24) {
		var steps []step
		var nodes []format.NodeID
		var refused map[format.VersionID]Refused
		var release map[Root]bool
		if seed%2 == 0 {
			steps = liveSteps(t, seed)
			nodes = []format.NodeID{nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)}
		} else {
			var entries []Entry
			entries, refused, release, nodes = cacheSet(seed)
			r := rand.New(rand.NewPCG(seed, 5))
			steps = partition(r, entries, 4)
			withInputs(r, steps, refused, release)
		}
		fast, fr := run(t, steps, false)
		slow, sr := run(t, steps, true)
		fastReads, slowReads = fastReads+fr, slowReads+sr
		want := everything(t, fresh(t, fast.m.entries, refused, release), fast.all, nodes)
		if got := everything(t, fast.s, fast.all, nodes); got != want {
			t.Fatalf("seed %d: the fast path answers otherwise:\n%s\nwant:\n%s", seed, got, want)
		}
		if got := everything(t, slow.s, slow.all, nodes); got != want {
			t.Fatalf("seed %d: the slow path answers otherwise:\n%s\nwant:\n%s", seed, got, want)
		}
	}
	t.Logf("Store reads: %d with the fast path, %d with every node on the slow path", fastReads, slowReads)
	if fastReads*4 > slowReads*3 {
		t.Errorf("the fast path read the Store %d times, the slow path %d: the fast path seldom ran", fastReads, slowReads)
	}
}

// TestMergeCacheRoundTrip encodes a snapshot that merges made, with rows in
// its overlay and head and chunk rows the merges freed, decodes it, merges
// the rest, and requires every query to answer as the fresh merge of the
// whole set does (M2 design 6.2, 11.4), over both kinds of random set
// (propertySets), the three ways of layout 3.5; encoding the decoded
// snapshot gives the same bytes, and the decoded snapshot has no free
// rows.
// Break it by: in Snapshot.liveNumbers, number every row as it is, so the
// free rows go into the cache.
func TestMergeCacheRoundTrip(t *testing.T) {
	freed := 0
	for mode, name := range modeNames {
		for _, gen := range propertySets {
			for seed := range gen.trips {
				entries, refused, release, nodes := gen.make(seed)
				u := newRunner(t, mode, seed)
				steps := partition(u.r, entries, 5)
				withInputs(u.r, steps, refused, release)
				half := len(steps) / 2
				for _, st := range steps[:half] {
					u.merge(st)
				}
				if u.r.IntN(2) == 0 {
					u.s = u.spill(u.s)
					u.merge(step{add: steps[half].add, refused: steps[half].refused})
					half++
				}
				if len(u.s.small.freeHeads) > 0 || u.s.small.anyFreeChunks() {
					freed++
				}
				before := answers(t, u.s, u.all, refused, nodes)
				u.s = u.roundTrip(u.s)
				if got := answers(t, u.s, u.all, refused, nodes); got != before {
					t.Fatalf("%s, %s %d: the decoded snapshot answers otherwise: %s", name, gen.name, seed, firstDiff(got, before))
				}
				if len(u.s.small.freeHeads) != 0 || u.s.small.anyFreeChunks() {
					t.Fatalf("%s, %s %d: the decoded snapshot has free rows", name, gen.name, seed)
				}
				for _, st := range steps[half:] {
					u.merge(st)
				}
				want := answers(t, fresh(t, u.m.entries, refused, release), u.all, refused, nodes)
				if got := answers(t, u.s, u.all, refused, nodes); got != want {
					t.Fatalf("%s, %s %d: merging after the round trip answers otherwise: %s", name, gen.name, seed, firstDiff(got, want))
				}
			}
		}
	}
	if freed == 0 {
		t.Fatal("no snapshot encoded had free rows")
	}
}

// TestSpillChangesNothing spills after random merges and requires the
// spilled snapshot to answer every query as the one it came from does,
// with nothing left in its overlay and every node's newest block in the
// Store; merging on from either gives the fresh merge of the set (layout
// 3.3, 3.5). The spilled-from snapshot is not changed.
// Break it by: in Spill, give a node's new block no previous block instead
// of the node's newest block in the Store.
func TestSpillChangesNothing(t *testing.T) {
	for seed := range uint64(10) {
		entries, refused, release, nodes := cacheSet(seed)
		u := newRunner(t, spillNever, seed)
		steps := partition(u.r, entries, 5)
		withInputs(u.r, steps, refused, release)
		for i, st := range steps {
			u.merge(st)
			if i%2 == 1 && i != len(steps)-1 {
				continue
			}
			before := everything(t, u.s, u.all, nodes)
			size := u.st.size()
			sp := u.spill(u.s)
			if got := everything(t, sp, u.all, nodes); got != before {
				t.Fatalf("seed %d, step %d: the spilled snapshot answers otherwise:\n%s\nwant:\n%s", seed, i, got, before)
			}
			if got := everything(t, u.s, u.all, nodes); got != before {
				t.Fatalf("seed %d, step %d: Spill changed the snapshot it spilled", seed, i)
			}
			for r := range sp.hist.len() {
				if isOvTag(*sp.hist.at(r)) {
					t.Fatalf("seed %d: node row %d's newest block is still in the overlay", seed, r)
				}
			}
			if u.s.OverlayBytes() > 0 && u.st.size() == size {
				t.Fatalf("seed %d: Spill appended nothing", seed)
			}
			if u.r.IntN(2) == 0 {
				u.s = sp
			}
		}
		want := everything(t, fresh(t, u.m.entries, refused, release), u.all, nodes)
		if got := everything(t, u.s, u.all, nodes); got != want {
			t.Fatalf("seed %d: merging past spills answers otherwise:\n%s\nwant:\n%s", seed, got, want)
		}
	}
}
