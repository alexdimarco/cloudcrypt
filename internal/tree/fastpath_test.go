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
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The fast path's checks (merger.fastOK; layout 3.1): each of the cases
// below needs one of them, and is merged one step at a time in the three
// ways of layout 3.5 and compared with the fresh merge of the same records
// (findings tests/fastpath-refused-guards-uncaught,
// tests/fastok-discard-target-check-untested and
// equivalence/nonversion-move-late-base of slice 2's review); and the
// bounds on what memory keeps of a node's pending names and waiting
// discards (storeNames; findings equivalence/pending-names-in-memory and
// hostile/fastpath-list-scans).

// stepsAgree merges steps in each of the three ways of layout 3.5 and fails
// the test unless every query about nodes answers as the fresh merge of the
// records does, under the last step's refused-version map and release set,
// and each merge's Changes lists the nodes whose rendering changed. It
// returns the fresh merge and the runners' last snapshots, one a way.
func stepsAgree(t *testing.T, steps []step, nodes []format.NodeID) (*Snapshot, []*Snapshot) {
	t.Helper()
	var want *Snapshot
	var got []*Snapshot
	for mode, name := range modeNames {
		u := newRunner(t, mode, 1)
		u.checkChanges = true
		for _, st := range steps {
			u.merge(st)
		}
		last := steps[len(steps)-1]
		want = fresh(t, u.m.entries, last.refused, last.release)
		if g, w := everything(t, u.s, u.all, nodes), everything(t, want, u.all, nodes); g != w {
			t.Errorf("%s: the merge answers otherwise than the fresh merge: %s", name, firstDiff(g, w))
		}
		got = append(got, u.s)
	}
	return want, got
}

// oneEach returns a step for each entry, each with refused as its
// refused-version map.
func oneEach(refused map[format.VersionID]Refused, entries ...Entry) []step {
	var steps []step
	for _, e := range entries {
		steps = append(steps, step{add: []Entry{e}, refused: refused})
	}
	return steps
}

// TestMergeNonVersionMoveLateBase checks that a move that is no version
// becomes one when a record arrives that the base list of a refused version
// of its node names (finding equivalence/nonversion-move-late-base). Node n
// has put p, written at 1; delete d of p, at 3; put e of p, at 4; and move
// m to moved.txt, at 6, whose base is the refused version r, which no
// record has and whose bases are d and y. Until y arrives, step 2's
// replacement gives m's chain only d, so m is no version; y, a put of d
// written at 5, arrives last and is the later of m's two candidates, so m
// becomes a version, takes y's content and wins at moved.txt. The second
// case is the shape an honest writer gives: r names the two heads it saw,
// d and y, an edit of e. Merged one record a call, the merge answers as
// the fresh merge does, Heads, Version and Present agreeing.
// Break it by: in merger.fastOK, leave out the check that a new id is one
// that a refused version's base list names (refusedNames).
func TestMergeNonVersionMoveLateBase(t *testing.T) {
	n := nid(0x61)
	refused := map[format.VersionID]Refused{vid("nv-r"): {Node: n, Base: baseIDs("nv-d", "nv-y")}}
	want, _ := stepsAgree(t, oneEach(refused,
		in(edit("nv-p", n, 1), 1, 0), in(del("nv-d", n, 3, "nv-p"), 2, 0), in(edit("nv-e", n, 4, "nv-p"), 3, 0),
		in(move("nv-m", n, root, "moved.txt", 6, "nv-r"), 4, 0), in(edit("nv-y", n, 5, "nv-d"), 5, 0),
	), []format.NodeID{n})
	wantHeads(t, want, n, "nv-e:conflict nv-m:winner")
	wantPath(t, want, n, "/moved.txt")

	honest := map[format.VersionID]Refused{vid("nv-r2"): {Node: n, Base: baseIDs("nv-d2", "nv-y2")}}
	want, _ = stepsAgree(t, oneEach(honest,
		in(edit("nv-p2", n, 1), 1, 0), in(del("nv-d2", n, 3, "nv-p2"), 2, 0),
		in(filePut("nv-e2", n, root, "f.txt", 4, inline("other", 10), "nv-p2"), 3, 0),
		in(move("nv-m2", n, root, "moved.txt", 6, "nv-r2"), 4, 0), in(edit("nv-y2", n, 5, "nv-e2"), 5, 0),
	), []format.NodeID{n})
	wantHeads(t, want, n, "nv-m2:winner")
}

// TestMergeRefusesMoveOfTwoBases checks that Merge refuses with ErrEntry a
// move whose base list holds two ids, which no decoded record can be (a
// move's base is exactly one id: F-172's table, F-230), keeping the
// snapshot as it was, and that the merges of the other records answer as
// their fresh merge does (finding
// merge/equivalence/move-of-two-bases-still-diverges). Node n gets put p
// (written at 1), delete d of p (3), put e of p (4), move m to moved.txt
// (6) whose base list is d and y, in ascending order so that the count is
// the only thing the record decoder refuses, and then y, a put of d
// written at 5, one record a call, in the three ways of layout 3.5. A
// Merge that accepted m made it no version, since its chain reached only
// d, and so kept no pending name for y; y then took the fast path, which
// showed e:conflict y:winner at f.txt where the fresh merge of the same
// records shows e:conflict m:winner at moved.txt.
// Break it by: in checkEntry, accept a move of any number of bases.
func TestMergeRefusesMoveOfTwoBases(t *testing.T) {
	n := nid(0x62)
	m := move("tb-m", n, root, "moved.txt", 6, "tb-d")
	m.Base = vids("tb-d", "tb-y")
	slices.SortFunc(m.Base, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	seq := []Entry{
		in(edit("tb-p", n, 1), 1, 0), in(del("tb-d", n, 3, "tb-p"), 2, 0), in(edit("tb-e", n, 4, "tb-p"), 3, 0),
		in(m, 4, 0), in(edit("tb-y", n, 5, "tb-d"), 5, 0),
	}
	nodes := []format.NodeID{n}
	for mode, name := range modeNames {
		u := newRunner(t, mode, 1)
		u.checkChanges = true
		for _, e := range seq {
			before := everything(t, u.s, seq, nodes)
			err := u.try(step{add: []Entry{e}})
			switch {
			case e.Version != m.Version && err != nil:
				t.Fatalf("%s: Merge of %s: %v", name, lbl(e.Version), err)
			case e.Version == m.Version && err == nil:
				t.Errorf("%s: Merge accepted a move of two bases", name)
			case e.Version == m.Version && !errors.Is(err, ErrEntry):
				t.Fatalf("%s: Merge of the move of two bases: %v, want ErrEntry", name, err)
			case err != nil && everything(t, u.s, seq, nodes) != before:
				t.Fatalf("%s: a refused Merge changed the snapshot", name)
			}
		}
		if g, w := everything(t, u.s, seq, nodes), everything(t, fresh(t, u.m.entries, nil, nil), seq, nodes); g != w {
			t.Errorf("%s: the merge answers otherwise than the fresh merge: %s", name, firstDiff(g, w))
		}
	}
	if err := NewBuilder(newMemStore()).Add([]Entry{m}); !errors.Is(err, ErrEntry) {
		t.Errorf("Builder.Add of the move of two bases: %v, want ErrEntry", err)
	}
}

// TestMergeFastPathRefusedArrivesLate checks the fast path's check that a
// new id is a refused version of its node (finding
// tests/fastpath-refused-guards-uncaught, its guard (a)): y, written at 20,
// names x, a refused version whose base b0 no record has; x's record then
// arrives too, from another segment. Step 2 replaces x by b0 only while x is
// not present; once it is, y counts it, so x is no head and y is the only
// one.
// Break it by: in merger.fastOK, leave out the check that a new id is a
// refused version of the node.
func TestMergeFastPathRefusedArrivesLate(t *testing.T) {
	n := nid(1)
	refused := map[format.VersionID]Refused{vid("x"): {Node: n, Base: vids("b0")}}
	want, _ := stepsAgree(t, oneEach(refused, in(edit("y", n, 20, "x"), 1, 0), in(edit("x", n, 10, "b0"), 2, 0)), []format.NodeID{n})
	wantHeads(t, want, n, "y:winner")
}

// TestMergeFastPathRefusedMapChanges checks the fast path's check that the
// node's refused versions changed in the call (finding
// tests/fastpath-refused-guards-uncaught, its guard (b)): b0 and y, whose
// base x no record has, are two heads; then a merge adds z, an edit of y,
// with a refused-version map that makes x a refused version whose base is
// b0, so step 2 replaces y's base x by b0, which ends b0. A fast path would
// keep b0 as a head beside z.
// Break it by: in merger.fastOK, leave out the check of m.refusedChanged.
func TestMergeFastPathRefusedMapChanges(t *testing.T) {
	n := nid(1)
	refused := map[format.VersionID]Refused{vid("x"): {Node: n, Base: vids("b0")}}
	want, _ := stepsAgree(t, []step{
		{add: []Entry{in(edit("b0", n, 5), 1, 0), in(edit("y", n, 10, "x"), 1, 1)}},
		{add: []Entry{in(edit("z", n, 20, "y"), 2, 0)}, refused: refused},
	}, []format.NodeID{n})
	wantHeads(t, want, n, "z:winner")
}

// TestMergeFastPathRefusedPresentBase checks the fast path's check of a
// base that names a refused version of the node that the Bloom filter may
// hold (finding tests/fastpath-refused-guards-uncaught, its guard (c)): x,
// refused but present, is not replaced, so z, a put of n naming x, counts x
// and takes x's placement-since, 2, not its own written time, 4. Node m's
// F.TXT, whose placement-since is 3, collides with n's f.txt (F-209), so
// m takes the suffix. A fast path that replaced x would give z its own
// written time and put the suffix on n.
// Break it by: in merger.fastOK, leave out the Bloom filter's check of a
// base that names a refused version of the node.
func TestMergeFastPathRefusedPresentBase(t *testing.T) {
	n, m := nid(1), nid(2)
	refused := map[format.VersionID]Refused{vid("x"): {Node: n}}
	want, _ := stepsAgree(t, []step{
		{add: []Entry{
			in(filePut("x", n, root, "f.txt", 2, inline("x", 3)), 1, 0), in(filePut("y", n, root, "f.txt", 3, inline("y", 3), "x"), 1, 1),
			in(filePut("m", m, root, "F.TXT", 3, inline("m", 3)), 1, 2),
		}, refused: refused},
		{add: []Entry{in(filePut("z", n, root, "f.txt", 4, inline("z", 3), "x"), 2, 0)}, refused: refused},
	}, []format.NodeID{n, m})
	wantPath(t, want, n, "/f.txt")
	wantPath(t, want, m, "/F (4e020000).TXT")
}

// namesOfNode renders the pending names and waiting discards that memory
// keeps of node n, each list sorted, and whether n is marked as keeping
// none.
func namesOfNode(s *Snapshot, n format.NodeID) string {
	r, ok := s.nodeRowOf(n)
	if !ok {
		return "no row"
	}
	render := func(list []namedID) []string {
		var out []string
		for _, e := range list {
			out = append(out, lbl(e.id)+" by "+lbl(e.by))
		}
		slices.Sort(out)
		return out
	}
	return fmt.Sprintf("pending %q waiting %q unlisted %v", render(s.small.pending[r]), render(s.small.waiting[r]), s.nodes.at(r).flags&nfUnlisted != 0)
}

// TestMergeFastPathKnowsDiscardTargets checks the fast path's check that a
// discard's target is a head, a new record or an id the Bloom filter
// certainly does not hold (finding tests/fastok-discard-target-check-untested):
// discard x of n targets p, a version of n that is present but no head. It
// applies to nothing, and no tree differs whichever path derives it; but a
// fast path, which sees only the heads, would keep p as a waiting discard's
// target, which the fresh merge does not keep. So the lists that memory
// keeps of n are the fresh merge's too.
// Break it by: in merger.fastOK, leave out the check of a discard's target.
func TestMergeFastPathKnowsDiscardTargets(t *testing.T) {
	n := nid(1)
	want, got := stepsAgree(t, []step{
		{add: []Entry{in(edit("p", n, 1), 1, 0), in(edit("q", n, 2, "p"), 1, 1)}},
		{add: []Entry{in(discard("x", n, 3, "p"), 2, 0)}},
	}, []format.NodeID{n})
	wantHeads(t, want, n, "q:winner")
	for i, s := range got {
		if g, w := namesOfNode(s, n), namesOfNode(want, n); g != w {
			t.Errorf("%s: memory keeps of n %s; the fresh merge %s", modeNames[i], g, w)
		}
	}
}

// fastPathNode returns a snapshot, spilled, in which node n has a folder
// put, first, and pending names and waiting discards that memory keeps,
// pending of them and waiting, whose ids no record has: a put of n naming
// first and pending absent ids, and waiting discards of absent targets.
func fastPathNode(t *testing.T, n format.NodeID, pending, waiting int) (*Snapshot, Entry) {
	t.Helper()
	first := in(folderPut("fp-first", n, root, "dir", 1), 1, 0)
	named := in(folderPut("fp-named", n, root, "dir", 2, "fp-first"), 1, 1)
	for i := range pending {
		named.Base = append(named.Base, vid(fmt.Sprint("fp-absent", i)))
	}
	named.Base = baseList(named.Base)
	add := []Entry{first, named}
	for i := range waiting {
		add = append(add, in(discard(fmt.Sprint("fp-discard", i), n, 3, fmt.Sprint("fp-target", i)), 1, 2+i))
	}
	s, _, err := Merge(Empty(newMemStore()), Input{Add: add})
	if err != nil {
		t.Fatal(err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	if got := namesOfNode(s, n); strings.Contains(got, "unlisted true") {
		t.Fatalf("the node keeps no names: %s", got)
	}
	return s, named
}

// TestFastPathReadsNamesOnce checks that the fast path reads a node's
// pending names and waiting discards once per merge, into one set, not
// once for each new id (finding hostile/fastpath-list-scans): a node with
// 40 pending names and 20 waiting discards takes k new versions in one
// merge, k from 100 to 400, by the fast path, and the check reads the 60
// entries once whatever k is, so its work grows with k alone.
// Break it by: in merger.fastOK, read the node's lists with t.namesOf(r)
// for each new id instead of once.
func TestFastPathReadsNamesOnce(t *testing.T) {
	const pending, waiting = 40, 20
	n := nid(0x70)
	s, named := fastPathNode(t, n, pending, waiting)
	for _, k := range []int{100, 200, 400} {
		var add []Entry
		for i := range k {
			add = append(add, in(folderPut(fmt.Sprint("fp-new", k, "-", i), n, root, "dir", int64(10+i), lbl(named.Version)), 2, i))
		}
		m := &merger{prev: s, s: s.fork(), removed: map[uint32]bool{}, affected: map[uint32]bool{}, derived: map[uint32]bool{}}
		entries, reads := namesReadDuring(func() {
			if err := m.run(&Input{Add: add}); err != nil {
				t.Fatal(err)
			}
		})
		if m.fast != 1 || m.slow != 0 {
			t.Fatalf("k=%d: %d nodes on the fast path, %d on the slow path; want the node on the fast path", k, m.fast, m.slow)
		}
		if entries != pending+waiting || reads != 1 {
			t.Errorf("k=%d: the fast path's check read %d entries of the node's lists in %d reads; want %d in one", k, entries, reads, pending+waiting)
		}
	}
}

// chainAnswers renders what s answers about node n, one long chain of
// entries: the tree (treeOf), and Version and Present of each entry
// (summary), without everything's Descends of every pair of versions.
func chainAnswers(t *testing.T, s *Snapshot, entries []Entry, n format.NodeID) string {
	t.Helper()
	return treeOf(t, s, []format.NodeID{n}) + summary(t, s, entries, []format.NodeID{n})
}

// TestMergeBoundsNames checks the bounds on the pending names and waiting
// discards that memory keeps (storeNames; finding
// equivalence/pending-names-in-memory), each case compared with the fresh
// merge: a node whose versions name more than maxNodeNames ids that no
// record has, 255 a version as a writer with the key may write, merged one
// version a call and spilled now and then, keeps none and is marked
// nfUnlisted, so its later merges take the slow path; a node whose names
// grow one a call keeps them up to maxNodeNames and none past it; and a
// removal that leaves one pending name on each of more nodes than maxNames
// keeps maxNames of them in all, the rest marked, and merging the removed
// records again resolves them. Merged again, a marked node takes the slow
// path and answers as the fresh merge does; and the count the snapshot
// keeps of its names (smallTables.names) is what its lists hold.
// Break it by: in Snapshot.storeNames, keep a live node's names whatever
// their count.
func TestMergeBoundsNames(t *testing.T) {
	count := func(t *testing.T, s *Snapshot) (names, unlisted int) {
		t.Helper()
		for r, list := range s.small.pending {
			names += len(list)
			if len(list)+len(s.small.waiting[r]) > maxNodeNames {
				t.Fatalf("node row %d keeps %d names", r, len(list)+len(s.small.waiting[r]))
			}
		}
		for _, list := range s.small.waiting {
			names += len(list)
		}
		if names != s.small.names || names > maxNames {
			t.Fatalf("the snapshot keeps %d names and counts %d; the bound is %d", names, s.small.names, maxNames)
		}
		for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
			if s.nodes.at(r).flags&nfUnlisted != 0 {
				unlisted++
			}
		}
		return names, unlisted
	}

	t.Run("255 absent ids a version", func(t *testing.T) {
		n := nid(0x71)
		s := Empty(newMemStore())
		var entries []Entry
		prev := ""
		for i := range 48 {
			v := fmt.Sprint("bn", i)
			e := in(filePut(v, n, root, "p.txt", int64(i), inline(v, 3)), byte(1+i/16), i%16)
			if prev != "" {
				e.Base = append(e.Base, vid(prev))
			}
			for j := range 255 {
				e.Base = append(e.Base, vid(fmt.Sprint("bn-absent", i, "-", j)))
			}
			e.Base = baseList(e.Base)
			entries = append(entries, e)
			var err error
			if s, _, err = Merge(s, Input{Add: []Entry{e}}); err != nil {
				t.Fatal(err)
			}
			if i%16 == 15 {
				if s, err = s.Spill(); err != nil {
					t.Fatal(err)
				}
			}
			if names, unlisted := count(t, s); names != 0 || unlisted != 1 {
				t.Fatalf("after version %d: %d names kept, %d nodes marked; want none kept and the node marked", i, names, unlisted)
			}
			prev = v
		}
		if g, w := chainAnswers(t, s, entries, n), chainAnswers(t, fresh(t, entries, nil, nil), entries, n); g != w {
			t.Fatalf("the merge answers otherwise than the fresh merge: %s", firstDiff(g, w))
		}
	})

	t.Run("one more name a call", func(t *testing.T) {
		n := nid(0x72)
		s := Empty(newMemStore())
		var entries []Entry
		prev := ""
		for i := range maxNodeNames + 2 {
			v := fmt.Sprint("bo", i)
			e := in(edit(v, n, int64(i)), 1, i)
			e.Base = baseIDs(fmt.Sprint("bo-absent", i))
			if prev != "" {
				e.Base = baseIDs(prev, fmt.Sprint("bo-absent", i))
			}
			entries = append(entries, e)
			var err error
			if s, _, err = Merge(s, Input{Add: []Entry{e}}); err != nil {
				t.Fatal(err)
			}
			names, unlisted := count(t, s)
			switch {
			case i < maxNodeNames && (names != i+1 || unlisted != 0):
				t.Fatalf("after version %d: %d names kept, %d nodes marked; want %d and none", i, names, unlisted, i+1)
			case i >= maxNodeNames && (names != 0 || unlisted != 1):
				t.Fatalf("after version %d: %d names kept, %d nodes marked; want none and the node", i, names, unlisted)
			}
			prev = v
		}
		// The names arrive: the node takes the slow path, has no pending
		// name left, and keeps its lists again.
		var late []Entry
		for i := range maxNodeNames + 2 {
			late = append(late, in(edit(fmt.Sprint("bo-absent", i), n, -1), 2, i))
		}
		s, _, err := Merge(s, Input{Add: late})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, late...)
		if names, unlisted := count(t, s); names != 0 || unlisted != 0 {
			t.Fatalf("after the names arrived: %d names kept, %d nodes marked; want none and none", names, unlisted)
		}
		if g, w := chainAnswers(t, s, entries, n), chainAnswers(t, fresh(t, entries, nil, nil), entries, n); g != w {
			t.Fatalf("the merge answers otherwise than the fresh merge: %s", firstDiff(g, w))
		}
	})

	t.Run("a removal past maxNames", func(t *testing.T) {
		const extra = 100
		k := maxNames + extra
		var puts, edits []Entry
		var nodes []format.NodeID
		for i := range k {
			n := format.NodeID{0x4e, 0x73, byte(i >> 8), byte(i)}
			nodes = append(nodes, n)
			p := fmt.Sprint("br-p", i)
			puts = append(puts, in(filePut(p, n, root, fmt.Sprint("r", i), 1, inline(p, 3)), 0x40, i))
			edits = append(edits, in(filePut(fmt.Sprint("br-e", i), n, root, fmt.Sprint("r", i), 2, inline(fmt.Sprint("br-e", i), 3), p), 0x41, i))
		}
		s, _, err := Merge(Empty(newMemStore()), Input{Add: puts})
		if err != nil {
			t.Fatal(err)
		}
		if s, _, err = Merge(s, Input{Add: edits}); err != nil {
			t.Fatal(err)
		}
		if s, err = s.Spill(); err != nil {
			t.Fatal(err)
		}
		if s, _, err = Merge(s, Input{Remove: []wire.ObjectID{sid(0x40)}}); err != nil {
			t.Fatal(err)
		}
		if names, unlisted := count(t, s); names != maxNames || unlisted != extra {
			t.Fatalf("after the removal: %d names kept, %d nodes marked; want %d and %d", names, unlisted, maxNames, extra)
		}
		// A later edit of a marked node takes the slow path, one of a node
		// that keeps its names the fast path.
		marked, kept := -1, -1
		for i, n := range nodes {
			r, _ := s.nodeRowOf(n)
			if s.nodes.at(r).flags&nfUnlisted != 0 {
				marked = i
			} else {
				kept = i
			}
		}
		var later []Entry
		for j, i := range []int{marked, kept} {
			v := fmt.Sprint("br-later", j)
			later = append(later, in(filePut(v, nodes[i], root, fmt.Sprint("r", i), 3, inline(v, 3), fmt.Sprint("br-e", i)), 0x42, j))
		}
		m := &merger{prev: s, s: s.fork(), removed: map[uint32]bool{}, affected: map[uint32]bool{}, derived: map[uint32]bool{}}
		if err := m.run(&Input{Add: later}); err != nil {
			t.Fatal(err)
		}
		if m.fast != 1 || m.slow != 1 {
			t.Errorf("a marked node and another: %d on the fast path and %d on the slow path; want one each", m.fast, m.slow)
		}
		s = m.s
		some := []format.NodeID{nodes[marked], nodes[kept], nodes[0], nodes[k-1]}
		of := func(entries ...[]Entry) []Entry {
			var out []Entry
			for _, e := range slices.Concat(entries...) {
				if slices.Contains(some, e.Node) {
					out = append(out, e)
				}
			}
			return out
		}
		all := slices.Concat(edits, later)
		if g, w := everything(t, s, of(all), some), everything(t, fresh(t, all, nil, nil), of(all), some); g != w {
			t.Fatalf("after the removal: %s", firstDiff(g, w))
		}
		// The removed records merged again resolve every name.
		if s, _, err = Merge(s, Input{Add: puts}); err != nil {
			t.Fatal(err)
		}
		if names, unlisted := count(t, s); names != 0 || unlisted != 0 {
			t.Fatalf("merged again: %d names kept, %d nodes marked; want none", names, unlisted)
		}
		all = slices.Concat(puts, edits, later)
		if g, w := everything(t, s, of(all), some), everything(t, fresh(t, all, nil, nil), of(all), some); g != w {
			t.Fatalf("merged again: %s", firstDiff(g, w))
		}
	})
}

// TestCacheDecodeRefusesNamesPastBounds checks that Decode refuses a cache
// whose pending names and waiting discards break the bounds that memory
// keeps (storeNames), which no merge writes: names of a node marked as
// keeping none, of a node that is not live (a deleted folder, which stays
// in memory), more than maxNodeNames of one node, more than maxNames in
// all, and the mark on a node that is not live.
// Break it by: in checker.small, leave out the check that a node may keep
// the lists it has (listed).
func TestCacheDecodeRefusesNamesPastBounds(t *testing.T) {
	var entries []Entry
	for i := range 140 {
		entries = append(entries, in(filePut(fmt.Sprint("cb", i), nid(byte(0x10+i)), root, fmt.Sprint("f", i), 1, inline(fmt.Sprint("cb", i), 3)), 1, i))
	}
	folder := nid(0xc0)
	entries = append(entries, in(folderPut("cb-folder", folder, root, "d", 1), 2, 0), in(del("cb-del", folder, 2, "cb-folder"), 2, 1))
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: entries})
	if err != nil {
		t.Fatal(err)
	}
	live, _ := s.nodeRowOf(nid(0x10))
	gone, _ := s.nodeRowOf(folder)
	if s.nodes.at(live).state() != StateLive || s.nodes.at(gone).state() != StateDeleted {
		t.Fatalf("the set lacks a live node and a deleted folder")
	}
	names := func(k int) []namedID {
		var out []namedID
		for i := range k {
			out = append(out, namedID{id: vid(fmt.Sprint("cb-absent", i)), by: vid("cb0")})
		}
		return out
	}
	encode := func(t *testing.T, c *Snapshot) []byte {
		t.Helper()
		var b bytes.Buffer
		if err := c.Encode(&b, CacheKey{StoreLen: st.size()}); err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return b.Bytes()
	}
	b := encode(t, s)
	if _, _, err := Decode(bytes.NewReader(b), int64(len(b)), st); err != nil {
		t.Fatalf("Decode of the cache as merged: %v", err)
	}
	cases := []struct {
		name string
		do   func(c *Snapshot)
	}{
		{"names of a node marked as keeping none", func(c *Snapshot) {
			c.small.pending[live] = names(1)
			c.nodes.mut(live).flags |= nfUnlisted
		}},
		{"names of a node that is not live", func(c *Snapshot) { c.small.waiting[gone] = names(1) }},
		{"more names of one node than it keeps", func(c *Snapshot) { c.small.pending[live] = names(maxNodeNames + 1) }},
		{"more names than the snapshot keeps", func(c *Snapshot) {
			for i := range 130 {
				r, _ := c.nodeRowOf(nid(byte(0x10 + i)))
				c.small.pending[r] = names(maxNodeNames)
			}
		}},
		{"the mark on a node that is not live", func(c *Snapshot) { c.nodes.mut(gone).flags |= nfUnlisted }},
	}
	for _, tc := range cases {
		c := corrupt(s)
		c.small.pending, c.small.waiting = maps.Clone(s.small.pending), maps.Clone(s.small.waiting)
		tc.do(c)
		b := encode(t, c)
		if got, _, err := Decode(bytes.NewReader(b), int64(len(b)), st); !errors.Is(err, ErrCache) || got != nil {
			t.Errorf("%s: Decode gave %v, %v; want ErrCache", tc.name, got != nil, err)
		}
	}
}
