// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The tests of M2 design 3.3 steps 7 to 9 (node states, placement, names)
// on small hand-built record sets, each built fresh by the Builder. Rule
// F-207 says doctor lists some records and the engine's clock releases
// orphan roots; neither is the tree's work, so its tests do not cite it.

// TestMergeKeptForChildren checks step 7 (F-206): a deleted folder that a
// walk up from a live node meets is kept for its children, at the latest
// present version, other than a delete, that its delete heads' counted
// bases name. A folder deleted on one device while another added a file in
// it comes back holding the file, under its old name, and a folder made
// since with that name takes a suffix (owner question 2 as recommended,
// condition M2R-49); a chain of deleted folders is kept; a deleted folder
// whose children are all deleted is not; two devices that moved a folder
// and then deleted it see it at the placement its chain gives, whatever
// order the deletes came in (layout condition LR-3); a walk also starts at
// each conflict head's representative, so a copy left in a folder that a
// winning move left behind keeps that folder (condition M2R-2); a walk
// stops at a file, and at a folder it already met, so two deleted folders
// whose kept placements hold each other are both kept (the cycle rule then
// places them); a kept folder with no version to place it from waits as an
// orphan root under its own id; and a node with no version is unknown and
// not shown, as is one whose versions name each other through their
// counted bases, so that it has no head: it has no line in the tree
// listing, and a child placed in it waits under it.
// Rules: F-206.
// Break it by: in placer.step7, start walks only at each live node's
// winner, not at its conflict heads' representatives.
func TestMergeKeptForChildren(t *testing.T) {
	T, g, T2 := nid(1), nid(2), nid(3)
	A, B, c := nid(4), nid(5), nid(6)
	D, e := nid(7), nid(8)
	f, g2 := nid(9), nid(10)
	W, n := nid(11), nid(12)
	X, Fi, c2 := nid(13), nid(14), nid(15)
	K, c3 := nid(17), nid(18)
	Y1, Y2, c4 := nid(19), nid(20), nid(21)
	L, c5 := nid(22), nid(23)
	entries := []Entry{
		folderPut("tp", T, root, "Taxes", 1),
		filePut("gp", g, T, "g.txt", 5, inline("g", 1)),
		del("td", T, 10, "tp"),
		folderPut("t2p", T2, root, "Taxes", 8),

		folderPut("ap", A, root, "A", 1),
		folderPut("bp", B, A, "B", 2),
		filePut("cp", c, B, "c.txt", 3, inline("c", 1)),
		del("ad", A, 10, "ap"),
		del("bd", B, 10, "bp"),

		folderPut("dp", D, root, "D", 1),
		filePut("ep", e, D, "e.txt", 2, inline("e", 1)),
		del("dd", D, 5, "dp"),
		del("ed", e, 5, "ep"),

		folderPut("fp", f, root, "P", 1),
		move("m1", f, root, "Q", 10, "fp"),
		move("m2", f, root, "R", 20, "fp"),
		del("d1", f, 30, "m1"),
		del("d2", f, 40, "m2"),
		filePut("g2p", g2, f, "g2.txt", 35, inline("g2", 1)),

		folderPut("wp", W, root, "W", 1),
		filePut("n0", n, W, "n.txt", 2, inline("n0", 1)),
		filePut("n1", n, W, "n.txt", 5, inline("n1", 1), "n0"),
		move("nm", n, root, "n.txt", 10, "n0"),
		del("wd", W, 20, "wp"),

		folderPut("xp", X, root, "X", 1),
		filePut("fip", Fi, X, "fi.txt", 2, inline("fi", 1)),
		del("fid", Fi, 3, "fip"),
		del("xd", X, 4, "xp"),
		filePut("c2p", c2, Fi, "c2.txt", 5, inline("c2", 1)),

		folderPut("kp", K, root, "K", 1),
		del("kd1", K, 2, "kp"),
		del("kd2", K, 3, "kd1"),
		filePut("c3p", c3, K, "c3.txt", 4, inline("c3", 1)),

		folderPut("y1p", Y1, root, "Y1", 1),
		folderPut("y2p", Y2, root, "Y2", 2),
		move("y1m", Y1, Y2, "Y1", 10, "y1p"),
		move("y2m", Y2, Y1, "Y2", 11, "y2p"),
		del("y1d", Y1, 20, "y1m"),
		del("y2d", Y2, 21, "y2m"),
		filePut("c4p", c4, Y1, "c4.txt", 25, inline("c4", 1)),

		// lp1's base is a refused version of L whose base is lp2, and
		// lp2's base is lp1: L has versions but no head.
		folderPut("lp1", L, root, "L", 1, "refused L"),
		folderPut("lp2", L, root, "L", 2, "lp1"),
		filePut("c5p", c5, L, "c5.txt", 3, inline("c5", 1)),
	}
	refused := map[format.VersionID]Refused{vid("refused L"): {Node: L, Base: vids("lp2")}}
	buildEach(t, refused, entries, func(t *testing.T, s *Snapshot) {
		wantState(t, s, Y1, StateKept)
		wantState(t, s, Y2, StateKept)
		wantPath(t, s, c4, "/Recovered/Y2/Y1/c4.txt")

		wantState(t, s, T, StateKept)
		wantPath(t, s, T, "/Taxes")
		wantPath(t, s, g, "/Taxes/g.txt")
		wantPath(t, s, T2, "/Taxes ("+hexN(T2, 8)+")")
		if v := node(t, s, T); v.Parent != root || v.Name != "Taxes" || v.Kind != format.NodeFolder {
			t.Errorf("kept folder T: parent %x, name %q, kind %d; want the root, Taxes, a folder", v.Parent[:2], v.Name, v.Kind)
		}

		wantState(t, s, A, StateKept)
		wantState(t, s, B, StateKept)
		wantPath(t, s, c, "/A/B/c.txt")

		wantState(t, s, D, StateDeleted)
		wantPath(t, s, D, "-")
		wantState(t, s, e, StateDeleted)

		wantState(t, s, f, StateKept)
		wantPath(t, s, f, "/R")
		wantPath(t, s, g2, "/R/g2.txt")

		wantState(t, s, W, StateKept)
		wantPath(t, s, W, "/W")
		wantPath(t, s, n, "/n.txt")
		cf := conflictOf(t, s, n)
		if len(cf.Copies) != 1 || cf.Copies[0].Representative != vid("n1") || !cf.Copies[0].Shown || cf.Copies[0].Folder != W || cf.Copies[0].InRecovered {
			t.Errorf("node n's copies: %+v; want n1, shown in W", cf.Copies)
		}

		wantState(t, s, X, StateDeleted)
		wantPath(t, s, X, "-")
		wantPath(t, s, c2, "/Recovered/c2.txt")

		wantState(t, s, K, StateKept)
		if v := node(t, s, K); !v.OrphanRoot {
			t.Errorf("kept folder K with no version to place it from: not an orphan root: %+v", v)
		}
		wantWaits(t, s, K, K)
		wantWaits(t, s, c3, K)

		if _, ok := s.Node(nid(99)); ok {
			t.Error("Node answers for a node with no version")
		}

		if v, ok := s.Node(L); ok {
			t.Errorf("Node answers for node L, which has no head: %+v", v)
		}
		if strings.Contains(canonical(t, s), "node "+hex.EncodeToString(L[:])) {
			t.Error("the tree listing has a line for node L, which has no head")
		}
		wantWaits(t, s, c5, L)
	})

	// Released, K shows under Recovered, named by its node id, holding c3.
	s := buildReleased(t, []Root{{Node: K, Missing: K}}, entries...)
	wantPath(t, s, K, "/Recovered/"+hexN(K, 32))
	wantPath(t, s, c3, "/Recovered/"+hexN(K, 32)+"/c3.txt")
	if v := node(t, s, K); v.Why != WhyReleased || !v.OrphanRoot || v.Waiting {
		t.Errorf("released K: why %d, orphan root %v, waiting %v; want released, an orphan root, not waiting", v.Why, v.OrphanRoot, v.Waiting)
	}
}

// TestMergeKeptFolderNameAndSince checks what F-209 gives a folder kept for
// its children with no version to place it from, which shows only once
// released, directly under Recovered: its node id in 32 lower-case hex
// characters as its stored name and 0 as its placement-since (finding
// rules/f209-draft6-clauses-untested). Beside it in Recovered is node z,
// placed by a file, stored as that name in capitals and written at 5, so
// the two names collide: K keeps its name, since 0 is less than 5, and z
// takes a suffix, fresh in every order.
// Rules: F-209.
// Break it by: in psinceOf, give a node with no version to place it from
// a placement-since of 1<<62 instead of 0, so K takes the suffix.
func TestMergeKeptFolderNameAndSince(t *testing.T) {
	K, c, pf, z := nid(17), nid(18), nid(19), nid(20)
	name := hexN(K, 32)
	entries := []Entry{
		folderPut("kp", K, root, "K", 1),
		del("kd1", K, 2, "kp"),
		del("kd2", K, 3, "kd1"),
		filePut("cp", c, K, "c.txt", 4, inline("c", 1)),
		filePut("pfp", pf, root, "p.txt", 1, inline("pf", 1)),
		filePut("zp", z, pf, strings.ToUpper(name), 5, inline("z", 1)),
	}
	if strings.ToUpper(name) == name {
		t.Fatalf("K's id %s has no letter, so its name in capitals is the same name", name)
	}
	buildEachReleased(t, []Root{{Node: K, Missing: K}}, entries, func(t *testing.T, s *Snapshot) {
		wantPath(t, s, K, "/Recovered/"+name)
		wantPath(t, s, c, "/Recovered/"+name+"/c.txt")
		wantPath(t, s, z, "/Recovered/"+strings.ToUpper(name)+" ("+hexN(z, 8)+")")
	})
}

// TestMergeParentCases checks step 8's parent cases (F-207 without its
// doctor clause and the engine's clock): a node placed by the zero id is
// in the root, by a folder in that folder; one placed by its own id, or by
// a file node, live or deleted, is under Recovered at once; one placed by
// a node with no version, or whose kind is not known yet (its winner is a
// move whose content waits), is an orphan root that waits, until the kind
// is known: a folder then takes it home and a file sends it to Recovered
// (M2-D69). Each conflict head is placed by the same cases from its own
// representative's parent id (condition M2R-2).
// Break it by: in parentCase, take a parent that names a file node as a
// folder.
func TestMergeParentCases(t *testing.T) {
	s1, Fi, c4, Df, c5 := nid(1), nid(2), nid(3), nid(4), nid(5)
	U, c6, c7, r1, L, c8 := nid(6), nid(7), nid(8), nid(9), nid(10), nid(11)
	L2, c9, q := nid(13), nid(14), nid(12)
	absent, absent2 := nid(99), nid(98)
	entries := []Entry{
		filePut("s1p", s1, s1, "self.txt", 1, inline("s1", 1)),
		filePut("fip", Fi, root, "f.txt", 1, inline("fi", 1)),
		filePut("c4p", c4, Fi, "c4.txt", 2, inline("c4", 1)),
		filePut("dfp", Df, root, "df.txt", 1, inline("df", 1)),
		del("dfd", Df, 2, "dfp"),
		filePut("c5p", c5, Df, "c5.txt", 3, inline("c5", 1)),
		move("um", U, root, "U", 5, "uabsent"),
		filePut("c6p", c6, U, "c6.txt", 6, inline("c6", 1)),
		filePut("c7p", c7, absent, "c7.txt", 1, inline("c7", 1)),
		filePut("r1p", r1, root, "root.txt", 1, inline("r1", 1)),
		folderPut("lp", L, root, "L", 1),
		filePut("c8p", c8, L, "c8.txt", 2, inline("c8", 1)),
		folderPut("l2p", L2, L2, "L2", 1),
		filePut("c9p", c9, L2, "c9.txt", 2, inline("c9", 1)),

		filePut("qw", q, root, "q.txt", 100, inline("qw", 1)),
		filePut("qself", q, q, "q.txt", 1, inline("q1", 1)),
		filePut("qfile", q, Fi, "q.txt", 2, inline("q2", 1)),
		filePut("qabsent", q, absent2, "q.txt", 3, inline("q3", 1)),
		filePut("qunknown", q, U, "q.txt", 4, inline("q4", 1)),
		filePut("qfolder", q, L, "q.txt", 5, inline("q5", 1)),
		filePut("qroot", q, root, "q.txt", 6, inline("q6", 1)),
	}
	recovered := func(t *testing.T, s *Snapshot, n format.NodeID, path string) {
		t.Helper()
		wantPath(t, s, n, path)
		if v := node(t, s, n); !v.InRecovered || v.Why != WhyParent {
			t.Errorf("node %x: in Recovered %v, why %d; want WhyParent", n[:2], v.InRecovered, v.Why)
		}
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		recovered(t, s, s1, "/Recovered/self.txt")
		recovered(t, s, c4, "/Recovered/c4.txt")
		recovered(t, s, c5, "/Recovered/c5.txt")
		recovered(t, s, L2, "/Recovered/L2")
		wantPath(t, s, c9, "/Recovered/L2/c9.txt")
		if v := node(t, s, U); v.Kind != 0 || !v.ContentWaiting || !v.Shown {
			t.Errorf("node U: kind %d, content waiting %v, shown %v; want a shown node of unknown kind", v.Kind, v.ContentWaiting, v.Shown)
		}
		wantWaits(t, s, c6, U)
		wantWaits(t, s, c7, absent)
		wantPath(t, s, r1, "/root.txt")
		wantPath(t, s, c8, "/L/c8.txt")
		for _, n := range []format.NodeID{c6, c7} {
			if v := node(t, s, n); !v.OrphanRoot {
				t.Errorf("node %x: not an orphan root", n[:2])
			}
		}

		cf := conflictOf(t, s, q)
		if cf.Winner != vid("qw") || len(cf.Copies) != 6 {
			t.Fatalf("node q: winner %s, %d copies; want qw and 6", lbl(cf.Winner), len(cf.Copies))
		}
		want := map[string]Copy{
			"qself":    {Shown: true, InRecovered: true, Why: WhyParent},
			"qfile":    {Shown: true, InRecovered: true, Why: WhyParent},
			"qabsent":  {OrphanRoot: true, Waiting: true, Missing: absent2},
			"qunknown": {OrphanRoot: true, Waiting: true, Missing: U},
			"qfolder":  {Shown: true, Folder: L},
			"qroot":    {Shown: true, Folder: root},
		}
		for _, cp := range cf.Copies {
			w, ok := want[lbl(cp.Representative)]
			w.Representative = cp.Representative
			if !ok || cp != w {
				t.Errorf("copy %s: %+v, want %+v", lbl(cp.Representative), cp, w)
			}
		}
	})

	// Once U's kind is known, a folder takes c6 home and a file sends it to
	// Recovered, with no new record (M2-D69).
	s := build(t, nil, append(slices.Clone(entries), folderPut("uabsent", U, root, "U", 1))...)
	wantPath(t, s, c6, "/U/c6.txt")
	s = build(t, nil, append(slices.Clone(entries), filePut("uabsent", U, root, "U", 1, inline("u", 1)))...)
	recovered(t, s, c6, "/Recovered/c6.txt")
}

// TestMergeOrphans checks orphan roots (F-207 without the engine's clock,
// which decides when the release set names one): an orphan root and
// everything under it wait for data and are not shown; Orphans lists each
// orphan root, a conflict copy's included, with its missing parent id;
// once the release set names the root's node it shows under Recovered
// with its subtree, and Orphans still lists it as released, so the
// engine's clock keeps it released; a copy in a folder that waits waits
// with it; and a late parent brings the root home with no record.
// Break it by: in placer.resolve, ignore the release set.
func TestMergeOrphans(t *testing.T) {
	O, c, q := nid(1), nid(2), nid(3)
	absent, absent2 := nid(99), nid(98)
	entries := []Entry{
		folderPut("op", O, absent, "O", 1),
		filePut("cp", c, O, "c.txt", 2, inline("c", 1)),
		filePut("qw", q, root, "q.txt", 10, inline("qw", 1)),
		filePut("qorphan", q, absent2, "q.txt", 1, inline("q1", 1)),
		filePut("qin", q, O, "q.txt", 2, inline("q2", 1)),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantWaits(t, s, O, absent)
		wantWaits(t, s, c, absent)
		if v := node(t, s, O); !v.OrphanRoot {
			t.Error("O is not an orphan root")
		}
		if v := node(t, s, c); v.OrphanRoot {
			t.Error("c, under an orphan root, is an orphan root itself")
		}
		want := []Orphan{
			{Node: O, Version: vid("op"), Missing: absent},
			{Node: q, Version: vid("qorphan"), Copy: true, Missing: absent2},
		}
		if got := s.Orphans(); !slices.Equal(got, want) {
			t.Errorf("Orphans:\n got %+v\nwant %+v", got, want)
		}
		for _, cp := range conflictOf(t, s, q).Copies {
			if lbl(cp.Representative) == "qin" && (cp.Shown || !cp.Waiting || cp.OrphanRoot || cp.Missing != absent) {
				t.Errorf("copy qin in O: %+v; want waiting with O for %x", cp, absent[:2])
			}
		}
		if _, ok := s.Node(absent); ok {
			t.Error("Node answers for the missing parent")
		}
	})

	s := buildReleased(t, []Root{{Node: O, Missing: absent}, {Node: q, Missing: absent2}, {Node: nid(50), Missing: absent}}, entries...)
	wantPath(t, s, O, "/Recovered/O")
	wantPath(t, s, c, "/Recovered/O/c.txt")
	if v := node(t, s, O); v.Why != WhyReleased || !v.OrphanRoot {
		t.Errorf("released O: why %d, orphan root %v", v.Why, v.OrphanRoot)
	}
	want := []Orphan{
		{Node: O, Version: vid("op"), Missing: absent, Released: true},
		{Node: q, Version: vid("qorphan"), Copy: true, Missing: absent2, Released: true},
	}
	if got := s.Orphans(); !slices.Equal(got, want) {
		t.Errorf("Orphans, released:\n got %+v\nwant %+v", got, want)
	}
	for _, cp := range conflictOf(t, s, q).Copies {
		switch lbl(cp.Representative) {
		case "qorphan":
			if !cp.Shown || !cp.InRecovered || cp.Why != WhyReleased {
				t.Errorf("released copy: %+v", cp)
			}
		case "qin":
			if !cp.Shown || cp.Folder != O {
				t.Errorf("copy in released O: %+v", cp)
			}
		}
	}

	// The parent arrives as a folder: O comes home, with no record.
	s = buildReleased(t, []Root{{Node: O, Missing: absent}}, append(slices.Clone(entries), folderPut("pp", absent, root, "P", 5))...)
	wantPath(t, s, O, "/P/O")
	wantPath(t, s, c, "/P/O/c.txt")
	if got := s.Orphans(); len(got) != 1 || got[0].Node != q {
		t.Errorf("Orphans once O's parent arrived: %+v; want q's copy only", got)
	}
}

// TestOrphanRootsAfterPages checks the bounded queries of orphan roots
// (F-207), which the engine's orphan clock reads so that its memory stays
// within its share of first-seen times (the M2 slice 4 plan's S4-10):
// OrphanRootsAfter gives each root once, by the name the release set gives
// it, a node's own and its conflict copies' (condition M2R-2), the winner
// and a copy that one parent id holds back being one root, in ascending
// order of node id and then of that parent id whatever the order rows were
// made in, at most n of them after a given root, with the count of every
// root; and IsOrphanRoot answers for one root by its node alone. O waits
// for a missing folder; q's copy waits for another, its winner shown in
// the root and its other copy waiting with O, under O, so neither of those
// is a root; w's winner and its copy both wait for a third. A released
// root is still a root, and a parent's arrival ends its root.
// Break it by: in Snapshot.rootsOf, keep a copy's root when the node's own
// root, or another copy's, is the same (every order counts 4 roots); or
// leave the conflict copies' roots out (q's is missing); or in
// OrphanRootsAfter count only the roots it returns (the count of a page of
// one is 1); or give a page the root it starts after (the pages of one give
// the first root again and again).
func TestOrphanRootsAfterPages(t *testing.T) {
	O, c, q, w := nid(1), nid(2), nid(3), nid(4)
	absent, absent2, absent3 := nid(99), nid(98), nid(97)
	entries := []Entry{
		folderPut("op", O, absent, "O", 1),
		filePut("cp", c, O, "c.txt", 2, inline("c", 1)),
		filePut("qw", q, root, "q.txt", 10, inline("qw", 1)),
		filePut("qorphan", q, absent2, "q.txt", 1, inline("q1", 1)),
		filePut("qin", q, O, "q.txt", 2, inline("q2", 1)),
		filePut("w1", w, absent3, "w.txt", 5, inline("w1", 1)),
		filePut("w2", w, absent3, "w.txt", 6, inline("w2", 1)),
	}
	want := []Root{{Node: O, Missing: absent}, {Node: q, Missing: absent2}, {Node: w, Missing: absent3}}
	check := func(t *testing.T, s *Snapshot, want []Root) {
		t.Helper()
		var listed []Root
		for _, o := range s.Orphans() {
			listed = append(listed, o.Root())
		}
		slices.SortFunc(listed, compareRoots)
		if listed = slices.Compact(listed); !slices.Equal(listed, want) {
			t.Fatalf("Orphans gives the roots %x; want %x", listed, want)
		}
		if got, total := s.OrphanRootsAfter(nil, 0); len(got) != 0 || total != len(want) {
			t.Errorf("OrphanRootsAfter(nil, 0) = %x, %d; want none and %d", got, total, len(want))
		}
		if got, total := s.OrphanRootsAfter(nil, len(want)+1); !slices.Equal(got, want) || total != len(want) {
			t.Errorf("OrphanRootsAfter(nil, %d) = %x, %d; want %x, %d", len(want)+1, got, total, want, len(want))
		}
		var paged []Root
		var after *Root
		for range len(want) + 1 {
			page, total := s.OrphanRootsAfter(after, 1)
			if total != len(want) || len(page) > 1 {
				t.Fatalf("OrphanRootsAfter(%x, 1) = %x, %d; want at most one root and %d", after, page, total, len(want))
			}
			if len(page) == 0 {
				break
			}
			paged = append(paged, page[0])
			after = &paged[len(paged)-1]
		}
		if !slices.Equal(paged, want) {
			t.Errorf("pages of one give %x; want %x", paged, want)
		}
		for _, rt := range want {
			if !s.IsOrphanRoot(rt) {
				t.Errorf("IsOrphanRoot(%x) = false; want true", rt)
			}
		}
		for _, rt := range []Root{{Node: c, Missing: absent}, {Node: q, Missing: absent}, {Node: q, Missing: root}, {Node: O, Missing: absent2}, {Node: nid(77), Missing: absent}} {
			if s.IsOrphanRoot(rt) {
				t.Errorf("IsOrphanRoot(%x) = true; want false", rt)
			}
		}
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) { check(t, s, want) })
	t.Run("released", func(t *testing.T) {
		check(t, buildReleased(t, want[:2], entries...), want)
	})
	t.Run("O's parent arrived", func(t *testing.T) {
		check(t, buildReleased(t, want[:1], append(slices.Clone(entries), folderPut("pp", absent, root, "P", 5))...), want[1:])
	})
}

// TestMergeReleasesEachRoot checks that the release set names orphan
// roots, not nodes (finding rules/f207-release-keyed-by-node): each
// conflict head is an orphan root of its own (condition M2R-2), which the
// engine's clock releases at least an hour after it first saw that root
// (M2 design 5.3.1), so one root's release must not show another root of
// its node. At hour 0 the device has p0, file f in the root, and p1, an
// edit of p0 under X, which no record has: f waits under X. At 0:59 p2, a
// later edit of p0 under Y, arrives: f's winner p2 waits under Y, and p1
// is a conflict copy waiting under X. At hour 1 the root first seen at
// hour 0, (f, X), is due: the copy shows under Recovered and the winner
// still waits under Y, as Orphans, Node, Conflicts and the tree listing
// say, and as the fresh merge of the same set says. Releasing (f, Y) as
// well shows both; releasing (f, Y) alone sends the copy back to wait and
// shows the winner. A root stays released while a new version keeps it
// waiting for the same parent: p3, an edit of p2 under Y, shows under
// Recovered at once.
// Break it by: in Snapshot.releases, report a root released when the
// release set names any root of its node.
func TestMergeReleasesEachRoot(t *testing.T) {
	f, X, Y := nid(1), nid(0x58), nid(0x59)
	p0 := in(filePut("p0", f, root, "f.txt", 0, inline("c0", 10)), 1, 0)
	p1 := in(filePut("p1", f, X, "f.txt", 10, inline("c1", 10), "p0"), 2, 0)
	p2 := in(filePut("p2", f, Y, "f.txt", 20, inline("c2", 10), "p0"), 3, 0)
	p3 := in(filePut("p3", f, Y, "f.txt", 30, inline("c3", 10), "p2"), 4, 0)
	rootX, rootY := Root{Node: f, Missing: X}, Root{Node: f, Missing: Y}

	var s *Snapshot
	merged := []Entry{}
	step := func(what string, add []Entry, release ...Root) {
		t.Helper()
		rel := make(map[Root]bool)
		for _, rt := range release {
			rel[rt] = true
		}
		next, _, err := Merge(cmp.Or(s, Empty(newMemStore())), Input{Add: add, Release: rel})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		s, merged = next, append(merged, add...)
		if got, want := canonical(t, s), canonical(t, fresh(t, merged, nil, rel)); got != want {
			t.Fatalf("%s: the merge's tree listing differs from the fresh merge's:\n%s\nwant:\n%s", what, got, want)
		}
	}
	// wantRoots fails the test unless Orphans gives the copy p1 under X
	// and the winner p2, or later p3, under Y, released as given.
	wantRoots := func(what string, winner string, copyReleased, winnerReleased bool) {
		t.Helper()
		want := []Orphan{
			{Node: f, Version: vid("p1"), Copy: true, Missing: X, Released: copyReleased},
			{Node: f, Version: vid(winner), Missing: Y, Released: winnerReleased},
		}
		slices.SortFunc(want, func(a, b Orphan) int { return slices.Compare(a.Version[:], b.Version[:]) })
		if got := s.Orphans(); !slices.Equal(got, want) {
			t.Errorf("%s: Orphans:\n got %+v\nwant %+v", what, got, want)
		}
		if got := s.Orphans(); len(got) == 2 && (got[0].Root() != (Root{Node: f, Missing: got[0].Missing}) || got[0].Root() == got[1].Root()) {
			t.Errorf("%s: the two orphan roots' names in the release set: %+v and %+v", what, got[0].Root(), got[1].Root())
		}
	}
	// wantCopy fails the test unless p1's copy shows under Recovered, or
	// waits under X.
	wantCopy := func(what string, shown bool) {
		t.Helper()
		cf := conflictOf(t, s, f)
		if len(cf.Copies) != 1 {
			t.Fatalf("%s: copies %+v, want p1's", what, cf.Copies)
		}
		c := cf.Copies[0]
		if shown && (!c.Shown || !c.InRecovered || c.Why != WhyReleased || c.Waiting) ||
			!shown && (c.Shown || !c.Waiting || c.Missing != X) {
			t.Errorf("%s: copy p1 %+v; want shown under Recovered %v, else waiting under X", what, c, shown)
		}
	}

	step("hour 0", []Entry{p0, p1})
	wantWaits(t, s, f, X)
	step("hour 0:59", []Entry{p2})
	wantWaits(t, s, f, Y)
	wantCopy("hour 0:59", false)
	wantRoots("hour 0:59", "p2", false, false)

	step("hour 1, (f, X) due", nil, rootX)
	wantWaits(t, s, f, Y)
	wantCopy("hour 1", true)
	wantRoots("hour 1", "p2", true, false)
	if v := node(t, s, f); v.Shown || v.Why != WhyNone {
		t.Errorf("hour 1: f's winner %+v; want waiting under Y, since only the copy's root is released", v)
	}

	step("hour 1:59, both due", nil, rootX, rootY)
	wantPath(t, s, f, "/Recovered/f.txt")
	wantCopy("hour 1:59", true)
	wantRoots("hour 1:59", "p2", true, true)

	step("(f, Y) alone", nil, rootY)
	wantPath(t, s, f, "/Recovered/f.txt")
	wantCopy("(f, Y) alone", false)
	wantRoots("(f, Y) alone", "p2", false, true)

	step("p3 under Y", []Entry{p3}, rootY)
	wantPath(t, s, f, "/Recovered/f.txt")
	if v := node(t, s, f); v.Winner.Representative != vid("p3") || v.Why != WhyReleased {
		t.Errorf("p3 under Y: f %+v; want p3 the winner, shown as released", v)
	}
	wantRoots("p3 under Y", "p3", false, true)
}

// TestMergeCycles checks the cycle rule (F-208): in each cycle of folder
// edges, the edge given by the latest version is not used, and that folder
// shows under Recovered with everything under it, at once: two folders
// moved into each other, three on equal written times (the larger version
// id is the later), and two deleted folders kept for a child whose kept
// placements form a cycle. A conflict copy in a folder of the cycle goes
// with it, and a later move that ends the cycle brings the folder home
// with no record. On random folder graphs the folders that go to
// Recovered are exactly those a greedy pass skips, adding edges in
// ascending order and skipping any that would close a cycle.
// Scenario: SC-23 (partial).
// Rules: F-208.
// Break it by: in placer.cycles, cut the earliest edge of each cycle
// instead of the latest.
func TestMergeCycles(t *testing.T) {
	A, B, c := nid(1), nid(2), nid(3)
	X, Y, Z := nid(4), nid(5), nid(6)
	Y1, Y2, c2, q := nid(7), nid(8), nid(9), nid(10)
	withID := func(e Entry, first byte) Entry {
		e.Version = rawVid(lbl(e.Version), first)
		return e
	}
	entries := []Entry{
		folderPut("ap", A, root, "A", 1),
		folderPut("bp", B, root, "B", 2),
		move("am", A, B, "A", 10, "ap"),
		move("bm", B, A, "B", 20, "bp"),
		filePut("cp", c, A, "c.txt", 3, inline("c", 1)),

		folderPut("xp", X, root, "X", 1),
		folderPut("yp", Y, root, "Y", 1),
		folderPut("zp", Z, root, "Z", 1),
		withID(move("xm", X, Y, "X", 50, "xp"), 0x10),
		withID(move("ym", Y, Z, "Y", 50, "yp"), 0xf0),
		withID(move("zm", Z, X, "Z", 50, "zp"), 0x20),

		folderPut("y1p", Y1, root, "Y1", 1),
		folderPut("y2p", Y2, root, "Y2", 2),
		move("y1m", Y1, Y2, "Y1", 10, "y1p"),
		move("y2m", Y2, Y1, "Y2", 11, "y2p"),
		del("y1d", Y1, 20, "y1m"),
		del("y2d", Y2, 21, "y2m"),
		filePut("c2p", c2, Y1, "c2.txt", 25, inline("c2", 1)),

		filePut("qw", q, root, "q.txt", 100, inline("qw", 1)),
		filePut("qa", q, A, "q.txt", 1, inline("qa", 1)),
	}
	cycle := func(t *testing.T, s *Snapshot, n format.NodeID, path string) {
		t.Helper()
		wantPath(t, s, n, path)
		if v := node(t, s, n); v.Why != WhyCycle {
			t.Errorf("node %x: why %d, want WhyCycle", n[:2], v.Why)
		}
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		cycle(t, s, B, "/Recovered/B")
		wantPath(t, s, A, "/Recovered/B/A")
		wantPath(t, s, c, "/Recovered/B/A/c.txt")

		cycle(t, s, Y, "/Recovered/Y")
		wantPath(t, s, X, "/Recovered/Y/X")
		wantPath(t, s, Z, "/Recovered/Y/X/Z")

		wantState(t, s, Y1, StateKept)
		wantState(t, s, Y2, StateKept)
		cycle(t, s, Y2, "/Recovered/Y2")
		wantPath(t, s, c2, "/Recovered/Y2/Y1/c2.txt")

		cp := conflictOf(t, s, q).Copies
		if len(cp) != 1 || !cp[0].Shown || cp[0].Folder != A {
			t.Errorf("q's copy in A: %+v; want shown in A", cp)
		}
	})

	// A later move of B to the root ends the cycle.
	s := build(t, nil, append(slices.Clone(entries), move("bm2", B, root, "B", 30, "bm"))...)
	wantPath(t, s, B, "/B")
	wantPath(t, s, c, "/B/A/c.txt")
	if v := node(t, s, B); v.Why != WhyNone || v.InRecovered {
		t.Errorf("B after the cycle ended: why %d, in Recovered %v", v.Why, v.InRecovered)
	}

	// Random folder graphs, each folder put in the root and moved into
	// another folder, against the greedy pass.
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 11))
		count := 2 + r.IntN(6)
		type edge struct {
			node, parent int
			written      int64
			id           format.VersionID
		}
		var es []edge
		var set []Entry
		for i := range count {
			p := r.IntN(count - 1)
			if p >= i {
				p++
			}
			name := fmt.Sprint("F", i)
			mv := move(fmt.Sprint("mv", seed, "-", i), nid(byte(100+i)), nid(byte(100+p)), name, int64(r.IntN(4)), fmt.Sprint("put", seed, "-", i))
			set = append(set, folderPut(fmt.Sprint("put", seed, "-", i), nid(byte(100+i)), root, name, -1), mv)
			es = append(es, edge{node: i, parent: p, written: mv.Written, id: mv.Version})
		}
		slices.SortFunc(es, func(a, b edge) int {
			return cmp.Or(cmp.Compare(a.written, b.written), slices.Compare(a.id[:], b.id[:]))
		})
		up := make(map[int]int)
		want := make(map[int]bool)
		for _, e := range es {
			top := e.parent
			for {
				next, ok := up[top]
				if !ok {
					break
				}
				top = next
			}
			if top == e.node {
				want[e.node] = true
				continue
			}
			up[e.node] = e.parent
		}
		s := build(t, nil, set...)
		for i := range count {
			v := node(t, s, nid(byte(100+i)))
			if got := v.Why == WhyCycle; got != want[i] {
				t.Fatalf("seed %d: folder %d under Recovered for a cycle: %v, want %v", seed, i, got, want[i])
			}
		}
	}
}

// TestMergeNames checks step 9's names in one folder (F-209): children
// whose stored names have equal collision keys (letter case, NFC and NFD,
// the Kelvin sign; the sharp s matches U+1E9E and not "ss") form a group,
// ordered by placement-since, then node id. A version's placement-since
// is its written time unless a counted base has the same parent and name,
// so the node that held a name first keeps it after later edits, and
// another node's rename does not take it. The first member keeps its
// stored name, as stored; each other member, in ascending order of
// (placement-since, node id) across the folder, gets " (" + 8 hex + ")"
// before its extension (the last "." unless it is the first or last byte)
// or at the end; 16 and then 32 hex characters when the name collides
// with a stored name shown or a name given before, and 32 stays even if it
// collides. The same holds in a folder and in Recovered. It leaves out the
// collision key's own definition, which names.CollisionKey computes and
// the independent decoder will check from the rule's words.
// Break it by: in Snapshot.since, order by node id alone, ignoring
// placement-since.
func TestMergeNames(t *testing.T) {
	type want struct {
		n    format.NodeID
		path string
	}
	var entries []Entry
	var wants []want
	put := func(v string, n, p format.NodeID, name string, w int64, path string, bases ...string) {
		entries = append(entries, filePut(v, n, p, name, w, inline(v, 1), bases...))
		if path != "" {
			wants = append(wants, want{n, path})
		}
	}
	suffixed := func(stem string, n format.NodeID, digits int, ext string) string {
		return stem + " (" + hexN(n, digits) + ")" + ext
	}

	put("n1", nid(1), root, "Readme.TXT", 1, "/Readme.TXT")
	put("n2", nid(2), root, "README.txt", 2, "/"+suffixed("README", nid(2), 8, ".txt"))
	put("n3", nid(3), root, "é.txt", 1, "/é.txt")
	put("n4", nid(4), root, "é.txt", 2, "/"+suffixed("é", nid(4), 8, ".txt"))
	put("n5", nid(5), root, "K", 3, "/"+suffixed("K", nid(5), 8, ""))
	put("n6", nid(6), root, "k", 3, "/"+suffixed("k", nid(6), 8, ""))
	put("n7", nid(7), root, "K", 2, "/K")
	put("n8", nid(8), root, "ß.txt", 1, "/ß.txt")
	put("n9", nid(9), root, "ss.txt", 1, "/ss.txt")
	put("n10", nid(10), root, "ẞ.txt", 2, "/"+suffixed("ẞ", nid(10), 8, ".txt"))

	put("a1", nid(11), root, "plan.txt", 1, "")
	put("a2", nid(11), root, "plan.txt", 50, "/plan.txt", "a1")
	put("b1", nid(12), root, "x.txt", 2, "")
	entries = append(entries, move("b2", nid(12), root, "Plan.TXT", 3, "b1"))
	wants = append(wants, want{nid(12), "/" + suffixed("Plan", nid(12), 8, ".TXT")})

	put("d1", nid(14), root, ".bashrc", 1, "/.bashrc")
	put("d2", nid(15), root, ".BASHRC", 2, "/"+suffixed(".BASHRC", nid(15), 8, ""))
	put("e1", nid(16), root, "file.", 1, "/file.")
	put("e2", nid(17), root, "FILE.", 2, "/"+suffixed("FILE.", nid(17), 8, ""))
	put("f1", nid(18), root, "a.b.c", 1, "/a.b.c")
	put("f2", nid(19), root, "A.B.C", 2, "/"+suffixed("A.B", nid(19), 8, ".C"))
	put("g1", nid(20), root, "notes", 1, "/notes")
	put("g2", nid(21), root, "NOTES", 2, "/"+suffixed("NOTES", nid(21), 8, ""))

	P, Q, R := nid(0x41), nid(0x42), nid(0x43)
	put("P", P, root, "q.txt", 1, "/q.txt")
	put("Q", Q, root, "q.txt", 2, "/"+suffixed("q", Q, 16, ".txt"))
	put("R", R, root, "Q ("+hexN(Q, 8)+").TXT", 3, "/Q ("+hexN(Q, 8)+").TXT")
	T1 := nid(0x45)
	put("T1", T1, root, "q.txt", 4, "/"+suffixed("q", T1, 32, ".txt"))
	put("U1", nid(0x46), root, suffixed("q", T1, 8, ".txt"), 5, "/"+suffixed("q", T1, 8, ".txt"))
	put("U2", nid(0x47), root, suffixed("q", T1, 16, ".txt"), 5, "/"+suffixed("q", T1, 16, ".txt"))
	V1 := nid(0x48)
	put("V1", V1, root, "q.txt", 6, "/"+suffixed("q", V1, 32, ".txt"))
	put("W1", nid(0x49), root, suffixed("q", V1, 8, ".txt"), 7, "/"+suffixed("q", V1, 8, ".txt"))
	put("W2", nid(0x4a), root, suffixed("q", V1, 16, ".txt"), 7, "/"+suffixed("q", V1, 16, ".txt"))
	put("W3", nid(0x4b), root, suffixed("q", V1, 32, ".txt"), 7, "/"+suffixed("q", V1, 32, ".txt"))

	Z1, Z2 := format.NodeID{0x4e, 0x51, 0, 0, 1}, format.NodeID{0x4e, 0x51, 0, 0, 2}
	put("Z0", nid(0x50), root, "z.txt", 1, "/z.txt")
	put("Z1", Z1, root, "z.txt", 2, "/"+suffixed("z", Z1, 8, ".txt"))
	put("Z2", Z2, root, "z.txt", 3, "/"+suffixed("z", Z2, 16, ".txt"))

	Fo := nid(0x60)
	entries = append(entries, folderPut("Fo", Fo, root, "Fo", 1))
	put("h1", nid(0x61), Fo, "h", 1, "/Fo/h")
	put("h2", nid(0x62), Fo, "H", 2, "/Fo/"+suffixed("H", nid(0x62), 8, ""))
	put("r1", nid(0x70), nid(0x70), "r.txt", 1, "/Recovered/r.txt")
	put("r2", nid(0x71), nid(0x71), "R.TXT", 2, "/Recovered/"+suffixed("R", nid(0x71), 8, ".TXT"))

	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		for _, w := range wants {
			wantPath(t, s, w.n, w.path)
		}
	})
}

// TestMergeRecovered checks Recovered (F-210): a folder in the root with no
// node id, which holds what placement sends there and shows only then. Its
// name is chosen after the names of the root's other children:
// "Recovered", unless a name shown in the root has its collision key, then
// "Recovered (CloudCrypt)", "Recovered (CloudCrypt 2)" and so on, the
// first that collides with no name shown in the root; a real node keeps
// "Recovered". What it holds is derived on every merge, so a late parent,
// or a move that ends a cycle, brings a node home with no record.
// Rules: F-210.
// Break it by: in recoveredName, try "Recovered (CloudCrypt)" and stop,
// without the numbered names.
func TestMergeRecovered(t *testing.T) {
	s1, r0, r1, r2, r3 := nid(1), nid(2), nid(3), nid(4), nid(5)
	o, A, B := nid(6), nid(7), nid(8)
	absent := nid(99)
	base := []Entry{
		filePut("s1p", s1, s1, "s.txt", 1, inline("s1", 1)),
		filePut("op", o, absent, "o.txt", 1, inline("o", 1)),
		folderPut("ap", A, root, "A", 1),
		folderPut("bp", B, root, "B", 2),
		move("am", A, B, "A", 10, "ap"),
		move("bm", B, A, "B", 20, "bp"),
	}
	s := buildReleased(t, []Root{{Node: o, Missing: absent}}, base...)
	if name, shown := s.RecoveredName(); name != "Recovered" || !shown {
		t.Errorf("RecoveredName: %q, %v; want Recovered, shown", name, shown)
	}
	var got []string
	for _, v := range s.ListRecovered() {
		got = append(got, v.RenderedName)
		if !v.InRecovered || v.RenderedParent != root {
			t.Errorf("ListRecovered gave %q with in Recovered %v and parent %x", v.RenderedName, v.InRecovered, v.RenderedParent[:2])
		}
	}
	if want := []string{"B", "o.txt", "s.txt"}; !slices.Equal(got, want) {
		t.Errorf("ListRecovered: %q, want %q", got, want)
	}
	wantPath(t, s, A, "/Recovered/B/A")

	// A late parent and a move that ends the cycle bring o and B home.
	s = buildReleased(t, []Root{{Node: o, Missing: absent}}, append(slices.Clone(base),
		folderPut("absentp", absent, root, "P", 2), move("bm2", B, root, "B", 30, "bm"))...)
	wantPath(t, s, o, "/P/o.txt")
	wantPath(t, s, A, "/B/A")
	if v := s.ListRecovered(); len(v) != 1 || v[0].ID != s1 {
		t.Errorf("ListRecovered once o and B came home: %+v; want s1 only", v)
	}

	// Nothing in Recovered: it is not shown.
	s = build(t, nil, folderPut("ap", A, root, "A", 1))
	if name, shown := s.RecoveredName(); name != "Recovered" || shown {
		t.Errorf("RecoveredName with nothing in it: %q, %v; want Recovered, not shown", name, shown)
	}

	// Names shown in the root take the name first.
	cases := []struct {
		names []string
		want  string
	}{
		{[]string{"recovered"}, "Recovered (CloudCrypt)"},
		{[]string{"Recovered", "RECOVERED"}, "Recovered (CloudCrypt)"},
		{[]string{"recovered", "RECOVERED (CLOUDCRYPT)"}, "Recovered (CloudCrypt 2)"},
		{[]string{"recovered", "Recovered (CloudCrypt)", "recovered (cloudcrypt 2)"}, "Recovered (CloudCrypt 3)"},
		{[]string{"Recovered (CloudCrypt 2)"}, "Recovered"},
	}
	for _, tc := range cases {
		es := []Entry{filePut("s1p", s1, s1, "s.txt", 1, inline("s1", 1))}
		for i, name := range tc.names {
			es = append(es, folderPut(fmt.Sprint("real", i), []format.NodeID{r0, r1, r2, r3}[i], root, name, int64(i+1)))
		}
		s := build(t, nil, es...)
		if name, shown := s.RecoveredName(); name != tc.want || !shown {
			t.Errorf("root holding %q: Recovered named %q (shown %v), want %q", tc.names, name, shown, tc.want)
		}
		wantPath(t, s, s1, "/"+tc.want+"/s.txt")
		wantPath(t, s, r0, "/"+tc.names[0])
	}
}
