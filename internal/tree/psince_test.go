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
)

// TestPlacementSinceFromBases checks placement-since (3.3 step 9, F-209)
// where a writer's clock ran behind: a version with counted bases at its
// own parent and name takes the smallest placement-since among those
// bases, not its own written time, so an edit written with a slow clock
// takes no name from a node that showed under it before the edited file
// came there (M2-D9: "later edits ... never take it away"). Node a is at
// x.txt since 100 and its edit a2 says 10; node b came to X.TXT at 50, so b
// keeps its name. An edit with two such bases takes the smaller of theirs
// (c3, 70), and a version whose bases are elsewhere keeps its own time
// (d2, 5). Fresh in every order, and merged one record at a time, spilled
// and not. It does not cite F-209, whose collision key the independent
// decoder checks.
// Break it by: in deriving.placementSince, start from the version's own
// written time and take the smaller of it and its same-place bases'.
func TestPlacementSinceFromBases(t *testing.T) {
	a, b, c, d := nid(1), nid(2), nid(3), nid(4)
	entries := []Entry{
		filePut("a1", a, root, "x.txt", 100, inline("a1", 1)),
		filePut("a2", a, root, "x.txt", 10, inline("a2", 1), "a1"),
		filePut("b1", b, root, "X.TXT", 50, inline("b1", 1)),
		filePut("c1", c, root, "c", 90, inline("c1", 1)),
		filePut("c2", c, root, "c", 70, inline("c2", 1)),
		filePut("c3", c, root, "c", 20, inline("c3", 1), "c1", "c2"),
		filePut("d1", d, root, "c", 1, inline("d1", 1)),
		filePut("d2", d, root, "d", 5, inline("d2", 1), "d1"),
	}
	check := func(t *testing.T, s *Snapshot) {
		t.Helper()
		for _, w := range []struct {
			n      [16]byte
			v      string
			psince int64
		}{{a, "a2", 100}, {c, "c3", 70}, {d, "d2", 5}} {
			if got := version(t, s, w.n, w.v).PlacementSince; got != w.psince {
				t.Errorf("placement-since of %s: %d, want %d", w.v, got, w.psince)
			}
		}
		wantPath(t, s, b, "/X.TXT")
		wantPath(t, s, a, "/x ("+hexN(a, 8)+").txt")
		wantPath(t, s, c, "/c")
		wantPath(t, s, d, "/d")
	}
	buildEach(t, nil, entries, check)
	for _, spill := range []bool{false, true} {
		check(t, mergeEach(t, spill, entries...))
	}
}

// TestPlacementSinceOfALoop checks the placement-since of a loop (3.3 step
// 9, F-209 as amended on 2026-12-11; finding
// rules/f209-psince-loop-decoder-overflow): versions whose counted bases
// with their parent id and name lead from each to each other share one
// placement-since, the smallest that such a base of theirs outside the
// loop has, or, with none, the smallest written time among them, whichever
// of them a walk meets first. Only records whose ids are not the hashes of
// their bytes can make a loop (F-129). Node n's b (written 10) and c (20)
// name each other, and its head v (30) names b: all three have 10, so n
// keeps f.txt beside node m's F.TXT, written at 15. Node p's a1 (5) and a2
// (7) name each other, a1 also names a0 (50), and its head top (60) names
// a1: all four have 50, a0's, and no member's own time, so node q's G.TXT,
// written at 40, keeps its name. Each of eight labellings of the loops'
// members, which order their ids and so where a walk over them starts,
// gives one tree listing and those placement-sinces, fresh in every order
// and merged one record at a time, spilled and not.
// Break it by: in deriving.placementSince, never call loopSince.
func TestPlacementSinceOfALoop(t *testing.T) {
	n, m, p, q := nid(1), nid(2), nid(3), nid(4)
	var want string
	for i := range 8 {
		b, c := fmt.Sprint("b", i), fmt.Sprint("c", i)
		a1, a2 := fmt.Sprint("a1-", i), fmt.Sprint("a2-", i)
		entries := []Entry{
			filePut(b, n, root, "f.txt", 10, inline("b", 1), c),
			filePut(c, n, root, "f.txt", 20, inline("c", 1), b),
			filePut("v", n, root, "f.txt", 30, inline("v", 1), b),
			filePut("w", m, root, "F.TXT", 15, inline("w", 1)),
			filePut("a0", p, root, "g.txt", 50, inline("a0", 1)),
			filePut(a1, p, root, "g.txt", 5, inline("a1", 1), "a0", a2),
			filePut(a2, p, root, "g.txt", 7, inline("a2", 1), a1),
			filePut("top", p, root, "g.txt", 60, inline("top", 1), a1),
			filePut("g", q, root, "G.TXT", 40, inline("g", 1)),
		}
		check := func(t *testing.T, s *Snapshot) {
			t.Helper()
			for _, w := range []struct {
				n      format.NodeID
				v      string
				psince int64
			}{{n, b, 10}, {n, c, 10}, {n, "v", 10}, {p, a1, 50}, {p, a2, 50}, {p, "top", 50}} {
				if got := version(t, s, w.n, w.v).PlacementSince; got != w.psince {
					t.Errorf("labelling %d: placement-since of %s: %d, want %d", i, w.v, got, w.psince)
				}
			}
			wantPath(t, s, n, "/f.txt")
			wantPath(t, s, m, "/F ("+hexN(m, 8)+").TXT")
			wantPath(t, s, q, "/G.TXT")
			wantPath(t, s, p, "/g ("+hexN(p, 8)+").txt")
			got := canonical(t, s)
			if want == "" {
				want = got
			} else if got != want {
				t.Errorf("labelling %d: the tree listing differs from labelling 0's:\n%s\nwant:\n%s", i, got, want)
			}
		}
		buildEach(t, nil, entries, check)
		for _, spill := range []bool{false, true} {
			check(t, mergeEach(t, spill, entries...))
		}
	}
}
