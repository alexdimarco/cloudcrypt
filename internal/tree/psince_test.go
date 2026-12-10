// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import "testing"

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
