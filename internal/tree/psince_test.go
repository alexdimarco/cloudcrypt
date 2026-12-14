// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"crypto/sha256"
	"fmt"
	"slices"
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
// their bytes (F-129), as here, or a refused-version map whose base ids are
// not its versions' own (F-200, F-218; TestPlacementSinceOfARefusedLoop),
// can make a loop. Node n's b (written 10) and c (20)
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

// TestPlacementSinceOfARefusedLoop checks that a loop of counted bases at
// one place gets F-209's placement-since for loops when each record's id
// is the SHA-256 of its bytes, as in a vault (F-129), and the loop comes
// from a refused-version map whose base ids are not its versions' own
// (F-200, F-218), as damage, tampering or a slip in recording F-218's
// facts could leave it (finding
// rules/rules/f209-loop-source-claim-incomplete): so the loop rule cannot
// be skipped for records whose ids are their hashes. Node n's v1 (written
// 10) names r1 and v2 (20) names r2, two refused versions of n that the
// map gives v2 and v1 as bases, so v1 and v2 are each other's counted
// base; its head v3 (30) names v1. All three have 10, so n keeps f.txt
// beside node m's F.TXT, written at 15. Each of eight labellings of the
// records' contents, which order their ids and so where a walk over them
// starts, gives those placement-sinces and paths, fresh in every order and
// merged one record at a time with the map, spilled and not.
// Break it by: in deriving.placementSince, never call loopSince.
func TestPlacementSinceOfARefusedLoop(t *testing.T) {
	n, m := nid(1), nid(2)
	for i := range 8 {
		hashed := func(e Entry, label string) Entry {
			t.Helper()
			raw := appendRecord(nil, &e)
			rec, err := format.DecodeRecord(raw)
			if err != nil {
				t.Fatalf("labelling %d: section 7 refuses %s: %v", i, label, err)
			}
			e.Version = sha256.Sum256(raw)
			if rec.VersionID != e.Version {
				t.Fatalf("labelling %d: %s's version id is not the hash of its bytes", i, label)
			}
			labelMu.Lock()
			labelOf[e.Version] = label
			labelMu.Unlock()
			return e
		}
		put := func(label string, node format.NodeID, name string, written int64, bases ...format.VersionID) Entry {
			e := filePut(label, node, root, name, written, inline(fmt.Sprint(label, "-", i), 1))
			e.Base = bases
			return hashed(e, label)
		}
		r1, r2 := vid(fmt.Sprint("r1-", i)), vid(fmt.Sprint("r2-", i))
		v1, v2 := put("v1", n, "f.txt", 10, r1), put("v2", n, "f.txt", 20, r2)
		v3, w := put("v3", n, "f.txt", 30, v1.Version), put("w", m, "F.TXT", 15)
		refused := map[format.VersionID]Refused{
			r1: {Node: n, Base: []format.VersionID{v2.Version}},
			r2: {Node: n, Base: []format.VersionID{v1.Version}},
		}
		entries := []Entry{v1, v2, v3, w}
		check := func(t *testing.T, s *Snapshot) {
			t.Helper()
			for _, c := range []struct {
				e      Entry
				bases  []format.VersionID
				psince int64
			}{{v1, []format.VersionID{v2.Version}, 10}, {v2, []format.VersionID{v1.Version}, 10}, {v3, []format.VersionID{v1.Version}, 10}} {
				view, ok, err := s.Version(n, c.e.Version)
				if err != nil || !ok {
					t.Fatalf("labelling %d: Version(%s): %v, %v", i, lbl(c.e.Version), ok, err)
				}
				if !slices.Equal(view.Bases, c.bases) || view.PlacementSince != c.psince {
					t.Errorf("labelling %d: %s counts %s, placement-since %d; want %s, %d", i, lbl(c.e.Version), labels(view.Bases), view.PlacementSince, labels(c.bases), c.psince)
				}
			}
			wantPath(t, s, n, "/f.txt")
			wantPath(t, s, m, "/F ("+hexN(m, 8)+").TXT")
		}
		buildEach(t, refused, entries, check)
		for _, spill := range []bool{false, true} {
			s := Empty(newMemStore())
			for _, e := range entries {
				var err error
				if s, _, err = Merge(s, Input{Add: []Entry{e}, Refused: refused}); err != nil {
					t.Fatalf("Merge: %v", err)
				}
				if spill {
					if s, err = s.Spill(); err != nil {
						t.Fatalf("Spill: %v", err)
					}
				}
			}
			check(t, s)
		}
	}
}
