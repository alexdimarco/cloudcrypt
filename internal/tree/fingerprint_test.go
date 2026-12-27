// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"hash/maphash"
	"maps"
	"slices"
	"testing"
)

// TestOrphanRootFingerprints checks the one-pass query of orphan roots
// (F-207) whose answer the engine's orphan clock keeps, while a spell of
// roots past its share lasts, in place of the tree it last read (the main
// Claude session's decision J80 of 2026-12-26): OrphanRootFingerprints
// gives the fingerprint under a seed (Root.Fingerprint) of each root that
// Orphans lists, once, a node's own and its conflict copies', released or
// not, as many as OrphanRootsAfter counts, in ascending order after what
// out held, which stays as it was; the distinct roots give distinct
// fingerprints; it reads each node row as often as one count of
// OrphanRootsAfter does, and allocates no more than that count; and
// Root.Fingerprint allocates nothing. Each record set of the release
// mode's tests (the fixed set, whose winner and conflict copy of one node
// wait for different parents, and three of the cache's sets) is built
// fresh in every order, released in the mode "only these" by every root,
// released in the mode "every orphan root but these" by each set held
// back, and merged into the empty snapshot in that mode.
// Break it by: in Snapshot.OrphanRootFingerprints, leave the conflict
// copies' roots out (the fixed set gives fewer fingerprints than its
// roots); or count the roots first, as OrphanRootsAfter(nil, 0) does (each
// node row is read twice as often as one count reads it); or sort the
// whole of out (what out held moves); or leave the fingerprints in the
// order of their rows (every set gives them out of order); or in
// Root.Fingerprint hash the node alone (the fixed set's winner and copy
// give one fingerprint).
func TestOrphanRootFingerprints(t *testing.T) {
	check := func(t *testing.T, what string, s *Snapshot) {
		t.Helper()
		roots := allRoots(s)
		if _, total := s.OrphanRootsAfter(nil, 0); total != len(roots) {
			t.Fatalf("%s: OrphanRootsAfter counts %d roots and Orphans lists %d; want the same", what, total, len(roots))
		}
		seed := maphash.MakeSeed()
		want := make([]uint64, 0, len(roots))
		for _, rt := range roots {
			want = append(want, rt.Fingerprint(seed))
		}
		slices.Sort(want)
		if n := len(slices.Compact(slices.Clone(want))); n != len(roots) {
			t.Errorf("%s: the %d distinct roots give %d distinct fingerprints; want one each", what, len(roots), n)
		}
		held := []uint64{^uint64(0), 0, 7}
		got := s.OrphanRootFingerprints(seed, slices.Clone(held))
		if len(got) < len(held) || !slices.Equal(got[:len(held)], held) || !slices.Equal(got[len(held):], want) {
			t.Errorf("%s: OrphanRootFingerprints after %x gives %x; want %x then the roots' fingerprints in order, %x", what, held, got, held, want)
		}
		counted := visitsDuring(func() { s.OrphanRootsAfter(nil, 0) })
		walked := visitsDuring(func() { s.OrphanRootFingerprints(seed, make([]uint64, 0, len(roots))) })
		if !maps.Equal(walked, counted) {
			t.Errorf("%s: OrphanRootFingerprints read the node rows %v; want each as often as one count of OrphanRootsAfter, %v", what, walked, counted)
		}
		out := make([]uint64, 0, len(roots))
		byCount := testing.AllocsPerRun(10, func() { s.OrphanRootsAfter(nil, 0) })
		byPrints := testing.AllocsPerRun(10, func() { s.OrphanRootFingerprints(seed, out[:0]) })
		if byPrints > byCount {
			t.Errorf("%s: OrphanRootFingerprints into out made with room for the count allocated %v times; want at most the count's %v", what, byPrints, byCount)
		}
		if len(roots) > 0 {
			if n := testing.AllocsPerRun(10, func() { _ = roots[0].Fingerprint(seed) }); n != 0 {
				t.Errorf("%s: Root.Fingerprint allocated %v times; want none", what, n)
			}
		}
	}
	for _, set := range releaseSets() {
		t.Run(set.name, func(t *testing.T) {
			all := fresh(t, set.entries, set.refused, nil)
			roots := allRoots(all)
			if len(roots) < 2 {
				t.Fatalf("the set holds %d orphan roots; want at least 2", len(roots))
			}
			buildEach(t, set.refused, set.entries, func(t *testing.T, s *Snapshot) { check(t, "fresh", s) })
			every := map[Root]bool{}
			for _, rt := range roots {
				every[rt] = true
			}
			check(t, "every root released", fresh(t, set.entries, set.refused, every))
			for name, held := range heldSets(roots) {
				check(t, name+" held, FinishAllBut", finishAllBut(t, set.entries, set.refused, held))
				merged, _, err := Merge(Empty(newMemStore()), Input{Add: set.entries, Refused: set.refused, Release: held, ReleaseAllBut: true})
				if err != nil {
					t.Fatalf("%s held, Merge: %v", name, err)
				}
				check(t, name+" held, Merge", merged)
			}
		})
	}
}
