// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The property tests of M2 design 11.4 that merge_test.go does not hold,
// over the wide sets (wideset_test.go). Each runs the three ways layout
// 3.5 names: rows never spilled, a spill after every merge, and random
// spills and round trips through the cache.

// firstDiff returns the first line where got and want differ, with the
// lines around it, for a failure message that a long rendering would
// bury.
func firstDiff(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	i := 0
	for i < len(g) && i < len(w) && g[i] == w[i] {
		i++
	}
	lo := max(0, i-3)
	cut := func(l []string) string { return strings.Join(l[min(lo, len(l)):min(i+4, len(l))], "\n") }
	return fmt.Sprintf("first difference at line %d of %d (want %d):\ngot:\n%s\nwant:\n%s", i+1, len(g), len(w), cut(g), cut(w))
}

// shuffled returns entries in a random order, with now and then a copy of
// an entry sent again at once, as a sync client that delivers a file twice
// does (F-199).
func shuffled(r *rand.Rand, entries []Entry) []Entry {
	out := slices.Clone(entries)
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	var withCopies []Entry
	for _, e := range out {
		withCopies = append(withCopies, e)
		if r.IntN(10) == 0 {
			withCopies = append(withCopies, e)
		}
	}
	return withCopies
}

// TestMergePermutations checks that any order and any duplication of a
// record set give the same answer to every query, the tree listing
// included (M2 design 11.4; design 6.1 principle 4, C4): wide sets fed to
// the Builder shuffled, with copies sent again at once and in a second
// pass, one entry per Add call, and through a buffer that flushes at every
// row; and fed to Merge as a shuffled partition, with copies sent again in
// the same step and in later steps, the three ways of layout 3.5. Each is
// compared with the fresh merge of the set in its given order.
// Break it by: in placer.cycles, leave unused the edge of the folder where
// the walk first meets the cycle, instead of the cycle's latest edge.
func TestMergePermutations(t *testing.T) {
	for seed := range uint64(8) {
		entries, refused, release, nodes := wideSet(seed)
		want := answers(t, fresh(t, entries, refused, release), entries, refused, nodes)
		r := rand.New(rand.NewPCG(seed, 31))
		for name, calls := range orders(shuffled(r, entries)) {
			b := NewBuilder(newMemStore())
			if name == "tiny buffers" {
				b.limit = 1
			}
			for _, call := range calls {
				if err := b.Add(call); err != nil {
					t.Fatalf("Add: %v", err)
				}
			}
			s, err := b.Finish(refused, release)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if got := answers(t, s, entries, refused, nodes); got != want {
				t.Fatalf("seed %d, the Builder fed %s: %s", seed, name, firstDiff(got, want))
			}
		}
		for mode, name := range modeNames {
			u := newRunner(t, mode, seed)
			steps := partition(u.r, shuffled(u.r, entries), 7)
			for i := range steps {
				steps[i].refused, steps[i].release = refused, release
			}
			for _, st := range steps {
				u.merge(st)
			}
			if got := answers(t, u.s, entries, refused, nodes); got != want {
				t.Fatalf("seed %d, merged %s: %s", seed, name, firstDiff(got, want))
			}
		}
	}
}

// TestMergeNothingDropped checks that the merge drops nothing (M2 design
// 11.4, 7.1; 13.1, risk 1), after every merge of a wide set's shuffled
// partition, run the three ways of layout 3.5 with the refused-version map
// and the release set changing between steps, and in the fresh merge of
// each whole set. Each node's versions, counted bases, waiting content,
// placement-since, heads and their slots, void discards, groups, state
// and kind are what rules F-199 to F-205 and F-209 give, computed from
// their words by code that shares nothing with the merge (byRules); every
// kept head is rendered or reported waiting: a live node shows, on a path
// of shown folders, or waits under an orphan root that Orphans lists
// unreleased; each conflict group is a conflict copy that shows in the
// root, in Recovered, or in a folder that itself shows (condition M2R-2),
// or waits likewise; and each losing placement of a folder stays in its
// history. Every node and copy is placed, named and held back as rules
// F-206 to F-210 give from those (byPlacement). It cites no rule: rules
// F-200, F-202, F-203 and F-207 also say what doctor lists, F-207 what the
// engine's clock releases, and F-209 defines the collision key, which it
// takes from names.CollisionKey.
// Break it by: in placer.step7, start no walk at a conflict copy's parent,
// so a deleted folder that holds only a conflict copy is not kept for it.
func TestMergeNothingDropped(t *testing.T) {
	for seed := range uint64(12) {
		entries, refused, release, nodes := wideSet(seed)
		s := fresh(t, entries, refused, release)
		rules := byRules(entries, refused)
		wantRules(t, s, rules, nodes)
		wantNothingDropped(t, s, rules)
		wantPlacement(t, s, rules, release, nodes)
	}
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			for seed := range uint64(6) {
				entries, refused, release, nodes := wideSet(seed)
				u := newRunner(t, mode, seed)
				steps := partition(u.r, entries, 8)
				withInputs(u.r, steps, refused, release)
				for i, st := range steps {
					u.merge(st)
					rules := byRules(u.m.entries, st.refused)
					t.Run(fmt.Sprint("seed ", seed, ", step ", i), func(t *testing.T) {
						wantRules(t, u.s, rules, nodes)
						wantNothingDropped(t, u.s, rules)
						wantPlacement(t, u.s, rules, st.release, nodes)
					})
					if t.Failed() {
						return
					}
				}
			}
		})
	}
}

// reclock returns entries with every written time drawn again, each copy
// of one record getting the same new time, from a range small enough that
// equal times occur. Each record keeps its id: the test isolates the
// clock, which no writer can change without changing the id (F-129).
func reclock(r *rand.Rand, entries []Entry) []Entry {
	times := make(map[format.VersionID]int64)
	out := slices.Clone(entries)
	for i := range out {
		w, ok := times[out[i].Version]
		if !ok {
			w = r.Int64N(80) - 20
			times[out[i].Version] = w
		}
		out[i].Written = w
	}
	return out
}

// keptOf renders what a clock must not change of nodes in s (M2 design
// 7.1, 11.4): each node's present versions, its heads and which of them
// are deletes, discarded or kept, whether its discards are void, and
// whether it is live. It leaves out the nodes rules marks several.
func keptOf(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID, rules map[format.NodeID]*ruleNode) string {
	t.Helper()
	var sb strings.Builder
	for _, n := range nodes {
		if rn := rules[n]; rn != nil && rn.several {
			fmt.Fprintf(&sb, "node %x: left out\n", n[:2])
			continue
		}
		heads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := s.Node(n)
		fmt.Fprintf(&sb, "node %x: live %v, void %v:", n[:2], ok && v.State == StateLive, v.DiscardsVoid)
		for _, h := range heads {
			class := "kept"
			switch h.Slot {
			case SlotDeleteHead:
				class = "delete"
			case SlotDiscarded:
				class = "discarded"
			}
			fmt.Fprintf(&sb, " %s:%s", lbl(h.ID), class)
		}
		sb.WriteString("\n  versions:")
		for _, e := range entries {
			if e.Node != n {
				continue
			}
			if p, err := s.Present(n, e.Version); err != nil {
				t.Fatal(err)
			} else if p {
				fmt.Fprintf(&sb, " %s", lbl(e.Version))
			}
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// TestMergeClockChangesOnlyNames draws every written time of a wide set
// again and checks that a clock costs a name, never data (M2 design 11.4,
// design 7.1 and section 10): the present versions, the heads, which of
// them are deletes, discarded or kept, void discards and which nodes are
// live stay as they were, in the fresh merge and merged the three ways of
// layout 3.5; and nothing is dropped either way (TestMergeNothingDropped's
// checks). What the clock may change, which group wins, which collision
// member keeps its name and which cycle edge goes unused, does change in
// some set, which shows the new times were used. It leaves out of the
// comparison a node where a step of a move's chain meets several versions,
// which only a refused version with several bases gives: F-202's
// [judgement] follows the latest of them, so there the clock decides which
// one, and whether the move reaches a delete and is kept at all (a gap in
// the rules, reported with this test; such a node is still checked for
// nothing dropped under either clock).
// Scenario: SC-47 (partial).
// Break it by: in deriving.step5, when discards of two or more heads would
// make a node's discards void, apply its latest discard alone instead of
// none, so the clock decides which head is kept.
func TestMergeClockChangesOnlyNames(t *testing.T) {
	changed := 0
	for seed := range uint64(12) {
		entries, refused, release, nodes := wideSet(seed)
		skewed := reclock(rand.New(rand.NewPCG(seed, 41)), entries)
		a, b := fresh(t, entries, refused, release), fresh(t, skewed, refused, release)
		ra, rb := byRules(entries, refused), byRules(skewed, refused)
		want := keptOf(t, a, entries, nodes, ra)
		if got := keptOf(t, b, entries, nodes, rb); got != want {
			t.Fatalf("seed %d: the new times changed what is kept: %s", seed, firstDiff(got, want))
		}
		wantRules(t, a, ra, nodes)
		wantRules(t, b, rb, nodes)
		wantNothingDropped(t, a, ra)
		wantNothingDropped(t, b, rb)
		wantPlacement(t, a, ra, release, nodes)
		wantPlacement(t, b, rb, release, nodes)
		if canonical(t, a) != canonical(t, b) {
			changed++
		}
		for mode, name := range modeNames {
			u := newRunner(t, mode, seed)
			steps := partition(u.r, skewed, 6)
			for i := range steps {
				steps[i].refused, steps[i].release = refused, release
			}
			for _, st := range steps {
				u.merge(st)
			}
			wantNothingDropped(t, u.s, rb)
			if got := keptOf(t, u.s, entries, nodes, rb); got != want {
				t.Fatalf("seed %d, merged %s: the new times changed what is kept: %s", seed, name, firstDiff(got, want))
			}
		}
	}
	if changed == 0 {
		t.Fatal("no set's tree listing changed with its new times: the test did not exercise the clock")
	}
}
