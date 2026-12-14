// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// descendsOf gives, for snapshot s and node n, what everything and answers
// ask of each pair of n's versions, and of each version and id its records
// name: whether h descends from b, as s.Descends(n, h, b) answers it.
type descendsOf func(t *testing.T, s *Snapshot, n format.NodeID) func(h, b format.VersionID) bool

// descender is the descendsOf that everything and answers use: it answers
// exactly as Descends does, with one derivation of n's chain for all the
// pairs it is asked. Descends is h == b, then chainOf, then deriveChain,
// then the walk (derived.descends); descender is the same, but derives
// once, the first time it is asked of two ids that differ, and walks that
// derivation for each pair. deriveChain is a pure function of the
// snapshot, which never changes, and of the Store's blocks, which no call
// changes once written; so deriving again for each pair, as asking
// Descends did, could only give the same derivation (finding
// investigate/fuzzmerge-hangs-inside-its-cap: it derived the chain of one
// node of 64 versions about 12,000 times in one answers call). The first
// pair of two ids that differ is also asked of s.Descends, which must
// answer the same, so the exported method stays on the path.
func descender(t *testing.T, s *Snapshot, n format.NodeID) func(h, b format.VersionID) bool {
	t.Helper()
	var d *derived
	var none, asked bool
	return func(h, b format.VersionID) bool {
		t.Helper()
		if h == b {
			return true
		}
		if d == nil && !none {
			c, ok := s.chainOf(n)
			if !ok {
				none = true
			} else {
				var err error
				if d, err = s.deriveChain(&c, false); err != nil {
					t.Fatal(err)
				}
			}
		}
		got := !none && d.descends(h, b)
		if !asked {
			asked = true
			want, err := s.Descends(n, h, b)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("node %x: one derivation says %v that %s descends from %s, Descends %v", n[:2], got, lbl(h), lbl(b), want)
			}
		}
		return got
	}
}

// descendsEach is the descendsOf that asks s.Descends of every pair, each
// call deriving n's chain again: TestSnapshotConcurrentQueries asks it so,
// for every pair answers asks, beside merges and spills that run at once.
func descendsEach(t *testing.T, s *Snapshot, n format.NodeID) func(h, b format.VersionID) bool {
	t.Helper()
	return func(h, b format.VersionID) bool {
		t.Helper()
		ok, err := s.Descends(n, h, b)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
}

// oneChainInput returns a FuzzMerge input of records records, all of one
// node, 0x40: file puts written at 96, each naming as its bases the record
// before it and record i/2, each with a copy in another segment and the
// same copy twice, and a spill and a round trip after every step. At 64
// records, FuzzMerge's cap, it is the input of the corpus file
// testdata/fuzz/FuzzMerge/one-chain-two-bases.
func oneChainInput(records int) []byte {
	b := []byte{0, 0, 0xff, 0, 0}
	for i := range records {
		b = append(b, 0xe0, 0x20, 0, 0, 0, byte(i/2)<<2|1, 0x60, 0x60)
	}
	return b
}

// TestDescenderAnswersAsDescends checks descender, through which
// everything and answers ask Descends: over FuzzMerge's seeds and the
// input of one node of 16 versions (oneChainInput), on the plain merge and
// after each step of the plan, with its spills and round trips, answers
// renders the same through descender as by asking Descends of every pair
// (descendsEach). FuzzMerge and the property tests compare two snapshots'
// answers, both through descender, so a descender that answered wrong for
// both alike would hide what it should show (finding
// investigate/fuzzmerge-hangs-inside-its-cap).
// Break it by: in descender, answer every pair after the first as the first
// pair was answered.
func TestDescenderAnswersAsDescends(t *testing.T) {
	inputs := append(fuzzMergeSeeds(), oneChainInput(16))
	for i, data := range inputs {
		fs := decodeFuzzMergeSet(data)
		if fs == nil {
			continue
		}
		same := func(what string, s *Snapshot) {
			t.Helper()
			if got, want := answers(t, s, fs.all, fs.refused, fs.nodes), answersBy(t, s, fs.all, fs.refused, fs.nodes, descendsEach); got != want {
				t.Fatalf("input %d, %s: answers through descender differ from asking Descends of every pair: %s", i, what, firstDiff(got, want))
			}
		}
		plain, _, err := Merge(Empty(newMemStore()), Input{Add: fs.kept, Refused: fs.refused, Release: fs.release})
		if err != nil {
			t.Fatal(err)
		}
		same("the plain merge", plain)
		st := newMemStore()
		s := Empty(st)
		for k, in := range fs.steps {
			if s, _, err = Merge(s, in); err != nil {
				t.Fatal(err)
			}
			if fs.sched[k]&1 != 0 {
				if s, err = s.Spill(); err != nil {
					t.Fatal(err)
				}
			}
			if fs.sched[k]&2 != 0 {
				s = fuzzMergeRoundTrip(t, s, st)
			}
			same(fmt.Sprintf("after step %d", k), s)
		}
	}
}

// TestOracleDerivesChainsLinearly checks what answers, FuzzMerge's oracle,
// costs in derivations of a node's chain (finding
// investigate/fuzzmerge-hangs-inside-its-cap): it asked Descends of every
// pair of a node's versions, and of every version and id its records name,
// and each call derived the chain again, so one answers call derived the
// chain of one node of 64 versions about 12,000 times, FuzzMerge's inputs
// of one long chain ran for seconds, and Go's fuzzer, which ends an input
// that runs past 10 seconds, stopped as hung. One answers call over the
// plain merge of FuzzMerge's input of one node of 64 versions must derive
// each node's chain at most 2.5 times as often as over that of 32: summary
// asks Version and Present of every id of the set, each of which derives
// the chain, so the count grows as the versions do, and a derivation for
// each pair grows as their square.
// Break it by: in descender, ask s.Descends of every pair.
func TestOracleDerivesChainsLinearly(t *testing.T) {
	count := func(records int) (map[string]int, int) {
		fs := decodeFuzzMergeSet(oneChainInput(records))
		s, _, err := Merge(Empty(newMemStore()), Input{Add: fs.kept, Refused: fs.refused, Release: fs.release})
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]int)
		for n, c := range chainsDerivedDuring(func() { answers(t, s, fs.all, fs.refused, fs.nodes) }) {
			out[fmt.Sprintf("%x", n[:2])] = c
		}
		versions := 0
		for _, err := range s.History(nid(0x40), false) {
			if err != nil {
				t.Fatal(err)
			}
			versions++
		}
		return out, versions
	}
	few, v1 := count(32)
	many, v2 := count(64)
	if v1 != 32 || v2 != 64 {
		t.Fatalf("node 4e40 holds %d and %d versions, want 32 and 64", v1, v2)
	}
	for _, n := range slices.Sorted(maps.Keys(many)) {
		t.Logf("node %s: its chain derived %d times by one answers call over %d versions, %d over %d", n, few[n], v1, many[n], v2)
		if 2*many[n] > 5*few[n] {
			t.Errorf("node %s: one answers call derived its chain %d times over %d versions and %d over %d, %.1f times; it should grow as the versions do", n, few[n], v1, many[n], v2, float64(many[n])/float64(max(few[n], 1)))
		}
	}
}
