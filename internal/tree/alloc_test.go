// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// allocYear is a small year of the memory benchmark's workload
// (bench_gen_test.go): imports, temporary files put and deleted, an
// autosaved file, edits with concurrent twins and discards, and renames:
// 9,730 versions over 5,100 nodes.
var allocYear = benchYear{name: "alloc", folders: 100, files: 4000, deleted: 1000, autosaves: 500, edits: 3000, renames: 100}

// largeFuzzSet decodes a FuzzMerge record set of up to records records
// from random bytes drawn with seed.
func largeFuzzSet(seed uint64, records int) *fuzzMergeSet {
	r := rand.New(rand.NewPCG(seed, 61))
	data := make([]byte, fuzzMergeHeader+records*fuzzMergeRecord)
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	return decodeFuzzMergeSetUpTo(data, records)
}

// boundChecker merges and holds each Merge call to mergeAllocBound of the
// record set it gives, kept as a running size so the check stays linear.
type boundChecker struct {
	t      *testing.T
	merged int // entries merged so far
	bytes  int // their records' size, as recordBytes counts it
	// worst is the largest multiple of the records' size that a call
	// allocated beyond the bound's fixed amount, which the bound holds to
	// 16, and worstAt names that call.
	worst   float64
	worstAt string
}

// add counts entries into the set the next Merge gives.
func (c *boundChecker) add(entries []Entry) {
	for i := range entries {
		c.bytes += recordBytes(&entries[i])
	}
	c.merged += len(entries)
}

// merge runs Merge(prev, in), which must give the set counted so far, and
// fails the test when it allocated more than 16 times that set's size plus
// fuzzMergeSlack (mergeAllocBound).
func (c *boundChecker) merge(what string, prev *Snapshot, in Input) *Snapshot {
	t := c.t
	t.Helper()
	var next *Snapshot
	var err error
	got := mergeAllocated(func() { next, _, err = Merge(prev, in) })
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if bound := 16*uint64(c.bytes) + fuzzMergeSlack; got > bound {
		t.Errorf("%s: %d bytes allocated, %.1f times the %d bytes of %d records; bound %d", what, got, float64(got)/float64(c.bytes), c.bytes, c.merged, bound)
	}
	if x := (float64(got) - fuzzMergeSlack) / float64(c.bytes); x > c.worst {
		c.worst, c.worstAt = x, what
	}
	return next
}

// keepWorst keeps in c the largest multiple of cs.
func (c *boundChecker) keepWorst(cs ...*boundChecker) {
	for _, x := range cs {
		if x.worst > c.worst {
			c.worst, c.worstAt = x.worst, x.worstAt
		}
	}
}

// TestMergeAllocationBound checks M2 design 11.5's allocation bound, 16
// times the records' size plus a fixed amount (mergeAllocBound), on merges
// far larger than FuzzMerge's 64 records, where the multiple, not the
// fixed amount, decides: FuzzMerge's record sets decoded from random bytes
// at 1,024 to 8,192 records over one to six nodes, merged in one call into
// the empty snapshot and in their plan's steps, each step held to the bound
// of the set merged so far; a small year of the memory benchmark's
// workload, 9,730 versions over 5,100 nodes, merged in one call and a
// segment at a time; and three sets made of folders, each merged in one
// call, where each node's record is small beside what the merge allocates
// for each node: a chain of 8,192 nested folders, 8,192 empty folders in
// the root, and 4,096 folders that each hold a file.
// Break it by: in incPlacer.write, apply the folder index's additions one
// at a time instead of as one batch, so each copies a page.
func TestMergeAllocationBound(t *testing.T) {
	t.Run("fuzz sets", func(t *testing.T) {
		var worst boundChecker
		defer func() { t.Logf("largest multiple beyond the fixed amount: %.1f, at %s", worst.worst, worst.worstAt) }()
		for _, records := range []int{1024, 4096, 8192} {
			for seed := range uint64(3) {
				fs := largeFuzzSet(seed, records)
				what := fmt.Sprintf("FuzzMerge's set of %d records, seed %d", records, seed)
				one := &boundChecker{t: t}
				one.add(fs.kept)
				one.merge(what+", one Merge", Empty(newMemStore()), Input{Add: fs.kept, Refused: fs.refused, Release: fs.release})
				st := newMemStore()
				s := Empty(st)
				steps := &boundChecker{t: t}
				defer worst.keepWorst(one, steps)
				for i, in := range fs.steps {
					steps.add(in.Add)
					s = steps.merge(fmt.Sprintf("%s, step %d", what, i), s, in)
					if fs.sched[i]&1 != 0 {
						var err error
						if s, err = s.Spill(); err != nil {
							t.Fatalf("Spill: %v", err)
						}
					}
					if fs.sched[i]&2 != 0 {
						s = fuzzMergeRoundTrip(t, s, st)
					}
				}
			}
		}
	})
	t.Run("workload", func(t *testing.T) {
		gen := newBenchGen(allocYear, 3)
		var segs [][]Entry
		var entries []Entry
		for seg, ok := gen.next(); ok; seg, ok = gen.next() {
			segs = append(segs, seg)
			entries = append(entries, seg...)
		}
		one := &boundChecker{t: t}
		one.add(entries)
		one.merge(fmt.Sprintf("the workload's year of %d records, one Merge", len(entries)), Empty(newMemStore()), Input{Add: entries})
		s := Empty(newMemStore())
		steps := &boundChecker{t: t}
		for i, seg := range segs {
			steps.add(seg)
			s = steps.merge(fmt.Sprintf("the workload's segment %d", i), s, Input{Add: seg})
		}
		t.Logf("multiples beyond the fixed amount: one Merge %.1f; largest of a segment's merge %.1f, at %s", one.worst, steps.worst, steps.worstAt)
	})
	// Findings investigate/alloc-bound-folder-merges and
	// tests/tests/alloc-bound-checked-under-the-slack: each of these sets
	// passed the bound at commit 8b4b230, at 21.5, 19.7 and 16.8 times
	// the records' size beyond the fixed amount, while the sets above
	// stayed within it, and the chain of TestPlacementWalksChainsOnce, at
	// 1,024 folders, is checked where the fixed amount decides. Short names
	// keep the records small, as a folder's are: "d" and its number, and
	// "f.txt".
	t.Run("folders", func(t *testing.T) {
		chain := costChain(1, 8192, root, 1)
		var empty, holders []Entry
		for i := range 8192 {
			empty = append(empty, in(folderPut(fmt.Sprint("empty folder ", i), costNode(2, i), root, fmt.Sprint("d", i), 1), 1, i))
		}
		for i := range 4096 {
			label := fmt.Sprint("held file ", i)
			holders = append(holders,
				in(folderPut(fmt.Sprint("holding folder ", i), costNode(3, i), root, fmt.Sprint("d", i), 1), 1, i),
				in(filePut(label, costNode(4, i), costNode(3, i), "f.txt", 1, inline(label, 3)), 2, i))
		}
		for _, c := range []struct {
			name    string
			entries []Entry
		}{
			{"a chain of 8,192 nested folders", chain},
			{"8,192 empty folders in the root", empty},
			{"4,096 folders that each hold a file", holders},
		} {
			one := &boundChecker{t: t}
			one.add(c.entries)
			one.merge(fmt.Sprintf("%s, %d records, one Merge", c.name, len(c.entries)), Empty(newMemStore()), Input{Add: c.entries})
			t.Logf("%s: %.1f times the records' size beyond the fixed amount", c.name, one.worst)
		}
	})
}
