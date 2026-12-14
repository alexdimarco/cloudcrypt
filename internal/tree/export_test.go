// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import "github.com/alexdimarco/cloudcrypt/internal/format"

// Test-only access to the merge's internals.

// visitsDuring runs fn with the placement's counting hook set and the node
// table's log on, and returns, for each node row read while fn ran, how
// many times it was read: each time the node table's accessors handed it
// out (nodeReads), and each time code reported a read of it or of one of
// its head rows, or of an entry of an index of node rows, to the hook
// (visit).
func visitsDuring(fn func()) map[uint32]int {
	seen := make(map[uint32]int)
	placeVisit = func(r uint32) { seen[r]++ }
	nodeReads.on, nodeReads.rows = true, nil
	defer func() {
		placeVisit = nil
		nodeReads.on, nodeReads.rows = false, nil
	}()
	fn()
	for _, r := range nodeReads.rows {
		seen[r]++
	}
	return seen
}

// namesReadDuring runs fn with the fast path's counting hook set and
// returns how many entries of nodes' pending names and waiting discards
// the fast path's check read while fn ran, and how many times it read a
// node's lists.
func namesReadDuring(fn func()) (entries, reads int) {
	namesRead = func(n int) { entries, reads = entries+n, reads+1 }
	defer func() { namesRead = nil }()
	fn()
	return entries, reads
}

// freeRangesReadDuring runs fn with the chunk allocation's counting hook
// set and returns how many entries of the free chunk ranges, lengths or
// starts, the allocations examined while fn ran.
func freeRangesReadDuring(fn func()) (entries int) {
	freeRangesRead = func(n int) { entries += n }
	defer func() { freeRangesRead = nil }()
	fn()
	return entries
}

// indexProbesDuring runs fn with the hash indexes' counting hook set and
// returns how many slots their operations read while fn ran.
func indexProbesDuring(fn func()) (slots int) {
	indexProbes = func(n int) { slots += n }
	defer func() { indexProbes = nil }()
	fn()
	return slots
}

// pathsDuring runs fn with Merge's counting hook set and returns how many
// nodes the merges that fn ran derived by the fast path and by the slow
// path.
func pathsDuring(fn func()) (fast, slow int) {
	pathsTaken = func(f, s int) { fast, slow = fast+f, slow+s }
	defer func() { pathsTaken = nil }()
	fn()
	return fast, slow
}

// keysDuring runs fn with collisionKey's counting hook set and returns,
// for each name, how many times the tree computed its collision key while
// fn ran.
func keysDuring(fn func()) map[string]int {
	seen := make(map[string]int)
	keyComputed = func(name string) { seen[name]++ }
	defer func() { keyComputed = nil }()
	fn()
	return seen
}

// chainsDerivedDuring runs fn with deriveChain's counting hook set and
// returns, for each node, how many times a query derived its chain while
// fn ran.
func chainsDerivedDuring(fn func()) map[format.NodeID]int {
	seen := make(map[format.NodeID]int)
	chainDerived = func(id format.NodeID) { seen[id]++ }
	defer func() { chainDerived = nil }()
	fn()
	return seen
}
