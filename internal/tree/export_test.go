// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

// Test-only access to the merge's internals.

// visitsDuring runs fn with the placement's counting hook set and returns,
// for each node row that a merge's steps 7 to 9 or its Changes
// computation read while fn ran, how many times it was read.
func visitsDuring(fn func()) map[uint32]int {
	seen := make(map[uint32]int)
	placeVisit = func(r uint32) { seen[r]++ }
	defer func() { placeVisit = nil }()
	fn()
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
