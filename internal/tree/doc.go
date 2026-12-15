// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package tree is the merge: it turns a set of records into the current
// tree and its conflicts (design 6.5, 7.1; M2 design section 3), as rules
// F-199 to F-211 of the format specification state. It does no I/O of its
// own and reads no clock: the row of every version and discard it merged
// goes to a Store the engine passes in, one chain of blocks per node, as
// Encode writes through an io.Writer (docs/design-m2-tree-layout.md, the M2
// tree layout, sections 2 to 4; its decision L-13 keeps os, io/fs,
// path/filepath, syscall and time out of the non-test files).
//
// In memory a Snapshot keeps only what describes the current tree, in
// pages of rows copied on write, so a merge shares every page it does not
// change and a snapshot is immutable and safe for concurrent use (layout
// 2.2, 4). The fresh merge of a record set is a Builder: Add writes rows,
// grouped by node, and Finish derives each node once from all its rows,
// whatever order they came in (layout 5), then places every node (M2 design
// 3.3 steps 7 to 9: folders kept for their children, Recovered, orphan
// roots, cycles and collision suffixes). Merge applies a step to a snapshot
// (M2 design 3.6; layout 3.1 to 3.3 and 6): it derives again only the nodes
// the step touches, from their heads in memory when the new rows need
// nothing else (the fast path) and from their whole chain otherwise (the
// slow path, with the Builder's function), and runs steps 7 to 9 again only
// where those nodes can change them; it removes segments by marking their
// rows; and it keeps the rows it merges in an overlay, which Spill appends
// to the Store. For any record set, the result equals the fresh merge of
// that set. The queries that show the rendered tree (Node, Stat,
// List, Conflicts, Orphans, Collides, Canonical), and those the engine's
// presence check and Status read (Objects, Using, LosingFolders,
// ConflictCounts), read only memory; the version queries take the node and
// may read the Store.
// Memory keeps of each entry of a head's chunk list the chunk id's first 8
// bytes (layout section 8, cut 1), so Chunk, the dedup lookup, and Heads,
// which give whole ids, read for each head they need the one block that
// holds its list. A deleted node that is no folder and that nothing in
// memory names is not a node row but an entry of a directory, its id, its
// newest block and its kind (layout section 8, cut 3; deleted.go): Finish
// and Encode take such nodes out of memory, and a merge that touches one
// brings it back first. Steps 1 to 6 derive a node from its rows in a
// working form of about 60 bytes a row, its id, written time, kind and
// placement, and the ids it names as references to other rows (layout
// condition LR-17; workform.go): a chain read keeps in full only the
// newest rows of a chain, and reads a row's Home, size, modified time and
// chunk list again from its block when the result needs them.
// The tree keeps nothing of a block Store.Scan hands it once the callback
// returns, since the Store may reuse its bytes. Encode and Decode
// write and read the merged-tree cache (layout 7), overlay included, whose
// key records CodeVersion. Milestone M2.
package tree
