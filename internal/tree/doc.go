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
// whatever order they came in (layout 5). Milestone M2.
package tree
