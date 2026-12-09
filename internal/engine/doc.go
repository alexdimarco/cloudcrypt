// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package engine opens a vault session and owns Snapshot, Read, Commit and
// the merge, and writes packs and segments through store (design 5.2).
// Milestone M2. The content-defined chunker that splits file content into
// chunks, ForEachChunk, comes first, in M1 (design 6.4).
package engine
