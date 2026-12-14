// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package state keeps the device-local files of one vault (M2 design
// section 6): what the device learned from key files (anchors, keyfiles),
// the segments it merged (seen/xx, seen/tags), the segments it sealed
// (own/chain, own/<tag>-<n> and their facts files), the facts of refused
// segments (refused), the versions that left the view when the person
// accepted the folder (accepted), first-seen times (timers), the
// first-missing time of each merged segment that the engine's sentinel
// found missing or not delivered (sentinel/xx, one file for each shard of
// the seen set), the merged-tree cache (tree.cache) and the tree's history
// store (Log, docs/design-m2-tree-layout.md). The mirror state table of
// design 7.2.1 is M3's.
//
// State is authoritative only to refuse (6.4, M2-D19): it may make the
// device refuse, wait, hold or stop, and never makes it accept a segment or
// a version the vault folder does not authenticate. It holds no secret:
// ids, tags, hashes, counts, times, names, and key files as the vault
// folder carried them.
//
// # Layout
//
// One folder per vault, <root>/vaults/<vault id in lower-case hex>/, mode
// 0700, files mode 0600 (on Windows the bits only set the read-only
// attribute, and access comes from the folder the state root is in, design
// 8.6). Every write is whole and atomic (platform.WriteFileAtomic or
// WriteFileAtomicFunc), and Open removes the temporary files a write left
// unfinished. state reads no clock: every time is a value the engine
// passes, in nanoseconds since the Unix epoch.
//
// # Format
//
// Each file is the 4 bytes CCST, a u16 schema version (1), a u8 file kind,
// a u8 that is 0 and a u64 body length; the body; and the SHA-256 of all
// before it; big-endian. A Log keeps the header and puts a CRC-32C on each
// frame instead of the hash. Decoders return a typed error and never
// panic, and check every count and length against the bytes left and a
// cap of the file kind before allocating; FuzzDecode fuzzes them.
//
// # Classes
//
// Durable files hold what the vault folder cannot give back, and are
// written twice, <name> then <name>.2. A manifest, itself in two copies,
// names the durable files written so far, so a lost one is never taken for
// one never written (M2R-25). Rebuildable files (timers, sentinel/xx,
// tree.cache, logs) have one copy and load as empty, or are rebuilt, when
// damaged or of an older schema. Facts files are written once and never
// rewritten. A file of a newer schema is never written: its Load and Save
// return ErrNewer.
package state
