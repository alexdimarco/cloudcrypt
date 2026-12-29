// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package engine opens a vault session and owns Snapshot, Read, Commit and
// the merge, and writes packs and segments through store (design 5.2).
// Milestone M2. The content-defined chunker that splits file content into
// chunks, ForEachChunk, comes first, in M1 (design 6.4).
//
// M2's slice 4 builds the engine's reading (the M2 design's sections 5 to
// 7; docs/plan-m2-slice4.md). NewVault and VaultDraft.Create make a vault;
// Open, Refresh, Unlock and Close run one session of a vault folder over a
// store.Store, with this device's state kept by internal/state under
// Options.StateRoot. Every method of a Vault but Snapshot, Read, Content,
// MatchContent, Status and KeyForKeychain takes the session's gate, so they
// run one at a time; those six never take it, and read only what the
// gate's holder published.
//
// A Snapshot is an immutable view: the merged tree of internal/tree and the
// facts the engine knew when it published it. A refresh reads keys/ first,
// then lists log/ and packs/ one shard folder at a time, saves and merges
// the segments it admits in published steps, and judges every segment this
// device has recorded as seen: a view is report-only (Snapshot.ReportOnly)
// while such a segment is missing, or not delivered for Limits.Grace
// (F-222), while keys/ holds another vault's key files and none of this
// vault's, while a durable state file is damaged in both copies or of a
// newer schema, and while a rebuild of the tree during the session shows
// its placeholder (Snapshot.Rebuilding). The tree is cached at Close and
// after enough merges, and rebuilt from the vault folder when the cache
// cannot be used or the history file fails; a first sync, an Open whose
// seen set is empty, builds it in one pass from what its listing admits,
// rather than one merge at a time (firstsync.go). History queries are
// bounded in bytes (tree.DeriveBound), with known limits until the bound's
// redesign before M3, the first milestone that calls History.
//
// A key file is recorded only once it is authenticated, under the key its
// key id is bound to (anchors and keyfiles, within the budget of the
// plan's section 5); one that cannot be authenticated and would Lock the
// vault (F-082, F-165, F-224) stops its writes, and Status gives the stop,
// while reading goes on. Accepting the folder (PlanAcceptFolder,
// AcceptFolder) sets such files aside (F-225), writes back the current
// key's newest key file if it left the folder, drops the segments that
// left, lists their versions for M3 to commit again (PendingAccepted,
// AckAccepted), and rebuilds the state that was damaged (F-226). Status
// gives the session's facts and every write stop.
//
// The engine writes to the vault folder only through store.PutNew:
// Create's first key file and AcceptFolder's write-back of key files. It
// takes the time only from Options.Clock, and keeps no key or password in
// its state. Commit, which writes packs and segments, is slice 5's; the
// acceptance filter for segments under retired keys, which wait until
// then, and the merge hold are slice 6's.
package engine
