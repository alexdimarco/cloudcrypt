// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"sync"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// Snapshot is the engine's immutable view of the vault: the tree, and the
// facts the engine knew when it made it (design 5.1). It is safe for
// concurrent use.
type Snapshot struct {
	*tree.Snapshot
	// session is the session that published the view (publishView,
	// publishPlaceholder; the slice 5 plan's S5-31): SealedByThisDevice reads
	// this device's state and sees Close through it, and Commit's stale
	// check compares it with its own, a view of another session being
	// stale (the plan's 3.3). A view's tree reaches the session already,
	// through its history store (sessionStore, whose heldDir holds the
	// Vault), so in a view the reference keeps nothing more alive. The
	// placeholder's tree, over a store that holds no block, reaches
	// nothing, so through this field the placeholder now reaches the
	// session too, as S5-31 asks: a placeholder held past Close keeps the
	// closed Vault and what it holds in memory, as a view held past Close
	// already does.
	session                *Vault
	reportOnly, rebuilding bool
	// counts guards conflicts and losingFolders, which the first call of
	// conflictCounts counts for the view, once.
	counts                   sync.Once
	conflicts, losingFolders int
}

// conflictCounts returns how many file nodes of the view have conflict
// heads and how many folder nodes a losing placement (F-205; M2R-28;
// Status.Conflicts and LosingFolders), counted once for the view, by the
// first call, through the tree's count, which builds no list
// (tree.Snapshot.ConflictCounts; the main Claude session's decisions J4 and
// J24 of 2026-12-15). It reads the view's memory alone, so Status, which
// never takes the gate, calls it.
func (s *Snapshot) conflictCounts() (conflicts, losingFolders int) {
	s.counts.Do(func() { s.conflicts, s.losingFolders = s.Snapshot.ConflictCounts() })
	return s.conflicts, s.losingFolders
}

// ReportOnly reports whether planning is report-only for this view (design
// 5.6): M3 writes nothing to the mirror and Commit nothing to the vault
// while it is. A local state file damaged in both copies, or of a newer
// schema, makes every view report-only until a newer build or accepting the
// folder ends it (design 6.1, "Versions"; the slice 4 plan's S4-7); so does
// a seen segment missing, or not delivered for Limits.Grace, while it is
// (F-222; Status.ReportOnly.Segments), and keys/ holding another vault's
// key files and none of this vault's, while it does (M2R-26;
// Status.ReportOnly.OtherVault); and so is the placeholder of a rebuild
// during the session (Rebuilding; S4-5).
func (s *Snapshot) ReportOnly() bool { return s.reportOnly }

// Rebuilding reports whether this view is the placeholder that a rebuild of
// the tree during the session publishes first (layout LR-13; the slice 4
// plan's 3.4, "Unpublish first"): an empty tree, report-only, whose Entry
// waits (an error of class wire.Waiting), so that M3 lets go of the views
// it holds of the old tree and waits for the rebuilt view, which the
// rebuild publishes next. Status.Rebuilding says the same.
func (s *Snapshot) Rebuilding() bool { return s.rebuilding }

// SealedByThisDevice reports whether version v of node n is in a segment
// this device sealed (R7-13; F-228's "own"), from that segment's facts
// file, read by state's read that never repairs, so it writes nothing (the
// slice 5 plan's S5-4 and question P-4). It never takes the gate; it finds
// the version as Entry does, so it waits while the engine holds the bound
// of history queries (the main Claude session's decision J26 of
// 2026-12-15). It answers false when no facts file exists; a damaged or
// unreadable facts file gives an error, the placeholder of a rebuild an
// error of class wire.Waiting, and a call after Close ErrClosed (S5-4).
//
// Not built yet: it reads nothing and gives an error that says so (the
// plan's sub-step 2).
func (s *Snapshot) SealedByThisDevice(n format.NodeID, v format.VersionID) (bool, error) {
	return s.SealedByThisDeviceContext(context.Background(), n, v)
}

// SealedByThisDeviceContext is SealedByThisDevice, but its wait for the
// bound of history queries ends when ctx ends, with ctx's error, wrapped
// (the main Claude session's decision H1, as for EntryContext; the slice 5
// plan's S5-4).
//
// Not built yet: it reads nothing and gives an error that says so (the
// plan's sub-step 2). Until then both forms give one text, which names
// Snapshot.SealedByThisDevice.
func (s *Snapshot) SealedByThisDeviceContext(ctx context.Context, n format.NodeID, v format.VersionID) (bool, error) {
	return false, notBuilt("Snapshot.SealedByThisDevice")
}

// errNoHistory: a session that appended nothing has no history file, so
// no block to read (sessionStore).
var errNoHistory = errors.New("engine: the session has no history file yet")
