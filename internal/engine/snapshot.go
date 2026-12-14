// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"

	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// Snapshot is the engine's immutable view of the vault: the tree, and the
// facts the engine knew when it made it (design 5.1). It is safe for
// concurrent use.
type Snapshot struct {
	*tree.Snapshot
	reportOnly bool
}

// ReportOnly reports whether planning is report-only for this view (design
// 5.6): M3 writes nothing to the mirror and Commit nothing to the vault
// while it is. A local state file damaged in both copies, or of a newer
// schema, makes every view report-only until a newer build or accepting the
// folder ends it (design 6.1, "Versions"; the slice 4 plan's S4-7); so does
// a seen segment missing, or not delivered for Limits.Grace, while it is
// (F-222; Status.ReportOnly.Segments), and keys/ holding another vault's
// key files and none of this vault's, while it does (M2R-26;
// Status.ReportOnly.OtherVault).
func (s *Snapshot) ReportOnly() bool { return s.reportOnly }

// errNoHistory: a session that appended nothing has no history file, so
// no block to read (sessionStore).
var errNoHistory = errors.New("engine: the session has no history file yet")
