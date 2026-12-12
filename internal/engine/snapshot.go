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
// folder ends it (design 6.1, "Versions"; the slice 4 plan's S4-7).
func (s *Snapshot) ReportOnly() bool { return s.reportOnly }

// errNoHistory: a session that merged nothing has no history file to read.
var errNoHistory = errors.New("engine: the session has no history file yet")

// noHistory is the tree.Store of a view that holds no record, as Open
// publishes it until the tree is loaded or merged (the slice 4 plan's 3.4).
// Every read and append fails, which the tree wraps as tree.ErrStore; a
// view of no record reads nothing.
type noHistory struct{}

func (noHistory) Read(tree.Ref) ([]byte, error)           { return nil, errNoHistory }
func (noHistory) Append([][]byte) ([]tree.Ref, error)     { return nil, errNoHistory }
func (noHistory) Scan(func(tree.Ref, []byte) error) error { return nil }
