// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/store"
)

// writeStops holds the stops that only a failed write of the vault folder
// sets (the slice 5 plan's 2.3 and S5-13), each with the time of the failed
// write that set it, which Status gives as WriteStop.Since (design 5.8;
// S5-18): "provider full" (StopProviderFull; design 7.5, M2-D67), set by a
// write that fails for lack of space (store.ErrNoSpace), and "create-only
// writes unsupported" (StopCreateOnlyUnsupported; F-157), set by a write
// that gives store.ErrCreateOnlyUnsupported. The session keeps them in
// memory, so a restart tries again (S5-13). It replaces the value whole
// under the gate, and Status reads it without the gate.
type writeStops struct {
	// full and createOnly are the times of the failed writes that set the
	// two stops, zero while a stop is not set. A stop keeps the time of the
	// write that set it while it lasts.
	full, createOnly time.Time
}

// stops returns the write stops w holds, in the order of StopReason, each
// with its Since. Detail names no file (5.8).
func (w *writeStops) stops() []WriteStop {
	var out []WriteStop
	if !w.createOnly.IsZero() {
		out = append(out, WriteStop{Reason: StopCreateOnlyUnsupported, Detail: "the vault folder's file system cannot make create-only writes", Since: w.createOnly})
	}
	if !w.full.IsZero() {
		out = append(out, WriteStop{Reason: StopProviderFull, Detail: "a write to the vault folder failed for lack of space", Since: w.full})
	}
	return out
}

// noteWriteStop sets the stop that err, a failed write of the vault folder,
// gives, as of now (the slice 5 plan's 3.1 step 11.5 and S5-18): "provider
// full" for store.ErrNoSpace, "create-only writes unsupported" for
// store.ErrCreateOnlyUnsupported, each with now as its Since unless it is
// set already, and StopLayout for store.ErrLayout, which slice 4's layout
// check holds (Vault.layout) until a check passes again, its Since zero as
// for the stops slice 4 sets. It is called under the gate.
func (v *Vault) noteWriteStop(err error, now time.Time) {
	if errors.Is(err, store.ErrLayout) {
		v.layout.Store(true)
	}
	var w writeStops
	if p := v.wstops.Load(); p != nil {
		w = *p
	}
	switch {
	case errors.Is(err, store.ErrNoSpace) && w.full.IsZero():
		w.full = now
	case errors.Is(err, store.ErrCreateOnlyUnsupported) && w.createOnly.IsZero():
		w.createOnly = now
	default:
		return
	}
	v.wstops.Store(&w)
}
