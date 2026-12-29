// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// WriteStop says why the vault takes no writes now; nothing was written
// (design 4.1). Status lists every stop that holds (5.8), and Commit
// refuses with one before it writes anything (4.2).
type WriteStop struct {
	Reason StopReason
	// Detail is for logs and doctor. It never names a file (5.8).
	Detail string
}

// StopReason is why the vault takes no writes (design 4.1, 4.2).
type StopReason uint8

// The reasons of design 4.1, and StopKeyFilesOverBudget, which the slice 4
// plan adds (its 5.4, Rule C; decision Q2).
const (
	// StopLockedNewKey: a key file of the vault that the device cannot
	// authenticate claims a newer fileGen or key generation (F-082, F-224;
	// 7.1).
	StopLockedNewKey StopReason = iota + 1
	// StopLockedWeakerSettings: as StopLockedNewKey, for a file whose
	// password slot this build's floor refused (F-191).
	StopLockedWeakerSettings
	// StopLockedOtherBuild: a key file of another build, after the device
	// authenticated a key file of the vault (F-165).
	StopLockedOtherBuild
	// StopReportOnly: a seen segment is missing, or the folder holds
	// another vault, so planning is report-only (F-222; 5.6). Status lists
	// it while the sentinel's verdict or the other-vault fact holds the view
	// report-only (the main Claude session's decision E5 of 2026-12-14); a
	// local state file damaged or newer, which also holds it report-only,
	// has stops of its own.
	StopReportOnly
	// StopOlderVault: an older vault is being served (F-223; 7.1).
	StopOlderVault
	// StopNeedsNewerWriter: the effective minWriter is above this build's
	// level (F-189).
	StopNeedsNewerWriter
	// StopNewerFormat: an admitted segment holds a record of a newer format
	// (F-036).
	StopNewerFormat
	// StopStateNewer: a local state file is of a newer schema (6.1).
	StopStateNewer
	// StopStateDamaged: both copies of a durable local state file are
	// damaged (6.1, M2R-25).
	StopStateDamaged
	// StopCreateOnlyUnsupported: the vault folder cannot make create-only
	// writes (F-157).
	StopCreateOnlyUnsupported
	// StopLayout: an entry stands in the place of keys/, packs/ or log/
	// (F-198).
	StopLayout
	// StopProviderFull: a write failed for lack of space (7.5, M2-D67).
	StopProviderFull
	// StopKeyFilesOverBudget: a key file of a key that is not superseded
	// authenticated, but is not recorded, since recording it would pass the
	// budget of key files kept in anchors and keyfiles (the slice 4 plan's
	// Rule C). A key replacement is recorded whatever the budget says, so
	// the owner's replacement ends it.
	StopKeyFilesOverBudget
)
