// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package state holds device-local state: anchors, the seen-segment set, the
// vault-folder sentinel, the merged-tree cache and the mirror state table.
// It is versioned, rebuildable and never authoritative (design 6.6, 7.2.1,
// 8.6).
package state
