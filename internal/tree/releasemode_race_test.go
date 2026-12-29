// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build race

package tree

// switchRootBytes is the most TestReleaseModeSwitchAllocation lets the
// placement of a switch of the release set's mode over 20,000 orphan roots
// allocate a root in a build with the race detector, which allocates more
// than one without it (releasemode_norace_test.go): 239.2 bytes a root
// with Go 1.26.0 and with 1.26.11, where a build without it gives 207.2
// and 215.2 [measured, darwin/arm64, five and three runs]. With the bound
// of a build without the race detector, 256, that left 7% room (finding
// switch-alloc-bound-thin-under-race of the review of the orphans
// placement; the main Claude session's decision J80 of 2026-12-26)
// [judgement: about the room that bound leaves over 207.2, 24%; the
// test's Break-it-by lines still fail under the race detector, at 335.0
// and 330.0 bytes a root and 62,400 bytes for one root, measured].
const switchRootBytes = 296
