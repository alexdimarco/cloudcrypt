// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !race

package tree

// switchRootBytes is the most TestReleaseModeSwitchAllocation lets the
// placement of a switch of the release set's mode over 20,000 orphan roots
// allocate a root in a build without the race detector: 207.2 bytes a root
// with Go 1.26.0 and 215.2 with 1.26.11 [measured, darwin/arm64]; 377 at
// commit 5e12f67 [judgement: the bound, so that a new Go version has
// room]. A build with the race detector has its own bound
// (releasemode_race_test.go).
const switchRootBytes = 256
