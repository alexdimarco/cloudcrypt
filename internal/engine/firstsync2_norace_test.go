// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !race

package engine

// raceBuild says that the test binary runs with the race detector, which it
// does not here: TestOpenThatBuildsFailsOnHistoryFailure fails each append
// and five reads of every Open under test. A build with the race detector
// samples those of its year of large puts (firstsync2_race_test.go).
const raceBuild = false
