// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build race

package engine

// raceBuild says that the test binary runs with the race detector, under
// which TestOpenThatBuildsFailsOnHistoryFailure fails, of its year of large
// puts, the first append of each part of the Open under test and every
// read from the first on, rather than each append and five reads: with
// every one it took 944 s with the race detector, against 84 s without it
// [measured, darwin/arm64, Go 1.26.0], where CI's race job gives a test
// binary 45 minutes and ran the engine's tests 3.2 to 5.4 times slower
// than this machine (.github/workflows/ci.yml) [judgement: the sample
// still runs each failure path of that year's Builder under the race
// detector, and the build without it runs every append]. Its small year
// runs every failure in both builds (firstsync2_norace_test.go).
const raceBuild = true
