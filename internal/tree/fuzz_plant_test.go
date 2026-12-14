// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build cloudcrypt_plant_cache_bug

package tree

// The planted bug of FuzzCacheDecode and FuzzMergeAfterDecode, the signal
// of M2 design 11.5 (Condition 14) that each must find within one
// 30-second run of the fuzzer: built with this tag, Decode never checks the
// folder index against the nodes (checker.folders, through plantCacheBug),
// so it accepts a folder entry that names a node row out of range, which
// no stage before needs and only a later query reads, or whose hash or
// suffix is not its node's. Every other step is Decode's own, the
// re-decode of each target's round trip included, so the plant leaves out
// that one check and no other. A hand copy of Decode, which this file held
// before, missed a step of Decode's for four commits, so that every seed of
// FuzzMergeAfterDecode failed on that, not on the plant (finding
// cache/planted-decode-copy-unguarded). CI runs both targets' seeds in
// this build, where they pass by design, so a plant that no longer builds
// or that breaks a seed is caught. No other build sets the switch.
func init() { plantCacheBug = true }
