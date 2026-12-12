// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build cloudcrypt_plant_tree_bug

package tree

// FuzzMerge's planted bug (M2 design 11.5): built with this tag, the fast
// path drops the pending names and waiting discards a node had,
// so a version that arrives after a record naming it can become a head.
// A 30-second run of the fuzzer is to find an input that shows it:
//
//	go test -tags cloudcrypt_plant_tree_bug -run '^$' -fuzz '^FuzzMerge$' -fuzztime 30s -fuzzminimizetime=1s -parallel=4 ./internal/tree -args -test.fuzzcachedir=<an empty folder>
//
// So run, each from an empty fuzz cache, it found one in 9 of 10 runs, at
// 1 to 26 seconds, where it found one in 7 of 10 before the seeds of
// fuzzMergeNearPlant were added (finding
// tests/fuzz-plant-signals-not-reliable) [measured on 2026-12-11 on an
// Apple M4 Max]. Run so again at commit 2c727ee, where checkEntry refuses
// the base lists the record decoder refuses and the fuzz input's decoder
// gives a move or a delete with no base an id no record has (commit
// e9082d2), it found one in 8 of 10 runs, at 1 to 29 seconds [measured on
// 2026-12-12 on that Mac, under a load average of 4 to 11 from other
// work]. A hosted runner, whose cores are slower [judgement], may find one
// less often. No other build sets the switch, so plain runs and CI never
// plant it.
func init() { plantTreeBug = true }
