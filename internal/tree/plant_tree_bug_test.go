// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build cloudcrypt_plant_tree_bug

package tree

// FuzzMerge's planted bug (M2 design 11.5): built with this tag, the fast
// path drops the pending names, waiting discards and holders a node had,
// so a version that arrives after a record naming it can become a head.
// One 30-second run of the fuzzer must find an input that shows it:
//
//	go test -tags cloudcrypt_plant_tree_bug -run '^$' -fuzz '^FuzzMerge$' -fuzztime 30s ./internal/tree
//
// No other build sets the switch, so plain runs and CI never plant it.
func init() { plantTreeBug = true }
