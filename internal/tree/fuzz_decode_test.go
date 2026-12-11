// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !cloudcrypt_plant_cache_bug

package tree

import "io"

// fuzzDecode is the Decode that FuzzCacheDecode and FuzzMergeAfterDecode
// check: Decode itself. A build with -tags cloudcrypt_plant_cache_bug uses
// a Decode with a bug planted instead (fuzz_plant_test.go).
func fuzzDecode(r io.Reader, max int64, st Store) (*Snapshot, CacheKey, error) {
	return Decode(r, max, st)
}
