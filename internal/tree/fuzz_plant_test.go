// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build cloudcrypt_plant_cache_bug

package tree

import (
	"bufio"
	"fmt"
	"io"
)

// fuzzDecode is Decode with a planted bug, the signal of M2 design 11.5
// (Condition 14) that FuzzCacheDecode, and FuzzMergeAfterDecode, which
// decodes through it too, must find within one 30-second run of the
// fuzzer: it never checks the folder index against the nodes
// (checker.folders), so it accepts a folder entry that names a node row out
// of range, which no stage before needs, and only a later query reads, or
// whose hash or suffix is not its node's. Otherwise it takes Decode's
// steps (cache.go) in order, and ends as Decode does, through
// derivePlaced: a copy of that step here missed Recovered's name once it
// was kept (finding hostile/recovered-name-per-stat), so that every seed
// of FuzzMergeAfterDecode failed on that, not on the plant. Only a build
// with -tags cloudcrypt_plant_cache_bug compiles it; it changes no code
// outside the tests.
func fuzzDecode(r io.Reader, max int64, st Store) (*Snapshot, CacheKey, error) {
	c := &cacheReader{r: bufio.NewReaderSize(r, 64<<10), max: max}
	if string(c.read(len(cacheMagic), "magic")) != cacheMagic || c.u8("format") != cacheFormat {
		c.fail("not a merged-tree cache of this format")
	}
	key := c.key()
	if c.err == nil && key.Code != CodeVersion {
		c.fail(fmt.Sprintf("written by tree code version %d, not %d", key.Code, CodeVersion))
	}
	s := &Snapshot{st: st, small: newSmallTables()}
	nameOffs := c.tables(s)
	c.smallTables(s, nameOffs)
	if c.err == nil {
		if _, err := c.r.ReadByte(); err != io.EOF {
			c.fail("bytes after the end")
		}
	}
	if c.err != nil {
		return nil, CacheKey{}, c.err
	}
	k := &checker{s: s, key: &key}
	// The planted bug: checkSnapshot's stages without k.folders.
	for _, stage := range []func(){k.nodes, k.deleted, k.heads, k.chunks, k.segments, k.overlay, k.lists, k.small, k.placement} {
		if stage(); k.err != nil {
			return nil, CacheKey{}, k.err
		}
	}
	s.derivePlaced()
	return s, key, nil
}
