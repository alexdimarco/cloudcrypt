// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The Bloom filter over the record ids in the store (layout 2.2): blocks of
// 512 bits, 7 probes in one block per id, 14 bits per id of capacity, built
// for twice the stored count, in 256 pages copied on write.
const (
	bloomPages      = 256
	bloomBlockWords = 8 // 512 bits
	bloomProbes     = 7
	bloomBitsPerID  = 14
)

// bloom answers "certainly absent" or "maybe present" for a record id, and
// never answers "absent" for an id it holds. Its probes come from the id's
// own bytes through a fixed mix, never from a per-process seed, so a filter
// saved in the cache answers the same after a restart (condition LR-8).
type bloom struct {
	pages    [bloomPages][]uint64
	owned    [bloomPages]bool
	perPage  uint64 // blocks in each page
	capacity uint64 // ids it was built for
	// count is the number of ids added, those added to a saturated filter
	// included, so that Spill builds the filter again for twice as many
	// (finding concurrency/bloom-rebuild-after-empty-builder-sized-for-two).
	count uint64
	// saturated says an id was added to a filter built for none, which
	// then answers "maybe" for every id.
	saturated bool
}

// newBloom returns an empty filter built for capacity ids. A filter built
// for none holds nothing and answers "absent" for every id.
func newBloom(capacity uint64) bloom {
	f := bloom{capacity: capacity, perPage: bloomPerPage(capacity)}
	if f.perPage == 0 {
		return f
	}
	for p := range f.pages {
		f.pages[p] = make([]uint64, f.perPage*bloomBlockWords)
		f.owned[p] = true
	}
	return f
}

// bloomPerPage returns the blocks in each page of a filter built for
// capacity ids.
func bloomPerPage(capacity uint64) uint64 {
	blocks := (capacity*bloomBitsPerID + 511) / 512
	return (blocks + bloomPages - 1) / bloomPages
}

// maxBloomIDs is the capacity of the largest filter Decode reads back,
// which takes capBloom bytes: the Builder and Spill never build a larger
// one, so that Encode never writes a filter Decode refuses, and a count
// read from a cache never sizes one past it (finding
// hostile/encode-past-decode-caps). Once the Store holds more than half as
// many ids, about 19.2 million, far past the design's year, the filter
// holds more ids than it was built for and answers "maybe present" more
// often, which costs reads of the Store, never a wrong answer.
const maxBloomIDs = capBloomPerPage * bloomPages * 512 / bloomBitsPerID

// bloomFor returns the capacity of the filter the Builder and Spill build
// for ids ids: twice as many (layout 2.2), and at most maxBloomIDs.
func bloomFor(ids uint64) uint64 { return min(ids, maxBloomIDs/2) * 2 }

// fork returns a filter that shares every page of f and owns none.
func (f *bloom) fork() bloom {
	g := *f
	g.owned = [bloomPages]bool{}
	return g
}

// mix64 is the finalizer of SplitMix64, a fixed bijection that spreads the
// bits of x.
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

// probes returns the page, the block within it, and 64 bits from which the
// 7 bit positions are taken, for id.
func (f *bloom) probes(id *format.VersionID) (page, block int, bitsrc uint64) {
	a := binary.BigEndian.Uint64(id[0:8]) ^ binary.BigEndian.Uint64(id[16:24])
	b := binary.BigEndian.Uint64(id[8:16]) ^ binary.BigEndian.Uint64(id[24:32])
	h1, h2 := mix64(a), mix64(b^0x9e3779b97f4a7c15)
	n, _ := bits.Mul64(h1, f.perPage*bloomPages)
	return int(n / f.perPage), int(n % f.perPage), h2
}

// add records id.
func (f *bloom) add(id *format.VersionID) {
	f.count++
	if f.perPage == 0 {
		f.saturated = true
		return
	}
	p, blk, src := f.probes(id)
	if !f.owned[p] {
		f.pages[p] = slices.Clone(f.pages[p])
		f.owned[p] = true
	}
	words := f.pages[p][blk*bloomBlockWords : (blk+1)*bloomBlockWords]
	for i := range bloomProbes {
		bit := (src >> (9 * i)) & 511
		words[bit/64] |= 1 << (bit % 64)
	}
}

// mayContain reports false when id is certainly not in the filter.
func (f *bloom) mayContain(id *format.VersionID) bool {
	if f.perPage == 0 {
		return f.saturated
	}
	p, blk, src := f.probes(id)
	words := f.pages[p][blk*bloomBlockWords : (blk+1)*bloomBlockWords]
	for i := range bloomProbes {
		bit := (src >> (9 * i)) & 511
		if words[bit/64]&(1<<(bit%64)) == 0 {
			return false
		}
	}
	return true
}
