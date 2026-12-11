// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/binary"
	"slices"
	"sync/atomic"
)

// arenaPageSize is the size of one page of the name arena (layout 2.2).
const arenaPageSize = 64 << 10

// arenaPage is one page of the name arena. hwm is the high-water mark: the
// bytes some snapshot has claimed. Bytes below a snapshot's own length
// never change, so readers need no lock.
type arenaPage struct {
	hwm  atomic.Int32
	data [arenaPageSize]byte
}

// arena holds stored names as a uvarint length and the bytes, in
// append-only pages (layout 2.2). A name's offset is its page number times
// 65,536 plus its place in the page; no name crosses a page. Each snapshot
// records its own length; a call appends in place only after claiming the
// space with a compare-and-swap of the page's high-water mark, so a merge
// of an older snapshot copies the tail page instead of writing where a
// newer one wrote (layout 4).
type arena struct {
	pages []*arenaPage
	used  int32 // bytes this arena uses in its last page
}

// fork returns an arena that shares every page of a.
func (a *arena) fork() arena {
	return arena{pages: slices.Clone(a.pages), used: a.used}
}

// arenaPages is how many pages a name's offset reaches: its page number
// has 16 bits.
const arenaPages = 1 << 16

// add stores name, at most maxName bytes, and returns its offset. Past the
// last page an offset reaches, about 4 GiB of names, which only a session
// that merges that much gets to, since Decode keeps only the names in use,
// it panics rather than give an offset that wraps onto another name
// (finding hostile/arena-offset-wrap; layout section 9, "Long sessions").
func (a *arena) add(name string) uint32 {
	n := int32(binary.PutUvarint(make([]byte, binary.MaxVarintLen64), uint64(len(name))) + len(name))
	if len(a.pages) == 0 || a.used+n > arenaPageSize {
		if len(a.pages) == arenaPages {
			panic("tree: the name arena is full: its offsets reach 65,536 pages of 64 KiB")
		}
		a.pages = append(a.pages, new(arenaPage))
		a.used = 0
	}
	last := len(a.pages) - 1
	pg := a.pages[last]
	if !pg.hwm.CompareAndSwap(a.used, a.used+n) {
		c := new(arenaPage)
		copy(c.data[:a.used], pg.data[:a.used])
		c.hwm.Store(a.used + n)
		a.pages[last], pg = c, c
	}
	off := uint32(last)<<16 | uint32(a.used)
	k := binary.PutUvarint(pg.data[a.used:], uint64(len(name)))
	copy(pg.data[a.used+int32(k):], name)
	a.used += n
	return off
}

// bytes returns the stored bytes of the name at off. The caller must not
// change them.
func (a *arena) bytes(off uint32) []byte {
	d := a.pages[off>>16].data[off&0xffff:]
	n, k := binary.Uvarint(d)
	return d[k : k+int(n) : k+int(n)]
}

// get returns the name at off.
func (a *arena) get(off uint32) string { return string(a.bytes(off)) }
