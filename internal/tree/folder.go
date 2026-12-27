// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
)

// folderEntry is one entry of the folder index (layout 2.2), 16 bytes: a
// shown node, the folder it shows in (the root's row, Recovered's or a
// shown folder's), and the first 8 bytes of the SHA-256 of the collision
// key of the name it is shown under before any suffix. The index holds one
// entry per shown node, sorted by folder, hash, whether the node shows
// with a suffix, and node id (Snapshot.folderEntryCompare). There is no
// index by rendered name: a lookup goes by collision key (Snapshot.matches).
type folderEntry struct {
	folder uint32
	node   uint32
	hash   uint64
}

// folderPageRows is the number of entries one page of the folder index
// holds: 255 entries and the count make 4,088 bytes, which the allocator
// gives 4 KiB for [judgement: small pages, so that a merge which adds or
// removes an entry copies 4 KiB, and a page split by an insert wastes at
// most that].
const folderPageRows = 255

// folderPage is one page of the folder index: n entries, in order. A page
// never changes once an index holds it; a change replaces it.
type folderPage struct {
	n int
	e [folderPageRows]folderEntry
}

// folderIndex is the folder index (layout 2.2): its entries in order, in
// pages that split in two when they overflow and that a change copies
// before it changes them, so a merge that adds, moves or removes a few
// entries copies a few pages, and shares the others with the snapshot it
// came from. No page is empty. Decode and the Builder fill every page.
type folderIndex struct {
	pages []*folderPage
	// starts[i] is the index of pages[i]'s first entry, and
	// starts[len(pages)] is the number of entries.
	starts []uint32
}

// fork returns an index that shares every page of x. Its slices have no
// room past their ends, so a change to either index copies them first.
func (x *folderIndex) fork() folderIndex {
	return folderIndex{pages: slices.Clip(x.pages), starts: slices.Clip(x.starts)}
}

// len returns the number of entries.
func (x *folderIndex) len() uint32 {
	if len(x.starts) == 0 {
		return 0
	}
	return x.starts[len(x.starts)-1]
}

// pageOf returns the page that holds entry i.
func (x *folderIndex) pageOf(i uint32) int {
	return sort.Search(len(x.pages), func(p int) bool { return x.starts[p+1] > i })
}

// at returns entry i for reading. The caller must not write through it.
func (x *folderIndex) at(i uint32) *folderEntry {
	p := x.pageOf(i)
	return &x.pages[p].e[i-x.starts[p]]
}

// mut returns entry i for writing, first copying its page; only tests that
// damage a snapshot use it.
func (x *folderIndex) mut(i uint32) *folderEntry {
	p := x.pageOf(i)
	c := *x.pages[p]
	x.pages = slices.Clone(x.pages)
	x.pages[p] = &c
	return &c.e[i-x.starts[p]]
}

// add appends e, which must sort after every entry, filling the last page
// first; Decode and the Builder build an index with it.
func (x *folderIndex) add(e folderEntry) {
	if len(x.starts) == 0 {
		x.starts = append(x.starts, 0)
	}
	if k := len(x.pages); k == 0 || x.pages[k-1].n == folderPageRows {
		x.pages = append(x.pages, new(folderPage))
		x.starts = append(x.starts, x.len())
	}
	pg := x.pages[len(x.pages)-1]
	pg.e[pg.n] = e
	pg.n++
	x.starts[len(x.starts)-1]++
}

// search returns the first index whose entry pred holds for, or len() when
// none does. pred must be false and then true along the index.
func (x *folderIndex) search(pred func(e *folderEntry) bool) uint32 {
	p := sort.Search(len(x.pages), func(p int) bool {
		pg := x.pages[p]
		return pred(&pg.e[pg.n-1])
	})
	if p == len(x.pages) {
		return x.len()
	}
	pg := x.pages[p]
	return x.starts[p] + uint32(sort.Search(pg.n, func(j int) bool { return pred(&pg.e[j]) }))
}

// appendRange appends entries [lo, hi) to dst.
func (x *folderIndex) appendRange(dst []folderEntry, lo, hi uint32) []folderEntry {
	for lo < hi {
		p := x.pageOf(lo)
		pg := x.pages[p]
		j := lo - x.starts[p]
		k := min(uint32(pg.n), j+hi-lo)
		dst = append(dst, pg.e[j:k]...)
		lo += k - j
	}
	return dst
}

// apply removes the entries of removes, each in the index, and adds those
// of adds, none in it; both are sorted by cmp, the index's order. Only the
// pages they fall in change: each is copied with its changes, and split
// into pages of at most folderPageRows entries, evenly, when it overflows,
// or dropped when it empties.
func (x *folderIndex) apply(removes, adds []folderEntry, cmp func(a, b folderEntry) int) {
	if len(removes) == 0 && len(adds) == 0 {
		return
	}
	var pages []*folderPage
	var merged []folderEntry
	ri, ai := 0, 0
	for p, pg := range x.pages {
		last := pg.e[pg.n-1]
		rEnd := ri
		for rEnd < len(removes) && cmp(removes[rEnd], last) <= 0 {
			rEnd++
		}
		aEnd := len(adds)
		if p < len(x.pages)-1 {
			aEnd = ai
			for aEnd < len(adds) && cmp(adds[aEnd], last) < 0 {
				aEnd++
			}
		}
		if rEnd == ri && aEnd == ai {
			pages = append(pages, pg)
			continue
		}
		merged = mergeEntries(merged[:0], pg.e[:pg.n], removes[ri:rEnd], adds[ai:aEnd], cmp)
		pages = appendPages(pages, merged)
		ri, ai = rEnd, aEnd
	}
	if len(x.pages) == 0 {
		pages = appendPages(pages, adds)
		ai = len(adds)
	}
	if ri != len(removes) || ai != len(adds) {
		panic(fmt.Sprintf("tree: folder index change: %d of %d removals and %d of %d additions placed", ri, len(removes), ai, len(adds)))
	}
	starts := make([]uint32, len(pages)+1)
	for i, pg := range pages {
		starts[i+1] = starts[i] + uint32(pg.n)
	}
	x.pages, x.starts = pages, starts
}

// mergeEntries appends to dst the entries of es, less those of removes,
// with those of adds, in order. Every entry of removes must be in es.
func mergeEntries(dst, es, removes, adds []folderEntry, cmp func(a, b folderEntry) int) []folderEntry {
	for _, e := range es {
		if len(removes) > 0 && removes[0] == e {
			removes = removes[1:]
			continue
		}
		for len(adds) > 0 && cmp(adds[0], e) < 0 {
			dst, adds = append(dst, adds[0]), adds[1:]
		}
		dst = append(dst, e)
	}
	if len(removes) > 0 {
		panic(fmt.Sprintf("tree: folder index change: an entry to remove is not in its page: %+v", removes[0]))
	}
	return append(dst, adds...)
}

// appendPages appends es to pages as new pages of at most folderPageRows
// entries each, as even as can be; none for no entries.
func appendPages(pages []*folderPage, es []folderEntry) []*folderPage {
	k := (len(es) + folderPageRows - 1) / folderPageRows
	for i := range k {
		part := es[i*len(es)/k : (i+1)*len(es)/k]
		pg := &folderPage{n: len(part)}
		copy(pg.e[:], part)
		pages = append(pages, pg)
	}
	return pages
}

// newFolderIndex returns an index of es, in order, in full pages.
func newFolderIndex(es []folderEntry) folderIndex {
	var x folderIndex
	for _, e := range es {
		x.add(e)
	}
	return x
}

// folderSpan returns the index range [lo, hi) of folder row f's entries.
func (s *Snapshot) folderSpan(f uint32) (lo, hi uint32) {
	lo = s.folders.search(func(e *folderEntry) bool { return e.folder >= f })
	hi = s.folders.search(func(e *folderEntry) bool { return e.folder > f })
	return lo, hi
}

// hashSpan returns the index range [lo, hi) of folder row f's entries whose
// key hash is h.
func (s *Snapshot) hashSpan(f uint32, h uint64) (lo, hi uint32) {
	lo = s.folders.search(func(e *folderEntry) bool { return e.folder > f || e.folder == f && e.hash >= h })
	hi = s.folders.search(func(e *folderEntry) bool { return e.folder > f || e.folder == f && e.hash > h })
	return lo, hi
}

// idSpan returns the index range [lo, hi) of folder row f's entries whose
// key hash is h, whose node shows with a suffix, and whose node id begins
// with prefix, at most 16 bytes: the entries of one hash whose nodes show
// with a suffix follow those that show with none, in order of node id, so
// those are next to each other.
func (s *Snapshot) idSpan(f uint32, h uint64, prefix []byte) (lo, hi uint32) {
	after := func(e *folderEntry, past bool) bool {
		switch {
		case e.folder != f:
			return e.folder > f
		case e.hash != h:
			return e.hash > h
		case s.nodes.at(e.node).suffix == 0:
			return false
		}
		c := bytes.Compare(s.nodes.at(e.node).id[:len(prefix)], prefix)
		return c > 0 || !past && c == 0
	}
	lo = s.folders.search(func(e *folderEntry) bool { return after(e, false) })
	hi = s.folders.search(func(e *folderEntry) bool { return after(e, true) })
	return lo, hi
}

// folderEntries returns folder row f's entries, in order, in a slice made
// with room for them all: grown as it filled, the slice of Recovered's
// 197,500 entries was alive in two copies, 6.35 MiB, at a step of the
// memory benchmark's orphans case (the orphans profile's finding D7; the
// main Claude session's decision J79 of 2026-12-26).
func (s *Snapshot) folderEntries(f uint32) []folderEntry {
	lo, hi := s.folderSpan(f)
	return s.folders.appendRange(make([]folderEntry, 0, hi-lo), lo, hi)
}
