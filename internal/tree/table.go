// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"hash/maphash"
	"slices"
)

// pageRows is the number of rows in one page of a row table (M2 design
// 3.6; layout 2.1).
const pageRows = 1024

// table is a column of fixed-size rows in pages of pageRows, copied on
// write (layout 2.1, 4). A snapshot holds pointers to its pages; a change
// copies a page the first time a call changes it, and changes it in place
// for the rest of that call, so other snapshots' pages stay as they were.
// R holds no Go pointer, so the collector never scans a page.
//
// owned marks the pages this table may change in place: those it made or
// copied since fork. A published snapshot's tables are never changed
// again; the next call forks them.
type table[R any] struct {
	pages []*[pageRows]R
	n     uint32
	owned []bool
}

// fork returns a table that shares every page of t and owns none.
func (t *table[R]) fork() table[R] {
	return table[R]{pages: slices.Clone(t.pages), n: t.n, owned: make([]bool, len(t.pages))}
}

// len returns the number of rows.
func (t *table[R]) len() uint32 { return t.n }

// at returns row i for reading. The caller must not write through it.
func (t *table[R]) at(i uint32) *R { return &t.pages[i/pageRows][i%pageRows] }

// mut returns row i for writing, first copying its page if t does not own
// it.
func (t *table[R]) mut(i uint32) *R {
	p := i / pageRows
	if !t.owned[p] {
		c := *t.pages[p]
		t.pages[p] = &c
		t.owned[p] = true
	}
	return &t.pages[p][i%pageRows]
}

// truncate keeps the first n rows, n at most len(); pages past them stay
// allocated, and rows added later are copied into them on write.
func (t *table[R]) truncate(n uint32) { t.n = min(t.n, n) }

// shrink keeps the first n rows, n at most len(), lets go of the pages
// past them and clears the rest of the last page, so that the memory of
// the rows it drops is freed. Only Finish shrinks a table, whose pages it
// owns (evictBuilt).
func (t *table[R]) shrink(n uint32) {
	t.truncate(n)
	k := int((t.n + pageRows - 1) / pageRows)
	clear(t.pages[k:])
	t.pages, t.owned = t.pages[:k], t.owned[:k]
	var zero R
	for i := t.n; i < uint32(k)*pageRows; i++ {
		*t.mut(i) = zero
	}
}

// add appends r and returns its row number.
func (t *table[R]) add(r R) uint32 {
	i := t.n
	if i%pageRows == 0 && int(i/pageRows) == len(t.pages) {
		t.pages = append(t.pages, new([pageRows]R))
		t.owned = append(t.owned, true)
	}
	*t.mut(i) = r
	t.n++
	return i
}

// sparseTable is a column of uint32 values by row in pages of pageRows,
// copied on write as table's are, where a page that holds only zeros may
// be missing: a row of a missing page, or past the last page, reads 0, and
// a page is made the first time a row of it is set to another value. So a
// column that is 0 for most rows takes memory only for the pages of the
// others (the chunk rows' places, Snapshot.cplace).
type sparseTable struct {
	pages []*[pageRows]uint32
	owned []bool
}

// fork returns a column that shares every page of t and owns none.
func (t *sparseTable) fork() sparseTable {
	return sparseTable{pages: slices.Clone(t.pages), owned: make([]bool, len(t.pages))}
}

// get returns row i's value.
func (t *sparseTable) get(i uint32) uint32 {
	if p := int(i / pageRows); p < len(t.pages) && t.pages[p] != nil {
		return t.pages[p][i%pageRows]
	}
	return 0
}

// set sets row i's value to v, first making its page, or copying it if t
// does not own it.
func (t *sparseTable) set(i, v uint32) {
	p := int(i / pageRows)
	if v == 0 && (p >= len(t.pages) || t.pages[p] == nil) {
		return
	}
	for p >= len(t.pages) {
		t.pages, t.owned = append(t.pages, nil), append(t.owned, false)
	}
	switch {
	case t.pages[p] == nil:
		t.pages[p], t.owned[p] = new([pageRows]uint32), true
	case !t.owned[p]:
		c := *t.pages[p]
		t.pages[p], t.owned[p] = &c, true
	}
	t.pages[p][i%pageRows] = v
}

// made returns how many pages t holds.
func (t *sparseTable) made() int {
	n := 0
	for _, pg := range t.pages {
		if pg != nil {
			n++
		}
	}
	return n
}

// idxPages is the number of pages of a hash index (layout 2.2).
const idxPages = 256

// idxMinSlots is the size of a page's first slot array.
const idxMinSlots = 8

// idxSeed seeds the hash indexes. It is drawn per process, so nobody can aim
// ids at one page; nothing saved depends on it, since Decode rebuilds the
// indexes (layout 2.2).
var idxSeed = maphash.MakeSeed()

// hashIndex maps ids to row numbers: 256 pages of uint32 slots holding a row
// number plus one (0 is an empty slot), with open addressing by linear
// probing, each page at most three quarters full and grown and copied on
// its own (layout 2.2). The index holds no ids: a caller compares the id in
// the row a slot names. Several rows may share an id, as one version id
// may be a head of two nodes in a merge of entries no record can be
// (condition LR-11): each has its own slot, and each finds them all. Rows
// that share a key share its probe chain, so each costs a read of the
// others to insert or remove: the chunk index keeps at most chunkChain
// rows of one chunk id on one chain (indexChunk), and Decode refuses a
// version id that is a head of two nodes (finding
// hostile/chunk-index-equal-ids).
type hashIndex struct {
	pages [idxPages]*idxPage
	owned [idxPages]bool
}

// idxPage is one page of a hash index.
type idxPage struct {
	slots []uint32 // a power of two in length
	count int
}

// fork returns an index that shares every page of x and owns none.
func (x *hashIndex) fork() hashIndex { return hashIndex{pages: x.pages} }

// hashBytes hashes an id for a hash index.
func hashBytes(b []byte) uint64 { return maphash.Bytes(idxSeed, b) }

// split returns the page and the first slot of hash h in a page of size
// slots.
func split(h uint64, slots int) (page int, slot int) {
	return int(h >> 56), int(h) & (slots - 1)
}

// indexProbes, when not nil, is called with how many slots an operation
// on a hash index read. Only tests set it (export_test.go), to count them
// (finding hostile/chunk-index-equal-ids).
var indexProbes func(n int)

// each calls fn with the row of every slot in h's probe chain, in probe
// order, until fn returns false. The chain holds every row inserted with
// hash h, and possibly rows of other hashes.
func (x *hashIndex) each(h uint64, fn func(row uint32) bool) {
	pg := x.pages[h>>56]
	if pg == nil {
		return
	}
	mask := len(pg.slots) - 1
	n := 1
	for i := int(h) & mask; pg.slots[i] != 0; i = (i + 1) & mask {
		if !fn(pg.slots[i] - 1) {
			break
		}
		n++
	}
	if indexProbes != nil {
		indexProbes(n)
	}
}

// find returns the first row in h's probe chain for which match is true.
func (x *hashIndex) find(h uint64, match func(row uint32) bool) (uint32, bool) {
	var found uint32
	ok := false
	x.each(h, func(row uint32) bool {
		if match(row) {
			found, ok = row, true
			return false
		}
		return true
	})
	return found, ok
}

// own returns page p for writing, copying it first if x does not own it.
func (x *hashIndex) own(p int) *idxPage {
	pg := x.pages[p]
	switch {
	case pg == nil:
		pg = &idxPage{slots: make([]uint32, idxMinSlots)}
	case !x.owned[p]:
		pg = &idxPage{slots: slices.Clone(pg.slots), count: pg.count}
	}
	x.pages[p], x.owned[p] = pg, true
	return pg
}

// insert adds row under hash h. hashOf gives the hash of any row already
// in the index, for growing a page.
func (x *hashIndex) insert(h uint64, row uint32, hashOf func(row uint32) uint64) {
	p, _ := split(h, 1)
	pg := x.own(p)
	if (pg.count+1)*4 > len(pg.slots)*3 {
		old := pg.slots
		pg.slots = make([]uint32, 2*len(old))
		for _, v := range old {
			if v != 0 {
				pg.place(hashOf(v-1), v)
			}
		}
	}
	pg.place(h, row+1)
	pg.count++
}

// place puts slot value v in the first empty slot of h's chain.
func (pg *idxPage) place(h uint64, v uint32) {
	mask := len(pg.slots) - 1
	i := int(h) & mask
	n := 1
	for pg.slots[i] != 0 {
		i = (i + 1) & mask
		n++
	}
	pg.slots[i] = v
	if indexProbes != nil {
		indexProbes(n)
	}
}

// remove takes row, inserted under hash h, out of the index and reports
// whether it was there. Later slots of the chain move back, so every probe
// chain stays whole (condition LR-11). hashOf is as for insert.
func (x *hashIndex) remove(h uint64, row uint32, hashOf func(row uint32) uint64) bool {
	p, _ := split(h, 1)
	if x.pages[p] == nil {
		return false
	}
	pg := x.pages[p]
	mask := len(pg.slots) - 1
	i := int(h) & mask
	n := 1
	for ; pg.slots[i] != row+1; i = (i + 1) & mask {
		if pg.slots[i] == 0 {
			if indexProbes != nil {
				indexProbes(n)
			}
			return false
		}
		n++
	}
	pg = x.own(p)
	for j := (i + 1) & mask; pg.slots[j] != 0; j = (j + 1) & mask {
		n++
		k := int(hashOf(pg.slots[j]-1)) & mask
		// The slot at j may move back to i only if its home k does not
		// lie cyclically in (i, j].
		if (j > i && (k <= i || k > j)) || (j < i && k <= i && k > j) {
			pg.slots[i] = pg.slots[j]
			i = j
		}
	}
	pg.slots[i] = 0
	pg.count--
	if indexProbes != nil {
		indexProbes(n)
	}
	return true
}
