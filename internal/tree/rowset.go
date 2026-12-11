// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"cmp"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The working form of rows (layout condition LR-17): the rows the
// Builder buffers, the new rows of a merge, and the rows a chain read
// gives the slow path and the version queries. A row is fixed-size and
// free of Go pointers; its base ids and chunk list are held by range in
// its rowSet. Rows and base ids live in pages, so a set that grows, as a
// chain of 125,000 rows does while it is read, never copies what it holds;
// and a chain read keeps the chunk list only of its newest eagerRows rows,
// and of any other row whose content the result needs (rowSet.load), so a
// row of a long chain costs its 96 bytes and its base ids, not its chunk
// list as well.

// Where a row's chunk list is (row.list).
const (
	// listLoaded: whole, in rowSet.chunks.
	listLoaded uint8 = iota
	// listInBlock: left in its block by a chain read; chunk and nchunk say
	// where (rowSet.load).
	listInBlock
	// listPrefixes: in rowSet.chunks, but each entry's chunk id holds only
	// its first chunkPrefix bytes, as a head's chunk rows in memory keep it
	// (layout section 8, cut 1); the fast path seeds such rows, and the
	// whole list is in the block rowSet.blockOf names (rowSet.loadPrefixed).
	listPrefixes
)

// row is one stored row in its working form.
type row struct {
	id       format.VersionID
	written  int64
	modified int64
	size     uint64
	seg      uint32 // Home: the segment's row number
	index    uint32 // Home: the record's index in its segment
	parent   uint32 // put, move: index in rowSet.parents
	name     uint32 // put, move: index in rowSet.names
	ref      uint32 // where the base ids, or a discard's target, start in rowSet.ids
	nref     uint32
	// chunk and nchunk are the row's range in rowSet.chunks; for a row
	// whose chunk list a chain read left in its block (listInBlock), its
	// block's number in rowSet.blocks and where the list starts in that
	// block.
	chunk    uint32
	nchunk   uint32
	node     uint32 // the node's row number, for the Builder's buffer
	kind     format.RecordKind
	nodeKind format.NodeKind
	exec     bool
	list     uint8 // where the chunk list is: listLoaded, listInBlock or listPrefixes
}

// chunkEntry is one chunk-list entry of a row.
type chunkEntry struct {
	id     format.ChunkID
	object uint32 // index in rowSet.objects, for locations 0x01 and 0x03
	offset uint32 // location 0x01 only
	plain  uint32
	loc    format.ChunkLocation
}

// The pages of a rowSet: rows in pages of rowPageRows rows (96 KiB) and
// base ids in pages of idPageIDs ids (128 KiB). The first page of each
// starts small and doubles up to that, so a set of a few rows stays small
// and the first page's copies come to at most its own size.
const (
	rowPageShift = 10
	rowPageRows  = 1 << rowPageShift
	idPageShift  = 12
	idPageIDs    = 1 << idPageShift
)

// firstPage returns the room the first page of a rowSet's rows or ids
// takes to hold want of them, now holding room for had: at least twice
// had, at most a whole page of full.
func firstPage(want, had, full int) int {
	return min(max(want, 2*had), full)
}

// eagerRows is how many rows of a chain, newest first, a chain read keeps
// with their chunk lists [judgement: the heads of a node, whose content
// the slow path needs, are almost always among its newest rows]. It is a
// variable only so that tests can read every chain lazily.
var eagerRows = 1024

// rowPages holds rows in pages, which no growth copies.
type rowPages struct {
	pages [][]row
	n     int
}

func (p *rowPages) at(i int) *row { return &p.pages[i>>rowPageShift][i&(rowPageRows-1)] }

func (p *rowPages) push(r row) int {
	i := p.n
	k := i >> rowPageShift
	if k == len(p.pages) {
		c := 0
		if k > 0 {
			c = rowPageRows
		}
		p.pages = append(p.pages, make([]row, 0, c))
	}
	if k == 0 && len(p.pages[0]) == cap(p.pages[0]) {
		p.reserve(1)
	}
	p.pages[k] = append(p.pages[k], r)
	p.n++
	return i
}

// truncate keeps the first n rows; the pages stay for the rows that come
// next.
func (p *rowPages) truncate(n int) {
	if n >= p.n {
		return
	}
	p.n = n
	k := n >> rowPageShift
	for j := k + 1; j < len(p.pages); j++ {
		p.pages[j] = p.pages[j][:0]
	}
	if k < len(p.pages) {
		p.pages[k] = p.pages[k][:n&(rowPageRows-1)]
	}
}

// reserve makes room for n more rows in the first page, which otherwise
// grows by appending; the other pages are whole from the start.
func (p *rowPages) reserve(n int) {
	if p.n >= rowPageRows {
		return
	}
	if len(p.pages) == 0 {
		p.pages = append(p.pages, nil)
	}
	if want := min(p.n+n, rowPageRows); cap(p.pages[0]) < want {
		p.pages[0] = slices.Grow(p.pages[0], firstPage(want, cap(p.pages[0]), rowPageRows)-len(p.pages[0]))
	}
}

// idPages holds base ids in pages; the ids of one row are in one page.
// A position is the page's number times idPageIDs plus the offset in it.
type idPages struct {
	pages [][]format.VersionID
	next  uint32 // the next free position
}

// alloc returns the position of n new ids, all in one page, and the ids,
// which the caller fills.
func (p *idPages) alloc(n int) (uint32, []format.VersionID) {
	if n == 0 {
		return 0, nil
	}
	k, off := int(p.next>>idPageShift), int(p.next&(idPageIDs-1))
	if off+n > idPageIDs && off > 0 {
		k, off = k+1, 0
	}
	for k >= len(p.pages) {
		c := 0
		if len(p.pages) > 0 {
			c = idPageIDs
		}
		p.pages = append(p.pages, make([]format.VersionID, 0, c))
	}
	pg := p.pages[k][:off]
	if k == 0 && cap(pg) < off+n {
		pg = slices.Grow(pg, firstPage(off+n, cap(pg), idPageIDs)-off)
	}
	pg = pg[:off+n]
	p.pages[k] = pg
	pos := uint32(k<<idPageShift | off)
	p.next = pos + uint32(n)
	return pos, pg[off : off+n : off+n]
}

// reserve makes room for n more ids in the first page, which otherwise
// grows by appending.
func (p *idPages) reserve(n int) {
	if p.next >= idPageIDs {
		return
	}
	if len(p.pages) == 0 {
		p.pages = append(p.pages, nil)
	}
	if want := min(int(p.next)+n, idPageIDs); cap(p.pages[0]) < want {
		p.pages[0] = slices.Grow(p.pages[0], firstPage(want, cap(p.pages[0]), idPageIDs)-len(p.pages[0]))
	}
}

// get returns the n ids at position pos.
func (p *idPages) get(pos, n uint32) []format.VersionID {
	if n == 0 {
		return nil
	}
	off := pos & (idPageIDs - 1)
	return p.pages[pos>>idPageShift][off : off+n : off+n]
}

// chainBlock is a block of a chain read lazily: a Store reference, or the
// overlay block ov when it is not -1; and its table of objects, as the
// rowSet's indexes, which the rows' chunk lists name by number.
type chainBlock struct {
	ref     Ref
	ov      int32
	objects []uint32
}

// rowSpan says that the rows from first on, up to the next span's first,
// were read from, or written to, the block at, a hist value: a packed Store
// reference or an overlay tag.
type rowSpan struct {
	first int32
	at    uint64
}

// rowSet holds rows and their variable parts. Parent ids, names and object
// ids are kept once each.
type rowSet struct {
	rows    rowPages
	ids     idPages
	chunks  []chunkEntry
	parents []format.NodeID
	names   []string
	objects []wire.ObjectID

	parentAt map[format.NodeID]uint32
	nameAt   map[string]uint32
	objectAt map[wire.ObjectID]uint32

	// src is the snapshot whose Store and overlay hold the blocks of
	// blocks, those a chain read left chunk lists in, and of spans and
	// placed.
	src    *Snapshot
	blocks []chainBlock

	// spans and placed say which block holds each row, so that a head
	// stored from a row records the block its content row is in (layout
	// section 8, cuts 1 and 5): spans, in ascending order of first, for
	// the rows a chain read or a merge's new rows; placed for a row the
	// fast path seeded from a head in memory, with that head's content
	// block.
	spans  []rowSpan
	placed map[int32]uint64

	// bytes estimates the memory the set holds, for the Builder's buffer.
	bytes int
}

// Sizes the rowSet's estimate counts [judgement]: a row takes 96 bytes and
// a chunk entry 48 on a 64-bit system, and a map entry about 48 bytes
// beside its key.
const (
	rowBytes      = 96
	chunkBytes    = 48
	mapEntryBytes = 48
)

// len returns the number of rows.
func (rs *rowSet) len() int { return rs.rows.n }

// row returns row i.
func (rs *rowSet) row(i int) *row { return rs.rows.at(i) }

// push appends r and returns its index.
func (rs *rowSet) push(r row) int { return rs.rows.push(r) }

// truncate keeps the first n rows, and what spans and placed say of them
// only.
func (rs *rowSet) truncate(n int) {
	rs.rows.truncate(n)
	for i := range rs.placed {
		if int(i) >= n {
			delete(rs.placed, i)
		}
	}
	for len(rs.spans) > 0 && int(rs.spans[len(rs.spans)-1].first) >= n {
		rs.spans = rs.spans[:len(rs.spans)-1]
	}
}

func (rs *rowSet) parentIndex(id format.NodeID) uint32 {
	if i, ok := rs.parentAt[id]; ok {
		return i
	}
	if rs.parentAt == nil {
		rs.parentAt = make(map[format.NodeID]uint32)
	}
	i := uint32(len(rs.parents))
	rs.parents = append(rs.parents, id)
	rs.parentAt[id] = i
	rs.bytes += 2*len(id) + mapEntryBytes
	return i
}

func (rs *rowSet) nameIndex(name string) uint32 {
	if i, ok := rs.nameAt[name]; ok {
		return i
	}
	if rs.nameAt == nil {
		rs.nameAt = make(map[string]uint32)
	}
	i := uint32(len(rs.names))
	rs.names = append(rs.names, name)
	rs.nameAt[name] = i
	rs.bytes += 16 + len(name) + mapEntryBytes
	return i
}

func (rs *rowSet) objectIndex(id wire.ObjectID) uint32 {
	if i, ok := rs.objectAt[id]; ok {
		return i
	}
	if rs.objectAt == nil {
		rs.objectAt = make(map[wire.ObjectID]uint32)
	}
	i := uint32(len(rs.objects))
	rs.objects = append(rs.objects, id)
	rs.objectAt[id] = i
	rs.bytes += 2*len(id) + mapEntryBytes
	return i
}

// refs returns the ids a row names: its base ids, or a discard's target.
func (rs *rowSet) refs(r *row) []format.VersionID { return rs.ids.get(r.ref, r.nref) }

// addIDs stores ids for a row and returns their position.
func (rs *rowSet) addIDs(ids ...format.VersionID) uint32 {
	pos, dst := rs.ids.alloc(len(ids))
	copy(dst, ids)
	return pos
}

// chunkList returns a row's chunk-list entries, which must be in the set:
// whole, or for a row of listPrefixes with each chunk id's first
// chunkPrefix bytes only.
func (rs *rowSet) chunkList(r *row) []chunkEntry {
	if r.list == listInBlock {
		panic("tree: the chunk list of a row a chain read left in its block, not loaded")
	}
	return rs.chunks[r.chunk : r.chunk+r.nchunk]
}

// wholeList returns a row's chunk-list entries, which must be whole.
func (rs *rowSet) wholeList(r *row) []chunkEntry {
	if r.list == listPrefixes {
		panic("tree: the chunk list of a row seeded from a head in memory, which holds only prefixes")
	}
	return rs.chunkList(r)
}

// addSpan records that the rows from first on came from, or went to, the
// block at, a hist value. Spans are added in ascending order of first.
func (rs *rowSet) addSpan(first int, at uint64) {
	rs.spans = append(rs.spans, rowSpan{first: int32(first), at: at})
}

// place records that seeded row i's whole chunk list is in the block at.
func (rs *rowSet) place(i int, at uint64) {
	if rs.placed == nil {
		rs.placed = make(map[int32]uint64)
	}
	rs.placed[int32(i)] = at
}

// blockOf returns the block, as a hist value, that holds row i: the one
// the fast path placed it in, or the span's that covers it; 0 when none
// does.
func (rs *rowSet) blockOf(i int) uint64 {
	if at, ok := rs.placed[int32(i)]; ok {
		return at
	}
	k, _ := slices.BinarySearchFunc(rs.spans, int32(i)+1, func(sp rowSpan, v int32) int { return cmp.Compare(sp.first, v) })
	if k == 0 {
		return 0
	}
	return rs.spans[k-1].at
}

// load reads into the set the chunk lists of rows (indexes) that a chain
// read left in their blocks, reading each block once; other rows are as
// they were. An error wraps ErrStore.
func (rs *rowSet) load(rows ...int) error {
	var todo []int
	for _, i := range rows {
		if rs.row(i).list == listInBlock {
			todo = append(todo, i)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	slices.SortFunc(todo, func(a, b int) int { return cmp.Or(cmp.Compare(rs.row(a).chunk, rs.row(b).chunk), cmp.Compare(a, b)) })
	todo = slices.Compact(todo)
	for lo := 0; lo < len(todo); {
		no := rs.row(todo[lo]).chunk
		hi := lo + 1
		for hi < len(todo) && rs.row(todo[hi]).chunk == no {
			hi++
		}
		cb := &rs.blocks[no]
		data, err := rs.src.chainBlockBytes(cb)
		if err != nil {
			return err
		}
		for _, i := range todo[lo:hi] {
			w := rs.row(i)
			r := &blockReader{b: data, off: int(w.nchunk)}
			n := r.count(uint64(len(data)), 34, "chunk count")
			start := len(rs.chunks)
			for range n {
				decodeChunk(r, rs, cb.objects, false)
			}
			if r.err != nil {
				return &StoreError{Ref: cb.ref, Err: r.err}
			}
			w.chunk, w.nchunk, w.list = uint32(start), uint32(n), listLoaded
		}
		lo = hi
	}
	return nil
}

// loadPrefixed replaces the chunk lists of seeded rows (indexes), which
// hold only each chunk id's prefix, with their whole lists, read from the
// block each was placed in, each block once (layout section 8, cut 1); rows
// whose lists are whole are as they were. A block whose row does not match
// what the head in memory holds is an error, which wraps ErrStore.
func (rs *rowSet) loadPrefixed(rows ...int) error {
	reads := blockReads{s: rs.src}
	for _, i := range rows {
		w := rs.row(i)
		if w.list != listPrefixes {
			continue
		}
		at := rs.blockOf(i)
		got, list, err := reads.list(at, w.node, w.id, w.seg, w.index)
		if err != nil {
			return err
		}
		short := rs.chunkList(w)
		if !sameEntries(short, rs.objects, list, got.objects) {
			return &StoreError{Ref: refOf(at), Err: errBlockContent}
		}
		start := len(rs.chunks)
		for _, c := range list {
			if c.loc == format.InPack || c.loc == format.InlineElsewhere {
				c.object = rs.objectIndex(got.objects[c.object])
			}
			rs.chunks = append(rs.chunks, c)
		}
		w = rs.row(i)
		w.chunk, w.nchunk, w.list = uint32(start), uint32(len(list)), listLoaded
	}
	return nil
}

// chainBlockBytes reads the block cb names again.
func (s *Snapshot) chainBlockBytes(cb *chainBlock) ([]byte, error) {
	if cb.ov >= 0 {
		return s.ov.bytesOf(uint32(cb.ov)), nil
	}
	b, err := s.st.Read(cb.ref)
	if err != nil {
		return nil, &StoreError{Ref: cb.ref, Err: err}
	}
	return b, nil
}

// lazyBlock returns the number a chain read gives block cb when it leaves
// the chunk lists of its rows in it: once the read holds eagerRows rows of
// the chain, which began at row first; else -1, and the block's rows keep
// their lists.
func (rs *rowSet) lazyBlock(first int, cb chainBlock) int32 {
	if rs.len()-first < eagerRows {
		return -1
	}
	rs.blocks = append(rs.blocks, cb)
	return int32(len(rs.blocks) - 1)
}

// addEntry appends the row of e, a put, move, delete or discard that
// checkEntry accepted, read from the segment whose row number is seg, to
// rs, for the node whose row number is node.
func (rs *rowSet) addEntry(e *Entry, seg, node uint32) {
	r := row{
		id: e.Version, written: e.Written, seg: seg, index: uint32(e.Home.Index),
		node: node, kind: e.Kind,
	}
	if hasPlacement(e.Kind) {
		r.parent = rs.parentIndex(e.Parent)
		r.name = rs.nameIndex(e.Name)
	}
	if e.Kind == format.KindPut {
		r.nodeKind, r.modified = e.NodeKind, e.Modified
		if e.NodeKind == format.NodeFile {
			r.size, r.exec = e.Size, e.Executable
		}
	}
	switch {
	case isVersionKind(e.Kind):
		r.ref, r.nref = rs.addIDs(e.Base...), uint32(len(e.Base))
	case e.Kind == format.KindDiscard:
		r.ref, r.nref = rs.addIDs(e.Target), 1
	}
	rs.bytes += int(r.nref) * len(format.VersionID{})
	if r.kind == format.KindPut && r.nodeKind == format.NodeFile {
		r.chunk = uint32(len(rs.chunks))
		for _, c := range e.Chunks {
			ce := chunkEntry{id: c.ChunkID, plain: c.PlainLen, loc: c.Location}
			if c.Location == format.InPack || c.Location == format.InlineElsewhere {
				ce.object = rs.objectIndex(c.Object)
			}
			if c.Location == format.InPack {
				ce.offset = uint32(c.Offset)
			}
			rs.chunks = append(rs.chunks, ce)
		}
		r.nchunk = uint32(len(e.Chunks))
		rs.bytes += len(e.Chunks) * chunkBytes
	}
	rs.push(r)
	rs.bytes += rowBytes
}

// rowSetKeep is the most memory, by held's estimate, that reset keeps for
// the next node [judgement]: a node of a few thousand rows. Finish derives
// the largest nodes first, so the set that grew for one of them is let go
// rather than kept while the rest of Finish fills the tables (layout
// section 5).
const rowSetKeep = 1 << 20

// held estimates the memory rs's slices and maps hold, by their capacities
// and the sizes the Builder's buffer counts.
func (rs *rowSet) held() int {
	n := cap(rs.chunks)*chunkBytes + (cap(rs.parents)+cap(rs.objects)+cap(rs.names))*len(format.NodeID{}) +
		(len(rs.parentAt)+len(rs.nameAt)+len(rs.objectAt))*mapEntryBytes
	for _, pg := range rs.rows.pages {
		n += cap(pg) * rowBytes
	}
	for _, pg := range rs.ids.pages {
		n += cap(pg) * len(format.VersionID{})
	}
	return n
}

// reset empties rs and keeps its memory for the next node, unless it holds
// more than rowSetKeep, which it lets go.
func (rs *rowSet) reset() {
	if rs.held() > rowSetKeep {
		*rs = rowSet{}
		return
	}
	rs.rows.truncate(0)
	for i := range rs.ids.pages {
		rs.ids.pages[i] = rs.ids.pages[i][:0]
	}
	rs.ids.next = 0
	rs.chunks = rs.chunks[:0]
	rs.parents, rs.names, rs.objects = rs.parents[:0], rs.names[:0], rs.objects[:0]
	clear(rs.parentAt)
	clear(rs.nameAt)
	clear(rs.objectAt)
	rs.src, rs.blocks = nil, rs.blocks[:0]
	rs.spans, rs.placed = rs.spans[:0], nil
	rs.bytes = 0
}
