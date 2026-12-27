// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"errors"
	"math"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The working form of steps 1 to 6 (layout condition LR-17: "sorted arrays
// of ids, about 64 bytes per row of the chain"). The slow path, Finish and
// the version queries derive a node from its whole chain, which for a file
// autosaved every minute is about 125,000 rows; the fast path derives one
// from its new rows and its heads. Each holds the node's rows in a
// workSet: per row a wrow of 56 bytes, which keeps its id, written time,
// kind and placement and names the ids its record names as references to
// other rows, and the rows' numbers in order of id, 4 bytes each. A
// reference is the number of the row that holds the id, or, for an id that
// no row is known to hold, the id's place in a list of such ids (far). A
// chain read resolves each id a row names against the rows of its own
// block, which in the history's blocks nearly always hold the version a row
// names, and keeps the others in that list until step 1 has sorted the set
// (workSet.resolve). A row that names one id thus takes 60 bytes; one that
// names several takes 4 bytes more for each.
//
// What steps 1 to 6 do not read of a row, its Home, size, modified time and
// chunk list, stays in its block. A chain read keeps in full, in the set's
// rowSet, only the rows that were in full before it (the new rows of a
// merge) and the chain's newest eagerRows rows, while the set holds fewer
// than eagerChunks chunk-list entries; any other row that the result needs
// in full (a head and the row its content comes from, the copies of one
// record) is read again from its block (need); Version reads a version's
// block again for its view (peek), History keeps rowViews.

// wrow is one row in the working form: 56 bytes.
type wrow struct {
	id      format.VersionID
	written int64
	// place is the row's parent and name, as a number in workSet.places;
	// noPlace for a row that has none.
	place uint32
	// ref is the row's one reference when nref is 1; else where its
	// references start in workSet.refs.
	ref int32
	// aux is, for a copy, the row that holds its record (step 1); for a
	// version once placementSince has run, the row whose written time is
	// its placement-since, or -1 when its seed gives it (derived.seeded).
	aux   int32
	flags uint16
	nref  uint16
}

// noPlace is the place of a row that has no parent and name.
const noPlace = ^uint32(0)

// fullRef, plus k, is a reference that names the k-th id that its row
// names, a row in full whose rowSet holds its ids, and that step 1 has not
// resolved to the row that holds it: no copy of the id is kept for it in
// far.
const fullRef int32 = math.MinInt32

// fullRefK returns k when ref is fullRef plus k.
func fullRefK(ref int32) (int, bool) {
	k := uint32(ref - fullRef) // wraps around for every other reference
	return int(k), k < maxBases
}

// The bits of wrow.flags.
const (
	wKind      uint16 = 0x7 // the record kind, 1 to 4
	wNodeShift        = 3
	wNodeKind  uint16 = 0x3 << wNodeShift // a put's node kind
	wExec      uint16 = 1 << 5            // a file put's executable bit
	wCopy      uint16 = 1 << 6            // a copy of a record that another row holds (step 1)
	wVersion   uint16 = 1 << 7
	wHead      uint16 = 1 << 8
	wDiscarded uint16 = 1 << 9  // a head that an applied discard names
	wTargeted  uint16 = 1 << 10 // a version that a discard names and would apply to
	wNamed     uint16 = 1 << 11 // a version that a counted base of another names
	wWalkShift        = 12
	wWalk      uint16 = 0x3 << wWalkShift // a walk's state: walkUnseen, walkWalking, walkDone
	wLong      uint16 = 1 << 14           // its counted bases are in derived.long, not its references
)

// The states of a walk over the rows (step 3, placementSince).
const (
	walkUnseen uint16 = iota
	walkWalking
	walkDone
)

func (w *wrow) kind() format.RecordKind   { return format.RecordKind(w.flags & wKind) }
func (w *wrow) nodeKind() format.NodeKind { return format.NodeKind(w.flags & wNodeKind >> wNodeShift) }
func (w *wrow) walk() uint16              { return w.flags & wWalk >> wWalkShift }
func (w *wrow) setWalk(state uint16)      { w.flags = w.flags&^wWalk | state<<wWalkShift }

// The pages of a workSet: rows in pages of wrowPageRows rows (56 KiB) and
// references in pages of refPageRefs (16 KiB). The first page of each
// starts small and doubles up to that, as a rowSet's do, so that the set of
// a node of a few rows stays small.
const (
	wrowPageShift = 10
	wrowPageRows  = 1 << wrowPageShift
	refPageShift  = 12
	refPageRefs   = 1 << refPageShift
)

// wrowPages holds wrows in pages, which no growth copies.
type wrowPages struct {
	pages [][]wrow
	n     int
}

func (p *wrowPages) at(i int32) *wrow { return &p.pages[i>>wrowPageShift][i&(wrowPageRows-1)] }

func (p *wrowPages) push(w *wrow) {
	i := p.n
	k := i >> wrowPageShift
	if k == len(p.pages) {
		c := 0
		if k > 0 {
			c = wrowPageRows
		}
		p.pages = append(p.pages, make([]wrow, 0, c))
	}
	if pg := p.pages[k]; k == 0 && len(pg) == cap(pg) {
		p.pages[0] = slices.Grow(pg, firstPage(len(pg)+1, cap(pg), wrowPageRows)-len(pg))
	}
	p.pages[k] = append(p.pages[k], *w)
	p.n++
}

// reserve makes room for n more rows in the first page, which otherwise
// grows by appending; the other pages are whole from the start.
func (p *wrowPages) reserve(n int) {
	if p.n >= wrowPageRows || n == 0 {
		return
	}
	if len(p.pages) == 0 {
		p.pages = append(p.pages, nil)
	}
	if want := min(p.n+n, wrowPageRows); cap(p.pages[0]) < want {
		p.pages[0] = slices.Grow(p.pages[0], firstPage(want, cap(p.pages[0]), wrowPageRows)-len(p.pages[0]))
	}
}

// refPages holds references in pages; the references of one row are in one
// page. A position is the page's number times refPageRefs plus the offset
// in it.
type refPages struct {
	pages [][]int32
	next  int32 // the next free position
}

// alloc returns the position of n new references, all in one page, and the
// references, which the caller fills.
func (p *refPages) alloc(n int) (int32, []int32) {
	k, off := int(p.next>>refPageShift), int(p.next&(refPageRefs-1))
	if off+n > refPageRefs && off > 0 {
		k, off = k+1, 0
	}
	for k >= len(p.pages) {
		c := 0
		if len(p.pages) > 0 {
			c = refPageRefs
		}
		p.pages = append(p.pages, make([]int32, 0, c))
	}
	pg := p.pages[k][:off]
	if k == 0 && cap(pg) < off+n {
		pg = slices.Grow(pg, firstPage(off+n, cap(pg), refPageRefs)-off)
	}
	pg = pg[:off+n]
	p.pages[k] = pg
	pos := int32(k<<refPageShift | off)
	p.next = pos + int32(n)
	return pos, pg[off : off+n : off+n]
}

// get returns the n references at position pos.
func (p *refPages) get(pos int32, n int) []int32 {
	off := int(pos & (refPageRefs - 1))
	return p.pages[pos>>refPageShift][off : off+n : off+n]
}

// placeKey is a row's parent and name, as numbers in a rowSet.
type placeKey struct{ parent, name uint32 }

// blockIDs finds, among the rows of the block a chain read is decoding,
// the one that holds an id: an open-addressing table of row numbers plus
// one, keyed by the id's hash (hashBytes), cleared for each block.
type blockIDs struct {
	slots []int32
	used  []int
}

// clear empties t and sizes it for a block of n rows.
func (t *blockIDs) clear(n int) {
	for _, i := range t.used {
		t.slots[i] = 0
	}
	t.used = t.used[:0]
	if size := max(16, 2*n); len(t.slots) < size {
		t.slots = make([]int32, 1<<bitsFor(size))
	}
}

// bitsFor returns the number of bits that hold n-1, so that 1<<bitsFor(n)
// is at least n.
func bitsFor(n int) int {
	b := 0
	for 1<<b < n {
		b++
	}
	return b
}

// find returns the row of ws in t that holds id.
func (t *blockIDs) find(ws *workSet, id *format.VersionID) (int32, bool) {
	mask := len(t.slots) - 1
	for i := int(hashBytes(id[:])) & mask; t.slots[i] != 0; i = (i + 1) & mask {
		if p := t.slots[i] - 1; ws.row(p).id == *id {
			return p, true
		}
	}
	return 0, false
}

// add puts row p of ws in t, unless a row with its id is there already.
func (t *blockIDs) add(ws *workSet, p int32) {
	id := &ws.row(p).id
	mask := len(t.slots) - 1
	i := int(hashBytes(id[:])) & mask
	for ; t.slots[i] != 0; i = (i + 1) & mask {
		if ws.row(t.slots[i]-1).id == *id {
			return
		}
	}
	t.slots[i] = p + 1
	t.used = append(t.used, i)
}

// rowView is what a version's view needs of a row beside its working form:
// its Home, size and modified time, 24 bytes, which a chain read keeps of
// every row when the set asks for them (workSet.views), so that History
// shows every version without reading its blocks again.
type rowView struct {
	seg, index uint32
	size       uint64
	modified   int64
}

// The pages of a workSet's views: viewPageRows rows (24 KiB) each, the
// first starting small as a rowSet's does.
const (
	viewPageShift = 10
	viewPageRows  = 1 << viewPageShift
)

// viewPages holds rowViews in pages, which no growth copies.
type viewPages struct {
	pages [][]rowView
	n     int
}

func (p *viewPages) at(i int32) *rowView {
	return &p.pages[i>>viewPageShift][i&(viewPageRows-1)]
}

func (p *viewPages) push(v rowView) {
	k := p.n >> viewPageShift
	if k == len(p.pages) {
		c := 0
		if k > 0 {
			c = viewPageRows
		}
		p.pages = append(p.pages, make([]rowView, 0, c))
	}
	if pg := p.pages[k]; k == 0 && len(pg) == cap(pg) {
		p.pages[0] = slices.Grow(pg, firstPage(len(pg)+1, cap(pg), viewPageRows)-len(pg))
	}
	p.pages[k] = append(p.pages[k], v)
	p.n++
}

// peekBlock is a block of a chain read again in full by peek: the span it
// is the block of, and its rows that the chain read kept.
type peekBlock struct {
	span int
	rs   rowSet
	used uint64
}

// workSet holds one node's rows in the working form, in the order they
// were read: a merge's new rows first, then the chain, newest block first.
type workSet struct {
	// node is the node whose chain a chain read read.
	node format.NodeID
	// rs holds rows in full: rows 0 to nfull-1 of the set are its rows of
	// the same numbers; rows read again later are in mat.
	rs    *rowSet
	nfull int
	rows  wrowPages
	refs  refPages
	// far holds the ids that references name and that no row is known to
	// hold: reference -(k+1) names far[k], unless it is fullRef plus k.
	far []format.VersionID
	// byID holds, once step 1 has run, the rows that hold the set's
	// records, ascending by id; the copies of a record are left out.
	byID []int32
	// places numbers the rows' distinct parents and names.
	places  []placeKey
	placeAt map[placeKey]uint32
	// mat gives the row of rs that holds a row read again in full (need).
	mat map[int32]int32
	// views, when not nil, holds every row's rowView, by its number.
	views *viewPages
	// blk and ids serve the chain read, scratch serves need, and peeks and
	// clock serve peek.
	blk     blockIDs
	ids     []format.VersionID
	scratch *rowSet
	peeks   *[2]peekBlock
	clock   uint64
	// bound, when not nil, is charged as a history query's chain read
	// grows (chargeRead); a merge's set has none.
	bound *DeriveBound
}

// newWorkSet returns the working set of rs's rows, every one in full.
func newWorkSet(rs *rowSet) *workSet {
	ws := &workSet{rs: rs}
	ws.fill()
	return ws
}

// fill gives ws, which must hold no row, the working form of every row of
// its rowSet, each in full.
func (ws *workSet) fill() {
	ws.rows.reserve(ws.rs.len())
	for i := range ws.rs.len() {
		ws.addFull(i)
	}
}

// len returns the number of rows.
func (ws *workSet) len() int { return ws.rows.n }

// row returns row p.
func (ws *workSet) row(p int32) *wrow { return ws.rows.at(p) }

// id returns row p's id.
func (ws *workSet) id(p int32) *format.VersionID { return &ws.rows.at(p).id }

// refID returns the id that reference ref of row x names.
func (ws *workSet) refID(x, ref int32) *format.VersionID {
	if k, ok := fullRefK(ref); ok {
		return &ws.rs.refs(ws.rs.row(int(x)))[k]
	}
	if ref < 0 {
		return &ws.far[-ref-1]
	}
	return ws.id(ref)
}

// refsOf returns row p's references. A row of one reference gives it in
// one, which must not escape the caller's use of the result.
func (ws *workSet) refsOf(p int32, one *[1]int32) []int32 {
	w := ws.row(p)
	switch w.nref {
	case 0:
		return nil
	case 1:
		one[0] = w.ref
		return one[:]
	}
	return ws.refs.get(w.ref, int(w.nref))
}

// setRefs replaces row p's references with refs, which must be no more than
// it has unless it has none in refs' pages yet.
func (ws *workSet) setRefs(p int32, refs []int32) {
	w := ws.row(p)
	switch {
	case len(refs) == 0:
	case len(refs) == 1:
		w.ref = refs[0]
	case w.nref >= 2 && len(refs) <= int(w.nref):
		copy(ws.refs.get(w.ref, len(refs)), refs)
	default:
		pos, dst := ws.refs.alloc(len(refs))
		copy(dst, refs)
		w.ref = pos
	}
	w.nref = uint16(len(refs))
}

// placesListed is how many places placeOf looks up in its list before it
// indexes them in a map [judgement: a node of a few names needs no map].
const placesListed = 8

// placeOf returns the number of the place of parent and name, rs's numbers.
func (ws *workSet) placeOf(parent, name uint32) uint32 {
	k := placeKey{parent, name}
	if len(ws.places) <= placesListed {
		if i := slices.Index(ws.places, k); i >= 0 {
			return uint32(i)
		}
	} else if i, ok := ws.placeAt[k]; ok {
		return i
	}
	i := uint32(len(ws.places))
	ws.places = append(ws.places, k)
	switch {
	case len(ws.places) == placesListed+1:
		if ws.placeAt == nil {
			ws.placeAt = make(map[placeKey]uint32)
		}
		for j, pk := range ws.places {
			ws.placeAt[pk] = uint32(j)
		}
	case len(ws.places) > placesListed+1:
		ws.placeAt[k] = i
	}
	return i
}

// placeIDs returns row p's parent id and name; p must have a place.
func (ws *workSet) placeIDs(p int32) (format.NodeID, string) {
	k := ws.places[ws.row(p).place]
	return ws.rs.parents[k.parent], ws.rs.names[k.name]
}

// add appends the working form of w, whose base ids or target are ids, its
// parent and name numbered in rs; with inBlock, ids that a row of the block
// being read holds are resolved to that row, and the row joins them. full
// says w is in full in rs, which then holds ids too.
func (ws *workSet) add(w *row, ids []format.VersionID, inBlock, full bool) {
	x := wrow{id: w.id, written: w.written, place: noPlace, aux: -1, flags: uint16(w.kind) & wKind}
	if hasPlacement(w.kind) {
		x.place = ws.placeOf(w.parent, w.name)
	}
	if w.kind == format.KindPut {
		x.flags |= uint16(w.nodeKind) << wNodeShift & wNodeKind
		if w.exec {
			x.flags |= wExec
		}
	}
	x.nref = uint16(len(ids))
	switch len(ids) {
	case 0:
	case 1:
		x.ref = ws.resolve(&ids[0], 0, inBlock, full)
	default:
		pos, dst := ws.refs.alloc(len(ids))
		for i := range ids {
			dst[i] = ws.resolve(&ids[i], i, inBlock, full)
		}
		x.ref = pos
	}
	p := int32(ws.rows.n)
	ws.rows.push(&x)
	if ws.views != nil {
		ws.views.push(rowView{seg: w.seg, index: w.index, size: w.size, modified: w.modified})
	}
	if inBlock {
		ws.blk.add(ws, p)
	}
}

// view returns row p's rowView; ws must keep views.
func (ws *workSet) view(p int32) *rowView { return ws.views.at(p) }

// addFull appends the working form of rs's row i, the next row of the set,
// which is in full.
func (ws *workSet) addFull(i int) {
	if i != ws.len() || i != ws.nfull {
		panic("tree: a row in full that is not the next of the working set")
	}
	w := ws.rs.row(i)
	ws.add(w, ws.rs.refs(w), false, true)
	ws.nfull++
}

// resolve returns the reference to id, the k-th id its row names: the row
// of the block being read that holds it, with inBlock; else, for a row in
// full, fullRef plus k; else a place in far.
func (ws *workSet) resolve(id *format.VersionID, k int, inBlock, full bool) int32 {
	if inBlock {
		if p, ok := ws.blk.find(ws, id); ok {
			return p
		}
	}
	if full {
		return fullRef + int32(k)
	}
	ws.far = append(ws.far, *id)
	return -int32(len(ws.far))
}

// find returns the row that holds the record whose id is id; step 1 must
// have run.
func (ws *workSet) find(id *format.VersionID) (int32, bool) {
	i, ok := slices.BinarySearchFunc(ws.byID, id, func(p int32, id *format.VersionID) int {
		return bytes.Compare(ws.id(p)[:], id[:])
	})
	if !ok {
		return -1, false
	}
	return ws.byID[i], true
}

// readChainFrom reads the chain of node id whose newest block is h, a hist
// value, into ws after the rows it holds, newest block first: the node's
// overlay blocks, then its blocks in the Store; giving the rows it keeps in
// full node row r: the node's row, or for a deleted node out of memory,
// which has none, 0, which nothing reads (layout section 8, cut 3). It
// keeps only the rows whose segment has not left the set: a row holds
// where one holder read its record, so these are exactly the copies of the
// node's records that the set holds, and a removal needs no tombstone
// (layout section 6, conditions LR-1 and LR-19). It keeps in full only the
// chain's newest eagerRows rows (condition LR-17), and only while the set
// holds fewer than eagerChunks chunk-list entries (chainRows.add). It
// records which block each row came from (rs.spans), so that a head stored
// from a row names the block its content row is in (layout section 8, cuts
// 1 and 5), and so that a row can be read again. An error wraps ErrStore.
func (s *Snapshot) readChainFrom(id format.NodeID, h uint64, r uint32, ws *workSet) error {
	rs := ws.rs
	rs.src, ws.node = s, id
	if ws.nfull != rs.len() || ws.nfull != ws.len() {
		panic("tree: a chain read into a working set whose rows are not all in full")
	}
	full := ws.len() + eagerRows
	for h != 0 {
		var data []byte
		ref, next := Ref{}, uint64(0)
		if isOvTag(h) {
			i := ovIndex(h)
			data = s.ov.bytesOf(i)
			ref.Len, next = uint32(len(data)), s.ov.blocks.at(i).prev
		} else {
			ref = unpackRef(h)
			b, err := s.st.Read(ref)
			if err != nil {
				return &StoreError{Ref: ref, Err: err}
			}
			data = b
		}
		at := ws.len()
		prev, err := decodeRows(data, id, ref, s.segs.len(), rs, &chainRows{ws: ws, s: s, r: r, full: full})
		if err != nil {
			return &StoreError{Ref: refOf(h), Err: err}
		}
		if ws.len() > at {
			rs.addSpan(at, h)
		}
		if !isOvTag(h) {
			next, _ = packRef(prev)
		}
		h = next
	}
	return nil
}

// chainRows is what decodeRows needs to decode a block of a chain into a
// working set: the set, the snapshot whose segments say which rows the set
// holds, the node row that rows kept in full name, and how many rows the
// set holds before it keeps rows in full no more. readChainFrom makes one
// for each block of the chain.
type chainRows struct {
	ws   *workSet
	s    *Snapshot
	r    uint32
	full int
}

// reserve readies c's working set for a block of n rows, making room for
// their working form, and returns how many of them it may keep in full.
func (c *chainRows) reserve(n int) int {
	ws := c.ws
	ws.chargeRead(n)
	ws.blk.clear(n)
	ws.rows.reserve(n)
	if len(ws.rs.chunks) >= eagerChunks {
		return 0
	}
	return max(0, min(n, c.full-ws.len()))
}

// add decodes the next row of a block whose head is h into c's working
// set, unless its segment has left the set; in full too while the set
// holds fewer than c.full rows and its rowSet fewer than eagerChunks
// chunk-list entries. Both tests are on the set, not on this block, and
// neither can pass again once it fails, a row not kept in full adding no
// entry: so the rows in full stay the set's first rows, across the chain's
// blocks, as fullIndex needs, and a row the result needs whole is read
// again (need, peek). Both come before the row is decoded, so the last row
// kept in full can take the set past eagerChunks by its own chunk list, by
// at most one block's worth of entries (eagerChunks). It reports whether
// the row decoded.
func (c *chainRows) add(rd *blockReader, rs *rowSet, h *blockHead, segs uint32) bool {
	ws := c.ws
	keep := ws.len() < c.full && len(rs.chunks) < eagerChunks
	mark := len(rs.chunks)
	var w row
	ws.ids = ws.ids[:0]
	if !decodeRow(rd, rs, h, segs, &w, &ws.ids, keep) {
		return false
	}
	if c.s.segs.at(w.seg).flags&sfRemoved != 0 {
		rs.chunks = rs.chunks[:mark]
		return true
	}
	ids := ws.ids
	if keep {
		w.node = c.r
		rs.push(w)
		ws.nfull++
		ids = rs.refs(&w)
	}
	ws.add(&w, ids, true, keep)
	return true
}

// errBlockRows: a block read again does not hold the rows it held when the
// chain was read, which only a Store that changed under the snapshot gives.
var errBlockRows = errors.New("block read again does not hold the rows it held")

// spanOf returns the span of the chain read that row p was read in, with
// the rows that span holds.
func (ws *workSet) spanOf(p int32) (k int, first, end int32) {
	spans := ws.rs.spans
	k, _ = slices.BinarySearchFunc(spans, p+1, func(sp rowSpan, v int32) int { return cmp.Compare(sp.first, v) })
	k--
	end = int32(ws.len())
	if k+1 < len(spans) {
		end = spans[k+1].first
	}
	return k, spans[k].first, end
}

// readSpan reads span k's block again into the set into, in full, keeping
// the rows the chain read kept, and checks that they are the rows ws holds
// from first to end. An error wraps ErrStore.
func (ws *workSet) readSpan(k int, first, end int32, into *rowSet) error {
	s, at := ws.rs.src, ws.rs.spans[k].at
	var data []byte
	ref := refOf(at)
	if isOvTag(at) {
		data = s.ov.bytesOf(ovIndex(at))
		ref.Len = uint32(len(data))
	} else {
		b, err := s.st.Read(ref)
		if err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		data = b
	}
	into.reset()
	if _, err := decodeBlock(data, ws.node, ref, s.segs.len(), into); err != nil {
		return &StoreError{Ref: refOf(at), Err: err}
	}
	n := 0
	for i := range into.len() {
		if s.segs.at(into.row(i).seg).flags&sfRemoved == 0 {
			*into.row(n) = *into.row(i)
			n++
		}
	}
	into.truncate(n)
	if int32(n) != end-first {
		return &StoreError{Ref: refOf(at), Err: errBlockRows}
	}
	for i := range n {
		if into.row(i).id != *ws.id(first + int32(i)) {
			return &StoreError{Ref: refOf(at), Err: errBlockRows}
		}
	}
	return nil
}

// need makes rows ps available in full (workSet.full), reading each block
// once for the rows that are not. An error wraps ErrStore.
func (ws *workSet) need(ps ...int32) error {
	var todo []int32
	for _, p := range ps {
		if _, ok := ws.fullIndex(p); !ok {
			todo = append(todo, p)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	slices.Sort(todo)
	todo = slices.Compact(todo)
	for lo := 0; lo < len(todo); {
		k, first, end := ws.spanOf(todo[lo])
		hi := lo + 1
		for hi < len(todo) && todo[hi] < end {
			hi++
		}
		if ws.scratch == nil {
			ws.scratch = new(rowSet)
		}
		if err := ws.readSpan(k, first, end, ws.scratch); err != nil {
			return err
		}
		if ws.mat == nil {
			ws.mat = make(map[int32]int32)
		}
		for _, p := range todo[lo:hi] {
			ws.mat[p] = int32(ws.rs.copyRow(ws.scratch, ws.scratch.row(int(p-first))))
		}
		lo = hi
	}
	ws.scratch.reset()
	return nil
}

// fullIndex returns the row of rs that holds row p in full, if one does.
func (ws *workSet) fullIndex(p int32) (int, bool) {
	if int(p) < ws.nfull {
		return int(p), true
	}
	i, ok := ws.mat[p]
	return int(i), ok
}

// full returns row p in full, which need must have made available.
func (ws *workSet) full(p int32) *row {
	i, ok := ws.fullIndex(p)
	if !ok {
		panic("tree: a row in full that was not read")
	}
	return ws.rs.row(i)
}

// peek returns row p in full and the set it is in, reading its block again
// when it is not available in full, into one of two sets it keeps for
// that, the one used least recently, so that a call that peeks at two rows
// in turn keeps both. An error wraps ErrStore.
func (ws *workSet) peek(p int32) (*rowSet, *row, error) {
	if i, ok := ws.fullIndex(p); ok {
		return ws.rs, ws.rs.row(i), nil
	}
	k, first, end := ws.spanOf(p)
	if ws.peeks == nil {
		ws.peeks = new([2]peekBlock)
	}
	ws.clock++
	for j := range ws.peeks {
		if pb := &ws.peeks[j]; pb.used != 0 && pb.span == k {
			pb.used = ws.clock
			return &pb.rs, pb.rs.row(int(p - first)), nil
		}
	}
	pb := &ws.peeks[0]
	if ws.peeks[1].used < pb.used {
		pb = &ws.peeks[1]
	}
	pb.used = 0
	if err := ws.readSpan(k, first, end, &pb.rs); err != nil {
		return nil, nil, err
	}
	pb.span, pb.used = k, ws.clock
	return &pb.rs, pb.rs.row(int(p - first)), nil
}

// workSetKeep is the most memory, by held's estimate, that reset keeps for
// the next node, as rowSetKeep is for its rowSet [judgement: a node of a
// few thousand rows].
const workSetKeep = 1 << 20

// held estimates the memory ws's pages and slices hold, besides its rowSet.
func (ws *workSet) held() int {
	n := cap(ws.far)*len(format.VersionID{}) + cap(ws.byID)*4 + cap(ws.places)*8 + len(ws.placeAt)*mapEntryBytes +
		len(ws.mat)*mapEntryBytes + len(ws.blk.slots)*4 + cap(ws.ids)*len(format.VersionID{})
	for _, pg := range ws.rows.pages {
		n += cap(pg) * 56
	}
	for _, pg := range ws.refs.pages {
		n += cap(pg) * 4
	}
	return n
}

// reset empties ws and its rowSet, and keeps their memory for the next
// node, unless they hold more than workSetKeep and rowSetKeep, which they
// let go.
func (ws *workSet) reset() {
	ws.rs.reset()
	ws.clearForm()
}

// clearForm empties ws but for its rowSet, as reset does.
func (ws *workSet) clearForm() {
	if ws.held() > workSetKeep {
		*ws = workSet{rs: ws.rs}
		return
	}
	for i := range ws.rows.pages {
		ws.rows.pages[i] = ws.rows.pages[i][:0]
	}
	ws.rows.n = 0
	for i := range ws.refs.pages {
		ws.refs.pages[i] = ws.refs.pages[i][:0]
	}
	ws.refs.next = 0
	ws.nfull = 0
	ws.far, ws.byID, ws.places = ws.far[:0], ws.byID[:0], ws.places[:0]
	clear(ws.placeAt)
	ws.mat, ws.views = nil, nil
	ws.blk.clear(0)
	ws.peeks, ws.clock = nil, 0
}
