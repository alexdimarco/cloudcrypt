// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"math"
	"slices"
	"sync/atomic"
)

// The overlay (layout 2.1, 2.2) holds the rows merged since the last
// spill, in memory and in the store's form: each merge call adds one block
// per node it gave new rows, exactly as a spill appends it, but for the
// previous-block field, which is 0. A node's newest overlay block is named
// by its hist value, as an overlay tag, and each overlay block names the
// node's block before it, an overlay tag or a Store reference, so a node's
// chain runs through the overlay into the Store. Spill appends each node's
// overlay rows to the Store as one block, or more when they pass a block's
// caps, and leaves the overlay empty.

// logPageSize is the size of one page of the overlay's bytes (layout 2.2).
const logPageSize = 64 << 10

// logPage is one page of a byteLog. hwm is the high-water mark: the bytes
// some snapshot has claimed. Bytes below a snapshot's own length never
// change, so readers need no lock.
type logPage struct {
	hwm  atomic.Int32
	data [logPageSize]byte
}

// byteLog holds bytes in append-only pages; unlike the name arena, one
// append may cross pages, since a block may be larger than a page. Each
// snapshot records its own length; a call appends in place only after
// claiming the space with a compare-and-swap of the page's high-water mark,
// so a merge of an older snapshot copies the tail page instead of writing
// where a newer one wrote (layout 4).
type byteLog struct {
	pages []*logPage
	n     int64 // the bytes this log holds
}

// fork returns a log that shares every page of l.
func (l *byteLog) fork() byteLog { return byteLog{pages: slices.Clone(l.pages), n: l.n} }

// append adds b and returns where it starts.
func (l *byteLog) append(b []byte) int64 {
	off := l.n
	for len(b) > 0 {
		p, at := int(l.n/logPageSize), int32(l.n%logPageSize)
		if p == len(l.pages) {
			l.pages = append(l.pages, new(logPage))
		}
		k := min(len(b), logPageSize-int(at))
		pg := l.pages[p]
		if !pg.hwm.CompareAndSwap(at, at+int32(k)) {
			c := new(logPage)
			copy(c.data[:at], pg.data[:at])
			c.hwm.Store(at + int32(k))
			l.pages[p], pg = c, c
		}
		copy(pg.data[at:], b[:k])
		b = b[k:]
		l.n += int64(k)
	}
	return off
}

// read returns a copy of the n bytes at off.
func (l *byteLog) read(off int64, n uint32) []byte {
	out := make([]byte, n)
	for i := 0; i < len(out); {
		at := off + int64(i)
		i += copy(out[i:], l.pages[at/logPageSize].data[at%logPageSize:])
	}
	return out
}

// ovBlock is one block of the overlay.
type ovBlock struct {
	prev uint64 // the node's block before it, as hist holds it
	off  int64  // where its bytes start in the log
	n    uint32 // its length
	node uint32 // its node row
}

// overlay is the rows merged since the last spill.
type overlay struct {
	log    byteLog
	blocks table[ovBlock]
}

// fork returns an overlay that shares every page of o.
func (o *overlay) fork() overlay { return overlay{log: o.log.fork(), blocks: o.blocks.fork()} }

// bytesOf returns the bytes of overlay block i, which the caller must not
// change: the log's own bytes when the block lies in one page, since those
// never change below any snapshot's length, else a copy.
func (o *overlay) bytesOf(i uint32) []byte {
	b := o.blocks.at(i)
	if at := b.off % logPageSize; at+int64(b.n) <= logPageSize {
		pg := o.log.pages[b.off/logPageSize]
		return pg.data[at : at+int64(b.n) : at+int64(b.n)]
	}
	return o.log.read(b.off, b.n)
}

// An overlay tag is a hist value that names overlay block i: i plus one in
// the offset field and 0 in the length field, which no Store reference
// packs to, since a block is never empty.
func ovTag(i uint32) uint64   { return (uint64(i) + 1) << refLenBits }
func isOvTag(h uint64) bool   { return h != 0 && h&refLenMax == 0 }
func ovIndex(h uint64) uint32 { return uint32(h>>refLenBits - 1) }

// addOverlay adds block, holding new rows of node row r, to the overlay as
// r's newest block.
func (s *Snapshot) addOverlay(r uint32, block []byte) {
	off := s.ov.log.append(block)
	i := s.ov.blocks.add(ovBlock{prev: *s.hist.at(r), off: off, n: uint32(len(block)), node: r})
	*s.hist.mut(r) = ovTag(i)
}

// OverlayCap is the overlay's cap (layout 2.2): once OverlayBytes reaches
// it after a merge, the engine spills. It is 1 MiB since cut 4 of layout
// section 8, which spills about four times as often as the 4 MiB the
// layout first gave it, to hold about 3 MiB less at the cap.
const OverlayCap = 1 << 20

// OverlayBytes is the size of the rows s holds that are not in its Store
// yet, which the engine spills once it reaches OverlayCap.
func (s *Snapshot) OverlayBytes() int { return int(s.ov.log.n) }

// Spill returns a snapshot that answers every query as s does, with the
// rows of its overlay appended to the Store, one block per node, or more
// when a node's rows pass a block's caps, handed to Append in batches of at
// most 4 MiB (layout 3.3, condition LR-4); rows whose segment left the set
// are dropped, since no query reads them. When the Bloom filter holds more
// ids than it was built for, Spill builds it again for twice as many, up
// to the largest filter Decode reads back (maxBloomIDs), reading the Store
// once with Scan (layout 2.2). s is not changed; with
// nothing to do Spill returns s. An error wraps ErrStore; blocks appended
// before it stay in the Store, which nothing names.
func (s *Snapshot) Spill() (*Snapshot, error) {
	// A filter at its largest is not built again: the new one would be no
	// larger (bloomFor).
	full := s.bloom.saturated || s.bloom.count > s.bloom.capacity && s.bloom.capacity < maxBloomIDs
	if s.ov.blocks.len() == 0 && !full {
		return s, nil
	}
	t := s.fork()
	var nodes []uint32
	seen := make(map[uint32]bool)
	for i := range t.ov.blocks.len() {
		if r := t.ov.blocks.at(i).node; !seen[r] {
			seen[r] = true
			nodes = append(nodes, r)
		}
	}
	slices.Sort(nodes)
	ap := appender{s: t, spill: true}
	var rs rowSet
	var moved []movedHead
	var firsts []int // where each of a node's new blocks starts in its live rows
	enc := newBlockEncoder(&rs)
	for _, r := range nodes {
		rs.reset()
		base, err := t.readOverlay(r, &rs)
		if err != nil {
			return nil, err
		}
		*t.hist.mut(r) = base
		live := t.liveRows(&rs, 0)
		if len(live) == 0 {
			continue
		}
		var blocks [][]byte
		firsts = firsts[:0]
		next := 0
		err = enc.each(t.nodes.at(r).id, live, func(b []byte, n int) {
			firsts = append(firsts, next)
			next += n
			blocks = append(blocks, bytes.Clone(b))
		})
		if err != nil {
			return nil, &StoreError{Err: err}
		}
		moved = t.movedHeads(moved[:0], r, &rs, live, firsts)
		if err := ap.add(r, blocks, moved); err != nil {
			return nil, err
		}
	}
	if err := ap.send(); err != nil {
		return nil, err
	}
	t.ov = overlay{}
	if full {
		if err := t.rebuildBloom(); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// movedHead is a head whose content row, with its chunk list and modified
// time, is a row that Spill moves from the overlay to the Store (layout
// section 8, cuts 1 and 5): head row h of node row r, whose row goes to the
// block'th of the blocks Spill appends for r.
type movedHead struct {
	r, h  uint32
	block int
}

// movedHeads appends to out, and returns, the heads of node row r whose
// content reference names an overlay block, each with the block, of those
// Spill appends for r, that its row goes to: rs holds r's overlay rows,
// live those Spill keeps, and firsts where each block's rows start in
// live. A head's content row is always a row of its own node, so these are
// all the heads whose reference the spill must change: every head with
// content whose row was in the overlay, a folder's or an empty file's too
// (cut 5). Of the rows with the version id and Home of a head's content,
// the head goes to the block of the one step 1 keeps, which holderCompare
// orders first, as blockReads.content takes it: two such rows, which only
// entries no decoded record set holds give, may go to different blocks
// (finding cuts-equivalence/equivalence/content-row-first-match-same-home).
func (s *Snapshot) movedHeads(out []movedHead, r uint32, rs *rowSet, live []int, firsts []int) []movedHead {
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		if !isOvTag(*s.crefs.at(h)) {
			continue
		}
		block := 0
		if len(firsts) > 1 {
			id, seg, index := s.contentOf(h)
			kept := -1 // the kept row's place in live
			for k, i := range live {
				if w := rs.row(i); w.id == id && w.seg == seg && w.index == index && (kept < 0 || holderCompare(rs, w, rs.row(live[kept]), s.segID) < 0) {
					kept = k
				}
			}
			for kept >= 0 && block+1 < len(firsts) && firsts[block+1] <= kept {
				block++
			}
		}
		out = append(out, movedHead{r: r, h: h, block: block})
	}
	return out
}

// placeHeads gives each head of moved whose row went to the block'th of
// node row r's new blocks that block's reference: r's newest block, which
// appendBlocks has just made it.
func (s *Snapshot) placeHeads(r uint32, moved []movedHead, block int) {
	for _, m := range moved {
		if m.r == r && m.block == block {
			*s.crefs.mut(m.h) = *s.hist.at(r)
		}
	}
}

// readOverlay decodes node row r's overlay blocks, newest first, into rs,
// every row in full, and returns the hist value its chain goes on with in
// the Store.
func (s *Snapshot) readOverlay(r uint32, rs *rowSet) (uint64, error) {
	h := *s.hist.at(r)
	for isOvTag(h) {
		i := ovIndex(h)
		data := s.ov.bytesOf(i)
		at := rs.len()
		if _, err := decodeBlock(data, s.nodes.at(r).id, Ref{Len: uint32(len(data))}, s.segs.len(), rs); err != nil {
			return 0, &StoreError{Err: err}
		}
		rs.addSpan(at, h)
		h = s.ov.blocks.at(i).prev
	}
	return h, nil
}

// liveRows returns the indexes of rs's rows from first on whose segment
// has not left the set.
func (s *Snapshot) liveRows(rs *rowSet, first int) []int {
	var out []int
	for i := first; i < rs.len(); i++ {
		if s.segs.at(rs.row(i).seg).flags&sfRemoved == 0 {
			out = append(out, i)
		}
	}
	return out
}

// rebuildBloom builds the Bloom filter again for twice the ids it holds,
// from every block in the Store, which after a spill holds every row.
// Blocks that other snapshots of the Store appended add ids too, which
// only costs a read when one is asked for.
func (s *Snapshot) rebuildBloom() error {
	f := newBloom(bloomFor(max(s.bloom.count, 1)))
	var rs rowSet
	err := s.st.Scan(func(ref Ref, b []byte) error {
		rs.reset()
		if err := decodeAnyBlock(b, ref, &rs); err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		for i := range rs.len() {
			f.add(&rs.row(i).id)
		}
		return nil
	})
	if err != nil {
		return storeErr(err)
	}
	s.bloom = f
	return nil
}

// decodeAnyBlock decodes a block of whichever node it holds, as a Scan
// reads it, into rs. Its segment row numbers are not checked, since a
// block another snapshot appended numbers segments its own way.
func decodeAnyBlock(b []byte, ref Ref, rs *rowSet) error {
	if len(b) < blockPrevAt {
		return errBlockMalformed
	}
	var node [16]byte
	copy(node[:], b[blockPrevAt-16:blockPrevAt])
	_, err := decodeBlock(b, node, ref, math.MaxInt32, rs)
	return err
}

// appender hands blocks to the Store's Append in batches of at most
// appendBatchBytes, so the Store's one write never needs a large second
// buffer (condition LR-4). A batch holds at most one block of a node.
// Once a node's block is in the Store, the heads whose content rows it took
// from the overlay name it (placeHeads).
type appender struct {
	s     *Snapshot
	batch [][]byte
	nodes []uint32
	moved []movedHead // of the nodes of the batch
	size  int
	// spill marks Spill's appender, which calls peakHook whenever blocks it
	// has built are about to go to the Store (condition LR-15).
	spill bool
}

// built calls peakHook, for Spill's appender, with the blocks about to go
// to the Store alive.
func (a *appender) built() {
	if a.spill && peakHook != nil {
		peakHook(peakSpill)
	}
}

// add appends blocks of node row r, each naming the one before it, and
// then gives the heads of moved, whose content rows they hold, their
// blocks. A node with several blocks appends them one at a time, since
// each must name the place of the one before, which only the Store knows.
func (a *appender) add(r uint32, blocks [][]byte, moved []movedHead) error {
	if len(blocks) > 1 {
		if err := a.send(); err != nil {
			return err
		}
		a.built()
		for j, blk := range blocks {
			if err := a.s.appendBlocks([][]byte{blk}, []uint32{r}); err != nil {
				return err
			}
			a.s.placeHeads(r, moved, j)
		}
		return nil
	}
	if a.size+len(blocks[0]) > appendBatchBytes {
		if err := a.send(); err != nil {
			return err
		}
	}
	a.batch = append(a.batch, blocks[0])
	a.nodes = append(a.nodes, r)
	a.moved = append(a.moved, moved...)
	a.size += len(blocks[0])
	return nil
}

// send appends the batch, and gives the heads whose content rows its blocks
// hold their blocks.
func (a *appender) send() error {
	if len(a.batch) == 0 {
		return nil
	}
	a.built()
	err := a.s.appendBlocks(a.batch, a.nodes)
	if err == nil {
		// Each node of a batch has one block, now its newest.
		for _, m := range a.moved {
			*a.s.crefs.mut(m.h) = *a.s.hist.at(m.r)
		}
	}
	a.batch, a.nodes, a.moved, a.size = a.batch[:0], a.nodes[:0], a.moved[:0], 0
	return err
}
