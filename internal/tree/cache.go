// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The merged-tree cache (layout section 7): the in-memory part of a
// snapshot, which Decode reads back over the Store without reading a
// block. Every integer is big-endian; a count is a uvarint.
//
//	"CCTC", the format byte 1;
//	the key: CodeVersion (4), the segment count and ids (16 each, strictly
//	ascending), Retirements, CountingRuns, Refused and Release (32 each),
//	Profile (2), Unicode (a count and bytes), StoreGen (16), StoreLen (8);
//	node rows, 40 bytes each: id 16, hist 8, head 4, winner 4, rparent 4,
//	flags 2, suffix 1, nheads 1;
//	the deleted nodes out of memory (layout section 8, cut 3), in strictly
//	ascending byte order of id, 25 bytes each: id 16, newest block 8 (a
//	Store reference, packed as hist holds it), kind 1;
//	head rows, 96 bytes each, as in memory but for the name, which is its
//	number in the name table below, followed by the head's content block
//	(8, as crefs holds it; 0 for a head with no content): id 32, written
//	8, placement-since 8, size and flags 8, home 8, node 4, parent 4, name
//	4, chunks 4, chunk count 4, next 4, content block 8 (a head row keeps
//	no modified time since cut 5 of layout section 8);
//	chunk rows, 20 bytes each: the chunk id's first 8 bytes, object 4,
//	offset 4, plain length and location 4 (layout section 8, cut 1; the
//	head row whose range holds a row is not written, since the ranges give
//	it);
//	object ids, 16 each; segment rows, 39 bytes each: id 16, time 8, tag 4,
//	label 4, key 4, level 2, flags 1;
//	the tables of tags (16 each), labels (a count and bytes each) and key
//	ids (16 each);
//	the names heads and kept placements use, each a count and its bytes, in
//	ascending order of their place in memory, so names nothing uses are
//	dropped;
//	the folder index, 16 bytes per entry: folder 4, node 4, hash 8;
//	the Bloom filter: blocks per page, capacity and count (uvarints), a
//	saturated byte, then 256 pages of that many 64-byte blocks;
//	the highest raise-min-writer level (2);
//	the overlay: a count of blocks, and for each its node row (4), the
//	node's block before it as hist holds it (8), and its bytes, a count
//	and the bytes, in the order the merges added them;
//	the small tables, each a count and its entries in ascending order of
//	key: pending names and waiting discards (node 4, id 32, a count and
//	the ids naming it, 32 each), kept placements (node 4, id 32, written
//	8, placement-since 8, parent 4, name number 4), move content sources
//	(head 4, put 32, segment row 4, index 4), the refused-version map (id
//	32, node 16, a count and the base ids, 32 each) and the release set
//	(32 each: an orphan root's node 16 and the parent id that holds it
//	back 16, since CodeVersion 7; finding rules/f207-release-keyed-by-node),
//	followed by its mode, the cache's last byte, since CodeVersion 11: 0 for
//	"only these", 1 for "every orphan root but these" (Input.ReleaseAllBut;
//	the main Claude session's decision G1 of 2026-12-15).
//	Since CodeVersion 6 there is no section of extra holders, which nothing
//	read (finding equivalence/holders-never-read).
//
// A node's hist value, and a head's content block, is a Store reference or
// an overlay tag (overlay.go).
// Head and chunk rows that the incremental merge freed are left out, and
// the rows after them numbered down, so a decoded snapshot has none. So
// are the node rows of the deleted nodes that may leave memory (evictable),
// which go to the deleted nodes out of memory instead: a decoded snapshot
// holds none of those as a node row. The hash indexes are not in it:
// Decode rebuilds them with this process's seed (layout 2.2).
const (
	cacheMagic  = "CCTC"
	cacheFormat = 1
)

// Caps Decode enforces (layout section 7) [judgement for those it does not
// name: the value tables, the small tables, a label and the Unicode name].
const (
	capNodes    = 1 << 25
	capHeads    = 1 << 25
	capChunks   = 1 << 26
	capObjects  = 1 << 24
	capSegments = 1 << 24
	capNames    = 1 << 30 // bytes
	capFolders  = 1 << 25
	capBloom    = 64 << 20 // bytes
	capOverlay  = 64 << 20 // bytes
	capSmall    = 1 << 25  // entries of one small table, or ids in one entry
	capLabel    = 1 << 16
	capUnicode  = 1 << 10

	// capBloomPerPage is the most blocks per page of a Bloom filter of at
	// most capBloom bytes.
	capBloomPerPage = capBloom / (bloomPages * bloomBlockWords * 8)
	// capBloomIDs bounds a Bloom filter's stated capacity and count.
	capBloomIDs = 1 << 40
)

// Row sizes in the cache.
const (
	nodeBytes    = 40
	deletedBytes = 25
	headBytes    = 96
	chunkCBytes  = 20
	segBytes     = 39
)

// cacheWriter writes big-endian integers, keeping the first error.
type cacheWriter struct {
	w   *bufio.Writer
	err error
	b   [binary.MaxVarintLen64]byte
}

func (c *cacheWriter) bytes(b []byte) {
	if c.err == nil {
		_, c.err = c.w.Write(b)
	}
}
func (c *cacheWriter) u8(v uint8)   { c.bytes([]byte{v}) }
func (c *cacheWriter) u16(v uint16) { c.bytes(binary.BigEndian.AppendUint16(c.b[:0], v)) }
func (c *cacheWriter) u32(v uint32) { c.bytes(binary.BigEndian.AppendUint32(c.b[:0], v)) }
func (c *cacheWriter) u64(v uint64) { c.bytes(binary.BigEndian.AppendUint64(c.b[:0], v)) }

// count writes n as a uvarint, and refuses it when it is above limit, the
// cap Decode reads it with, so that Encode never writes a cache Decode
// refuses (finding hostile/encode-past-decode-caps).
func (c *cacheWriter) count(n int, limit uint64, what string) {
	c.within(uint64(n), limit, what)
	c.bytes(binary.AppendUvarint(c.b[:0], uint64(n)))
}

// within refuses n, a count or a total of what, when it is above limit,
// Decode's cap.
func (c *cacheWriter) within(n, limit uint64, what string) {
	if c.err == nil && n > limit {
		c.err = fmt.Errorf("tree: the snapshot's %s %d is above the merged-tree cache's cap %d, which Decode refuses", what, n, limit)
	}
}

// str writes s's length, at most limit, and its bytes; what names the
// length.
func (c *cacheWriter) str(s string, limit uint64, what string) {
	c.count(len(s), limit, what)
	c.bytes([]byte(s))
}

// writeKey writes a cache key, CodeVersion first and StoreLen last.
func writeKey(w io.Writer, k *CacheKey) error {
	c := &cacheWriter{w: bufio.NewWriter(w)}
	c.key(k)
	if c.err != nil {
		return c.err
	}
	return c.w.Flush()
}

func (c *cacheWriter) key(k *CacheKey) {
	c.u32(k.Code)
	c.count(len(k.Segments), capSegments, "key segment count")
	for _, id := range k.Segments {
		c.bytes(id[:])
	}
	for _, h := range [][32]byte{k.Retirements, k.CountingRuns, k.Refused, k.Release} {
		c.bytes(h[:])
	}
	c.u16(k.Profile)
	c.str(k.Unicode, capUnicode, "Unicode tables length")
	c.bytes(k.StoreGen[:])
	c.u64(uint64(k.StoreLen))
}

// Encode writes the in-memory part of s to w as merged-tree cache bytes
// under key, with key.Code set to this build's CodeVersion (M2 design 6.2,
// layout section 7). It refuses a key whose segments are not in strictly
// ascending order, or whose StoreLen is negative or ends before a block s
// names, since Decode would refuse what it wrote. It writes the snapshot's
// tables as they are, but for the deleted nodes that may now leave memory,
// which it writes to the directory of deleted nodes out of memory with
// those s already holds there (layout section 8, cut 3): a merge leaves a
// node it deletes in memory, and the snapshot that the cache gives back
// does not hold it. It reads no block.
func (s *Snapshot) Encode(w io.Writer, key CacheKey) error {
	key.Code = CodeVersion
	// Checked here, not only against the blocks s names: a snapshot whose
	// rows are all in the overlay names none (finding
	// cache/encode-negative-storelen).
	if key.StoreLen < 0 {
		return fmt.Errorf("tree: the cache key's store length %d is negative", key.StoreLen)
	}
	for i := 1; i < len(key.Segments); i++ {
		if bytes.Compare(key.Segments[i-1][:], key.Segments[i][:]) >= 0 {
			return errors.New("tree: the cache key's segments are not in strictly ascending order")
		}
	}
	// Every block the snapshot names: each overlay block's previous one,
	// each node's newest, and each head's content block, checked in place.
	within := func(h uint64) error {
		if h != 0 && !isOvTag(h) {
			if ref := unpackRef(h); ref.Off+int64(ref.Len) > key.StoreLen {
				return fmt.Errorf("tree: the cache key's store length %d ends before the block at %d", key.StoreLen, ref.Off)
			}
		}
		return nil
	}
	for i := range s.ov.blocks.len() {
		if err := within(s.ov.blocks.at(i).prev); err != nil {
			return err
		}
	}
	for _, t := range []*table[uint64]{&s.hist, &s.crefs} {
		for i := range t.len() {
			if err := within(*t.at(i)); err != nil {
				return err
			}
		}
	}
	var err error
	s.deleted.each(func(e *deletedNode) bool {
		err = within(e.block())
		return err == nil
	})
	if err != nil {
		return err
	}
	c := &cacheWriter{w: bufio.NewWriterSize(w, 64<<10)}
	c.bytes([]byte(cacheMagic))
	c.u8(cacheFormat)
	c.key(&key)

	// Head and chunk rows in use, and their numbers in the cache.
	headNo, chunkNo := s.liveNumbers()
	// The deleted nodes that leave memory now (layout section 8, cut 3),
	// and the numbers of the node rows that stay.
	nodeNo, leaving := s.leavingNumbers()

	// The names in use, numbered in ascending order of their offsets.
	var offs []uint32
	for h := uint32(1); h < s.heads.len(); h++ {
		if hr := s.heads.at(h); hasPlacement(hr.kind()) && headNo.live(h) {
			offs = append(offs, hr.name)
		}
	}
	for _, kp := range s.small.kept {
		offs = append(offs, kp.name)
	}
	slices.Sort(offs)
	offs = slices.Compact(offs)
	number := func(off uint32) uint32 {
		i, _ := slices.BinarySearch(offs, off)
		return uint32(i)
	}

	c.count(int(nodeNo.count(s.nodes.len())), capNodes, "node count")
	for r := range s.nodes.len() {
		if !nodeNo.live(r) {
			continue
		}
		n := s.nodes.at(r)
		c.bytes(n.id[:])
		c.u64(*s.hist.at(r))
		c.u32(headNo.of(n.head))
		c.u32(headNo.of(n.winner))
		c.u32(nodeNo.of(n.rparent))
		c.u16(n.flags)
		c.u8(n.suffix)
		c.u8(n.nheads)
	}
	// The directory of deleted nodes out of memory, with the nodes that
	// leave memory now, in ascending byte order of id.
	c.count(int(s.deleted.len())+len(leaving), capNodes, "deleted node count")
	writeDeleted := func(id *format.NodeID, block uint64, kind format.NodeKind) {
		c.bytes(id[:])
		c.u64(block)
		c.u8(uint8(kind))
	}
	writeLeaving := func(r uint32) {
		n := s.nodes.at(r)
		writeDeleted(&n.id, *s.hist.at(r), n.kind())
	}
	s.deleted.each(func(e *deletedNode) bool {
		for ; len(leaving) > 0 && bytes.Compare(s.nodes.at(leaving[0]).id[:], e.id[:]) < 0; leaving = leaving[1:] {
			writeLeaving(leaving[0])
		}
		writeDeleted(&e.id, e.block(), e.kind())
		return true
	})
	for _, r := range leaving {
		writeLeaving(r)
	}
	c.count(int(headNo.count(s.heads.len())), capHeads, "head count")
	for h := range s.heads.len() {
		if !headNo.live(h) {
			continue
		}
		hr := s.heads.at(h)
		name := uint32(0)
		if h != 0 && hasPlacement(hr.kind()) {
			name = number(hr.name)
		}
		c.bytes(hr.id[:])
		c.u64(uint64(hr.written))
		c.u64(uint64(hr.psince))
		c.u64(hr.sizeFlags)
		c.u64(hr.home)
		for _, v := range []uint32{nodeNo.of(hr.node), nodeNo.of(hr.parent), name, chunkNo.of(hr.chunks), hr.nchunks, headNo.of(hr.next)} {
			c.u32(v)
		}
		c.u64(*s.crefs.at(h))
	}
	c.count(int(chunkNo.count(s.chunks.len())), capChunks, "chunk count")
	for i := range s.chunks.len() {
		if !chunkNo.live(i) {
			continue
		}
		cr := s.chunks.at(i)
		c.bytes(cr.prefix[:])
		c.u32(cr.object)
		c.u32(cr.offset)
		c.u32(cr.plainLoc)
	}
	c.count(int(s.objects.len()), capObjects, "object count")
	for i := range s.objects.len() {
		c.bytes(s.objects.at(i)[:])
	}
	c.count(int(s.segs.len()), capSegments, "segment count")
	for i := range s.segs.len() {
		sr := s.segs.at(i)
		c.bytes(sr.id[:])
		c.u64(uint64(sr.time))
		c.u32(sr.tag)
		c.u32(sr.label)
		c.u32(sr.key)
		c.u16(sr.level)
		c.u8(sr.flags)
	}
	t := s.small
	c.count(len(t.tags), capSegments, "tag count")
	for _, v := range t.tags {
		c.bytes(v[:])
	}
	c.count(len(t.labels), capSegments, "label count")
	for _, v := range t.labels {
		c.str(v, capLabel, "label length")
	}
	c.count(len(t.keys), capSegments, "key id count")
	for _, v := range t.keys {
		c.bytes(v[:])
	}
	c.count(len(offs), capNames, "name count")
	total := uint64(0)
	for _, off := range offs {
		name := s.names.get(off)
		total += uint64(len(name))
		c.within(total, capNames, "names' total bytes")
		c.str(name, maxName, "name length")
	}
	c.count(int(s.folders.len()), capFolders, "folder entry count")
	for i := range s.folders.len() {
		e := s.folders.at(i)
		c.u32(nodeNo.of(e.folder))
		c.u32(nodeNo.of(e.node))
		c.u64(e.hash)
	}
	f := &s.bloom
	c.count(int(f.perPage), capBloomPerPage, "Bloom blocks per page")
	c.count(int(f.capacity), capBloomIDs, "Bloom capacity")
	c.count(int(f.count), capBloomIDs, "Bloom count")
	if f.saturated {
		c.u8(1)
	} else {
		c.u8(0)
	}
	if f.perPage > 0 {
		for p := range f.pages {
			for _, w := range f.pages[p] {
				c.u64(w)
			}
		}
	}
	c.u16(s.maxRaise)
	c.count(int(s.ov.blocks.len()), capSmall, "overlay block count")
	total = 0
	for i := range s.ov.blocks.len() {
		b := s.ov.blocks.at(i)
		c.u32(nodeNo.of(b.node))
		c.u64(b.prev)
		total += uint64(b.n)
		c.within(total, capOverlay, "overlay's total bytes")
		c.count(int(b.n), MaxBlock, "overlay block length")
		c.bytes(s.ov.bytesOf(i))
	}

	// The lists of the small tables are written grouped by (node, id), in
	// ascending order, with the ids naming each; those of the nodes that
	// leave memory now are not written.
	writeNamed := func(m map[uint32][]namedID, what, naming string) {
		groups := slices.DeleteFunc(groupNamed(m), func(g []keyedID) bool { return !nodeNo.live(g[0].node) })
		c.count(len(groups), capSmall, what)
		for _, g := range groups {
			c.u32(nodeNo.of(g[0].node))
			c.bytes(g[0].id[:])
			c.count(len(g), capSmall, naming)
			for _, e := range g {
				c.bytes(e.by[:])
			}
		}
	}
	writeNamed(t.pending, "pending name count", "pending name naming count")
	writeNamed(t.waiting, "waiting discard count", "waiting discard naming count")
	rows := slices.Sorted(func(yield func(uint32) bool) {
		for r := range t.kept {
			if !yield(r) {
				return
			}
		}
	})
	c.count(len(rows), capSmall, "kept placement count")
	for _, r := range rows {
		kp := t.kept[r]
		c.u32(nodeNo.of(r))
		c.bytes(kp.id[:])
		c.u64(uint64(kp.written))
		c.u64(uint64(kp.psince))
		c.u32(nodeNo.of(kp.parent))
		c.u32(number(kp.name))
	}
	rows = slices.Sorted(func(yield func(uint32) bool) {
		for h := range t.moveSrc {
			if !yield(h) {
				return
			}
		}
	})
	c.count(len(rows), capSmall, "move source count")
	for _, h := range rows {
		src := t.moveSrc[h]
		c.u32(headNo.of(h))
		c.bytes(src.put[:])
		c.u32(src.seg)
		c.u32(src.index)
	}
	ids := slices.SortedFunc(func(yield func(format.VersionID) bool) {
		for id := range t.refused {
			if !yield(id) {
				return
			}
		}
	}, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	c.count(len(ids), capSmall, "refused version count")
	for _, id := range ids {
		rf := t.refused[id]
		c.bytes(id[:])
		c.bytes(rf.Node[:])
		c.count(len(rf.Base), maxBases, "refused base count")
		for _, b := range rf.Base {
			c.bytes(b[:])
		}
	}
	roots := slices.SortedFunc(func(yield func(Root) bool) {
		for rt, ok := range t.release {
			if ok && !yield(rt) {
				return
			}
		}
	}, compareRoots)
	c.count(len(roots), capSmall, "release count")
	for _, rt := range roots {
		c.bytes(rt.Node[:])
		c.bytes(rt.Missing[:])
	}
	var mode uint8
	if t.releaseAllBut {
		mode = 1
	}
	c.u8(mode)
	if c.err != nil {
		return c.err
	}
	return c.w.Flush()
}

// numbering gives head or chunk rows their numbers in the cache, which
// leaves out the rows no head uses; its zero value numbers every row as it
// is.
type numbering struct {
	used  []bool   // nil when every row is in use
	below []uint32 // how many rows in use come before each row, and before the end
}

func (n *numbering) live(r uint32) bool { return n.used == nil || n.used[r] }

func (n *numbering) of(r uint32) uint32 {
	switch {
	case n.used == nil:
		return r
	case int(r) >= len(n.used):
		// A number past the table, which only a damaged snapshot holds,
		// stays past it, so Decode refuses it as it would have.
		return r - uint32(len(n.used)) + n.below[len(n.used)]
	}
	return n.below[r]
}

func (n *numbering) count(rows uint32) uint32 {
	if n.used == nil {
		return rows
	}
	return n.below[rows]
}

func newNumbering(used []bool) numbering {
	below := make([]uint32, len(used)+1)
	for i, u := range used {
		below[i+1] = below[i]
		if u {
			below[i+1]++
		}
	}
	return numbering{used: used, below: below}
}

// leavingNumbers returns the numbers in the cache of the node rows that
// stay in memory, and the rows that leave it now, in ascending byte order
// of id: the deleted nodes evictable gives (layout section 8, cut 3). Encode
// writes those to the directory of deleted nodes out of memory, so a
// decoded snapshot holds them there; the zero numbering when none leaves.
func (s *Snapshot) leavingNumbers() (numbering, []uint32) {
	out := s.evictable()
	if out == nil {
		return numbering{}, nil
	}
	var leaving []uint32
	for r, o := range out {
		if o {
			leaving = append(leaving, uint32(r))
		}
		out[r] = !o
	}
	slices.SortFunc(leaving, func(a, b uint32) int { return bytes.Compare(s.nodes.at(a).id[:], s.nodes.at(b).id[:]) })
	return newNumbering(out), leaving
}

// liveNumbers numbers the head and chunk rows a node's list uses, when the
// incremental merge freed some, so Encode leaves the free rows out.
func (s *Snapshot) liveNumbers() (heads, chunks numbering) {
	if len(s.small.freeHeads) == 0 && !s.small.anyFreeChunks() {
		return heads, chunks
	}
	hu, cu := make([]bool, s.heads.len()), make([]bool, s.chunks.len())
	hu[0], cu[0] = true, true
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
			hu[h] = true
			hr := s.heads.at(h)
			for x := hr.chunks; x < hr.chunks+hr.nchunks; x++ {
				cu[x] = true
			}
		}
	}
	return newNumbering(hu), newNumbering(cu)
}

// keyedID is one entry of a node's list in a small table: the node row,
// the id the entry is about, and the id naming it.
type keyedID struct {
	node   uint32
	id, by format.VersionID
}

// groupNamed returns the entries of m grouped by (node, id), in ascending
// order of node row, id and naming id.
func groupNamed(m map[uint32][]namedID) [][]keyedID {
	var all []keyedID
	for r, list := range m {
		for _, e := range list {
			all = append(all, keyedID{node: r, id: e.id, by: e.by})
		}
	}
	slices.SortFunc(all, func(a, b keyedID) int {
		return cmp.Or(cmp.Compare(a.node, b.node), bytes.Compare(a.id[:], b.id[:]), bytes.Compare(a.by[:], b.by[:]))
	})
	return groupBy(all, func(a, b keyedID) bool { return a.node == b.node && a.id == b.id })
}

// groupBy cuts sorted into runs of entries that same says are in one group.
func groupBy[E any](sorted []E, same func(a, b E) bool) [][]E {
	var out [][]E
	for lo := 0; lo < len(sorted); {
		hi := lo + 1
		for hi < len(sorted) && same(sorted[lo], sorted[hi]) {
			hi++
		}
		out = append(out, sorted[lo:hi])
		lo = hi
	}
	return out
}

// nodeKeyCompare orders (node row, id) keys as the cache writes them.
func nodeKeyCompare(an uint32, aid format.VersionID, bn uint32, bid format.VersionID) int {
	return cmp.Or(cmp.Compare(an, bn), bytes.Compare(aid[:], bid[:]))
}

// cacheReader reads the cache's bytes, keeping the first error and never
// more than max bytes.
type cacheReader struct {
	r       *bufio.Reader
	n, max  int64
	err     error
	scratch []byte
}

func (c *cacheReader) fail(what string) {
	if c.err == nil {
		c.err = fmt.Errorf("%w: %s at byte %d", ErrCache, what, c.n)
	}
}

// read returns the next n bytes, valid until the next read; nil after an
// error, after which every read gives zero values.
func (c *cacheReader) read(n int, what string) []byte {
	if c.err != nil {
		return nil
	}
	if int64(n) > c.max-c.n {
		c.fail(what + ": more than the cache's max bytes")
		return nil
	}
	if cap(c.scratch) < n {
		c.scratch = make([]byte, n)
	}
	b := c.scratch[:n]
	if _, err := io.ReadFull(c.r, b); err != nil {
		c.fail(what + ": cut short")
		return nil
	}
	c.n += int64(n)
	return b
}

func (c *cacheReader) u8(what string) uint8 {
	if b := c.read(1, what); b != nil {
		return b[0]
	}
	return 0
}

func (c *cacheReader) u16(what string) uint16 {
	if b := c.read(2, what); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (c *cacheReader) u32(what string) uint32 {
	if b := c.read(4, what); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (c *cacheReader) u64(what string) uint64 {
	if b := c.read(8, what); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

// count reads a uvarint count and refuses one above limit.
func (c *cacheReader) count(limit uint64, what string) int {
	if c.err != nil {
		return 0
	}
	var v uint64
	for shift := uint(0); ; shift += 7 {
		b := c.u8(what)
		if c.err != nil {
			return 0
		}
		if shift == 63 && b > 1 {
			c.fail(what + " is not a uvarint")
			return 0
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			break
		}
	}
	if v > limit {
		c.fail(fmt.Sprintf("%s %d is above its cap %d", what, v, limit))
		return 0
	}
	return int(v)
}

func (c *cacheReader) str(limit uint64, what string) string {
	n := c.count(limit, what+" length")
	return string(c.read(n, what))
}

func (c *cacheReader) id16(what string) (v [16]byte) {
	copy(v[:], c.read(16, what))
	return v
}

func (c *cacheReader) id32(what string) (v [32]byte) {
	copy(v[:], c.read(32, what))
	return v
}

// rows reads count rows of size bytes a page at a time, so a table's page
// is allocated only after its bytes are read, and calls add with each.
func (c *cacheReader) rows(count, size int, what string, add func(b []byte)) {
	for done := 0; done < count && c.err == nil; {
		k := min(pageRows, count-done)
		b := c.read(k*size, what)
		for i := 0; i < k && b != nil; i++ {
			add(b[i*size : (i+1)*size])
		}
		done += k
	}
}

// Decode reads merged-tree cache bytes from r over the Store st and returns
// the snapshot and its key (M2 design 6.2, layout section 7). It reads no
// block of st. It refuses with an error wrapping ErrCache, and never
// panics on, input of more than max bytes, malformed bytes, a cache that
// another CodeVersion wrote, a block reference that ends past the key's
// StoreLen or is longer than MaxBlock, and tables that disagree, which
// checkSnapshot lists; it allocates a table's page only after reading its
// bytes, so a false count allocates nothing. It rebuilds the hash indexes
// with this process's seed.
func Decode(r io.Reader, max int64, st Store) (*Snapshot, CacheKey, error) {
	return DecodeChecked(r, max, st, nil)
}

// DecodeChecked is Decode, but for check, when not nil, which is given the
// key once it is read, of this CodeVersion, before any byte of the tables:
// an error from check ends the decoding at once and is returned as it is,
// so a caller refuses a cache whose key it cannot use without decoding the
// snapshot, which allocates about as much as the cache is long (the slice
// 4 plan's 3.4, "At Open"; the main Claude session's decision G8 of
// 2026-12-15, finding refused-cache-decoded-whole of the review of its
// sub-step 9).
func DecodeChecked(r io.Reader, max int64, st Store, check func(*CacheKey) error) (*Snapshot, CacheKey, error) {
	c := &cacheReader{r: bufio.NewReaderSize(r, 64<<10), max: max}
	if string(c.read(len(cacheMagic), "magic")) != cacheMagic || c.u8("format") != cacheFormat {
		c.fail("not a merged-tree cache of this format")
	}
	key := c.key()
	if c.err == nil && key.Code != CodeVersion {
		c.fail(fmt.Sprintf("written by tree code version %d, not %d", key.Code, CodeVersion))
	}
	if c.err == nil && check != nil {
		if err := check(&key); err != nil {
			return nil, CacheKey{}, err
		}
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
	if err := checkSnapshot(s, &key); err != nil {
		return nil, CacheKey{}, err
	}
	return s, key, nil
}

func (c *cacheReader) key() CacheKey {
	var k CacheKey
	k.Code = c.u32("code version")
	n := c.count(capSegments, "key segment count")
	for range n {
		if c.err != nil {
			break
		}
		id := wire.ObjectID(c.id16("key segment"))
		if len(k.Segments) > 0 && bytes.Compare(k.Segments[len(k.Segments)-1][:], id[:]) >= 0 {
			c.fail("key segments not in strictly ascending order")
		}
		k.Segments = append(k.Segments, id)
	}
	k.Retirements, k.CountingRuns = c.id32("retirements"), c.id32("counting runs")
	k.Refused, k.Release = c.id32("refused versions"), c.id32("release set")
	k.Profile = c.u16("profile")
	k.Unicode = c.str(capUnicode, "Unicode tables")
	k.StoreGen = c.id16("store generation")
	k.StoreLen = int64(c.u64("store length"))
	if c.err == nil && k.StoreLen < 0 {
		c.fail("negative store length")
	}
	return k
}

// tables reads the row tables, the value tables, the names, the folder
// index, the Bloom filter, the highest level and the overlay into s, and
// returns the arena offset of each name number.
func (c *cacheReader) tables(s *Snapshot) []uint32 {
	n := c.count(capNodes, "node count")
	c.rows(n, nodeBytes, "node rows", func(b []byte) {
		s.nodes.add(nodeRow{
			id: format.NodeID(b[0:16]), head: binary.BigEndian.Uint32(b[24:]), winner: binary.BigEndian.Uint32(b[28:]),
			rparent: binary.BigEndian.Uint32(b[32:]), flags: binary.BigEndian.Uint16(b[36:]), suffix: b[38], nheads: b[39],
		})
		s.hist.add(binary.BigEndian.Uint64(b[16:]))
	})
	n = c.count(capNodes, "deleted node count")
	c.rows(n, deletedBytes, "deleted nodes", func(b []byte) {
		block, kind := binary.BigEndian.Uint64(b[16:]), b[24]
		if block&deletedKindMask != 0 || kind > 3 {
			c.fail("a deleted node's block longer than MaxBlock, or its kind out of range")
			return
		}
		s.deleted.add(newDeletedNode(format.NodeID(b[0:16]), block, format.NodeKind(kind)))
	})
	n = c.count(capHeads, "head count")
	c.rows(n, headBytes, "head rows", func(b []byte) {
		u32 := func(at int) uint32 { return binary.BigEndian.Uint32(b[at:]) }
		u64 := func(at int) uint64 { return binary.BigEndian.Uint64(b[at:]) }
		s.heads.add(headRow{
			id: format.VersionID(b[0:32]), written: int64(u64(32)), psince: int64(u64(40)),
			sizeFlags: u64(48), home: u64(56), node: u32(64), parent: u32(68), name: u32(72), chunks: u32(76),
			nchunks: u32(80), next: u32(84),
		})
		s.crefs.add(u64(88))
	})
	n = c.count(capChunks, "chunk count")
	c.rows(n, chunkCBytes, "chunk rows", func(b []byte) {
		s.chunks.add(chunkRow{
			prefix: [chunkPrefix]byte(b[0:chunkPrefix]), object: binary.BigEndian.Uint32(b[8:]), offset: binary.BigEndian.Uint32(b[12:]),
			plainLoc: binary.BigEndian.Uint32(b[16:]),
		})
	})
	n = c.count(capObjects, "object count")
	c.rows(n, 16, "object ids", func(b []byte) { s.objects.add(wire.ObjectID(b)) })
	n = c.count(capSegments, "segment count")
	c.rows(n, segBytes, "segment rows", func(b []byte) {
		s.segs.add(segRow{
			id: wire.ObjectID(b[0:16]), time: int64(binary.BigEndian.Uint64(b[16:])), tag: binary.BigEndian.Uint32(b[24:]),
			label: binary.BigEndian.Uint32(b[28:]), key: binary.BigEndian.Uint32(b[32:]), level: binary.BigEndian.Uint16(b[36:]), flags: b[38],
		})
	})
	t := s.small
	n = c.count(capSegments, "tag count")
	for range n {
		if c.err != nil {
			break
		}
		t.tags = append(t.tags, c.id16("tag"))
	}
	n = c.count(capSegments, "label count")
	for range n {
		if c.err != nil {
			break
		}
		t.labels = append(t.labels, c.str(capLabel, "label"))
	}
	n = c.count(capSegments, "key id count")
	for range n {
		if c.err != nil {
			break
		}
		t.keys = append(t.keys, c.id16("key id"))
	}
	n = c.count(capNames, "name count")
	var offs []uint32
	total := 0
	for range n {
		if c.err != nil {
			break
		}
		name := c.str(maxName, "name")
		if total += len(name); c.err == nil && (total > capNames || names.ValidSegment(name) != nil) {
			c.fail("a name the format does not store, or names over their cap")
		}
		if c.err == nil {
			offs = append(offs, s.names.add(name))
		}
	}
	n = c.count(capFolders, "folder entry count")
	c.rows(n, 16, "folder entries", func(b []byte) {
		s.folders.add(folderEntry{folder: binary.BigEndian.Uint32(b), node: binary.BigEndian.Uint32(b[4:]), hash: binary.BigEndian.Uint64(b[8:])})
	})
	c.bloom(&s.bloom)
	s.maxRaise = c.u16("highest level")
	n = c.count(capSmall, "overlay block count")
	ovTotal := 0
	for range n {
		if c.err != nil {
			break
		}
		b := ovBlock{node: c.u32("overlay node"), prev: c.u64("overlay previous block")}
		size := c.count(MaxBlock, "overlay block length")
		if ovTotal += size; c.err == nil && ovTotal > capOverlay {
			c.fail("an overlay over its cap")
		}
		data := c.read(size, "overlay block")
		if c.err != nil {
			break
		}
		b.off, b.n = s.ov.log.append(data), uint32(size)
		s.ov.blocks.add(b)
	}
	return offs
}

// bloom reads the Bloom filter (layout 2.2).
func (c *cacheReader) bloom(f *bloom) {
	perPage := c.count(capBloomPerPage, "Bloom blocks per page")
	capacity := c.count(capBloomIDs, "Bloom capacity")
	count := c.count(capBloomIDs, "Bloom count")
	saturated := c.u8("Bloom saturated")
	if c.err != nil {
		return
	}
	*f = bloom{capacity: uint64(capacity), perPage: bloomPerPage(uint64(capacity))}
	if f.perPage != uint64(perPage) || saturated > 1 || saturated == 1 && perPage != 0 {
		c.fail("a Bloom filter whose shape does not match its capacity")
		return
	}
	f.count, f.saturated = uint64(count), saturated == 1
	words := perPage * bloomBlockWords
	for p := range bloomPages {
		if words == 0 {
			break
		}
		b := c.read(words*8, "Bloom page")
		if b == nil {
			return
		}
		page := make([]uint64, words)
		for i := range page {
			page[i] = binary.BigEndian.Uint64(b[i*8:])
		}
		f.pages[p], f.owned[p] = page, true
	}
}

// smallTables reads the small tables into s; nameOffs maps name numbers to
// arena offsets.
func (c *cacheReader) smallTables(s *Snapshot, nameOffs []uint32) {
	t := s.small
	var lastNode uint32
	var lastID format.VersionID
	key := func(i int, what string) (uint32, format.VersionID) {
		node, id := c.u32(what+" node"), format.VersionID(c.id32(what+" id"))
		if c.err == nil && i > 0 && nodeKeyCompare(lastNode, lastID, node, id) >= 0 {
			c.fail(what + " entries not in ascending order")
		}
		lastNode, lastID = node, id
		return node, id
	}
	readNamed := func(m map[uint32][]namedID, what string) {
		n := c.count(capSmall, what+" count")
		for i := range n {
			if c.err != nil {
				return
			}
			node, id := key(i, what)
			k2 := c.count(capSmall, what+" naming count")
			for range k2 {
				if c.err != nil {
					return
				}
				m[node] = append(m[node], namedID{id: id, by: c.id32(what + " naming id")})
			}
			if k2 == 0 {
				c.fail(what + " entry names nothing")
			}
		}
	}
	readNamed(t.pending, "pending name")
	readNamed(t.waiting, "waiting discard")
	for _, m := range []map[uint32][]namedID{t.pending, t.waiting} {
		for _, list := range m {
			t.names += len(list)
		}
	}
	n := c.count(capSmall, "kept placement count")
	prev := -1
	for range n {
		if c.err != nil {
			return
		}
		r := c.u32("kept node")
		kp := keptPlacement{id: c.id32("kept id"), written: int64(c.u64("kept written")), psince: int64(c.u64("kept since")), parent: c.u32("kept parent")}
		num := c.u32("kept name")
		if c.err == nil && (int64(r) <= int64(prev) || uint64(num) >= uint64(len(nameOffs))) {
			c.fail("kept placements out of order, or a name number out of range")
		}
		if c.err == nil {
			kp.name, prev = nameOffs[num], int(r)
			t.kept[r] = kp
		}
	}
	n = c.count(capSmall, "move source count")
	prev = -1
	for range n {
		if c.err != nil {
			return
		}
		h := c.u32("move head")
		src := contentSource{put: c.id32("move put"), seg: c.u32("move segment"), index: c.u32("move index")}
		if c.err == nil && int64(h) <= int64(prev) {
			c.fail("move sources out of order")
		}
		prev = int(h)
		t.moveSrc[h] = src
	}
	n = c.count(capSmall, "refused version count")
	t.refused = make(map[format.VersionID]Refused)
	for i := range n {
		if c.err != nil {
			return
		}
		id := format.VersionID(c.id32("refused id"))
		rf := Refused{Node: c.id16("refused node")}
		k := c.count(maxBases, "refused base count")
		for range k {
			rf.Base = append(rf.Base, c.id32("refused base"))
		}
		if c.err == nil && i > 0 && bytes.Compare(lastID[:], id[:]) >= 0 {
			c.fail("refused versions not in ascending order")
		}
		// A refused version Merge refuses, which no snapshot holds (finding
		// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461).
		if why := refusedFault(&rf); c.err == nil && why != "" {
			c.fail("refused version: " + why)
		}
		lastID = id
		t.refused[id] = rf
	}
	t.refusedBy, t.refusedNames = refusedByNode(t.refused)
	n = c.count(capSmall, "release count")
	t.release = make(map[Root]bool)
	var lastRelease Root
	for i := range n {
		if c.err != nil {
			return
		}
		rt := Root{Node: c.id16("released root's node"), Missing: c.id16("released root's missing parent")}
		if c.err == nil && i > 0 && compareRoots(lastRelease, rt) >= 0 {
			c.fail("release set not in ascending order")
		}
		lastRelease = rt
		t.release[rt] = true
	}
	switch c.u8("release mode") {
	case 0:
	case 1:
		t.releaseAllBut = true
	default:
		c.fail("a release mode other than 0 and 1")
	}
	// Head names are numbers in the cache; give them their offsets.
	for h := uint32(1); h < s.heads.len() && c.err == nil; h++ {
		hr := s.heads.at(h)
		if !hasPlacement(hr.kind()) {
			continue
		}
		if uint64(hr.name) >= uint64(len(nameOffs)) {
			c.fail("a head's name number out of range")
			return
		}
		s.heads.mut(h).name = nameOffs[hr.name]
	}
}
