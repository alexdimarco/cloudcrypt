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
//	head rows, 96 bytes each, as in memory but for the name, which is its
//	number in the name table below;
//	chunk rows, 48 bytes each: id 32, object 4, offset 4, plain length and
//	location 4, content home 4;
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
//	the overlay: a count of rows, always 0 in this code version, which
//	keeps no overlay;
//	the small tables, each a count and its entries in ascending order of
//	key: pending names and waiting discards (node 4, id 32, a count and
//	the ids naming it, 32 each), extra holders (node 4, id 32, a count and
//	segment row 4 and index 4 each), kept placements (node 4, id 32,
//	written 8, placement-since 8, parent 4, name number 4), move content
//	sources (head 4, put 32, segment row 4, index 4), the refused-version
//	map (id 32, node 16, a count and the base ids, 32 each) and the
//	release set (node 16 each).
//
// The hash indexes are not in it: Decode rebuilds them with this process's
// seed (layout 2.2).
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
	capSmall    = 1 << 25  // entries of one small table, or ids in one entry
	capLabel    = 1 << 16
	capUnicode  = 1 << 10
)

// Row sizes in the cache.
const (
	nodeBytes   = 40
	headBytes   = 96
	chunkCBytes = 48
	segBytes    = 39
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
func (c *cacheWriter) count(n int)  { c.bytes(binary.AppendUvarint(c.b[:0], uint64(n))) }
func (c *cacheWriter) str(s string) {
	c.count(len(s))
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
	c.count(len(k.Segments))
	for _, id := range k.Segments {
		c.bytes(id[:])
	}
	for _, h := range [][32]byte{k.Retirements, k.CountingRuns, k.Refused, k.Release} {
		c.bytes(h[:])
	}
	c.u16(k.Profile)
	c.str(k.Unicode)
	c.bytes(k.StoreGen[:])
	c.u64(uint64(k.StoreLen))
}

// Encode writes the in-memory part of s to w as merged-tree cache bytes
// under key, with key.Code set to this build's CodeVersion (M2 design 6.2,
// layout section 7). It refuses a key whose segments are not in strictly
// ascending order, or whose StoreLen ends before a block s names, since
// Decode would refuse what it wrote. It writes the snapshot's tables as
// they are and reads no block.
func (s *Snapshot) Encode(w io.Writer, key CacheKey) error {
	key.Code = CodeVersion
	for i := 1; i < len(key.Segments); i++ {
		if bytes.Compare(key.Segments[i-1][:], key.Segments[i][:]) >= 0 {
			return errors.New("tree: the cache key's segments are not in strictly ascending order")
		}
	}
	for r := range s.hist.len() {
		if h := *s.hist.at(r); h != 0 {
			if ref := unpackRef(h); key.StoreLen < 0 || ref.Off+int64(ref.Len) > key.StoreLen {
				return fmt.Errorf("tree: the cache key's store length %d ends before the block at %d", key.StoreLen, ref.Off)
			}
		}
	}
	c := &cacheWriter{w: bufio.NewWriterSize(w, 64<<10)}
	c.bytes([]byte(cacheMagic))
	c.u8(cacheFormat)
	c.key(&key)

	// The names in use, numbered in ascending order of their offsets.
	var offs []uint32
	for h := uint32(1); h < s.heads.len(); h++ {
		if hr := s.heads.at(h); hasPlacement(hr.kind()) {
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

	c.count(int(s.nodes.len()))
	for r := range s.nodes.len() {
		n := s.nodes.at(r)
		c.bytes(n.id[:])
		c.u64(*s.hist.at(r))
		c.u32(n.head)
		c.u32(n.winner)
		c.u32(n.rparent)
		c.u16(n.flags)
		c.u8(n.suffix)
		c.u8(n.nheads)
	}
	c.count(int(s.heads.len()))
	for h := range s.heads.len() {
		hr := s.heads.at(h)
		name := uint32(0)
		if h != 0 && hasPlacement(hr.kind()) {
			name = number(hr.name)
		}
		c.bytes(hr.id[:])
		c.u64(uint64(hr.written))
		c.u64(uint64(hr.psince))
		c.u64(uint64(hr.modified))
		c.u64(hr.sizeFlags)
		c.u64(hr.home)
		for _, v := range []uint32{hr.node, hr.parent, name, hr.chunks, hr.nchunks, hr.next} {
			c.u32(v)
		}
	}
	c.count(int(s.chunks.len()))
	for i := range s.chunks.len() {
		cr := s.chunks.at(i)
		c.bytes(cr.id[:])
		c.u32(cr.object)
		c.u32(cr.offset)
		c.u32(cr.plainLoc)
		c.u32(cr.home)
	}
	c.count(int(s.objects.len()))
	for i := range s.objects.len() {
		c.bytes(s.objects.at(i)[:])
	}
	c.count(int(s.segs.len()))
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
	c.count(len(t.tags))
	for _, v := range t.tags {
		c.bytes(v[:])
	}
	c.count(len(t.labels))
	for _, v := range t.labels {
		c.str(v)
	}
	c.count(len(t.keys))
	for _, v := range t.keys {
		c.bytes(v[:])
	}
	c.count(len(offs))
	for _, off := range offs {
		c.str(s.names.get(off))
	}
	c.count(int(s.folders.len()))
	for i := range s.folders.len() {
		e := s.folders.at(i)
		c.u32(e.folder)
		c.u32(e.node)
		c.u64(e.hash)
	}
	f := &s.bloom
	c.count(int(f.perPage))
	c.count(int(f.capacity))
	c.count(int(f.count))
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
	c.count(0) // the overlay

	writeNamed := func(m map[nodeKey][]format.VersionID) {
		keys := sortedNodeKeys(m)
		c.count(len(keys))
		for _, k := range keys {
			c.u32(k.node)
			c.bytes(k.id[:])
			ids := slices.SortedFunc(slices.Values(m[k]), func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
			c.count(len(ids))
			for _, id := range ids {
				c.bytes(id[:])
			}
		}
	}
	writeNamed(t.pending)
	writeNamed(t.waiting)
	keys := sortedNodeKeys(t.holders)
	c.count(len(keys))
	for _, k := range keys {
		c.u32(k.node)
		c.bytes(k.id[:])
		hs := slices.SortedFunc(slices.Values(t.holders[k]), func(a, b holder) int {
			return cmp.Or(cmp.Compare(a.seg, b.seg), cmp.Compare(a.index, b.index))
		})
		c.count(len(hs))
		for _, h := range hs {
			c.u32(h.seg)
			c.u32(h.index)
		}
	}
	rows := slices.Sorted(func(yield func(uint32) bool) {
		for r := range t.kept {
			if !yield(r) {
				return
			}
		}
	})
	c.count(len(rows))
	for _, r := range rows {
		kp := t.kept[r]
		c.u32(r)
		c.bytes(kp.id[:])
		c.u64(uint64(kp.written))
		c.u64(uint64(kp.psince))
		c.u32(kp.parent)
		c.u32(number(kp.name))
	}
	rows = slices.Sorted(func(yield func(uint32) bool) {
		for h := range t.moveSrc {
			if !yield(h) {
				return
			}
		}
	})
	c.count(len(rows))
	for _, h := range rows {
		src := t.moveSrc[h]
		c.u32(h)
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
	c.count(len(ids))
	for _, id := range ids {
		rf := t.refused[id]
		c.bytes(id[:])
		c.bytes(rf.Node[:])
		c.count(len(rf.Base))
		for _, b := range rf.Base {
			c.bytes(b[:])
		}
	}
	nodes := slices.SortedFunc(func(yield func(format.NodeID) bool) {
		for n, ok := range t.release {
			if ok && !yield(n) {
				return
			}
		}
	}, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	c.count(len(nodes))
	for _, n := range nodes {
		c.bytes(n[:])
	}
	if c.err != nil {
		return c.err
	}
	return c.w.Flush()
}

// sortedNodeKeys returns m's keys in ascending order of node row, then id.
func sortedNodeKeys[V any](m map[nodeKey]V) []nodeKey {
	return slices.SortedFunc(func(yield func(nodeKey) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}, nodeKeyCompare)
}

func nodeKeyCompare(a, b nodeKey) int {
	return cmp.Or(cmp.Compare(a.node, b.node), bytes.Compare(a.id[:], b.id[:]))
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
	n = c.count(capHeads, "head count")
	c.rows(n, headBytes, "head rows", func(b []byte) {
		u32 := func(at int) uint32 { return binary.BigEndian.Uint32(b[at:]) }
		u64 := func(at int) uint64 { return binary.BigEndian.Uint64(b[at:]) }
		s.heads.add(headRow{
			id: format.VersionID(b[0:32]), written: int64(u64(32)), psince: int64(u64(40)), modified: int64(u64(48)),
			sizeFlags: u64(56), home: u64(64), node: u32(72), parent: u32(76), name: u32(80), chunks: u32(84),
			nchunks: u32(88), next: u32(92),
		})
	})
	n = c.count(capChunks, "chunk count")
	c.rows(n, chunkCBytes, "chunk rows", func(b []byte) {
		s.chunks.add(chunkRow{
			id: format.ChunkID(b[0:32]), object: binary.BigEndian.Uint32(b[32:]), offset: binary.BigEndian.Uint32(b[36:]),
			plainLoc: binary.BigEndian.Uint32(b[40:]), home: binary.BigEndian.Uint32(b[44:]),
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
	if c.count(capSmall, "overlay row count") != 0 {
		c.fail("an overlay, which this code version does not keep")
	}
	return offs
}

// bloom reads the Bloom filter (layout 2.2).
func (c *cacheReader) bloom(f *bloom) {
	perPage := c.count(capBloom/(bloomPages*bloomBlockWords*8), "Bloom blocks per page")
	capacity := c.count(1<<40, "Bloom capacity")
	count := c.count(1<<40, "Bloom count")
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
	var last nodeKey
	key := func(i int, what string) nodeKey {
		k := nodeKey{node: c.u32(what + " node"), id: c.id32(what + " id")}
		if c.err == nil && i > 0 && nodeKeyCompare(last, k) >= 0 {
			c.fail(what + " entries not in ascending order")
		}
		last = k
		return k
	}
	readNamed := func(m map[nodeKey][]format.VersionID, what string) {
		n := c.count(capSmall, what+" count")
		for i := range n {
			if c.err != nil {
				return
			}
			k := key(i, what)
			k2 := c.count(capSmall, what+" naming count")
			var ids []format.VersionID
			for range k2 {
				if c.err != nil {
					return
				}
				ids = append(ids, c.id32(what+" naming id"))
			}
			if k2 == 0 {
				c.fail(what + " entry names nothing")
			}
			m[k] = ids
		}
	}
	readNamed(t.pending, "pending name")
	readNamed(t.waiting, "waiting discard")
	n := c.count(capSmall, "holder count")
	for i := range n {
		if c.err != nil {
			return
		}
		k := key(i, "holder")
		k2 := c.count(capSmall, "holders of one record")
		var hs []holder
		for range k2 {
			if c.err != nil {
				return
			}
			hs = append(hs, holder{seg: c.u32("holder segment"), index: c.u32("holder index")})
		}
		if k2 == 0 {
			c.fail("a record with no extra holder")
		}
		t.holders[k] = hs
	}
	n = c.count(capSmall, "kept placement count")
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
	var lastID format.VersionID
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
		lastID = id
		t.refused[id] = rf
	}
	t.refusedBy = refusedByNode(t.refused)
	n = c.count(capSmall, "release count")
	t.release = make(map[format.NodeID]bool)
	var lastNode format.NodeID
	for i := range n {
		if c.err != nil {
			return
		}
		id := format.NodeID(c.id16("released node"))
		if c.err == nil && i > 0 && bytes.Compare(lastNode[:], id[:]) >= 0 {
			c.fail("release set not in ascending order")
		}
		lastNode = id
		t.release[id] = true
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
