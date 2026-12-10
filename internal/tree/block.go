// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The history store's blocks (layout 2.4, with condition LR-9). A block
// holds rows of one node, appended at one time:
//
//	"CCTB", the version 1 (1 byte), the node id (16), the node's previous
//	block (8, big-endian, packed as packRef packs it; 0 for none), the row
//	count (uvarint, 1 to 1,024);
//	the table of parent ids: a count (uvarint) and the ids, 16 each;
//	the table of names: a count and each name as a uvarint length (1 to
//	1,024) and its bytes;
//	the table of pack and segment ids: a count and the ids, 16 each;
//	then the rows.
//
// A row is its kind (1 byte: the record kind of a put, move, delete or
// discard); its flags (1 byte: for a put, the node kind in bits 0 and 1
// and, for a file, the executable bit in bit 2; otherwise 0); the version
// id (32); and the written time (8, big-endian, signed). A put or move
// then holds its parent and name, as numbers in the block's tables. A file
// put holds its size, its modified time (8) and its chunk count, and for
// each entry its location (1), chunk id (32), object number in the block's
// table for locations 0x01 and 0x03, offset for 0x01, and plain length; the
// sealed length of a 0x01 entry is the plain length plus 40, as the record
// decoder enforces, so it is not stored. A folder put holds its modified
// time. A put, move or delete holds its base count and base ids, 32 each;
// a discard holds its target (32). Every row ends with its Home: the
// segment's row number and the record's index. Other integers are uvarints.
//
// A row holds only what its record fixes, and where one holder read it; a
// record held by two segments has a row for each.
const (
	blockMagic   = "CCTB"
	blockVersion = 1
	// blockPrevAt is where the previous-block field starts, after the
	// magic, the version and the node id.
	blockPrevAt = 4 + 1 + 16
	// blockMaxRows caps a block's rows.
	blockMaxRows = 1024
	// maxBases is the cap on a record's base ids (F-172, decision 13).
	maxBases = 256
	// maxName is the cap on a stored name, in bytes (F-131).
	maxName = 1024
	// sealOverhead is what sealing adds to a chunk in a pack: the plain
	// length plus this is the sealed length (F-089, seal.Overhead).
	sealOverhead = 40
	// maxSize is the largest file size a row and a head row hold: 2^48
	// bytes, far above what a record's chunk list can reach.
	maxSize = 1<<48 - 1
)

// Reasons a block does not decode, inside a *StoreError.
var (
	errBlockMalformed = errors.New("block does not decode")
	errBlockOtherNode = errors.New("block holds rows of another node")
	errBlockPrev      = errors.New("block's previous block does not lie before it")
	errBlockRange     = errors.New("block names a row number out of range")
)

// row is one stored row in the working form that the Builder buffers and a
// chain read gives: fixed-size and free of Go pointers, its variable parts
// held by range in its rowSet.
type row struct {
	id       format.VersionID
	written  int64
	modified int64
	size     uint64
	seg      uint32 // Home: the segment's row number
	index    uint32 // Home: the record's index in its segment
	parent   uint32 // put, move: index in rowSet.parents
	name     uint32 // put, move: index in rowSet.names
	ref      uint32 // first id in rowSet.ids: the base ids, or a discard's target
	nref     uint32
	chunk    uint32 // first entry in rowSet.chunks
	nchunk   uint32
	node     uint32 // the node's row number, for the Builder's buffer
	kind     format.RecordKind
	nodeKind format.NodeKind
	exec     bool
}

// chunkEntry is one chunk-list entry of a row.
type chunkEntry struct {
	id     format.ChunkID
	object uint32 // index in rowSet.objects, for locations 0x01 and 0x03
	offset uint32 // location 0x01 only
	plain  uint32
	loc    format.ChunkLocation
}

// rowSet holds rows and their variable parts. Parent ids, names and object
// ids are kept once each.
type rowSet struct {
	rows    []row
	ids     []format.VersionID
	chunks  []chunkEntry
	parents []format.NodeID
	names   []string
	objects []wire.ObjectID

	parentAt map[format.NodeID]uint32
	nameAt   map[string]uint32
	objectAt map[wire.ObjectID]uint32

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
func (rs *rowSet) refs(r *row) []format.VersionID {
	return rs.ids[r.ref : r.ref+r.nref]
}

// chunkList returns a row's chunk-list entries.
func (rs *rowSet) chunkList(r *row) []chunkEntry {
	return rs.chunks[r.chunk : r.chunk+r.nchunk]
}

// objectOf returns the pack or segment id a chunk-list entry names, zero for
// location 0x02, which names none.
func (rs *rowSet) objectOf(c *chunkEntry) wire.ObjectID {
	if c.loc == format.InPack || c.loc == format.InlineElsewhere {
		return rs.objects[c.object]
	}
	return wire.ObjectID{}
}

// chunkRefs returns a row's chunk list as the format writes it.
func (rs *rowSet) chunkRefs(r *row) []format.ChunkRef {
	if r.nchunk == 0 {
		return nil
	}
	out := make([]format.ChunkRef, r.nchunk)
	for i, c := range rs.chunkList(r) {
		out[i] = format.ChunkRef{Location: c.loc, ChunkID: c.id, PlainLen: c.plain}
		if c.loc == format.InPack || c.loc == format.InlineElsewhere {
			out[i].Object = rs.objects[c.object]
		}
		if c.loc == format.InPack {
			out[i].Offset = uint64(c.offset)
			out[i].SealedLen = c.plain + sealOverhead
		}
	}
	return out
}

// isVersionKind reports whether k is a kind whose records are versions:
// a put, move or delete (F-199).
func isVersionKind(k format.RecordKind) bool {
	return k == format.KindPut || k == format.KindMove || k == format.KindDelete
}

// hasPlacement reports whether rows of kind k hold a parent and a name.
func hasPlacement(k format.RecordKind) bool {
	return k == format.KindPut || k == format.KindMove
}

// entryError refuses an entry with ErrEntry and the reason.
func entryError(e *Entry, msg string, args ...any) error {
	return fmt.Errorf("%w: record %x: %s", ErrEntry, e.Version[:8], fmt.Sprintf(msg, args...))
}

// checkEntry refuses with ErrEntry a put, move, delete or discard that no
// decoded record can be (see ErrEntry), so every row addEntry adds fits in
// a block.
func checkEntry(e *Entry) error {
	if e.Node.IsRoot() {
		return entryError(e, "the root node has no versions")
	}
	if e.Home.Index < 0 || uint64(e.Home.Index) > 1<<32-1 {
		return entryError(e, "record index %d out of range", e.Home.Index)
	}
	if hasPlacement(e.Kind) && (len(e.Name) > maxName || names.ValidSegment(e.Name) != nil) {
		return entryError(e, "the name %q is not one the format stores", e.Name)
	}
	if e.Kind == format.KindPut {
		switch e.NodeKind {
		case format.NodeFile:
			if e.Size > maxSize {
				return entryError(e, "size %d is 2^48 or more", e.Size)
			}
			for i := range e.Chunks {
				if err := checkChunkRef(&e.Chunks[i]); err != nil {
					return entryError(e, "chunk-list entry %d: %v", i, err)
				}
			}
		case format.NodeFolder:
			if e.Executable || e.Size != 0 || len(e.Chunks) != 0 {
				return entryError(e, "a folder put with file content")
			}
		default:
			return entryError(e, "unknown node kind %#x", byte(e.NodeKind))
		}
	}
	if isVersionKind(e.Kind) && len(e.Base) > maxBases {
		return entryError(e, "%d base ids, more than %d", len(e.Base), maxBases)
	}
	if rowMax(e) > MaxBlock-blockHeaderBound {
		return entryError(e, "too large for one block")
	}
	return nil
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
	r.ref = uint32(len(rs.ids))
	switch {
	case isVersionKind(e.Kind):
		rs.ids = append(rs.ids, e.Base...)
		r.nref = uint32(len(e.Base))
	case e.Kind == format.KindDiscard:
		rs.ids = append(rs.ids, e.Target)
		r.nref = 1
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
	rs.rows = append(rs.rows, r)
	rs.bytes += rowBytes
}

// checkChunkRef refuses a chunk-list entry the record decoder never gives
// (F-126, F-127): an unknown location, a plain length of 0 or above 16 MiB,
// a pack entry whose sealed length is not the plain length plus 40 or
// whose offset does not fit 32 bits, and fields its location does not use.
func checkChunkRef(c *format.ChunkRef) error {
	if c.PlainLen == 0 || c.PlainLen > format.MaxChunkSize {
		return fmt.Errorf("plain length %d", c.PlainLen)
	}
	switch c.Location {
	case format.InPack:
		if c.SealedLen != c.PlainLen+sealOverhead || c.Offset > 1<<32-1 {
			return errors.New("pack frame out of range")
		}
	case format.InlineHere:
		if c.Object != (wire.ObjectID{}) || c.Offset != 0 || c.SealedLen != 0 {
			return errors.New("an inline entry with a pack's fields")
		}
	case format.InlineElsewhere:
		if c.Offset != 0 || c.SealedLen != 0 {
			return errors.New("an inline entry with a pack's fields")
		}
	default:
		return fmt.Errorf("unknown location %#x", byte(c.Location))
	}
	return nil
}

// rowMax bounds the bytes e's row takes in a block, its table entries
// included.
func rowMax(e *Entry) int {
	n := 1 + 1 + 32 + 8 + 10 + 10 // kind, flags, id, written, Home
	if hasPlacement(e.Kind) {
		n += 3 + 3 + 16 + 3 + len(e.Name)
	}
	switch {
	case e.Kind == format.KindPut && e.NodeKind == format.NodeFile:
		n += 10 + 8 + 5 + len(e.Chunks)*(1+32+5+5+5+16)
	case e.Kind == format.KindPut:
		n += 8
	}
	if isVersionKind(e.Kind) {
		n += 3 + 32*len(e.Base)
	} else {
		n += 32
	}
	return n
}

// blockHeaderBound bounds a block's header and its three table counts.
const blockHeaderBound = blockPrevAt + 8 + 3 + 3*3

// rowBound bounds the bytes r takes in a block, its table entries
// included.
func (rs *rowSet) rowBound(r *row) int {
	n := 1 + 1 + 32 + 8 + 5 + 5
	if hasPlacement(r.kind) {
		n += 2 + 2 + 16 + 2 + len(rs.names[r.name])
	}
	switch {
	case r.kind == format.KindPut && r.nodeKind == format.NodeFile:
		n += 10 + 8 + 5 + int(r.nchunk)*(1+32+3+5+5+16)
	case r.kind == format.KindPut:
		n += 8
	}
	return n + 3 + 32*int(r.nref)
}

// encodeBlocks encodes rows (indexes into rs, all of node) as blocks of at
// most blockMaxRows rows and MaxBlock bytes, in the order given. Each
// block's previous-block field is 0; setPrev fills it before the block is
// appended.
func encodeBlocks(node format.NodeID, rs *rowSet, rows []int) ([][]byte, error) {
	var blocks [][]byte
	for len(rows) > 0 {
		n, size := 0, blockHeaderBound
		for n < len(rows) && n < blockMaxRows {
			size += rs.rowBound(&rs.rows[rows[n]])
			if size > MaxBlock {
				break
			}
			n++
		}
		if n == 0 {
			return nil, fmt.Errorf("%w: a row too large for one block", ErrEntry)
		}
		blocks = append(blocks, encodeBlock(node, rs, rows[:n]))
		rows = rows[n:]
	}
	return blocks, nil
}

// encodeBlock encodes rows (indexes into rs) as one block of node.
func encodeBlock(node format.NodeID, rs *rowSet, rows []int) []byte {
	parents := make(map[uint32]uint64)
	names := make(map[uint32]uint64)
	objects := make(map[uint32]uint64)
	var parentList, nameList, objectList []uint32
	for _, i := range rows {
		r := &rs.rows[i]
		if hasPlacement(r.kind) {
			if _, ok := parents[r.parent]; !ok {
				parents[r.parent] = uint64(len(parentList))
				parentList = append(parentList, r.parent)
			}
			if _, ok := names[r.name]; !ok {
				names[r.name] = uint64(len(nameList))
				nameList = append(nameList, r.name)
			}
		}
		for _, c := range rs.chunkList(r) {
			if c.loc == format.InPack || c.loc == format.InlineElsewhere {
				if _, ok := objects[c.object]; !ok {
					objects[c.object] = uint64(len(objectList))
					objectList = append(objectList, c.object)
				}
			}
		}
	}

	b := make([]byte, 0, 256)
	b = append(b, blockMagic...)
	b = append(b, blockVersion)
	b = append(b, node[:]...)
	b = binary.BigEndian.AppendUint64(b, 0)
	b = binary.AppendUvarint(b, uint64(len(rows)))
	b = binary.AppendUvarint(b, uint64(len(parentList)))
	for _, p := range parentList {
		b = append(b, rs.parents[p][:]...)
	}
	b = binary.AppendUvarint(b, uint64(len(nameList)))
	for _, n := range nameList {
		b = binary.AppendUvarint(b, uint64(len(rs.names[n])))
		b = append(b, rs.names[n]...)
	}
	b = binary.AppendUvarint(b, uint64(len(objectList)))
	for _, o := range objectList {
		b = append(b, rs.objects[o][:]...)
	}
	for _, i := range rows {
		r := &rs.rows[i]
		var flags byte
		if r.kind == format.KindPut {
			flags = byte(r.nodeKind)
			if r.exec {
				flags |= 0x04
			}
		}
		b = append(b, byte(r.kind), flags)
		b = append(b, r.id[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(r.written))
		if hasPlacement(r.kind) {
			b = binary.AppendUvarint(b, parents[r.parent])
			b = binary.AppendUvarint(b, names[r.name])
		}
		if r.kind == format.KindPut {
			if r.nodeKind == format.NodeFile {
				b = binary.AppendUvarint(b, r.size)
				b = binary.BigEndian.AppendUint64(b, uint64(r.modified))
				b = binary.AppendUvarint(b, uint64(r.nchunk))
				for _, c := range rs.chunkList(r) {
					b = append(b, byte(c.loc))
					b = append(b, c.id[:]...)
					if c.loc == format.InPack || c.loc == format.InlineElsewhere {
						b = binary.AppendUvarint(b, objects[c.object])
					}
					if c.loc == format.InPack {
						b = binary.AppendUvarint(b, uint64(c.offset))
					}
					b = binary.AppendUvarint(b, uint64(c.plain))
				}
			} else {
				b = binary.BigEndian.AppendUint64(b, uint64(r.modified))
			}
		}
		if isVersionKind(r.kind) {
			b = binary.AppendUvarint(b, uint64(r.nref))
		}
		for _, id := range rs.refs(r) {
			b = append(b, id[:]...)
		}
		b = binary.AppendUvarint(b, uint64(r.seg))
		b = binary.AppendUvarint(b, uint64(r.index))
	}
	return b
}

// setPrev writes prev, packed, into the previous-block field of block b.
func setPrev(b []byte, prev uint64) {
	binary.BigEndian.PutUint64(b[blockPrevAt:], prev)
}

// blockReader reads a block, keeping the first error.
type blockReader struct {
	b   []byte
	off int
	err error
}

func (r *blockReader) fail(err error, what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s at byte %d", err, what, r.off)
	}
}

func (r *blockReader) take(n int, what string) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b)-r.off {
		r.fail(errBlockMalformed, what+" runs past the end")
		return nil
	}
	s := r.b[r.off : r.off+n : r.off+n]
	r.off += n
	return s
}

func (r *blockReader) u8(what string) byte {
	if s := r.take(1, what); s != nil {
		return s[0]
	}
	return 0
}

func (r *blockReader) u64(what string) uint64 {
	if s := r.take(8, what); s != nil {
		return binary.BigEndian.Uint64(s)
	}
	return 0
}

func (r *blockReader) uvarint(what string) uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b[r.off:])
	if n <= 0 {
		r.fail(errBlockMalformed, what+" is not a uvarint")
		return 0
	}
	r.off += n
	return v
}

// count reads a count of items of at least min bytes each, refusing one
// above max or above what the bytes left can hold.
func (r *blockReader) count(max uint64, min int, what string) int {
	v := r.uvarint(what)
	if r.err == nil && (v > max || v > uint64(len(r.b)-r.off)/uint64(min)) {
		r.fail(errBlockMalformed, what+" too large")
		return 0
	}
	return int(v)
}

// index reads a row number that must be below n.
func (r *blockReader) index(n int, what string) uint32 {
	v := r.uvarint(what)
	if r.err == nil && v >= uint64(n) {
		r.fail(errBlockRange, what)
		return 0
	}
	return uint32(v)
}

// u32 reads a uvarint that must fit 32 bits.
func (r *blockReader) u32(what string) uint32 {
	v := r.uvarint(what)
	if r.err == nil && v > 1<<32-1 {
		r.fail(errBlockMalformed, what+" above 32 bits")
		return 0
	}
	return uint32(v)
}

// decodeBlock decodes b, the block read at ref while walking node's chain,
// appending its rows to rs, and returns its previous block (the zero Ref
// for none). segs is the number of segment rows: every row's Home must
// name one below it. It never panics, allocates no more than b's size
// justifies, and refuses (layout condition LR-9) a block of another node,
// a previous block that does not lie wholly before ref, so that a walk
// always ends, and a row number out of range.
func decodeBlock(b []byte, node format.NodeID, ref Ref, segs uint32, rs *rowSet) (Ref, error) {
	r := &blockReader{b: b}
	if uint64(len(b)) != uint64(ref.Len) || len(b) > MaxBlock {
		return Ref{}, fmt.Errorf("%w: %d bytes read for a block of %d", errBlockMalformed, len(b), ref.Len)
	}
	if string(r.take(len(blockMagic), "magic")) != blockMagic || r.u8("version") != blockVersion {
		r.fail(errBlockMalformed, "magic or version")
		return Ref{}, r.err
	}
	if s := r.take(16, "node id"); s != nil && format.NodeID(s) != node {
		r.fail(errBlockOtherNode, "node id")
	}
	word := r.u64("previous block")
	prev := unpackRef(word)
	if r.err == nil && word != 0 &&
		(prev.Len == 0 || prev.Len > MaxBlock || prev.Off+int64(prev.Len) > ref.Off) {
		r.fail(errBlockPrev, "previous block")
	}
	nrows := r.count(blockMaxRows, 45, "row count")
	if r.err == nil && nrows == 0 {
		r.fail(errBlockMalformed, "no rows")
	}

	np := r.count(blockMaxRows, 16, "parent count")
	parents := make([]uint32, np)
	for i := range parents {
		if s := r.take(16, "parent id"); s != nil {
			parents[i] = rs.parentIndex(format.NodeID(s))
		}
	}
	nn := r.count(blockMaxRows, 2, "name count")
	nameIdx := make([]uint32, nn)
	for i := range nameIdx {
		n := r.uvarint("name length")
		if r.err == nil && (n == 0 || n > maxName) {
			r.fail(errBlockMalformed, "name length")
		}
		if s := r.take(int(n), "name"); s != nil {
			nameIdx[i] = rs.nameIndex(string(s))
		}
	}
	no := r.count(uint64(len(b)), 16, "object count")
	objects := make([]uint32, no)
	for i := range objects {
		if s := r.take(16, "object id"); s != nil {
			objects[i] = rs.objectIndex(wire.ObjectID(s))
		}
	}

	for range nrows {
		if r.err != nil {
			break
		}
		decodeRow(r, rs, parents, nameIdx, objects, segs)
	}
	if r.err == nil && r.off != len(b) {
		r.fail(errBlockMalformed, "bytes after the last row")
	}
	if r.err != nil {
		return Ref{}, r.err
	}
	return prev, nil
}

// decodeRow decodes one row of a block into rs.
func decodeRow(r *blockReader, rs *rowSet, parents, nameIdx, objects []uint32, segs uint32) {
	kind := format.RecordKind(r.u8("row kind"))
	flags := r.u8("row flags")
	w := row{kind: kind}
	switch {
	case r.err != nil:
		return
	case kind == format.KindPut:
		w.nodeKind = format.NodeKind(flags & 0x03)
		w.exec = flags&0x04 != 0
		if flags&^0x07 != 0 || (w.nodeKind != format.NodeFile && w.nodeKind != format.NodeFolder) ||
			(w.exec && w.nodeKind != format.NodeFile) {
			r.fail(errBlockMalformed, "row flags")
			return
		}
	case kind == format.KindMove || kind == format.KindDelete || kind == format.KindDiscard:
		if flags != 0 {
			r.fail(errBlockMalformed, "row flags")
			return
		}
	default:
		r.fail(errBlockMalformed, "row kind")
		return
	}
	if s := r.take(32, "version id"); s != nil {
		w.id = format.VersionID(s)
	}
	w.written = int64(r.u64("written time"))
	if hasPlacement(kind) {
		p := r.index(len(parents), "parent number")
		n := r.index(len(nameIdx), "name number")
		if r.err != nil {
			return
		}
		w.parent, w.name = parents[p], nameIdx[n]
	}
	if kind == format.KindPut {
		if w.nodeKind == format.NodeFile {
			w.size = r.uvarint("size")
			if r.err == nil && w.size > maxSize {
				r.fail(errBlockMalformed, "size")
			}
			w.modified = int64(r.u64("modified time"))
			n := r.count(uint64(len(r.b)), 34, "chunk count")
			w.chunk = uint32(len(rs.chunks))
			for range n {
				decodeChunk(r, rs, objects)
			}
			w.nchunk = uint32(n)
			if r.err != nil {
				return
			}
		} else {
			w.modified = int64(r.u64("modified time"))
		}
	}
	w.ref = uint32(len(rs.ids))
	if isVersionKind(kind) {
		n := r.count(maxBases, 32, "base count")
		for range n {
			if s := r.take(32, "base id"); s != nil {
				rs.ids = append(rs.ids, format.VersionID(s))
			}
		}
		w.nref = uint32(n)
	} else if s := r.take(32, "target"); s != nil {
		rs.ids = append(rs.ids, format.VersionID(s))
		w.nref = 1
	}
	w.seg = r.index(int(segs), "segment row")
	w.index = r.u32("record index")
	if r.err != nil {
		return
	}
	rs.rows = append(rs.rows, w)
}

// decodeChunk decodes one chunk-list entry into rs.
func decodeChunk(r *blockReader, rs *rowSet, objects []uint32) {
	c := chunkEntry{loc: format.ChunkLocation(r.u8("chunk location"))}
	if r.err == nil && c.loc != format.InPack && c.loc != format.InlineHere && c.loc != format.InlineElsewhere {
		r.fail(errBlockMalformed, "chunk location")
		return
	}
	if s := r.take(32, "chunk id"); s != nil {
		c.id = format.ChunkID(s)
	}
	if c.loc == format.InPack || c.loc == format.InlineElsewhere {
		o := r.index(len(objects), "object number")
		if r.err != nil {
			return
		}
		c.object = objects[o]
	}
	if c.loc == format.InPack {
		c.offset = r.u32("chunk offset")
	}
	plain := r.uvarint("plain length")
	if r.err == nil && (plain == 0 || plain > format.MaxChunkSize) {
		r.fail(errBlockMalformed, "plain length")
	}
	if r.err != nil {
		return
	}
	c.plain = uint32(plain)
	rs.chunks = append(rs.chunks, c)
}
