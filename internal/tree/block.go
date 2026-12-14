// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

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
	// maxFrameEnd is where a pack entry's frame ends at most, its offset
	// plus its sealed length: the pack cap of F-098, less the 4-byte
	// trailer and the smallest sealed footer, 92 bytes (F-127), as the
	// record decoder bounds it.
	maxFrameEnd = format.PackMaxSize - 4 - 92
)

// Reasons a block does not decode, inside a *StoreError.
var (
	errBlockMalformed = errors.New("block does not decode")
	errBlockOtherNode = errors.New("block holds rows of another node")
	errBlockPrev      = errors.New("block's previous block does not lie before it")
	errBlockRange     = errors.New("block names a row number out of range")
)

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
	for i, c := range rs.wholeList(r) {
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
			var sum uint64
			for i := range e.Chunks {
				if err := checkChunkRef(&e.Chunks[i]); err != nil {
					return entryError(e, "chunk-list entry %d: %v", i, err)
				}
				sum += uint64(e.Chunks[i].PlainLen)
			}
			if e.Size != sum {
				return entryError(e, "size %d is not the sum of its chunks' plain lengths, %d (F-127)", e.Size, sum)
			}
		case format.NodeFolder:
			if e.Executable || e.Size != 0 || len(e.Chunks) != 0 {
				return entryError(e, "a folder put with file content")
			}
		default:
			return entryError(e, "unknown node kind %#x", byte(e.NodeKind))
		}
	}
	if isVersionKind(e.Kind) {
		if err := checkBase(e); err != nil {
			return err
		}
	}
	if rowMax(e) > MaxBlock-blockHeaderBound {
		return entryError(e, "too large for one block")
	}
	return nil
}

// checkBase refuses the base list of a put, move or delete that the record
// decoder never gives (F-172's field table, which internal/format's
// readBase keeps): more than 256 ids, ids out of ascending order or one id
// twice, a delete of no id, whose base field is required, and a move of
// other than exactly one id (F-230: a move names one base, and a writer
// ends a group's other members with discards). Merge's promise that its
// result answers as the fresh merge does rests on the last: a move that is
// no version records no pending name, so a second base that arrived later
// took the fast path (finding
// merge/equivalence/move-of-two-bases-still-diverges).
func checkBase(e *Entry) error {
	switch n := len(e.Base); {
	case n > maxBases:
		return entryError(e, "%d base ids, more than %d", n, maxBases)
	case e.Kind == format.KindMove && n != 1:
		return entryError(e, "a move of %d base ids, not one", n)
	case e.Kind == format.KindDelete && n == 0:
		return entryError(e, "a delete of no base id")
	}
	if !ascending(e.Base) {
		return entryError(e, "base ids out of ascending order, or one twice")
	}
	return nil
}

// ascending reports whether ids are in strictly ascending order, as a
// record's base list holds them (F-172): no id comes twice.
func ascending(ids []format.VersionID) bool {
	for i := 1; i < len(ids); i++ {
		if bytes.Compare(ids[i-1][:], ids[i][:]) >= 0 {
			return false
		}
	}
	return true
}

// checkRefused refuses with ErrEntry a refused-version map that decoded
// records cannot give: one holding a refused version that refusedFault
// finds fault with.
func checkRefused(refused map[format.VersionID]Refused) error {
	for id, r := range refused {
		if why := refusedFault(&r); why != "" {
			return fmt.Errorf("%w: refused version %x: %s", ErrEntry, id[:8], why)
		}
	}
	return nil
}

// refusedFault returns why refused version r is one that decoded records
// cannot give, or "" when it can be: one recorded under the root node,
// which is no record's node (F-125; finding
// round-d/merge/errentry-doc-omits-refused-map-gaps), or one whose base
// list no decoded record holds, as checkBase refuses an entry's (F-172's
// field table): more than 256 ids, or ids out of ascending order or one id
// twice (finding merge/checkentry-accepts-format-refused-fields). The map
// does not hold a refused version's kind, so a move's one base and a
// delete's at least one cannot be checked here. Merge and Finish refuse
// such a map (checkRefused), and Decode a cache holding such a version.
func refusedFault(r *Refused) string {
	switch {
	case r.Node.IsRoot():
		return "recorded under the root node, which is no record's node"
	case len(r.Base) > maxBases:
		return fmt.Sprintf("%d base ids, more than %d", len(r.Base), maxBases)
	case !ascending(r.Base):
		return "base ids out of ascending order, or one twice"
	}
	return ""
}

// checkChunkRef refuses a chunk-list entry the record decoder never gives
// (F-126, F-127, as internal/format's decodeChunkRef keeps them): an
// unknown location; a plain length of 0 or above 16 MiB; an inline entry
// (0x02, 0x03) above 1 MiB, the most an inline chunk holds (F-110); a pack
// entry whose sealed length is not the plain length plus 40, whose offset
// is below 42, inside the pack's header, or whose frame ends past
// maxFrameEnd, which also keeps the offset within the 32 bits a row
// stores; and fields its location does not use (finding
// merge/checkentry-accepts-format-refused-fields, for the bounds on the
// offset, the frame's end and an inline entry).
func checkChunkRef(c *format.ChunkRef) error {
	if c.PlainLen == 0 || c.PlainLen > format.MaxChunkSize {
		return fmt.Errorf("plain length %d", c.PlainLen)
	}
	switch c.Location {
	case format.InPack:
		if c.SealedLen != c.PlainLen+sealOverhead || c.Offset < format.ObjectHeaderSize || c.Offset > maxFrameEnd-uint64(c.SealedLen) {
			return fmt.Errorf("pack frame of %d bytes at offset %d out of range", c.SealedLen, c.Offset)
		}
		return nil
	case format.InlineHere:
		if c.Object != (wire.ObjectID{}) {
			return errors.New("an inline entry with a pack's fields")
		}
	case format.InlineElsewhere:
	default:
		return fmt.Errorf("unknown location %#x", byte(c.Location))
	}
	if c.Offset != 0 || c.SealedLen != 0 {
		return errors.New("an inline entry with a pack's fields")
	}
	if c.PlainLen > format.MaxInlineSize {
		return fmt.Errorf("an inline entry of %d bytes, over 1 MiB", c.PlainLen)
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
// most blockMaxRows rows and MaxBlock bytes, in the order given, each in
// memory of its own. Each block's previous-block field is 0; setPrev fills
// it before the block is appended.
func encodeBlocks(node format.NodeID, rs *rowSet, rows []int) ([][]byte, error) {
	var blocks [][]byte
	err := newBlockEncoder(rs).each(node, rows, func(b []byte, _ int) {
		blocks = append(blocks, bytes.Clone(b))
	})
	return blocks, err
}

// encodeBlock encodes rows (indexes into rs) as one block of node, in
// memory of its own.
func encodeBlock(node format.NodeID, rs *rowSet, rows []int) []byte {
	return bytes.Clone(newBlockEncoder(rs).encode(node, rows))
}

// blockEncoder encodes blocks of rows of one rowSet. It numbers each
// block's parents, names and objects in order of first use by arrays over
// the rowSet's tables, not maps, and keeps its memory from block to block,
// so encoding allocates only what grows.
type blockEncoder struct {
	rs *rowSet
	// parentNo, nameNo and objectNo hold, by the rowSet's index, the
	// block's number for it plus one, 0 when the block has none; parents,
	// names and objects are the block's tables, as the rowSet's indexes.
	parentNo, nameNo, objectNo []uint32
	parents, names, objects    []uint32
	buf                        []byte
}

func newBlockEncoder(rs *rowSet) *blockEncoder { return &blockEncoder{rs: rs} }

// each encodes rows as blocks of at most blockMaxRows rows and MaxBlock
// bytes, in the order given, calling fn with each block, which is valid
// only until fn returns, and the number of rows, the next of rows, it
// holds.
func (enc *blockEncoder) each(node format.NodeID, rows []int, fn func(block []byte, n int)) error {
	rs := enc.rs
	for len(rows) > 0 {
		n, size := 0, blockHeaderBound
		for n < len(rows) && n < blockMaxRows {
			size += rs.rowBound(rs.row(rows[n]))
			if size > MaxBlock {
				break
			}
			n++
		}
		if n == 0 {
			return fmt.Errorf("%w: a row too large for one block", ErrEntry)
		}
		if size > cap(enc.buf) {
			enc.buf = make([]byte, 0, size)
		}
		fn(enc.encode(node, rows[:n]), n)
		rows = rows[n:]
	}
	return nil
}

// number returns idx's number in a block's table, adding it at the end
// when the block has none yet.
func number(no *[]uint32, table *[]uint32, size int, idx uint32) uint64 {
	if len(*no) < size {
		*no = append(*no, make([]uint32, size-len(*no))...)
	}
	if (*no)[idx] == 0 {
		*table = append(*table, idx)
		(*no)[idx] = uint32(len(*table))
	}
	return uint64((*no)[idx] - 1)
}

// encode encodes rows (indexes into the rowSet) as one block of node, in
// the encoder's memory, which the next call reuses.
func (enc *blockEncoder) encode(node format.NodeID, rows []int) []byte {
	rs := enc.rs
	enc.parents, enc.names, enc.objects = enc.parents[:0], enc.names[:0], enc.objects[:0]
	for _, i := range rows {
		r := rs.row(i)
		if hasPlacement(r.kind) {
			number(&enc.parentNo, &enc.parents, len(rs.parents), r.parent)
			number(&enc.nameNo, &enc.names, len(rs.names), r.name)
		}
		for _, c := range rs.wholeList(r) {
			if c.loc == format.InPack || c.loc == format.InlineElsewhere {
				number(&enc.objectNo, &enc.objects, len(rs.objects), c.object)
			}
		}
	}

	b := enc.buf[:0]
	b = append(b, blockMagic...)
	b = append(b, blockVersion)
	b = append(b, node[:]...)
	b = binary.BigEndian.AppendUint64(b, 0)
	b = binary.AppendUvarint(b, uint64(len(rows)))
	b = binary.AppendUvarint(b, uint64(len(enc.parents)))
	for _, p := range enc.parents {
		b = append(b, rs.parents[p][:]...)
	}
	b = binary.AppendUvarint(b, uint64(len(enc.names)))
	for _, n := range enc.names {
		b = binary.AppendUvarint(b, uint64(len(rs.names[n])))
		b = append(b, rs.names[n]...)
	}
	b = binary.AppendUvarint(b, uint64(len(enc.objects)))
	for _, o := range enc.objects {
		b = append(b, rs.objects[o][:]...)
	}
	for _, i := range rows {
		r := rs.row(i)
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
			b = binary.AppendUvarint(b, uint64(enc.parentNo[r.parent]-1))
			b = binary.AppendUvarint(b, uint64(enc.nameNo[r.name]-1))
		}
		if r.kind == format.KindPut {
			if r.nodeKind == format.NodeFile {
				b = binary.AppendUvarint(b, r.size)
				b = binary.BigEndian.AppendUint64(b, uint64(r.modified))
				b = binary.AppendUvarint(b, uint64(r.nchunk))
				for _, c := range rs.wholeList(r) {
					b = append(b, byte(c.loc))
					b = append(b, c.id[:]...)
					if c.loc == format.InPack || c.loc == format.InlineElsewhere {
						b = binary.AppendUvarint(b, uint64(enc.objectNo[c.object]-1))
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
	// The next block numbers afresh.
	for _, p := range enc.parents {
		enc.parentNo[p] = 0
	}
	for _, n := range enc.names {
		enc.nameNo[n] = 0
	}
	for _, o := range enc.objects {
		enc.objectNo[o] = 0
	}
	enc.buf = b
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

// blockHead is what a block holds before its rows: its previous block,
// its row count, and its tables of parents, names and objects, as the
// indexes of the rowSet that decodeRows interned them in.
type blockHead struct {
	prev                    Ref
	nrows                   int
	parents, names, objects []uint32
}

// decodeBlock decodes b, the block read at ref while walking node's chain,
// appending every row to rs in full, and returns its previous block (the
// zero Ref for none). segs is the number of segment rows: every row's Home
// must name one below it. It never panics, allocates no more than b's size
// justifies, and refuses what decodeRows refuses.
func decodeBlock(b []byte, node format.NodeID, ref Ref, segs uint32, rs *rowSet) (Ref, error) {
	return decodeRows(b, node, ref, segs, rs, nil)
}

// decodeRows decodes b, the block read at ref while walking node's chain,
// interning its tables in rs, and returns its previous block: each row
// into rs in full, or, with c, into c's working set as chainRows.add
// decodes it. It refuses (layout condition LR-9) a block of another node,
// a previous block that does not lie wholly before ref, so that a walk
// always ends, and a count or a row number out of range, whether a Home's
// segment row (segs is the number of segment rows) or a number in the
// block's own tables; it never panics, and allocates no more than b's size
// justifies.
func decodeRows(b []byte, node format.NodeID, ref Ref, segs uint32, rs *rowSet, c *chainRows) (Ref, error) {
	r := blockReader{b: b}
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
	var h blockHead
	word := r.u64("previous block")
	h.prev = unpackRef(word)
	if r.err == nil && word != 0 &&
		(h.prev.Len == 0 || h.prev.Len > MaxBlock || h.prev.Off+int64(h.prev.Len) > ref.Off) {
		r.fail(errBlockPrev, "previous block")
	}
	h.nrows = r.count(blockMaxRows, 45, "row count")
	if r.err == nil && h.nrows == 0 {
		r.fail(errBlockMalformed, "no rows")
	}

	np := r.count(blockMaxRows, 16, "parent count")
	h.parents = make([]uint32, np)
	for i := range h.parents {
		if s := r.take(16, "parent id"); s != nil {
			h.parents[i] = rs.parentIndex(format.NodeID(s))
		}
	}
	nn := r.count(blockMaxRows, 2, "name count")
	h.names = make([]uint32, nn)
	for i := range h.names {
		n := r.uvarint("name length")
		if r.err == nil && (n == 0 || n > maxName) {
			r.fail(errBlockMalformed, "name length")
		}
		if s := r.take(int(n), "name"); s != nil {
			if k, ok := rs.nameAt[string(s)]; ok {
				h.names[i] = k
			} else {
				h.names[i] = rs.nameIndex(string(s))
			}
		}
	}
	no := r.count(uint64(len(b)), 16, "object count")
	h.objects = make([]uint32, no)
	for i := range h.objects {
		if s := r.take(16, "object id"); s != nil {
			h.objects[i] = rs.objectIndex(wire.ObjectID(s))
		}
	}
	if r.err != nil {
		return Ref{}, r.err
	}

	// Room for the rows, so the sets do not grow while they come: in full
	// for every row, or, with c, for those c keeps in full.
	full := h.nrows
	if c != nil {
		full = c.reserve(h.nrows)
	}
	rs.rows.reserve(full)
	rs.ids.reserve(full)
	rs.chunks = slices.Grow(rs.chunks, full)
	for range h.nrows {
		if c != nil {
			if !c.add(&r, rs, &h, segs) {
				break
			}
			continue
		}
		var w row
		if !decodeRow(&r, rs, &h, segs, &w, nil, true) {
			break
		}
		rs.push(w)
	}
	if r.err == nil && r.off != len(b) {
		r.fail(errBlockMalformed, "bytes after the last row")
	}
	if r.err != nil {
		return Ref{}, r.err
	}
	return h.prev, nil
}

// decodeRow decodes the next row of a block whose head is h into w; with
// keep, its base ids, or a discard's target, into rs.ids and a file put's
// chunk list into rs.chunks, both of which w then names; without, the ids
// into *ids, which must be empty, and none of the chunk list, which it
// only checks. It reports whether the row decoded.
func decodeRow(r *blockReader, rs *rowSet, h *blockHead, segs uint32, w *row, ids *[]format.VersionID, keep bool) bool {
	kind := format.RecordKind(r.u8("row kind"))
	flags := r.u8("row flags")
	*w = row{kind: kind}
	switch {
	case r.err != nil:
		return false
	case kind == format.KindPut:
		w.nodeKind = format.NodeKind(flags & 0x03)
		w.exec = flags&0x04 != 0
		if flags&^0x07 != 0 || (w.nodeKind != format.NodeFile && w.nodeKind != format.NodeFolder) ||
			(w.exec && w.nodeKind != format.NodeFile) {
			r.fail(errBlockMalformed, "row flags")
			return false
		}
	case kind == format.KindMove || kind == format.KindDelete || kind == format.KindDiscard:
		if flags != 0 {
			r.fail(errBlockMalformed, "row flags")
			return false
		}
	default:
		r.fail(errBlockMalformed, "row kind")
		return false
	}
	if s := r.take(32, "version id"); s != nil {
		w.id = format.VersionID(s)
	}
	w.written = int64(r.u64("written time"))
	if hasPlacement(kind) {
		p := r.index(len(h.parents), "parent number")
		n := r.index(len(h.names), "name number")
		if r.err != nil {
			return false
		}
		w.parent, w.name = h.parents[p], h.names[n]
	}
	if kind == format.KindPut {
		if w.nodeKind == format.NodeFile {
			w.size = r.uvarint("size")
			if r.err == nil && w.size > maxSize {
				r.fail(errBlockMalformed, "size")
			}
			w.modified = int64(r.u64("modified time"))
			n := r.count(uint64(len(r.b)), 34, "chunk count")
			if keep {
				w.chunk, w.nchunk = uint32(len(rs.chunks)), uint32(n)
			}
			for range n {
				decodeChunk(r, rs, h.objects, !keep)
			}
			if r.err != nil {
				return false
			}
		} else {
			w.modified = int64(r.u64("modified time"))
		}
	}
	if isVersionKind(kind) {
		takeIDs(r, rs, w, ids, r.count(maxBases, 32, "base count"), keep, "base id")
	} else {
		takeIDs(r, rs, w, ids, 1, keep, "target")
	}
	w.seg = r.index(int(segs), "segment row")
	w.index = r.u32("record index")
	return r.err == nil
}

// takeIDs reads the n ids a row names: into rs.ids, which w then names,
// when keep is true; else into *ids, which must be empty.
func takeIDs(r *blockReader, rs *rowSet, w *row, ids *[]format.VersionID, n int, keep bool, what string) {
	if r.err != nil || n == 0 {
		return
	}
	var dst []format.VersionID
	if keep {
		w.ref, dst = rs.ids.alloc(n)
		w.nref = uint32(n)
	} else {
		*ids = slices.Grow(*ids, n)[:n]
		dst = *ids
	}
	for i := range dst {
		if s := r.take(32, what); s != nil {
			dst[i] = format.VersionID(s)
		}
	}
}

// decodeChunk decodes one chunk-list entry into rs, or, with skip, checks
// it and keeps nothing. Beside its fields' ranges it checks the bounds
// checkChunkRef keeps, which no entry Merge accepts passes, so that a
// block holds no entry Merge would refuse (finding
// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461): a pack
// entry at an offset of 42 or more whose frame ends at maxFrameEnd at
// most, and an inline entry of 1 MiB at most.
func decodeChunk(r *blockReader, rs *rowSet, objects []uint32, skip bool) {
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
	switch {
	case r.err != nil:
	case plain == 0 || plain > format.MaxChunkSize:
		r.fail(errBlockMalformed, "plain length")
	case c.loc == format.InPack && (c.offset < format.ObjectHeaderSize || uint64(c.offset)+plain+sealOverhead > maxFrameEnd):
		r.fail(errBlockMalformed, "pack frame")
	case c.loc != format.InPack && plain > format.MaxInlineSize:
		r.fail(errBlockMalformed, "inline plain length")
	}
	if r.err != nil || skip {
		return
	}
	c.plain = uint32(plain)
	rs.chunks = append(rs.chunks, c)
}
