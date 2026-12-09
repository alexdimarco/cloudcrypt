// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// MaxRecordSize is the cap on one encoded record: kind byte, length and
// body (F-119).
const MaxRecordSize = 1 << 20

// RecordKind is a record's kind byte. Its low seven bits are the kind
// number and its high bit the must-understand bit (F-118).
type RecordKind byte

// The record kinds format 0 defines (section 7).
const (
	KindPut            RecordKind = 0x01
	KindMove           RecordKind = 0x02
	KindDelete         RecordKind = 0x03
	KindDiscard        RecordKind = 0x04
	KindRaiseMinWriter RecordKind = 0x85
)

// Defined reports whether k is exactly one of the kind bytes format 0
// defines. Any other kind is unknown to this build (F-123).
func (k RecordKind) Defined() bool {
	switch k {
	case KindPut, KindMove, KindDelete, KindDiscard, KindRaiseMinWriter:
		return true
	}
	return false
}

// NodeKind is the value of a put's node kind field.
type NodeKind byte

// The node kinds (field 0x04).
const (
	NodeFile   NodeKind = 0x01
	NodeFolder NodeKind = 0x02
)

// NodeID is a node's id: 16 random bytes, or 16 zero bytes for the root
// folder (F-125).
type NodeID [16]byte

// IsRoot reports whether id is the root folder's id.
func (id NodeID) IsRoot() bool { return id == NodeID{} }

// VersionID is a record's version id: the SHA-256 of its exact encoded
// bytes (F-129).
type VersionID [32]byte

// ChunkLocation is the location byte of a chunk-list entry (F-126).
type ChunkLocation byte

// The chunk locations.
const (
	InPack          ChunkLocation = 0x01
	InlineHere      ChunkLocation = 0x02
	InlineElsewhere ChunkLocation = 0x03
)

// ChunkRef is one chunk-list entry (F-126).
type ChunkRef struct {
	Location ChunkLocation
	ChunkID  ChunkID
	// Object is the pack id (InPack) or the segment id (InlineElsewhere).
	Object wire.ObjectID
	// Offset and SealedLen locate the frame in its pack (InPack only).
	Offset    uint64
	SealedLen uint32
	PlainLen  uint32
}

// Field is one field of a record of a known kind, known or not, exactly as
// stored.
type Field struct {
	Tag   byte
	Value []byte
}

// Record is one record (section 7). An encoder reads the fields its kind
// takes; a decoder sets them, and also Raw, VersionID and Fields. A record
// of an unknown kind has only Kind, Raw and VersionID.
type Record struct {
	Kind       RecordKind
	NodeID     NodeID
	ParentID   NodeID
	Name       string // stored bytes; the encoder stores names.NFC(Name)
	NodeKind   NodeKind
	Size       uint64
	Modified   int64 // nanoseconds since the Unix epoch
	Executable bool
	Chunks     []ChunkRef
	Base       []VersionID
	Written    int64 // nanoseconds since the Unix epoch (F-128)
	Target     VersionID
	Level      uint16

	// Raw is the record's exact bytes, kind byte through body.
	Raw []byte
	// VersionID is the SHA-256 of Raw (F-129).
	VersionID VersionID
	// Fields lists every field of a known kind, unknown ones included.
	Fields []Field
}

// Known reports whether the record is of a kind this build knows.
func (r *Record) Known() bool { return r.Kind.Defined() }

// ErrMustUnderstand means a record kind, or a field in a known record, has
// the must-understand bit and is unknown to this build. Its class is
// Unsupported: the reader holds the whole segment and stops writing
// (F-036), subject to the acceptance filter (F-185).
var ErrMustUnderstand = errors.New("This vault holds changes from a newer CloudCrypt. Update to keep syncing.")

// Reasons for refusing a record.
var (
	errRecKindBit        = errors.New("known record kind with the wrong must-understand bit")
	errRecFieldOrder     = errors.New("fields not in strictly ascending tag order")
	errRecFieldBit       = errors.New("known field number with the must-understand bit set")
	errRecFieldMissing   = errors.New("required field missing")
	errRecFieldForbidden = errors.New("field not allowed in this record kind")
	errRecFieldLength    = errors.New("field value has the wrong length")
	errRecFieldValue     = errors.New("field value out of range")
	errRecRootNode       = errors.New("node id is the root id")
	errRecName           = errors.New("invalid name")
	errRecBase           = errors.New("base ids not in ascending order or repeated")
	errRecSize           = errors.New("size is not the sum of the chunk lengths")
	errRecLevel          = errors.New("level above the segment's writer level")
	errRecChunkLocation  = errors.New("unknown chunk location")
	errRecChunkPlain     = errors.New("chunk of plain length 0")
	errRecChunkPack      = errors.New("pack frame offset or sealed length out of range")
	errRecInlineMissing  = errors.New("inline chunk not in this segment's table")
)

// Field tags (section 7). Tag 0x7F, the author signature, is reserved and
// unknown in format 0 (F-175).
const (
	tagNodeID     byte = 0x01
	tagParentID   byte = 0x02
	tagName       byte = 0x03
	tagNodeKind   byte = 0x04
	tagSize       byte = 0x05
	tagModified   byte = 0x06
	tagExecutable byte = 0x07
	tagChunks     byte = 0x08
	tagBase       byte = 0x09
	tagWritten    byte = 0x0A
	tagTarget     byte = 0x0B
	tagLevel      byte = 0x0C
)

// Caps of section 7.
const (
	recMaxName      = 1024
	recMaxBaseIDs   = 256
	recMaxFrameEnd  = PackMaxSize - packTrailerSize - packMinFooter // 33,554,336 (F-127)
	recNodeIDSize   = 16
	recVersionIDLen = 32
)

// fieldPresence is a cell of the field table: forbidden, required or
// optional.
type fieldPresence uint8

const (
	fieldForbidden fieldPresence = iota
	fieldRequired
	fieldOptional
)

// fieldColumn is one column of the field table, indexed by tag 1 to 12.
type fieldColumn [tagLevel + 1]fieldPresence

// The columns of the field table (F-172).
var (
	colPutFile = fieldColumn{
		tagNodeID: fieldRequired, tagParentID: fieldRequired, tagName: fieldRequired,
		tagNodeKind: fieldRequired, tagSize: fieldRequired, tagModified: fieldRequired,
		tagExecutable: fieldRequired, tagChunks: fieldRequired, tagBase: fieldOptional,
		tagWritten: fieldRequired,
	}
	colPutFolder = fieldColumn{
		tagNodeID: fieldRequired, tagParentID: fieldRequired, tagName: fieldRequired,
		tagNodeKind: fieldRequired, tagModified: fieldRequired, tagBase: fieldOptional,
		tagWritten: fieldRequired,
	}
	colMove = fieldColumn{
		tagNodeID: fieldRequired, tagParentID: fieldRequired, tagName: fieldRequired,
		tagBase: fieldRequired, tagWritten: fieldRequired,
	}
	colDelete  = fieldColumn{tagNodeID: fieldRequired, tagBase: fieldRequired, tagWritten: fieldRequired}
	colDiscard = fieldColumn{tagNodeID: fieldRequired, tagWritten: fieldRequired, tagTarget: fieldRequired}
	colRaise   = fieldColumn{tagLevel: fieldRequired}
)

// recordColumn returns the column of a record of kind k whose node kind
// value is nk (puts only). It reports false for a kind or node kind
// format 0 does not define.
func recordColumn(k RecordKind, nk NodeKind) (*fieldColumn, bool) {
	switch k {
	case KindPut:
		switch nk {
		case NodeFile:
			return &colPutFile, true
		case NodeFolder:
			return &colPutFolder, true
		}
	case KindMove:
		return &colMove, true
	case KindDelete:
		return &colDelete, true
	case KindDiscard:
		return &colDiscard, true
	case KindRaiseMinWriter:
		return &colRaise, true
	}
	return nil, false
}

// recordContext is what a record's checks need from the segment that holds
// it: its writer level (F-184) and its inline chunk table (F-127). A nil
// context skips those two checks.
type recordContext struct {
	writerLevel uint16
	inline      map[ChunkID]uint32
}

// DecodeRecord decodes b as exactly one record (F-178). A record of an
// unknown kind with the must-understand bit clear is returned with only
// Kind, Raw and VersionID; one with the bit set, or a known record with an
// unknown must-understand field, is refused as Unsupported with
// ErrMustUnderstand (F-036). The checks that need the segment, an inline
// entry against its table and a level against its writer level, are made
// by DecodeSegmentBody. The record aliases b.
func DecodeRecord(b []byte) (Record, error) {
	r := wire.NewReader(b)
	it, err := r.Item(wire.LenVarint, MaxRecordSize)
	if err != nil {
		return Record{}, err
	}
	if err := r.End(); err != nil {
		return Record{}, err
	}
	rec, hold, err := decodeRecord(it, nil)
	if err != nil {
		return Record{}, err
	}
	if hold {
		return Record{}, refusal(wire.Unsupported, 0, ErrMustUnderstand)
	}
	return rec, nil
}

// decodeRecord decodes one framed record. hold reports an unknown
// must-understand kind or field; err is any other refusal, which wins.
func decodeRecord(it wire.Item, ctx *recordContext) (rec Record, hold bool, err error) {
	rec = Record{Kind: RecordKind(it.Type), Raw: it.Raw, VersionID: sha256.Sum256(it.Raw)}
	if !rec.Kind.Defined() {
		if n := it.Number(); n >= KindPut.number() && n <= KindRaiseMinWriter.number() {
			return Record{}, false, refusal(wire.Malformed, it.Offset, errRecKindBit)
		}
		return rec, it.MustUnderstand(), nil
	}
	var fields [tagLevel + 1]*wire.Item
	r := it.Reader()
	prev := byte(0)
	for f, err := range r.Items(wire.LenVarint, MaxRecordSize) {
		if err != nil {
			return Record{}, false, err
		}
		if f.Type <= prev {
			return Record{}, false, refusal(wire.Malformed, f.Offset, errRecFieldOrder)
		}
		prev = f.Type
		rec.Fields = append(rec.Fields, Field{Tag: f.Type, Value: f.Body})
		known := f.Number() <= tagLevel
		switch {
		case known && f.MustUnderstand():
			return Record{}, false, refusal(wire.Malformed, f.Offset, errRecFieldBit)
		case known:
			fields[f.Type] = &f
		case f.MustUnderstand():
			hold = true
		}
	}
	if err := rec.setFields(&fields, it.Offset, ctx); err != nil {
		return Record{}, false, err
	}
	return rec, hold, nil
}

// number returns the kind number, the kind byte's low seven bits.
func (k RecordKind) number() byte { return byte(k) & 0x7f }

// setFields checks the fields present against the kind's column (F-172)
// and decodes each value. at is the record's offset.
func (rec *Record) setFields(fields *[tagLevel + 1]*wire.Item, at int, ctx *recordContext) error {
	if rec.Kind == KindPut {
		f := fields[tagNodeKind]
		if f == nil {
			return refusal(wire.Malformed, at, errRecFieldMissing)
		}
		nk, err := readU8(f)
		if err != nil {
			return err
		}
		rec.NodeKind = NodeKind(nk)
	}
	col, ok := recordColumn(rec.Kind, rec.NodeKind)
	if !ok {
		return refusal(wire.Malformed, fields[tagNodeKind].Offset, errRecFieldValue)
	}
	for tag := tagNodeID; tag <= tagLevel; tag++ {
		switch {
		case col[tag] == fieldRequired && fields[tag] == nil:
			return refusal(wire.Malformed, at, errRecFieldMissing)
		case col[tag] == fieldForbidden && fields[tag] != nil:
			return refusal(wire.Malformed, fields[tag].Offset, errRecFieldForbidden)
		}
	}
	var sum uint64
	for tag := tagNodeID; tag <= tagLevel; tag++ {
		f := fields[tag]
		if f == nil || tag == tagNodeKind {
			continue
		}
		var err error
		switch tag {
		case tagNodeID:
			err = readID(f, &rec.NodeID, true)
		case tagParentID:
			err = readID(f, &rec.ParentID, false)
		case tagName:
			rec.Name, err = readName(f)
		case tagSize:
			r := f.Reader()
			if rec.Size, err = r.Varint(); err == nil {
				err = r.End()
			}
		case tagModified:
			rec.Modified, err = readI64(f)
		case tagExecutable:
			var v uint8
			if v, err = readU8(f); err == nil && v > 1 {
				err = refusal(wire.Malformed, f.Offset, errRecFieldValue)
			}
			rec.Executable = v == 1
		case tagChunks:
			rec.Chunks, sum, err = decodeChunkList(f.Body, f.BodyOffset(), ctx)
		case tagBase:
			rec.Base, err = readBase(f, rec.Kind == KindMove)
		case tagWritten:
			rec.Written, err = readI64(f)
		case tagTarget:
			err = readFixed(f, recVersionIDLen)
			if err == nil {
				err = f.Reader().Copy(rec.Target[:])
			}
		case tagLevel:
			rec.Level, err = readLevel(f, ctx)
		}
		if err != nil {
			return err
		}
	}
	if rec.Kind == KindPut && rec.NodeKind == NodeFile && rec.Size != sum {
		return refusal(wire.Malformed, fields[tagSize].Offset, errRecSize)
	}
	return nil
}

// readFixed refuses a field whose value is not exactly n bytes.
func readFixed(f *wire.Item, n int) error {
	if len(f.Body) != n {
		return refusal(wire.Malformed, f.Offset, errRecFieldLength)
	}
	return nil
}

// readU8 reads a one-byte value.
func readU8(f *wire.Item) (uint8, error) {
	if err := readFixed(f, 1); err != nil {
		return 0, err
	}
	return f.Reader().U8()
}

// readID reads a 16-byte node or parent id; a node id is not the root's
// (F-125).
func readID(f *wire.Item, dst *NodeID, notRoot bool) error {
	if err := readFixed(f, recNodeIDSize); err != nil {
		return err
	}
	if err := f.Reader().Copy(dst[:]); err != nil {
		return err
	}
	if notRoot && dst.IsRoot() {
		return refusal(wire.Malformed, f.Offset, errRecRootNode)
	}
	return nil
}

// readI64 reads an 8-byte signed time.
func readI64(f *wire.Item) (int64, error) {
	if err := readFixed(f, 8); err != nil {
		return 0, err
	}
	return f.Reader().I64()
}

// readName reads a name: 1 to 1,024 bytes that names.ValidSegment accepts,
// kept as stored (F-131, F-133, F-134).
func readName(f *wire.Item) (string, error) {
	switch {
	case len(f.Body) > recMaxName:
		return "", refusal(wire.TooLarge, f.Offset, wire.ErrOverCap)
	case names.ValidSegment(string(f.Body)) != nil:
		return "", refusal(wire.Malformed, f.Offset, errRecName)
	}
	return string(f.Body), nil
}

// readBase reads a base list: 1 to 256 version ids in ascending order with
// no repeat, exactly one for a move.
func readBase(f *wire.Item, one bool) ([]VersionID, error) {
	n := len(f.Body)
	switch {
	case n > recVersionIDLen*recMaxBaseIDs:
		return nil, refusal(wire.TooLarge, f.Offset, wire.ErrOverCap)
	case n == 0 || n%recVersionIDLen != 0 || (one && n != recVersionIDLen):
		return nil, refusal(wire.Malformed, f.Offset, errRecFieldLength)
	}
	ids := make([]VersionID, n/recVersionIDLen)
	r := f.Reader()
	for i := range ids {
		if err := r.Copy(ids[i][:]); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(ids[i-1][:], ids[i][:]) >= 0 {
			return nil, refusal(wire.Malformed, f.Offset, errRecBase)
		}
	}
	return ids, nil
}

// readLevel reads a raise-min-writer level: at least 1 (F-136) and at most
// the segment's writer level (F-184).
func readLevel(f *wire.Item, ctx *recordContext) (uint16, error) {
	if err := readFixed(f, 2); err != nil {
		return 0, err
	}
	v, err := f.Reader().U16()
	switch {
	case err != nil:
		return 0, err
	case v == 0:
		return 0, refusal(wire.Malformed, f.Offset, errRecFieldValue)
	case ctx != nil && v > ctx.writerLevel:
		return 0, refusal(wire.Malformed, f.Offset, errRecLevel)
	}
	return v, nil
}

// decodeChunkList decodes a chunk list (F-126, F-127) found at offset off
// and returns its entries and the sum of their plain lengths. With a
// context, an inline entry must match the segment's inline table.
func decodeChunkList(v []byte, off int, ctx *recordContext) ([]ChunkRef, uint64, error) {
	var refs []ChunkRef
	var sum uint64
	r := wire.NewReaderAt(v, off)
	for r.Len() > 0 {
		c, err := decodeChunkRef(r, ctx)
		if err != nil {
			return nil, 0, err
		}
		refs = append(refs, c)
		sum += uint64(c.PlainLen)
	}
	return refs, sum, nil
}

// decodeChunkRef decodes one chunk-list entry.
func decodeChunkRef(r *wire.Reader, ctx *recordContext) (ChunkRef, error) {
	at := r.Offset()
	loc, err := r.U8()
	if err != nil {
		return ChunkRef{}, err
	}
	c := ChunkRef{Location: ChunkLocation(loc)}
	switch c.Location {
	case InPack, InlineHere, InlineElsewhere:
	default:
		return ChunkRef{}, refusal(wire.Malformed, at, errRecChunkLocation)
	}
	if err := r.Copy(c.ChunkID[:]); err != nil {
		return ChunkRef{}, err
	}
	if c.Location != InlineHere {
		if err := r.Copy(c.Object[:]); err != nil {
			return ChunkRef{}, err
		}
	}
	var sealed uint64
	if c.Location == InPack {
		if c.Offset, err = r.Varint(); err != nil {
			return ChunkRef{}, err
		}
		if sealed, err = r.Varint(); err != nil {
			return ChunkRef{}, err
		}
	}
	plain, err := r.Varint()
	if err != nil {
		return ChunkRef{}, err
	}
	switch {
	case plain == 0:
		return ChunkRef{}, refusal(wire.Malformed, at, errRecChunkPlain)
	case plain > MaxChunkSize:
		return ChunkRef{}, refusal(wire.TooLarge, at, wire.ErrOverCap)
	case c.Location != InPack && plain > MaxInlineSize:
		// An inline chunk is at most 1 MiB (F-110), so a longer entry
		// could never resolve (F-127).
		return ChunkRef{}, refusal(wire.TooLarge, at, wire.ErrOverCap)
	}
	c.PlainLen = uint32(plain)
	switch c.Location {
	case InPack:
		if c.Offset < ObjectHeaderSize || sealed != plain+seal.Overhead || c.Offset+sealed > recMaxFrameEnd {
			return ChunkRef{}, refusal(wire.Malformed, at, errRecChunkPack)
		}
		c.SealedLen = uint32(sealed)
	case InlineHere:
		if ctx != nil {
			if n, ok := ctx.inline[c.ChunkID]; !ok || n != c.PlainLen {
				return ChunkRef{}, refusal(wire.Malformed, at, errRecInlineMissing)
			}
		}
	}
	return c, nil
}

// appendChunkRef appends the encoding of one chunk-list entry (F-126).
func appendChunkRef(b []byte, c ChunkRef) []byte {
	b = append(b, byte(c.Location))
	b = append(b, c.ChunkID[:]...)
	if c.Location != InlineHere {
		b = append(b, c.Object[:]...)
	}
	if c.Location == InPack {
		b = binary.AppendUvarint(b, c.Offset)
		b = binary.AppendUvarint(b, uint64(c.SealedLen))
	}
	return binary.AppendUvarint(b, uint64(c.PlainLen))
}

// EncodeRecord encodes a record of a defined kind (F-123): the fields its
// kind takes, in ascending tag order, the base only when it is not empty,
// and the name in NFC (F-132). It refuses with ErrWouldBeRefused a kind a
// writer may not write, a field set that its kind forbids, and any record
// a reader would refuse, which it finds by decoding its own output
// (F-177). The checks against a segment's inline table and writer level
// are made by EncodeSegment.
func EncodeRecord(rec *Record) ([]byte, error) {
	col, ok := recordColumn(rec.Kind, rec.NodeKind)
	if !ok {
		return nil, fmt.Errorf("%w: record kind %#02x, node kind %d", ErrWouldBeRefused, byte(rec.Kind), rec.NodeKind)
	}
	var body []byte
	for tag := tagNodeID; tag <= tagLevel; tag++ {
		set := rec.isSet(tag)
		switch {
		case col[tag] == fieldForbidden && set:
			return nil, fmt.Errorf("%w: field %#02x is not allowed in kind %#02x", ErrWouldBeRefused, tag, byte(rec.Kind))
		case col[tag] == fieldForbidden, col[tag] == fieldOptional && !set:
			continue
		}
		v := rec.fieldValue(tag)
		body = append(body, tag)
		body = binary.AppendUvarint(body, uint64(len(v)))
		body = append(body, v...)
	}
	if len(body) > MaxRecordSize {
		return nil, fmt.Errorf("%w: record of %d bytes", ErrWouldBeRefused, len(body))
	}
	out := make([]byte, 0, 1+binary.MaxVarintLen64+len(body))
	out = append(out, byte(rec.Kind))
	out = binary.AppendUvarint(out, uint64(len(body)))
	out = append(out, body...)
	r := wire.NewReader(out)
	it, err := r.Item(wire.LenVarint, MaxRecordSize)
	if err == nil {
		_, _, err = decodeRecord(it, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWouldBeRefused, err)
	}
	return out, nil
}

// isSet reports whether the record's value for tag differs from the zero
// value, so a forbidden field that is set can be refused.
func (rec *Record) isSet(tag byte) bool {
	switch tag {
	case tagNodeID:
		return !rec.NodeID.IsRoot()
	case tagParentID:
		return !rec.ParentID.IsRoot()
	case tagName:
		return rec.Name != ""
	case tagNodeKind:
		return rec.NodeKind != 0
	case tagSize:
		return rec.Size != 0
	case tagModified:
		return rec.Modified != 0
	case tagExecutable:
		return rec.Executable
	case tagChunks:
		return len(rec.Chunks) > 0
	case tagBase:
		return len(rec.Base) > 0
	case tagWritten:
		return rec.Written != 0
	case tagTarget:
		return rec.Target != VersionID{}
	case tagLevel:
		return rec.Level != 0
	}
	return false
}

// fieldValue returns the encoded value of the record's field tag.
func (rec *Record) fieldValue(tag byte) []byte {
	switch tag {
	case tagNodeID:
		return rec.NodeID[:]
	case tagParentID:
		return rec.ParentID[:]
	case tagName:
		return []byte(names.NFC(rec.Name))
	case tagNodeKind:
		return []byte{byte(rec.NodeKind)}
	case tagSize:
		return binary.AppendUvarint(nil, rec.Size)
	case tagModified:
		return binary.BigEndian.AppendUint64(nil, uint64(rec.Modified))
	case tagExecutable:
		if rec.Executable {
			return []byte{1}
		}
		return []byte{0}
	case tagChunks:
		var b []byte
		for _, c := range rec.Chunks {
			b = appendChunkRef(b, c)
		}
		return b
	case tagBase:
		b := make([]byte, 0, recVersionIDLen*len(rec.Base))
		for _, id := range rec.Base {
			b = append(b, id[:]...)
		}
		return b
	case tagWritten:
		return binary.BigEndian.AppendUint64(nil, uint64(rec.Written))
	case tagTarget:
		return rec.Target[:]
	case tagLevel:
		return binary.BigEndian.AppendUint16(nil, rec.Level)
	}
	return nil
}
