// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Caps and sizes of section 6.
const (
	// SegmentMaxSize is the largest segment file: a 16 MiB sealed block
	// after the 42-byte header (F-117).
	SegmentMaxSize = 16<<20 + ObjectHeaderSize
	// MaxInlineSize caps one inline chunk and the sum of a segment's inline
	// chunks, in plain bytes (F-110).
	MaxInlineSize = 1 << 20

	segMaxBody       = 16<<20 - seal.Overhead
	segMaxLabel      = 64   // F-107
	segMaxSeen       = 1024 // F-108
	segSeenSize      = 16 + 8
	segMaxInline     = 4096 // F-110
	segInlineMinSize = 32 + 4 + 1
	segFixedSize     = 2 + 16 + 8 + 32 + 8 + 1 + 2 + 2 // fields with no list or label
	segADLabel       = "cc0/ad/segment"
)

// Reasons for refusing a segment.
var (
	errSegShort       = errors.New("sealed block shorter than 40 bytes")
	errSegWriterLevel = errors.New("writer level below 1 or above the header's format minor")
	errSegDeviceTag   = errors.New("device tag is all zero")
	errSegSeq         = errors.New("sequence number 0")
	errSegPrev        = errors.New("previous-segment hash does not fit the sequence number")
	errSegSeen        = errors.New("seen list out of order, repeated, naming the writer, with a zero tag or with sequence 0")
	errSegInline      = errors.New("inline chunk of 0 bytes or chunk id twice")
	errSegInlineID    = errors.New("inline chunk does not hash to its chunk id")
	errSegNoRecords   = errors.New("segment holds no record")
)

// SeenEntry is one entry of a segment's seen list (F-108).
type SeenEntry struct {
	Tag [16]byte
	Seq uint64
}

// InlineChunk is one chunk of a segment's inline table (F-110).
type InlineChunk struct {
	ID   ChunkID
	Data []byte
}

// Segment is one segment (section 6). EncodeSegment reads the body fields
// from DeviceTag to Inline; OpenSegment sets every field, and its records
// are read with Records.
type Segment struct {
	Header      ObjectHeader // set by the decoder
	WriterLevel uint16       // set by the decoder (F-101)
	DeviceTag   [16]byte
	Seq         uint64
	Prev        [32]byte // SHA-256 of the previous segment's bytes (F-104)
	Time        int64    // nanoseconds since the Unix epoch (F-106)
	Label       string   // the device label, as stored (F-107)
	Seen        []SeenEntry
	Inline      []InlineChunk

	records     []byte // the records' bytes, checked
	recordsAt   int    // their offset in the body
	recordCount int
}

// RecordCount returns how many records the segment holds.
func (s *Segment) RecordCount() int { return s.recordCount }

// Records yields the segment's records in order with their index, unknown
// kinds included. Every record was checked when the segment was decoded;
// each is decoded again as it is yielded, so a segment holds no more than
// its body in memory however many records it has.
func (s *Segment) Records() iter.Seq2[int, Record] {
	return func(yield func(int, Record) bool) {
		r := wire.NewReaderAt(s.records, s.recordsAt)
		i := 0
		for it, err := range r.Items(wire.LenVarint, MaxRecordSize) {
			if err != nil {
				return
			}
			rec, _, err := decodeRecord(it, nil)
			if err != nil || !yield(i, rec) {
				return
			}
			i++
		}
	}
}

// InlineData returns the plaintext of the inline chunk that c names, an
// entry of location 0x02 in a record of s, or of location 0x03 whose
// segment id the caller has matched to s (F-176). The chunk must be in the
// inline table with the same chunk id and plain length; its id was checked
// under s's key when s was decoded (F-111). Any other entry is refused as
// Malformed with ErrChunkIDMismatch: only the content of the versions that
// name it is unreadable (F-095).
func (s *Segment) InlineData(c ChunkRef) ([]byte, error) {
	if c.Location == InlineHere || c.Location == InlineElsewhere {
		for _, ic := range s.Inline {
			if ic.ID == c.ChunkID && len(ic.Data) == int(c.PlainLen) {
				return ic.Data, nil
			}
		}
	}
	return nil, refusal(wire.Malformed, -1, ErrChunkIDMismatch)
}

// ParseSegment reads a segment's bytes outside its sealed block (F-178):
// the size cap (F-117), the header (F-099), and a sealed block of at least
// 40 bytes. It derives no key. The sealed block aliases file.
func ParseSegment(file []byte) (ObjectHeader, []byte, error) {
	if len(file) > SegmentMaxSize {
		return ObjectHeader{}, nil, refusal(wire.TooLarge, SegmentMaxSize, wire.ErrOverCap)
	}
	h, err := decodeObjectHeader(file, segmentMagic)
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	sealed := wire.NewReaderAt(file[ObjectHeaderSize:], ObjectHeaderSize).Rest()
	if len(sealed) < seal.Overhead {
		return ObjectHeader{}, nil, refusal(wire.Malformed, ObjectHeaderSize, errSegShort)
	}
	return h, sealed, nil
}

// OpenSegment reads a whole segment under vaultKey, the vault key its
// header's key id names (F-042): its header, its sealed block, which must
// authenticate (F-048), and its body (DecodeSegmentBody). It is all or
// nothing (F-116): any failure returns no segment. Offsets in the body's
// errors count from the start of the body.
func OpenSegment(file []byte, vaultKey *seal.Key) (*Segment, error) {
	_, _, s, err := openSegment(file, vaultKey)
	return s, err
}

// OpenSegmentChain is OpenSegment for the acceptance filter, which needs
// the device tag, sequence number and previous-segment hash of every
// segment under a retired key, a newer-format one included (design M2
// 5.5.1). It authenticates and decodes the whole segment as OpenSegment
// does. When the only refusal is ErrMustUnderstand, an unknown
// must-understand record or field (F-036), the segment comes back held:
// held is true, err is nil, and the segment holds its header and its body
// fields from the writer level to the seen list, each checked as
// OpenSegment checks it, with no inline table and no records, so Records
// yields nothing and InlineData refuses every entry. No record of a held
// segment is ever merged, and a chunk inline in one is "waiting" (F-176),
// which the caller decides from held. A segment that opens comes back as
// OpenSegment gives it, with held false. Any other refusal, which wins over
// the hold (F-116), is returned as OpenSegment returns it, with no segment.
func OpenSegmentChain(file []byte, vaultKey *seal.Key) (seg *Segment, held bool, err error) {
	h, body, s, err := openSegment(file, vaultKey)
	if !errors.Is(err, ErrMustUnderstand) {
		return s, false, err
	}
	// The hold is the last refusal DecodeSegmentBody gives: every field
	// before the records was read and checked, so reading them again
	// cannot fail.
	c := &Segment{Header: h}
	if err := c.decodeChain(wire.NewReader(body)); err != nil {
		return nil, false, err
	}
	return c, true, nil
}

// openSegment is OpenSegment that also returns the segment's header and its
// body, the sealed block's plaintext, once the block authenticated.
func openSegment(file []byte, vaultKey *seal.Key) (ObjectHeader, []byte, *Segment, error) {
	h, sealed, err := ParseSegment(file)
	if err != nil {
		return ObjectHeader{}, nil, nil, err
	}
	lk, err := seal.FileKey(vaultKey, h.Salt[:], seal.PurposeLog)
	if err != nil {
		return ObjectHeader{}, nil, nil, fmt.Errorf("format: %w", err)
	}
	defer lk.Wipe()
	body, err := seal.Open(&lk, sealed, segmentAD(file[:ObjectHeaderSize]))
	if err != nil {
		return ObjectHeader{}, nil, nil, openRefusal(ObjectHeaderSize, err)
	}
	idk, err := seal.ChunkIDKey(vaultKey)
	if err != nil {
		return ObjectHeader{}, nil, nil, fmt.Errorf("format: %w", err)
	}
	defer idk.Wipe()
	s, err := DecodeSegmentBody(h, body, &idk)
	return h, body, s, err
}

// segmentAD returns the segment block's associated data (F-048).
func segmentAD(header []byte) []byte { return headerAD(segADLabel, header) }

// DecodeSegmentBody decodes a segment body, the plaintext of its sealed
// block (F-178), for a segment whose header is h. chunkIDKey is the
// chunk-id key of the segment's vault key, under which every inline chunk
// must hash to its id (F-111). It checks every rule of section 6 and every
// record (section 7). A record or field that this build does not know and
// that has the must-understand bit holds the whole segment: the result is
// an Unsupported refusal with ErrMustUnderstand, unless the segment is
// also malformed, which wins (F-036, F-116). The segment aliases body.
func DecodeSegmentBody(h ObjectHeader, body []byte, chunkIDKey *seal.Key) (*Segment, error) {
	s := &Segment{Header: h}
	r := wire.NewReader(body)
	if err := s.decodeChain(r); err != nil {
		return nil, err
	}
	inline, err := s.decodeInline(r, chunkIDKey)
	if err != nil {
		return nil, err
	}
	if r.Len() == 0 {
		return nil, refusal(wire.Malformed, r.Offset(), errSegNoRecords)
	}
	s.recordsAt = r.Offset()
	s.records = r.Rest()
	ctx := &recordContext{writerLevel: s.WriterLevel, inline: inline}
	var hold error
	rr := wire.NewReaderAt(s.records, s.recordsAt)
	for it, err := range rr.Items(wire.LenVarint, MaxRecordSize) {
		if err != nil {
			return nil, err
		}
		_, mu, err := decodeRecord(it, ctx)
		if err != nil {
			return nil, err
		}
		if mu && hold == nil {
			hold = refusal(wire.Unsupported, it.Offset, ErrMustUnderstand)
		}
		s.recordCount++
	}
	if hold != nil {
		return nil, hold
	}
	return s, nil
}

// decodeChain reads the body fields from the writer level to the seen list
// into s, whose Header is set, and checks each (F-101 to F-104, F-107,
// F-108): the fields a reader walks a device tag's chain by.
func (s *Segment) decodeChain(r *wire.Reader) error {
	var err error
	if s.WriterLevel, err = r.U16(); err != nil {
		return err
	}
	if s.WriterLevel < 1 || s.WriterLevel > s.Header.Minor {
		return refusal(wire.Malformed, 0, errSegWriterLevel)
	}
	if err := r.Copy(s.DeviceTag[:]); err != nil {
		return err
	}
	if s.DeviceTag == ([16]byte{}) {
		return refusal(wire.Malformed, 2, errSegDeviceTag)
	}
	if s.Seq, err = r.U64(); err != nil {
		return err
	}
	if s.Seq == 0 {
		return refusal(wire.Malformed, 18, errSegSeq)
	}
	if err := r.Copy(s.Prev[:]); err != nil {
		return err
	}
	if (s.Seq == 1) != (s.Prev == [32]byte{}) {
		return refusal(wire.Malformed, 26, errSegPrev)
	}
	if s.Time, err = r.I64(); err != nil {
		return err
	}
	label, err := r.Prefixed(wire.LenU8, segMaxLabel)
	if err != nil {
		return err
	}
	s.Label = string(label)
	return s.decodeSeen(r)
}

// decodeSeen reads the seen list: at most 1,024 entries in ascending order
// of device tag, none twice, none the writer's own, each with a sequence
// number of at least 1 (F-108).
func (s *Segment) decodeSeen(r *wire.Reader) error {
	c, err := r.U16()
	if err != nil {
		return err
	}
	n, err := r.Count(uint64(c), segMaxSeen, segSeenSize)
	if err != nil || n == 0 {
		return err
	}
	s.Seen = make([]SeenEntry, n)
	for i := range s.Seen {
		at := r.Offset()
		e := &s.Seen[i]
		if err := r.Copy(e.Tag[:]); err != nil {
			return err
		}
		if e.Seq, err = r.U64(); err != nil {
			return err
		}
		if e.Seq == 0 || e.Tag == s.DeviceTag || e.Tag == ([16]byte{}) || (i > 0 && bytes.Compare(s.Seen[i-1].Tag[:], e.Tag[:]) >= 0) {
			return refusal(wire.Malformed, at, errSegSeen)
		}
	}
	return nil
}

// decodeInline reads the inline chunk table (F-110) and checks each
// chunk's id under chunkIDKey (F-111). It returns the table as a map from
// chunk id to plain length, for the records' inline entries (F-127).
func (s *Segment) decodeInline(r *wire.Reader, chunkIDKey *seal.Key) (map[ChunkID]uint32, error) {
	c, err := r.U16()
	if err != nil {
		return nil, err
	}
	n, err := r.Count(uint64(c), segMaxInline, segInlineMinSize)
	if err != nil {
		return nil, err
	}
	table := make(map[ChunkID]uint32, n)
	total := 0
	for range n {
		at := r.Offset()
		var ic InlineChunk
		if err := r.Copy(ic.ID[:]); err != nil {
			return nil, err
		}
		plain, err := r.U32()
		if err != nil {
			return nil, err
		}
		switch {
		case plain == 0:
			return nil, refusal(wire.Malformed, at, errSegInline)
		case plain > MaxInlineSize || total+int(plain) > MaxInlineSize:
			return nil, refusal(wire.TooLarge, at, wire.ErrOverCap)
		}
		total += int(plain)
		if ic.Data, err = r.Bytes(int(plain)); err != nil {
			return nil, err
		}
		if _, dup := table[ic.ID]; dup {
			return nil, refusal(wire.Malformed, at, errSegInline)
		}
		id, err := seal.ChunkID(chunkIDKey, ic.Data)
		if err != nil {
			return nil, fmt.Errorf("format: %w", err)
		}
		if ChunkID(id) != ic.ID {
			return nil, refusal(wire.Malformed, at, errSegInlineID)
		}
		table[ic.ID] = plain
		s.Inline = append(s.Inline, ic)
	}
	return table, nil
}

// EncodeSegment writes a segment sealed under vaultKey, whose id is keyID
// (F-099). s gives the body fields from DeviceTag to Inline, with each
// inline chunk's id from ChunkIDOf; records are encoded with EncodeRecord
// and follow the inline table. The writer level is this build's level
// (F-101), and the times are the caller's (F-179). EncodeSegment checks the
// whole body as a reader would before it draws a salt or seals anything,
// and refuses with ErrWouldBeRefused a body a reader would refuse, one over
// the segment cap (F-117, F-177), a device label that is not UTF-8 (F-107)
// and an inline chunk that no chunk-list entry of the segment names
// (F-113): readers accept those two, so only the writer can keep them out.
func EncodeSegment(src *seal.Source, vaultKey *seal.Key, keyID [16]byte, s *Segment, records []Record) ([]byte, error) {
	return encodeSegment(src, vaultKey, keyID, s, records, false)
}

// intentRecord is an intent record with no field: the kind that format 0
// reserves for garbage collection, 0x86, with the must-understand bit set,
// and a body of 0 bytes (section 7's kinds; F-123).
var intentRecord = []byte{0x86, 0x00}

// TestOnlyEncodeSegmentWithIntent is EncodeSegment with an intent record
// (intentRecord) after records, for the tests of a segment that a reader
// holds (F-036; design M2 5.5.1): format 0 reserves the kind, so
// EncodeSegment refuses to write it (F-123, F-177), and a reader of this
// build treats it as an unknown kind with the must-understand bit set, so
// OpenSegment refuses the segment as "unsupported" with ErrMustUnderstand
// and OpenSegmentChain gives it back held, with the body fields s gives.
// It checks s and records as EncodeSegment does, and refuses with
// ErrWouldBeRefused, before anything is drawn or sealed, a segment that
// EncodeSegment refuses or whose body the intent record would take past
// 16 MiB (F-117); it draws from src in the same order, so the header, its
// salt included, is the one EncodeSegment writes from the same stream.
//
// It is for tests only (design M2 2.2), as TestOnlyEncodeKeyFileWithMinWriter
// is. It stays in a non-test file so other packages' tests can use it; the
// internal/archtest rule fails any non-test file that refers to it.
func TestOnlyEncodeSegmentWithIntent(src *seal.Source, vaultKey *seal.Key, keyID [16]byte, s *Segment, records []Record) ([]byte, error) {
	return encodeSegment(src, vaultKey, keyID, s, records, true)
}

// encodeSegment is EncodeSegment, with an intent record after records when
// intent is set (TestOnlyEncodeSegmentWithIntent).
func encodeSegment(src *seal.Source, vaultKey *seal.Key, keyID [16]byte, s *Segment, records []Record, intent bool) ([]byte, error) {
	if vaultKey == nil {
		return nil, fmt.Errorf("format: %w", seal.ErrNilKey)
	}
	if keyID == ([16]byte{}) {
		return nil, fmt.Errorf("%w: key id is all zero", ErrWouldBeRefused)
	}
	if s == nil {
		return nil, fmt.Errorf("%w: no segment", ErrWouldBeRefused)
	}
	if !utf8.ValidString(s.Label) {
		return nil, fmt.Errorf("%w: device label is not valid UTF-8 (F-107)", ErrWouldBeRefused)
	}
	if err := checkInlineNamed(s.Inline, records); err != nil {
		return nil, err
	}
	body, err := s.encodeBody(records)
	if err != nil {
		return nil, err
	}
	idk, err := seal.ChunkIDKey(vaultKey)
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	h := newObjectHeader(keyID, [16]byte{})
	_, err = DecodeSegmentBody(h, body, &idk)
	idk.Wipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWouldBeRefused, err)
	}
	if intent {
		if len(body)+len(intentRecord) > segMaxBody {
			return nil, fmt.Errorf("%w: segment body above 16 MiB", ErrWouldBeRefused)
		}
		body = append(body, intentRecord...)
	}
	if h.Salt, err = src.Salt(); err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	lk, err := seal.FileKey(vaultKey, h.Salt[:], seal.PurposeLog)
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	defer lk.Wipe()
	file := appendObjectHeader(make([]byte, 0, ObjectHeaderSize+len(body)+seal.Overhead), segmentMagic, h)
	sealed, err := seal.Seal(src, &lk, body, segmentAD(file))
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	return append(file, sealed...), nil
}

// checkInlineNamed refuses an inline chunk that no InlineHere chunk-list
// entry of records names (F-113).
func checkInlineNamed(inline []InlineChunk, records []Record) error {
	named := make(map[ChunkID]bool)
	for i := range records {
		for _, c := range records[i].Chunks {
			if c.Location == InlineHere {
				named[c.ChunkID] = true
			}
		}
	}
	for _, ic := range inline {
		if !named[ic.ID] {
			return fmt.Errorf("%w: inline chunk %x is named by no chunk-list entry (F-113)", ErrWouldBeRefused, ic.ID[:4])
		}
	}
	return nil
}

// encodeBody lays out the body of s with records (section 6). It checks the
// counts and sizes that its length fields must hold, and the body cap,
// before it allocates the body.
func (s *Segment) encodeBody(records []Record) ([]byte, error) {
	switch {
	case len(s.Label) > segMaxLabel:
		return nil, fmt.Errorf("%w: device label of %d bytes", ErrWouldBeRefused, len(s.Label))
	case len(s.Seen) > segMaxSeen:
		return nil, fmt.Errorf("%w: %d seen entries", ErrWouldBeRefused, len(s.Seen))
	case len(s.Inline) > segMaxInline:
		return nil, fmt.Errorf("%w: %d inline chunks", ErrWouldBeRefused, len(s.Inline))
	}
	size := segFixedSize + len(s.Label) + segSeenSize*len(s.Seen)
	inline := 0
	for _, c := range s.Inline {
		inline += len(c.Data)
		if inline > MaxInlineSize {
			return nil, fmt.Errorf("%w: inline chunks above 1 MiB", ErrWouldBeRefused)
		}
		size += 32 + 4 + len(c.Data)
	}
	raws := make([][]byte, len(records))
	for i := range records {
		raw, err := EncodeRecord(&records[i])
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		raws[i] = raw
		if size += len(raw); size > segMaxBody {
			return nil, fmt.Errorf("%w: segment body above 16 MiB", ErrWouldBeRefused)
		}
	}
	body := make([]byte, 0, size)
	body = binary.BigEndian.AppendUint16(body, buildLevel)
	body = append(body, s.DeviceTag[:]...)
	body = binary.BigEndian.AppendUint64(body, s.Seq)
	body = append(body, s.Prev[:]...)
	body = binary.BigEndian.AppendUint64(body, uint64(s.Time))
	body = append(body, byte(len(s.Label)))
	body = append(body, s.Label...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(s.Seen)))
	for _, e := range s.Seen {
		body = append(body, e.Tag[:]...)
		body = binary.BigEndian.AppendUint64(body, e.Seq)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(s.Inline)))
	for _, c := range s.Inline {
		body = append(body, c.ID[:]...)
		body = binary.BigEndian.AppendUint32(body, uint32(len(c.Data)))
		body = append(body, c.Data...)
	}
	for _, raw := range raws {
		body = append(body, raw...)
	}
	return body, nil
}
