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
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Device tags the segment tests use, in ascending byte order.
var (
	segTestTagA = [16]byte{0x10, 1}
	segTestTagB = [16]byte{0x20, 2}
	segTestOwn  = [16]byte{0x30, 3}
)

// segTestHeader is the header DecodeSegmentBody gets in these tests.
var segTestHeader = ObjectHeader{Minor: 1, MinReader: 1, KeyID: objTestKeyID}

// segTestInlineData are the inline chunks of the test segments.
var segTestInlineData = [][]byte{[]byte("inline one"), []byte("inline two, a little longer")}

// segTestInline returns segTestInlineData with their true chunk ids.
func segTestInline(t testing.TB) []InlineChunk {
	t.Helper()
	var out []InlineChunk
	for _, d := range segTestInlineData {
		id, err := ChunkIDOf(objTestVaultKey(), d)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, InlineChunk{ID: id, Data: d})
	}
	return out
}

// segTestSegment returns the body fields of a valid segment.
func segTestSegment(t testing.TB) *Segment {
	return &Segment{
		DeviceTag: segTestOwn,
		Seq:       3,
		Prev:      [32]byte{0x99, 0x98},
		Time:      1_765_000_000_000_000_000,
		Label:     "laptop",
		Seen:      []SeenEntry{{Tag: segTestTagA, Seq: 1}, {Tag: segTestTagB, Seq: 9}},
		Inline:    segTestInline(t),
	}
}

// segTestRecords returns one record of every defined kind, whose file put
// names both inline chunks of segTestSegment, a chunk in a pack and a chunk
// inline in another segment.
func segTestRecords(t testing.TB) []Record {
	recs := recTestRecords()
	in := segTestInline(t)
	recs[0].Chunks = []ChunkRef{
		recs[0].Chunks[0],
		{Location: InlineHere, ChunkID: in[0].ID, PlainLen: uint32(len(in[0].Data))},
		{Location: InlineHere, ChunkID: in[1].ID, PlainLen: uint32(len(in[1].Data))},
		recs[0].Chunks[2],
	}
	recs[0].Size = uint64(5 + len(in[0].Data) + len(in[1].Data) + 7)
	return recs
}

// segTestEncode encodes a segment under the test key.
func segTestEncode(t testing.TB, s *Segment, recs []Record) []byte {
	t.Helper()
	file, err := EncodeSegment(seal.TestOnlySource("format-segment-test"), objTestVaultKey(), objTestKeyID, s, recs)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// segTestIDKey returns the chunk-id key of the test vault key.
func segTestIDKey(t testing.TB) *seal.Key {
	t.Helper()
	k, err := seal.ChunkIDKey(objTestVaultKey())
	if err != nil {
		t.Fatal(err)
	}
	return &k
}

// segTestBody is a segment body built from the specification's table, not
// by the encoder. A count of -1 writes the length of the list.
type segTestBody struct {
	level       uint16
	tag         [16]byte
	seq         uint64
	prev        [32]byte
	time        int64
	label       []byte
	seen        []SeenEntry
	seenCount   int
	inline      []InlineChunk
	inlineCount int
	records     [][]byte
}

// bytes lays the body out field by field.
func (b segTestBody) bytes() []byte {
	out := binary.BigEndian.AppendUint16(nil, b.level)
	out = append(out, b.tag[:]...)
	out = binary.BigEndian.AppendUint64(out, b.seq)
	out = append(out, b.prev[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(b.time))
	out = append(out, byte(len(b.label)))
	out = append(out, b.label...)
	n := b.seenCount
	if n < 0 {
		n = len(b.seen)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(n))
	for _, e := range b.seen {
		out = append(out, e.Tag[:]...)
		out = binary.BigEndian.AppendUint64(out, e.Seq)
	}
	n = b.inlineCount
	if n < 0 {
		n = len(b.inline)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(n))
	for _, c := range b.inline {
		out = append(out, c.ID[:]...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(c.Data)))
		out = append(out, c.Data...)
	}
	for _, r := range b.records {
		out = append(out, r...)
	}
	return out
}

// segTestPutNaming returns a hand-built file put whose chunk list names
// one inline chunk of this segment.
func segTestPutNaming(c InlineChunk) []byte {
	m := recTestPutFileFields()
	m[0x05] = recTestVarint(uint64(len(c.Data)))
	m[0x08] = recTestHereEntry(c.ID, uint64(len(c.Data)))
	delete(m, 0x09)
	return recTestFromMap(0x01, m)
}

// segTestValidBody returns a valid body with one inline chunk and one
// record naming it.
func segTestValidBody(t testing.TB) segTestBody {
	in := segTestInline(t)[:1]
	return segTestBody{
		level: 1, tag: segTestOwn, seq: 2, prev: [32]byte{7}, time: -3,
		label:     []byte("phone"),
		seen:      []SeenEntry{{Tag: segTestTagA, Seq: 1}, {Tag: segTestTagB, Seq: 9}},
		seenCount: -1, inline: in, inlineCount: -1,
		records: [][]byte{segTestPutNaming(in[0])},
	}
}

// TestSegmentRoundTrip checks that a segment the encoder writes has the
// header and the one sealed block of section 6, that the sealed body,
// opened with the labels written out in the test, is the layout of the
// body table, and that OpenSegment reads back every field, inline chunk
// and record, with each version id the hash of the record's bytes.
// Rules: F-005, F-024, F-026, F-041, F-048, F-099, F-100, F-101, F-102, F-103, F-104, F-105, F-106, F-107, F-108, F-110, F-111, F-115, F-129, F-179.
// Break it by: in EncodeSegment, write the seen list after the inline
// chunk table.
func TestSegmentRoundTrip(t *testing.T) {
	vk := objTestVaultKey()
	in := segTestSegment(t)
	recs := segTestRecords(t)
	file := segTestEncode(t, in, recs)
	if want := []byte("CCLG\x00\x00\x00\x01\x00\x01"); !bytes.Equal(file[:10], want) {
		t.Fatalf("common header = %x", file[:10])
	}
	if !bytes.Equal(file[10:26], objTestKeyID[:]) {
		t.Fatalf("key id = %x", file[10:26])
	}
	if bytes.Contains(file[:42], in.DeviceTag[:]) {
		t.Fatalf("the header %x holds the device tag %x, which F-100 keeps out of it", file[:42], in.DeviceTag)
	}

	lk, err := seal.FileKey(vk, file[26:42], seal.PurposeLog)
	if err != nil {
		t.Fatal(err)
	}
	hh := sha256.Sum256(file[:42])
	body, err := seal.Open(&lk, file[42:], append([]byte("cc0/ad/segment"), hh[:]...))
	if err != nil {
		t.Fatalf("sealed block does not open with the specification's label: %v", err)
	}
	var raws [][]byte
	for i := range recs {
		raw, err := EncodeRecord(&recs[i])
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
	}
	want := segTestBody{
		level: 1, tag: in.DeviceTag, seq: in.Seq, prev: in.Prev, time: in.Time, label: []byte(in.Label),
		seen: in.Seen, seenCount: -1, inline: in.Inline, inlineCount: -1, records: raws,
	}
	if !bytes.Equal(body, want.bytes()) {
		t.Fatalf("body\n got %x\nwant %x", body, want.bytes())
	}

	s, err := OpenSegment(file, vk)
	if err != nil {
		t.Fatal(err)
	}
	if s.Header.KeyID != objTestKeyID || s.WriterLevel != 1 || s.DeviceTag != in.DeviceTag || s.Seq != in.Seq ||
		s.Prev != in.Prev || s.Time != in.Time || s.Label != in.Label ||
		!slices.Equal(s.Seen, in.Seen) || !reflect.DeepEqual(s.Inline, in.Inline) {
		t.Fatalf("segment = %+v\nwant %+v", s, in)
	}
	if s.RecordCount() != len(recs) {
		t.Fatalf("%d records, want %d", s.RecordCount(), len(recs))
	}
	n := 0
	for i, rec := range s.Records() {
		if i != n || !bytes.Equal(rec.Raw, raws[i]) || rec.VersionID != sha256.Sum256(raws[i]) {
			t.Fatalf("record %d: bytes or version id differ", i)
		}
		if !reflect.DeepEqual(recTestStrip(rec), recs[i]) {
			t.Fatalf("record %d = %+v\nwant %+v", i, recTestStrip(rec), recs[i])
		}
		n++
	}
	if n != len(recs) {
		t.Fatalf("Records yielded %d records", n)
	}

	first := &Segment{DeviceTag: segTestOwn, Seq: 1, Time: 5}
	file = segTestEncode(t, first, recs[6:])
	s, err = OpenSegment(file, vk)
	if err != nil || s.Seq != 1 || s.Prev != [32]byte{} || s.Seen != nil || s.Inline != nil || s.Label != "" {
		t.Fatalf("first segment = %+v, %v", s, err)
	}
}

// TestSegmentTamperEveryByte checks that changing any bit of any byte of a
// segment, cutting it short at any length, adding a byte, or opening it
// with another vault key makes OpenSegment refuse it whole, with a typed
// error.
// Rules: F-008, F-009, F-048, F-099, F-100, F-116.
// Break it by: in segmentAD, leave out the header's hash, so that neither
// the encoder nor openSegment binds the header (a flipped key-id byte then
// still opens).
func TestSegmentTamperEveryByte(t *testing.T) {
	vk := objTestVaultKey()
	file := segTestEncode(t, segTestSegment(t), segTestRecords(t))
	for i := range file {
		for _, bit := range []byte{0x01, 0x80} {
			c := slices.Clone(file)
			c[i] ^= bit
			s, err := OpenSegment(c, vk)
			if err == nil || s != nil {
				t.Fatalf("flipping bit %#x of byte %d was accepted", bit, i)
			}
			if wire.ClassOf(err) == 0 {
				t.Fatalf("flipping byte %d gave an untyped error: %v", i, err)
			}
		}
	}
	for n := range len(file) {
		if _, err := OpenSegment(file[:n], vk); err == nil || wire.ClassOf(err) == 0 {
			t.Fatalf("segment cut to %d bytes gave %v", n, err)
		}
	}
	if _, err := OpenSegment(append(slices.Clone(file), 0), vk); err == nil {
		t.Fatal("segment with a byte added was accepted")
	}
	if _, err := OpenSegment(file, objTestOtherKey()); !errors.Is(err, wire.NotAuthentic) {
		t.Fatalf("segment under another vault key: %v, want not authentic", err)
	}
	if _, err := OpenSegment(file[:ObjectHeaderSize+seal.Overhead-1], vk); !errors.Is(err, wire.Malformed) {
		t.Fatalf("sealed block shorter than 40 bytes: %v, want malformed", err)
	}
}

// TestSegmentBodyRules checks every rule of the segment body with a body
// that breaks only that rule, and the class of each refusal, and that the
// body's edge values are accepted.
// Rules: F-010, F-101, F-102, F-103, F-104, F-107, F-108, F-110, F-111, F-113, F-115, F-116, F-119, F-127, F-184.
// Break it by: in DecodeSegmentBody, drop the check that the seen list is
// in ascending order of device tag.
func TestSegmentBodyRules(t *testing.T) {
	in := segTestInline(t)
	big := InlineChunk{Data: make([]byte, 1<<20+1)}
	big.ID, _ = ChunkIDOf(objTestVaultKey(), big.Data)
	half1 := InlineChunk{Data: bytes.Repeat([]byte{1}, 600_000)}
	half1.ID, _ = ChunkIDOf(objTestVaultKey(), half1.Data)
	half2 := InlineChunk{Data: bytes.Repeat([]byte{2}, 600_000)}
	half2.ID, _ = ChunkIDOf(objTestVaultKey(), half2.Data)
	raise := func(level uint16) []byte {
		return recTestFromMap(0x85, map[byte][]byte{0x0c: binary.BigEndian.AppendUint16(nil, level)})
	}
	cases := []struct {
		name   string
		edit   func(b *segTestBody)
		class  wire.Class
		reason error
	}{
		{"writer level 0", func(b *segTestBody) { b.level = 0 }, wire.Malformed, errSegWriterLevel},
		{"writer level above the header's minor", func(b *segTestBody) { b.level = 2 }, wire.Malformed, errSegWriterLevel},
		{"zero device tag", func(b *segTestBody) { b.tag = [16]byte{} }, wire.Malformed, errSegDeviceTag},
		{"sequence 0", func(b *segTestBody) { b.seq = 0 }, wire.Malformed, errSegSeq},
		{"sequence 1 with a previous hash", func(b *segTestBody) { b.seq = 1 }, wire.Malformed, errSegPrev},
		{"sequence 2 with no previous hash", func(b *segTestBody) { b.prev = [32]byte{} }, wire.Malformed, errSegPrev},
		{"label of 65 bytes", func(b *segTestBody) { b.label = make([]byte, 65) }, wire.TooLarge, wire.ErrOverCap},
		{"seen list out of order", func(b *segTestBody) { slices.Reverse(b.seen) }, wire.Malformed, errSegSeen},
		{"seen tag twice", func(b *segTestBody) { b.seen[1].Tag = b.seen[0].Tag }, wire.Malformed, errSegSeen},
		{"own tag in the seen list", func(b *segTestBody) { b.seen[1].Tag = segTestOwn }, wire.Malformed, errSegSeen},
		{"seen sequence 0", func(b *segTestBody) { b.seen[0].Seq = 0 }, wire.Malformed, errSegSeen},
		{"zero tag in the seen list", func(b *segTestBody) { b.seen[0].Tag = [16]byte{} }, wire.Malformed, errSegSeen},
		{"record above 1 MiB", func(b *segTestBody) { b.records = append(b.records, recTestBigRecord()) }, wire.TooLarge, wire.ErrOverCap},
		{"seen count above 1,024", func(b *segTestBody) { b.seenCount = 1025 }, wire.TooLarge, wire.ErrOverCap},
		{"seen count above the entries", func(b *segTestBody) { b.seenCount = 900 }, wire.Malformed, wire.ErrEndOfInput},
		{"inline count above 4,096", func(b *segTestBody) { b.inlineCount = 4097 }, wire.TooLarge, wire.ErrOverCap},
		{"inline chunk of 0 bytes", func(b *segTestBody) { b.inline = append(b.inline, InlineChunk{ID: ChunkID{1}}) }, wire.Malformed, errSegInline},
		{"inline chunk above 1 MiB", func(b *segTestBody) { b.inline = append(b.inline, big) }, wire.TooLarge, wire.ErrOverCap},
		{"inline chunks above 1 MiB in all", func(b *segTestBody) { b.inline = append(b.inline, half1, half2) }, wire.TooLarge, wire.ErrOverCap},
		{"inline chunk id twice", func(b *segTestBody) { b.inline = append(b.inline, in[0]) }, wire.Malformed, errSegInline},
		{"inline chunk with a wrong id", func(b *segTestBody) { b.inline = []InlineChunk{{ID: in[0].ID, Data: in[1].Data}} }, wire.Malformed, errSegInlineID},
		{"no records", func(b *segTestBody) { b.records = nil }, wire.Malformed, errSegNoRecords},
		{"record past the end", func(b *segTestBody) { r := b.records[0]; b.records[0] = r[:len(r)-1] }, wire.Malformed, wire.ErrEndOfInput},
		{"inline entry naming a chunk not in the table", func(b *segTestBody) { b.records = [][]byte{segTestPutNaming(in[1])} }, wire.Malformed, errRecInlineMissing},
		{"inline entry with a wrong length", func(b *segTestBody) {
			m := recTestPutFileFields()
			m[0x05] = recTestVarint(uint64(len(in[0].Data) - 1))
			m[0x08] = recTestHereEntry(in[0].ID, uint64(len(in[0].Data)-1))
			b.records = [][]byte{recTestFromMap(0x01, m)}
		}, wire.Malformed, errRecInlineMissing},
		{"raise-min-writer above the writer level", func(b *segTestBody) { b.records = append(b.records, raise(2)) }, wire.Malformed, errRecLevel},
		{"malformed record after a must-understand one", func(b *segTestBody) { b.records = append(b.records, []byte{0x86, 0x00}, []byte{0x03, 0x00}) }, wire.Malformed, errRecFieldMissing},
	}
	idKey := segTestIDKey(t)
	if _, err := DecodeSegmentBody(segTestHeader, segTestValidBody(t).bytes(), idKey); err != nil {
		t.Fatalf("valid body: %v", err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := segTestValidBody(t)
			c.edit(&b)
			s, err := DecodeSegmentBody(segTestHeader, b.bytes(), idKey)
			if s != nil {
				t.Fatal("got a segment with the refusal")
			}
			wantClass(t, err, c.class)
			if !errors.Is(err, c.reason) {
				t.Fatalf("error %v, want reason %v", err, c.reason)
			}
		})
	}

	accepted := map[string]func(b *segTestBody){
		"label of 64 bytes":            func(b *segTestBody) { b.label = bytes.Repeat([]byte{'x'}, 64) },
		"label that is not UTF-8":      func(b *segTestBody) { b.label = []byte{0xff, 'a', 0xc0} },
		"sequence 1 with a zero hash":  func(b *segTestBody) { b.seq, b.prev = 1, [32]byte{} },
		"inline chunk no record names": func(b *segTestBody) { b.inline = append(b.inline, in[1]) },
		"no inline chunks":             func(b *segTestBody) { b.inline, b.records = nil, [][]byte{raise(1)} },
		"record of exactly 1 MiB": func(b *segTestBody) {
			b.records = append(b.records, recTestRecordOfSize(MaxRecordSize))
		},
		"one inline chunk of 1 MiB": func(b *segTestBody) {
			c := InlineChunk{Data: make([]byte, 1<<20)}
			c.ID, _ = ChunkIDOf(objTestVaultKey(), c.Data)
			b.inline, b.records = []InlineChunk{c}, [][]byte{segTestPutNaming(c)}
		},
		"inline chunks of 1 MiB in all": func(b *segTestBody) {
			c := InlineChunk{Data: make([]byte, 1<<20-len(in[0].Data))}
			c.ID, _ = ChunkIDOf(objTestVaultKey(), c.Data)
			b.inline = append(b.inline, c)
		},
	}
	for _, name := range slices.Sorted(maps.Keys(accepted)) {
		b := segTestValidBody(t)
		accepted[name](&b)
		s, err := DecodeSegmentBody(segTestHeader, b.bytes(), idKey)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "label that is not UTF-8" && s.Label != string(b.label) {
			t.Fatalf("label = %q", s.Label)
		}
	}
}

// TestSegmentMustUnderstand checks that a segment holding an unknown
// must-understand record, or an unknown must-understand field in a known
// record, is refused whole as "unsupported" with ErrMustUnderstand, and
// that unknown optional records and fields are kept and skipped.
// Rules: F-036, F-037, F-116, F-123, F-175.
// Break it by: in DecodeSegmentBody, ignore the hold that decodeRecord
// reports.
func TestSegmentMustUnderstand(t *testing.T) {
	idKey := segTestIDKey(t)
	withField := func(tag byte) []byte {
		return recTestFromMap(0x03, map[byte][]byte{0x01: recTestNode[:], 0x09: recTestV1[:], 0x0a: recTestI64(5), tag: {9}})
	}
	for _, extra := range [][]byte{{0x86, 0x00}, {0xc0, 0x01, 0xff}, withField(0xff)} {
		b := segTestValidBody(t)
		b.records = append(b.records, extra)
		s, err := DecodeSegmentBody(segTestHeader, b.bytes(), idKey)
		if s != nil {
			t.Fatal("got a segment with the hold")
		}
		wantClass(t, err, wire.Unsupported)
		if !errors.Is(err, ErrMustUnderstand) {
			t.Fatalf("record %x: %v, want ErrMustUnderstand", extra, err)
		}
	}
	b := segTestValidBody(t)
	b.records = append(b.records, []byte{0x07, 0x01, 0xff}, withField(0x7f))
	s, err := DecodeSegmentBody(segTestHeader, b.bytes(), idKey)
	if err != nil {
		t.Fatal(err)
	}
	if s.RecordCount() != 3 {
		t.Fatalf("%d records, want 3", s.RecordCount())
	}
	for i, rec := range s.Records() {
		if !bytes.Equal(rec.Raw, b.records[i]) || rec.VersionID != sha256.Sum256(b.records[i]) {
			t.Fatalf("record %d bytes or version id differ", i)
		}
		if i == 1 && rec.Known() {
			t.Fatal("unknown kind 0x07 decoded as known")
		}
		if i == 2 && rec.Fields[len(rec.Fields)-1].Tag != 0x7f {
			t.Fatalf("unknown field not kept: %+v", rec.Fields)
		}
	}
}

// TestSegmentCapsBeforeAllocation checks that a segment file over its cap
// is too large, that the seen-list and inline counts are checked against
// their caps and the remaining bytes before any memory is set aside for
// them, and that the encoder refuses a body over 16 MiB before it builds
// it.
// Rules: F-006, F-007, F-108, F-110, F-117, F-160.
// Break it by: in DecodeSegmentBody, make the seen slice before calling
// Count (the short body with seen count 1,024 then allocates its entries).
func TestSegmentCapsBeforeAllocation(t *testing.T) {
	_, _, err := ParseSegment(make([]byte, SegmentMaxSize+1))
	wantClass(t, err, wire.TooLarge)
	idKey := segTestIDKey(t)
	short := segTestBody{level: 1, tag: segTestOwn, seq: 1, seenCount: 1024, inlineCount: -1}
	n := allocatedBy(func() { _, err = DecodeSegmentBody(segTestHeader, short.bytes(), idKey) })
	wantClass(t, err, wire.Malformed)
	if n > 16<<10 {
		t.Fatalf("a short body with seen count 1,024 allocated %d bytes", n)
	}
	short = segTestBody{level: 1, tag: segTestOwn, seq: 1, seenCount: -1, inlineCount: 4096}
	n = allocatedBy(func() { _, err = DecodeSegmentBody(segTestHeader, short.bytes(), idKey) })
	wantClass(t, err, wire.Malformed)
	if n > 16<<10 {
		t.Fatalf("a short body with inline count 4,096 allocated %d bytes", n)
	}
}

// TestEncodeSegmentRefuses checks that the encoder refuses, with
// ErrWouldBeRefused, every segment a reader would refuse, and that it draws
// nothing from the random source for one it refuses, so nothing is sealed.
// Rules: F-104, F-107, F-108, F-110, F-113, F-115, F-117, F-177, F-184.
// Break it by: in EncodeSegment, draw the salt before checking the body.
func TestEncodeSegmentRefuses(t *testing.T) {
	recs := segTestRecords(t)
	huge := Record{Kind: KindPut, NodeID: recTestNode, Name: "huge", NodeKind: NodeFile, Size: 20000, Written: 1}
	for range 20000 {
		huge.Chunks = append(huge.Chunks, ChunkRef{Location: InlineElsewhere, ChunkID: recTestChunk1, Object: recTestSeg, PlainLen: 1})
	}
	cases := map[string]func(s *Segment, recs *[]Record){
		"label of 65 bytes":         func(s *Segment, _ *[]Record) { s.Label = string(make([]byte, 65)) },
		"label that is not UTF-8":   func(s *Segment, _ *[]Record) { s.Label = "bad\xff\xfe" },
		"zero tag in the seen list": func(s *Segment, _ *[]Record) { s.Seen[0].Tag = [16]byte{} },
		"inline chunk no record names": func(s *Segment, _ *[]Record) {
			c := InlineChunk{Data: []byte("named by no record")}
			c.ID, _ = ChunkIDOf(objTestVaultKey(), c.Data)
			s.Inline = append(s.Inline, c)
		},
		"seen list out of order":     func(s *Segment, _ *[]Record) { slices.Reverse(s.Seen) },
		"own tag in the seen list":   func(s *Segment, _ *[]Record) { s.Seen[0].Tag = s.DeviceTag },
		"seen list above 1,024":      func(s *Segment, _ *[]Record) { s.Seen = make([]SeenEntry, 1025) },
		"inline table above 4,096":   func(s *Segment, _ *[]Record) { s.Inline = make([]InlineChunk, 4097) },
		"inline chunks above 1 MiB":  func(s *Segment, _ *[]Record) { s.Inline = append(s.Inline, InlineChunk{Data: make([]byte, 1<<20)}) },
		"inline chunk with a bad id": func(s *Segment, _ *[]Record) { s.Inline[0].ID[0] ^= 1 },
		"no records":                 func(_ *Segment, r *[]Record) { *r = nil },
		"sequence 1 with a hash":     func(s *Segment, _ *[]Record) { s.Seq = 1 },
		"zero device tag":            func(s *Segment, _ *[]Record) { s.DeviceTag = [16]byte{} },
		"missing inline chunk":       func(s *Segment, _ *[]Record) { s.Inline = s.Inline[:1] },
		"level above the writer":     func(_ *Segment, r *[]Record) { (*r)[6].Level = 2 },
		"unknown record kind":        func(_ *Segment, r *[]Record) { *r = append(*r, Record{Kind: 0x07}) },
		"body above 16 MiB":          func(_ *Segment, r *[]Record) { *r = slices.Repeat([]Record{huge}, 17) },
	}
	fresh, err := seal.TestOnlySource("format-segment-refused").Salt()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		s := segTestSegment(t)
		s.Seen = slices.Clone(s.Seen)
		s.Inline = slices.Clone(s.Inline)
		r := slices.Clone(recs)
		cases[name](s, &r)
		src := seal.TestOnlySource("format-segment-refused")
		file, err := EncodeSegment(src, objTestVaultKey(), objTestKeyID, s, r)
		if !errors.Is(err, ErrWouldBeRefused) || file != nil {
			t.Fatalf("%s: EncodeSegment = %d bytes, %v; want ErrWouldBeRefused", name, len(file), err)
		}
		if next, _ := src.Salt(); next != fresh {
			t.Fatalf("%s: the refused encode drew from the random source", name)
		}
	}
	if _, err := EncodeSegment(seal.TestOnlySource("x"), objTestVaultKey(), [16]byte{}, segTestSegment(t), recs); !errors.Is(err, ErrWouldBeRefused) {
		t.Fatalf("zero key id: %v", err)
	}
}

// TestSegmentInlineData checks that an inline chunk-list entry resolves in
// a decoded segment only when its chunk id and plain length match an entry
// of the segment's inline table, and that any other entry is refused as a
// malformed chunk (ErrChunkIDMismatch), not as a malformed segment.
// Rules: F-095, F-110, F-126, F-176.
// Break it by: in Segment.InlineData, match the chunk id alone and ignore
// the plain length.
func TestSegmentInlineData(t *testing.T) {
	s, err := OpenSegment(segTestEncode(t, segTestSegment(t), segTestRecords(t)), objTestVaultKey())
	if err != nil {
		t.Fatal(err)
	}
	in := segTestInline(t)
	for _, loc := range []ChunkLocation{InlineHere, InlineElsewhere} {
		got, err := s.InlineData(ChunkRef{Location: loc, ChunkID: in[1].ID, Object: recTestSeg, PlainLen: uint32(len(in[1].Data))})
		if err != nil || !bytes.Equal(got, in[1].Data) {
			t.Fatalf("location %d: %q, %v", loc, got, err)
		}
	}
	refused := []ChunkRef{
		{Location: InlineElsewhere, ChunkID: in[1].ID, PlainLen: uint32(len(in[1].Data)) + 1},
		{Location: InlineElsewhere, ChunkID: recTestChunk1, PlainLen: uint32(len(in[1].Data))},
		{Location: InPack, ChunkID: in[1].ID, PlainLen: uint32(len(in[1].Data))},
	}
	for _, c := range refused {
		got, err := s.InlineData(c)
		if got != nil || !errors.Is(err, ErrChunkIDMismatch) {
			t.Fatalf("%+v: %q, %v; want ErrChunkIDMismatch", c, got, err)
		}
		wantClass(t, err, wire.Malformed)
	}
}

// segTestSealBody seals body as a segment under the test key, as F-099 and
// F-048 state, with the header segTestHeader and a fixed salt, so a test
// can open a body the encoder refuses to write, such as one that holds an
// unknown must-understand record.
func segTestSealBody(t testing.TB, body []byte) []byte {
	t.Helper()
	h := segTestHeader
	h.Salt = [16]byte{0x5a, 0x17}
	header := appendObjectHeader(nil, segmentMagic, h)
	lk, err := seal.FileKey(objTestVaultKey(), h.Salt[:], seal.PurposeLog)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Wipe()
	sealed, err := seal.Seal(seal.TestOnlySource("format-segment-sealed-body"), &lk, body, segmentAD(header))
	if err != nil {
		t.Fatal(err)
	}
	return append(header, sealed...)
}

// TestOpenSegmentChain checks the reader that gives the acceptance filter
// the chain fields of a newer-format segment (design M2 5.5.1). A segment
// whose only refusal is an unknown must-understand record or field comes
// back held: its header and its body fields from the writer level to the
// seen list, exactly as written, with no inline table and no records. A
// segment that opens normally comes back as OpenSegment gives it, not
// held. Every other refusal is OpenSegment's, with no segment: a chain
// field, record or inline chunk that breaks its rule beside the
// must-understand item (F-116), any changed bit, any cut, and another
// vault key.
// Rules: F-008, F-036, F-102, F-103, F-104, F-108, F-111, F-116.
// Break it by: in OpenSegmentChain, drop the held segment's seen list (set
// its Seen to nil before returning it).
func TestOpenSegmentChain(t *testing.T) {
	vk := objTestVaultKey()
	file := segTestEncode(t, segTestSegment(t), segTestRecords(t))
	want, err := OpenSegment(file, vk)
	if err != nil {
		t.Fatal(err)
	}
	got, held, err := OpenSegmentChain(file, vk)
	if err != nil || held || !reflect.DeepEqual(got, want) {
		t.Fatalf("a segment that opens: %+v, held %v, %v; want OpenSegment's segment, not held", got, held, err)
	}

	withField := func(tag byte) []byte {
		return recTestFromMap(0x03, map[byte][]byte{0x01: recTestNode[:], 0x09: recTestV1[:], 0x0a: recTestI64(5), tag: {9}})
	}
	holds := map[string][]byte{
		"intent record":                       {0x86, 0x00},
		"unknown must-understand kind":        {0xc0, 0x01, 0xff},
		"unknown must-understand field 0xff":  withField(0xff),
		"unknown must-understand field 0x9a":  withField(0x9a),
		"intent record before a known record": nil, // built below
	}
	firstOfTag := func(b *segTestBody) { b.seq, b.prev, b.seen, b.label = 1, [32]byte{}, nil, nil }
	for _, name := range slices.Sorted(maps.Keys(holds)) {
		for _, first := range []bool{false, true} {
			b := segTestValidBody(t)
			if first {
				firstOfTag(&b)
			}
			if extra := holds[name]; extra != nil {
				b.records = append(b.records, extra)
			} else {
				b.records = append([][]byte{{0x86, 0x00}}, b.records...)
			}
			file := segTestSealBody(t, b.bytes())
			if _, err := OpenSegment(file, vk); !errors.Is(err, ErrMustUnderstand) {
				t.Fatalf("%s: OpenSegment = %v, want ErrMustUnderstand", name, err)
			}
			s, held, err := OpenSegmentChain(file, vk)
			if err != nil || !held || s == nil {
				t.Fatalf("%s: OpenSegmentChain = %+v, held %v, %v; want a held segment", name, s, held, err)
			}
			h, _, err := ParseSegment(file)
			if err != nil {
				t.Fatal(err)
			}
			if s.Header != h || s.WriterLevel != b.level || s.DeviceTag != b.tag || s.Seq != b.seq || s.Prev != b.prev ||
				s.Time != b.time || s.Label != string(b.label) || !slices.Equal(s.Seen, b.seen) {
				t.Fatalf("%s: held segment %+v does not carry the body's chain fields", name, s)
			}
			if s.Inline != nil || s.RecordCount() != 0 {
				t.Fatalf("%s: held segment has %d inline chunks and %d records, want none", name, len(s.Inline), s.RecordCount())
			}
			for i := range s.Records() {
				t.Fatalf("%s: a held segment yields record %d", name, i)
			}
		}
	}

	hold := []byte{0x86, 0x00}
	refusals := map[string]func(b *segTestBody){
		"malformed record after the hold":   func(b *segTestBody) { b.records = append(b.records, hold, []byte{0x03, 0x00}) },
		"malformed record before the hold":  func(b *segTestBody) { b.records = append([][]byte{{0x03, 0x00}}, append(b.records, hold)...) },
		"record above 1 MiB after the hold": func(b *segTestBody) { b.records = append(b.records, hold, recTestBigRecord()) },
		"inline chunk with a wrong id":      func(b *segTestBody) { b.inline[0].ID[0] ^= 1; b.records = append(b.records, hold) },
		"writer level 0":                    func(b *segTestBody) { b.level = 0; b.records = append(b.records, hold) },
		"zero device tag":                   func(b *segTestBody) { b.tag = [16]byte{}; b.records = append(b.records, hold) },
		"sequence 0":                        func(b *segTestBody) { b.seq = 0; b.records = append(b.records, hold) },
		"sequence 1 with a previous hash":   func(b *segTestBody) { b.seq = 1; b.records = append(b.records, hold) },
		"sequence 2 with no previous hash":  func(b *segTestBody) { b.prev = [32]byte{}; b.records = append(b.records, hold) },
		"seen list out of order":            func(b *segTestBody) { slices.Reverse(b.seen); b.records = append(b.records, hold) },
		"own tag in the seen list":          func(b *segTestBody) { b.seen[1].Tag = b.tag; b.records = append(b.records, hold) },
		"seen count above the entries":      func(b *segTestBody) { b.seenCount = 900; b.records = append(b.records, hold) },
		"label of 65 bytes":                 func(b *segTestBody) { b.label = make([]byte, 65); b.records = append(b.records, hold) },
		"raise-min-writer above the writer": func(b *segTestBody) {
			b.records = append(b.records, hold, recTestFromMap(0x85, map[byte][]byte{0x0c: {0, 2}}))
		},
		"inline entry naming no table chunk": func(b *segTestBody) { b.inline = nil; b.records = append(b.records, hold) },
	}
	for _, name := range slices.Sorted(maps.Keys(refusals)) {
		b := segTestValidBody(t)
		refusals[name](&b)
		file := segTestSealBody(t, b.bytes())
		_, wantErr := OpenSegment(file, vk)
		if wantErr == nil || errors.Is(wantErr, ErrMustUnderstand) {
			t.Fatalf("%s: OpenSegment = %v; the case must be refused for another reason", name, wantErr)
		}
		s, held, err := OpenSegmentChain(file, vk)
		if s != nil || held || err == nil || err.Error() != wantErr.Error() || wire.ClassOf(err) != wire.ClassOf(wantErr) {
			t.Fatalf("%s: OpenSegmentChain = %+v, held %v, %v; want OpenSegment's refusal %v", name, s, held, err, wantErr)
		}
	}

	b := segTestValidBody(t)
	b.records = append(b.records, hold)
	heldFile := segTestSealBody(t, b.bytes())
	for i := range heldFile {
		for _, bit := range []byte{0x01, 0x80} {
			c := slices.Clone(heldFile)
			c[i] ^= bit
			_, wantErr := OpenSegment(c, vk)
			if s, held, err := OpenSegmentChain(c, vk); s != nil || held || wire.ClassOf(err) == 0 || wantErr == nil || err.Error() != wantErr.Error() {
				t.Fatalf("flipping bit %#x of byte %d of a held segment: %+v, held %v, %v; want OpenSegment's refusal %v", bit, i, s, held, err, wantErr)
			}
		}
	}
	for n := range len(heldFile) {
		_, wantErr := OpenSegment(heldFile[:n], vk)
		if s, held, err := OpenSegmentChain(heldFile[:n], vk); s != nil || held || wire.ClassOf(err) == 0 || wantErr == nil || err.Error() != wantErr.Error() {
			t.Fatalf("held segment cut to %d bytes: %+v, held %v, %v; want OpenSegment's refusal %v", n, s, held, err, wantErr)
		}
	}
	if s, held, err := OpenSegmentChain(heldFile, objTestOtherKey()); s != nil || held || !errors.Is(err, wire.NotAuthentic) {
		t.Fatalf("held segment under another vault key: %+v, held %v, %v; want not authentic", s, held, err)
	}
}

// TestEncodeSegmentWithIntent checks the test-only writer of a segment that
// a reader holds, which the engine's tests of a held segment use instead of
// sealing segment bytes themselves (F-036; design M2 5.5.1 and 2.2; finding
// held-fixture-seals-segment-in-engine-tests of the review of M2's slice 4,
// part B1). From the same random stream as EncodeSegment it
// writes EncodeSegment's header, salt included, and a sealed block that
// opens, with the specification's label, to EncodeSegment's body with an
// intent record, kind 0x86 with no field, after the records (F-048, F-099,
// F-115). A reader holds the segment: OpenSegment refuses it as
// "unsupported" with ErrMustUnderstand (F-123), and OpenSegmentChain gives
// it back held, with the body fields from the writer level to the seen list
// as written, no inline table and no records. It refuses with
// ErrWouldBeRefused, drawing nothing from the random source, a segment that
// EncodeSegment refuses, and one whose body is one byte below its cap,
// which EncodeSegment writes, since the intent record would take that body
// past the cap (F-117, F-177).
// Rules: F-036, F-048, F-099, F-115, F-117, F-123, F-177.
// Break it by: in encodeSegment, leave out the intent record (append
// nothing to the body when intent is set).
func TestEncodeSegmentWithIntent(t *testing.T) {
	vk := objTestVaultKey()
	in := segTestSegment(t)
	recs := segTestRecords(t)
	plain, err := EncodeSegment(seal.TestOnlySource("format-segment-intent"), vk, objTestKeyID, in, recs)
	if err != nil {
		t.Fatal(err)
	}
	file, err := TestOnlyEncodeSegmentWithIntent(seal.TestOnlySource("format-segment-intent"), vk, objTestKeyID, in, recs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file[:ObjectHeaderSize], plain[:ObjectHeaderSize]) {
		t.Fatalf("header %x, want EncodeSegment's %x from the same stream", file[:ObjectHeaderSize], plain[:ObjectHeaderSize])
	}
	// body opens the sealed block of a segment file with the labels written
	// out in the test (F-048).
	body := func(file []byte) []byte {
		t.Helper()
		lk, err := seal.FileKey(vk, file[26:42], seal.PurposeLog)
		if err != nil {
			t.Fatal(err)
		}
		defer lk.Wipe()
		hh := sha256.Sum256(file[:42])
		b, err := seal.Open(&lk, file[42:], append([]byte("cc0/ad/segment"), hh[:]...))
		if err != nil {
			t.Fatalf("the sealed block does not open with the specification's label: %v", err)
		}
		return b
	}
	if got, want := body(file), append(body(plain), 0x86, 0x00); !bytes.Equal(got, want) {
		t.Fatalf("body\n got %x\nwant EncodeSegment's body and an intent record after the records\n     %x", got, want)
	}

	_, err = OpenSegment(file, vk)
	wantClass(t, err, wire.Unsupported)
	if !errors.Is(err, ErrMustUnderstand) {
		t.Fatalf("OpenSegment = %v, want ErrMustUnderstand", err)
	}
	s, held, err := OpenSegmentChain(file, vk)
	if err != nil || !held || s == nil {
		t.Fatalf("OpenSegmentChain = %+v, held %v, %v; want a held segment", s, held, err)
	}
	h, _, err := ParseSegment(file)
	if err != nil {
		t.Fatal(err)
	}
	if s.Header != h || s.WriterLevel != BuildLevel || s.DeviceTag != in.DeviceTag || s.Seq != in.Seq || s.Prev != in.Prev ||
		s.Time != in.Time || s.Label != in.Label || !slices.Equal(s.Seen, in.Seen) {
		t.Fatalf("held segment %+v does not carry the body fields written, %+v", s, in)
	}
	if s.Inline != nil || s.RecordCount() != 0 {
		t.Fatalf("held segment has %d inline chunks and %d records, want none", len(s.Inline), s.RecordCount())
	}

	// refuse fails t unless the writer refuses s with recs, drawing nothing.
	fresh, err := seal.TestOnlySource("format-segment-intent-refused").Salt()
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(name string, s *Segment, recs []Record) {
		t.Helper()
		src := seal.TestOnlySource("format-segment-intent-refused")
		b, err := TestOnlyEncodeSegmentWithIntent(src, vk, objTestKeyID, s, recs)
		if !errors.Is(err, ErrWouldBeRefused) || b != nil {
			t.Fatalf("%s: %d bytes, %v; want ErrWouldBeRefused", name, len(b), err)
		}
		if next, _ := src.Salt(); next != fresh {
			t.Fatalf("%s: the refused encode drew from the random source", name)
		}
	}
	refuse("no records", segTestSegment(t), nil)
	long := segTestSegment(t)
	long.Label = string(make([]byte, 65))
	refuse("label of 65 bytes", long, recs)
	refuse("an unknown record kind", segTestSegment(t), append(slices.Clone(recs), Record{Kind: 0x07}))

	// A body one byte below its cap: puts of many chunks, then entries of
	// the seen list, 24 bytes each, and the label make it up exactly.
	put := func(m int) Record {
		r := Record{Kind: KindPut, NodeID: recTestNode, Name: "big", NodeKind: NodeFile, Size: uint64(m), Written: 1}
		r.Chunks = slices.Repeat([]ChunkRef{{Location: InlineElsewhere, ChunkID: recTestChunk1, Object: recTestSeg, PlainLen: 1}}, m)
		return r
	}
	size := func(r Record) int {
		t.Helper()
		b, err := EncodeRecord(&r)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	// Past 16 KiB of chunks, each length prefix holds the same number of
	// bytes, so each chunk adds the same.
	perChunk := (size(put(2000)) - size(put(1000))) / 1000
	big := put((MaxRecordSize / 2) / perChunk)
	target := segMaxBody - 1
	n := (target - segFixedSize - 40_000) / size(big)
	near := slices.Repeat([]Record{big}, n)
	rest := target - segFixedSize - n*size(big)
	mid := put((rest - 20_000) / perChunk)
	near = append(near, mid)
	rest -= size(mid)
	if rest < 0 || rest > 1024*segSeenSize+segMaxLabel {
		t.Fatalf("the test's filler leaves %d bytes for the seen list and the label", rest)
	}
	edge := &Segment{DeviceTag: segTestOwn, Seq: 1, Time: 1, Label: string(make([]byte, rest%segSeenSize))}
	for i := range rest / segSeenSize {
		edge.Seen = append(edge.Seen, SeenEntry{Tag: [16]byte{0x01, byte(i >> 8), byte(i)}, Seq: 1})
	}
	f, err := EncodeSegment(seal.TestOnlySource("format-segment-intent-edge"), vk, objTestKeyID, edge, near)
	if err != nil {
		t.Fatalf("EncodeSegment of a body one byte below its cap: %v", err)
	}
	if got := len(f) - ObjectHeaderSize - seal.Overhead; got != target {
		t.Fatalf("the test's segment has a body of %d bytes, want %d", got, target)
	}
	refuse("a body one byte below its cap", edge, near)
}
