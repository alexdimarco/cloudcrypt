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
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Values the record tests use.
var (
	recTestNode   = NodeID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	recTestNode2  = NodeID{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30}
	recTestV1     = VersionID{0x01, 0xaa}
	recTestV2     = VersionID{0x02, 0xbb}
	recTestChunk1 = ChunkID{0xc1}
	recTestChunk2 = ChunkID{0xc2}
	recTestChunk3 = ChunkID{0xc3}
	recTestPack   = wire.ObjectID{0xd1}
	recTestSeg    = wire.ObjectID{0xe1}
)

// recTestEncode frames a record from the specification's text, not from
// the encoder: a kind byte, a varint body length, and the fields in the
// order given, each a tag byte, a varint value length and the value.
func recTestEncode(kind byte, fields ...recTestField) []byte {
	var body []byte
	for _, f := range fields {
		body = append(body, f.tag)
		body = binary.AppendUvarint(body, uint64(len(f.value)))
		body = append(body, f.value...)
	}
	out := append([]byte{kind}, binary.AppendUvarint(nil, uint64(len(body)))...)
	return append(out, body...)
}

// recTestField is one field of a hand-built record.
type recTestField struct {
	tag   byte
	value []byte
}

// recTestFromMap frames a record whose fields are m's entries in ascending
// tag order.
func recTestFromMap(kind byte, m map[byte][]byte) []byte {
	var fields []recTestField
	for _, tag := range slices.Sorted(maps.Keys(m)) {
		fields = append(fields, recTestField{tag, m[tag]})
	}
	return recTestEncode(kind, fields...)
}

// recTestI64 is a big-endian i64 value.
func recTestI64(v int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(v)) }

// recTestVarint is a minimal varint.
func recTestVarint(v uint64) []byte { return binary.AppendUvarint(nil, v) }

// recTestPackEntry is a chunk-list entry of location 0x01.
func recTestPackEntry(id ChunkID, pack wire.ObjectID, off, sealed, plain uint64) []byte {
	b := append([]byte{0x01}, id[:]...)
	b = append(b, pack[:]...)
	b = append(b, recTestVarint(off)...)
	b = append(b, recTestVarint(sealed)...)
	return append(b, recTestVarint(plain)...)
}

// recTestHereEntry is a chunk-list entry of location 0x02.
func recTestHereEntry(id ChunkID, plain uint64) []byte {
	return append(append([]byte{0x02}, id[:]...), recTestVarint(plain)...)
}

// recTestOtherEntry is a chunk-list entry of location 0x03.
func recTestOtherEntry(id ChunkID, seg wire.ObjectID, plain uint64) []byte {
	b := append([]byte{0x03}, id[:]...)
	b = append(b, seg[:]...)
	return append(b, recTestVarint(plain)...)
}

// recTestPutFileFields returns the fields of a valid file put whose chunk
// list has one entry in each of the three locations.
func recTestPutFileFields() map[byte][]byte {
	chunks := recTestPackEntry(recTestChunk1, recTestPack, 42, 45, 5)
	chunks = append(chunks, recTestHereEntry(recTestChunk2, 1000)...)
	chunks = append(chunks, recTestOtherEntry(recTestChunk3, recTestSeg, 7)...)
	return map[byte][]byte{
		0x01: recTestNode[:],
		0x02: make([]byte, 16),
		0x03: []byte("report.txt"),
		0x04: {0x01},
		0x05: recTestVarint(1012),
		0x06: recTestI64(1_700_000_000_123_456_789),
		0x07: {0x01},
		0x08: chunks,
		0x09: append(slices.Clone(recTestV1[:]), recTestV2[:]...),
		0x0a: recTestI64(1_800_000_000_000_000_000),
	}
}

// recTestRecords returns one record of every defined kind, as an encoder's
// input.
func recTestRecords() []Record {
	return []Record{
		{
			Kind: KindPut, NodeID: recTestNode, Name: "report.txt", NodeKind: NodeFile,
			Size: 1012, Modified: 1_700_000_000_123_456_789, Executable: true,
			Chunks: []ChunkRef{
				{Location: InPack, ChunkID: recTestChunk1, Object: recTestPack, Offset: 42, SealedLen: 45, PlainLen: 5},
				{Location: InlineHere, ChunkID: recTestChunk2, PlainLen: 1000},
				{Location: InlineElsewhere, ChunkID: recTestChunk3, Object: recTestSeg, PlainLen: 7},
			},
			Base:    []VersionID{recTestV1, recTestV2},
			Written: 1_800_000_000_000_000_000,
		},
		{Kind: KindPut, NodeID: recTestNode2, Name: "empty", NodeKind: NodeFile, Modified: -1, Written: 2},
		{Kind: KindPut, NodeID: recTestNode2, ParentID: recTestNode, Name: "docs", NodeKind: NodeFolder, Modified: -5, Written: 3},
		{Kind: KindMove, NodeID: recTestNode, ParentID: recTestNode2, Name: "renamed.txt", Base: []VersionID{recTestV1}, Written: 4},
		{Kind: KindDelete, NodeID: recTestNode, Base: []VersionID{recTestV1, recTestV2}, Written: 5},
		{Kind: KindDiscard, NodeID: recTestNode, Target: recTestV2, Written: 6},
		{Kind: KindRaiseMinWriter, Level: 1},
	}
}

// recTestStrip clears the fields the decoder fills from the bytes.
func recTestStrip(r Record) Record {
	r.Raw, r.VersionID, r.Fields = nil, VersionID{}, nil
	return r
}

// TestRecordRoundTrip checks that every defined kind encodes and decodes
// back to the same record, that the encoder's bytes for a file put equal
// the bytes framed from the specification's tables, with chunk-list
// entries in all three locations, and that the version id is the SHA-256
// of the record's bytes.
// Rules: F-005, F-118, F-120, F-121, F-125, F-126, F-127, F-128, F-129, F-135, F-136, F-172.
// Break it by: in EncodeRecord, write the written-time field before the
// base field.
func TestRecordRoundTrip(t *testing.T) {
	for i, in := range recTestRecords() {
		raw, err := EncodeRecord(&in)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		got, err := DecodeRecord(raw)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if !got.Known() || !bytes.Equal(got.Raw, raw) || got.VersionID != sha256.Sum256(raw) {
			t.Fatalf("record %d: known %v, raw or version id wrong", i, got.Known())
		}
		if !reflect.DeepEqual(recTestStrip(got), in) {
			t.Fatalf("record %d round trip:\n got %+v\nwant %+v", i, recTestStrip(got), in)
		}
		if len(got.Fields) == 0 || got.Fields[0].Tag == 0 {
			t.Fatalf("record %d: fields not listed: %+v", i, got.Fields)
		}
	}
	file := recTestRecords()[0]
	raw, err := EncodeRecord(&file)
	if err != nil {
		t.Fatal(err)
	}
	if want := recTestFromMap(0x01, recTestPutFileFields()); !bytes.Equal(raw, want) {
		t.Fatalf("file put bytes\n got %x\nwant %x", raw, want)
	}
}

// TestRecordVersionIDExactBytes checks that the version id hashes the
// record's exact bytes from its kind byte through its body: two kinds with
// equal bodies have different ids, and an unknown optional field stays in
// the record's bytes and changes its id.
// Rules: F-037, F-129, F-175.
// Break it by: in decodeRecord, hash only the body (it.Body) instead of
// it.Raw.
func TestRecordVersionIDExactBytes(t *testing.T) {
	a, err := DecodeRecord([]byte{0x07, 0x02, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecodeRecord([]byte{0x09, 0x02, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	if a.VersionID == b.VersionID {
		t.Fatal("two kinds with equal bodies have one version id")
	}
	if a.VersionID != sha256.Sum256([]byte{0x07, 0x02, 0xaa, 0xbb}) {
		t.Fatal("version id is not the SHA-256 of the record's bytes")
	}
	del := map[byte][]byte{0x01: recTestNode[:], 0x09: recTestV1[:], 0x0a: recTestI64(5)}
	plain := recTestFromMap(0x03, del)
	del[0x7f] = []byte("signature to come")
	extra := recTestFromMap(0x03, del)
	p, err := DecodeRecord(plain)
	if err != nil {
		t.Fatal(err)
	}
	x, err := DecodeRecord(extra)
	if err != nil {
		t.Fatal(err)
	}
	if p.VersionID == x.VersionID || x.VersionID != sha256.Sum256(extra) {
		t.Fatal("an unknown optional field is not covered by the version id")
	}
	if last := x.Fields[len(x.Fields)-1]; last.Tag != 0x7f || string(last.Value) != "signature to come" {
		t.Fatalf("unknown field not listed: %+v", x.Fields)
	}
	if !reflect.DeepEqual(recTestStrip(p), recTestStrip(x)) {
		t.Fatal("an unknown optional field changed the decoded record")
	}
}

// TestRecordFieldRules checks every rule of the field table with a record
// that breaks only that rule, and the class each refusal has.
// Values exactly at a cap are accepted. The oversized record is made of
// fields that are each under the cap, so only the record cap refuses it.
// Rules: F-118, F-119, F-120, F-121, F-122, F-125, F-126, F-127, F-131, F-134, F-135, F-136, F-172, F-173.
// Break it by: in DecodeRecord, raise the record cap from MaxRecordSize to
// 16 MiB.
func TestRecordFieldRules(t *testing.T) {
	put := func(edit func(m map[byte][]byte)) []byte {
		m := recTestPutFileFields()
		edit(m)
		return recTestFromMap(0x01, m)
	}
	fields := recTestPutFileFields()
	folder := map[byte][]byte{0x01: recTestNode[:], 0x02: make([]byte, 16), 0x03: []byte("d"), 0x04: {0x02}, 0x06: recTestI64(0), 0x0a: recTestI64(0)}
	baseOf := func(ids ...VersionID) []byte {
		var b []byte
		for _, id := range ids {
			b = append(b, id[:]...)
		}
		return b
	}
	withChunks := func(entries ...[]byte) []byte {
		return put(func(m map[byte][]byte) {
			var sum uint64
			var list []byte
			for _, e := range entries {
				list = append(list, e...)
			}
			if _, s, err := decodeChunkList(list, 0, nil); err == nil {
				sum = s
			}
			m[0x05] = recTestVarint(sum)
			m[0x08] = list
		})
	}
	cases := []struct {
		name   string
		raw    []byte
		class  wire.Class
		reason error
	}{
		{"put with the must-understand bit", recTestFromMap(0x81, fields), wire.Malformed, errRecKindBit},
		{"raise-min-writer without it", recTestFromMap(0x05, map[byte][]byte{0x0c: {0, 1}}), wire.Malformed, errRecKindBit},
		{"kind byte 0x00", recTestFromMap(0x00, fields), wire.Malformed, wire.ErrInvalidType},
		{"kind byte 0x80", recTestFromMap(0x80, fields), wire.Malformed, wire.ErrInvalidType},
		{"fields out of order", recTestEncode(0x03, recTestField{0x09, recTestV1[:]}, recTestField{0x01, recTestNode[:]}, recTestField{0x0a, recTestI64(1)}), wire.Malformed, errRecFieldOrder},
		{"field twice", recTestEncode(0x03, recTestField{0x01, recTestNode[:]}, recTestField{0x01, recTestNode[:]}, recTestField{0x09, recTestV1[:]}, recTestField{0x0a, recTestI64(1)}), wire.Malformed, errRecFieldOrder},
		{"field tag 0x00", recTestEncode(0x03, recTestField{0x00, nil}), wire.Malformed, wire.ErrInvalidType},
		{"known field with the must-understand bit", put(func(m map[byte][]byte) { m[0x83] = m[0x03]; delete(m, 0x03) }), wire.Malformed, errRecFieldBit},
		{"required field missing", put(func(m map[byte][]byte) { delete(m, 0x0a) }), wire.Malformed, errRecFieldMissing},
		{"node kind missing", put(func(m map[byte][]byte) { delete(m, 0x04) }), wire.Malformed, errRecFieldMissing},
		{"empty known record", []byte{0x03, 0x00}, wire.Malformed, errRecFieldMissing},
		{"forbidden field", put(func(m map[byte][]byte) { m[0x0b] = recTestV1[:] }), wire.Malformed, errRecFieldForbidden},
		{"folder with a size", recTestFromMap(0x01, func() map[byte][]byte { m := maps.Clone(folder); m[0x05] = []byte{0}; return m }()), wire.Malformed, errRecFieldForbidden},
		{"folder with a chunk list", recTestFromMap(0x01, func() map[byte][]byte { m := maps.Clone(folder); m[0x08] = nil; return m }()), wire.Malformed, errRecFieldForbidden},
		{"raise-min-writer with a node id", recTestFromMap(0x85, map[byte][]byte{0x01: recTestNode[:], 0x0c: {0, 1}}), wire.Malformed, errRecFieldForbidden},
		{"node id of 15 bytes", put(func(m map[byte][]byte) { m[0x01] = recTestNode[:15] }), wire.Malformed, errRecFieldLength},
		{"node id is the root id", put(func(m map[byte][]byte) { m[0x01] = make([]byte, 16) }), wire.Malformed, errRecRootNode},
		{"discard of the root id", recTestFromMap(0x04, map[byte][]byte{0x01: make([]byte, 16), 0x0a: recTestI64(0), 0x0b: recTestV1[:]}), wire.Malformed, errRecRootNode},
		{"parent id of 17 bytes", put(func(m map[byte][]byte) { m[0x02] = make([]byte, 17) }), wire.Malformed, errRecFieldLength},
		{"empty name", put(func(m map[byte][]byte) { m[0x03] = nil }), wire.Malformed, errRecName},
		{"name above 1,024 bytes", put(func(m map[byte][]byte) { m[0x03] = bytes.Repeat([]byte{'a'}, 1025) }), wire.TooLarge, wire.ErrOverCap},
		{"name with a slash", put(func(m map[byte][]byte) { m[0x03] = []byte("a/b") }), wire.Malformed, errRecName},
		{"name with a NUL", put(func(m map[byte][]byte) { m[0x03] = []byte("a\x00b") }), wire.Malformed, errRecName},
		{"name ..", put(func(m map[byte][]byte) { m[0x03] = []byte("..") }), wire.Malformed, errRecName},
		{"node kind 3", put(func(m map[byte][]byte) { m[0x04] = []byte{3} }), wire.Malformed, errRecFieldValue},
		{"node kind of 2 bytes", put(func(m map[byte][]byte) { m[0x04] = []byte{1, 1} }), wire.Malformed, errRecFieldLength},
		{"size not minimal", put(func(m map[byte][]byte) { m[0x05] = []byte{0xf4, 0x87, 0x00} }), wire.Malformed, wire.ErrNonMinimal},
		{"size with a byte after it", put(func(m map[byte][]byte) { m[0x05] = append(recTestVarint(1012), 0) }), wire.Malformed, wire.ErrTrailing},
		{"empty size", put(func(m map[byte][]byte) { m[0x05] = nil }), wire.Malformed, wire.ErrEndOfInput},
		{"size not the sum of the chunks", put(func(m map[byte][]byte) { m[0x05] = recTestVarint(1013) }), wire.Malformed, errRecSize},
		{"modified time of 7 bytes", put(func(m map[byte][]byte) { m[0x06] = make([]byte, 7) }), wire.Malformed, errRecFieldLength},
		{"executable 2", put(func(m map[byte][]byte) { m[0x07] = []byte{2} }), wire.Malformed, errRecFieldValue},
		{"base of 31 bytes", put(func(m map[byte][]byte) { m[0x09] = make([]byte, 31) }), wire.Malformed, errRecFieldLength},
		{"empty base", put(func(m map[byte][]byte) { m[0x09] = nil }), wire.Malformed, errRecFieldLength},
		{"base descending", put(func(m map[byte][]byte) { m[0x09] = baseOf(recTestV2, recTestV1) }), wire.Malformed, errRecBase},
		{"base id twice", put(func(m map[byte][]byte) { m[0x09] = baseOf(recTestV1, recTestV1) }), wire.Malformed, errRecBase},
		{"base of 257 ids", put(func(m map[byte][]byte) { m[0x09] = make([]byte, 32*257) }), wire.TooLarge, wire.ErrOverCap},
		{"move with two base ids", recTestFromMap(0x02, map[byte][]byte{0x01: recTestNode[:], 0x02: make([]byte, 16), 0x03: []byte("m"), 0x09: baseOf(recTestV1, recTestV2), 0x0a: recTestI64(0)}), wire.Malformed, errRecFieldLength},
		{"target of 31 bytes", recTestFromMap(0x04, map[byte][]byte{0x01: recTestNode[:], 0x0a: recTestI64(0), 0x0b: recTestV1[:31]}), wire.Malformed, errRecFieldLength},
		{"level 0", recTestFromMap(0x85, map[byte][]byte{0x0c: {0, 0}}), wire.Malformed, errRecFieldValue},
		{"level of 1 byte", recTestFromMap(0x85, map[byte][]byte{0x0c: {1}}), wire.Malformed, errRecFieldLength},
		{"chunk location 0x04", withChunks(append([]byte{0x04}, recTestHereEntry(recTestChunk1, 5)[1:]...)), wire.Malformed, errRecChunkLocation},
		{"chunk of plain length 0", withChunks(recTestOtherEntry(recTestChunk1, recTestSeg, 0)), wire.Malformed, errRecChunkPlain},
		{"chunk above 16 MiB", withChunks(recTestHereEntry(recTestChunk1, MaxChunkSize+1)), wire.TooLarge, wire.ErrOverCap},
		{"pack offset below 42", withChunks(recTestPackEntry(recTestChunk1, recTestPack, 41, 45, 5)), wire.Malformed, errRecChunkPack},
		{"sealed length not plain + 40", withChunks(recTestPackEntry(recTestChunk1, recTestPack, 42, 44, 5)), wire.Malformed, errRecChunkPack},
		{"frame past the largest pack", withChunks(recTestPackEntry(recTestChunk1, recTestPack, 33_554_336-44, 45, 5)), wire.Malformed, errRecChunkPack},
		{"cut-short chunk entry", withChunks(recTestHereEntry(recTestChunk1, 5)[:20]), wire.Malformed, wire.ErrEndOfInput},
		{"chunk plain length not minimal", withChunks(append(recTestHereEntry(recTestChunk1, 5)[:33], 0x85, 0x00)), wire.Malformed, wire.ErrNonMinimal},
		{"record above 1 MiB", recTestBigRecord(), wire.TooLarge, wire.ErrOverCap},
		{"inline chunk above 1 MiB", withChunks(recTestOtherEntry(recTestChunk1, recTestSeg, MaxInlineSize+1)), wire.TooLarge, wire.ErrOverCap},
		{"byte after the record", append(recTestFromMap(0x01, fields), 0x07), wire.Malformed, wire.ErrTrailing},
		{"body past the end", recTestFromMap(0x01, fields)[:40], wire.Malformed, wire.ErrEndOfInput},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec, err := DecodeRecord(c.raw)
			if err == nil || rec.Raw != nil {
				t.Fatalf("accepted: %+v", rec)
			}
			wantClass(t, err, c.class)
			if !errors.Is(err, c.reason) {
				t.Fatalf("error %v, want reason %v", err, c.reason)
			}
		})
	}
	edge := withChunks(recTestPackEntry(recTestChunk1, recTestPack, 33_554_336-45, 45, 5))
	if _, err := DecodeRecord(edge); err != nil {
		t.Fatalf("frame ending at the largest offset: %v", err)
	}
	if _, err := DecodeRecord(put(func(m map[byte][]byte) { m[0x03] = bytes.Repeat([]byte{'a'}, 1024) })); err != nil {
		t.Fatalf("name of 1,024 bytes: %v", err)
	}
	ids := make([]VersionID, 256)
	for i := range ids {
		ids[i][0], ids[i][1] = 1, byte(i)
	}
	atCap := map[string][]byte{
		"base of 256 ids":         put(func(m map[byte][]byte) { m[0x09] = baseOf(ids...) }),
		"inline chunk of 1 MiB":   withChunks(recTestOtherEntry(recTestChunk1, recTestSeg, MaxInlineSize)),
		"pack chunk of 16 MiB":    withChunks(recTestPackEntry(recTestChunk1, recTestPack, 42, MaxChunkSize+seal.Overhead, MaxChunkSize)),
		"record of exactly 1 MiB": recTestRecordOfSize(MaxRecordSize),
	}
	for _, name := range slices.Sorted(maps.Keys(atCap)) {
		if _, err := DecodeRecord(atCap[name]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// recTestBigRecord returns a delete record of about 1.2 MB whose every
// field is under 1 MiB, so only the cap on the whole record (F-119) can
// refuse it.
func recTestBigRecord() []byte {
	return recTestEncode(0x03,
		recTestField{0x01, recTestNode[:]}, recTestField{0x09, recTestV1[:]}, recTestField{0x0a, recTestI64(0)},
		recTestField{0x20, make([]byte, 600_000)}, recTestField{0x21, make([]byte, 600_000)})
}

// recTestRecordOfSize returns a delete record of exactly n encoded bytes,
// padded with two unknown optional fields.
func recTestRecordOfSize(n int) []byte {
	pad := n / 2
	for {
		b := recTestEncode(0x03,
			recTestField{0x01, recTestNode[:]}, recTestField{0x09, recTestV1[:]}, recTestField{0x0a, recTestI64(0)},
			recTestField{0x20, make([]byte, pad)}, recTestField{0x21, make([]byte, n/2-1000)})
		switch {
		case len(b) == n:
			return b
		case len(b) > n:
			pad--
		default:
			pad++
		}
	}
}

// TestRecordUnknownKindsAndFields checks how a reader treats what it does
// not know: an unknown kind or field with the must-understand bit clear is
// skipped without parsing its bytes, and one with the bit set is
// "unsupported" with ErrMustUnderstand, unless the record is also
// malformed, which wins.
// Rules: F-035, F-036, F-037, F-123, F-175.
// Break it by: in decodeRecord, return hold as false for an unknown kind.
func TestRecordUnknownKindsAndFields(t *testing.T) {
	del := map[byte][]byte{0x01: recTestNode[:], 0x09: recTestV1[:], 0x0a: recTestI64(5)}
	with := func(tag byte, v []byte) []byte {
		m := maps.Clone(del)
		m[tag] = v
		return recTestFromMap(0x03, m)
	}
	skipped := [][]byte{
		{0x07, 0x03, 0xff, 0x00, 0x80}, // checkpoint reference: skipped, body opaque
		{0x08, 0x00},                   // sharing slot without the bit
		{0x7f, 0x01, 0x00},             // unassigned kind 127
		with(0x7f, []byte{0xff, 0xff}), // author signature: unknown optional
		with(0x0d, nil),                // unassigned field number 13
	}
	for _, raw := range skipped {
		rec, err := DecodeRecord(raw)
		if err != nil {
			t.Fatalf("DecodeRecord(%x) = %v, want skipped", raw, err)
		}
		if raw[0] != 0x03 && (rec.Known() || rec.Fields != nil) {
			t.Fatalf("unknown kind %#x decoded as known", raw[0])
		}
	}
	held := [][]byte{
		{0x86, 0x00},             // intent: reserved, must-understand
		{0x88, 0x01, 0x00},       // sharing slot with the bit
		{0xff, 0x00},             // unassigned must-understand kind
		with(0xff, nil),          // tag 0xFF: unknown must-understand field
		with(0x8d, []byte{1, 2}), // unassigned field number 13 with the bit
	}
	for _, raw := range held {
		_, err := DecodeRecord(raw)
		wantClass(t, err, wire.Unsupported)
		if !errors.Is(err, ErrMustUnderstand) {
			t.Fatalf("DecodeRecord(%x) = %v, want ErrMustUnderstand", raw, err)
		}
	}
	m := maps.Clone(del)
	m[0x01] = make([]byte, 16)
	m[0xff] = nil
	_, err := DecodeRecord(recTestFromMap(0x03, m))
	wantClass(t, err, wire.Malformed)
}

// TestRecordNames checks that the encoder stores names in NFC, keeps the
// bytes of a name that is not valid UTF-8, and that the decoder returns a
// name's stored bytes unchanged, NFC or not.
// Rules: F-131, F-132, F-133, F-134.
// Break it by: in EncodeRecord, write rec.Name without names.NFC.
func TestRecordNames(t *testing.T) {
	in := Record{Kind: KindPut, NodeID: recTestNode, Name: "Café", NodeKind: NodeFolder, Written: 1}
	raw, err := EncodeRecord(&in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecord(raw)
	if err != nil || got.Name != "Café" {
		t.Fatalf("stored name %q, %v; want the NFC form", got.Name, err)
	}
	in.Name = "bad\xff\xfename"
	raw, err = EncodeRecord(&in)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeRecord(raw); err != nil || got.Name != in.Name {
		t.Fatalf("invalid UTF-8 name = %q, %v", got.Name, err)
	}
	m := map[byte][]byte{0x01: recTestNode[:], 0x02: make([]byte, 16), 0x03: []byte("Café"), 0x04: {2}, 0x06: recTestI64(0), 0x0a: recTestI64(0)}
	if got, err := DecodeRecord(recTestFromMap(0x01, m)); err != nil || got.Name != "Café" {
		t.Fatalf("stored NFD name read as %q, %v; want its bytes unchanged", got.Name, err)
	}
}

// TestEncodeRecordRefuses checks that the encoder refuses, with
// ErrWouldBeRefused, every record a reader would refuse and every kind a
// writer of format 0 may not write.
// Rules: F-123, F-124, F-125, F-131, F-135, F-172, F-177.
// Break it by: in EncodeRecord, return the bytes without decoding them.
func TestEncodeRecordRefuses(t *testing.T) {
	good := recTestRecords()
	edit := func(i int, f func(r *Record)) Record {
		r := good[i]
		r.Chunks = slices.Clone(r.Chunks)
		f(&r)
		return r
	}
	bad := map[string]Record{
		"unknown kind":          {Kind: 0x07},
		"intent":                {Kind: 0x86},
		"put of node kind 0":    edit(0, func(r *Record) { r.NodeKind = 0 }),
		"root node id":          edit(4, func(r *Record) { r.NodeID = NodeID{} }),
		"move with no base":     edit(3, func(r *Record) { r.Base = nil }),
		"size not the sum":      edit(0, func(r *Record) { r.Size++ }),
		"name with a slash":     edit(2, func(r *Record) { r.Name = "a/b" }),
		"empty name":            edit(2, func(r *Record) { r.Name = "" }),
		"name above 1,024":      edit(2, func(r *Record) { r.Name = strings.Repeat("n", 1025) }),
		"size of 2^63":          edit(1, func(r *Record) { r.Size = 1 << 63 }),
		"level 0":               edit(6, func(r *Record) { r.Level = 0 }),
		"chunk of 0 bytes":      edit(0, func(r *Record) { r.Chunks[1].PlainLen = 0; r.Size -= 1000 }),
		"chunk location 0":      edit(0, func(r *Record) { r.Chunks[1].Location = 0 }),
		"base out of order":     edit(4, func(r *Record) { r.Base = []VersionID{recTestV2, recTestV1} }),
		"sealed length wrong":   edit(0, func(r *Record) { r.Chunks[0].SealedLen = 44 }),
		"record above 1 MiB":    edit(0, func(r *Record) { r.Chunks = slices.Repeat(r.Chunks[1:2], 32000); r.Size = 32000 * 1000 }),
		"executable folder put": edit(2, func(r *Record) { r.Executable = true }),
	}
	for name, r := range bad {
		if raw, err := EncodeRecord(&r); !errors.Is(err, ErrWouldBeRefused) || raw != nil {
			t.Fatalf("%s: EncodeRecord = %d bytes, %v; want ErrWouldBeRefused", name, len(raw), err)
		}
	}
}
