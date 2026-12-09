// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// fuzzAllocSlack is how many bytes a fuzzed decode may allocate beyond its
// bound: room for error values and the runtime's own noise.
const fuzzAllocSlack = 1 << 20

// wantDecoderRefusal fails t unless err is a refusal of one of the classes
// a decoder of this package returns.
func wantDecoderRefusal(t *testing.T, err error) {
	t.Helper()
	switch wire.ClassOf(err) {
	case wire.Malformed, wire.TooLarge, wire.Unsupported, wire.NotAuthentic:
	default:
		t.Fatalf("error %v has class %v", err, wire.ClassOf(err))
	}
}

// FuzzRecord decodes data as one record and checks that it never panics,
// that a refusal is typed and returns no record, that an accepted record's
// bytes are the input and its version id their SHA-256, that a known
// record with only known fields and an NFC name encodes back to exactly
// the input, and that the decode allocates within a bound of its input.
// Rules: F-037, F-118, F-119, F-120, F-121, F-129, F-159, F-160, F-172, F-178.
// Break it by: in decodeRecord, accept fields in any order (the seed with
// two fields swapped then decodes but encodes back differently).
func FuzzRecord(f *testing.F) {
	for _, r := range recTestRecords() {
		raw, err := EncodeRecord(&r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add(recTestFromMap(0x01, recTestPutFileFields()))
	f.Add(recTestEncode(0x03, recTestField{0x09, recTestV1[:]}, recTestField{0x01, recTestNode[:]}, recTestField{0x0a, recTestI64(1)}))
	f.Add([]byte{0x07, 0x02, 0xaa, 0xbb})
	f.Add([]byte{0x86, 0x00})
	f.Add([]byte{0x03, 0xff, 0xff, 0xff, 0x7f})

	f.Fuzz(func(t *testing.T, data []byte) {
		var rec Record
		var err error
		n := allocatedBy(func() { rec, err = DecodeRecord(data) })
		if n > 16*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("DecodeRecord allocated %d bytes for %d", n, len(data))
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if rec.Raw != nil || rec.Fields != nil {
				t.Fatal("refusal with a partial record")
			}
			return
		}
		if !bytes.Equal(rec.Raw, data) || rec.VersionID != sha256.Sum256(data) {
			t.Fatal("record bytes or version id differ from the input")
		}
		if !rec.Known() {
			return
		}
		for _, fl := range rec.Fields {
			if fl.Tag > tagLevel {
				return
			}
		}
		if names.NFC(rec.Name) != rec.Name {
			return
		}
		again, err := EncodeRecord(&rec)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("decoded record encodes back as %x, %v; input %x", again, err, data)
		}
	})
}

// FuzzChunkList decodes data as a chunk list and checks that it never
// panics, that a refusal is typed, and that an accepted list encodes back
// to exactly the input with the sum of its plain lengths.
// Rules: F-126, F-127, F-159, F-160, F-178.
// Break it by: in decodeChunkList, return after the first entry (the seed
// of three entries then encodes back to one).
func FuzzChunkList(f *testing.F) {
	m := recTestPutFileFields()
	f.Add(m[0x08])
	f.Add(recTestHereEntry(recTestChunk1, 0))
	f.Add(recTestPackEntry(recTestChunk1, recTestPack, 41, 45, 5))
	f.Add([]byte{0x04})
	f.Fuzz(func(t *testing.T, data []byte) {
		var refs []ChunkRef
		var sum uint64
		var err error
		n := allocatedBy(func() { refs, sum, err = decodeChunkList(data, 0, nil) })
		if n > 16*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("decodeChunkList allocated %d bytes for %d", n, len(data))
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if refs != nil {
				t.Fatal("refusal with a partial list")
			}
			return
		}
		var again []byte
		var total uint64
		for _, c := range refs {
			again = appendChunkRef(again, c)
			total += uint64(c.PlainLen)
		}
		if !bytes.Equal(again, data) || total != sum {
			t.Fatalf("list encodes back as %x (sum %d), input %x (sum %d)", again, total, data, sum)
		}
	})
}
