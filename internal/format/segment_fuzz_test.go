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
	"reflect"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// FuzzSegment reads data as a segment file and checks that none of
// ParseSegment, which reads the segment outside its sealed block,
// ReadSegmentHeader, and OpenSegment and OpenSegmentChain under a fixed key
// panics, that a refusal is typed, that an accepted header re-encodes to
// the input's first 42 bytes and is the header ReadSegmentHeader gives, that
// OpenSegmentChain agrees with OpenSegment, and that none allocates beyond
// a bound of its input.
// Rules: F-007, F-020, F-025, F-028, F-029, F-030, F-099, F-117, F-159, F-160, F-161, F-178.
// Break it by: in ParseSegment, drop the check that the sealed block is at
// least 40 bytes (the seed of a bare header is then accepted).
func FuzzSegment(f *testing.F) {
	good := segTestEncode(f, segTestSegment(f), segTestRecords(f))
	f.Add(good)
	// A sealed block that does not authenticate, and a segment held for an
	// unknown must-understand record, so plain go test runs reach
	// OpenSegmentChain's refusal and its held path.
	flipped := bytes.Clone(good)
	flipped[len(flipped)-1] ^= 0x01
	f.Add(flipped)
	heldBody := segTestValidBody(f)
	heldBody.records = append(heldBody.records, []byte{0x86, 0x00})
	f.Add(segTestSealBody(f, heldBody.bytes()))
	f.Add([]byte("CCLG\x00\x00\x00\x01\x00\x01"))
	f.Add(append([]byte("CCLG\x00\x00\x00\x01\x00\x01"), make([]byte, 32)...))
	f.Add([]byte("CCLG\x00\x00\x00\x02\x00\x02"))
	f.Add([]byte("CC"))
	vk := objTestVaultKey()
	f.Fuzz(func(t *testing.T, data []byte) {
		var h ObjectHeader
		var sealed []byte
		var err error
		n := allocatedBy(func() { h, sealed, err = ParseSegment(data) })
		if n > fuzzAllocSlack {
			t.Fatalf("ParseSegment allocated %d bytes", n)
		}
		if err != nil {
			wantDecoderRefusal(t, err)
		} else if !bytes.Equal(appendObjectHeader(nil, segmentMagic, h), data[:ObjectHeaderSize]) ||
			len(sealed) < seal.Overhead || ObjectHeaderSize+len(sealed) != len(data) {
			t.Fatal("header or sealed block does not match the input")
		}
		objFuzzReadHeader(t, data, err == nil, h, ReadSegmentHeader, segmentMagic)
		var s *Segment
		n = allocatedBy(func() { s, err = OpenSegment(data, vk) })
		if n > 4*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("OpenSegment allocated %d bytes for %d", n, len(data))
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if s != nil {
				t.Fatal("refusal with a segment")
			}
		}
		segFuzzChain(t, data, vk, s, err, 4*uint64(len(data)))
	})
}

// FuzzSegmentBody seals data as a segment body under a fixed key and header
// and opens it, so the fuzzer reaches the body decoder through the real
// path. It checks that nothing panics, that a refusal is typed and returns
// no segment, that an accepted segment's records are its body's tail, each
// with the hash of its bytes as version id, that OpenSegmentChain agrees
// with OpenSegment and gives a held segment's chain fields as the body's
// first bytes, and that memory stays within a bound of the input.
// Rules: F-036, F-037, F-101, F-102, F-103, F-104, F-107, F-108, F-110, F-111, F-115, F-116, F-159, F-160, F-178.
// Break it by: in DecodeSegmentBody, return the segment together with the
// must-understand error (the seed ending in an intent record then gives a
// refusal with a segment).
func FuzzSegmentBody(f *testing.F) {
	f.Add(segTestValidBody(f).bytes())
	b := segTestValidBody(f)
	b.seenCount = 1000
	f.Add(b.bytes())
	b = segTestValidBody(f)
	b.records = append(b.records, []byte{0x86, 0x00})
	f.Add(b.bytes())
	f.Add([]byte{0, 1})

	vk := objTestVaultKey()
	h := ObjectHeader{Minor: 1, MinReader: 1, KeyID: objTestKeyID, Salt: [16]byte{0x77}}
	header := appendObjectHeader(nil, segmentMagic, h)
	lk, err := seal.FileKey(vk, h.Salt[:], seal.PurposeLog)
	if err != nil {
		f.Fatal(err)
	}
	src := seal.TestOnlySource("format-fuzz-segment-body")
	f.Fuzz(func(t *testing.T, data []byte) {
		sealed, err := seal.Seal(src, &lk, data, segmentAD(header))
		if err != nil {
			t.Fatal(err)
		}
		file := append(bytes.Clone(header), sealed...)
		var s *Segment
		n := allocatedBy(func() { s, err = OpenSegment(file, vk) })
		if n > 16*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("OpenSegment allocated %d bytes for a body of %d", n, len(data))
		}
		if cs := segFuzzChain(t, file, vk, s, err, 16*uint64(len(data))); cs != nil && !bytes.HasPrefix(data, segFuzzChainBytes(cs)) {
			t.Fatal("a held segment's chain fields are not the body's first bytes")
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if s != nil {
				t.Fatal("refusal with a segment")
			}
			return
		}
		var tail []byte
		count := 0
		for _, rec := range s.Records() {
			if rec.VersionID != sha256.Sum256(rec.Raw) {
				t.Fatal("version id is not the hash of the record's bytes")
			}
			tail = append(tail, rec.Raw...)
			count++
		}
		if count == 0 || count != s.RecordCount() || !bytes.HasSuffix(data, tail) {
			t.Fatalf("%d records yielded, %d counted, or they are not the body's tail", count, s.RecordCount())
		}
	})
}

// segFuzzChain runs OpenSegmentChain on file, whose OpenSegment result is s
// and err, and checks that it allocates at most bound plus the slack and
// that it agrees with OpenSegment: the same segment, not held, when
// OpenSegment accepts; a held segment with no inline table and no records
// when OpenSegment's refusal is ErrMustUnderstand; and otherwise the same
// refusal with no segment. It returns the held segment, or nil.
func segFuzzChain(t *testing.T, file []byte, vk *seal.Key, s *Segment, err error, bound uint64) *Segment {
	t.Helper()
	var cs *Segment
	var held bool
	var cerr error
	n := allocatedBy(func() { cs, held, cerr = OpenSegmentChain(file, vk) })
	if n > bound+fuzzAllocSlack {
		t.Fatalf("OpenSegmentChain allocated %d bytes for %d", n, len(file))
	}
	switch {
	case err == nil:
		if cerr != nil || held || !reflect.DeepEqual(cs, s) {
			t.Fatalf("OpenSegment accepted the segment; OpenSegmentChain gave %+v, held %v, %v", cs, held, cerr)
		}
	case errors.Is(err, ErrMustUnderstand):
		if cerr != nil || !held || cs == nil || cs.Inline != nil || cs.RecordCount() != 0 {
			t.Fatalf("OpenSegment held the segment; OpenSegmentChain gave %+v, held %v, %v", cs, held, cerr)
		}
		return cs
	default:
		if cs != nil || held || cerr == nil || cerr.Error() != err.Error() {
			t.Fatalf("OpenSegment refused (%v); OpenSegmentChain gave %+v, held %v, %v", err, cs, held, cerr)
		}
	}
	return nil
}

// segFuzzChainBytes lays out s's body fields from the writer level to the
// seen list as the body table of section 6 states.
func segFuzzChainBytes(s *Segment) []byte {
	b := binary.BigEndian.AppendUint16(nil, s.WriterLevel)
	b = append(b, s.DeviceTag[:]...)
	b = binary.BigEndian.AppendUint64(b, s.Seq)
	b = append(b, s.Prev[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(s.Time))
	b = append(b, byte(len(s.Label)))
	b = append(b, s.Label...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.Seen)))
	for _, e := range s.Seen {
		b = append(b, e.Tag[:]...)
		b = binary.BigEndian.AppendUint64(b, e.Seq)
	}
	return b
}
