// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestReadObjectHeaders checks the readers of a pack's and a segment's
// header from its first 42 bytes (design M2 5.7). Each gives the header
// that ParsePack or ParseSegment gives, from the 42 bytes alone or from the
// whole file, and reads nothing after them. Each refuses fewer than 42
// bytes as an end of input, which a reader that has not checked the file
// against its name classes as not delivered. Each refuses the other type's
// magic as malformed, since F-020 checks the magic against the folder's
// type, and a wrong magic, format major, minReader or format minor with the
// class each rule gives; when a header breaks two rules, the earlier check
// of F-161 step 3 gives the class.
// Rules: F-008, F-020, F-024, F-025, F-028, F-029, F-030, F-087, F-099, F-161.
// Break it by: in ReadPackHeader, accept a segment's magic as well (a
// segment's header is then read as a pack's).
func TestReadObjectHeaders(t *testing.T) {
	pack := packTestSmall(t)
	seg := segTestEncode(t, segTestSegment(t), segTestRecords(t))
	lay, err := ParsePack(pack)
	if err != nil {
		t.Fatal(err)
	}
	sh, _, err := ParseSegment(seg)
	if err != nil {
		t.Fatal(err)
	}
	files := []struct {
		name  string
		file  []byte
		want  ObjectHeader
		read  func([]byte) (ObjectHeader, error)
		other []byte // the other type's file
	}{
		{"pack", pack, lay.Header, ReadPackHeader, seg},
		{"segment", seg, sh, ReadSegmentHeader, pack},
	}
	for _, f := range files {
		head := f.file[:ObjectHeaderSize]
		// The rest of the file is not read: junk after the header, or
		// none, gives the same header.
		for _, b := range [][]byte{f.file, head, append(slices.Clone(head), 0xff, 0x00, 0xfe)} {
			got, err := f.read(b)
			if err != nil || got != f.want {
				t.Fatalf("%s of %d bytes: header = %+v, %v; want %+v", f.name, len(b), got, err, f.want)
			}
		}
		// The other type's header, whole and alone, is refused for its
		// magic (F-020).
		for _, b := range [][]byte{f.other, f.other[:ObjectHeaderSize]} {
			got, err := f.read(b)
			wantClass(t, err, wire.Malformed)
			if !errors.Is(err, errObjMagic) || got != (ObjectHeader{}) {
				t.Fatalf("%s reader given the other type's %d bytes: %+v, %v; want a refusal for the magic", f.name, len(b), got, err)
			}
		}
		for n := range ObjectHeaderSize {
			got, err := f.read(head[:n])
			wantClass(t, err, wire.Malformed)
			if !errors.Is(err, wire.ErrEndOfInput) || got != (ObjectHeader{}) {
				t.Fatalf("%s header cut to %d bytes: %+v, %v; want an end of input", f.name, n, got, err)
			}
		}
	}

	cases := []struct {
		name   string
		edit   func([]byte)
		class  wire.Class
		reason error
	}{
		{"key file magic", func(b []byte) { copy(b, "CCKY") }, wire.Malformed, errObjMagic},
		{"lower-case magic", func(b []byte) { b[0] = 'c' }, wire.Malformed, errObjMagic},
		{"format major 1", func(b []byte) { b[5] = 1 }, wire.Unsupported, errObjMajor},
		{"format minor 2", func(b []byte) { b[7] = 2 }, wire.Unsupported, ErrObjectOtherBuild},
		{"format minor 0", func(b []byte) { b[7] = 0 }, wire.Malformed, errObjMinReader},
		{"minReader 0", func(b []byte) { b[9] = 0 }, wire.Malformed, errObjMinReader},
		{"minReader above the minor", func(b []byte) { b[9] = 2 }, wire.Malformed, errObjMinReader},
		{"minReader above the build level", func(b []byte) { b[7], b[9] = 2, 2 }, wire.Unsupported, ErrNewerReader},
		// Two rules broken: the earlier check of F-161 step 3 wins.
		{"wrong magic and format major 1", func(b []byte) { copy(b, "CCKY"); b[5] = 1 }, wire.Malformed, errObjMagic},
		{"format major 1 and minReader 0", func(b []byte) { b[5], b[9] = 1, 0 }, wire.Unsupported, errObjMajor},
		{"minReader 0 and format minor 2", func(b []byte) { b[7], b[9] = 2, 0 }, wire.Malformed, errObjMinReader},
		{"minReader above the build level and format minor 3", func(b []byte) { b[7], b[9] = 3, 2 }, wire.Unsupported, ErrNewerReader},
	}
	for _, f := range files {
		for _, c := range cases {
			b := slices.Clone(f.file[:ObjectHeaderSize])
			c.edit(b)
			got, err := f.read(b)
			wantClass(t, err, c.class)
			if !errors.Is(err, c.reason) || got != (ObjectHeader{}) {
				t.Fatalf("%s, %s: %+v, %v; want reason %v", f.name, c.name, got, err, c.reason)
			}
		}
	}
}

// objFuzzReadHeader checks a header reader, read, on a fuzz input to the
// decoder of files whose magic is magic: it does not panic and allocates
// within a fixed bound (F-159, F-160); it refuses fewer than 42 bytes as an
// end of input; a header it accepts re-encodes to the input's first 42
// bytes under that magic; and when the whole file's decoder accepted the
// input's header (parsed), it gives that header, want.
func objFuzzReadHeader(t *testing.T, data []byte, parsed bool, want ObjectHeader, read func([]byte) (ObjectHeader, error), magic string) {
	t.Helper()
	var h ObjectHeader
	var err error
	n := allocatedBy(func() { h, err = read(data) })
	if n > fuzzAllocSlack {
		t.Fatalf("the header reader allocated %d bytes", n)
	}
	switch {
	case err != nil:
		wantDecoderRefusal(t, err)
		if parsed {
			t.Fatalf("the header reader refused (%v) a header the file's decoder accepted", err)
		}
		if len(data) < ObjectHeaderSize && !errors.Is(err, wire.ErrEndOfInput) {
			t.Fatalf("%d bytes refused with %v, want an end of input", len(data), err)
		}
	case len(data) < ObjectHeaderSize:
		t.Fatalf("the header reader accepted %d bytes", len(data))
	case parsed && h != want:
		t.Fatalf("the header reader gave %+v, the file's decoder gave %+v", h, want)
	case !bytes.Equal(appendObjectHeader(nil, magic, h), data[:ObjectHeaderSize]):
		t.Fatal("an accepted header does not re-encode to the input's first 42 bytes")
	}
}
