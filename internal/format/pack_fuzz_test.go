// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"testing"
)

// FuzzPack reads data as a pack and checks that neither ParsePack, which
// reads the pack outside its sealed values, nor OpenPack under a fixed key
// panics, that a refusal is typed, that an accepted layout's header, frames,
// footer and trailer tile the input exactly, and that neither allocates
// beyond a bound of its input.
// Rules: F-007, F-087, F-089, F-093, F-098, F-159, F-160, F-178.
// Break it by: in ParsePack, drop the check that the footer length leaves
// room for a frame (the seed whose trailer is longer than the pack then
// asks wire for a negative length and gets an untyped error).
func FuzzPack(f *testing.F) {
	f.Add(packTestSmall(f))
	f.Add(packTestBuild(f, []packTestFrame{packTestFrameOf(f, []byte("x"))}, nil))
	f.Add([]byte("CCPK\x00\x00\x00\x01\x00\x01"))
	f.Add(append([]byte("CCPK\x00\x00\x00\x01\x00\x01"), make([]byte, 100)...))
	f.Add(append(append([]byte("CCPK\x00\x00\x00\x01\x00\x01"), make([]byte, 82)...), 0, 0, 0, 200))
	vk := objTestVaultKey()
	f.Fuzz(func(t *testing.T, data []byte) {
		var lay *PackLayout
		var err error
		n := allocatedBy(func() { lay, err = ParsePack(data) })
		if n > fuzzAllocSlack {
			t.Fatalf("ParsePack allocated %d bytes", n)
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if lay != nil {
				t.Fatal("refusal with a layout")
			}
		} else {
			hdr := appendObjectHeader(nil, packMagic, lay.Header)
			if !bytes.Equal(hdr, data[:ObjectHeaderSize]) || ObjectHeaderSize+len(lay.Frames)+len(lay.Footer)+4 != len(data) {
				t.Fatal("layout does not tile the input")
			}
		}
		var p *Pack
		n = allocatedBy(func() { p, err = OpenPack(data, vk) })
		if n > 4*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("OpenPack allocated %d bytes for %d", n, len(data))
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if p != nil {
				t.Fatal("refusal with a pack")
			}
		}
	})
}

// FuzzPackFooter decodes data as a footer plaintext and checks that it
// never panics, that a refusal is typed, that an accepted footer encodes
// back to exactly the input and its entries tile the frames from offset 42,
// and that memory stays within a bound of the input.
// Rules: F-006, F-010, F-089, F-090, F-091, F-092, F-159, F-160, F-178.
// Break it by: in decodePackFooter, drop the final check that the entries
// end where the frames end.
func FuzzPackFooter(f *testing.F) {
	a := packTestFrameOf(f, []byte("first"))
	b := packTestFrameOf(f, []byte("second!"))
	ok := []PackEntry{
		{ChunkID: a.id, Offset: 42, SealedLen: 45, PlainLen: 5},
		{ChunkID: b.id, Offset: 87, SealedLen: 47, PlainLen: 7},
	}
	f.Add(packTestFooter(ok), uint32(92))
	f.Add(packTestFooter(ok), uint32(93))
	f.Add(packTestFooter(ok[:1]), uint32(92))
	f.Add([]byte{0, 1, 0, 0}, uint32(0))
	f.Fuzz(func(t *testing.T, data []byte, framesLen uint32) {
		var entries []PackEntry
		var err error
		n := allocatedBy(func() { entries, err = decodePackFooter(data, int(framesLen)) })
		if n > 4*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("decodePackFooter allocated %d bytes for %d", n, len(data))
		}
		if err != nil {
			wantDecoderRefusal(t, err)
			if entries != nil {
				t.Fatal("refusal with entries")
			}
			return
		}
		if !bytes.Equal(packTestFooter(entries), data) {
			t.Fatal("footer encodes back differently")
		}
		last := entries[len(entries)-1]
		if entries[0].Offset != ObjectHeaderSize || last.Offset+uint64(last.SealedLen) != ObjectHeaderSize+uint64(framesLen) {
			t.Fatal("entries do not tile the frames")
		}
	})
}
