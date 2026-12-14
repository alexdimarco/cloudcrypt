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
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// packFuzzMaxFrames caps the frames FuzzPackFooter puts in front of a
// footer it seals, so each input stays cheap.
const packFuzzMaxFrames = 64 << 10

// FuzzPack reads data as a pack and checks that none of ParsePack, which
// reads the pack outside its sealed values, ReadPackHeader, and OpenPack
// and OpenPackFooter under a fixed key panics, that a refusal is typed,
// that an accepted layout's header, frames, footer and trailer tile the
// input exactly and its header is the one ReadPackHeader gives, that
// OpenPackFooter gives OpenPack's header and entries, refuses as OpenPack
// does outside the frames and accepts a pack whose only fault is in a
// frame, and that none allocates beyond a bound of its input.
// Rules: F-007, F-087, F-089, F-090, F-093, F-098, F-159, F-160, F-161, F-178.
// Break it by: in ParsePack, drop the check that the footer length leaves
// room for a frame (the seed whose trailer is longer than the pack then
// asks wire for a negative length and gets an untyped error).
func FuzzPack(f *testing.F) {
	f.Add(packTestSmall(f))
	f.Add(packTestBuild(f, []packTestFrame{packTestFrameOf(f, []byte("x"))}, nil))
	f.Add([]byte("CCPK\x00\x00\x00\x01\x00\x01"))
	f.Add(append([]byte("CCPK\x00\x00\x00\x01\x00\x01"), make([]byte, 100)...))
	f.Add(append(append([]byte("CCPK\x00\x00\x00\x01\x00\x01"), make([]byte, 82)...), 0, 0, 0, 200))
	flipped := packTestSmall(f)
	flipped[ObjectHeaderSize+1] ^= 1
	f.Add(flipped)
	a := packTestFrameOf(f, []byte("first"))
	f.Add(packTestBuild(f, []packTestFrame{{id: a.id, plain: []byte("other")}}, nil))
	f.Add([]byte("CC"))
	vk := objTestVaultKey()
	f.Fuzz(func(t *testing.T, data []byte) {
		var lay *PackLayout
		var err error
		n := allocatedBy(func() { lay, err = ParsePack(data) })
		if n > fuzzAllocSlack {
			t.Fatalf("ParsePack allocated %d bytes", n)
		}
		var layHeader ObjectHeader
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
			layHeader = lay.Header
		}
		objFuzzReadHeader(t, data, err == nil, layHeader, ReadPackHeader, packMagic)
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

		var fh ObjectHeader
		var fe []PackEntry
		var ferr error
		n = allocatedBy(func() { fh, fe, ferr = OpenPackFooter(data, vk) })
		if n > 4*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("OpenPackFooter allocated %d bytes for %d", n, len(data))
		}
		switch {
		case ferr != nil:
			wantDecoderRefusal(t, ferr)
			if fe != nil || err == nil || err.Error() != ferr.Error() ||
				(lay != nil && packFuzzFrameRefusal(ferr, ObjectHeaderSize+len(lay.Frames))) {
				t.Fatalf("OpenPackFooter refused with %v and %d entries; OpenPack gave %v", ferr, len(fe), err)
			}
		case lay == nil || fh != lay.Header:
			t.Fatal("OpenPackFooter accepted a pack ParsePack refused, or gave another header")
		case p != nil && !slices.Equal(fe, p.Entries):
			t.Fatal("OpenPackFooter's entries differ from OpenPack's")
		case p == nil && !packFuzzFrameRefusal(err, ObjectHeaderSize+len(lay.Frames)):
			t.Fatalf("OpenPackFooter accepted a pack OpenPack refused outside its frames: %v", err)
		}
	})
}

// packFuzzFrameRefusal reports whether err, OpenPack's refusal of a pack
// whose footer starts at footerAt, is a frame's: a frame that does not
// authenticate, refused at its offset (F-048), or one whose plaintext does
// not hash to its chunk id (F-095).
func packFuzzFrameRefusal(err error, footerAt int) bool {
	var we *wire.Error
	if !errors.As(err, &we) {
		return false
	}
	return errors.Is(err, ErrChunkIDMismatch) ||
		(we.Class == wire.NotAuthentic && we.Offset >= ObjectHeaderSize && we.Offset < footerAt)
}

// FuzzPackFooter decodes data as a footer plaintext and checks that it
// never panics, that a refusal is typed, that an accepted footer encodes
// back to exactly the input and its entries tile the frames from offset 42,
// and that memory stays within a bound of the input. It also seals data as
// the footer of a pack whose frames take framesLen bytes, up to 64 KiB, and
// checks that OpenPackFooter, which opens no frame, accepts that pack, with
// the same entries, exactly when the footer decodes.
// Rules: F-006, F-010, F-048, F-089, F-090, F-091, F-092, F-159, F-160, F-178.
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

	vk := objTestVaultKey()
	ph := ObjectHeader{Minor: 1, MinReader: 1, KeyID: objTestKeyID, Salt: [16]byte{0x66}}
	header := appendObjectHeader(nil, packMagic, ph)
	fk, err := seal.FileKey(vk, ph.Salt[:], seal.PurposeFooter)
	if err != nil {
		f.Fatal(err)
	}
	src := seal.TestOnlySource("format-fuzz-pack-footer")
	f.Fuzz(func(t *testing.T, data []byte, framesLen uint32) {
		var entries []PackEntry
		var err error
		n := allocatedBy(func() { entries, err = decodePackFooter(data, int(framesLen)) })
		if n > 4*uint64(len(data))+fuzzAllocSlack {
			t.Fatalf("decodePackFooter allocated %d bytes for %d", n, len(data))
		}
		if framesLen <= packFuzzMaxFrames {
			sealed, serr := seal.Seal(src, &fk, data, headerAD(packFooterADLabel, header))
			if serr != nil {
				t.Fatal(serr)
			}
			file := slices.Concat(header, make([]byte, framesLen), sealed, binary.BigEndian.AppendUint32(nil, uint32(len(sealed))))
			var h ObjectHeader
			var got []PackEntry
			var ferr error
			n := allocatedBy(func() { h, got, ferr = OpenPackFooter(file, vk) })
			if n > 4*uint64(len(file))+fuzzAllocSlack {
				t.Fatalf("OpenPackFooter allocated %d bytes for %d", n, len(file))
			}
			if ferr != nil {
				wantDecoderRefusal(t, ferr)
			}
			if (ferr == nil) != (err == nil) || (ferr == nil && (h != ph || !slices.Equal(got, entries))) {
				t.Fatalf("OpenPackFooter of the sealed footer: %d entries, %v; decodePackFooter: %d entries, %v", len(got), ferr, len(entries), err)
			}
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
