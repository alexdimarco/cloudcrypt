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
// frame, and that none allocates beyond a bound of its input. It then gives
// OpenPackFooterTail the input's first 42 bytes, or all of a shorter input,
// its size and tails of up to four lengths (packFuzzPackTails), so that
// that function's checks of the header, the size and the trailer meet any
// bytes. It checks that a refusal is typed and comes with no entries, and
// that each tail gets what packTailWant says: OpenPackFooter's header,
// entries and refusal, of the same class and text, unless the tail is too
// short for a check that the input passes, which OpenPackFooterTail then
// refuses as a malformed end of input.
// Rules: F-007, F-087, F-089, F-090, F-093, F-098, F-159, F-160, F-161, F-178.
// Break it by: in ParsePack, drop the check that the footer length leaves
// room for a frame (the seed whose trailer is longer than the pack then
// asks wire for a negative length and gets an untyped error); or, in
// OpenPackFooterTail, check that the tail holds the trailer before the
// header is decoded (the seeds shorter than a header then get an end of
// input, not the header's refusal).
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

		head := data[:min(ObjectHeaderSize, len(data))]
		for _, k := range packFuzzPackTails(data) {
			th, te, terr := OpenPackFooterTail(head, data[len(data)-k:], int64(len(data)), vk)
			if terr != nil {
				wantDecoderRefusal(t, terr)
			}
			wh, we, werr := packTailWant(data, k, fh, fe, ferr)
			if (terr == nil) != (werr == nil) || (terr != nil && (te != nil || wire.ClassOf(terr) != wire.ClassOf(werr) || terr.Error() != werr.Error())) ||
				th != wh || !slices.Equal(te, we) {
				t.Fatalf("OpenPackFooterTail given a tail of %d bytes of %d: %+v, %d entries, %v; want %+v, %d entries, %v", k, len(data), th, len(te), terr, wh, len(we), werr)
			}
		}
	})
}

// packFuzzPackTails returns the tail lengths FuzzPack gives
// OpenPackFooterTail for data: all of it, and 3 bytes, short of the
// trailer, or all of a shorter input; and, when the trailer names a footer
// that the input holds, the trailer and that footer, and a byte less.
func packFuzzPackTails(data []byte) []int {
	ks := []int{len(data), min(3, len(data))}
	if len(data) >= packTrailerSize {
		least := int64(binary.BigEndian.Uint32(data[len(data)-packTrailerSize:])) + packTrailerSize
		if least <= int64(len(data)) {
			ks = append(ks, int(least), int(least)-1)
		}
	}
	return ks
}

// packTailWant returns what OpenPackFooterTail must give for the last k
// bytes of file, given its first 42 bytes and its size, when OpenPackFooter
// gives h, e and err for file whole. The checks come in OpenPackFooter's
// order (F-007, F-161 step 3, F-089): the size cap, the header, the size
// against the header and trailer, the trailer's footer length, then the
// footer. One that refuses before the tail is needed refuses here too, and
// a tail that holds the trailer and the footer it names gets OpenPackFooter's
// answer. A tail too short for a check the file passes is refused as
// malformed, an end of input: at the trailer's start if the tail is shorter
// than the trailer, else at the footer's.
func packTailWant(file []byte, k int, h ObjectHeader, e []PackEntry, err error) (ObjectHeader, []PackEntry, error) {
	size := len(file)
	if size > PackMaxSize || size < ObjectHeaderSize+packTrailerSize {
		return h, e, err
	}
	if _, herr := decodeObjectHeader(file, packMagic); herr != nil {
		return h, e, err
	}
	trailerAt := size - packTrailerSize
	if k < packTrailerSize {
		return ObjectHeader{}, nil, refusal(wire.Malformed, trailerAt, wire.ErrEndOfInput)
	}
	n := int64(binary.BigEndian.Uint32(file[trailerAt:]))
	if n < packMinFooter || n > packMaxFooter || int64(size-ObjectHeaderSize-packTrailerSize)-n < packMinFrame {
		return h, e, err
	}
	if int64(k) < packTrailerSize+n {
		return ObjectHeader{}, nil, refusal(wire.Malformed, trailerAt-int(n), wire.ErrEndOfInput)
	}
	return h, e, err
}

// packFuzzTails returns the tail lengths FuzzPackFooter gives
// OpenPackFooterTail for a pack of size bytes whose trailer and sealed
// footer take least: the shortest tail that holds them, a byte more, one
// halfway to the whole pack and the whole pack; then shorter ones, a byte
// short, half of least, the trailer alone, part of it and none.
func packFuzzTails(least, size int) [9]int {
	return [9]int{least, least + 1, (least + size) / 2, size, least - 1, least / 2, packTrailerSize, packTrailerSize - 1, 0}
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
// the same entries, exactly when the footer decodes. It then gives
// OpenPackFooterTail the pack's first 42 bytes, its size and tails of
// several lengths (packFuzzTails), and checks that it never panics, that a
// refusal is typed and comes with no entries, that memory stays within a
// bound of the tails, that a tail at least the trailer and footer long gets
// OpenPackFooter's header, entries and refusal, of the same class and
// text, and that a shorter tail is refused.
// Rules: F-006, F-010, F-048, F-089, F-090, F-091, F-092, F-159, F-160, F-178.
// Break it by: in decodePackFooter, drop the final check that the entries
// end where the frames end; or, in OpenPackFooterTail, take the footer's
// length from the tail's length instead of the trailer.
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
			least := len(sealed) + packTrailerSize
			tails := packFuzzTails(least, len(file))
			var opened [len(tails)]struct {
				h   ObjectHeader
				e   []PackEntry
				err error
			}
			var tailBytes uint64
			for _, tn := range tails {
				tailBytes += uint64(tn)
			}
			// One count for all the calls: reading the count stops the
			// world, and a count per call made the target two to four
			// times slower over 20,000 inputs.
			n = allocatedBy(func() {
				for i, tn := range tails {
					o := &opened[i]
					o.h, o.e, o.err = OpenPackFooterTail(file[:ObjectHeaderSize], file[len(file)-tn:], int64(len(file)), vk)
				}
			})
			if n > 4*tailBytes+fuzzAllocSlack {
				t.Fatalf("OpenPackFooterTail allocated %d bytes for tails of %d bytes in all", n, tailBytes)
			}
			for i, tn := range tails {
				th, te, terr := opened[i].h, opened[i].e, opened[i].err
				if terr != nil {
					wantDecoderRefusal(t, terr)
					if te != nil {
						t.Fatalf("OpenPackFooterTail refused a tail of %d bytes with %d entries", tn, len(te))
					}
				}
				switch {
				case tn < least:
					if terr == nil {
						t.Fatalf("OpenPackFooterTail accepted a tail of %d bytes, short of the trailer and footer's %d", tn, least)
					}
				case (terr == nil) != (ferr == nil) || (terr != nil && (wire.ClassOf(terr) != wire.ClassOf(ferr) || terr.Error() != ferr.Error())) ||
					th != h || !slices.Equal(te, got):
					t.Fatalf("OpenPackFooterTail given a tail of %d bytes: %+v, %d entries, %v; OpenPackFooter: %+v, %d entries, %v", tn, th, len(te), terr, h, len(got), ferr)
				}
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
