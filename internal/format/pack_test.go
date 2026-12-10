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
	"runtime"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// objTestKeyID is the key id the pack and segment tests write in headers.
var objTestKeyID = [16]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0}

// objTestVaultKey returns the fixed vault key of the pack and segment tests.
func objTestVaultKey() *seal.Key {
	var k seal.Key
	for i := range k {
		k[i] = byte(i + 1)
	}
	return &k
}

// allocatedBy returns how many bytes fn allocated on the heap.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// wantClass fails t unless err is a refusal of class c.
func wantClass(t *testing.T, err error, c wire.Class) {
	t.Helper()
	if got := wire.ClassOf(err); got != c {
		t.Fatalf("error %v has class %v, want %v", err, got, c)
	}
}

// packTestFrame is one frame of a pack built by packTestBuild: the chunk id
// its associated data binds and the plaintext it seals.
type packTestFrame struct {
	id    ChunkID
	plain []byte
}

// packTestFrameOf returns a frame whose id is the plaintext's true chunk id.
func packTestFrameOf(t testing.TB, plain []byte) packTestFrame {
	t.Helper()
	id, err := ChunkIDOf(objTestVaultKey(), plain)
	if err != nil {
		t.Fatal(err)
	}
	return packTestFrame{id: id, plain: plain}
}

// packTestFooter encodes a footer plaintext for entries as F-090 lays it out.
func packTestFooter(entries []PackEntry) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(entries)))
	for _, e := range entries {
		b = append(b, e.ChunkID[:]...)
		b = binary.BigEndian.AppendUint64(b, e.Offset)
		b = binary.BigEndian.AppendUint32(b, e.SealedLen)
		b = binary.BigEndian.AppendUint32(b, e.PlainLen)
	}
	return b
}

// packTestBuild builds a pack from the specification's text, not from the
// encoder: it writes the header, seals each frame with the label
// "cc0/ad/frame" and its id, and seals the footer that footer returns for
// the frames' entries (packTestFooter when footer is nil) with the label
// "cc0/ad/footer" and the header's hash. A footer that breaks a rule still
// authenticates, so only the rule under test fails.
func packTestBuild(t testing.TB, frames []packTestFrame, footer func([]PackEntry) []byte) []byte {
	t.Helper()
	vk := objTestVaultKey()
	salt := [16]byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60}
	file := []byte("CCPK\x00\x00\x00\x01\x00\x01")
	file = append(file, objTestKeyID[:]...)
	file = append(file, salt[:]...)
	header := slices.Clone(file)
	pk, err := seal.FileKey(vk, salt[:], seal.PurposePack)
	if err != nil {
		t.Fatal(err)
	}
	fk, err := seal.FileKey(vk, salt[:], seal.PurposeFooter)
	if err != nil {
		t.Fatal(err)
	}
	src := seal.TestOnlySource("format-pack-test")
	var entries []PackEntry
	for _, f := range frames {
		sealed, err := seal.Seal(src, &pk, f.plain, append([]byte("cc0/ad/frame"), f.id[:]...))
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, PackEntry{ChunkID: f.id, Offset: uint64(len(file)), SealedLen: uint32(len(sealed)), PlainLen: uint32(len(f.plain))})
		file = append(file, sealed...)
	}
	if footer == nil {
		footer = packTestFooter
	}
	hh := sha256.Sum256(header)
	sealed, err := seal.Seal(src, &fk, footer(entries), append([]byte("cc0/ad/footer"), hh[:]...))
	if err != nil {
		t.Fatal(err)
	}
	file = append(file, sealed...)
	return binary.BigEndian.AppendUint32(file, uint32(len(sealed)))
}

// packTestChunks are the chunks of the small packs these tests build.
var packTestChunks = [][]byte{[]byte("alpha"), bytes.Repeat([]byte{7}, 1000), []byte("c")}

// packTestSmall builds a small pack of packTestChunks with the encoder.
func packTestSmall(t testing.TB) []byte {
	t.Helper()
	b, err := NewPackBuilder(seal.TestOnlySource("format-pack-small"), objTestVaultKey(), objTestKeyID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range packTestChunks {
		if _, err := b.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	file, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// TestPackRoundTrip checks that a pack the encoder writes has the header,
// frames, footer and trailer of section 5, that OpenPack reads back every
// entry, that each chunk reads by its offset and sealed length alone, and
// that adding a chunk twice stores it once.
// Rules: F-024, F-026, F-041, F-045, F-046, F-048, F-050, F-087, F-088, F-089, F-090, F-091, F-093, F-094.
// Break it by: in PackBuilder.Add, record each entry's offset after the
// frame instead of before it.
func TestPackRoundTrip(t *testing.T) {
	vk := objTestVaultKey()
	b, err := NewPackBuilder(seal.TestOnlySource("format-pack-round-trip"), vk, objTestKeyID)
	if err != nil {
		t.Fatal(err)
	}
	var added []PackEntry
	for _, c := range packTestChunks {
		e, err := b.Add(c)
		if err != nil {
			t.Fatal(err)
		}
		added = append(added, e)
	}
	again, err := b.Add(packTestChunks[0])
	if err != nil || again != added[0] {
		t.Fatalf("adding a chunk again = %+v, %v; want the first entry %+v", again, err, added[0])
	}
	size := b.Size()
	file, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(file) != size {
		t.Fatalf("Finish wrote %d bytes, Size said %d", len(file), size)
	}
	if want := []byte("CCPK\x00\x00\x00\x01\x00\x01"); !bytes.Equal(file[:10], want) {
		t.Fatalf("common header = %x, want %x", file[:10], want)
	}
	if !bytes.Equal(file[10:26], objTestKeyID[:]) {
		t.Fatalf("key id = %x", file[10:26])
	}
	footerLen := binary.BigEndian.Uint32(file[len(file)-4:])
	if want := 4 + 48*len(packTestChunks) + seal.Overhead; int(footerLen) != want {
		t.Fatalf("trailer = %d, want %d", footerLen, want)
	}
	sum := 0
	for _, c := range packTestChunks {
		sum += len(c) + seal.Overhead
	}
	if want := ObjectHeaderSize + sum + int(footerLen) + 4; len(file) != want {
		t.Fatalf("pack is %d bytes, want %d", len(file), want)
	}

	p, err := OpenPack(file, vk)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Entries, added) {
		t.Fatalf("entries = %+v, want %+v", p.Entries, added)
	}
	if p.Header.KeyID != objTestKeyID || p.Header.Minor != 1 || p.Header.MinReader != 1 {
		t.Fatalf("header = %+v", p.Header)
	}
	next := uint64(ObjectHeaderSize)
	for i, e := range p.Entries {
		if e.Offset != next || e.SealedLen != e.PlainLen+seal.Overhead {
			t.Fatalf("entry %d = %+v, want offset %d and sealed length plain + 40", i, e, next)
		}
		next += uint64(e.SealedLen)
		id, err := ChunkIDOf(vk, packTestChunks[i])
		if err != nil || id != e.ChunkID {
			t.Fatalf("entry %d has chunk id %x, want %x (%v)", i, e.ChunkID, id, err)
		}
		got, err := OpenPackFrame(p.Header, vk, e.ChunkID, e.SealedLen, file[e.Offset:e.Offset+uint64(e.SealedLen)])
		if err != nil || !bytes.Equal(got, packTestChunks[i]) {
			t.Fatalf("frame %d = %q, %v", i, got, err)
		}
	}

	// A pack built from the specification's text alone, with its labels
	// written out in the test, opens too.
	var frames []packTestFrame
	for _, c := range packTestChunks {
		frames = append(frames, packTestFrameOf(t, c))
	}
	if _, err := OpenPack(packTestBuild(t, frames, nil), vk); err != nil {
		t.Fatalf("pack built from the specification: %v", err)
	}
}

// TestPackTamperEveryByte checks that changing any bit of any byte of a
// pack (header, frames, footer or trailer), cutting it short at any length,
// or adding a byte makes OpenPack refuse it with a typed error.
// Rules: F-008, F-009, F-010, F-048, F-089, F-093.
// Break it by: in OpenPack, skip opening the frames (a flipped frame byte
// is then accepted).
func TestPackTamperEveryByte(t *testing.T) {
	vk := objTestVaultKey()
	file := packTestSmall(t)
	if _, err := OpenPack(file, vk); err != nil {
		t.Fatal(err)
	}
	for i := range file {
		for _, bit := range []byte{0x01, 0x80} {
			c := slices.Clone(file)
			c[i] ^= bit
			p, err := OpenPack(c, vk)
			if err == nil || p != nil {
				t.Fatalf("flipping bit %#x of byte %d was accepted", bit, i)
			}
			if wire.ClassOf(err) == 0 {
				t.Fatalf("flipping byte %d gave an untyped error: %v", i, err)
			}
		}
	}
	for n := range len(file) {
		if _, err := OpenPack(file[:n], vk); err == nil || wire.ClassOf(err) == 0 {
			t.Fatalf("pack cut to %d bytes gave %v", n, err)
		}
	}
	if _, err := OpenPack(append(slices.Clone(file), 0), vk); err == nil {
		t.Fatal("pack with a byte added was accepted")
	}
	if _, err := OpenPack(file, objTestOtherKey()); !errors.Is(err, wire.NotAuthentic) {
		t.Fatalf("pack under another vault key: %v, want not authentic", err)
	}
}

// objTestOtherKey returns a vault key other than objTestVaultKey.
func objTestOtherKey() *seal.Key {
	k := *objTestVaultKey()
	k[0] ^= 0xff
	return &k
}

// TestPackFooterRules checks each rule of the footer index with a pack
// whose footer authenticates but breaks that one rule, and that a frame
// whose plaintext does not hash to its chunk id is refused as malformed.
// Rules: F-010, F-089, F-090, F-091, F-092, F-095.
// Break it by: in decodePackFooter, drop the check that each offset is the
// previous offset plus the previous sealed length.
func TestPackFooterRules(t *testing.T) {
	a := packTestFrameOf(t, []byte("first chunk"))
	b := packTestFrameOf(t, []byte("second chunk"))
	pair := []packTestFrame{a, b}
	edit := func(f func([]PackEntry) []PackEntry) func([]PackEntry) []byte {
		return func(e []PackEntry) []byte { return packTestFooter(f(slices.Clone(e))) }
	}
	cases := []struct {
		name   string
		frames []packTestFrame
		footer func([]PackEntry) []byte
		class  wire.Class
		reason error
	}{
		{"no entries", pair, func([]PackEntry) []byte { return make([]byte, 4+packEntrySize) }, wire.Malformed, errPackFooterEmpty},
		{"first offset not 42", pair, edit(func(e []PackEntry) []PackEntry { e[0].Offset = 43; return e }), wire.Malformed, errPackOffset},
		{"gap between frames", pair, edit(func(e []PackEntry) []PackEntry { e[1].Offset++; return e }), wire.Malformed, errPackOffset},
		{"sealed length not plain + 40", pair, edit(func(e []PackEntry) []PackEntry { e[1].SealedLen--; return e }), wire.Malformed, errPackSealedLen},
		{"plain length 0", []packTestFrame{a, {id: b.id}}, nil, wire.Malformed, errPackPlainLen},
		{"plain length above 16 MiB", pair, edit(func(e []PackEntry) []PackEntry { e[1].PlainLen = MaxChunkSize + 1; return e }), wire.TooLarge, wire.ErrOverCap},
		{"chunk id twice", []packTestFrame{a, a}, nil, wire.Malformed, errPackDuplicate},
		{"a frame the footer does not list", pair, edit(func(e []PackEntry) []PackEntry { return e[:1] }), wire.Malformed, errPackLength},
		{"count above the entries", pair, func(e []PackEntry) []byte {
			f := packTestFooter(e)
			binary.BigEndian.PutUint32(f, 3)
			return f
		}, wire.Malformed, wire.ErrEndOfInput},
		{"byte after the last entry", pair, func(e []PackEntry) []byte { return append(packTestFooter(e), 0) }, wire.Malformed, wire.ErrTrailing},
		{"count above 65,536", pair, func(e []PackEntry) []byte {
			f := packTestFooter(e)
			binary.BigEndian.PutUint32(f, packMaxEntries+1)
			return f
		}, wire.TooLarge, wire.ErrOverCap},
		{"frame does not hash to its chunk id", []packTestFrame{{id: a.id, plain: b.plain}}, nil, wire.Malformed, ErrChunkIDMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := OpenPack(packTestBuild(t, c.frames, c.footer), objTestVaultKey())
			if p != nil {
				t.Fatal("got a pack with the refusal")
			}
			wantClass(t, err, c.class)
			if !errors.Is(err, c.reason) {
				t.Fatalf("error %v, want reason %v", err, c.reason)
			}
		})
	}
}

// TestPackHeaderVersions checks that OpenPack refuses a pack whose magic,
// format major, format minor or minReader is wrong, with the class each
// rule gives, before any key is derived.
// Rules: F-020, F-024, F-025, F-026, F-028, F-029, F-030, F-161.
// Break it by: in decodeObjectHeader, drop the check that the format minor
// equals the build level.
func TestPackHeaderVersions(t *testing.T) {
	file := packTestSmall(t)
	cases := []struct {
		name   string
		edit   func([]byte)
		class  wire.Class
		reason error
	}{
		{"segment magic", func(b []byte) { copy(b, "CCLG") }, wire.Malformed, errObjMagic},
		{"lower-case magic", func(b []byte) { b[0] = 'c' }, wire.Malformed, errObjMagic},
		{"format major 1", func(b []byte) { b[5] = 1 }, wire.Unsupported, errObjMajor},
		{"format minor 2", func(b []byte) { b[7] = 2 }, wire.Unsupported, ErrObjectOtherBuild},
		{"format minor 0", func(b []byte) { b[7] = 0 }, wire.Malformed, errObjMinReader},
		{"minReader 0", func(b []byte) { b[9] = 0 }, wire.Malformed, errObjMinReader},
		{"minReader above minor", func(b []byte) { b[9] = 2 }, wire.Malformed, errObjMinReader},
		{"minReader above the build level", func(b []byte) { b[7], b[9] = 2, 2 }, wire.Unsupported, ErrNewerReader},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := slices.Clone(file)
			c.edit(b)
			_, err := OpenPack(b, objTestVaultKey())
			wantClass(t, err, c.class)
			if !errors.Is(err, c.reason) {
				t.Fatalf("error %v, want reason %v", err, c.reason)
			}
		})
	}
	for _, short := range [][]byte{nil, []byte("CCP"), []byte("CCPK\x00")} {
		if _, err := OpenPack(short, objTestVaultKey()); !errors.Is(err, wire.Malformed) {
			t.Fatalf("OpenPack(%q) = %v, want malformed", short, err)
		}
	}
}

// TestPackCapsBeforeAllocation checks that a pack over 32 MiB, a trailer
// above the largest footer, and a footer count above 65,536 are refused as
// too large, and that a footer whose count promises more entries than its
// bytes hold is refused before memory is set aside for them.
// Rules: F-006, F-007, F-090, F-098, F-160.
// Break it by: in decodePackFooter, make the entries slice before calling
// Count (the short footer with count 65,536 then allocates megabytes).
func TestPackCapsBeforeAllocation(t *testing.T) {
	big := make([]byte, PackMaxSize+1)
	copy(big, packTestSmall(t)[:ObjectHeaderSize])
	_, err := ParsePack(big)
	wantClass(t, err, wire.TooLarge)

	file := packTestSmall(t)
	binary.BigEndian.PutUint32(file[len(file)-4:], 0xffffffff)
	_, err = ParsePack(file)
	wantClass(t, err, wire.TooLarge)

	binary.BigEndian.PutUint32(file[len(file)-4:], packMinFooter-1)
	_, err = ParsePack(file)
	wantClass(t, err, wire.Malformed)
	if !errors.Is(err, errPackFooterShort) {
		t.Fatalf("footer of %d bytes: %v, want errPackFooterShort", packMinFooter-1, err)
	}

	over := binary.BigEndian.AppendUint32(nil, packMaxEntries+1)
	_, err = decodePackFooter(over, 1000)
	wantClass(t, err, wire.TooLarge)

	short := binary.BigEndian.AppendUint32(nil, packMaxEntries)
	n := allocatedBy(func() { _, err = decodePackFooter(short, 1000) })
	wantClass(t, err, wire.Malformed)
	if n > 64<<10 {
		t.Fatalf("a footer of 4 bytes with count 65,536 allocated %d bytes", n)
	}
}

// TestPackBuilderCaps checks that the encoder refuses an empty chunk, a
// chunk above 16 MiB and an empty pack, and closes the pack (ErrPackFull)
// before it would pass 32 MiB or 65,536 entries, so what it writes always
// opens.
// Rules: F-092, F-097, F-098, F-090, F-177.
// Break it by: in PackBuilder.Add, drop the size check (the second 16 MiB
// chunk is then added and the pack passes 32 MiB).
func TestPackBuilderCaps(t *testing.T) {
	vk := objTestVaultKey()
	newBuilder := func() *PackBuilder {
		b, err := NewPackBuilder(seal.TestOnlySource("format-pack-caps"), vk, objTestKeyID)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := newBuilder()
	if _, err := b.Add(nil); !errors.Is(err, ErrWouldBeRefused) {
		t.Fatalf("Add(empty) = %v", err)
	}
	if _, err := b.Add(make([]byte, MaxChunkSize+1)); !errors.Is(err, ErrWouldBeRefused) {
		t.Fatalf("Add(16 MiB + 1) = %v", err)
	}
	if _, err := b.Finish(); !errors.Is(err, ErrWouldBeRefused) {
		t.Fatalf("Finish with no chunk = %v", err)
	}
	if _, err := NewPackBuilder(seal.TestOnlySource("x"), vk, [16]byte{}); !errors.Is(err, ErrWouldBeRefused) {
		t.Fatalf("NewPackBuilder with a zero key id = %v", err)
	}

	b = newBuilder()
	first := make([]byte, MaxChunkSize)
	if _, err := b.Add(first); err != nil {
		t.Fatal(err)
	}
	second := make([]byte, MaxChunkSize)
	second[0] = 1
	if _, err := b.Add(second); !errors.Is(err, ErrPackFull) {
		t.Fatalf("second 16 MiB chunk = %v, want ErrPackFull", err)
	}
	file, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(file) > PackMaxSize {
		t.Fatalf("pack of %d bytes", len(file))
	}
	if _, err := OpenPack(file, vk); err != nil {
		t.Fatal(err)
	}

	b = newBuilder()
	var c [4]byte
	for i := range packMaxEntries {
		binary.BigEndian.PutUint32(c[:], uint32(i))
		if _, err := b.Add(c[:]); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	binary.BigEndian.PutUint32(c[:], packMaxEntries)
	if _, err := b.Add(c[:]); !errors.Is(err, ErrPackFull) {
		t.Fatalf("chunk 65,537 = %v, want ErrPackFull", err)
	}
	file, err = b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenPack(file, vk)
	if err != nil || len(p.Entries) != packMaxEntries {
		t.Fatalf("pack of 65,536 chunks: %v", err)
	}
	if _, err := b.Add(c[:]); err == nil {
		t.Fatal("Add after Finish succeeded")
	}
}

// TestOpenPackFrame checks the reader of one chunk by its offset: a frame
// that does not authenticate is "not authentic" (the caller makes it "not
// delivered" for a pack it has not checked against its name), a frame
// whose plaintext does not hash to the expected chunk id is malformed, and
// frames of impossible lengths are refused before any key work.
// Rules: F-010, F-045, F-047, F-048, F-094, F-095, F-163.
// Break it by: in openPackFrame, return the plaintext without recomputing
// its chunk id.
func TestOpenPackFrame(t *testing.T) {
	vk := objTestVaultKey()
	a := packTestFrameOf(t, []byte("first chunk"))
	b := packTestFrameOf(t, []byte("second chunk"))
	file := packTestBuild(t, []packTestFrame{{id: a.id, plain: b.plain}}, nil)
	h, err := decodeObjectHeader(file, packMagic)
	if err != nil {
		t.Fatal(err)
	}
	frame := file[ObjectHeaderSize : ObjectHeaderSize+len(b.plain)+seal.Overhead]
	n := uint32(len(frame))
	_, err = OpenPackFrame(h, vk, a.id, n, frame)
	wantClass(t, err, wire.Malformed)
	if !errors.Is(err, ErrChunkIDMismatch) {
		t.Fatalf("error %v, want ErrChunkIDMismatch", err)
	}
	_, err = OpenPackFrame(h, vk, b.id, n, frame)
	wantClass(t, err, wire.NotAuthentic)
	_, err = OpenPackFrame(h, vk, a.id, seal.Overhead, frame[:seal.Overhead])
	wantClass(t, err, wire.Malformed)
	_, err = OpenPackFrame(h, vk, a.id, MaxChunkSize+seal.Overhead+1, make([]byte, MaxChunkSize+seal.Overhead+1))
	wantClass(t, err, wire.TooLarge)
	// A short read, of any length, is an end of input that the caller
	// treats as "not delivered" (F-163); a longer frame is malformed.
	for _, short := range []int{0, 30, len(frame) - 1} {
		_, err = OpenPackFrame(h, vk, a.id, n, frame[:short])
		wantClass(t, err, wire.Malformed)
		if !errors.Is(err, wire.ErrEndOfInput) {
			t.Fatalf("frame of %d of %d bytes: %v, want ErrEndOfInput", short, n, err)
		}
	}
	_, err = OpenPackFrame(h, vk, a.id, n, append(slices.Clone(frame), 0))
	if !errors.Is(err, wire.ErrTrailing) {
		t.Fatalf("frame one byte longer: %v, want ErrTrailing", err)
	}
}

// TestOpenPackFooter checks the footer-only opener that verified dedup runs
// on each pack it reuses (design M2 4.4). It gives the header and entries
// that OpenPack gives. It opens no frame, so a pack with a changed bit in
// any frame, or with a frame whose plaintext does not hash to its chunk
// id, still gives its entries. It refuses a changed bit anywhere outside
// the frames, any cut, an added byte and another vault key, with a typed
// error and no entries, and it refuses a footer that authenticates but
// breaks one rule of the footer index with that rule's class.
// Rules: F-008, F-048, F-087, F-089, F-090, F-091, F-092, F-093.
// Break it by: in OpenPackFooter, open every frame as OpenPack does (a pack
// with a changed frame byte is then refused).
func TestOpenPackFooter(t *testing.T) {
	vk := objTestVaultKey()
	file := packTestSmall(t)
	p, err := OpenPack(file, vk)
	if err != nil {
		t.Fatal(err)
	}
	h, entries, err := OpenPackFooter(file, vk)
	if err != nil || h != p.Header || !slices.Equal(entries, p.Entries) {
		t.Fatalf("OpenPackFooter = %+v, %+v, %v; want OpenPack's header and entries", h, entries, err)
	}

	last := entries[len(entries)-1]
	framesEnd := int(last.Offset) + int(last.SealedLen)
	for i := range file {
		for _, bit := range []byte{0x01, 0x80} {
			c := slices.Clone(file)
			c[i] ^= bit
			h, got, err := OpenPackFooter(c, vk)
			if i >= ObjectHeaderSize && i < framesEnd {
				if err != nil || h != p.Header || !slices.Equal(got, entries) {
					t.Fatalf("flipping bit %#x of frame byte %d: %+v, %v; want the entries", bit, i, got, err)
				}
				if _, err := OpenPack(c, vk); err == nil {
					t.Fatalf("OpenPack accepted a changed frame byte %d", i)
				}
				continue
			}
			if err == nil || got != nil || wire.ClassOf(err) == 0 {
				t.Fatalf("flipping bit %#x of byte %d outside the frames: %+v, %v", bit, i, got, err)
			}
		}
	}
	for n := range len(file) {
		if _, got, err := OpenPackFooter(file[:n], vk); err == nil || got != nil || wire.ClassOf(err) == 0 {
			t.Fatalf("pack cut to %d bytes: %+v, %v", n, got, err)
		}
	}
	if _, got, err := OpenPackFooter(append(slices.Clone(file), 0), vk); err == nil || got != nil {
		t.Fatalf("pack with a byte added: %+v, %v", got, err)
	}
	if _, got, err := OpenPackFooter(file, objTestOtherKey()); !errors.Is(err, wire.NotAuthentic) || got != nil {
		t.Fatalf("pack under another vault key: %+v, %v; want not authentic", got, err)
	}

	a := packTestFrameOf(t, []byte("first chunk"))
	b := packTestFrameOf(t, []byte("second chunk"))
	mismatch := packTestBuild(t, []packTestFrame{{id: a.id, plain: b.plain}}, nil)
	if _, err := OpenPack(mismatch, vk); !errors.Is(err, ErrChunkIDMismatch) {
		t.Fatalf("OpenPack of a frame that does not hash to its id: %v", err)
	}
	if _, got, err := OpenPackFooter(mismatch, vk); err != nil || len(got) != 1 || got[0].ChunkID != a.id {
		t.Fatalf("OpenPackFooter of a frame that does not hash to its id: %+v, %v; want its entry", got, err)
	}

	pair := []packTestFrame{a, b}
	edit := func(f func([]PackEntry) []PackEntry) func([]PackEntry) []byte {
		return func(e []PackEntry) []byte { return packTestFooter(f(slices.Clone(e))) }
	}
	cases := []struct {
		name   string
		frames []packTestFrame
		footer func([]PackEntry) []byte
		class  wire.Class
		reason error
	}{
		{"no entries", pair, func([]PackEntry) []byte { return make([]byte, 4+packEntrySize) }, wire.Malformed, errPackFooterEmpty},
		{"first offset not 42", pair, edit(func(e []PackEntry) []PackEntry { e[0].Offset = 43; return e }), wire.Malformed, errPackOffset},
		{"gap between frames", pair, edit(func(e []PackEntry) []PackEntry { e[1].Offset++; return e }), wire.Malformed, errPackOffset},
		{"sealed length not plain + 40", pair, edit(func(e []PackEntry) []PackEntry { e[1].SealedLen--; return e }), wire.Malformed, errPackSealedLen},
		{"plain length 0", []packTestFrame{a, {id: b.id}}, nil, wire.Malformed, errPackPlainLen},
		{"plain length above 16 MiB", pair, edit(func(e []PackEntry) []PackEntry { e[1].PlainLen = MaxChunkSize + 1; return e }), wire.TooLarge, wire.ErrOverCap},
		{"chunk id twice", []packTestFrame{a, a}, nil, wire.Malformed, errPackDuplicate},
		{"a frame the footer does not list", pair, edit(func(e []PackEntry) []PackEntry { return e[:1] }), wire.Malformed, errPackLength},
		{"byte after the last entry", pair, func(e []PackEntry) []byte { return append(packTestFooter(e), 0) }, wire.Malformed, wire.ErrTrailing},
		{"count above 65,536", pair, func(e []PackEntry) []byte {
			f := packTestFooter(e)
			binary.BigEndian.PutUint32(f, packMaxEntries+1)
			return f
		}, wire.TooLarge, wire.ErrOverCap},
	}
	for _, c := range cases {
		_, got, err := OpenPackFooter(packTestBuild(t, c.frames, c.footer), vk)
		if got != nil {
			t.Fatalf("%s: entries with the refusal", c.name)
		}
		wantClass(t, err, c.class)
		if !errors.Is(err, c.reason) {
			t.Fatalf("%s: error %v, want reason %v", c.name, err, c.reason)
		}
	}
}
