// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Caps and sizes of section 5.
const (
	// PackMaxSize is the largest pack file (F-098).
	PackMaxSize = 32 << 20
	// MaxChunkSize is the largest chunk, in plain bytes (F-092).
	MaxChunkSize = 16 << 20

	packMaxEntries  = 65536 // footer entries (F-090)
	packEntrySize   = 48    // chunk id, offset, sealed length, plain length
	packTrailerSize = 4
	packMinFooter   = 4 + packEntrySize + seal.Overhead
	packMaxFooter   = 4 + packEntrySize*packMaxEntries + seal.Overhead
	packMinFrame    = 1 + seal.Overhead

	packFrameADLabel  = "cc0/ad/frame"
	packFooterADLabel = "cc0/ad/footer"
)

// Errors a caller tells apart with errors.Is.
var (
	// ErrPackFull means a chunk would take the pack past its size cap or its
	// footer cap; the writer finishes this pack and starts another (F-097).
	ErrPackFull = errors.New("format: the pack is full")
	// ErrChunkIDMismatch means a chunk's plaintext does not hash to the chunk
	// id that named it. Its class is Malformed; it makes only that chunk
	// unreadable (F-095).
	ErrChunkIDMismatch = errors.New("chunk does not hash to its chunk id")
)

// Reasons for refusing a pack.
var (
	errPackShort       = errors.New("pack shorter than its header and trailer")
	errPackFooterShort = errors.New("footer length below the smallest footer")
	errPackNoFrames    = errors.New("footer length leaves no room for a frame")
	errPackFooterEmpty = errors.New("footer lists no chunk")
	errPackPlainLen    = errors.New("chunk of plain length 0")
	errPackSealedLen   = errors.New("sealed length is not plain length + 40")
	errPackOffset      = errors.New("frame offset does not follow the previous frame")
	errPackDuplicate   = errors.New("chunk id twice in one pack")
	errPackLength      = errors.New("frames do not end where the footer starts")
	errPackFinished    = errors.New("format: pack builder already finished")
	errPackTailArgs    = errors.New("head, tail and size cannot be one pack's")
)

// ChunkID is a chunk's id: HMAC-SHA256 of its plaintext under the chunk-id
// key of the vault key that seals it (F-045).
type ChunkID [32]byte

// ChunkIDOf returns the chunk id of chunk under vaultKey (F-045).
func ChunkIDOf(vaultKey *seal.Key, chunk []byte) (ChunkID, error) {
	k, err := seal.ChunkIDKey(vaultKey)
	if err != nil {
		return ChunkID{}, fmt.Errorf("format: %w", err)
	}
	defer k.Wipe()
	id, err := seal.ChunkID(&k, chunk)
	return ChunkID(id), err
}

// PackEntry is one entry of a pack's footer index (F-090).
type PackEntry struct {
	ChunkID   ChunkID
	Offset    uint64 // of the frame, from the start of the file
	SealedLen uint32 // PlainLen + 40
	PlainLen  uint32
}

// Pack is a pack whose footer and every frame authenticated.
type Pack struct {
	Header  ObjectHeader
	Entries []PackEntry
}

// PackLayout is a pack read outside its sealed values: the header, the
// frames as one run of bytes, and the sealed footer (F-093).
type PackLayout struct {
	Header ObjectHeader
	Frames []byte // offsets 42 to the footer's start
	Footer []byte // the sealed footer
}

// ParsePack reads a pack's bytes outside its sealed values (F-178): the
// size cap (F-098), the header (F-087), and the trailer, whose footer
// length must leave room for at least one frame (F-089, F-092). It derives
// no key. The layout aliases file.
func ParsePack(file []byte) (*PackLayout, error) {
	if len(file) > PackMaxSize {
		return nil, refusal(wire.TooLarge, PackMaxSize, wire.ErrOverCap)
	}
	h, err := decodeObjectHeader(file, packMagic)
	if err != nil {
		return nil, err
	}
	avail := len(file) - ObjectHeaderSize - packTrailerSize
	if avail < 0 {
		return nil, refusal(wire.Malformed, ObjectHeaderSize, errPackShort)
	}
	trailer := wire.NewReaderAt(file[len(file)-packTrailerSize:], len(file)-packTrailerSize)
	n, err := trailer.U32()
	if err != nil {
		return nil, err
	}
	switch {
	case n < packMinFooter:
		return nil, refusal(wire.Malformed, trailer.Offset()-packTrailerSize, errPackFooterShort)
	case n > packMaxFooter:
		return nil, refusal(wire.TooLarge, trailer.Offset()-packTrailerSize, wire.ErrOverCap)
	case int64(avail)-int64(n) < packMinFrame:
		return nil, refusal(wire.Malformed, trailer.Offset()-packTrailerSize, errPackNoFrames)
	}
	framesLen := avail - int(n)
	body := wire.NewReaderAt(file[ObjectHeaderSize:len(file)-packTrailerSize], ObjectHeaderSize)
	frames, err := body.Bytes(framesLen)
	if err != nil {
		return nil, err
	}
	return &PackLayout{Header: h, Frames: frames, Footer: body.Rest()}, nil
}

// OpenPack reads and verifies a whole pack under vaultKey, the vault key
// its header's key id names (F-042): its layout, its footer, which must
// authenticate (F-048) and follow F-090 to F-092, and every frame, each of
// which must authenticate and hash to its chunk id (F-095). Any failure
// refuses the whole pack, with no partial result.
func OpenPack(file []byte, vaultKey *seal.Key) (*Pack, error) {
	h, entries, err := OpenPackFooter(file, vaultKey)
	if err != nil {
		return nil, err
	}
	pk, idk, err := packFrameKeys(vaultKey, h)
	if err != nil {
		return nil, err
	}
	defer pk.Wipe()
	defer idk.Wipe()
	for _, e := range entries {
		frame := file[e.Offset : e.Offset+uint64(e.SealedLen)]
		if _, err := openPackFrame(&pk, &idk, e.ChunkID, frame, int(e.Offset)); err != nil {
			return nil, err
		}
	}
	return &Pack{Header: h, Entries: entries}, nil
}

// OpenPackFooter checks a whole pack outside its frames under vaultKey, the
// vault key its header's key id names (F-042): its layout, header and
// trailer (ParsePack), and its footer, which must authenticate (F-048) and
// follow F-090 to F-092, so its entries tile the frames exactly (F-089). It
// opens no frame, so a frame that does not authenticate or does not hash to
// its chunk id is not found here; OpenPack finds it. Any failure refuses the
// pack with no partial result; the refusal is the one OpenPack gives.
//
// It is the check that verified dedup runs, once per commit, on every pack
// it reuses a chunk from (F-096; design M2 4.4). Of F-096's conditions it
// checks one: the pack's footer authenticates. The caller checks the
// others: that the pack is present and file is all of its bytes, which hash
// to the pack id the chunk-list entry names (wire.ObjectIDOf); that the
// returned entries list the chunk id with the same offset, sealed length
// and plain length as the entry it reuses; and that the returned header's
// key id is the key under which it computed the chunk id. If any check
// fails, the writer stores the chunk again.
func OpenPackFooter(file []byte, vaultKey *seal.Key) (ObjectHeader, []PackEntry, error) {
	lay, err := ParsePack(file)
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	entries, err := openPackFooter(vaultKey, lay.Header, file[:ObjectHeaderSize], lay.Footer, ObjectHeaderSize+len(lay.Frames))
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	return lay.Header, entries, nil
}

// openPackFooter opens footer, a pack's sealed footer that starts at offset
// footerAt, under the footer key of h's salt, with the associated data that
// binds header, the pack's first 42 bytes (F-048, F-090), and decodes its
// entries for frames that take the bytes from 42 to footerAt (F-089).
func openPackFooter(vaultKey *seal.Key, h ObjectHeader, header, footer []byte, footerAt int) ([]PackEntry, error) {
	fk, err := seal.FileKey(vaultKey, h.Salt[:], seal.PurposeFooter)
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	defer fk.Wipe()
	plain, err := seal.Open(&fk, footer, headerAD(packFooterADLabel, header))
	if err != nil {
		return nil, openRefusal(footerAt, err)
	}
	return decodePackFooter(plain, footerAt-ObjectHeaderSize)
}

// OpenPackFooterTail is OpenPackFooter for a pack of size bytes of which the
// caller kept only the first bytes and the last, as when it streams the
// pack through SHA-256 to check it against its name and never holds it
// whole (F-096; the M2 slice 5 plan's S5-7). head is the pack's first 42
// bytes, or all of a pack shorter than that; tail is its last len(tail)
// bytes, and holds at least the trailer and the sealed footer. Given those,
// it gives the header, entries and refusal that OpenPackFooter gives the
// whole pack, by the same checks in the same order, with the same classes
// and offsets. A check that needs no more of the tail than it holds still
// refuses first, as OpenPackFooter's would: the size cap, the header, the
// size against the header and trailer, and, once the tail holds the
// trailer, the footer length the trailer names. Only once those pass is a
// tail that does not reach back to the start of the trailer, or of the
// footer the trailer names, refused as malformed with wire.ErrEndOfInput,
// at that start. A head shorter than 42 bytes gets the header's refusal of
// those bytes, even where size holds a header. A negative size, a size
// below either slice's length, or a head longer than 42 bytes cannot be
// one pack's, and is refused as malformed, not as a caller's mistake: a
// size and a tail that disagree can be those of a file that changed
// between the reading of its size and of its bytes, and on any refusal
// the writer stores the chunk again (F-096). It checks every length and
// offset against size and len(tail) before it slices, so no input makes it
// panic.
func OpenPackFooterTail(head []byte, tail []byte, size int64, vaultKey *seal.Key) (ObjectHeader, []PackEntry, error) {
	switch {
	case size > PackMaxSize:
		return ObjectHeader{}, nil, refusal(wire.TooLarge, PackMaxSize, wire.ErrOverCap)
	case size < 0 || len(head) > ObjectHeaderSize || int64(len(head)) > size || int64(len(tail)) > size:
		return ObjectHeader{}, nil, refusal(wire.Malformed, -1, errPackTailArgs)
	}
	h, err := decodeObjectHeader(head, packMagic)
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	// The header decoded, so head is its 42 bytes; size, at most 32 MiB
	// and not below them, fits an int.
	end := int(size)
	avail := end - ObjectHeaderSize - packTrailerSize
	if avail < 0 {
		return ObjectHeader{}, nil, refusal(wire.Malformed, ObjectHeaderSize, errPackShort)
	}
	trailerAt := end - packTrailerSize
	if len(tail) < packTrailerSize {
		return ObjectHeader{}, nil, refusal(wire.Malformed, trailerAt, wire.ErrEndOfInput)
	}
	n, err := wire.NewReaderAt(tail[len(tail)-packTrailerSize:], trailerAt).U32()
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	switch {
	case n < packMinFooter:
		return ObjectHeader{}, nil, refusal(wire.Malformed, trailerAt, errPackFooterShort)
	case n > packMaxFooter:
		return ObjectHeader{}, nil, refusal(wire.TooLarge, trailerAt, wire.ErrOverCap)
	case int64(avail)-int64(n) < packMinFrame:
		return ObjectHeader{}, nil, refusal(wire.Malformed, trailerAt, errPackNoFrames)
	}
	// n is at most the largest footer, and the frames take at least one
	// frame's bytes before it, so footerAt is above 42 and below trailerAt.
	footerAt := trailerAt - int(n)
	if len(tail) < packTrailerSize+int(n) {
		return ObjectHeader{}, nil, refusal(wire.Malformed, footerAt, wire.ErrEndOfInput)
	}
	footer := tail[len(tail)-packTrailerSize-int(n) : len(tail)-packTrailerSize]
	entries, err := openPackFooter(vaultKey, h, head, footer, footerAt)
	if err != nil {
		return ObjectHeader{}, nil, err
	}
	return h, entries, nil
}

// OpenPackFrame opens one frame read by its offset and sealed length,
// without the footer (F-094): it authenticates the frame under the pack
// key with the chunk id as associated data (F-048) and checks that the
// plaintext hashes to that chunk id (F-095). h is the pack's decoded
// header, and id and sealedLen come from the chunk-list or footer entry.
// A frame shorter than sealedLen is a short read, refused as Malformed with
// wire.ErrEndOfInput; a longer one is Malformed with wire.ErrTrailing. A
// caller that has not checked the pack's bytes against its name treats
// both a short read and a frame that does not authenticate (NotAuthentic)
// as "not delivered" (F-163).
func OpenPackFrame(h ObjectHeader, vaultKey *seal.Key, id ChunkID, sealedLen uint32, frame []byte) ([]byte, error) {
	switch {
	case uint64(sealedLen) > MaxChunkSize+seal.Overhead:
		return nil, refusal(wire.TooLarge, -1, wire.ErrOverCap)
	case sealedLen < packMinFrame:
		return nil, refusal(wire.Malformed, -1, errPackPlainLen)
	case len(frame) < int(sealedLen):
		return nil, refusal(wire.Malformed, -1, wire.ErrEndOfInput)
	case len(frame) > int(sealedLen):
		return nil, refusal(wire.Malformed, -1, wire.ErrTrailing)
	}
	pk, idk, err := packFrameKeys(vaultKey, h)
	if err != nil {
		return nil, err
	}
	defer pk.Wipe()
	defer idk.Wipe()
	return openPackFrame(&pk, &idk, id, frame, -1)
}

// packFrameKeys derives a pack's frame key and its vault key's chunk-id
// key.
func packFrameKeys(vaultKey *seal.Key, h ObjectHeader) (seal.Key, seal.Key, error) {
	pk, err := seal.FileKey(vaultKey, h.Salt[:], seal.PurposePack)
	if err != nil {
		return seal.Key{}, seal.Key{}, fmt.Errorf("format: %w", err)
	}
	idk, err := seal.ChunkIDKey(vaultKey)
	if err != nil {
		pk.Wipe()
		return seal.Key{}, seal.Key{}, fmt.Errorf("format: %w", err)
	}
	return pk, idk, nil
}

// openPackFrame opens a frame at offset off and re-checks its chunk id.
func openPackFrame(pk, idk *seal.Key, id ChunkID, frame []byte, off int) ([]byte, error) {
	plain, err := seal.Open(pk, frame, packFrameAD(id))
	if err != nil {
		return nil, openRefusal(off, err)
	}
	got, err := seal.ChunkID(idk, plain)
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	if ChunkID(got) != id {
		return nil, refusal(wire.Malformed, off, ErrChunkIDMismatch)
	}
	return plain, nil
}

// packFrameAD returns a frame's associated data: "cc0/ad/frame" || chunk
// id (F-048, F-050).
func packFrameAD(id ChunkID) []byte {
	return append([]byte(packFrameADLabel), id[:]...)
}

// openRefusal turns a failed seal.Open into the one "not authentic"
// refusal (F-009). Errors that are not about the input, such as a nil key,
// are returned as they are.
func openRefusal(off int, err error) error {
	if errors.Is(err, seal.ErrAuth) || errors.Is(err, seal.ErrSealedTooShort) {
		return refusal(wire.NotAuthentic, off, seal.ErrAuth)
	}
	return fmt.Errorf("format: %w", err)
}

// decodePackFooter decodes a footer plaintext (F-090) for a pack whose
// frames take framesLen bytes. Entries must tile the frames from offset 42
// with no gap (F-089, F-091), each sealed length must be its plain length
// + 40, plain lengths are 1 to 16 MiB (F-092), and chunk ids are unique.
// Offsets in its errors count from the start of the plaintext.
func decodePackFooter(plain []byte, framesLen int) ([]PackEntry, error) {
	r := wire.NewReader(plain)
	c, err := r.U32()
	if err != nil {
		return nil, err
	}
	if c == 0 {
		return nil, refusal(wire.Malformed, 0, errPackFooterEmpty)
	}
	n, err := r.Count(uint64(c), packMaxEntries, packEntrySize)
	if err != nil {
		return nil, err
	}
	entries := make([]PackEntry, n)
	seen := make(map[ChunkID]struct{}, n)
	next := uint64(ObjectHeaderSize)
	for i := range entries {
		at := r.Offset()
		e := &entries[i]
		if err := r.Copy(e.ChunkID[:]); err != nil {
			return nil, err
		}
		if e.Offset, err = r.U64(); err != nil {
			return nil, err
		}
		if e.SealedLen, err = r.U32(); err != nil {
			return nil, err
		}
		if e.PlainLen, err = r.U32(); err != nil {
			return nil, err
		}
		switch {
		case e.PlainLen == 0:
			return nil, refusal(wire.Malformed, at, errPackPlainLen)
		case e.PlainLen > MaxChunkSize:
			return nil, refusal(wire.TooLarge, at, wire.ErrOverCap)
		case e.SealedLen != e.PlainLen+seal.Overhead:
			return nil, refusal(wire.Malformed, at, errPackSealedLen)
		case e.Offset != next:
			return nil, refusal(wire.Malformed, at, errPackOffset)
		}
		if _, dup := seen[e.ChunkID]; dup {
			return nil, refusal(wire.Malformed, at, errPackDuplicate)
		}
		seen[e.ChunkID] = struct{}{}
		next += uint64(e.SealedLen)
	}
	if err := r.End(); err != nil {
		return nil, err
	}
	if next != ObjectHeaderSize+uint64(framesLen) {
		return nil, refusal(wire.Malformed, r.Offset(), errPackLength)
	}
	return entries, nil
}

// PackBuilder writes one pack, chunk by chunk (section 5). It checks each
// chunk before sealing it and refuses one a reader would refuse (F-177);
// it reports ErrPackFull before the pack would pass its size cap or its
// footer cap (F-097). A PackBuilder is not safe for concurrent use.
type PackBuilder struct {
	src     *seal.Source
	header  []byte
	pk      seal.Key // frame key
	fk      seal.Key // footer key
	idk     seal.Key // chunk-id key
	buf     []byte   // header and frames so far
	entries []PackEntry
	index   map[ChunkID]int
	done    bool
}

// NewPackBuilder starts a pack sealed under vaultKey, whose id is keyID,
// with a fresh salt drawn from src (F-087).
func NewPackBuilder(src *seal.Source, vaultKey *seal.Key, keyID [16]byte) (*PackBuilder, error) {
	if keyID == ([16]byte{}) {
		return nil, fmt.Errorf("%w: key id is all zero", ErrWouldBeRefused)
	}
	if vaultKey == nil {
		return nil, fmt.Errorf("format: %w", seal.ErrNilKey)
	}
	salt, err := src.Salt()
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	h := newObjectHeader(keyID, salt)
	b := &PackBuilder{src: src, index: make(map[ChunkID]int)}
	b.buf = appendObjectHeader(nil, packMagic, h)
	b.header = b.buf[:ObjectHeaderSize:ObjectHeaderSize]
	if b.pk, b.idk, err = packFrameKeys(vaultKey, h); err != nil {
		return nil, err
	}
	if b.fk, err = seal.FileKey(vaultKey, salt[:], seal.PurposeFooter); err != nil {
		b.wipe()
		return nil, fmt.Errorf("format: %w", err)
	}
	return b, nil
}

// packFooterSealed is the sealed length of a footer of n entries.
func packFooterSealed(n int) int { return 4 + packEntrySize*n + seal.Overhead }

// Size returns the length the pack would have if Finish were called now.
func (b *PackBuilder) Size() int {
	return len(b.buf) + packFooterSealed(len(b.entries)) + packTrailerSize
}

// Add seals chunk as the next frame and returns its footer entry. A chunk
// already in this pack is not stored again; its entry is returned. Add
// refuses an empty chunk or one above 16 MiB with ErrWouldBeRefused, and
// returns ErrPackFull, adding nothing, when the chunk would take the pack
// past 32 MiB or 65,536 entries.
func (b *PackBuilder) Add(chunk []byte) (PackEntry, error) {
	if b.done {
		return PackEntry{}, errPackFinished
	}
	if len(chunk) == 0 || len(chunk) > MaxChunkSize {
		return PackEntry{}, fmt.Errorf("%w: chunk of %d bytes", ErrWouldBeRefused, len(chunk))
	}
	raw, err := seal.ChunkID(&b.idk, chunk)
	if err != nil {
		return PackEntry{}, fmt.Errorf("format: %w", err)
	}
	id := ChunkID(raw)
	if i, ok := b.index[id]; ok {
		return b.entries[i], nil
	}
	n := len(b.entries) + 1
	if n > packMaxEntries || len(b.buf)+len(chunk)+seal.Overhead+packFooterSealed(n)+packTrailerSize > PackMaxSize {
		return PackEntry{}, ErrPackFull
	}
	sealed, err := seal.Seal(b.src, &b.pk, chunk, packFrameAD(id))
	if err != nil {
		return PackEntry{}, fmt.Errorf("format: %w", err)
	}
	e := PackEntry{ChunkID: id, Offset: uint64(len(b.buf)), SealedLen: uint32(len(sealed)), PlainLen: uint32(len(chunk))}
	b.buf = append(b.buf, sealed...)
	b.index[id] = len(b.entries)
	b.entries = append(b.entries, e)
	return e, nil
}

// Finish seals the footer, appends the trailer and returns the pack's
// bytes (F-089, F-090). It refuses a pack with no chunk (F-092). After
// Finish, the builder's keys are wiped and it accepts nothing more.
func (b *PackBuilder) Finish() ([]byte, error) {
	if b.done {
		return nil, errPackFinished
	}
	if len(b.entries) == 0 {
		return nil, fmt.Errorf("%w: a pack holds at least one chunk", ErrWouldBeRefused)
	}
	plain := make([]byte, 0, 4+packEntrySize*len(b.entries))
	plain = binary.BigEndian.AppendUint32(plain, uint32(len(b.entries)))
	for _, e := range b.entries {
		plain = append(plain, e.ChunkID[:]...)
		plain = binary.BigEndian.AppendUint64(plain, e.Offset)
		plain = binary.BigEndian.AppendUint32(plain, e.SealedLen)
		plain = binary.BigEndian.AppendUint32(plain, e.PlainLen)
	}
	sealed, err := seal.Seal(b.src, &b.fk, plain, headerAD(packFooterADLabel, b.header))
	if err != nil {
		return nil, fmt.Errorf("format: %w", err)
	}
	out := append(b.buf, sealed...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sealed)))
	b.wipe()
	b.done, b.buf, b.entries, b.index = true, nil, nil, nil
	return out, nil
}

// wipe clears the builder's keys.
func (b *PackBuilder) wipe() {
	b.pk.Wipe()
	b.fk.Wipe()
	b.idk.Wipe()
}
