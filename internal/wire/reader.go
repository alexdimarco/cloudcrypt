// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"encoding/binary"
	"fmt"
)

// Reader decodes values from a byte slice, front to back, without copying
// or allocating. Every method either reads its whole value and advances, or
// returns an *Error and leaves the Reader where it was, with the zero value
// (F-008). Slices it returns alias the input, with their capacity cut to
// their length so an append cannot write into the input.
//
// A Reader is not safe for concurrent use.
type Reader struct {
	buf  []byte
	off  int
	base int
}

// NewReader returns a Reader over b, with offsets counted from b's start.
func NewReader(b []byte) *Reader { return &Reader{buf: b} }

// NewReaderAt returns a Reader over b whose offsets, in errors and from
// Offset, start at base: the offset of b inside the structure that holds
// it.
func NewReaderAt(b []byte, base int) *Reader { return &Reader{buf: b, base: base} }

// Offset returns the offset of the next byte to be read.
func (r *Reader) Offset() int { return r.base + r.off }

// Len returns the number of bytes not yet read.
func (r *Reader) Len() int { return len(r.buf) - r.off }

// take returns the next n bytes and advances, or refuses with end of input
// and stays where it was.
func (r *Reader) take(n int) ([]byte, error) {
	if n > r.Len() {
		return nil, refuse(Malformed, r.Offset(), ErrEndOfInput)
	}
	b := r.buf[r.off : r.off+n : r.off+n]
	r.off += n
	return b, nil
}

// U8 reads one byte.
func (r *Reader) U8() (uint8, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

// U16 reads a big-endian uint16 (F-001).
func (r *Reader) U16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// U32 reads a big-endian uint32 (F-001).
func (r *Reader) U32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

// U64 reads a big-endian uint64 (F-001).
func (r *Reader) U64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// I64 reads a big-endian two's complement int64 (F-001).
func (r *Reader) I64() (int64, error) {
	v, err := r.U64()
	return int64(v), err
}

// maxVarintLen is the longest varint the specification allows (F-002).
const maxVarintLen = 9

// Varint reads an unsigned LEB128 varint (F-002). It refuses, as Malformed,
// a varint that is not minimal (F-003), one whose ninth byte still has its
// continuation bit, which is longer than 9 bytes (F-004), and one that runs
// past the end (ErrEndOfInput). Nine 7-bit groups hold at most 63 bits, so
// every value it returns is below 2^63.
func (r *Reader) Varint() (uint64, error) {
	var v uint64
	for i := range maxVarintLen {
		if i >= r.Len() {
			return 0, refuse(Malformed, r.Offset(), ErrEndOfInput)
		}
		b := r.buf[r.off+i]
		v |= uint64(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			if b == 0 && i > 0 {
				return 0, refuse(Malformed, r.Offset(), ErrNonMinimal)
			}
			r.off += i + 1
			return v, nil
		}
	}
	return 0, refuse(Malformed, r.Offset(), ErrVarintTooLong)
}

// Bytes reads the next n bytes, a fixed-length field. The result aliases
// the input. A negative n is ErrInvalidArgument.
func (r *Reader) Bytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("%w: length %d", ErrInvalidArgument, n)
	}
	return r.take(n)
}

// Copy fills dst with the next len(dst) bytes, as for a fixed-size id read
// into an array. On a refusal dst is unchanged.
func (r *Reader) Copy(dst []byte) error {
	b, err := r.take(len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

// length reads a length in the given form without advancing, and returns
// it with the number of bytes it takes.
func (r *Reader) length(form LenForm) (uint64, int, error) {
	peek := *r
	var v uint64
	var err error
	switch form {
	case LenU8:
		var x uint8
		x, err = peek.U8()
		v = uint64(x)
	case LenU16:
		var x uint16
		x, err = peek.U16()
		v = uint64(x)
	case LenU32:
		var x uint32
		x, err = peek.U32()
		v = uint64(x)
	case LenVarint:
		v, err = peek.Varint()
	default:
		return 0, 0, fmt.Errorf("%w: length form %d", ErrInvalidArgument, form)
	}
	if err != nil {
		return 0, 0, err
	}
	return v, peek.off - r.off, nil
}

// Prefixed reads a length in the given form, then that many bytes (F-006).
// Before reading the value it refuses a length above max as TooLarge, and
// then a length above the bytes that remain as Malformed (ErrEndOfInput),
// so a hostile length is never trusted. The result aliases the input. A
// negative max or an unknown form is ErrInvalidArgument.
func (r *Reader) Prefixed(form LenForm, max int) ([]byte, error) {
	if max < 0 {
		return nil, fmt.Errorf("%w: cap %d", ErrInvalidArgument, max)
	}
	n, hdr, err := r.length(form)
	if err != nil {
		return nil, err
	}
	if n > uint64(max) {
		return nil, refuse(TooLarge, r.Offset(), ErrOverCap)
	}
	if n > uint64(r.Len()-hdr) {
		return nil, refuse(Malformed, r.Offset(), ErrEndOfInput)
	}
	r.off += hdr
	return r.take(int(n))
}

// Count checks the count n of a list that follows, before any entry is read
// or any memory is set aside for it (F-006). It refuses n above max as
// TooLarge, and n times minEntry, the smallest possible entry size, above
// the bytes that remain as Malformed (ErrEndOfInput). It reads nothing, and
// returns n as an int. A negative max or minEntry is ErrInvalidArgument.
func (r *Reader) Count(n uint64, max, minEntry int) (int, error) {
	if max < 0 || minEntry < 0 {
		return 0, fmt.Errorf("%w: cap %d, entry size %d", ErrInvalidArgument, max, minEntry)
	}
	if n > uint64(max) {
		return 0, refuse(TooLarge, r.Offset(), ErrOverCap)
	}
	if minEntry > 0 && n > uint64(r.Len()/minEntry) {
		return 0, refuse(Malformed, r.Offset(), ErrEndOfInput)
	}
	return int(n), nil
}

// Rest reads every byte that remains, as for records that fill the rest of
// a segment body (F-115). The result aliases the input.
func (r *Reader) Rest() []byte {
	b, _ := r.take(r.Len())
	return b
}

// End refuses, as Malformed (ErrTrailing), any byte that remains: every
// structure has an exact end (F-010).
func (r *Reader) End() error {
	if r.Len() != 0 {
		return refuse(Malformed, r.Offset(), ErrTrailing)
	}
	return nil
}
