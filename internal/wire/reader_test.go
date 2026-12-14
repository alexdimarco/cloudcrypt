// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

// wantRefusal fails t unless err is an *Error of class c with reason
// reason at offset off, and the class is the only one errors.Is matches.
func wantRefusal(t *testing.T, err error, c Class, reason error, off int) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got error %v, want a %v refusal (%v)", err, c, reason)
	}
	if e.Class != c || !errors.Is(err, c) {
		t.Fatalf("got class %v (%v), want %v", e.Class, err, c)
	}
	for k := Malformed; k <= Waiting; k++ {
		if k != c && errors.Is(err, k) {
			t.Fatalf("error %v also matches class %v", err, k)
		}
	}
	if !errors.Is(err, reason) {
		t.Fatalf("got reason %v, want %v", e.Err, reason)
	}
	if e.Offset != off {
		t.Fatalf("got offset %d, want %d (%v)", e.Offset, off, err)
	}
}

// wantUnmoved fails t unless r's offset is still want, as F-008 requires of
// a refused read (no partial result).
func wantUnmoved(t *testing.T, r *Reader, want int) {
	t.Helper()
	if got := r.Offset(); got != want {
		t.Fatalf("offset after a refused read is %d, want %d", got, want)
	}
}

// TestFixedWidthBigEndian checks that every fixed-width integer is read
// big-endian, the signed one as two's complement, and that each read
// advances by its width.
// Rules: F-001.
// Break it by: read with binary.LittleEndian in U16, U32 or U64, or convert
// I64 from U32 instead of U64.
func TestFixedWidthBigEndian(t *testing.T) {
	in := []byte{
		0x01,
		0x02, 0x03,
		0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
		0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	r := NewReader(in)
	if v, err := r.U8(); err != nil || v != 0x01 {
		t.Fatalf("U8 = %#x, %v; want 0x01", v, err)
	}
	if v, err := r.U16(); err != nil || v != 0x0203 {
		t.Fatalf("U16 = %#x, %v; want 0x0203", v, err)
	}
	if v, err := r.U32(); err != nil || v != 0x04050607 {
		t.Fatalf("U32 = %#x, %v; want 0x04050607", v, err)
	}
	if v, err := r.U64(); err != nil || v != 0x08090a0b0c0d0e0f {
		t.Fatalf("U64 = %#x, %v; want 0x08090a0b0c0d0e0f", v, err)
	}
	if v, err := r.I64(); err != nil || v != -2 {
		t.Fatalf("I64 = %d, %v; want -2", v, err)
	}
	if v, err := r.I64(); err != nil || v != math.MinInt64 {
		t.Fatalf("I64 = %d, %v; want MinInt64", v, err)
	}
	if r.Len() != 0 || r.Offset() != len(in) {
		t.Fatalf("after all reads Len = %d, Offset = %d; want 0, %d", r.Len(), r.Offset(), len(in))
	}
}

// TestFixedWidthEndOfInput checks that a fixed-width read that runs past
// the end is refused as malformed end of input, at the offset where it
// started, with the zero value and the Reader left unmoved.
// Rules: F-006, F-008.
// Break it by: in U32, return the value of the bytes that remain instead of
// refusing when fewer than 4 remain.
func TestFixedWidthEndOfInput(t *testing.T) {
	reads := map[string]func(*Reader) (uint64, error){
		"U8":  func(r *Reader) (uint64, error) { v, err := r.U8(); return uint64(v), err },
		"U16": func(r *Reader) (uint64, error) { v, err := r.U16(); return uint64(v), err },
		"U32": func(r *Reader) (uint64, error) { v, err := r.U32(); return uint64(v), err },
		"U64": func(r *Reader) (uint64, error) { v, err := r.U64(); return v, err },
		"I64": func(r *Reader) (uint64, error) { v, err := r.I64(); return uint64(v), err },
	}
	widths := map[string]int{"U8": 1, "U16": 2, "U32": 4, "U64": 8, "I64": 8}
	for name, read := range reads {
		for have := range widths[name] {
			in := append([]byte{0xaa}, bytes.Repeat([]byte{0xff}, have)...)
			r := NewReaderAt(in, 100)
			if _, err := r.U8(); err != nil {
				t.Fatal(err)
			}
			v, err := read(r)
			if v != 0 {
				t.Errorf("%s with %d bytes left returned %#x with its error", name, have, v)
			}
			wantRefusal(t, err, Malformed, ErrEndOfInput, 101)
			wantUnmoved(t, r, 101)
		}
	}
}

// TestVarintValid checks minimal varints of every length decode to their
// values, agree with encoding/binary's encoder, and advance by their length.
// Rules: F-002.
// Break it by: in Varint, shift each group by 8*i instead of 7*i.
func TestVarintValid(t *testing.T) {
	cases := []struct {
		in   []byte
		want uint64
	}{
		{[]byte{0x00}, 0},
		{[]byte{0x01}, 1},
		{[]byte{0x7f}, 127},
		{[]byte{0x80, 0x01}, 128},
		{[]byte{0xff, 0x7f}, 16383},
		{[]byte{0x80, 0x80, 0x01}, 16384},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, 1<<63 - 1},
	}
	for _, c := range cases {
		r := NewReader(append(bytes.Clone(c.in), 0xee))
		v, err := r.Varint()
		if err != nil || v != c.want {
			t.Fatalf("Varint(%x) = %d, %v; want %d", c.in, v, err, c.want)
		}
		if r.Offset() != len(c.in) {
			t.Fatalf("Varint(%x) advanced %d bytes, want %d", c.in, r.Offset(), len(c.in))
		}
		if enc := binary.AppendUvarint(nil, c.want); !bytes.Equal(enc, c.in) {
			t.Fatalf("test vector %x is not encoding/binary's form %x", c.in, enc)
		}
	}
	for shift := range 63 {
		for _, v := range []uint64{1 << shift, 1<<shift - 1, 1<<shift + 1} {
			if v >= 1<<63 {
				continue
			}
			enc := binary.AppendUvarint(nil, v)
			got, err := NewReader(enc).Varint()
			if err != nil || got != v {
				t.Fatalf("Varint(%x) = %d, %v; want %d", enc, got, err, v)
			}
		}
	}
}

// TestVarintNonMinimal checks that a varint whose last byte is 0x00, other
// than the single byte 0x00, is refused as malformed, though
// encoding/binary.Uvarint accepts it.
// Rules: F-003, F-008.
// Break it by: in Varint, drop the check that the last byte of a varint
// longer than one byte is not 0x00.
func TestVarintNonMinimal(t *testing.T) {
	for _, in := range [][]byte{
		{0x80, 0x00},
		{0xff, 0x00},
		{0x81, 0x80, 0x00},
		{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00},
	} {
		if _, n := binary.Uvarint(in); n != len(in) {
			t.Fatalf("encoding/binary refuses %x; the test needs a form it accepts", in)
		}
		r := NewReaderAt(in, 7)
		v, err := r.Varint()
		if v != 0 {
			t.Errorf("Varint(%x) returned %d with its error", in, v)
		}
		wantRefusal(t, err, Malformed, ErrNonMinimal, 7)
		wantUnmoved(t, r, 7)
	}
}

// TestVarintTooLongOrShort checks that a varint whose ninth byte still has
// its continuation bit is refused as too long (so no value of 2^63 or more
// is read), and that one that runs past the end is refused as end of
// input.
// Rules: F-002, F-004, F-008.
// Break it by: in Varint, allow ten bytes instead of nine, or treat running
// out of bytes as the end of the varint.
func TestVarintTooLongOrShort(t *testing.T) {
	for _, in := range [][]byte{
		bytes.Repeat([]byte{0xff}, 9),
		append(bytes.Repeat([]byte{0xff}, 9), 0x01),
		append(bytes.Repeat([]byte{0x80}, 9), 0x01),
	} {
		r := NewReader(in)
		_, err := r.Varint()
		wantRefusal(t, err, Malformed, ErrVarintTooLong, 0)
		wantUnmoved(t, r, 0)
	}
	for _, in := range [][]byte{{}, {0x80}, {0xff, 0xff}, bytes.Repeat([]byte{0x80}, 8)} {
		r := NewReader(in)
		_, err := r.Varint()
		wantRefusal(t, err, Malformed, ErrEndOfInput, 0)
		wantUnmoved(t, r, 0)
	}
}

// TestBytesAndCopy checks that fixed-length byte fields are read whole,
// that Bytes returns a slice an append cannot write through into the input,
// and that a field running past the end is refused unmoved.
// Rules: F-006, F-008.
// Break it by: in Bytes, return r.buf[r.off:end] without cutting its
// capacity, or return the bytes that remain when fewer than n do.
func TestBytesAndCopy(t *testing.T) {
	in := []byte("0123456789abcdef")
	r := NewReader(in)
	b, err := r.Bytes(4)
	if err != nil || string(b) != "0123" {
		t.Fatalf("Bytes(4) = %q, %v; want \"0123\"", b, err)
	}
	_ = append(b, 'X')
	if in[4] != '4' {
		t.Fatalf("append to a returned slice changed the input to %q", in)
	}
	var id [8]byte
	if err := r.Copy(id[:]); err != nil || string(id[:]) != "456789ab" {
		t.Fatalf("Copy = %q, %v; want \"456789ab\"", id, err)
	}
	if b, err := r.Bytes(0); err != nil || len(b) != 0 {
		t.Fatalf("Bytes(0) = %q, %v; want empty", b, err)
	}
	b, err = r.Bytes(5)
	if b != nil {
		t.Errorf("Bytes(5) returned %q with its error", b)
	}
	wantRefusal(t, err, Malformed, ErrEndOfInput, 12)
	wantUnmoved(t, r, 12)
	var big [5]byte
	wantRefusal(t, r.Copy(big[:]), Malformed, ErrEndOfInput, 12)
	if big != [5]byte{} {
		t.Errorf("refused Copy wrote %q into dst", big)
	}
	wantUnmoved(t, r, 12)
	if _, err := r.Bytes(-1); !errors.Is(err, ErrInvalidArgument) || ClassOf(err) != 0 {
		t.Errorf("Bytes(-1) = %v, want ErrInvalidArgument with no class", err)
	}
}

// TestPrefixedChecksCapFirst checks that a length-prefixed value is checked
// against its cap before the bytes that remain and before anything is
// read: a length above the cap is "too large" even when the bytes are not
// there, a length within the cap but above the bytes that remain is
// malformed, and both leave the Reader unmoved.
// Rules: F-006, F-008, F-160.
// Break it by: in Prefixed, check the length against the bytes that remain
// before the cap, or skip the cap check.
func TestPrefixedChecksCapFirst(t *testing.T) {
	huge := []byte{0x00, 0xff, 0xff, 0xff, 0xff}
	r := NewReader(huge)
	if _, err := r.U8(); err != nil {
		t.Fatal(err)
	}
	b, err := r.Prefixed(LenU32, 1<<20)
	if b != nil {
		t.Errorf("refused Prefixed returned %d bytes", len(b))
	}
	wantRefusal(t, err, TooLarge, ErrOverCap, 1)
	wantUnmoved(t, r, 1)

	over := append([]byte{0x00, 0x00, 0x00, 0x11}, make([]byte, 0x11)...)
	_, err = NewReader(over).Prefixed(LenU32, 0x10)
	wantRefusal(t, err, TooLarge, ErrOverCap, 0)

	short := []byte{0x00, 0x00, 0x00, 0x0a, 1, 2, 3}
	r = NewReader(short)
	_, err = r.Prefixed(LenU32, 0x10)
	wantRefusal(t, err, Malformed, ErrEndOfInput, 0)
	wantUnmoved(t, r, 0)

	_, err = NewReader([]byte{0x00, 0x00}).Prefixed(LenU32, 0x10)
	wantRefusal(t, err, Malformed, ErrEndOfInput, 0)

	atCap := append([]byte{0x00, 0x10}, bytes.Repeat([]byte{'z'}, 0x10)...)
	b, err = NewReader(atCap).Prefixed(LenU16, 0x10)
	if err != nil || len(b) != 0x10 {
		t.Fatalf("Prefixed at its cap = %d bytes, %v; want 16", len(b), err)
	}
	if _, err := NewReader(atCap).Prefixed(LenU16, -1); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Prefixed with a negative cap = %v, want ErrInvalidArgument", err)
	}
	if _, err := NewReader(atCap).Prefixed(LenForm(0), 16); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Prefixed with LenForm(0) = %v, want ErrInvalidArgument", err)
	}
}

// TestPrefixedForms checks each length form: a u8, u16 or u32 length, or a
// minimal varint, then that many bytes; a non-minimal varint length is
// refused.
// Rules: F-001, F-003, F-006.
// Break it by: in Prefixed, read a LenU16 length as one byte, or read a
// LenVarint length with encoding/binary.Uvarint.
func TestPrefixedForms(t *testing.T) {
	cases := []struct {
		form LenForm
		in   []byte
	}{
		{LenU8, []byte{0x03, 'a', 'b', 'c', 'x'}},
		{LenU16, []byte{0x00, 0x03, 'a', 'b', 'c', 'x'}},
		{LenU32, []byte{0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c', 'x'}},
		{LenVarint, []byte{0x03, 'a', 'b', 'c', 'x'}},
	}
	for _, c := range cases {
		r := NewReader(c.in)
		b, err := r.Prefixed(c.form, 3)
		if err != nil || string(b) != "abc" || r.Len() != 1 {
			t.Fatalf("Prefixed(form %d, %x) = %q, %v, %d left; want \"abc\", 1 left", c.form, c.in, b, err, r.Len())
		}
	}
	long := append([]byte{0x80, 0x01}, make([]byte, 128)...)
	if b, err := NewReader(long).Prefixed(LenVarint, 128); err != nil || len(b) != 128 {
		t.Fatalf("two-byte varint length = %d bytes, %v; want 128", len(b), err)
	}
	r := NewReader([]byte{0x83, 0x00, 'a', 'b', 'c'})
	_, err := r.Prefixed(LenVarint, 16)
	wantRefusal(t, err, Malformed, ErrNonMinimal, 0)
	wantUnmoved(t, r, 0)
}

// TestCount checks that a counted list's count is refused as too large
// above its cap, and as malformed when count times the smallest entry is
// more than the bytes that remain, without overflowing, and that Count
// reads nothing.
// Rules: F-006, F-008, F-160.
// Break it by: in Count, compare n*minEntry with the bytes that remain
// using wrapping multiplication, or skip the comparison.
func TestCount(t *testing.T) {
	r := NewReader(make([]byte, 96))
	if n, err := r.Count(2, 4, 48); err != nil || n != 2 {
		t.Fatalf("Count(2, 4, 48) over 96 bytes = %d, %v; want 2", n, err)
	}
	_, err := r.Count(5, 4, 1)
	wantRefusal(t, err, TooLarge, ErrOverCap, 0)
	_, err = r.Count(3, 4, 48)
	wantRefusal(t, err, Malformed, ErrEndOfInput, 0)
	_, err = r.Count(uint64(math.MaxInt)/2+1, math.MaxInt, 8) // n*8 wraps
	wantRefusal(t, err, Malformed, ErrEndOfInput, 0)
	_, err = r.Count(math.MaxUint64, math.MaxInt, 1)
	wantRefusal(t, err, TooLarge, ErrOverCap, 0)
	if n, err := r.Count(1000, 1000, 0); err != nil || n != 1000 {
		t.Fatalf("Count(1000, 1000, 0) = %d, %v; want 1000", n, err)
	}
	wantUnmoved(t, r, 0)
	if _, err := r.Count(1, 1, -1); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Count with a negative entry size = %v, want ErrInvalidArgument", err)
	}
}

// TestEndAndRest checks that bytes after the last field are refused as
// malformed at the first such byte, and that Rest takes them all.
// Rules: F-010, F-008.
// Break it by: make End return nil whatever remains.
func TestEndAndRest(t *testing.T) {
	r := NewReaderAt([]byte{1, 2, 3}, 40)
	if _, err := r.U8(); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, r.End(), Malformed, ErrTrailing, 41)
	wantUnmoved(t, r, 41)
	rest := r.Rest()
	if !bytes.Equal(rest, []byte{2, 3}) || cap(rest) != 2 {
		t.Fatalf("Rest = %x (cap %d), want 0203 (cap 2)", rest, cap(rest))
	}
	if err := r.End(); err != nil {
		t.Fatalf("End at the end = %v", err)
	}
	if rest := r.Rest(); len(rest) != 0 {
		t.Fatalf("Rest at the end = %x", rest)
	}
}

// TestReaderDoesNotAllocate checks that successful reads allocate nothing,
// so no decoder can be made to allocate by the values it reads.
// Rules: F-160.
// Break it by: make Bytes return bytes.Clone of the field.
func TestReaderDoesNotAllocate(t *testing.T) {
	in := append([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x80, 0x01, 0x04}, make([]byte, 300)...)
	var dst [16]byte
	allocs := testing.AllocsPerRun(100, func() {
		r := NewReader(in)
		_, _ = r.U64()
		_, _ = r.Varint()
		_, _ = r.Prefixed(LenU8, 16)
		_, _ = r.Bytes(200)
		_ = r.Copy(dst[:])
		_, _ = r.Count(3, 10, 2)
		_ = r.Rest()
	})
	if allocs != 0 {
		t.Fatalf("successful reads made %v allocations, want 0", allocs)
	}
}
