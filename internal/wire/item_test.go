// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"bytes"
	"errors"
	"testing"
)

// collect reads every item of r, stopping at the first error.
func collect(r *Reader, form LenForm, maxItem int) ([]Item, error) {
	var items []Item
	for it, err := range r.Items(form, maxItem) {
		if err != nil {
			return items, err
		}
		items = append(items, it)
	}
	return items, nil
}

// TestItemsRecords checks that records framed as a kind byte, a minimal
// varint body length and a body are read in order, with their type, body,
// raw bytes and offsets, and that the must-understand bit is the type
// byte's high bit.
// Rules: F-118, F-120, F-035, F-129.
// Break it by: in Item, set Raw to the body alone, or read the length as a
// fixed u8.
func TestItemsRecords(t *testing.T) {
	body2 := bytes.Repeat([]byte{'b'}, 200)
	in := []byte{0x01, 0x03, 'a', 'b', 'c'}
	in = append(in, 0x85, 0xc8, 0x01)
	in = append(in, body2...)
	in = append(in, 0x07, 0x00)
	items, err := collect(NewReaderAt(in, 1000), LenVarint, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("got %d items, want 3", len(items))
	}
	want := []struct {
		typ, num byte
		must     bool
		body     []byte
		offset   int
		bodyOff  int
		rawLen   int
	}{
		{0x01, 1, false, []byte("abc"), 1000, 1002, 5},
		{0x85, 5, true, body2, 1005, 1008, 203},
		{0x07, 7, false, []byte{}, 1208, 1210, 2},
	}
	for i, w := range want {
		it := items[i]
		if it.Type != w.typ || it.Number() != w.num || it.MustUnderstand() != w.must {
			t.Errorf("item %d: type %#x number %d must %v; want %#x %d %v", i, it.Type, it.Number(), it.MustUnderstand(), w.typ, w.num, w.must)
		}
		if !bytes.Equal(it.Body, w.body) || it.Offset != w.offset || it.BodyOffset() != w.bodyOff || len(it.Raw) != w.rawLen {
			t.Errorf("item %d: body %d bytes at %d, item at %d, raw %d bytes; want %d at %d, %d, %d",
				i, len(it.Body), it.BodyOffset(), it.Offset, len(it.Raw), len(w.body), w.bodyOff, w.offset, w.rawLen)
		}
		if !bytes.Equal(it.Raw, in[it.Offset-1000:it.Offset-1000+len(it.Raw)]) {
			t.Errorf("item %d: Raw is not the item's exact input bytes", i)
		}
	}
}

// TestItemsBlocks checks key-file block framing: a type byte, a u32 body
// length and the body.
// Rules: F-056.
// Break it by: in Item, read a LenU32 length as a varint.
func TestItemsBlocks(t *testing.T) {
	in := []byte{0x01, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb, 0x84, 0x00, 0x00, 0x00, 0x00}
	items, err := collect(NewReader(in), LenU32, len(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || !bytes.Equal(items[0].Body, []byte{0xaa, 0xbb}) || items[1].Type != 0x84 || len(items[1].Body) != 0 {
		t.Fatalf("got %+v", items)
	}
}

// TestItemInvalidTypeByte checks that a type, kind or tag byte of 0x00 or
// 0x80 is refused as malformed at that byte.
// Rules: F-059, F-121, F-122.
// Break it by: in Item, drop the check of the type byte.
func TestItemInvalidTypeByte(t *testing.T) {
	for _, typ := range []byte{0x00, 0x80} {
		r := NewReader([]byte{0x01, 0x00, typ, 0x00})
		if _, err := r.Item(LenVarint, 16); err != nil {
			t.Fatal(err)
		}
		_, err := r.Item(LenVarint, 16)
		wantRefusal(t, err, Malformed, ErrInvalidType, 2)
		wantUnmoved(t, r, 2)
	}
}

// TestItemCapIsWholeItem checks that the cap counts the whole encoded item,
// type byte, length and body, as F-119 caps a record: an item exactly at the
// cap is read, and one byte more is too large even when the bytes are not
// there.
// Rules: F-119, F-006, F-008.
// Break it by: in Item, compare only the body length with maxItem.
func TestItemCapIsWholeItem(t *testing.T) {
	const maxItem = 1 << 20
	bodyLen := maxItem - 1 - 3 // 3 is the varint length of 1048572
	in := append([]byte{0x01}, appendVarint(nil, uint64(bodyLen))...)
	if len(in) != 4 {
		t.Fatalf("header is %d bytes, want 4", len(in))
	}
	in = append(in, make([]byte, bodyLen)...)
	it, err := NewReader(in).Item(LenVarint, maxItem)
	if err != nil || len(it.Raw) != maxItem {
		t.Fatalf("item at the cap: %d raw bytes, %v; want %d", len(it.Raw), err, maxItem)
	}
	over := append([]byte{0x01}, appendVarint(nil, uint64(bodyLen+1))...)
	r := NewReader(over)
	_, err = r.Item(LenVarint, maxItem)
	wantRefusal(t, err, TooLarge, ErrOverCap, 0)
	wantUnmoved(t, r, 0)
	_, err = NewReader([]byte{0x01, 0xff, 0xff, 0xff, 0xff}).Item(LenU32, maxItem)
	wantRefusal(t, err, TooLarge, ErrOverCap, 0)
}

// TestItemBodyPastEnd checks that a body length above the bytes that
// remain is malformed, and that Items stops at the first refusal.
// Rules: F-056, F-115, F-008.
// Break it by: in Item, return the bytes that remain as the body when the
// length is longer.
func TestItemBodyPastEnd(t *testing.T) {
	in := []byte{0x01, 0x01, 'a', 0x02, 0x05, 'b', 'c'}
	r := NewReader(in)
	items, err := collect(r, LenVarint, 64)
	if len(items) != 1 {
		t.Fatalf("got %d items before the refusal, want 1", len(items))
	}
	wantRefusal(t, err, Malformed, ErrEndOfInput, 3)
	wantUnmoved(t, r, 3)
	n := 0
	for _, err := range NewReader(in).Items(LenVarint, 64) {
		n++
		if err != nil && n != 2 {
			t.Fatalf("error at step %d, want 2", n)
		}
	}
	if n != 2 {
		t.Fatalf("Items yielded %d times, want 2 (one item, one error, then stop)", n)
	}
	_, err = NewReader([]byte{0x01}).Item(LenVarint, 64)
	wantRefusal(t, err, Malformed, ErrEndOfInput, 1) // the missing length's offset
}

// TestItemOpaqueChecks checks the only things a reader checks of an unknown
// item: its type byte, a minimal varint length, the cap and that it fits.
// A non-minimal length is refused; an unknown body is returned unparsed.
// Rules: F-037, F-003.
// Break it by: in Item, read the length with encoding/binary.Uvarint.
func TestItemOpaqueChecks(t *testing.T) {
	r := NewReader([]byte{0x7f, 0x82, 0x00, 'x', 'y'})
	_, err := r.Item(LenVarint, 64)
	wantRefusal(t, err, Malformed, ErrNonMinimal, 1)
	wantUnmoved(t, r, 0)
	it, err := NewReader([]byte{0x7f, 0x02, 0xff, 0x00}).Item(LenVarint, 64)
	if err != nil || !bytes.Equal(it.Body, []byte{0xff, 0x00}) {
		t.Fatalf("unknown item: %x, %v", it.Body, err)
	}
}

// TestItemReaderOffsets checks that a Reader over an item's body reports
// offsets of the whole input, so a codec's error points at the right byte.
// Rules: F-008.
// Break it by: make Item.Reader return NewReader(it.Body).
func TestItemReaderOffsets(t *testing.T) {
	r := NewReaderAt([]byte{0x09, 0x01, 0x02, 0x02, 0x80, 0x00}, 10)
	if _, err := r.U16(); err != nil {
		t.Fatal(err)
	}
	it, err := r.Item(LenVarint, 64)
	if err != nil {
		t.Fatal(err)
	}
	if it.Offset != 12 || it.BodyOffset() != 14 {
		t.Fatalf("item at %d, body at %d; want 12, 14", it.Offset, it.BodyOffset())
	}
	_, err = it.Reader().Varint()
	wantRefusal(t, err, Malformed, ErrNonMinimal, 14)
	if _, err := NewReader(nil).Item(LenForm(9), 64); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Item with LenForm(9) = %v, want ErrInvalidArgument", err)
	}
}

// appendVarint appends v as a minimal varint, the encoder's side of F-002.
func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}
