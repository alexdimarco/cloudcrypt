// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"fmt"
	"iter"
)

// LenForm is how a length is written in front of a value.
type LenForm uint8

// The length forms the specification uses.
const (
	// LenU8 is a one-byte length, as for feature names (F-033).
	LenU8 LenForm = iota + 1
	// LenU16 is a big-endian u16 length.
	LenU16
	// LenU32 is a big-endian u32 length, as for key-file blocks (F-056).
	LenU32
	// LenVarint is a minimal varint length, as for records and fields
	// (F-118, F-120).
	LenVarint
)

// Item is one framed item: a type byte, a length and a body. Records,
// record fields and key-file blocks are items (F-056, F-118, F-120).
type Item struct {
	// Type is the type, kind or tag byte. Its high bit is the
	// must-understand bit (F-035).
	Type byte
	// Body is the item's body, aliasing the input.
	Body []byte
	// Raw is the whole encoded item, type byte through body, exactly as in
	// the input; a record's version id is its SHA-256 (F-129).
	Raw []byte
	// Offset is the offset of the type byte.
	Offset int
}

// MustUnderstand reports whether the type byte's high bit is set (F-035).
func (it Item) MustUnderstand() bool { return it.Type&0x80 != 0 }

// Number returns the type byte's low seven bits.
func (it Item) Number() byte { return it.Type & 0x7f }

// BodyOffset returns the offset of the body's first byte.
func (it Item) BodyOffset() int { return it.Offset + len(it.Raw) - len(it.Body) }

// Reader returns a Reader over the body whose offsets match the input's.
func (it Item) Reader() *Reader { return NewReaderAt(it.Body, it.BodyOffset()) }

// Item reads one framed item: a type byte, a length in the given form and
// the body. It refuses, without advancing:
//   - a type byte of 0x00 or 0x80, as Malformed (ErrInvalidType; F-059,
//     F-121, F-122);
//   - a length that is not a minimal varint, for LenVarint (F-003);
//   - an item whose whole encoding, type byte, length and body, is longer
//     than maxItem, as TooLarge (F-006, F-119), before it looks for the body;
//   - a body that runs past the end, as Malformed (ErrEndOfInput; F-056).
//
// These are all the checks F-037 allows on an item a reader does not know;
// the body is returned unparsed. A negative maxItem or an unknown form is
// ErrInvalidArgument.
func (r *Reader) Item(form LenForm, maxItem int) (Item, error) {
	if maxItem < 0 || form < LenU8 || form > LenVarint {
		return Item{}, fmt.Errorf("%w: cap %d, length form %d", ErrInvalidArgument, maxItem, form)
	}
	if r.Len() == 0 {
		return Item{}, refuse(Malformed, r.Offset(), ErrEndOfInput)
	}
	typ := r.buf[r.off]
	if typ == 0x00 || typ == 0x80 {
		return Item{}, refuse(Malformed, r.Offset(), ErrInvalidType)
	}
	after := *r // positioned after the type byte
	after.off++
	n, hdr, err := after.length(form)
	if err != nil {
		return Item{}, err
	}
	if uint64(1+hdr)+n > uint64(maxItem) {
		return Item{}, refuse(TooLarge, r.Offset(), ErrOverCap)
	}
	if n > uint64(after.Len()-hdr) {
		return Item{}, refuse(Malformed, r.Offset(), ErrEndOfInput)
	}
	start := r.Offset()
	raw, err := r.take(1 + hdr + int(n))
	if err != nil {
		return Item{}, err
	}
	return Item{Type: typ, Body: raw[1+hdr:], Raw: raw, Offset: start}, nil
}

// Items returns an iterator over framed items, read with Item until no
// bytes remain. On a refusal it yields the error once, with the zero Item,
// and stops, leaving the Reader at the refused item. Stopping the loop
// early leaves the Reader after the last item yielded.
func (r *Reader) Items(form LenForm, maxItem int) iter.Seq2[Item, error] {
	return func(yield func(Item, error) bool) {
		for r.Len() > 0 {
			it, err := r.Item(form, maxItem)
			if !yield(it, err) || err != nil {
				return
			}
		}
	}
}
