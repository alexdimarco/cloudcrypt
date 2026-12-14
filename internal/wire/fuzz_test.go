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
	"runtime"
	"testing"
)

// allocSlack is how many bytes a fuzzed call may allocate beyond its cap:
// room for its error values and for the runtime's own noise, far below the
// gigabytes a hostile length would ask for.
const allocSlack = 1 << 20

// allocated returns how many bytes fn allocated on the heap.
func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// checkRefusal fails t unless err is a refusal of class Malformed or
// TooLarge, the only classes this package produces on its own.
func checkRefusal(t *testing.T, err error) {
	t.Helper()
	if c := ClassOf(err); c != Malformed && c != TooLarge {
		t.Fatalf("error %v has class %v, want malformed or too large", err, c)
	}
}

// FuzzReader drives a Reader over data with a script of reads, one per
// script byte, and checks that none panics, that a refused read leaves the
// Reader where it was with a malformed or too-large error, that a
// successful read advances by exactly what it read and returns the input's
// own bytes, that every varint read is the minimal encoding of its value,
// and that no read allocates beyond its cap.
// Rules: F-001, F-002, F-003, F-004, F-006, F-008, F-010, F-159, F-160.
// Break it by: in Varint, drop the non-minimal check (the seed with 0x80
// 0x00 then decodes to a value whose minimal form is shorter).
func FuzzReader(f *testing.F) {
	f.Add([]byte{0x80, 0x00, 0x01}, []byte{5, 5})
	f.Add([]byte{0x00, 0xff, 0xff, 0xff, 0xff}, []byte{0, 8, 3, 0})
	f.Add(append([]byte{0x01, 0x03}, "abcdef"...), []byte{10, 1, 0, 11})
	f.Add(bytes.Repeat([]byte{0xff}, 40), []byte{1, 2, 3, 4, 5, 9, 2, 3, 4, 5, 6, 7, 8, 9, 10})
	f.Add([]byte{}, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})

	f.Fuzz(func(t *testing.T, data, script []byte) {
		r := NewReader(data)
		var dst [256]byte
		var head [8]byte
		copy(head[:], data)
		count := binary.BigEndian.Uint64(head[:])
		// Allocation is measured once around the whole script, against the
		// sum of the caps the script's reads passed: reading the memory
		// statistics stops the program, so doing it per read would slow
		// the target about 400-fold.
		var limits uint64
		n := allocated(func() {
			for i := 0; i < len(script); i++ {
				op := script[i] % 12
				arg := 0
				if i+1 < len(script) {
					i++
					arg = int(script[i])
				}
				before := r.Offset()
				var got []byte // bytes the read says it consumed, when known
				var err error
				var limit uint64
				func() {
					switch op {
					case 0:
						_, err = r.U8()
					case 1:
						_, err = r.U16()
					case 2:
						_, err = r.U32()
					case 3:
						_, err = r.U64()
					case 4:
						_, err = r.I64()
					case 5:
						var v uint64
						v, err = r.Varint()
						if err == nil {
							got = binary.AppendUvarint(nil, v)
						}
					case 6:
						got, err = r.Bytes(arg)
					case 7:
						err = r.Copy(dst[:arg])
						if err == nil {
							got = dst[:arg]
						}
					case 8:
						limit = uint64(arg) << 12
						_, err = r.Prefixed(LenForm(arg%4+1), int(limit))
					case 9:
						_, err = r.Count(count, arg<<16, arg%64)
					case 10:
						limit = uint64(arg) << 12
						var it Item
						it, err = r.Item(LenForm(arg%4+1), int(limit))
						if err == nil {
							got = it.Raw
							if len(it.Raw) > int(limit) || it.Type == 0x00 || it.Type == 0x80 || !bytes.HasSuffix(it.Raw, it.Body) {
								t.Fatalf("Item returned %d raw bytes, type %#x, cap %d", len(it.Raw), it.Type, limit)
							}
						}
					case 11:
						err = r.End()
					}
				}()
				limits += limit
				if err != nil {
					checkRefusal(t, err)
					if r.Offset() != before {
						t.Fatalf("op %d refused but moved the Reader from %d to %d", op, before, r.Offset())
					}
					continue
				}
				if r.Offset() < before || r.Offset() > len(data) || r.Len() != len(data)-r.Offset() {
					t.Fatalf("op %d moved the Reader from %d to %d over %d bytes", op, before, r.Offset(), len(data))
				}
				if got != nil && !bytes.Equal(got, data[before:r.Offset()]) {
					t.Fatalf("op %d read %x, but the input there is %x", op, got, data[before:r.Offset()])
				}
			}
		})
		if n > limits+allocSlack {
			t.Fatalf("the script allocated %d bytes, its caps add up to %d", n, limits)
		}
	})
}

// FuzzVarint checks Varint against encoding/binary.Uvarint as an
// independent decoder: Varint accepts exactly the inputs whose prefix
// Uvarint decodes to a value below 2^63, in at most 9 bytes, in the form
// AppendUvarint writes (which is the minimal one), and returns the same
// value and length.
// Rules: F-002, F-003, F-004, F-159.
// Break it by: in Varint, accept a tenth byte.
func FuzzVarint(f *testing.F) {
	for _, s := range [][]byte{
		{}, {0x00}, {0x80, 0x00}, {0x80, 0x01}, {0xff, 0x7f},
		bytes.Repeat([]byte{0xff}, 9), append(bytes.Repeat([]byte{0xff}, 8), 0x7f),
		append(bytes.Repeat([]byte{0x80}, 9), 0x01),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := NewReader(data)
		v, err := r.Varint()
		want, n := binary.Uvarint(data)
		ok := n > 0 && n <= 9 && want < 1<<63 && bytes.Equal(binary.AppendUvarint(nil, want), data[:n])
		if !ok {
			if err == nil {
				t.Fatalf("Varint(%x) = %d, but it is not a minimal varint below 2^63", data, v)
			}
			if !errors.Is(err, Malformed) || r.Offset() != 0 || v != 0 {
				t.Fatalf("Varint(%x) refused with %v, value %d, offset %d", data, err, v, r.Offset())
			}
			return
		}
		if err != nil || v != want || r.Offset() != n {
			t.Fatalf("Varint(%x) = %d, %v, %d bytes; want %d, %d bytes", data, v, err, r.Offset(), want, n)
		}
	})
}

// FuzzItems reads framed items from data until the end or a refusal, and
// checks that none panics, that the items' raw bytes tile the input from
// its start up to where the Reader stopped, that each is within the cap and
// has a valid type byte, that a refusal is malformed or too large, and that
// nothing is allocated beyond the cap.
// Rules: F-006, F-037, F-056, F-059, F-118, F-119, F-120, F-121, F-122, F-159, F-160.
// Break it by: in Item, compare only the body length with maxItem (the
// seed of a 5-byte item with cap 4 is then read).
func FuzzItems(f *testing.F) {
	f.Add([]byte{0x01, 0x03, 'a', 'b', 'c', 0x85, 0x00}, uint8(LenVarint), uint32(5))
	f.Add([]byte{0x01, 0x03, 'a', 'b', 'c'}, uint8(LenVarint), uint32(4))
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb}, uint8(LenU32), uint32(7))
	f.Add([]byte{0x01, 0xff, 0xff, 0xff, 0xff}, uint8(LenU32), uint32(1<<20))
	f.Add([]byte{0x80, 0x00, 0x00, 0x00}, uint8(LenVarint), uint32(64))
	f.Add([]byte{0x7f, 0x82, 0x00, 'x', 'y'}, uint8(LenVarint), uint32(64))

	f.Fuzz(func(t *testing.T, data []byte, form uint8, maxItem uint32) {
		lf := LenForm(form%4 + 1)
		limit := int(maxItem % (1 << 24))
		r := NewReader(data)
		var raw []byte
		var stop error
		n := allocated(func() {
			for it, err := range r.Items(lf, limit) {
				if err != nil {
					stop = err
					break
				}
				if len(it.Raw) > limit || it.Type == 0x00 || it.Type == 0x80 || !bytes.HasSuffix(it.Raw, it.Body) || it.Offset != len(raw) {
					t.Fatalf("bad item at %d: type %#x, %d raw bytes, cap %d", it.Offset, it.Type, len(it.Raw), limit)
				}
				raw = append(raw, it.Raw...)
			}
		})
		if stop != nil {
			checkRefusal(t, stop)
		} else if r.Len() != 0 {
			t.Fatalf("Items ended without an error with %d bytes left", r.Len())
		}
		if !bytes.Equal(raw, data[:r.Offset()]) {
			t.Fatalf("items' raw bytes do not tile the input up to offset %d", r.Offset())
		}
		if n > 2*uint64(len(data))+allocSlack {
			t.Fatalf("Items allocated %d bytes over %d input bytes", n, len(data))
		}
	})
}

// FuzzReadCapped checks that ReadCapped returns the input when it is at
// most the cap, refuses it as too large otherwise, never panics, and
// allocates no more than twice the cap beyond the slack.
// Rules: F-007, F-159, F-160.
// Break it by: in ReadCapped, read with io.ReadAll and no limit, so a long
// input is returned instead of refused.
func FuzzReadCapped(f *testing.F) {
	f.Add([]byte("abc"), uint16(3))
	f.Add([]byte("abcd"), uint16(3))
	f.Add([]byte{}, uint16(0))
	f.Add(bytes.Repeat([]byte{1}, 5000), uint16(4096))
	f.Fuzz(func(t *testing.T, data []byte, max uint16) {
		var got []byte
		var err error
		n := allocated(func() { got, err = ReadCapped(bytes.NewReader(data), int(max)) })
		if len(data) > int(max) {
			if got != nil || !errors.Is(err, TooLarge) {
				t.Fatalf("%d bytes with cap %d = %d bytes, %v; want too large", len(data), max, len(got), err)
			}
		} else if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d bytes with cap %d = %d bytes, %v", len(data), max, len(got), err)
		}
		if n > 2*(uint64(max)+1)+allocSlack {
			t.Fatalf("ReadCapped allocated %d bytes with cap %d", n, max)
		}
	})
}

// FuzzParseHash32 checks that ParseHash32 never panics, accepts a string
// only if it is exactly the String form of the id it returns, and so
// accepts only 32 lower-case hex characters.
// Rules: F-012, F-018, F-019, F-159.
// Break it by: in ParseHash32, accept upper-case hex digits.
func FuzzParseHash32(f *testing.F) {
	for _, s := range []string{"", "e3b0c44298fc1c149afbf4c8996fb924", "E3b0c44298fc1c149afbf4c8996fb924", "e3b0c44298fc1c149afbf4c8996fb92"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, ok := ParseHash32(s)
		if ok && id.String() != s {
			t.Fatalf("ParseHash32(%q) accepted it as %s", s, id)
		}
		if !ok && id != (ObjectID{}) {
			t.Fatalf("ParseHash32(%q) refused it but returned %s", s, id)
		}
	})
}
