// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// tailPack is a pack that TestOpenPackFooterTail reads, with the vault key
// that its header's key id names.
type tailPack struct {
	name string
	file []byte
	key  *seal.Key
}

// tailPacks returns every pack of the golden vectors, each with the vault
// key that its vector's inputs.txt states for the key id of its header,
// then three packs the builder makes: one of a single one-byte chunk, the
// smallest a pack can be (F-092); one of chunks of three sizes; and one of
// 40 chunks, whose footer is longer than its frames.
func tailPacks(t *testing.T) []tailPack {
	t.Helper()
	files, err := vecReadTree(vecRoot)
	if err != nil {
		t.Fatalf("%v (run make vectors)", err)
	}
	var packs []tailPack
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasSuffix(p, ".ccp") {
			continue
		}
		h, err := format.ReadPackHeader(files[p])
		if err != nil {
			t.Fatalf("testdata/vectors/%s: %v", p, err)
		}
		vector, _, _ := strings.Cut(p, "/")
		k := vecInputKeys(t, vecReadInputs(t, vector))[h.KeyID]
		if k == nil {
			t.Fatalf("testdata/vectors/%s: its inputs state no vault key of id %x", p, h.KeyID)
		}
		packs = append(packs, tailPack{"vectors/" + p, files[p], k})
	}
	if len(packs) == 0 {
		t.Fatal("testdata/vectors holds no pack (run make vectors)")
	}
	var vk seal.Key
	for i := range vk {
		vk[i] = byte(0x40 + i)
	}
	keyID := [seal.IDSize]byte{0x7a, 0x11, 0x5e}
	build := func(name string, chunks ...[]byte) {
		b, err := format.NewPackBuilder(seal.TestOnlySource("format-pack-tail-"+name), &vk, keyID)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range chunks {
			if _, err := b.Add(c); err != nil {
				t.Fatal(err)
			}
		}
		file, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		packs = append(packs, tailPack{"builder/" + name, file, &vk})
	}
	build("one byte", []byte{0})
	build("three sizes", []byte("alpha"), bytes.Repeat([]byte{7}, 1000), []byte("c"))
	var many [][]byte
	for i := range 40 {
		many = append(many, binary.BigEndian.AppendUint32(nil, uint32(i)))
	}
	build("40 chunks", many...)
	return packs
}

// tailLeast returns the bytes that file's trailer and the sealed footer it
// names take, the shortest tail OpenPackFooterTail can open.
func tailLeast(file []byte) int64 {
	return int64(binary.BigEndian.Uint32(file[len(file)-4:])) + 4
}

// tailLengths returns the lengths of tail that TestOpenPackFooterTail gives
// a pack of size bytes whose trailer and footer take least: each from least
// to size, or, past 1,024 of them, the first 512, the last 512 and about
// 64 spread between.
func tailLengths(least, size int) []int {
	stride := max(1, (size-least)/64)
	var ns []int
	for n := least; n <= size; n++ {
		if size-least < 1024 || n < least+512 || n > size-512 || (n-least)%stride == 0 {
			ns = append(ns, n)
		}
	}
	return ns
}

// sameRefusal reports whether err and want are both nil, or refusals of one
// class with the same text.
func sameRefusal(err, want error) bool {
	if err == nil || want == nil {
		return err == nil && want == nil
	}
	return wire.ClassOf(err) != 0 && wire.ClassOf(err) == wire.ClassOf(want) && err.Error() == want.Error()
}

// TestOpenPackFooterTail checks the opener of a pack's footer given only the
// pack's first 42 bytes, its size and its tail, which the streamed check of
// verified dedup runs (F-096). For every pack of the golden vectors and
// three the builder makes, a tail at least the trailer and footer long
// gives the header and entries that OpenPackFooter gives the whole pack, at
// every length up to the whole pack, sampled past 1,024 lengths
// (tailLengths). A shorter tail is refused as malformed, an end of
// input. A size that disagrees with the trailer (the pack with its frames
// cut or grown), and a changed bit of the header, the footer or the
// trailer, are refused as OpenPackFooter refuses the pack of that size and
// those bytes, with the same class and text; a size over 32 MiB is too
// large; and a head, tail and size that cannot be one pack's are refused
// as malformed. No refusal comes with entries. Given the shortest tail or
// the whole pack, it allocates at most a few KiB more than OpenPackFooter
// does given the whole pack, so it holds no buffer of the pack's size:
// that is the memory the streamed check exists to save (the M2 slice 5
// plan's S5-7), which no rule covers.
// Rules: F-089, F-090, F-048, F-098.
// Break it by: in OpenPackFooterTail, take the footer's length from the
// tail's length instead of the trailer (a good pack given a longer tail is
// then refused); or let it allocate a buffer of the pack's size.
func TestOpenPackFooterTail(t *testing.T) {
	for _, p := range tailPacks(t) {
		t.Run(p.name, func(t *testing.T) {
			file, size := p.file, len(p.file)
			wantH, wantE, err := format.OpenPackFooter(file, p.key)
			if err != nil {
				t.Fatalf("OpenPackFooter: %v", err)
			}
			least := int(tailLeast(file))
			head := file[:format.ObjectHeaderSize]
			for _, n := range tailLengths(least, size) {
				h, e, err := format.OpenPackFooterTail(head, file[size-n:], int64(size), p.key)
				if err != nil || h != wantH || !slices.Equal(e, wantE) {
					t.Fatalf("tail of %d bytes (trailer and footer %d, pack %d): %+v, %d entries, %v; want OpenPackFooter's header and %d entries", n, least, size, h, len(e), err, len(wantE))
				}
			}
			for _, n := range []int{0, 1, 3, 4, 5, least / 2, least - 1} {
				_, e, err := format.OpenPackFooterTail(head, file[size-n:], int64(size), p.key)
				if e != nil || wire.ClassOf(err) != wire.Malformed || !errors.Is(err, wire.ErrEndOfInput) {
					t.Fatalf("tail of %d bytes, short of the trailer and footer's %d: %d entries, %v; want malformed, end of input", n, least, len(e), err)
				}
			}
			tailSizes(t, p, least)
			tailFlips(t, p)
			tailArgs(t, p, least)
			tailAllocation(t, p, least)
		})
	}
}

// tailAllocSlack is how many bytes more than OpenPackFooter, given the
// whole pack, OpenPackFooterTail may allocate given its head, size and
// tail [judgement]. Both open the footer through one function, so they
// differ only in the few small values each makes around it: for every pack
// here OpenPackFooterTail allocated 96 bytes fewer [measured on 2026-12-30,
// darwin/arm64, Go 1.26.0, with and without the race detector]. A buffer
// of the pack's size is 1 MiB for the largest pack of the vectors.
const tailAllocSlack = 4 << 10

// tailAllocation checks that OpenPackFooterTail, given p's first 42 bytes,
// its size and its shortest tail or all of it, allocates at most
// tailAllocSlack bytes more than OpenPackFooter does given the whole pack:
// what it allocates follows the footer, not the pack's size or the tail's
// length.
func tailAllocation(t *testing.T, p tailPack, least int) {
	t.Helper()
	file, size := p.file, len(p.file)
	whole := tailAllocated(func() { _, _, _ = format.OpenPackFooter(file, p.key) })
	for _, n := range []int{least, size} {
		got := tailAllocated(func() {
			_, _, _ = format.OpenPackFooterTail(file[:format.ObjectHeaderSize], file[size-n:], int64(size), p.key)
		})
		t.Logf("tail of %d bytes of a pack of %d: OpenPackFooterTail allocated %d bytes, OpenPackFooter %d", n, size, got, whole)
		if got > whole+tailAllocSlack {
			t.Fatalf("tail of %d bytes of a pack of %d: OpenPackFooterTail allocated %d bytes, OpenPackFooter %d; want at most %d more", n, size, got, whole, tailAllocSlack)
		}
	}
}

// tailAllocated returns the bytes fn allocates, by runtime.MemStats'
// TotalAlloc, counted after two collections: the first moves what a
// sync.Pool holds into its victim cache and only the second drops it, so
// neither count takes a buffer an earlier call put back.
func tailAllocated(fn func()) uint64 {
	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// tailSizes checks sizes that disagree with p's trailer. The pack with its
// frames cut or grown to f bytes, which OpenPackFooter refuses, gets the
// same refusal from OpenPackFooterTail, given its tail of least bytes or
// all of it; a size over 32 MiB is too large.
func tailSizes(t *testing.T, p tailPack, least int) {
	t.Helper()
	frames := p.file[format.ObjectHeaderSize : len(p.file)-least]
	for _, f := range []int{0, 1, 40, 41, len(frames) - 1, len(frames) + 1, len(frames) + 41} {
		if f == len(frames) {
			continue
		}
		grown := make([]byte, f)
		copy(grown, frames)
		other := slices.Concat(p.file[:format.ObjectHeaderSize], grown, p.file[len(p.file)-least:])
		_, _, want := format.OpenPackFooter(other, p.key)
		if want == nil {
			t.Fatalf("OpenPackFooter accepted the pack with frames of %d bytes for %d", f, len(frames))
		}
		for _, n := range []int{least, len(other)} {
			_, e, err := format.OpenPackFooterTail(other[:format.ObjectHeaderSize], other[len(other)-n:], int64(len(other)), p.key)
			if e != nil || !sameRefusal(err, want) {
				t.Fatalf("size %d for a pack of %d, tail of %d: %d entries, %v; OpenPackFooter: %v", len(other), len(p.file), n, len(e), err, want)
			}
		}
	}
	for _, size := range []int64{format.PackMaxSize + 1, math.MaxInt64} {
		_, e, err := format.OpenPackFooterTail(p.file[:format.ObjectHeaderSize], p.file[len(p.file)-least:], size, p.key)
		if e != nil || wire.ClassOf(err) != wire.TooLarge || !errors.Is(err, wire.ErrOverCap) {
			t.Fatalf("size %d: %d entries, %v; want too large", size, len(e), err)
		}
	}
}

// tailFlips checks that a changed bit of p's header, footer or trailer gets
// from OpenPackFooterTail what OpenPackFooter gives the changed pack, given
// all of it as the tail and, where the changed trailer names a footer that
// fits the pack, the tail of that trailer and footer. A frame's bytes are
// left alone: neither opens a frame.
func tailFlips(t *testing.T, p tailPack) {
	t.Helper()
	c := slices.Clone(p.file)
	size := len(c)
	least := int(tailLeast(c))
	for i := range size {
		if i >= format.ObjectHeaderSize && i < size-least {
			continue
		}
		for _, bit := range []byte{0x01, 0x80} {
			c[i] ^= bit
			wantH, wantE, want := format.OpenPackFooter(c, p.key)
			tails := []int{size}
			if n := tailLeast(c); n < int64(size) {
				tails = append(tails, int(n))
			}
			for _, n := range tails {
				h, e, err := format.OpenPackFooterTail(c[:format.ObjectHeaderSize], c[size-n:], int64(size), p.key)
				if h != wantH || !slices.Equal(e, wantE) || !sameRefusal(err, want) || (err != nil && e != nil) {
					t.Fatalf("bit %#x of byte %d changed, tail of %d: %+v, %d entries, %v; OpenPackFooter: %+v, %d entries, %v", bit, i, n, h, len(e), err, wantH, len(wantE), want)
				}
			}
			c[i] ^= bit
		}
	}
}

// tailArgs checks that a head, tail and size that cannot be one pack's are
// refused as malformed, with no entries: a negative size, a size below the
// tail's or the head's length, a head longer than 42 bytes, and no head or
// a short one where the size holds a header.
func tailArgs(t *testing.T, p tailPack, least int) {
	t.Helper()
	file, size := p.file, int64(len(p.file))
	head, tail := file[:format.ObjectHeaderSize], file[len(file)-least:]
	cases := []struct {
		name       string
		head, tail []byte
		size       int64
	}{
		{"a negative size", head, tail, -1},
		{"the lowest size", head, tail, math.MinInt64},
		{"a size below the tail's length", head, file, size - 1},
		{"a size below the head's length", head, nil, format.ObjectHeaderSize - 1},
		{"a head longer than 42 bytes", file[:format.ObjectHeaderSize+1], tail, size},
		{"no head", nil, tail, size},
		{"a head of 41 bytes", file[:format.ObjectHeaderSize-1], tail, size},
		{"nothing at all", nil, nil, 0},
	}
	for _, c := range cases {
		_, e, err := format.OpenPackFooterTail(c.head, c.tail, c.size, p.key)
		if e != nil || wire.ClassOf(err) != wire.Malformed {
			t.Fatalf("%s: %d entries, %v; want malformed", c.name, len(e), err)
		}
	}
}
