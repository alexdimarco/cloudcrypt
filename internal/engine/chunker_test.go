// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/iotest"
)

// chunkTestData returns n bytes from a seeded generator, so every run splits
// the same content.
func chunkTestData(seed uint64, n int) []byte {
	var s [32]byte
	s[0] = byte(seed)
	r := rand.NewChaCha8(s)
	b := make([]byte, n)
	_, _ = r.Read(b) // ChaCha8.Read never fails.
	return b
}

// splitAll runs ForEachChunk over r and returns the chunks it delivered.
func splitAll(t *testing.T, r io.Reader, p ChunkParams) [][]byte {
	t.Helper()
	var chunks [][]byte
	err := ForEachChunk(r, p, func(c []byte) error {
		chunks = append(chunks, c)
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachChunk: %v", err)
	}
	return chunks
}

// smallParams are scaled-down sizes, so the statistical tests see thousands
// of chunks in a few MiB.
var smallParams = ChunkParams{MinSize: 1 << 10, AvgSize: 4 << 10, MaxSize: 64 << 10}

// TestDefaultChunkParams checks the provisional sizes of the specification:
// 256 KiB minimum, 1 MiB average and 4 MiB maximum, and that they validate.
// Rules: F-158, F-092.
// Break it by: put back the old 2, 8 and 16 MiB defaults in DefaultChunkParams.
func TestDefaultChunkParams(t *testing.T) {
	want := ChunkParams{MinSize: 256 << 10, AvgSize: 1 << 20, MaxSize: 4 << 20}
	if got := DefaultChunkParams(); got != want {
		t.Fatalf("DefaultChunkParams() = %+v, want %+v", got, want)
	}
	if err := want.Validate(); err != nil {
		t.Fatalf("defaults do not validate: %v", err)
	}
}

// TestChunkParamsValidate checks that sizes the splitter cannot honour are
// refused: a size that is not positive, sizes out of order, an average that
// is not a power of two (the cut mask is the average less one), and a
// maximum above the 16 MiB a reader accepts. The cap is written out from
// F-092 rather than taken from the code under test, so raising the code's
// cap fails the test.
// Rules: F-092, F-158.
// Break it by: remove the power-of-two check from ChunkParams.Validate.
func TestChunkParamsValidate(t *testing.T) {
	good := []ChunkParams{
		DefaultChunkParams(),
		smallParams,
		{MinSize: 1, AvgSize: 1, MaxSize: 1},
		{MinSize: 1 << 20, AvgSize: 1 << 20, MaxSize: 16 << 20},
	}
	for _, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", p, err)
		}
	}
	bad := map[string]ChunkParams{
		"zero min":           {MinSize: 0, AvgSize: 1 << 20, MaxSize: 4 << 20},
		"negative avg":       {MinSize: 1, AvgSize: -1, MaxSize: 4 << 20},
		"zero max":           {MinSize: 1, AvgSize: 1, MaxSize: 0},
		"min above avg":      {MinSize: 2 << 20, AvgSize: 1 << 20, MaxSize: 4 << 20},
		"avg above max":      {MinSize: 1, AvgSize: 8 << 20, MaxSize: 4 << 20},
		"avg not power of 2": {MinSize: 256 << 10, AvgSize: 768 << 10, MaxSize: 4 << 20},
		"max above 16 MiB":   {MinSize: 1, AvgSize: 1 << 20, MaxSize: 16<<20 + 1},
	}
	for name, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: Validate(%+v) = nil, want an error", name, p)
		}
		calls := 0
		err := ForEachChunk(bytes.NewReader([]byte("abc")), p, func([]byte) error { calls++; return nil })
		if err == nil || calls != 0 {
			t.Errorf("%s: ForEachChunk = %v after %d calls, want an error before any call", name, err, calls)
		}
	}
}

// TestForEachChunkBounds checks that the chunks put back together are the
// input, that every chunk but the last is between the minimum and the
// maximum, and that the last is 1 byte to the maximum, on random content and
// on content of one repeated byte (where the hash settles and never or always
// matches).
// Rules: F-158, F-092.
// Break it by: drop the "len(chunk) >= params.MinSize &&" test in ForEachChunk.
func TestForEachChunkBounds(t *testing.T) {
	inputs := map[string][]byte{
		"random": chunkTestData(1, 24<<20),
		"zeros":  make([]byte, 13<<20+5),
		"ones":   bytes.Repeat([]byte{0xff}, 9<<20+1),
	}
	for _, p := range []ChunkParams{DefaultChunkParams(), smallParams} {
		for name, in := range inputs {
			chunks := splitAll(t, bytes.NewReader(in), p)
			if got := bytes.Join(chunks, nil); !bytes.Equal(got, in) {
				t.Fatalf("%s %+v: chunks do not join back to the input", name, p)
			}
			for i, c := range chunks {
				last := i == len(chunks)-1
				if len(c) > p.MaxSize || len(c) < 1 || (!last && len(c) < p.MinSize) {
					t.Errorf("%s %+v: chunk %d of %d has %d bytes", name, p, i, len(chunks), len(c))
				}
			}
		}
	}
}

// TestForEachChunkAverage checks that the cut mask follows the average: on
// random content the gear hash matches once in AvgSize bytes after the
// minimum, so the mean chunk is about MinSize + AvgSize, well under the
// maximum.
// Rules: F-158.
// Break it by: build the mask in ForEachChunk from 4*AvgSize instead of AvgSize.
func TestForEachChunkAverage(t *testing.T) {
	in := chunkTestData(2, 16<<20)
	chunks := splitAll(t, bytes.NewReader(in), smallParams)
	mean := len(in) / len(chunks)
	want := smallParams.MinSize + smallParams.AvgSize
	if mean < want*3/4 || mean > want*5/4 {
		t.Fatalf("mean chunk %d bytes over %d chunks, want about %d", mean, len(chunks), want)
	}
}

// TestForEachChunkContentDefined checks that boundaries follow content, not
// offsets: an insertion, a deletion or an overwrite near the start changes
// only the chunks around it, and every later chunk is found again unchanged.
// Rules: F-158.
// Break it by: in ForEachChunk, cut only at MaxSize (replace "(h&mask) == 0" with false).
func TestForEachChunkContentDefined(t *testing.T) {
	in := chunkTestData(3, 24<<20)
	edits := map[string][]byte{
		"insert":    append(append(append([]byte{}, in[:1000]...), chunkTestData(4, 100)...), in[1000:]...),
		"delete":    append(append([]byte{}, in[:1000]...), in[1100:]...),
		"overwrite": append(append(append([]byte{}, in[:1000]...), chunkTestData(5, 100)...), in[1100:]...),
	}
	for _, p := range []ChunkParams{DefaultChunkParams(), smallParams} {
		before := splitAll(t, bytes.NewReader(in), p)
		if len(before) < 5 {
			t.Fatalf("%+v: only %d chunks, too few to tell", p, len(before))
		}
		seen := map[string]bool{}
		for _, c := range before {
			seen[string(c)] = true
		}
		for name, edited := range edits {
			after := splitAll(t, bytes.NewReader(edited), p)
			changed := 0
			for _, c := range after {
				if !seen[string(c)] {
					changed++
				}
			}
			if changed > 2 {
				t.Errorf("%s %+v: %d of %d chunks changed, want at most 2", name, p, changed, len(after))
			}
		}
	}
}

// TestForEachChunkEmptyAndTiny checks that empty content gives no chunk (an
// empty file has an empty chunk list) and that content shorter than the
// minimum gives exactly one chunk holding all of it.
// Rules: F-135, F-092.
// Break it by: in ForEachChunk, call fn for the final chunk even when it is empty.
func TestForEachChunkEmptyAndTiny(t *testing.T) {
	p := DefaultChunkParams()
	if chunks := splitAll(t, bytes.NewReader(nil), p); len(chunks) != 0 {
		t.Fatalf("empty input gave %d chunks, want 0", len(chunks))
	}
	for _, n := range []int{1, 2, 4096, p.MinSize - 1, p.MinSize} {
		in := chunkTestData(6, n)
		chunks := splitAll(t, bytes.NewReader(in), p)
		if len(chunks) != 1 || !bytes.Equal(chunks[0], in) {
			t.Errorf("%d bytes gave %d chunks, want one chunk of the whole input", n, len(chunks))
		}
	}
}

// TestForEachChunkDeterministic checks that the same content gives the same
// chunks every time, however the reader hands the bytes over: whole, one byte
// at a time, or half of each read.
// Rules: F-158.
// Break it by: in ForEachChunk, set h to 0 at the start of each read as well as at a cut.
func TestForEachChunkDeterministic(t *testing.T) {
	in := chunkTestData(7, 3<<20)
	want := splitAll(t, bytes.NewReader(in), smallParams)
	readers := map[string]func() io.Reader{
		"again":    func() io.Reader { return bytes.NewReader(in) },
		"one byte": func() io.Reader { return iotest.OneByteReader(bytes.NewReader(in)) },
		"half":     func() io.Reader { return iotest.HalfReader(bytes.NewReader(in)) },
	}
	for name, r := range readers {
		got := splitAll(t, r(), smallParams)
		if len(got) != len(want) {
			t.Fatalf("%s: %d chunks, want %d", name, len(got), len(want))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("%s: chunk %d differs", name, i)
			}
		}
	}
}

// TestForEachChunkOwnsChunks checks that each chunk handed to fn is the
// caller's to keep: later chunks never overwrite it.
// Rules: F-158.
// Break it by: in ForEachChunk, pass chunk to fn without copying it.
func TestForEachChunkOwnsChunks(t *testing.T) {
	in := chunkTestData(8, 1<<20)
	chunks := splitAll(t, bytes.NewReader(in), smallParams)
	if got := bytes.Join(chunks, nil); !bytes.Equal(got, in) {
		t.Fatal("kept chunks were overwritten by later ones")
	}
}

// TestForEachChunkErrors checks that an error from fn stops the split and is
// returned as is, and that a read error is returned wrapped.
// Rules: F-158.
// Break it by: in ForEachChunk, treat every read error as io.EOF (test "readErr != nil" where it tests "readErr == io.EOF").
func TestForEachChunkErrors(t *testing.T) {
	stop := errors.New("stop")
	calls := 0
	err := ForEachChunk(bytes.NewReader(chunkTestData(9, 1<<20)), smallParams, func([]byte) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("fn error: got %v after %d calls, want %v after 1", err, calls, stop)
	}

	broken := errors.New("disk gone")
	r := io.MultiReader(bytes.NewReader(chunkTestData(10, 3000)), iotest.ErrReader(broken))
	err = ForEachChunk(r, smallParams, func([]byte) error { return nil })
	if !errors.Is(err, broken) {
		t.Fatalf("read error: got %v, want it to wrap %v", err, broken)
	}
}

// FuzzForEachChunk splits arbitrary content under small sizes taken from the
// input and checks that it never panics, that the chunks join back to the
// content, and that every chunk is within the bounds; and that the engine's
// chunker that lends each chunk to its callback (forEachChunkBorrowed; the
// slice 5 plan's 4.1 and its 5.1, cut 1), fed the content one byte a read,
// cuts the same chunks, each equal to the copy ForEachChunk hands out.
// Rules: F-158, F-159.
// Break it by: drop the "len(chunk) >= params.MaxSize" test in ForEachChunk;
// or, for the lending chunker, the same test in forEachChunkBorrowed.
func FuzzForEachChunk(f *testing.F) {
	f.Add(uint8(4), uint8(2), uint8(3), []byte("hello, world"))
	f.Add(uint8(1), uint8(0), uint8(0), []byte{})
	f.Add(uint8(16), uint8(4), uint8(6), make([]byte, 4096))
	f.Fuzz(func(t *testing.T, minSize, avgShift, maxExtra uint8, data []byte) {
		avg := 1 << (avgShift % 12)
		p := ChunkParams{MinSize: 1 + int(minSize)%avg, AvgSize: avg, MaxSize: avg + int(maxExtra)}
		var chunks [][]byte
		err := ForEachChunk(bytes.NewReader(data), p, func(c []byte) error {
			chunks = append(chunks, c)
			return nil
		})
		if err != nil {
			t.Fatalf("ForEachChunk(%+v): %v", p, err)
		}
		if !bytes.Equal(bytes.Join(chunks, nil), data) {
			t.Fatalf("%+v: chunks do not join back to the input", p)
		}
		for i, c := range chunks {
			if len(c) < 1 || len(c) > p.MaxSize || (i < len(chunks)-1 && len(c) < p.MinSize) {
				t.Fatalf("%+v: chunk %d of %d has %d bytes", p, i, len(chunks), len(c))
			}
		}
		var lent [][]byte
		err = forEachChunkBorrowed(iotest.OneByteReader(bytes.NewReader(data)), p, func(c []byte) error {
			lent = append(lent, bytes.Clone(c))
			return nil
		})
		if err != nil {
			t.Fatalf("forEachChunkBorrowed(%+v): %v", p, err)
		}
		if !slices.EqualFunc(lent, chunks, bytes.Equal) {
			t.Fatalf("%+v: the lending chunker cuts %d chunks where ForEachChunk cuts %d, or other bytes", p, len(lent), len(chunks))
		}
	})
}

// TestChunkerGolden pins the gear table and the cut rule, which no format
// rule fixes but on which cross-device dedup depends (F-158): devices that
// cut the same content differently store it twice. The expected values were
// produced on 2026-12-08 by the predecessor's own chunker code, run outside
// this repository from its copy whose SHA-256 docs/provenance.md records,
// with the sizes 256 KiB, 1 MiB and 4 MiB: three table entries, and the
// SHA-256 of the 19 chunk lengths (each a big-endian u32) of
// chunkTestData(1, 24 MiB).
// Rules: F-158.
// Break it by: in gearTable, change the splitmix64 seed.
func TestChunkerGolden(t *testing.T) {
	table := gearTable()
	for i, want := range map[int]uint64{0: 0x6e789e6aa1b965f4, 1: 0x06c45d188009454f, 255: 0xcbdc6d34b7c7534d} {
		if table[i] != want {
			t.Errorf("gearTable()[%d] = %#016x, want %#016x", i, table[i], want)
		}
	}
	var lens []byte
	for _, c := range splitAll(t, bytes.NewReader(chunkTestData(1, 24<<20)), DefaultChunkParams()) {
		lens = binary.BigEndian.AppendUint32(lens, uint32(len(c)))
	}
	sum := sha256.Sum256(lens)
	if got, want := hex.EncodeToString(sum[:]), "3d98497fea92f6dc7e197cd033e29d1266d27c2e9a63882ba90b747bfc2169a5"; got != want || len(lens) != 4*19 {
		t.Errorf("%d chunk lengths hash to %s, want 19 hashing to %s", len(lens)/4, got, want)
	}
}
