// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bufio"
	"fmt"
	"io"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// ChunkParams are the content-defined chunker's sizes in bytes (design 6.4).
// Chunk boundaries are not part of the format (F-158): the sizes change only
// how well content dedups, but devices that share a vault dedup best when
// they use the same sizes.
type ChunkParams struct {
	// MinSize is the smallest chunk, except for the last chunk of a file.
	MinSize int
	// AvgSize sets how often the hash cuts after MinSize: once in AvgSize
	// bytes on random content. It must be a power of two, since the cut test
	// masks the hash with AvgSize-1.
	AvgSize int
	// MaxSize is the largest chunk: a chunk that reaches it is cut whatever
	// the hash says.
	MaxSize int
}

// DefaultChunkParams returns the provisional sizes of the specification:
// 256 KiB minimum, 1 MiB average and 4 MiB maximum (format specification
// section 10, design 6.4), until M1's measurement fixes them.
func DefaultChunkParams() ChunkParams {
	return ChunkParams{
		MinSize: 256 * 1024,
		AvgSize: 1024 * 1024,
		MaxSize: 4 * 1024 * 1024,
	}
}

// Validate reports whether the sizes can be used: all positive, in the order
// min <= avg <= max, the average a power of two, and the maximum at most
// 16 MiB, the largest chunk a reader accepts (format.MaxChunkSize, F-092).
func (p ChunkParams) Validate() error {
	if p.MinSize <= 0 || p.AvgSize <= 0 || p.MaxSize <= 0 {
		return fmt.Errorf("engine: chunk sizes must be positive")
	}
	if p.MinSize > p.AvgSize || p.AvgSize > p.MaxSize {
		return fmt.Errorf("engine: chunk sizes must satisfy min <= avg <= max")
	}
	if p.AvgSize&(p.AvgSize-1) != 0 {
		return fmt.Errorf("engine: average chunk size %d is not a power of two", p.AvgSize)
	}
	if p.MaxSize > format.MaxChunkSize {
		return fmt.Errorf("engine: max chunk size is capped at 16 MiB")
	}
	return nil
}

// ForEachChunk splits the content of r into content-defined chunks with a
// gear hash and calls fn with each chunk in order. Each chunk is a fresh
// slice that fn may keep. Every chunk but the last has MinSize to MaxSize
// bytes, the last has 1 to MaxSize bytes, and empty content gives no chunk
// (F-135). The boundaries depend only on the content and params, not on how r
// delivers the bytes. ForEachChunk returns fn's first error unchanged, and
// wraps an error from r.
func ForEachChunk(r io.Reader, params ChunkParams, fn func(chunk []byte) error) error {
	if err := params.Validate(); err != nil {
		return err
	}
	table := gearTable()
	mask := uint64(params.AvgSize - 1)
	br := bufio.NewReaderSize(r, 1024*1024)
	chunk := make([]byte, 0, params.MaxSize)
	var h uint64

	tmp := make([]byte, 256*1024)
	for {
		n, readErr := br.Read(tmp)
		if n > 0 {
			for _, b := range tmp[:n] {
				h = (h << 1) + table[b]
				chunk = append(chunk, b)
				if len(chunk) >= params.MinSize && ((h&mask) == 0 || len(chunk) >= params.MaxSize) {
					if err := fn(append([]byte(nil), chunk...)); err != nil {
						return err
					}
					chunk = chunk[:0]
					h = 0
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("engine: reading content to chunk: %w", readErr)
		}
	}
	if len(chunk) > 0 {
		return fn(append([]byte(nil), chunk...))
	}
	return nil
}

// forEachChunkBorrowed is ForEachChunk for the engine's commit (the slice 5
// plan's 4.1 and its 5.1, cut 1): it cuts the content of r at the same
// places, by the same gear hash and sizes, but lends fn each chunk, a slice
// that is valid only until fn returns and that the next chunk overwrites,
// and it reads r through its own buffer of 256 KiB with no bufio.Reader, so
// it holds one chunk of MaxSize and that buffer, and no copy of a chunk: the
// commit seals or hashes each chunk at once, and copies only the bytes it
// keeps. ForEachChunk keeps its contract that each chunk is the caller's
// (TestForEachChunkOwnsChunks), and FuzzForEachChunk checks that both cut
// the same chunks. It returns fn's first error unchanged and wraps an error
// from r; a reader that gives no bytes and no error 100 times running gives
// io.ErrNoProgress, wrapped, as bufio.Reader does under ForEachChunk.
func forEachChunkBorrowed(r io.Reader, params ChunkParams, fn func(chunk []byte) error) error {
	if err := params.Validate(); err != nil {
		return err
	}
	table := gearTable()
	mask := uint64(params.AvgSize - 1)
	chunk := make([]byte, 0, params.MaxSize)
	var h uint64

	buf := make([]byte, 256*1024)
	for empty := 0; ; {
		n, readErr := r.Read(buf)
		for _, b := range buf[:n] {
			h = (h << 1) + table[b]
			chunk = append(chunk, b)
			if len(chunk) >= params.MinSize && ((h&mask) == 0 || len(chunk) >= params.MaxSize) {
				if err := fn(chunk); err != nil {
					return err
				}
				chunk = chunk[:0]
				h = 0
			}
		}
		switch {
		case readErr == io.EOF:
		case readErr != nil:
			return fmt.Errorf("engine: reading content to chunk: %w", readErr)
		case n == 0:
			if empty++; empty == 100 {
				return fmt.Errorf("engine: reading content to chunk: %w", io.ErrNoProgress)
			}
			continue
		default:
			empty = 0
			continue
		}
		break
	}
	if len(chunk) > 0 {
		return fn(chunk)
	}
	return nil
}

// gearTable returns the gear hash's 256 random-looking 64-bit values, one per
// byte value, from a fixed splitmix64 sequence, so every device cuts the same
// content at the same places.
func gearTable() [256]uint64 {
	var table [256]uint64
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range table {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		table[i] = z ^ (z >> 31)
	}
	return table
}
