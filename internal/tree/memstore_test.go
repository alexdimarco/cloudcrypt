// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"sync"
	"testing"
)

// memHeader stands for the state header and generation a real store file
// begins with, so no block is at offset 0.
const memHeader = 32

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// scanScribble is the byte the memStore's Scan writes over its buffer once
// fn returns.
const scanScribble = 0xee

// Errors the memStore's planted faults return.
var (
	errMemRead   = errors.New("memStore: planted read failure")
	errMemAppend = errors.New("memStore: planted append failure")
)

// memStore is an in-memory Store for this package's tests. It frames each
// block as state.Log does (layout 3.3): a u32 length, the block, and a
// CRC-32C of both, so offsets and reads behave as in a file. It is safe for
// concurrent use.
type memStore struct {
	mu   sync.Mutex
	data []byte
	// reads counts Read calls. failRead, when above zero, counts down at
	// each Read, and the Read that brings it to zero fails. failAppend
	// makes every Append fail.
	reads      int
	failRead   int
	failAppend bool
}

func newMemStore() *memStore { return &memStore{data: make([]byte, memHeader)} }

func (m *memStore) Append(blocks [][]byte) ([]Ref, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAppend {
		return nil, errMemAppend
	}
	refs := make([]Ref, len(blocks))
	for i, b := range blocks {
		off := len(m.data)
		refs[i] = Ref{Off: int64(off), Len: uint32(len(b))}
		m.data = binary.BigEndian.AppendUint32(m.data, uint32(len(b)))
		m.data = append(m.data, b...)
		m.data = binary.BigEndian.AppendUint32(m.data, crc32.Checksum(m.data[off:], castagnoli))
	}
	return refs, nil
}

func (m *memStore) Read(r Ref) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	if m.failRead > 0 {
		m.failRead--
		if m.failRead == 0 {
			return nil, errMemRead
		}
	}
	return m.frame(r.Off, r.Len)
}

// frame returns a copy of the block whose frame starts at off, checking
// its length and checksum.
func (m *memStore) frame(off int64, n uint32) ([]byte, error) {
	end := off + 4 + int64(n) + 4
	if off < memHeader || end > int64(len(m.data)) || binary.BigEndian.Uint32(m.data[off:]) != n {
		return nil, fmt.Errorf("memStore: no frame of %d bytes at %d", n, off)
	}
	if crc32.Checksum(m.data[off:end-4], castagnoli) != binary.BigEndian.Uint32(m.data[end-4:]) {
		return nil, fmt.Errorf("memStore: frame at %d is damaged", off)
	}
	return bytes.Clone(m.data[off+4 : end-4]), nil
}

// Scan hands fn each block in one buffer that it reuses for the next, as
// state.Log.Scan does, and writes scanScribble over it once fn returns, so
// any test fails whose tree keeps a scanned block past fn (the contract of
// Store.Scan).
func (m *memStore) Scan(fn func(r Ref, block []byte) error) error {
	m.mu.Lock()
	var frames []Ref
	for off := int64(memHeader); off < int64(len(m.data)); {
		n := binary.BigEndian.Uint32(m.data[off:])
		frames = append(frames, Ref{Off: off, Len: n})
		off += 4 + int64(n) + 4
	}
	m.mu.Unlock()
	var buf []byte
	for _, r := range frames {
		b, err := m.Read(r)
		if err != nil {
			return err
		}
		buf = append(buf[:0], b...)
		err = fn(r, buf)
		for i := range buf {
			buf[i] = scanScribble
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// size returns the store's length, as a cache key's StoreLen records it.
func (m *memStore) size() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.data))
}

// Interface check.
var _ Store = (*memStore)(nil)

// TestMemStoreScanSeesBlocksBeforeIt checks that the tests' Store keeps the
// contract Store.Scan states, as state.Log does: an Append that runs while
// a Scan goes on adds no block to that Scan, and the next Scan gives it
// (finding open/store-scan-append-contract of slice 2's review). The
// concurrent tests run a removal's Scan beside the gate's spills, so they
// rely on it.
// Break it by: in memStore.Scan, read each frame's place from the store's
// length at each step, instead of listing the frames when it begins.
func TestMemStoreScanSeesBlocksBeforeIt(t *testing.T) {
	st := newMemStore()
	if _, err := st.Append([][]byte{[]byte("a"), []byte("b")}); err != nil {
		t.Fatal(err)
	}
	scan := func(during func() error) []string {
		var seen []string
		err := st.Scan(func(_ Ref, b []byte) error {
			seen = append(seen, string(b))
			if len(seen) == 1 && during != nil {
				return during()
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		return seen
	}
	got := scan(func() error {
		_, err := st.Append([][]byte{[]byte("c")})
		return err
	})
	if want := "a b"; strings.Join(got, " ") != want {
		t.Errorf("a Scan during which c was appended gave %q, want %q", got, want)
	}
	if got, want := scan(nil), "a b c"; strings.Join(got, " ") != want {
		t.Errorf("the next Scan gave %q, want %q", got, want)
	}
}
