// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"errors"
	"fmt"
)

// Store holds the history of one store generation: blocks of rows, one node
// per block, that the tree appended. It is the "one interface" of condition
// M2R-11 (layout 3.3). The engine implements it over a state.Log; the
// tree's tests use an in-memory Store. A block never changes once appended,
// so every snapshot made over a Store stays valid while the Store is open.
type Store interface {
	// Read returns the block at r exactly as it was appended, or an error.
	// It may run concurrently with other calls.
	Read(r Ref) ([]byte, error)
	// Append adds blocks after everything appended before, without
	// flushing, and returns where each one is. Calls never overlap.
	Append(blocks [][]byte) ([]Ref, error)
	// Scan calls fn with every block appended before it began, in file
	// order. It may run concurrently with other calls, an Append among
	// them, as state.Log.Scan may, which reads up to the length the log
	// records when it begins, a length an Append moves only once its write
	// is done: so Scan gives every block of each Append that returned
	// before it began, no block of an Append that began after it, and, of
	// an Append that runs as it begins, all of its blocks or none. The tree
	// needs no more: every block of a snapshot was appended before any call
	// on that snapshot began, and a block that another snapshot appends at
	// the same time only adds ids to a rebuilt Bloom filter, or derives a
	// node again for nothing (rebuildBloom, merger.findAffected). A block
	// is valid only until fn returns: Scan may reuse its bytes for the next
	// block, as state.Log.Scan does, so fn copies whatever it keeps, and
	// the tree keeps nothing of a scanned block.
	Scan(fn func(r Ref, block []byte) error) error
}

// Ref locates one block of a Store.
type Ref struct {
	Off int64  // where the block's frame starts
	Len uint32 // the block's length, at most MaxBlock
}

// MaxBlock caps one block: at most 1,024 rows and 2 MiB, so the row of the
// largest record (1 MiB, F-119) always fits.
const MaxBlock = 2 << 20

// ErrStore classes every failed use of the Store: an error it returned, or a
// block that does not decode. A *StoreError carries it.
var ErrStore = errors.New("tree: the history store cannot be read")

// StoreError is a failed use of the Store at one block.
type StoreError struct {
	Ref Ref // the block, or the zero Ref for a failed Append or Scan
	Err error
}

// Error describes the failure and where it happened.
func (e *StoreError) Error() string {
	if e.Ref == (Ref{}) {
		return fmt.Sprintf("%v: %v", ErrStore, e.Err)
	}
	return fmt.Sprintf("%v: block at %d (%d bytes): %v", ErrStore, e.Ref.Off, e.Ref.Len, e.Err)
}

// Unwrap returns ErrStore and the cause, so errors.Is matches either.
func (e *StoreError) Unwrap() []error { return []error{ErrStore, e.Err} }

// A node's newest block is kept in 8 bytes (layout 2.2, hist): the offset
// in the high 40 bits and the length in the low 24. Zero means no block,
// which no real reference packs to, since a block is never empty.
const (
	refLenBits = 24
	refOffMax  = 1<<40 - 1
	refLenMax  = 1<<refLenBits - 1
)

// packRef packs r into a hist value. It reports false for a reference
// that does not fit: an offset below 0 or above 40 bits, or a length of 0
// or above MaxBlock.
func packRef(r Ref) (uint64, bool) {
	if r.Off < 0 || r.Off > refOffMax || r.Len == 0 || r.Len > MaxBlock {
		return 0, false
	}
	return uint64(r.Off)<<refLenBits | uint64(r.Len), true
}

// unpackRef is packRef's inverse; 0 gives the zero Ref.
func unpackRef(h uint64) Ref {
	return Ref{Off: int64(h >> refLenBits), Len: uint32(h & refLenMax)}
}
