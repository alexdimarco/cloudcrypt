// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"fmt"
	"sync/atomic"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// historyFile is the name of the history file's log in the vault's state
// folder: state names generation g of it tree.store-<g in hex> (the M2
// design's note beside 6.2; layout 2.4).
const historyFile = "tree.store"

// treeStore is the tree.Store of one generation of the history file, the
// one tree.Store in production (layout 3.3 and decision L-6), over a
// state.Log of the vault's state folder. The log checks each block's frame
// by its length and CRC-32C, which finds damage, not tampering (layout
// 2.4). A block never changes once appended, so a snapshot over a treeStore
// reads its history for as long as the log is open; once the log is
// closed, every read fails with state.ErrClosed, which the tree wraps as
// tree.ErrStore, and the snapshot still answers its in-memory queries
// (layout 4).
type treeStore struct {
	log *state.Log
}

// Read returns the block whose frame starts at r.Off, checked against its
// length and its CRC-32C (state.ErrLogDamaged). It is safe for concurrent
// use, as Log.Read is.
func (s *treeStore) Read(r tree.Ref) ([]byte, error) {
	return s.log.Read(r.Off, r.Len)
}

// Append appends blocks to the log in one write, with no flush, and returns
// where each block's frame starts, which is what tree.Ref.Off means. The
// tree hands it at most 4 MiB a call (layout LR-4), under Log.Append's
// 64 MiB, and only the engine spills and builds, under its gate, so calls
// never overlap (layout 4).
func (s *treeStore) Append(blocks [][]byte) ([]tree.Ref, error) {
	offs, err := s.log.Append(blocks)
	if err != nil {
		return nil, err
	}
	refs := make([]tree.Ref, len(blocks))
	for i, b := range blocks {
		refs[i] = tree.Ref{Off: offs[i], Len: uint32(len(b))}
	}
	return refs, nil
}

// Scan calls fn with each block of the log in file order, with the Ref that
// Append gave it. Log.Scan reuses its buffer, so a block is valid only until
// fn returns, as tree.Store.Scan says.
func (s *treeStore) Scan(fn func(r tree.Ref, block []byte) error) error {
	return s.log.Scan(func(off int64, block []byte) error {
		return fn(tree.Ref{Off: off, Len: uint32(len(block))}, block)
	})
}

// sessionStore is the tree.Store of a session's trees (the slice 4 plan's
// 2.4): a treeStore over the generation of the history file that the cache
// Open loaded names, cut back to the length it names (bind), or else over
// a new generation, which it makes at the first Append, the generation
// drawn from Options.Source (layout 2.1). Until then no block exists, so a
// read finds none and a scan gives none, and a session that appends
// nothing, with no segment merged and no spill, writes no history file at
// all [judgement: a vault whose seen set is empty has no history to keep,
// and its Open then writes nothing to this device's state, as the reading
// of S4-7 by TestOpenKeepsDamagedAndNewerState asks]. Read and Scan are
// safe for concurrent use with Append, which only the gate's holder calls:
// a Merge, a Spill or a Builder.
type sessionStore struct {
	dir stateDir
	src *seal.Source
	// gen is the generation made, once ts is set; it is read and written
	// under the gate.
	gen [16]byte
	ts  atomic.Pointer[treeStore]
}

func (s *sessionStore) Read(r tree.Ref) ([]byte, error) {
	if ts := s.ts.Load(); ts != nil {
		return ts.Read(r)
	}
	return nil, errNoHistory
}

func (s *sessionStore) Append(blocks [][]byte) ([]tree.Ref, error) {
	ts := s.ts.Load()
	if ts == nil {
		gen, err := s.src.ID()
		if err != nil {
			return nil, fmt.Errorf("engine: drawing the history file's generation: %w", err)
		}
		log, err := s.dir.CreateLog(historyFile, gen)
		if err != nil {
			return nil, err
		}
		ts = &treeStore{log: log}
		s.gen = gen
		s.ts.Store(ts)
	}
	return ts.Append(blocks)
}

func (s *sessionStore) Scan(fn func(r tree.Ref, block []byte) error) error {
	if ts := s.ts.Load(); ts != nil {
		return ts.Scan(fn)
	}
	return nil
}

// bind makes the store read and append generation gen of the history file,
// opened as log, which the cache Open loaded names (the plan's 2.4, "Late
// binding"); a nil log, for a cache that names no history file, binds
// nothing, and the store makes a new generation at its first append.
func (s *sessionStore) bind(log *state.Log, gen [16]byte) {
	if log == nil {
		return
	}
	s.gen = gen
	s.ts.Store(&treeStore{log: log})
}

// made reports the generation of the history file the store made or was
// bound to, and whether it has one.
func (s *sessionStore) made() ([16]byte, bool) { return s.gen, s.ts.Load() != nil }

// sync flushes the history file to the disk, when the store has one, before
// a cache that names its length is written (layout L-11; the plan's 3.5).
func (s *sessionStore) sync() error {
	if ts := s.ts.Load(); ts != nil {
		return ts.log.Sync()
	}
	return nil
}

// extent returns the generation and the length of the history file, which
// a cache key names (CacheKey.StoreGen and StoreLen): the zero generation
// and 0 when the store has none, as for a session that appended nothing
// [judgement: the next Open then needs no history file].
func (s *sessionStore) extent() ([16]byte, int64) {
	if ts := s.ts.Load(); ts != nil {
		return s.gen, ts.log.Len()
	}
	return [16]byte{}, 0
}

// close closes the history file, if the store made one: a view held past
// it fails its history reads with state.ErrClosed, which the tree wraps as
// tree.ErrStore (layout 4). A nil store closes nothing.
func (s *sessionStore) close() error {
	if s == nil {
		return nil
	}
	if ts := s.ts.Load(); ts != nil {
		return ts.log.Close()
	}
	return nil
}
