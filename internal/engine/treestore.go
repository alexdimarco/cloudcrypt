// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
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
	// gen is the log's generation, which the tests' seam
	// Options.histFault is given (sessionStore).
	gen [16]byte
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
//
// A failed read, append or scan sets failed, but once the store is closed,
// when every read fails with state.ErrClosed: a failure of the history
// file, which asks the next refresh for a rebuild (layout L-5; the plan's
// 2.4 and 3.3; Vault.rebuildDue). The flag belongs to the store's
// generation, so a failed read of a view held over an older generation,
// which a rebuild in the session left open, asks for none. A failed read
// or scan also sets readFailed, which a failed append does not: Close
// removes the generations a session held only after a failed read of the
// generation the cache on disk names (cacheState.onDisk), which the next
// Open would meet again, and keeps them after failed appends alone, as on
// a full disk, and after a failed read of another generation, the cache's
// generation reading as before (the main Claude session's decisions G31
// and J52 of 2026-12-15).
type sessionStore struct {
	dir stateDir
	src *seal.Source
	// gen is the generation made, once ts is set; it is read and written
	// under the gate.
	gen        [16]byte
	ts         atomic.Pointer[treeStore]
	failed     atomic.Bool
	readFailed atomic.Bool
	closed     atomic.Bool
	// fault is the tests' seam Options.histFault: when set, it is asked
	// before each read and append of the store, with the store's
	// generation, and an error it gives fails the call.
	fault func(gen [16]byte, write bool) error
}

// newSessionStore returns a session store over no history file yet, which
// makes a new generation at its first append.
func (v *Vault) newSessionStore() *sessionStore {
	return &sessionStore{dir: v.ss.dir, src: v.o.Source, fault: v.o.histFault}
}

// note records err, a failed use of the history file, in failed, and in
// readFailed too for a read or a scan (read set), unless the store is
// closed, and returns it.
func (s *sessionStore) note(err error, read bool) error {
	if err != nil && !s.closed.Load() && !errors.Is(err, state.ErrClosed) {
		s.failed.Store(true)
		if read {
			s.readFailed.Store(true)
		}
	}
	return err
}

// faultOf asks the tests' seam, when set, whether a read (write false) or
// an append of the store's generation fails.
func (s *sessionStore) faultOf(ts *treeStore, write bool) error {
	if s.fault == nil {
		return nil
	}
	var gen [16]byte
	if ts != nil {
		gen = ts.gen
	}
	return s.fault(gen, write)
}

func (s *sessionStore) Read(r tree.Ref) ([]byte, error) {
	ts := s.ts.Load()
	if err := s.faultOf(ts, false); err != nil {
		return nil, s.note(err, true)
	}
	if ts != nil {
		b, err := ts.Read(r)
		return b, s.note(err, true)
	}
	return nil, s.note(errNoHistory, true)
}

func (s *sessionStore) Append(blocks [][]byte) ([]tree.Ref, error) {
	ts := s.ts.Load()
	if ts == nil {
		gen, err := s.src.ID()
		if err != nil {
			return nil, s.note(fmt.Errorf("engine: drawing the history file's generation: %w", err), false)
		}
		log, err := s.dir.CreateLog(historyFile, gen)
		if err != nil {
			return nil, s.note(err, false)
		}
		ts = &treeStore{log: log, gen: gen}
		s.gen = gen
		s.ts.Store(ts)
	}
	if err := s.faultOf(ts, true); err != nil {
		return nil, s.note(err, false)
	}
	refs, err := ts.Append(blocks)
	return refs, s.note(err, false)
}

func (s *sessionStore) Scan(fn func(r tree.Ref, block []byte) error) error {
	if ts := s.ts.Load(); ts != nil {
		return s.note(ts.Scan(fn), true)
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
	s.ts.Store(&treeStore{log: log, gen: gen})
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
// tree.ErrStore (layout 4), and which sets no failure. A nil store closes
// nothing.
func (s *sessionStore) close() error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	if ts := s.ts.Load(); ts != nil {
		return ts.log.Close()
	}
	return nil
}
