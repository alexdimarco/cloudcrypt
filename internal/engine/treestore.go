// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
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
