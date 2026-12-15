// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Reading the vault (design 5.1 and 5.7; the slice 4 plan's 2.1 and 2.2):
// what Read needs of a version (Entry), here since the slice 4 plan's
// sub-step 9, whose placeholder's Entry waits; and, from its sub-step 10,
// Content, which gives a version's key id and chunk list from the newest
// view. None of them takes the gate (design 4.2).

// errContentWaiting: the content of a version waits, as a move's whose put
// has not arrived (L-8; Entry.Chunks is nil).
var errContentWaiting = errors.New("engine: the content of this version is waiting for the put it takes it from")

// Entry is what Read needs of one version of a node (design 5.1, with the
// notes of L-2, L-8 and LR-13).
type Entry struct {
	// Version is the version's id.
	Version format.VersionID
	// Size is the content's size, the sum of its chunks' plain lengths.
	Size uint64
	// KeyID is the key id of the content home, the segment whose inline
	// table the chunk list's location-0x02 entries name, under which the
	// chunk ids were computed (F-045, F-126).
	KeyID [16]byte
	// ContentHome is that segment.
	ContentHome wire.ObjectID
	// Chunks is the chunk list. It is nil only while the content waits, as
	// for a move whose put has not arrived (L-8), and empty, not nil, for a
	// version that holds no content, a delete or a folder [judgement].
	Chunks []format.ChunkRef
	// ContentRecord is where the put whose chunk list the version uses was
	// read, the version itself for a put, found through moves for a move
	// (design 3.3 step 3; F-202).
	ContentRecord tree.Home
}

// Entry returns what Read needs of version v of node n, and false when v is
// not a version of n in this view (design 5.1). A kept head of a live node
// comes from tree.Snapshot.Heads, which reads one block of the history file
// for it; any other version from tree.Snapshot.Version, which derives n's
// chain from the history file (L-8), so a moved file whose put is no
// longer a head is read through that put. On the placeholder of a rebuild
// it waits: an error of class wire.Waiting (layout LR-13; Rebuilding). An
// error of the history file wraps tree.ErrStore, and asks the next refresh
// for a rebuild (the plan's 2.4). It never takes the gate (design 4.2).
func (s *Snapshot) Entry(n format.NodeID, v format.VersionID) (Entry, bool, error) {
	if s.rebuilding {
		return Entry{}, false, waiting(errRebuilding)
	}
	view, ok, err := s.version(n, v)
	if err != nil || !ok {
		return Entry{}, ok, err
	}
	e := Entry{Version: view.ID, ContentRecord: view.ContentHome}
	switch {
	case view.ContentWaiting:
	case view.Kind == format.KindDelete || view.NodeKind != format.NodeFile:
		e.Chunks = []format.ChunkRef{}
	default:
		e.Size, e.KeyID, e.ContentHome = view.Size, view.ContentHome.KeyID, view.ContentHome.Segment
		e.Chunks = view.Chunks
		if e.Chunks == nil {
			e.Chunks = []format.ChunkRef{}
		}
	}
	return e, true, nil
}

// version returns what the view shows of version v of node n: from Heads
// when n is live, for a kept head, and otherwise from Version, which
// derives n's chain.
func (s *Snapshot) version(n format.NodeID, v format.VersionID) (tree.VersionView, bool, error) {
	if nv, ok := s.Node(n); ok && nv.State == tree.StateLive {
		heads, err := s.Heads(n)
		if err != nil {
			return tree.VersionView{}, false, err
		}
		for _, h := range heads {
			if h.ID == v {
				return h.VersionView, true, nil
			}
		}
	}
	return s.Version(n, v)
}

// Content returns the key id and the chunk list of version ver of node n in
// the newest view (design 5.1; the slice 4 plan's 2.2), which M3 compares a
// mirror file with (MatchContent): those of Snapshot.Entry, so for a
// version that is not a head they come from the history file, also once
// the put's segment has left the vault folder (L-8), and a delete or a
// folder gives an empty chunk list (the main Claude session's decision C4
// of 2026-12-14). A version the view does not hold as a version of n gives
// ErrNoVersion (decision C3); content that waits, as a move's whose put
// has not arrived, or the placeholder of a rebuild, an error of class
// wire.Waiting; an error of the history file wraps tree.ErrStore, and asks
// the next refresh for a rebuild (the plan's 2.4). It gives ErrClosed from
// the moment Close begins, and never takes the gate (design 4.2).
func (v *Vault) Content(ctx context.Context, n format.NodeID, ver format.VersionID) (keyID [16]byte, chunks []format.ChunkRef, err error) {
	if v.shut.Load() {
		return [16]byte{}, nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return [16]byte{}, nil, err
	}
	s := v.snap.Load()
	if s == nil {
		return [16]byte{}, nil, ErrClosed
	}
	e, ok, err := s.Entry(n, ver)
	switch {
	case err != nil:
		return [16]byte{}, nil, err
	case !ok:
		return [16]byte{}, nil, ErrNoVersion
	case e.Chunks == nil:
		return [16]byte{}, nil, waiting(errContentWaiting)
	}
	return e.KeyID, e.Chunks, nil
}
