// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"io"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// A batch of changes, which one Commit writes as one segment, and its
// splitting into parts (the M2 design's 4.1 and 4.6; the slice 5 plan's 2.2
// and 4.6).

// Batch is the changes one Commit writes as one segment, in op order
// (design 4.1).
type Batch struct{ Ops []Op }

// OpKind is the kind of one change (design 4.1).
type OpKind uint8

// The kinds of change, each written as a record of the matching kind
// (format.KindPut, KindMove, KindDelete, KindDiscard, KindRaiseMinWriter).
const (
	// OpPutFile puts a file: its content and metadata.
	OpPutFile OpKind = iota + 1
	// OpPutFolder puts a folder.
	OpPutFolder
	// OpMove moves or renames a node.
	OpMove
	// OpDelete deletes a node.
	OpDelete
	// OpDiscard discards a version, as a conflict copy resolved away.
	OpDiscard
	// OpRaiseMinWriter raises the vault's minWriter (F-184).
	OpRaiseMinWriter
)

// Op is one change. Base lists what the caller's plan replaces; the engine
// adds the other members of each named version's group (M2-D12; F-230).
type Op struct {
	Kind OpKind
	// Node is the node the op changes; zero for a new node, whose id the
	// engine draws.
	Node format.NodeID
	// New marks Node as a new node's id that NewNodeID drew, so that other
	// ops of the batch can name it as their parent (M2R-29; the slice 5
	// plan's S5-2).
	New bool
	// Parent is the node's folder. It may be a node that a New op of the
	// same batch creates.
	Parent format.NodeID
	Name   string
	// Base lists the versions the op replaces; a move holds exactly one.
	Base []format.VersionID
	// Content is an OpPutFile's bytes. It is an io.ReadSeeker, not design
	// 4.1's io.Reader, so that the record cap's counting pass can read a
	// file twice (design 4.4; the slice 5 plan's S5-1 and question P-1).
	Content io.ReadSeeker
	// Size is the size the caller read, for an OpPutFile: a different count
	// fails the batch.
	Size int64
	// Stable is called, for an OpPutFile, before each pack that holds its
	// chunks is written and at the end of each read of its content; an
	// error fails the batch (design 4.4; M2R-10).
	Stable     func() error
	Modified   int64
	Executable bool
	// Target is the version an OpDiscard discards.
	Target format.VersionID
	// Level is an OpRaiseMinWriter's level, at most format.BuildLevel
	// (F-184).
	Level uint16
	// Unit ties ops together: ops with equal non-zero Unit are never split
	// apart (SplitBatch).
	Unit int
}

// SplitBatch splits b, at unit boundaries and in op order, into batches
// within the part limits (the slice 5 plan's S5-17), counting the bases
// F-230 may add at their most (S5-20). A unit that cannot fit alone gives
// ErrFileTooLarge for its first op (design 4.1, 4.6). A nil or empty batch
// gives ErrEmptyBatch, as Commit does (P-18). M3 commits through it.
//
// Not built yet: it gives an error that says so (the plan's sub-step 2).
func SplitBatch(b *Batch, p ChunkParams) ([]*Batch, error) {
	return nil, notBuilt("SplitBatch")
}
