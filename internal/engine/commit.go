// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Committing (the M2 design's section 4; docs/plan-m2-slice5.md): Commit,
// its receipt and its errors. M2's slice 5 builds it a sub-step at a time
// (the plan's section 7). Its sub-step 2 declares the API of the plan's
// 2.2, each call that is not built yet giving an error that says so
// (notBuilt), so that a test of a behaviour not yet built fails on that
// behaviour, not on compiling (design 11.2).

// Commit writes b as one segment, after refreshing, and returns what it
// wrote; planned is the snapshot the caller planned b from (design 4.1).
// A refusal is a *WriteStop (errors.As). An error after the segment
// reached the vault folder leaves it there, and the next refresh admits
// it as this device's (the slice 5 plan's S5-11); until the view holds
// it, for at most Limits.Grace, Commit refuses with an error of class
// wire.Waiting (S5-24). A pending own line of this device that no listing
// resolves also makes Commit refuse with an error of class wire.Waiting,
// with no time limit, wrapping the listing's error when the line's shard
// could not be listed whole (S5-5). A Commit that Close cuts short, during
// the floor's wait included, gives context.Canceled; one that starts after
// Close, ErrClosed (S5-25). A nil or empty batch gives ErrEmptyBatch
// (P-18). M3 commits through SplitBatch (S5-17).
//
// Not built yet: it writes nothing, takes no lock and gives an error that
// says so (the plan's sub-step 2).
func (v *Vault) Commit(ctx context.Context, b *Batch, planned *Snapshot) (Receipt, error) {
	return Receipt{}, notBuilt("Commit")
}

// Receipt is returned only once the segment is in the vault folder and
// this device's state records it as published, with its seen row, and its
// records are merged into the published view (design 4.1 and 4.9 step 4;
// the slice 5 plan's S5-11).
type Receipt struct {
	// Segment is the segment's object id, and SHA256 the SHA-256 of its
	// bytes (F-012).
	Segment wire.ObjectID
	SHA256  [32]byte
	// Tag and Seq are its device tag and sequence number (F-102, F-103).
	Tag [16]byte
	Seq uint64
	// Versions holds one version id per op, in op order (M2R-3, M2R-4).
	Versions []format.VersionID
	// Nodes holds one node id per op: the drawn ids for new nodes.
	Nodes []format.NodeID
	// KeyID is the key the chunk ids were computed under.
	KeyID [16]byte
	// Chunks holds, per op, each OpPutFile's chunk list (design 7.2.1),
	// sharing the records' slices.
	Chunks [][]format.ChunkRef
}

// The errors of Commit and SplitBatch (design 4.1; the slice 5 plan's 2.2).
var (
	// ErrStale: the vault changed since the batch was planned. A
	// *StaleError says how, and errors.Is(err, ErrStale) holds for it; one
	// that names no node says the folder changed under the commit (the
	// plan's S5-6 and S5-9; P-21).
	ErrStale = errors.New("engine: the vault changed since the plan was made; plan again")
	// ErrBatchTooLarge: the batch does not fit one segment by the worst-case
	// estimate (design 4.6; F-232).
	ErrBatchTooLarge = errors.New("engine: the batch does not fit one segment; split it")
	// ErrFileTooLarge: a file's chunk list does not fit one record (design
	// 4.4).
	ErrFileTooLarge = errors.New("engine: the file's chunk list does not fit one record")
	// ErrContentChanged: a file changed while it was read (design 4.4;
	// M2R-10).
	ErrContentChanged = errors.New("engine: the file changed while it was read")
	// ErrEmptyBatch: a nil batch, or one with no op, which no segment can
	// hold, since a segment holds at least one record (F-115; the plan's
	// question P-18) [judgement: an error of its own, as an *OpError would
	// name no op].
	ErrEmptyBatch = errors.New("engine: the batch holds no change, and a segment holds at least one record")
)

// StaleError names the nodes whose heads changed, or a New node that
// exists. One that names no node blames no node: M3 plans the whole batch
// again from a fresh snapshot and counts the try against the batch, since
// design 4.2's bound of tries counts nodes (the slice 5 plan's P-21). Its
// Cause says why (P-8); packs this commit wrote may then remain, kept for
// a retry (S5-6, P-21). errors.Is(err, ErrStale) holds for it.
type StaleError struct {
	Nodes []format.NodeID
	// Cause says why the commit was stale (the plan's question P-8).
	Cause StaleCause
}

// Error gives ErrStale's text, with how many nodes e names and its cause.
func (e *StaleError) Error() string {
	return fmt.Sprintf("%v (%d nodes changed, cause %d)", ErrStale, len(e.Nodes), e.Cause)
}

// Unwrap returns ErrStale, so that errors.Is(err, ErrStale) holds.
func (e *StaleError) Unwrap() error { return ErrStale }

// StaleCause says why a commit was stale (the slice 5 plan's question P-8)
// [judgement: the names].
type StaleCause uint8

const (
	// StaleHeads: the nodes named changed, or a New node exists.
	StaleHeads StaleCause = iota
	// StalePlanned: planned is nil, a placeholder, or another session's
	// (the plan's 3.3).
	StalePlanned
	// StaleKeysChanged: keys/ changed during the commit (the plan's S5-9).
	StaleKeysChanged
	// StaleCheckFailed: a reused pack or segment failed its check again
	// (the plan's S5-6).
	StaleCheckFailed
)

// OpError names the op that failed the whole batch (design 4.1 and 4.2).
type OpError struct {
	// Index is the op's place in the batch's Ops.
	Index int
	// Err is ErrFileTooLarge, ErrContentChanged, a read error, or an op the
	// encoder refuses (F-177).
	Err error
}

// Error names the op by its place in the batch and gives its error.
func (e *OpError) Error() string {
	return fmt.Sprintf("engine: op %d of the batch: %v", e.Index, e.Err)
}

// Unwrap returns Err.
func (e *OpError) Unwrap() error { return e.Err }

// commitBounds holds the bounds of a commit that the seams of Options of
// the same names lower in tests (the slice 5 plan's 2.1); outside tests
// each is the number below (defaultCommitBounds).
type commitBounds struct {
	// packTarget: a pack is closed before the next chunk would take it past
	// 4 MiB (the plan's S5-17 [judgement], until the owner's answer to its
	// question P-14), well within F-098's cap of 32 MiB.
	packTarget int
	// splitTarget, splitRecords and splitEntries are the part limits of
	// SplitBatch: at most 4 MiB estimated, 16,384 records and 16,384
	// chunk-list entries in one part (S5-17 [judgement]), within F-232's
	// 14 MiB for one commit.
	splitTarget, splitRecords, splitEntries int
	// verifiedBytes bounds what one commit keeps of the footers of the packs
	// and the inline tables of the segments it verified, 4 MiB of entries,
	// the oldest dropped first and checked again if needed; retryChunks
	// bounds the retry map of M2R-10, 16,384 chunks (S5-6 [judgement]).
	verifiedBytes, retryChunks int
	// inlineSourceMax is the largest segment, 2 MiB, from which a commit
	// reuses an inline chunk (F-114); from a larger one the chunk is stored
	// again (S5-8 [judgement]).
	inlineSourceMax int
	// seenListMax is the most tags a segment's seen list names, F-108's
	// 1,024; baseIDsMax the most version ids a base holds, the record field
	// table's 256 (F-172; F-230's "up to the 256 ids a base holds"), a
	// move's added discards being cut at one less (addedDiscards).
	seenListMax, baseIDsMax int
}

// defaultCommitBounds returns the bounds of a commit outside tests.
func defaultCommitBounds() commitBounds {
	return commitBounds{
		packTarget: 4 << 20, splitTarget: 4 << 20, splitRecords: 16384, splitEntries: 16384,
		verifiedBytes: 4 << 20, retryChunks: 16384, inlineSourceMax: 2 << 20,
		seenListMax: 1024, baseIDsMax: 256,
	}
}

// addedDiscards is the most discards F-230 adds to one move, or to one
// discard of a member of a group: one less than a base holds, F-232's "up
// to 255 more discards" (the plan's S5-15).
func (b commitBounds) addedDiscards() int { return b.baseIDsMax - 1 }

// commitBounds returns the bounds of a commit this session keeps to: each
// seam of o that is set, and the default for the others.
func (o *Options) commitBounds() commitBounds {
	b := defaultCommitBounds()
	for _, s := range []struct {
		seam  int
		bound *int
	}{
		{o.packTarget, &b.packTarget},
		{o.splitTarget, &b.splitTarget},
		{o.splitRecords, &b.splitRecords},
		{o.splitEntries, &b.splitEntries},
		{o.verifiedBytes, &b.verifiedBytes},
		{o.retryChunks, &b.retryChunks},
		{o.inlineSourceMax, &b.inlineSourceMax},
		{o.seenListMax, &b.seenListMax},
		{o.baseIDsMax, &b.baseIDsMax},
	} {
		if s.seam > 0 {
			*s.bound = s.seam
		}
	}
	return b
}

// notBuilt returns the error of a call of the slice 5 plan's 2.2 that is
// not built yet, naming the call (the plan's sub-step 2): such a call
// writes nothing and takes no lock before it gives it, so that a test of a
// behaviour not yet built fails on that behaviour, not on compiling
// (design 11.2). Each use goes as its sub-step builds the call.
func notBuilt(what string) error {
	return fmt.Errorf("engine: %s is not built yet (M2 slice 5)", what)
}
