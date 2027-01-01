// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Committing (the M2 design's section 4; docs/plan-m2-slice5.md): Commit,
// its receipt and its errors. M2's slice 5 builds it a sub-step at a time
// (the plan's section 7). Its sub-step 2 declares the API of the plan's
// 2.2, each call that is not built yet giving an error that says so
// (notBuilt), so that a test of a behaviour not yet built fails on that
// behaviour, not on compiling (design 11.2); its sub-step 3 builds the
// commit's path for a batch whose new chunks all go inline.

// Commit writes b as one segment, after refreshing, and returns what it
// wrote; planned is the snapshot the caller planned b from (design 4.1).
// A refusal is a *WriteStop (errors.As). An error after the segment
// reached the vault folder leaves it there, and the next refresh admits
// it as this device's (the slice 5 plan's S5-11); until the view holds
// it, for at most Limits.Grace, Commit refuses with an error of class
// wire.Waiting, and Status.Waiting.Own counts it (S5-24, S5-33). A pending
// own line of this device that no listing resolves also makes Commit
// refuse with an error of class wire.Waiting, with no time limit, wrapping
// the listing's error when the line's shard could not be listed whole,
// and Status.Waiting.Own counts it too (S5-5). A Commit that Close cuts
// short, during the floor's wait included, gives context.Canceled; one
// that starts after Close, ErrClosed (S5-25). A nil or empty batch gives
// ErrEmptyBatch (P-18). M3 commits through SplitBatch (S5-17).
//
// Built so far, by the plan's sub-step 3 (its section 7, item 3), for a
// batch whose new chunks all go inline: the refusal of an empty batch and
// the checks of each op (its 3.1 step 0), the refresh under Commit's hold
// of the gate (step 2; S5-21), nothing written while S4-7 holds, with an
// error that is not yet the *WriteStop of sub-step 4's refusals
// (stateHeld; the main Claude session's decision J94), then the own lines
// and own/chain the session holds as resolved whose saves failed saved
// again, before anything else, a refused commit included (saveOwn; S5-11,
// S5-28; decision J96), the two waits of S5-24 (ownWait), step 6: the
// current tag's pending lines resolved on F-228 as written, Commit waiting
// while one cannot be (resolveLines; S5-5, decision J90), S5-24's wait for
// a segment of the session checked again, and the ids of new nodes; the
// chunks of each file in the segment's inline table (step 7), the records
// with the caller's bases (step 8), a fresh tag when this device has none
// (step 9), the seal under the key KeyForKeychain gives (step 10; S5-16),
// and the write (step 11): the facts file, the pending line, the segment,
// sealed again on a name already taken (F-156), its shard folder listed
// at the next refresh (S5-23), the published line, own/chain, the seen row
// and the merge, then the receipt, and what a failed save or merge after
// the segment's PutNew keeps (writeSegment; S5-11, S5-22). Each file's
// bytes are counted against Op.Size and Op.Stable is called at the end of
// its read (chunkFiles; F-232). A batch whose new chunks pass the inline
// caps gives an error that says packs are not built. Not built yet: step
// 3's refusals and the stale check, the bases of whole groups, the
// estimate and the floor.
func (v *Vault) Commit(ctx context.Context, b *Batch, planned *Snapshot) (rc Receipt, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return Receipt{}, ErrClosed
	}
	// A failed access to this device's state is recorded as a refresh
	// records it (Status.LastStateWriteFailure; the plan's 2.2).
	defer func() { v.noteFailure(err) }()
	// Step 0: a segment holds at least one record (F-115), and a nil
	// batch's ops are never read (the plan's question P-18).
	if b == nil || len(b.Ops) == 0 {
		return Receipt{}, ErrEmptyBatch
	}
	if err := checkOps(b.Ops); err != nil {
		return Receipt{}, err
	}
	// What the session waits for of its own segments is published for
	// Status as Commit returns (Status.Waiting.Own; S5-33).
	defer v.publishOwnWaits()
	if _, err := v.refreshLocked(ctx, false); err != nil {
		return Receipt{}, err
	}
	// Nothing is written while S4-7 holds, the refresh's own finds
	// included (decision J94 of the main Claude session, point 2 (a)).
	if err := v.stateHeld(); err != nil {
		return Receipt{}, err
	}
	// What the session holds as resolved and has not saved, a published
	// line or own/chain whose save failed, is saved again first, own state
	// only and nothing to the vault folder, before S5-24's two waits and
	// every refusal that the plan's sub-step 4 adds to its step 3, so that
	// no refused commit leaves it unsaved, for a later Open to give its
	// number up if the segment then leaves the folder (saveOwn; S5-11,
	// S5-28; the main Claude session's decision J96, point 1, on finding
	// B2-2 of pass (B) of sub-step 3).
	saved := v.saveOwn(false)
	// The store calls run on a context that ends with the session too.
	ctx, stop := v.living(ctx)
	defer stop()
	// S5-24's two waits, before anything of the batch is read or written. A
	// refused commit whose save failed gives both errors, so that errors.Is
	// finds each (decision J96).
	if err := v.ownWait(ctx); err != nil {
		if saved != nil {
			err = errors.Join(err, saved)
		}
		return Receipt{}, err
	}
	if saved != nil {
		return Receipt{}, saved
	}
	key := v.KeyForKeychain()
	defer key.Key.Wipe()
	if key.KeyID == ([16]byte{}) {
		return Receipt{}, errors.New("engine: committing: this session holds no key to seal under (KeyForKeychain)")
	}
	idk, err := seal.ChunkIDKey(&key.Key)
	if err != nil {
		return Receipt{}, fmt.Errorf("engine: committing: %w", err)
	}
	defer idk.Wipe()
	// Step 6, its own lines first, what the session held as resolved and
	// had not saved being saved above: the current tag's pending lines are
	// resolved, before anything is written to the vault (the plan's 3.6;
	// S5-5).
	if err := v.resolveLines(ctx); err != nil {
		return Receipt{}, err
	}
	// A line that step 6 published, whose segment the view does not hold,
	// joined the session's written segments: S5-24's wait is checked again
	// (the plan's S5-24 [judgement, the plan's]).
	if err := v.writtenWait(ctx); err != nil {
		return Receipt{}, err
	}
	nodes, err := v.newNodes(b.Ops)
	if err != nil {
		return Receipt{}, err
	}
	var p placements
	lists, sizes, err := v.chunkFiles(b.Ops, &idk, &p)
	if err != nil {
		return Receipt{}, err
	}
	now := v.o.Clock.Now()
	recs, raws, err := records(b.Ops, nodes, now.UnixNano(), &p, lists, sizes)
	if err != nil {
		return Receipt{}, err
	}
	chain, err := v.commitTag()
	if err != nil {
		return Receipt{}, err
	}
	k, shard, err := v.nextShard(chain)
	if err != nil {
		return Receipt{}, err
	}
	body := v.segmentBody(chain, now.UnixNano(), p.inline)
	sealBody := func() ([]byte, error) {
		b, err := format.EncodeSegment(v.o.Source, &key.Key, key.KeyID, body, recs)
		if err != nil {
			return nil, fmt.Errorf("engine: sealing the segment: %w", err)
		}
		return b, nil
	}
	sealed, err := sealBody()
	if err != nil {
		return Receipt{}, err
	}
	rc = Receipt{
		Segment: wire.ObjectIDOf(sealed), SHA256: sha256.Sum256(sealed), Tag: chain.Tag, Seq: chain.NextSeq,
		Versions: make([]format.VersionID, len(recs)), Nodes: nodes, KeyID: key.KeyID, Chunks: make([][]format.ChunkRef, len(recs)),
	}
	for i := range recs {
		rc.Versions[i] = sha256.Sum256(raws[i])
		rc.Chunks[i] = recs[i].Chunks
	}
	if err := v.writeSegment(ctx, sealed, sealBody, &rc, ownFacts(recs, raws, rc.Versions), chain, k, shard, &key.Key, now); err != nil {
		return Receipt{}, err
	}
	return rc, nil
}

// stateHeld returns, while S4-7 holds, the error with which Commit writes
// nothing, checked after its refresh and before its own lines (the main
// Claude session's decision J94 of 2026-12-30, point 2 (a), on finding
// J93-2 of the adversarial check of its decision J93): a durable file of
// this device's state loaded damaged in both copies or of a newer schema
// (sessionState.durableBad), at Open or in the session, as a load that
// noteLoad notes. While it holds, nothing durable is saved and no pending
// own line is resolved (the slice 5 plan's 2.4), so a commit could seal
// again at a number whose segment reached the folder. The error wraps
// state.ErrNewer when a durable file is of a newer schema, as
// StopStateNewer comes before StopStateDamaged, and state.ErrDamaged
// otherwise. It is not a *WriteStop: the plan's sub-step 4 makes it the
// refusal of StopStateNewer or StopStateDamaged (its 3.1 step 3).
func (v *Vault) stateHeld() error {
	switch {
	case slices.ContainsFunc(v.ss.newer, func(n string) bool { return !rebuildableState(n) }):
		return fmt.Errorf("engine: committing: a durable file of this device's state is of a newer schema, so nothing is written (S4-7): %w", state.ErrNewer)
	case v.ss.durableBad:
		return fmt.Errorf("engine: committing: a durable file of this device's state is damaged in both copies, so nothing is written until accepting the folder rebuilds it (S4-7): %w", state.ErrDamaged)
	}
	return nil
}

// reseals is the most times a commit seals its segment again after its
// name was found taken, each with a fresh salt (F-156; the slice 5 plan's
// 3.1 step 11.5 [judgement, the plan's]): names are hashes of freshly
// salted bytes, so two writes want one name only by a retry after a crash
// or a damaged file (F-156), and the bound keeps a store that keeps giving
// that error from holding the gate for good.
const reseals = 4

// errCommitAwaitsRebuild: the session holds no tree, as after a rebuild of
// the tree during the session that failed on the history file and waits
// out Limits.FullListing, the placeholder staying the view (decisions G6
// and G26), so Commit writes nothing (the slice 5 plan's S5-24), as
// PlanAcceptFolder refuses the same state (errPlanAwaitsRebuild).
var errCommitAwaitsRebuild = errors.New("engine: committing waits for the tree's rebuild after a failure of this device's history file; try again later")

// ownWait is the refusal of the slice 5 plan's S5-24, after step 2's
// refresh and before anything of the batch is read or written, in the two
// states that slice 4's code makes reachable: while the session holds no
// tree, the placeholder of a rebuild the view (errCommitAwaitsRebuild),
// which Status shows as Rebuilding; and while a segment of this session
// is in the vault folder and the published view does not hold it
// (writtenWait). Each gives an error of class wire.Waiting, which is not a
// stop: Status.Stops lists neither (the plan's S5-33).
func (v *Vault) ownWait(ctx context.Context) error {
	if v.tree == nil {
		return waiting(errCommitAwaitsRebuild)
	}
	return v.writtenWait(ctx)
}

// writtenWait is the wait of the slice 5 plan's S5-24 for the segments of
// this session that reached the vault folder, their PutNew having
// succeeded or their pending line published by a listing, and whose
// records the published view does not hold (ownSession.written): without
// it, a retry of the batch that got no receipt would pass the stale check
// against a view that lacks its first write, and write the change twice.
// A segment's wait ends, its number kept for good (S5-11), once the view
// holds it, a merge or the rebuild having taken it; once a whole listing
// of its shard folder of log/, which can be taken for the real folder,
// finds neither a file with its object id nor another place that could
// hold it by the sentinel's rule D1, the listing Commit's step 6 makes for
// a pending line (listLine, linePlace, listingDoubtful), the marks that
// listings give the segment for names they left unread or unrecorded that
// could hold it, and the doubt of a folder past the budget of folders,
// among those places (the owner's answer to the plan's question P-37,
// decision J98, as the main Claude session's decision J99 builds it); or once
// Limits.Grace has passed since the session first found it so, whatever
// keeps it out of the view, so that a retry past the grace writes the
// change again while it stays out (S5-24's stated repeat; the check of the
// plan's draft 4, FC-5). A first-seen time ahead of now, the clock having
// gone back, is set to now (design 6.4). While one waits, Commit writes
// nothing and fails with an error of class wire.Waiting naming the
// segment's tag and number, which wraps the listing's error when its shard
// folder could not be listed whole; the end of ctx, or of the session,
// gives its own error (S5-25).
func (v *Vault) writtenWait(ctx context.Context) error {
	own := v.ss.own
	if own == nil || len(own.written) == 0 {
		return nil
	}
	now := v.o.Clock.Now()
	doubtful := v.listingDoubtful(v.facts.Load())
	ids := slices.SortedFunc(maps.Keys(own.written), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	var wait error
	for _, id := range ids {
		w := own.written[id]
		if w.since.After(now) {
			w.since = now
			own.written[id] = w
		}
		if v.viewHolds(id) || now.Sub(w.since) >= v.o.Limits.Grace {
			delete(own.written, id)
			continue
		}
		found, place, listErr := v.listLine(ctx, id)
		if err := v.ended(ctx); err != nil {
			return err
		}
		if !found && !place && listErr == nil && !doubtful && !v.linePlace(id, false) {
			delete(own.written, id)
			continue
		}
		if wait == nil {
			wait = writtenWaits(w, listErr)
		}
	}
	return wait
}

// writtenWaits returns the error with which Commit waits, writing nothing,
// for w, a segment of this session in the vault folder that the view does
// not hold (the slice 5 plan's S5-24): of class wire.Waiting, naming its
// tag and number, and wrapping listErr, the error of the listing of its
// shard folder when it could not be listed whole.
func writtenWaits(w ownWritten, listErr error) error {
	msg := fmt.Sprintf("engine: committing: this device's own segment of tag %x at sequence %d is in the vault folder and the view does not hold it yet, so committing now could write the same change twice (S5-24)", w.tag, w.seq)
	if listErr != nil {
		return waiting(fmt.Errorf("%s; its shard folder could not be listed: %w", msg, listErr))
	}
	return waiting(errors.New(msg))
}

// checkOps is step 0 of the slice 5 plan's 3.1 after the check of an empty
// batch, which Commit makes first: each op is checked against its kind, and
// its record is then encoded once with an empty chunk list and, for a
// file, a size of 0, as F-135 asks of an empty list, so that format
// refuses a bad name, kind or level (F-131, F-134, F-136, F-177) before
// anything else runs. The first op that fails gives an *OpError naming it.
func checkOps(ops []Op) error {
	for i := range ops {
		op := &ops[i]
		if err := op.problem(); err != nil {
			return &OpError{Index: i, Err: err}
		}
		node := op.Node
		if node == (format.NodeID{}) && op.creates() {
			// A stand-in for the id step 6 draws, which a record needs.
			node = format.NodeID{1}
		}
		rec := op.record(node, 1)
		if _, err := format.EncodeRecord(&rec); err != nil {
			return &OpError{Index: i, Err: err}
		}
	}
	return nil
}

// creates reports whether op's kind creates a node when its Node is zero:
// a put (design 4.1).
func (op *Op) creates() bool { return op.Kind == OpPutFile || op.Kind == OpPutFolder }

// problem returns what is wrong with op for its kind (the slice 5 plan's
// 3.1 step 0), nil when nothing is: a kind design 4.1 does not define, a
// move with other than one base, a discard with no target, a level above
// this build's (F-184), a New op whose kind creates nothing (S5-2), or a
// put of a file with no Content.
func (op *Op) problem() error {
	switch {
	case op.Kind < OpPutFile || op.Kind > OpRaiseMinWriter:
		return fmt.Errorf("engine: op kind %d is none of design 4.1's", op.Kind)
	case op.Kind == OpMove && len(op.Base) != 1:
		return fmt.Errorf("engine: a move names %d bases; it names exactly one", len(op.Base))
	case op.Kind == OpDiscard && op.Target == (format.VersionID{}):
		return errors.New("engine: a discard names no version to discard")
	case op.Kind == OpRaiseMinWriter && op.Level > format.BuildLevel:
		return fmt.Errorf("engine: a raise-min-writer to level %d, above this build's level %d (F-184)", op.Level, format.BuildLevel)
	case op.New && !op.creates():
		return errors.New("engine: only a put creates a node, so only a put may be New")
	case op.Kind == OpPutFile && op.Content == nil:
		return errors.New("engine: a put of a file has no Content")
	}
	return nil
}

// record returns the record of op, of node, written at written (F-128),
// with the fields its kind takes (F-172) and its base in ascending order
// with no repeat, as F-172's base field holds it: a file's with no chunk
// list and a size of 0, which step 8 fills (the slice 5 plan's 3.1).
func (op *Op) record(node format.NodeID, written int64) format.Record {
	r := format.Record{NodeID: node, Written: written}
	switch op.Kind {
	case OpPutFile:
		r.Kind, r.NodeKind, r.ParentID, r.Name = format.KindPut, format.NodeFile, op.Parent, op.Name
		r.Modified, r.Executable, r.Base = op.Modified, op.Executable, baseOf(op.Base)
	case OpPutFolder:
		r.Kind, r.NodeKind, r.ParentID, r.Name = format.KindPut, format.NodeFolder, op.Parent, op.Name
		r.Modified, r.Base = op.Modified, baseOf(op.Base)
	case OpMove:
		r.Kind, r.ParentID, r.Name, r.Base = format.KindMove, op.Parent, op.Name, baseOf(op.Base)
	case OpDelete:
		r.Kind, r.Base = format.KindDelete, baseOf(op.Base)
	case OpDiscard:
		r.Kind, r.Target = format.KindDiscard, op.Target
	case OpRaiseMinWriter:
		r = format.Record{Kind: format.KindRaiseMinWriter, Level: op.Level}
	}
	return r
}

// baseOf returns the version ids of base in ascending byte order with no
// repeat, nil for none.
func baseOf(base []format.VersionID) []format.VersionID {
	if len(base) == 0 {
		return nil
	}
	out := slices.Clone(base)
	slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// newNodes is step 6 of the slice 5 plan's 3.1 after the own lines, which
// Commit saves again and resolves first (saveOwn, before S5-24's waits by
// the main Claude session's decision J96; resolveLines): it returns
// each op's node, an op that creates a node with Node zero getting an id
// from Options.Source, never all zero (F-125).
func (v *Vault) newNodes(ops []Op) ([]format.NodeID, error) {
	nodes := make([]format.NodeID, len(ops))
	for i := range ops {
		nodes[i] = ops[i].Node
		if nodes[i] == (format.NodeID{}) && ops[i].creates() {
			id, err := v.o.Source.ID()
			if err != nil {
				return nil, fmt.Errorf("engine: drawing a node id: %w", err)
			}
			nodes[i] = id
		}
	}
	return nodes, nil
}

// records is step 8 of the slice 5 plan's 3.1 with the caller's bases: each
// op's record, of its node, written at written from the engine's clock
// (F-128, F-179), a file's with the chunk list the placements p give its
// places in lists and its size, encoded with format.EncodeRecord, whose
// bytes' SHA-256 is its version id (F-129). A record the encoder refuses
// gives an *OpError naming its op.
func records(ops []Op, nodes []format.NodeID, written int64, p *placements, lists [][]int, sizes []uint64) ([]format.Record, [][]byte, error) {
	recs, raws := make([]format.Record, len(ops)), make([][]byte, len(ops))
	for i := range ops {
		rec := ops[i].record(nodes[i], written)
		if ops[i].Kind == OpPutFile {
			rec.Size, rec.Chunks = sizes[i], make([]format.ChunkRef, len(lists[i]))
			for j, at := range lists[i] {
				rec.Chunks[j] = p.refs[at]
			}
		}
		raw, err := format.EncodeRecord(&rec)
		if err != nil {
			return nil, nil, &OpError{Index: i, Err: err}
		}
		recs[i], raws[i] = rec, raw
	}
	return recs, raws, nil
}

// writeSegment is step 11 of the slice 5 plan's 3.1 for a commit with no
// pack (design 4.9 with M2R-12 and M2R-23; the plan's 3.5): the segment's
// facts file, two copies; the pending line in the own shard k of chain's
// tag, which holds shard's lines; the segment's PutNew; the published
// line, then own/chain at the next sequence number with the segment's
// SHA-256 as its previous hash; then the segment, opened once under key
// (S5-30), added to the seen set through saveSeen, its row with no
// modification time, which the next listing of its shard records, that
// shard folder listed at the next refresh whatever its store time says
// (listSession.recheck; S5-23), and its records merged on the path that
// runs to its end (mergeUntil; S5-22), the view published. A failed PutNew
// sets the stop its error gives, as of the clock read once it has failed
// (noteWriteStop; S5-18), and
// leaves the line pending (F-228), the shard folder rechecked too unless
// the name was taken. A name already taken (store.ErrNameTaken) abandons
// the line and seals the segment again with a fresh salt, through reseal,
// at most reseals times, the receipt naming the sealing that reached the
// folder (F-156; the plan's 3.1 step 11.5).
//
// Once the PutNew has succeeded, the session's own record holds the line as
// published and own/chain at the next number at once, whatever their saves
// then give, so that the session never seals at that number again, even
// once a listing shows the segment absent, the number then a gap (the
// plan's S5-11; F-228: "it marks the segment published once the segment is
// in the folder"); the segment is among the session's written segments
// until the view holds it (ownSession.written; S5-24). A save or the merge
// that fails from then on returns its error and no receipt: a failed save
// of the published line or own/chain stays unsaved in the record, saved
// again by the next commit first, before its waits and anything it writes,
// or by Close (saveOwn; the main Claude session's decision J96, point 1); a
// merge that recorded a failure of the history file and left the segment
// unmerged, which slice 4's merge gives no error for (decisions G4 and
// G25), returns that recorded failure, as failed classes it, read from the
// segment's seen row (S5-22). Either way the segment keeps Commit waiting
// until the view holds it, for at most Limits.Grace (writtenWait), and
// Status.LastStateWriteFailure records the failure (noteFailure). Not built
// yet, after its test in the plan's sub-step 4: what a commit does when
// saveSeen finds a seen shard damaged or newer and S4-7 starts, which it
// does not read here (S5-26).
func (v *Vault) writeSegment(ctx context.Context, sealed []byte, reseal func() ([]byte, error), rc *Receipt, facts *state.Facts, chain *state.OwnChain, k uint32, shard *state.OwnShard, key *seal.Key, now time.Time) error {
	own := v.ss.own
	if err := v.ss.dir.SaveFacts(rc.Segment, facts); err != nil {
		return failed(fmt.Errorf("engine: saving the facts of the segment: %w", err), false)
	}
	// held is the shard's lines before this segment's own, and the
	// abandoned lines of its sealings whose name was taken (F-156).
	held := slices.Clone(shard.Lines)
	line := state.OwnLine{Seq: chain.NextSeq, SHA256: rc.SHA256, KeyID: rc.KeyID, State: state.OwnPending}
	pending := &state.OwnShard{Lines: append(slices.Clone(held), line)}
	if err := v.ss.dir.SaveOwnTag(chain.Tag, k, pending); err != nil {
		return failed(fmt.Errorf("engine: saving %s: %w", ownShardName(chain.Tag, k), err), false)
	}
	own.keep(k, pending)
	for try := 0; ; try++ {
		err := v.s.PutNew(ctx, store.KindSegment, trimLog(format.SegmentPath(rc.Segment)), bytes.NewReader(sealed))
		// The segment's shard folder of log/ is listed at the next refresh
		// whatever its store time says, once the PutNew has succeeded or
		// failed with any error but a name already taken, after which the
		// segment may be at its name (the plan's S5-23; F-228; M2R-23): its
		// row, if saved, records no modification time, and only a listing
		// that reads it at its correct name makes it present (rowAtName).
		if !errors.Is(err, store.ErrNameTaken) {
			v.list.recheck[rc.Segment.Shard()] = true
		}
		if err == nil {
			break
		}
		if !errors.Is(err, store.ErrNameTaken) {
			// The stop's Since is the time the write failed (S5-18).
			v.noteWriteStop(err, v.o.Clock.Now())
			return fmt.Errorf("engine: writing the segment: %w", err)
		}
		// Other bytes hold the segment's name, which the folder leaves as
		// they are (F-156), so this sealing never reached the folder: its
		// line is abandoned at once in the record, kept in its shard with
		// its hash own (design 4.9; F-228: only a pending segment that never
		// reached the folder gives its number up again), and the segment is
		// sealed again with a fresh salt, which gives new bytes and so a new
		// name, at most reseals times, with its facts file and a new pending
		// line saved before its PutNew, the write-ahead (the plan's 3.1 step
		// 11.5). A save of the record that fails leaves it unsaved, for the
		// next commit to save first, or Close (saveOwn).
		line.State = state.OwnAbandoned
		held = append(held, line)
		abandon := func(err error) error {
			own.keep(k, &state.OwnShard{Lines: slices.Clone(held)})
			own.markUnsaved(k)
			return errors.Join(err, v.saveOwn(false))
		}
		if try == reseals {
			return abandon(fmt.Errorf("engine: writing the segment: %d sealings found their names taken: %w", try+1, err))
		}
		if sealed, err = reseal(); err != nil {
			return abandon(err)
		}
		rc.Segment, rc.SHA256 = wire.ObjectIDOf(sealed), sha256.Sum256(sealed)
		if err := v.ss.dir.SaveFacts(rc.Segment, facts); err != nil {
			return abandon(failed(fmt.Errorf("engine: saving the facts of the segment sealed again: %w", err), false))
		}
		line = state.OwnLine{Seq: chain.NextSeq, SHA256: rc.SHA256, KeyID: rc.KeyID, State: state.OwnPending}
		own.keep(k, &state.OwnShard{Lines: append(slices.Clone(held), line)})
		own.markUnsaved(k)
		if err := v.saveOwn(false); err != nil {
			return err
		}
	}
	// The segment is in the folder: the record holds its line published and
	// own/chain at the next number before either is saved (S5-11), and the
	// segment among those the view does not hold yet (S5-24).
	line.State = state.OwnPublished
	own.keep(k, &state.OwnShard{Lines: append(slices.Clone(held), line)})
	own.markUnsaved(k)
	own.chain = &state.OwnChain{Tag: chain.Tag, NextSeq: chain.NextSeq + 1, Prev: rc.SHA256, OldTags: slices.Clone(chain.OldTags)}
	own.chainUnsaved = true
	own.wrote(rc.Segment, chain.Tag, chain.NextSeq, v.o.Clock.Now(), nil)
	if err := v.saveOwn(false); err != nil {
		return err
	}
	seg, err := format.OpenSegment(sealed, key)
	if err != nil {
		return fmt.Errorf("engine: opening the segment it sealed: %w", err)
	}
	p := &pendingSeg{
		id: rc.Segment, rel: format.SegmentPath(rc.Segment), key: rc.KeyID, fresh: true, size: uint32(len(sealed)),
		entry: seenEntryOf(sealed, rc.Segment, seg, 0),
	}
	var fold tagFold
	fold.add(rc.Segment, &p.entry, seg.Seen)
	if _, err := v.saveSeen([]*pendingSeg{p}, nil, nil, &fold); err != nil {
		return err
	}
	if v.tree == nil {
		// Only the rebuild's placeholder leaves no tree, which Commit refused
		// before anything was written (ownWait; S5-24): a guard only.
		return errors.New("engine: the session holds no tree to merge the segment into")
	}
	p.ents = entriesOf(rc.Segment, seg)
	var lost error
	if _, err := v.mergeUntil(ctx, map[wire.ObjectID]*pendingSeg{rc.Segment: p}, now, false, func(context.Context) error { return nil }, &lost); err != nil {
		return err
	}
	// Slice 4's merge gives no error for a failure of the history file: it
	// records it and leaves the segment unmerged (S5-22).
	if !v.viewHolds(rc.Segment) {
		if lost == nil {
			lost = failed(fmt.Errorf("engine: merging the segment: its records are not in the view: %w", tree.ErrStore), true)
		}
		return lost
	}
	delete(own.written, rc.Segment)
	return nil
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
	return fmt.Sprintf("%v (nodes named: %d; cause %d)", ErrStale, len(e.Nodes), e.Cause)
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
