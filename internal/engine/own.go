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
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// This device's own record of the segments it seals (the slice 5 plan's
// 2.1): what the session keeps of it (ownSession), the tag a commit seals
// under and the own shard its line goes into, and the draw of a fresh
// device tag, which a commit makes when this device has no tag, accepting
// the folder when it rebuilds own (rebuildOwn), and the fork rule once it
// is built (the plan's S5-3).

// ownSession is this device's own record as the session keeps it (the
// slice 5 plan's 2.3 and S5-32), read and changed under the gate, or by
// Open before the Vault is given out: own/chain as Open loaded it, nil
// when it loaded damaged or of a newer schema (S4-7), and the own shards of
// its current tag that the session holds, by number.
//
// Open loads own/chain and the shard of its latest line, as slice 4's Open
// did so that damage stops the vault, and the shard of its next number
// when that is another file, as at sequence 1 or just past a multiple of
// 256, such as 257, only while the manifest loaded whole (loadState; the
// main Claude session's decision J93), and keeps what loads whole. An
// acceptance that rebuilds own replaces the record with what it saved,
// keeping only the segments of written (rebuildOwn; the plan's S5-24).
// Commit reads it and keeps it as it saves own/chain and the lines of its
// segments (commitTag, nextShard), the record holding what was saved.
//
// A shard the record holds is loaded, empty or not (shard); one it does
// not hold is not loaded, never taken for empty (decision J94 of the main
// Claude session, point 2 (b)): it did not load whole, Open did not load
// it under a damaged or newer manifest, or own/chain moved into it in the
// session. A step that needs it loads it then, under the manifest's check
// (loadOwnShard), or fails, writing nothing. The fresh tag's shard 0 is
// held as loaded empty from the draw on, since no file can exist under a
// tag just drawn (decision J94, point 3).
//
// The record holds what the session resolved of the current tag's pending
// lines, published or abandoned, at Open and in each commit's step 6, and
// own/chain as repaired from the latest published line (resolveAtOpen,
// resolveLines; the plan's S5-5 and S5-12): a shard or own/chain that it
// holds so and whose save failed is marked unsaved, and the next commit
// saves it again first, after its check of S4-7 and before its waits and
// anything it writes, and so does Close (saveOwn; S5-28; the main Claude
// session's decision J96, point 1). It also holds the marks that a
// listing gives this device's own segments, a pending line of the current
// tag or a segment of written, for each name it leaves unread or
// unrecorded that could hold the segment (markOver; ownMark): a file it
// passes over past S4-10's share (the plan's S5-5, finding C5-1 of the
// check of its draft 5), a placeholder of the segment's name it refuses
// past S4-11's budget (decision J96, point 3), a name that a stuck folder
// leaves unread, a name too long to record, and a hidden placeholder of
// the segment's name, each kept until the next full listing that reads its
// folder whole (the owner's answers to the plan's questions P-37 and P-35's
// addition, decision J98, as decision J99 builds them). The marks are the
// session's alone and never saved, so a restart drops them: a pending line
// whose segment stands under a marked name in a folder that the next Open
// cannot list, that folder's name not beginning with the segment's shard
// name, is abandoned at that Open, a residual that the plan's note of
// 2027-01-01 beside S5-5 leaves to the owner (finding D-P37R-1 of the
// reviews of their build).
//
// Once a commit's segment is in the folder, its PutNew having succeeded,
// the record holds its line as published and own/chain at the next
// number at once, whatever their saves then give, so the session never
// uses that number again (the plan's S5-11; F-228). It holds the waits
// that Commit makes for this device's own segments, each with the first
// time the session found it so, which Status gives as Waiting.Own (the
// plan's S5-33): the current tag's pending lines that no listing resolves
// (waits; S5-5), and the segments of this session in the folder whose
// records the published view does not hold yet (written; S5-24). The later
// sub-steps of slice 5 add the rest of the plan's 2.3 as they build what
// reads and changes it.
type ownSession struct {
	chain  *state.OwnChain
	shards map[uint32]*state.OwnShard
	// unsaved names the shards held as resolved whose save failed, and
	// chainUnsaved says own/chain as held is not saved (saveOwn).
	unsaved      map[uint32]bool
	chainUnsaved bool
	// over holds, by object id, the marks of the pending lines of the
	// current tag (markOver); a segment of written holds its own
	// (ownWritten.mark). pendingIDs holds the object ids of those lines,
	// built when a mark first needs it after the record's lines changed (nil
	// then: keep, drawn), so that each mark is a look-up, not a walk of the
	// lines (isPending; finding P37-7 of the adversarial check of the
	// owner's answer to the slice 5 plan's question P-37).
	over       map[wire.ObjectID]*ownMark
	pendingIDs map[wire.ObjectID]bool
	// waits holds, by object id, the first time the session found each
	// pending line of the current tag that no listing resolves (waitSince).
	waits map[wire.ObjectID]time.Time
	// written holds, by object id, each segment of this session that
	// reached the vault folder and whose records the published view does
	// not hold yet (wrote; Vault.writtenWait).
	written map[wire.ObjectID]ownWritten
}

// ownWritten is a segment of ownSession.written: its device tag and
// sequence number, the first time the session found it in the folder and
// not in the view, from which its wait lasts at most Limits.Grace (the
// slice 5 plan's S5-24), and the listings' mark of it, nil for none
// (markOver): held with the segment, so that a draw of a fresh tag and an
// acceptance that rebuilds own, which keep written, keep it too, and it
// goes with the segment when the wait ends (findings P37-5 and H-9 of the
// adversarial checks of the owner's answers to the plan's questions P-37
// and P-35's addition; the main Claude session's decision J99, point 5).
type ownWritten struct {
	tag   [16]byte
	seq   uint64
	since time.Time
	mark  *ownMark
}

// ownMarkFolders is the most folders of log/ that an own mark records, past
// which it records only that it was given in more (the main Claude
// session's decision J99, point 2 [judgement, the decision's: 4]).
const ownMarkFolders = 4

// ownMark is what the listings keep of the names they left unread or
// unrecorded that could hold one of this device's own segments, a pending
// line of the current tag or a segment of ownSession.written (markOver;
// the owner's answer to the slice 5 plan's question P-37, decision J98): the
// folders of log/ the names were given in, at most ownMarkFolders, each
// with whether the full listing under way gave it (now, a bit for each),
// and past that many, that it was given in more (many), by the full listing
// under way too (manyNow). A full listing's end keeps a folder that listing
// gave the mark in again, or did not list whole, and drops the others, and
// keeps many while that listing gave it in more again, or did not list
// every folder of log/ whole; the mark goes once it records nothing, so it
// lasts until the next full listing that reads its folder whole and finds
// the name no more (endFull; decision J99, point 2, in the precise form of
// finding H-3 of the adversarial check of the owner's answer to P-35's
// addition). A listing that stops or fails part way keeps what it gave so
// far, and the next listing is full, lastFull not having moved.
type ownMark struct {
	folders       []string
	now           uint8
	many, manyNow bool
}

// add records that a listing, a full one when full, gave the mark m in
// folder, a shard folder of log/, and returns it, a new mark when m is nil.
func (m *ownMark) add(folder string, full bool) *ownMark {
	if m == nil {
		m = &ownMark{}
	}
	if i := slices.Index(m.folders, folder); i >= 0 {
		if full {
			m.now |= 1 << i
		}
		return m
	}
	if len(m.folders) == ownMarkFolders {
		m.many = m.many || !full
		m.manyNow = m.manyNow || full
		return m
	}
	if full {
		m.now |= 1 << len(m.folders)
	}
	m.folders = append(m.folders, strings.Clone(folder))
	return m
}

// startFull makes what the mark m records the last full listing's, as a
// full listing of log/ begins: none of it given by this listing yet.
func (m *ownMark) startFull() {
	if m == nil {
		return
	}
	m.now, m.many, m.manyNow = 0, m.many || m.manyNow, false
}

// endFull keeps, at the end of a full listing of log/, what of the mark m
// still stands (ownMark): whole says whether that listing listed a shard
// folder of log/ whole, or found it gone, and all whether it listed every
// folder of log/ whole. It reports whether the mark holds anything still.
func (m *ownMark) endFull(whole func(folder string) bool, all bool) bool {
	kept := m.folders[:0]
	for i, f := range m.folders {
		if m.now&(1<<i) != 0 || !whole(f) {
			kept = append(kept, f)
		}
	}
	clear(m.folders[len(kept):])
	m.folders, m.now = kept, 0
	m.many, m.manyNow = m.manyNow || m.many && !all, false
	return len(m.folders) > 0 || m.many
}

// waitSince records that no listing resolved the pending line of object
// id id at now, unless an earlier time is held (the slice 5 plan's S5-5
// and S5-33).
func (o *ownSession) waitSince(id wire.ObjectID, now time.Time) {
	if _, ok := o.waits[id]; ok {
		return
	}
	if o.waits == nil {
		o.waits = map[wire.ObjectID]time.Time{}
	}
	o.waits[id] = now
}

// wrote records that the segment of object id id, of tag at seq, reached
// the vault folder at now and that the view does not hold it yet, with the
// listings' mark m that its pending line held, nil for none, unless the
// record holds it already (the slice 5 plan's S5-24): a line that Open or
// a commit's step 6 publishes passes its mark on to its segment, so that
// the wait for the segment lasts while the name that held the line stands
// (findings P37-5 and H-9; the main Claude session's decision J99, point 5).
func (o *ownSession) wrote(id wire.ObjectID, tag [16]byte, seq uint64, now time.Time, m *ownMark) {
	if _, ok := o.written[id]; ok {
		return
	}
	if o.written == nil {
		o.written = map[wire.ObjectID]ownWritten{}
	}
	o.written[id] = ownWritten{tag: tag, seq: seq, since: now, mark: m}
}

// drawn records that own/chain was saved as chain, with a tag just drawn:
// its shard 0 is held as loaded empty, since no file can exist under that
// tag, and no other shard (decision J94 of the main Claude session, point
// 3); nothing of an earlier tag is left unsaved or marked, and no pending
// line of an earlier tag waits, since its number can no longer be used
// again (the slice 5 plan's S5-5). The segments of written are kept, with
// their marks: a segment of an earlier tag that the view does not hold
// still makes a retry of its batch write the change twice (S5-24).
func (o *ownSession) drawn(chain *state.OwnChain) {
	o.chain, o.shards = chain, map[uint32]*state.OwnShard{0: {}}
	o.unsaved, o.chainUnsaved, o.over, o.pendingIDs, o.waits = nil, false, nil, nil, nil
}

// viewHolds reports whether the published view holds the records of the
// segment of object id id: the session holds a tree, and the segment's
// seen row is merged and not gone (the slice 5 plan's S5-24).
func (v *Vault) viewHolds(id wire.ObjectID) bool {
	r := v.seen.row(id)
	return v.tree != nil && r != nil && r.flags&(rowUnmerged|rowGone) == 0
}

// ownWaitFacts is what the session waits for of its own segments, as the
// gate last left it, which Status gives as Waiting.Own (the slice 5 plan's
// S5-33): the first-seen times of the current tag's pending lines that no
// listing resolves, and those of the segments of the session in the vault
// folder that the view does not hold. It is published whole and never
// changed.
type ownWaitFacts struct {
	pending, written []time.Time
}

// count returns Waiting.Own at now: every pending line, and each written
// segment within grace of its first-seen time, since its wait ends then
// (S5-24), so that only pending lines can count past the grace.
func (f *ownWaitFacts) count(now time.Time, grace time.Duration) WaitCount {
	times := slices.Clone(f.pending)
	for _, t := range f.written {
		if now.Sub(t) < grace {
			times = append(times, t)
		}
	}
	return waitCount(times, now, grace)
}

// publishOwnWaits publishes for Status what the session waits for of its
// own segments, under the gate (ownWaitFacts; the slice 5 plan's S5-33,
// FC-4 (b): Status never takes the gate, and ownSession is read under it),
// dropping first each written segment that the view now holds, which no
// longer waits.
func (v *Vault) publishOwnWaits() {
	f := &ownWaitFacts{}
	if own := v.ss.own; own != nil {
		for id, w := range own.written {
			if v.viewHolds(id) {
				delete(own.written, id)
				continue
			}
			f.written = append(f.written, w.since)
		}
		for _, t := range own.waits {
			f.pending = append(f.pending, t)
		}
	}
	v.ownWaits.Store(f)
}

// ownPending is a pending own line of the current tag that the record
// holds: its own shard, its sequence number, its segment's SHA-256 and its
// object id (F-012).
type ownPending struct {
	k   uint32
	seq uint64
	sha [32]byte
	id  wire.ObjectID
}

// pending returns the pending lines of the current tag that the record
// holds, in the order of their shards and lines.
func (o *ownSession) pending() []ownPending {
	if o == nil || o.chain == nil || o.chain.Tag == ([16]byte{}) {
		return nil
	}
	var out []ownPending
	for _, k := range slices.Sorted(maps.Keys(o.shards)) {
		s := o.shards[k]
		if s == nil {
			continue
		}
		for _, l := range s.Lines {
			if l.State == state.OwnPending {
				out = append(out, ownPending{k: k, seq: l.Seq, sha: l.SHA256, id: wire.ObjectID(l.ObjectID())})
			}
		}
	}
	return out
}

// resolve records the pending line p as published or abandoned (st): a new
// shard in the record, marked unsaved until saveOwn saves it. The line no
// longer waits, and its mark is returned, nil for none, for a line
// published whose segment the view does not hold to pass on (wrote).
func (o *ownSession) resolve(p ownPending, st state.OwnState) *ownMark {
	s := o.shards[p.k]
	lines := slices.Clone(s.Lines)
	for i := range lines {
		if lines[i].Seq == p.seq && lines[i].SHA256 == p.sha && lines[i].State == state.OwnPending {
			lines[i].State = st
		}
	}
	o.keep(p.k, &state.OwnShard{Lines: lines})
	o.markUnsaved(p.k)
	m := o.over[p.id]
	delete(o.over, p.id)
	delete(o.waits, p.id)
	return m
}

// markUnsaved records that the record holds the own shard k as it must be
// saved, and has not saved it (saveOwn).
func (o *ownSession) markUnsaved(k uint32) {
	if o.unsaved == nil {
		o.unsaved = map[uint32]bool{}
	}
	o.unsaved[k] = true
}

// markOver marks, for a listing, a full one when full, that left unread or
// unrecorded a name of log/ in folder, one of its shard folders, that could
// hold the segment of object id id, this device's own segment of that
// object id, if the record holds one: a pending line of the current tag,
// or a segment of written (ownMark). It is called for a file that the
// listing passes over past S4-10's share (lister.passOver; the plan's
// S5-5, finding C5-1 of the check of its draft 5), for a placeholder of
// that segment's name that it refuses past S4-11's budget (lister.refuse;
// the main Claude session's decision J96, point 3), for a name that it
// leaves unread in a stuck folder or cannot record (lister.markUnread; the
// owner's answer to the plan's question P-37, decision J98; decision J99),
// and for a hidden placeholder of that segment's name, which the store
// names to it (lister.hiddenOwn; the owner's answer to P-35's addition).
// Such a segment has no seen row for rowOver to mark, so without it a
// whole listing would give a pending line's number up while a copy of its
// segment stands in the folder, and a wait for a written segment would end
// while one does, a retry of its batch writing the change twice (S5-24;
// findings D-R-D1, D-R-D2 and C-C-2 of the reviews of decision J96's
// build). No other id is kept, so the marks are bounded by what this
// device wrote; each is two look-ups (isPending).
func (o *ownSession) markOver(id wire.ObjectID, full bool, folder string) {
	if o == nil {
		return
	}
	if w, ok := o.written[id]; ok {
		w.mark = w.mark.add(folder, full)
		o.written[id] = w
	}
	if !o.isPending(id) {
		return
	}
	if o.over == nil {
		o.over = map[wire.ObjectID]*ownMark{}
	}
	o.over[id] = o.over[id].add(folder, full)
}

// isPending reports whether the record holds a pending line of the current
// tag of object id id, from pendingIDs, built again once the record's
// lines changed.
func (o *ownSession) isPending(id wire.ObjectID) bool {
	if o.pendingIDs == nil {
		o.pendingIDs = map[wire.ObjectID]bool{}
		for _, p := range o.pending() {
			o.pendingIDs[p.id] = true
		}
	}
	return o.pendingIDs[id]
}

// marked reports whether a listing's mark of the own segment of object id
// id stands (markOver): a pending line's or a written segment's.
func (o *ownSession) marked(id wire.ObjectID) bool {
	return o != nil && (o.over[id] != nil || o.written[id].mark != nil)
}

// markFolders calls fn with each shard folder of log/ that an own mark
// records, so that a listing keeps track of it as of a folder the session
// keeps anything of (lister.newFolderListing): whether it is there and
// whether a full listing could list it.
func (o *ownSession) markFolders(fn func(folder string)) {
	if o == nil {
		return
	}
	for _, m := range o.over {
		for _, f := range m.folders {
			fn(f)
		}
	}
	for _, w := range o.written {
		if w.mark != nil {
			for _, f := range w.mark.folders {
				fn(f)
			}
		}
	}
}

// startFull makes, as a full listing of log/ begins, what each own mark
// records the last full listing's (ownMark.startFull), as listFolder
// clears rowOverNow.
func (o *ownSession) startFull() {
	if o == nil {
		return
	}
	for _, m := range o.over {
		m.startFull()
	}
	for _, w := range o.written {
		w.mark.startFull()
	}
}

// endFull keeps, at the end of a full listing of log/, the own marks that
// still stand and drops the others (ownMark.endFull), as lister.endCopies
// does for rowOver: whole says whether that listing listed a shard folder
// of log/ whole, or found it gone, and all whether it listed every folder
// of log/ whole.
func (o *ownSession) endFull(whole func(folder string) bool, all bool) {
	if o == nil {
		return
	}
	for id, m := range o.over {
		if !m.endFull(whole, all) {
			delete(o.over, id)
		}
	}
	for id, w := range o.written {
		if w.mark != nil && !w.mark.endFull(whole, all) {
			w.mark = nil
			o.written[id] = w
		}
	}
}

// shard returns the own shard k of the current tag as the record holds it,
// and whether the record holds it, loaded whole, empty or not: a shard it
// does not hold is not loaded, never empty (ownSession).
func (o *ownSession) shard(k uint32) (*state.OwnShard, bool) {
	s, ok := o.shards[k]
	return s, ok && s != nil
}

// keep records that this device's state holds the own shard k of the
// current tag as s, saved or loaded whole.
func (o *ownSession) keep(k uint32, s *state.OwnShard) {
	if o.shards == nil {
		o.shards = map[uint32]*state.OwnShard{}
	}
	o.shards[k] = s
	o.pendingIDs = nil
}

// commitTag is step 9 of the slice 5 plan's 3.1 (F-228; design 4.8, "Lost
// local state"; the plan's 4.7): it returns own/chain as a commit seals
// under it. When own/chain holds no tag, the zero tag with NextSeq 0 that a
// never-written own/chain loads as, because this device never sealed or
// its record of own segments was lost, or own/chain did not load whole, it
// draws a fresh tag through freshTag, the draw rebuildOwn makes, never zero
// nor a tag that own/chain or an own shard of this device's state names,
// at sequence 1 with an all-zero previous hash (F-102 to F-104), keeping
// own/chain's old tags, and saves it with SaveOwnChain, before the facts
// file; the session's record then holds it, with its own shard 0 loaded
// empty, since no file can exist under a tag just drawn (ownSession.drawn;
// decision J94 of the main Claude session, point 3). A fork is not looked
// for here: the plan's sub-step 9 adopts a fresh tag at the admission of a
// foreign segment (S5-3).
func (v *Vault) commitTag() (*state.OwnChain, error) {
	own := v.ss.own
	if c := own.chain; c != nil && c.Tag != ([16]byte{}) {
		return c, nil
	}
	var old [][16]byte
	if own.chain != nil {
		old = slices.Clone(own.chain.OldTags)
	}
	inUse := slices.Clone(old)
	names, err := v.ownNames()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if tag, _, ok := parseOwnShardName(n); ok {
			inUse = append(inUse, tag)
		}
	}
	fresh, err := freshTag(v.o.Source, inUse)
	if err != nil {
		return nil, err
	}
	chain := &state.OwnChain{Tag: fresh, NextSeq: 1, OldTags: old}
	if err := v.ss.dir.SaveOwnChain(chain); err != nil {
		return nil, failed(fmt.Errorf("engine: saving own/chain: %w", err), false)
	}
	own.drawn(chain)
	return chain, nil
}

// nextShard returns the number and the lines of the own shard of chain's
// tag that holds its next sequence number, where a commit's pending line
// goes (the plan's 3.1 step 11.4): the one the session's record holds, or
// else the file loaded now, under the manifest's check (loadOwnShard),
// which the record then keeps, never a shard not loaded taken for empty,
// so that no line a crash left in it is lost when the pending line is
// saved (decision J94 of the main Claude session, points 2 (b), 3 and 4).
// The record holds that shard from Open on, but where Open did not load it
// under a damaged or newer manifest, when S4-7 holds and Commit has
// refused already (stateHeld), and where own/chain moved into it in the
// session, past a multiple of 256: the commit after that move loads it in
// its step 6, whose repair of own/chain reads forward from that shard
// (repairChain), and a tag just drawn holds its shard 0 (drawn), so no
// commit reaches the load here as built; it stays as a guard, so that a
// later step that moves own/chain after step 6 never takes a shard not
// loaded for empty. A load that fails, or that finds the file damaged or
// newer, fails the commit before any write, as a read that failed (the
// plan's S5-26 being its sub-step 4's).
func (v *Vault) nextShard(chain *state.OwnChain) (uint32, *state.OwnShard, error) {
	k, ok := state.OwnShardOf(chain.NextSeq)
	if !ok {
		return 0, nil, fmt.Errorf("engine: own/chain's next sequence number %d has no own shard", chain.NextSeq)
	}
	if s, ok := v.ss.own.shard(k); ok {
		return k, s, nil
	}
	s, err := v.loadOwnShard(chain.Tag, k, false)
	if err != nil {
		return 0, nil, err
	}
	v.ss.own.keep(k, s)
	return k, s, nil
}

// loadOwnShard loads, in the session, the own shard k of tag, a file that
// may never have been written, as the shard of own/chain's next number
// once own/chain moved into it, or one that S5-12's repair reads forward
// (decision J94 of the main Claude session, point 4). It loads the
// manifest first: one damaged in both copies or of a newer schema, as
// state reads it back after a failed write of it (state.Dir's
// writeManifest), cannot say whether the shard was ever written, and a
// shard missing in both copies would then load damaged or newer whatever
// the truth. So the manifest is noted, as Open's loadState notes it, which
// starts S4-7 and makes the view report-only (noteLoad), no shard is
// loaded, and the error, which wraps the manifest's state.ErrDamaged or
// state.ErrNewer and is not a *WriteStop, fails the step before it writes
// anything. With the manifest whole the load is exact: a shard never
// written loads empty, and one the manifest names written but that is
// missing in both copies, or damaged, gives its error, a read that
// failed, as nextShard returns it.
//
// At Open (atOpen), for the repair that Open's resolution makes (the
// plan's S5-12), the loads are Open's own and are noted as loadState notes
// them, before Open publishes anything (sessionState.note): the manifest,
// and the shard too when it loads damaged or newer, as loadState notes any
// own shard, so that S4-7 starts; any other error stops Open, as
// loadState's do (design 6.3).
func (v *Vault) loadOwnShard(tag [16]byte, k uint32, atOpen bool) (*state.OwnShard, error) {
	name := ownShardName(tag, k)
	note := v.noteLoad
	if atOpen {
		note = func(n string, err error) error { return v.ss.note(n, true, err) }
	}
	if _, err := v.ss.dir.LoadManifest(); err != nil {
		if !errors.Is(err, state.ErrDamaged) && !errors.Is(err, state.ErrNewer) {
			return nil, failed(fmt.Errorf("engine: loading the manifest of this device's state: %w", err), true)
		}
		if nerr := note("the manifest", err); nerr != nil {
			return nil, nerr
		}
		return nil, fmt.Errorf("engine: %s, which may never have been written, is not loaded, since the manifest that says whether it was cannot be read (S4-7): %w", name, err)
	}
	s, err := v.ss.dir.LoadOwnTag(tag, k)
	switch {
	case err == nil:
		return s, nil
	case atOpen:
		if nerr := note(name, err); nerr != nil {
			return nil, nerr
		}
		return nil, fmt.Errorf("engine: loading %s: %w", name, err)
	}
	return nil, failed(fmt.Errorf("engine: loading %s: %w", name, err), true)
}

// freshTag draws a device tag from src that is not all zero (F-102) and is
// none of inUse, the tags this device sealed under before, for a fresh tag
// (F-228): one draw of 16 bytes from src each try, at most 8 tries, since
// a source that gives zero or a tag in use eight times running is broken
// [judgement: 128 random bits]. An error of src is returned as it is.
func freshTag(src *seal.Source, inUse [][16]byte) ([16]byte, error) {
	var fresh [16]byte
	for try := 0; fresh == ([16]byte{}) || slices.Contains(inUse, fresh); try++ {
		if try == 8 {
			return [16]byte{}, errors.New("engine: drawing a fresh device tag: the random source gives only tags in use")
		}
		id, err := src.ID()
		if err != nil {
			return [16]byte{}, err
		}
		fresh = id
	}
	return fresh, nil
}

// resolveAtOpen resolves the current tag's pending own lines once Open's
// listing of log/ has ended, and repairs own/chain, before Open publishes
// (the slice 5 plan's 3.6, first paragraph; S5-5, S5-12 and S5-28), facts
// being the key-file pass's: nothing while S4-7 holds (the plan's 2.4), nor
// while own/chain holds no tag. Until the owner answers the plan's question
// P-35 a line is resolved on F-228 as written (the main Claude session's
// decision J90): published only when a listing found a file with its object
// id (foundBySession), or its correct name read again now holds it
// (deliveredBytes); the fourth look-up of presentNow, a file at its correct
// name that arrives, does not count (the check of the plan's draft 5,
// C5-5). It is abandoned, its number given up, only when its shard folder
// of log/ was listed whole, the listing can be taken for the real folder
// (listingDoubtful) and no place that could hold its segment by the
// sentinel's rule D1 remains (linePlace), Open's own listing having applied
// S4-10's share and S4-11's budget, past which passOver, and refuse for a
// placeholder of its name, mark the line, as a name too long to record
// does (markOver; the owner's answer to the plan's question P-37, decision
// J98; decision J99); otherwise it stays
// pending, with no time limit, and waits from Open's time (waitSince;
// Status.Waiting.Own, S5-33). A line published whose segment the view does
// not hold joins the session's written segments, which Commit waits for
// (S5-24). Then own/chain is repaired from the latest published line, read
// forward (repairChain). What it resolved or repaired is saved, each shard
// and then own/chain (saveOwn): a save that fails is recorded
// (Status.LastStateWriteFailure) and Open goes on, the record holding it as
// resolved, so that the next commit saves it again first, before it waits
// or writes anything, or Close does (S5-28; the plan's question P-27;
// decision J96, point 1). A load that fails stops Open, as loadState's
// loads do (design 6.3), and one that finds S4-7 ends the resolution with
// nothing saved, Open going on read-only and report-only (S4-7).
func (v *Vault) resolveAtOpen(ctx context.Context, facts *keyFacts) error {
	own := v.ss.own
	if v.ss.durableBad || own == nil || own.chain == nil || own.chain.Tag == ([16]byte{}) {
		return nil
	}
	doubtful, now := v.listingDoubtful(facts), v.o.Clock.Now()
	for _, p := range own.pending() {
		found := v.foundBySession(p.id)
		if !found {
			b, err := v.deliveredBytes(ctx, p.id, nil)
			if err != nil {
				return err
			}
			found = b != nil
		}
		switch {
		case found:
			m := own.resolve(p, state.OwnPublished)
			if !v.viewHolds(p.id) {
				own.wrote(p.id, own.chain.Tag, p.seq, now, m)
			}
		case !doubtful && v.list.unlisted[logFolders[p.id[0]]] == nil && !v.linePlace(p.id, true):
			own.resolve(p, state.OwnAbandoned)
		default:
			own.waitSince(p.id, now)
		}
	}
	if err := v.repairChain(true); err != nil {
		if v.ss.durableBad && (errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer)) {
			return nil
		}
		return err
	}
	return v.saveOwn(true)
}

// resolveLines is the resolution of step 6 of the slice 5 plan's 3.1 in
// each commit (its 3.6, second paragraph; S5-5): the current tag's lines
// still pending are resolved on F-228 as written (the main Claude
// session's decision J90), after the refresh and before anything is
// written to the vault, its store calls on ctx. A line is published when
// a listing of the session found a file with its object id
// (foundBySession), or when the commit's own listing of the line's shard
// folder of log/ finds one there (listLine), which looks at every name the
// store gives with no share of unknown names, since it keeps nothing for
// a name that is not the line's: the file at the line's correct name, and
// every file whose name begins with its hash32, as a sync client's
// conflict copy or placeholder, each read and identified (F-019, F-021).
// A line is abandoned, its number given up, only when that listing ended
// whole, held no file of it and no place that could hold it, no other
// place that could hold it remains by the sentinel's rule D1 (linePlace),
// a file passed over past S4-10's share in another shard folder, or a
// placeholder of its name refused there past S4-11's budget, among them
// (markOver; C5-1; the main Claude session's decision J96, point 3), and
// a name that a stuck folder left unread, one too long to record, or a
// folder past the budget of folders that changed since the last full
// listing (the owner's answer to the plan's question P-37, decision J98, as
// decision J99 builds it), and
// the listing can be taken for the real folder (listingDoubtful), which
// the plan's sub-step 4 makes sure of before this step by its refusals
// (step 3). Otherwise the line stays pending, with no
// time limit and no fresh tag, and Commit fails, writing nothing, with an
// error of class wire.Waiting that names the line's tag and number and
// wraps the listing's error when its shard folder could not be listed
// whole (lineWaits; C5-6), each such line waiting from the first time the
// session found it so (waitSince; Status.Waiting.Own, S5-33); the end of
// ctx, or of the session, gives its own error (S5-25). A line published
// whose segment the view does not hold joins the session's written
// segments, so that Commit, checking S5-24's wait again after this step,
// refuses (writtenWait). Then own/chain is repaired from the latest published
// line (repairChain), in every commit, since an Open under S4-7, or past a
// failure of the history file, neither resolved nor repaired, and what
// changed is saved, each shard and then own/chain (saveOwn): a save that
// fails fails the commit, writing nothing, the record holding it as
// resolved for the next commit to save first, or Close.
func (v *Vault) resolveLines(ctx context.Context) error {
	own := v.ss.own
	if own == nil || own.chain == nil || own.chain.Tag == ([16]byte{}) {
		return nil
	}
	doubtful, now := v.listingDoubtful(v.facts.Load()), v.o.Clock.Now()
	var wait error
	for _, p := range own.pending() {
		found, place := v.foundBySession(p.id), false
		var listErr error
		if !found {
			found, place, listErr = v.listLine(ctx, p.id)
			if err := v.ended(ctx); err != nil {
				return err
			}
		}
		switch {
		case found:
			m := own.resolve(p, state.OwnPublished)
			if !v.viewHolds(p.id) {
				own.wrote(p.id, own.chain.Tag, p.seq, now, m)
			}
		case listErr == nil && !place && !doubtful && !v.linePlace(p.id, false):
			own.resolve(p, state.OwnAbandoned)
		default:
			own.waitSince(p.id, now)
			if wait == nil {
				wait = lineWaits(own.chain.Tag, p.seq, listErr)
			}
		}
	}
	// The repair runs in every commit, not only after a resolution, so that
	// a commit after an Open that neither resolved nor repaired, under S4-7
	// or past a failure of the history file, takes the number after the
	// latest published line: with the shard of own/chain's next number held,
	// it costs one look at that shard's lines.
	if err := v.repairChain(false); err != nil {
		return err
	}
	if err := v.saveOwn(false); err != nil {
		return err
	}
	return wait
}

// lineWaits returns the error with which Commit waits, writing nothing,
// for the pending own line of tag at seq that no listing resolves (the
// slice 5 plan's S5-5; the main Claude session's decision J90): of class
// wire.Waiting, naming the line's tag and number, and wrapping listErr,
// the error of the listing of its shard folder when it could not be
// listed whole, so that errors.Is finds it too (C5-6).
func lineWaits(tag [16]byte, seq uint64, listErr error) error {
	msg := fmt.Sprintf("engine: committing: this device's own segment of tag %x at sequence %d may be in the vault folder, and no listing has found it there or shown that it never reached it (F-228)", tag, seq)
	if listErr != nil {
		return waiting(fmt.Errorf("%s; its shard folder could not be listed: %w", msg, listErr))
	}
	return waiting(errors.New(msg))
}

// listingDoubtful reports whether what the session's listings show cannot
// be taken for the real folder, so that no pending line is abandoned on
// it (the slice 5 plan's S5-5 and 3.6 [judgement, the plan's]): a view
// that is report-only now (viewReportOnly, S4-7 and a state file of a
// newer schema included), an older vault served (StopOlderVault, by the
// key-file pass's facts), an entry standing in the place of keys/, packs/
// or log/ (StopLayout), or S4-7.
func (v *Vault) listingDoubtful(facts *keyFacts) bool {
	return v.viewReportOnly() || facts != nil && facts.older != nil || v.layout.Load() || v.ss.durableBad
}

// foundBySession reports whether a listing of the session found a file
// with the object id id (F-228 as written; the slice 5 plan's S5-5, as the
// main Claude session's decision J90 builds it): a row of the seen set,
// which a listing, or this session's commit once its PutNew succeeded,
// adds only for a file read whole and hashing to it, gone rows included,
// since such a segment reached the folder; a file the listing read at its
// correct name and keeps by object id (listSession.named), but for an
// entry the listing refused, which at a correct name can be a file over
// the segment cap, kept under the name it claims before any hash; or a
// copy the listing identified under another name (listSession.misnamed;
// F-019, F-021), also in a folder that cannot be listed now (the main
// Claude session's decision J91, on C5-8 (v)).
func (v *Vault) foundBySession(id wire.ObjectID) bool {
	if v.seen.row(id) != nil {
		return true
	}
	if n := v.list.namedOf(id); n != nil && !n.class.refusal() {
		return true
	}
	for _, m := range v.list.misnamed {
		if m.id == id {
			return true
		}
	}
	return false
}

// linePlace reports whether a place that could hold the segment of object
// id id, this device's own, remains by the sentinel's rule D1, as the
// session's listings left what they know (lister.verdict's places): a name
// of log/ that a listing left unread or unrecorded and that could hold it,
// a file passed over past S4-10's share, a placeholder of its name refused
// past S4-11's budget, a name a stuck folder left unread or one too long
// to record, or a hidden placeholder of its name (markOver;
// ownSession.marked); a shard folder of log/ past the
// budget of folders whose name begins with its shard name and that changed
// since the last full listing, which no listing since has read
// (listSession.farDoubt); a file under another name, not ready, whose file
// name begins with its object id, or a visible placeholder of its name,
// not ready or refused (places.named); or a shard folder of log/ that
// cannot be listed now whose name begins with its shard name and is not it
// (lister.foldersOut). The marks and the doubt are the owner's answer to
// the slice 5 plan's question P-37 (decision J98), as the main Claude
// session's decision J99 builds it, for a pending line of the current tag
// and for a segment of ownSession.written alike. With ownFolder, at Open,
// the places in its own shard folder of log/ are taken from the session
// too: its file at its correct name not delivered or not ready
// (lister.ownArriving); without, in a commit's step 6, whose own listing of
// that folder is newer, its entries in that folder are not read.
func (v *Vault) linePlace(id wire.ObjectID, ownFolder bool) bool {
	if v.ss.own.marked(id) || v.list.farDoubt[id[0]] {
		return true
	}
	l := &lister{v: v, ls: v.list, set: v.seen}
	if ownFolder && l.ownArriving(id) {
		return true
	}
	p := l.places()
	for _, rel := range p.named[id] {
		if !ownFolder && shardOf(rel) == id.Shard() {
			continue
		}
		if v.list.arriving[rel] != nil {
			return true
		}
		if _, ok := placeholderOf(rel); ok && v.list.misRefused[rel] != nil {
			return true
		}
	}
	return l.foldersOut(p, id[0])
}

// listLine lists the shard folder of log/ of the segment id whole, on
// ctx, through store.BatchLister when the store has it and List otherwise
// (lister.listEach), and looks at every name it gives, with no share of
// unknown names (the slice 5 plan's 3.6; C5-1): the file at the segment's
// correct name and each file whose name begins with its hash32 is read and
// identified (format.IdentifySegment; F-018, F-019). It reports whether one
// holds the segment, its bytes hashing to id (found); whether one could
// hold it by the sentinel's rule D1 (place): the file at its correct name
// not delivered, a placeholder of its name, whatever it reads as, or a
// file of either kind that cannot be read now; and the store's error when
// it could not list the folder whole. A file listed past the segment cap
// is not read and is no place but as a placeholder (F-007); one gone since
// the listing is none. A hidden placeholder of the segment's name,
// ".<name>.icloud" as iCloud leaves it, which the store names without
// reading it (store.HiddenLister), is a place too (the owner's answer to the
// plan's question P-35, its addition, decision J98; the main Claude
// session's decision J99 of 2026-12-31, point 3); any other hidden name is
// none. The session's end, or ctx's, ends it between two files with its
// error.
func (v *Vault) listLine(ctx context.Context, id wire.ObjectID) (found, place bool, err error) {
	l := &lister{ctx: ctx, v: v, s: v.s}
	correct, prefix := format.SegmentPath(id), id.String()
	hidden := func(name string) {
		if held, ok := hiddenPlaceholderOf("log/" + name); ok && held == id {
			place = true
		}
	}
	err = l.listEachWith(store.KindSegment, id.Shard(), func(it store.Item) error {
		if err := v.ended(ctx); err != nil {
			return err
		}
		rel := "log/" + it.Name
		base := rel[strings.LastIndexByte(rel, '/')+1:]
		if found || rel != correct && !strings.HasPrefix(base, prefix) {
			return nil
		}
		held, isHolder := placeholderOf(rel)
		holder := isHolder && held == id
		if it.Size > format.SegmentMaxSize {
			place = place || holder
			return nil
		}
		b, rerr := readSegment(ctx, v.s, it.Name, format.SegmentMaxSize)
		switch {
		case rerr == nil:
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(rerr, fs.ErrNotExist):
			return nil
		case wire.ClassOf(rerr) == wire.TooLarge:
			place = place || holder
			return nil
		default:
			// It cannot be read now: not ready, a place that could hold it.
			place = true
			return nil
		}
		got, _, ierr := format.IdentifySegment(rel, b)
		switch {
		case ierr == nil && got == id:
			found = true
		case rel == correct && wire.ClassOf(ierr) == wire.NotDelivered, holder:
			place = true
		}
		return nil
	}, hidden)
	var lf *listFailure
	if errors.As(err, &lf) {
		return false, false, lf.err
	}
	return found, place, err
}

// repairChain repairs own/chain in the record from the latest published
// line of its tag (the slice 5 plan's S5-12; its 3.6): its next sequence
// number one more than the highest published line, and its previous hash
// that line's SHA-256, when the values held are behind, the own shards
// read forward from the one of own/chain's next number, each that held a
// published line at or above that number leading to the next, until one
// holds none, since own/chain falls behind when its saves fail while the
// shards' succeed. A shard the record does not hold is loaded then, under
// the manifest's check (loadOwnShard, at Open as Open's own loads), never
// taken for empty (the main Claude session's decision J94, points 3 and
// 4), and held. A repair marks own/chain unsaved, for saveOwn.
func (v *Vault) repairChain(atOpen bool) error {
	own := v.ss.own
	c := own.chain
	if c == nil || c.Tag == ([16]byte{}) {
		return nil
	}
	next, prev := c.NextSeq, c.Prev
	k, ok := state.OwnShardOf(next)
	for ok {
		s, held := own.shard(k)
		if !held {
			loaded, err := v.loadOwnShard(c.Tag, k, atOpen)
			if err != nil {
				return err
			}
			own.keep(k, loaded)
			s = loaded
		}
		top := -1
		for i, l := range s.Lines {
			if l.State == state.OwnPublished && l.Seq >= next && (top < 0 || l.Seq > s.Lines[top].Seq) {
				top = i
			}
		}
		if top < 0 {
			break
		}
		next, prev = s.Lines[top].Seq+1, s.Lines[top].SHA256
		ok = k < 1<<32-1
		k++
	}
	if next != c.NextSeq {
		own.chain = &state.OwnChain{Tag: c.Tag, NextSeq: next, Prev: prev, OldTags: slices.Clone(c.OldTags)}
		own.chainUnsaved = true
	}
	return nil
}

// saveOwn saves what the record holds and has not saved (ownSession): each
// unsaved own shard, in ascending order, then own/chain, only once every
// shard is saved, so the published line is on disk before own/chain (the
// slice 5 plan's S5-12 and 3.5). At Open (atOpen) a failed save is recorded
// (Status.LastStateWriteFailure) and Open goes on, the record keeping it
// unsaved (S5-28); in a commit, which makes it first, after its check of
// S4-7 and before its waits, and again after each step that changes the
// record, it fails the commit, writing nothing more, and the next commit
// tries it again; Close makes it too, and records a failure (the main
// Claude session's decision J96, point 1). Each unsaved shard is saved
// under own/chain's tag as held: every change of that tag goes through
// ownSession.drawn, which drops what is unsaved, so a later draw of a fresh
// tag that did not would write a shard of the old tag under the new tag's
// name.
func (v *Vault) saveOwn(atOpen bool) error {
	own := v.ss.own
	if own == nil || own.chain == nil {
		return nil
	}
	fail := func(err error) error {
		if atOpen {
			v.noteFailure(err)
			return nil
		}
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(own.unsaved)) {
		if err := v.ss.dir.SaveOwnTag(own.chain.Tag, k, own.shards[k]); err != nil {
			return fail(failed(fmt.Errorf("engine: saving %s: %w", ownShardName(own.chain.Tag, k), err), false))
		}
		delete(own.unsaved, k)
	}
	if own.chainUnsaved {
		if err := v.ss.dir.SaveOwnChain(own.chain); err != nil {
			return fail(failed(fmt.Errorf("engine: saving own/chain: %w", err), false))
		}
		own.chainUnsaved = false
	}
	return nil
}
