// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Status holds the facts of the vault session that M4 turns into messages
// (design 5.8, 7.5): counts, reason codes, ids and times, never a file
// name.
type Status struct {
	// Locked lists each reason the vault is Locked, with the key file that
	// causes it (7.1).
	Locked []LockedFact
	// ReportOnly says why planning is report-only (5.6).
	ReportOnly ReportOnlyFact
	// OlderVault is set while an older vault is being served (F-223; 7.1).
	OlderVault *OlderVaultFact
	// NeedsNewer lists the states in which this device needs a newer
	// CloudCrypt; each stops writes.
	NeedsNewer NeedsNewerFact
	// NewerFiles counts the files of the vault folder refused by F-028 or
	// F-030. It is warn-only: writes go on (5.5, M2-D51).
	NewerFiles int
	// Stops lists every reason Commit would refuse now (4.2), but Commit's
	// three waits, which are not stops and give an error of class
	// wire.Waiting (the slice 5 plan's S5-24, S5-5 and S5-33, the check of
	// its draft 4, FC-4 (c)): the session holding no tree, the placeholder
	// of a rebuild the view, which Rebuilding shows; a segment of this
	// session in the vault folder that the view does not hold yet; and a
	// pending own line of this device that no listing resolves. Waiting.Own
	// counts the last two.
	Stops []WriteStop
	// Waiting counts what the device waits for.
	Waiting WaitingFacts
	// MissingData lists the packs and the segments of location-0x03 entries
	// that kept heads name, or that Read found missing, and that have been
	// missing, or for a pack short, for Limits.Grace (5.7), each with the
	// kept heads whose content it holds, so M3 can heal them from the mirror
	// (none for what only Read found, of a version that is not a kept
	// head): at most 64, the oldest first-seen first, then by object id, as
	// the last listing found them; Waiting.DataMissing counts them all
	// [judgement: the bound keeps what each listing reads of the tree small;
	// the main Claude session's decision E4 of 2026-12-14 confirms it].
	// Waiting.DataMissing counts past the grace at the time Status is
	// called, and this list at the time of the last listing, so between
	// listings its PastGrace can count packs this list does not hold yet
	// (finding missing-data-caps-unpinned).
	MissingData []MissingDataFact
	// SetAside lists the set-aside key files (7.7 step 3).
	SetAside []SetAsideFact
	// Conflicts counts the file nodes that have conflict heads (F-205), and
	// the nodes whose kind waits with their winner's content, in the view
	// the session last published: counted once for each view, when Status
	// first reads it, through the tree's count, which builds no list
	// (tree.Snapshot.ConflictCounts; the main Claude session's decisions J4
	// and J24 of 2026-12-15).
	Conflicts int
	// OrphansReleasedUnread counts the orphan roots (F-207) that the orphan
	// clock released without a whole full listing after their hour: 24
	// hours after it first saw each, a full listing that tried every shard
	// folder of log/ and packs/ released it while some could not be listed
	// (design 5.3.1; the main Claude session's decision E6 of 2026-12-14).
	// Each shows under Recovered, though its parent may sit in a folder not
	// read; a late parent brings it home (F-210). A whole full listing ends
	// its count, as does its parent's arrival.
	OrphansReleasedUnread int
	// LosingFolders counts the folder nodes whose placement lost to a later
	// move (M2R-28), in the view the session last published, counted with
	// Conflicts. It is warn-only.
	LosingFolders int
	// SupersededKeyFiles counts the key files present of a superseded key,
	// which are recorded nowhere (the slice 4 plan's Rule A). It is
	// warn-only.
	SupersededKeyFiles int
	// KeyFilesOverBudget counts the authenticated key files of keys that are
	// not superseded and that are not recorded, since recording them would
	// pass the budget of the slice 4 plan's Rule C. While any is,
	// StopKeyFilesOverBudget stops writes; reading and merging go on.
	KeyFilesOverBudget int
	// Overflow counts what is past the engine's budgets for its own tables
	// and for timers (the slice 4 plan's 5.7).
	Overflow OverflowFacts
	// KeyFileCopiesMissing counts the anchors entries whose keyfiles copy is
	// missing while their key file is not in the folder to copy it from
	// again (the slice 4 plan's 3.5).
	KeyFileCopiesMissing int
	// LastStateWriteFailure is the last failure to read or write local
	// state in this session that stopped an operation before it acted (6.3,
	// M2R-55), or the last failed write of a rebuildable file that stops
	// nothing, the tree's cache, which is tried again later (the main
	// Claude session's decision C2 of 2026-12-14), or a failed save at Open
	// of a pending own line that Open resolved or of own/chain's repair,
	// which Open goes on past and the next commit saves again before it
	// writes anything (the slice 5 plan's S5-28), or a failed save at Close
	// of the own lines and own/chain the session held so, which Close goes
	// on past (the main Claude session's decision J96 of 2026-12-30, point
	// 1), or a failure once a commit's segment is in the vault folder,
	// which stops nothing before it acted: a failed save of its published
	// line, own/chain or seen row, or a merge's failure of the history file
	// that left the segment unmerged, the commit then giving that error and
	// no receipt (S5-11, S5-22), so M4 sees a failing disk either way; nil
	// when there was none.
	LastStateWriteFailure *StateWriteFailure
	// Rebuilding is true while the tree is rebuilt in the session: the
	// published snapshot is then a placeholder that is report-only (layout
	// LR-13; Snapshot.Rebuilding), and stays so after a rebuild that
	// failed, until the next refresh rebuilds.
	Rebuilding bool
	// StaleStoreFiles counts the old generations of the history file that
	// the last Open could not remove (layout 4).
	StaleStoreFiles int
	// Merged is true when no segment is waiting or not delivered, for
	// lastGoodSync (5.8): when the last listing of log/, with the merges
	// that end it, left no file of log/ not delivered or not ready, no
	// segment waiting for its key or under a retired key, no file of log/
	// past the caps of S4-11, which keeps no row, so that the listing cannot
	// tell what it waits for, no shard folder of log/ that could not be
	// listed, no segment held for a newer format under a current key
	// (F-036; NeedsNewer.NewerFormat), no delivered segment kept out of the
	// merge while this device's state must be rebuilt (S4-7), since it
	// began, and no seen segment whose records the tree does not hold
	// (seenRow.unmerged), while neither keys/ nor log/ was stood in for; and
	// no rebuild of the tree has unpublished it since (Vault.merged; the
	// main Claude session's decisions J4 and J24 of 2026-12-15, which
	// confirm the meaning the design of the slice 4 plan's sub-steps 9 to 12
	// gave it [judgement], and J62 of 2026-12-19, which adds the held and
	// kept-out segments and the refresh that fails before it lists). A
	// refresh that fails leaves it false, one that fails before it lists
	// log/, as when keys/ cannot be read, included, and so does an
	// acceptance's plan that fails so. A seen segment that is missing while
	// the tree holds its records (report-only), a tag withheld (F-233) and
	// data missing (5.7) leave it true: nothing in log/ waits.
	Merged bool
}

// LockedFact is one reason the vault is Locked, and the key file that
// causes it (7.1, 5.8).
type LockedFact struct {
	// Reason is StopLockedNewKey, StopLockedWeakerSettings or
	// StopLockedOtherBuild.
	Reason StopReason
	// KeyFile is the key file's object id.
	KeyFile wire.ObjectID
}

// ReportOnlyFact says why planning is report-only (5.6, 5.8). Planning is
// also report-only while the tree is rebuilt (Status.Rebuilding).
type ReportOnlyFact struct {
	// Segments lists each seen segment that is missing, or that has been
	// present but not delivered for Limits.Grace, 24 hours (F-222, M2-D18),
	// and each that accepting the folder kept, whose versions the view
	// showed before it and that the tree's rebuild could not read, so they
	// left the view, until it is read again or a later acceptance drops it
	// (the main Claude session's decision J35 of 2026-12-15): at most 1,024
	// of them, those whose first-missing times are oldest first, the time of
	// the verdict standing in for none, then by object id; More counts the
	// rest (the main Claude session's decision D5 of 2026-12-14, against
	// decision Q3's memory limit).
	Segments []SegmentRef
	More     int
	// OtherVault is true when no key file present carries the recorded
	// vault id and at least one carries another, by its unverified header
	// (M2R-26).
	OtherVault bool
}

// SegmentRef names one segment by its device tag, sequence number and
// object id (5.6).
type SegmentRef struct {
	Tag      [16]byte
	Seq      uint64
	ObjectID wire.ObjectID
}

// OlderVaultFact describes an older vault being served (F-223; 7.1, 5.8).
type OlderVaultFact struct {
	// MarkFileGen and MarkKeyGen are the recorded marks.
	MarkFileGen uint64
	MarkKeyGen  uint32
	// FolderFileGen and FolderKeyGen are the highest fileGen and key
	// generation among the authenticated, not superseded key files that
	// count as present in keys/.
	FolderFileGen uint64
	FolderKeyGen  uint32
	// WriteBack is true when the newest key file of a current key has left
	// the folder, so accepting the folder would write it back (7.7 step 2,
	// M2R-6).
	WriteBack bool
}

// NeedsNewerFact lists the states in which this device needs a newer
// CloudCrypt; each stops writes (5.8, 4.2).
type NeedsNewerFact struct {
	// MinWriter is the key-file half of the effective minWriter when it is
	// above this build's level (F-189, 4.10), and 0 otherwise.
	MinWriter uint16
	// NewerFormat counts the admitted segments held for a record of a newer
	// format (F-036).
	NewerFormat int
	// StateNewer is true when a local state file is of a newer schema (6.1).
	StateNewer bool
}

// WaitingFacts counts what the device waits for (5.8).
type WaitingFacts struct {
	// NotDelivered: files not delivered or not ready, key files included
	// (F-018, F-188; 5.4).
	NotDelivered WaitCount
	// ForKey: segments under a key id the device does not hold (F-187), as
	// the last listing of log/ found them, each counted once by its object
	// id, from the first-seen time of its waiting, which timers keeps
	// across restarts (the slice 4 plan's sub-step 10); those past S4-10's
	// share of timers.WaitingForKey are counted in Overflow.Timers instead.
	// A segment that merges once an Unlock brings its key counts no more.
	// A seen segment whose records the tree does not hold and that no key
	// held opens, as a rebuild in a session given only an older key leaves
	// one, is counted neither here nor anywhere else: only two keys of a
	// vault reach it, as after a key replacement (M7), so it waits
	// unreported until then (finding forkey-skips-seen-segments-without-key
	// of the review of the slice 4 plan's sub-step 10, and the main Claude
	// session's note (c) of 2026-12-15, filed with the plan's question
	// Q32 (b)).
	ForKey WaitCount
	// RetiredKey: segments that open under a key the device holds that is
	// not current, a retired one, and that are not in the seen set, so not
	// merged until slice 6 judges them (the slice 4 plan's S4-2), counted as
	// ForKey is.
	RetiredKey WaitCount
	// Withheld: tags whose highest sequence number that merged segments'
	// seen lists name no delivered segment reaches (F-233), merged, held
	// for a newer format (F-036) or under a retired key (S4-2). Warn-only:
	// it never makes a view report-only (lister.withhold).
	Withheld WaitCount
	// DataMissing: packs and segments that kept heads name, or that Read
	// found missing, and that are missing, or for a pack short (5.7): the
	// packs, which the listing of packs/ checks by name and size, and the
	// segments of location-0x03 entries, which the listing of log/ checks
	// by name (presence.go).
	DataMissing WaitCount
	// Own: this device's own segments that Commit waits for, so that M4 can
	// say why writes wait (the slice 5 plan's S5-33): the current tag's
	// pending own lines that no listing resolves, which wait with no time
	// limit until the owner answers the plan's question P-35 (S5-5; the
	// main Claude session's decision J90), and the segments of this session
	// that reached the vault folder and whose records the published view
	// does not hold yet, whose wait ends at Limits.Grace (S5-24), so that
	// PastGrace counts pending lines alone. Each is counted from the first
	// time this session found it so. Unlike the other counts of Waiting,
	// whose first-seen times timers keeps across restarts, these times are
	// held in memory for the session, so a restart starts them again: on a
	// device whose sessions last less than Limits.Grace, PastGrace never
	// counts a pending line that waits with no limit (the check of the
	// plan's draft 5, C5-9).
	Own WaitCount
}

// MissingDataFact is one pack, or one segment of a location-0x03 entry,
// that kept heads name, or that Read found missing, and that has been
// missing, or for a pack short, for Limits.Grace (design 5.7): its object
// id, when this device first found it so, and the kept heads whose content
// it holds, by node and version (tree.Snapshot.Using), at most 64, More
// counting the rest [judgement; decision E4 confirms it].
type MissingDataFact struct {
	Object   wire.ObjectID
	Since    time.Time
	Versions []tree.VersionRef
	More     int
}

// WaitCount is one kind of waiting (5.8): how many, the oldest first-seen
// time, and how many were first seen at least Limits.Grace ago.
type WaitCount struct {
	Count int
	// Oldest is the oldest first-seen time, zero when Count is 0.
	Oldest    time.Time
	PastGrace int
}

// SetAsideFact is one set-aside key file (5.8, 7.7 step 3).
type SetAsideFact struct {
	// KeyFile is its object id, or for a file not delivered the object id
	// its name claims.
	KeyFile wire.ObjectID
	// Date is when it was set aside.
	Date time.Time
}

// OverflowFacts counts what is past the engine's budgets (the slice 4
// plan's 5.7, S4-10 and S4-11).
type OverflowFacts struct {
	// Timers counts first-seen clocks of unknown names kept without a time,
	// past their share of timers (S4-10): the files of keys/ and log/ listed
	// but not delivered or not ready, and the shard folders of log/ and
	// packs/ whose names are not shard names that cannot be listed, past the
	// share of the slice 4 plan's 5.7, each until a listing or a key-file
	// pass finds room for it (a file of log/ is also counted in Segments,
	// since it keeps no row, and is read again at full listings); the tags
	// that withholding found withheld, and the packs that the presence of
	// packs found missing or short, past the shares of their kinds, as the
	// last check of each found them (lister.withhold, lister.checkPacks);
	// the segments waiting for a key past the share of
	// timers.WaitingForKey, as the last listing of log/ found them
	// (lister.waitForKeys); the orphan roots past the share of their kind,
	// as the orphan clock's
	// last run found them, which keep no time of their own and share the
	// time their spell past the share began, released by it (orphans.go;
	// the main Claude session's decision of 2026-12-14 on finding
	// orphan-share-filled-by-writer-without-key); and the
	// entries of the other kinds of timers that this session dropped past
	// their shares, the newest first, but for a tag of timers.Withheld, a
	// pack of DataMissing, a segment of WaitingForKey or a root of
	// OrphanRoots, which its check counts once it finds it withheld,
	// missing, waiting or an orphan root again (fitTimers), so that none is
	// counted twice.
	// A protected clock, the first-seen time of a key file at a recorded key
	// file's name or of a shard folder of a shard name, and a seen segment's
	// first-missing time, is never counted here.
	Timers int
	// KeyFiles counts the files of keys/ past the cap of the key-file
	// pass's table, read again at each full listing (S4-11); between full
	// listings, also when the files past it change.
	KeyFiles int
	// Segments counts the delivered segments that cannot merge past the cap
	// of their table, misnamed copies of other segments past it, and files
	// whose names are too long for this device's state to keep (S4-11), as
	// the last listing of each shard folder counted them. Each is read again
	// at each full listing and when the keys held change; between full
	// listings, no file that no row keeps in its shard folder is read, a new
	// one included, which waits for the next full listing (S4-11's rule as
	// written; the slice 4 plan's question Q28, (b)), but for the file at a
	// seen row's correct name whose size or time differs from the row's,
	// which is read and counted no more than that listing counted it.
	Segments int
	// SeenTags counts the tags this session dropped from seen/tags past its
	// budget, at Open and at each refresh: tags that seen lists only name
	// first, then tags of merged segments, the least recent first. A tag
	// dropped loses its withholding check (F-233) and its highest merged
	// sequence number (the slice 4 plan's 5.7).
	SeenTags int
	// ShardFolders counts the shard folders of log/ and packs/ whose names
	// are not those of F-013 and F-014, past the budget of what the session
	// keeps of such folders between listings, as the last listing found
	// them: each is listed only at full listings (S4-11; the main Claude
	// session's decision on finding shard-folder-flood-unbounded of the
	// review of slice 4's part B1, which the owner will confirm).
	ShardFolders int
	// Candidates counts the unproven candidate keys that Rule E's cap of 8
	// for one key id dropped in this session, past the cap, each wiped and
	// out of the ring for the rest of the session (the slice 4 plan's 4.2
	// and Rule E; keyRing.dropped), as the last key-file pass left it. A
	// candidate is tried on the key files of its id before the cap applies,
	// so one under which such a file authenticates is proven and never
	// counted here.
	Candidates int
}

// StateWriteFailure is a failure to read or write local state that stopped
// an operation before it acted (6.3, M2R-55), or a failed write of the
// tree's cache, which stops nothing, or a failed save at Open of an own
// line it resolved or of own/chain's repair, which Open goes on past (the
// slice 5 plan's S5-28), or a failed save at Close of what the session held
// so, which Close goes on past (the main Claude session's decision J96,
// point 1), or a failed save or merge once a commit's segment is in the
// vault folder, which stops nothing before it acted (S5-11, S5-22)
// (Status.LastStateWriteFailure): when it happened, and its class. It names
// no file.
type StateWriteFailure struct {
	Time  time.Time
	Class StateFailureClass
}

// StateFailureClass says what kind of local state access failed (M2R-55)
// [judgement: the condition names a class and gives none].
type StateFailureClass uint8

const (
	// StateReadFailed: a state file could not be read now. That is not
	// damage: the engine tries again (6.1).
	StateReadFailed StateFailureClass = iota + 1
	// StateWriteFailed: a save failed, as on a full disk (6.3).
	StateWriteFailed
	// StateOverCap: a save was refused for a value over a cap of its file
	// kind (state.ErrOverCap), which the engine's budgets should prevent.
	StateOverCap
)

// stateFailure is a failed access to this device's state, which stops the
// operation that made it before it acts (design 6.3), with its class, so
// that the session can give it as Status.LastStateWriteFailure (M2R-55).
// Its text is the error's, which it wraps.
type stateFailure struct {
	class StateFailureClass
	err   error
}

func (e *stateFailure) Error() string { return e.err.Error() }
func (e *stateFailure) Unwrap() error { return e.err }

// failed returns err, a failed access to this device's state, as a
// stateFailure of its class: a value over a cap of its file kind
// (state.ErrOverCap), whatever the call; otherwise a read that failed for
// now when read is set, and a write that failed when it is not.
func failed(err error, read bool) error {
	c := StateWriteFailed
	switch {
	case errors.Is(err, state.ErrOverCap):
		c = StateOverCap
	case read:
		c = StateReadFailed
	}
	return &stateFailure{class: c, err: err}
}

// noteFailure records err, when it is a failed access to this device's
// state (stateFailure), as the session's last one, at the time the clock
// gives now (M2R-55). Refresh, Commit and Unlock call it as they return; a
// failure at Open ends Open, so no session reports it, but for the failed
// saves Open goes on past (S5-28).
func (v *Vault) noteFailure(err error) {
	var f *stateFailure
	if errors.As(err, &f) {
		v.failure.Store(&StateWriteFailure{Time: v.o.Clock.Now(), Class: f.class})
	}
}

// Status returns the facts of the session (5.8). It never takes the gate
// (4.2, 5.1): it reads what the last key-file pass and the last listing of
// log/ and packs/ published, and counts past Limits.Grace with the clock as
// it reads now. Each part of the session adds the facts it learns, as the
// slice 4 plan's section 7 builds it; facts no part fills yet are zero.
func (v *Vault) Status() Status {
	f := v.facts.Load()
	if f == nil {
		return Status{}
	}
	st := Status{Locked: slices.Clone(f.locked)}
	if f.older != nil {
		older := *f.older
		st.OlderVault = &older
	}
	st.NeedsNewer.StateNewer = f.stateNewer
	if f.minWriterAbove() {
		st.NeedsNewer.MinWriter = f.minWriter
	}
	st.KeyFileCopiesMissing = f.copiesMissing
	st.ReportOnly.OtherVault = f.otherVault
	st.SetAside = slices.Clone(f.setAside)
	st.SupersededKeyFiles, st.KeyFilesOverBudget = f.supersededFiles, f.overBudget
	st.Overflow.KeyFiles = f.overKeyFiles
	st.Overflow.Timers = f.overTimers + int(v.ss.timersCut.Load())
	st.Overflow.SeenTags = int(v.tagsDropped.Load())
	st.Overflow.Candidates = f.candidates
	st.StaleStoreFiles = v.staleLogs
	if s := v.snap.Load(); s != nil {
		st.Rebuilding = s.rebuilding
		st.Conflicts, st.LosingFolders = s.conflictCounts()
	}
	st.Merged = v.merged.Load()
	if fail := v.failure.Load(); fail != nil {
		last := *fail
		st.LastStateWriteFailure = &last
	}
	notDelivered := f.notDelivered
	lf := v.lfacts.Load()
	if lf != nil {
		notDelivered = slices.Concat(notDelivered, lf.notDelivered)
		st.NewerFiles, st.NeedsNewer.NewerFormat = lf.newerFiles, lf.held
		st.Overflow.Segments, st.Overflow.ShardFolders = lf.overSegments, lf.overFolders
		st.Overflow.Timers += lf.overTimers
		st.OrphansReleasedUnread = lf.releasedUnread
	}
	st.Waiting.NotDelivered = waitCount(notDelivered, v.o.Clock.Now(), v.o.Limits.Grace)
	if lf != nil {
		st.Waiting.ForKey = waitCount(lf.forKey, v.o.Clock.Now(), v.o.Limits.Grace)
		st.Waiting.RetiredKey = waitCount(lf.retiredKey, v.o.Clock.Now(), v.o.Limits.Grace)
		st.Waiting.Withheld = waitCount(lf.withheld, v.o.Clock.Now(), v.o.Limits.Grace)
		st.Waiting.DataMissing = waitCount(lf.dataMissing, v.o.Clock.Now(), v.o.Limits.Grace)
		for _, m := range lf.missingData {
			m.Versions = slices.Clone(m.Versions)
			st.MissingData = append(st.MissingData, m)
		}
	}
	if w := v.ownWaits.Load(); w != nil {
		st.Waiting.Own = w.count(v.o.Clock.Now(), v.o.Limits.Grace)
	}
	seen, hidden := v.provisional.Load(), false
	if sf := v.sfacts.Load(); sf != nil {
		st.ReportOnly.Segments, st.ReportOnly.More = slices.Clone(sf.segs), sf.more
		seen = seen || sf.reportOnly && len(sf.segs)+sf.more > sf.hidden
		hidden = sf.hidden > 0
	}
	st.Stops = f.stops()
	if seen || hidden || f.otherVault {
		st.Stops = append(st.Stops, WriteStop{Reason: StopReportOnly, Detail: reportOnlyDetail(seen, hidden, f.otherVault)})
	}
	if lf != nil && lf.held > 0 {
		st.Stops = append(st.Stops, WriteStop{Reason: StopNewerFormat, Detail: "an admitted segment holds a change from a newer CloudCrypt"})
	}
	if v.layout.Load() {
		st.Stops = append(st.Stops, WriteStop{Reason: StopLayout, Detail: "an entry stands in the place of the vault folder's keys/, packs/ or log/"})
	}
	// The stops that only a failed write sets, each with the time of that
	// write (writeStops; the slice 5 plan's S5-13 and S5-18).
	if w := v.wstops.Load(); w != nil {
		st.Stops = append(st.Stops, w.stops()...)
	}
	slices.SortStableFunc(st.Stops, func(a, b WriteStop) int { return cmp.Compare(a.Reason, b.Reason) })
	return st
}

// keyFacts is what the last key-file pass found that Status reports (5.8),
// and the stops of local state Open found; it is published whole and never
// changed.
type keyFacts struct {
	locked []LockedFact
	older  *OlderVaultFact
	// notDelivered holds the first-seen times of the key files listed but
	// not delivered or not ready (F-018, F-188).
	notDelivered []time.Time
	// copiesMissing counts the anchors entries whose keyfiles copy is
	// missing while their key file is not in keys/ to copy it from (the
	// slice 4 plan's 3.5).
	copiesMissing int
	// stateDamaged and stateNewer: a durable state file loaded damaged in
	// both copies, a state file of a newer schema (6.1; the slice 4 plan's
	// S4-7).
	stateDamaged, stateNewer bool
	// minWriter is the key-file half of the effective minWriter (F-189,
	// 4.10).
	minWriter uint16
	// supersededFiles counts the key files present of a superseded key that
	// are recorded nowhere, and overBudget the authenticated key files present
	// of a key not superseded that are recorded nowhere, past the budget (the
	// slice 4 plan's Rules A and C).
	supersededFiles, overBudget int
	// overKeyFiles counts the files of keys/ past the cap of the plan's
	// S4-11, which keep no row (caps.go), and overTimers the key files
	// listed but not delivered or not ready that keep no first-seen time,
	// past S4-10's share of unknown names (keyFileTimers).
	overKeyFiles, overTimers int
	// otherVault: no key file of keys/ carries the vault id this device
	// records, by its unverified header, and at least one carries another
	// (keyPass.otherVault; M2R-26), so every view is report-only
	// (Vault.viewReportOnly).
	otherVault bool
	// setAside lists the set-aside key files (sub-step 11).
	setAside []SetAsideFact
	// candidates counts the candidate keys past Rule E's cap that the
	// session's ring dropped (keyRing.dropped; Status.Overflow.Candidates).
	candidates int
}

// minWriterAbove reports whether the key-file half of the effective
// minWriter is above this build's level, so this device writes nothing to
// the vault (F-189).
func (f *keyFacts) minWriterAbove() bool { return f.minWriter > format.BuildLevel }

// stops returns the write stops f holds (4.2), one per reason, in the
// order of StopReason. Detail names no file (5.8).
func (f *keyFacts) stops() []WriteStop {
	var stops []WriteStop
	for _, r := range []struct {
		on     bool
		reason StopReason
		detail string
	}{
		{slices.ContainsFunc(f.locked, func(l LockedFact) bool { return l.Reason == StopLockedNewKey }), StopLockedNewKey, "a key file of the vault that this device cannot read claims a newer key"},
		{slices.ContainsFunc(f.locked, func(l LockedFact) bool { return l.Reason == StopLockedWeakerSettings }), StopLockedWeakerSettings, "a key file of the vault uses weaker password settings than this build allows"},
		{slices.ContainsFunc(f.locked, func(l LockedFact) bool { return l.Reason == StopLockedOtherBuild }), StopLockedOtherBuild, "a key file was made by a different CloudCrypt build"},
		{f.older != nil, StopOlderVault, "an older vault is being served"},
		{f.minWriterAbove(), StopNeedsNewerWriter, "a key file of the vault needs a newer CloudCrypt to write"},
		{f.stateNewer, StopStateNewer, "a local state file was written by a newer CloudCrypt"},
		{f.stateDamaged, StopStateDamaged, "both copies of a local state file are damaged"},
		{f.overBudget > 0, StopKeyFilesOverBudget, "more key files of the vault's current key than this device records; a key replacement ends this"},
	} {
		if r.on {
			stops = append(stops, WriteStop{Reason: r.reason, Detail: r.detail})
		}
	}
	return stops
}

// reportOnlyDetail returns the Detail of StopReportOnly, which Status lists
// once, while the vault-folder sentinel holds the view report-only (F-222:
// the seen set "with the vault id"; the main Claude session's decision E5
// of 2026-12-14): a seen segment missing, or not delivered for
// Limits.Grace (seen), by the sentinel's last verdict or by the provisional
// one a listing under way set (Vault.provisional), which may come before
// Status.ReportOnly lists the segment; a seen segment that accepting the
// folder kept and could not read again, so its versions left the view
// (hidden; rowHidden, the main Claude session's decision J35 of
// 2026-12-15); or keys/ holding another vault's key files and none of this
// vault's (other; M2R-26). It names no file (5.8).
func reportOnlyDetail(seen, hidden, other bool) string {
	const (
		segs  = "a segment this device merged is missing from the vault folder, or not delivered for 24 hours"
		kept  = "a segment kept by accepting the folder could not be read again, so its versions left the view"
		vault = "the vault folder holds another vault's key files and none of this vault's"
	)
	var parts []string
	for _, p := range []struct {
		on   bool
		text string
	}{{seen, segs}, {hidden, kept}, {other, vault}} {
		if p.on {
			parts = append(parts, p.text)
		}
	}
	return strings.Join(parts, "; ")
}

// waitCount counts first-seen times (5.8): how many, the oldest, and how
// many are at least grace before now.
func waitCount(firstSeen []time.Time, now time.Time, grace time.Duration) WaitCount {
	var w WaitCount
	for _, t := range firstSeen {
		w.Count++
		if w.Oldest.IsZero() || t.Before(w.Oldest) {
			w.Oldest = t
		}
		if now.Sub(t) >= grace {
			w.PastGrace++
		}
	}
	return w
}
