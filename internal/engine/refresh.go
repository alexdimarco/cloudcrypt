// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Refresh reads the vault folder again (design 5.3; the slice 4 plan's
// 3.2). It takes the gate, writes local state and never the vault folder.
//
// Its step 0 asks the store's layout check (the slice 1 note beside design
// 5.3): while an entry stands in the place of keys/, packs/ or log/, with
// no real folder of exactly that name there (F-198), Status lists
// StopLayout, and the refresh lists only the folders not stood in for, so
// that no folder stood in for is taken as empty (layoutStoodIn; the plan's
// 3.2 step 0). With keys/ stood in for, the last key-file pass's results
// and the key files' timers are kept, and no segment not yet in the seen set
// is merged, since F-212 puts keys/ before any segment; with log/ stood in
// for, no file of it is read, and nothing of what the session knows of it
// counts as gone. The view does not turn report-only for it. The next
// refresh whose check passes ends the stop, and its listing is full, so
// that it reads what the folder stood in for held, and the segments held
// back, at once.
//
// Its first step reads keys/ before anything else (F-212, as slice 4 needs
// it): keys/ is listed in full, each key file that is new or changed is
// read, and so is each one not delivered or not ready whose wait has run
// out and, at each Limits.FullListing, each refused misnamed one (design
// 5.4; F-018, F-162, F-188); then the key-file pass runs as at Open, and
// what it recorded is saved, keyfiles before anchors, unless a durable
// state file loaded damaged or newer (S4-7).
//
// Its next steps list log/ and packs/ one shard folder at a time, every
// shard each Limits.FullListing and otherwise the shards whose time changed
// and those that hold a file of log/ whose next try has come or whose class
// rests on keys that changed, read and identify the files of log/ that are
// new or changed, and classify each delivered one (listFolder; the plan's
// 3.2 steps 2 to 4; design 5.5). The segments admitted under a current key
// are handled in batches as the listing goes, a batch ending at the end of
// each shard folder or once it holds about batchBudget: each batch is saved,
// its facts files first, then its rows in the seen set, with what the
// listing found of rows the set holds (a new size or time of a row's file
// at its correct name; rowUpdate), and seen/tags, then timers, and only
// then merged in steps, each published, with the rows of the seen set
// whose segment the listing found delivered and the tree does not hold,
// and then dropped (merge; design 5.3 step 9; the plan's 3.2 steps 6, 7
// and 9, its 3.3 and its 3.5; layout LR-10 and LR-18), so no view is
// published before state holds every segment it shows; a shard folder's
// time is kept only once its batch is saved. Once the listing ends, timers
// is saved, then what Status reports of the listing. A shard folder that
// cannot be listed now is not ready (listFolder). The refresh runs on a
// context that ends with the caller's or with the session, which Close ends
// before it takes the gate (living), so each of its store calls that checks
// its context stops once that context ends, a moment after Close begins,
// and its reading of keys/, its listing of log/ and its merge stop between
// two files that the store hands over, and between two steps, so that Close
// waits for one file or one step, not for the rest (findings
// close-waits-for-listing of the review of slice 4's part B1 and
// close-waits-for-keys-step of its second fix round); until that context
// ends, Close also waits while the store's own listings read the entries
// they do not hand over, as that of keys/ (listKeys), which stop through
// that context alone (refreshKeys; finding
// direct-check-sees-only-files-handed-over of the review of its fourth fix
// round); the store's listing of a shard folder of packs/ also stops
// through that context alone, since the listing of packs/ reads no file and
// checks the session only between two shard folders (lister.pack). A store
// whose calls go on whatever their context, which store.Store allows, lets
// such a listing of packs/ go on to the end of its folder (finding
// narrowing-left-in-living-and-segment-docs of the review of its fifth fix
// round). The key-file pass checks the session directly before each read of
// a key file (keyPass.stop), so Close waits for one such read, also with
// such a store (the third choice beside the plan's 4.7, the owner's
// decision of 2026-12-13, whose check stops a refresh's pass as an
// Unlock's). The sentinel of the seen set judges once log/ is listed,
// before packs/ (listFolder; the plan's 3.2 step 3, built in its sub-step
// 8), and its verdict is the session's at once: the sentinel/xx files
// whose first-missing times changed are saved, the view is published again
// when its report-only changed, and Status gives the verdict, before
// packs/ is listed, so a later failure of the refresh changes none of it
// (showVerdict); and the presence of the packs that kept heads name is
// checked as each shard folder of packs/ is listed (presence.go; the plan's
// 3.2 step 8). changed says whether the view changed, also when a later
// step then gives an error.
//
// A failed access to this device's state stops the refresh before it
// publishes anything that rests on it, and Status gives its time and class
// as LastStateWriteFailure (design 6.3; M2R-55). What the refresh published
// before stays published: what its key-file pass decided, and the views of
// the batches saved before the failure, each published only once state held
// every segment it shows. So a failed save of a batch stops the refresh
// before that batch's view but after the views of the batches before it; a
// failed save of timers once the listing ends comes after every batch's
// view (the note beside design 5.3 step 9; finding
// failed-refresh-publishes-partial-views-undocumented of the second fix
// round of the review of slice 4's part B1). A failed read or write of the
// history file by a merge or a spill is recorded and holds back only the
// segments whose merge meets it, the merge and the refresh going on
// (Vault.merge; the main Claude session's decision G4 of 2026-12-15); the
// merge of the release set once the listing ends stops the refresh
// (releaseRoots).
//
// A failure of the history file, by a merge, a spill or a query of any view
// over its current generation, asks for a rebuild of the tree (rebuildDue;
// layout L-5), which the next refresh makes after its key-file pass and
// before its listing (rebuildInSession; the plan's 3.4, "When" and
// "Unpublish first"): while a seen segment whose records the tree holds is
// missing or not delivered, as the sentinel last found it, the rebuild
// waits, the refresh keeping the views it has and merging as before (layout
// LR-10, narrowed to the rows the tree holds by the main Claude session's
// decision C5 of 2026-12-14); otherwise it publishes a placeholder,
// Rebuilding and report-only, rebuilds into a new generation of the history
// file, and publishes the rebuilt view, the listing that follows, which is
// full, merging what the rebuild could not read at its correct name. A
// rebuild that fails leaves the placeholder, and the refresh gives its
// error; after a failure of the history file the next try comes at a
// refresh once Limits.FullListing has passed since, and a refresh before it
// lists and merges nothing, the placeholder staying the view
// (rebuildInSession; the main Claude session's decision G6 of 2026-12-15),
// and after the end of the refresh's context, or any other error, the next
// refresh tries again (decision G26). A failed save of that
// rebuild's listing that would only have cleared accepted's HeldUnlisted
// mark stops nothing: it is recorded as LastStateWriteFailure, the rebuilt
// view stays published, and the refresh lists as after any rebuild, giving
// no error for it (keptMark; the main Claude session's decision J79 of
// 2026-12-26).
//
// A refresh that ends without error, and that Close did not end, then
// writes the tree's cache when its write policy says so, the last of its
// writes, after the history file is flushed (cacheDue, writeCache; the
// plan's 3.4 and 3.5). A failed write of the cache stops nothing and gives
// the refresh no error: Status gives its time and class as
// LastStateWriteFailure, and the write stays due, tried again by Close, or
// by a refresh once the policy's hour has passed since it failed (the main
// Claude session's decision C2 of 2026-12-14).
func (v *Vault) Refresh(ctx context.Context) (changed bool, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return false, ErrClosed
	}
	// A merge can take a segment of the session that Commit waits for
	// (Status.Waiting.Own; the slice 5 plan's S5-33).
	defer v.publishOwnWaits()
	return v.refreshLocked(ctx, true)
}

// refreshLocked is Refresh's body, its steps in Refresh's order (the slice
// 5 plan's S5-21): the caller holds the gate, and the session is not
// closed. Refresh runs it with cache set, and so writes the tree's cache
// when the write policy says so, the last of its writes. Commit's refresh
// (the plan's 3.1 step 2) runs it under Commit's own hold of the gate with
// cache unset, so that no cache is written inside a commit, which would
// encode the whole snapshot under the gate: the write policy's points stay
// after a refresh and at Close (cacheDue), and the next of them writes the
// cache, counting what the commit merged. Either way a failed access to
// this device's state is recorded (noteFailure), and an error leaves
// Status.Merged false, as Refresh's doc says.
func (v *Vault) refreshLocked(ctx context.Context, cache bool) (changed bool, err error) {
	defer func() { v.noteFailure(err) }()
	// A refresh that fails leaves Status.Merged false, one that fails before
	// it lists log/ too, as when its key-file pass cannot read keys/ or save
	// what it found (the main Claude session's decision J62 of 2026-12-19,
	// finding merged-kept-after-failed-keys-step); a listing sets it as it
	// ends (refreshFolder).
	defer func() {
		if err != nil {
			v.merged.Store(false)
		}
	}()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ctx, stop := v.living(ctx)
	defer stop()
	now := v.o.Clock.Now()
	aside, err := v.layoutStoodIn(ctx)
	if err != nil {
		return false, err
	}
	if !aside[store.KindKey] {
		if changed, err = v.refreshKeys(ctx, now); err != nil {
			return changed, err
		}
	}
	if v.rebuildDue() {
		rebuilt, _, err := v.rebuildInSession(ctx, now, true)
		changed = changed || rebuilt
		// A failed save that would only have cleared accepted's HeldUnlisted
		// mark is recorded, and the refresh goes on from the rebuilt view
		// (keptMark; decision J79).
		if err := v.keptMark(err); err != nil {
			return changed, err
		}
		if v.tree == nil {
			// A rebuild that a failure of the history file ended waits out
			// its time (decisions G6 and G26): the placeholder stays the
			// view, and nothing is listed or merged.
			return changed, nil
		}
	}
	published, err := v.refreshFolder(ctx, now, false, aside)
	if cache && err == nil && v.ended(ctx) == nil && v.cacheDue(now, false) {
		v.noteFailure(v.writeCache(now))
	}
	return changed || published, err
}

// layoutStoodIn is Refresh's step 0 (the slice 4 plan's 3.2 step 0): it
// asks the store's layout check, when the store has one, and returns the
// kinds whose folder, keys/, packs/ or log/, an entry stands in the place
// of (F-198, M2R-31), none when the check passes (standIns); one stood in
// for sets StopLayout until a check passes again. Any other error of the
// check stops the refresh.
func (v *Vault) layoutStoodIn(ctx context.Context) (map[store.Kind]bool, error) {
	aside, _, err := standIns(ctx, v.s)
	if err != nil {
		return nil, err
	}
	v.layout.Store(len(aside) > 0)
	return aside, nil
}

// standIns asks the layout check of s, when s has one, and returns the
// kinds whose folder, keys/, packs/ or log/, an entry stands in the place
// of (F-198, M2R-31), with the check's error, which wraps store.ErrLayout;
// none, and no error, when the check passes. The store's error joins one
// store.LayoutError for each such folder, read with errors.As; an error
// that wraps store.ErrLayout but holds no store.LayoutError, as another
// store's check may give, counts all three [judgement: no folder is taken
// as empty]. Any other error of the check is returned as err.
func standIns(ctx context.Context, s store.Store) (aside map[store.Kind]bool, layout, err error) {
	lc, ok := s.(store.LayoutChecker)
	if !ok {
		return nil, nil, nil
	}
	layout = lc.CheckLayout(ctx)
	switch {
	case layout == nil:
		return nil, nil, nil
	case !errors.Is(layout, store.ErrLayout):
		return nil, nil, fmt.Errorf("engine: checking the vault folder's layout: %w", layout)
	}
	parts := []error{layout}
	var joined interface{ Unwrap() []error }
	if errors.As(layout, &joined) {
		parts = joined.Unwrap()
	}
	aside = map[store.Kind]bool{}
	for _, part := range parts {
		var le *store.LayoutError
		if errors.As(part, &le) {
			aside[le.Kind] = true
		}
	}
	if len(aside) == 0 {
		for _, kind := range []store.Kind{store.KindKey, store.KindPack, store.KindSegment} {
			aside[kind] = true
		}
	}
	return aside, layout, nil
}

// refreshKeys is Refresh's first step, keys/ first (the slice 4 plan's 3.2
// step 1): the first-seen times of key files not delivered are saved as at
// Open, a failed save stops the refresh before it publishes anything, and
// the facts Status reports change only once state holds what they rest on
// (design 6.3). A pass whose save fails takes back what it proved and
// authenticated, as one that ends with an error does (keyPass.undo). The
// reading of keys/ stops between two files that the store hands over once
// ctx, which ends a moment after Close begins (living), or the session has
// ended, the session read directly (ended), as the listing of log/ reads it
// between two files (finding keys-reading-sees-close-late of the third fix
// round of the review of slice 4's part B1), and the pass does not start
// then. The store's own listing of keys/, through the entries it does not
// hand over (listKeys), stops through ctx alone, that moment after Close
// begins (finding direct-check-sees-only-files-handed-over of the review
// of the fourth fix round, and the main Claude session's decision to narrow
// this claim rather than close that window, which the owner will confirm).
// The key-file pass stops before each read of a key file once ctx or the
// session has ended, the session read directly (keyPass.stop, Vault.ended),
// so Close waits for one read, also with a store whose reads go on whatever
// their context, which store.Store allows (the third choice beside the
// plan's 4.7, the owner's decision of 2026-12-13); before, it checked ctx
// only after a load failed, and such a store let it go on to its end.
// It reports whether it published a view (publishKeys).
func (v *Vault) refreshKeys(ctx context.Context, now time.Time) (bool, error) {
	stop := func() error { return v.ended(ctx) }
	rows, err := v.keys.reread(ctx, stop, v.s, v.o.Floor, now, v.o.Limits.FullListing, v.keyKeeper())
	if err != nil {
		return false, fmt.Errorf("engine: reading keys/: %w", err)
	}
	if err := v.noteKeyFiles(rows, now); err != nil {
		return false, err
	}
	if err := v.ended(ctx); err != nil {
		return false, err
	}
	res, err := v.runKeys(ctx, now, nil, nil, nil)
	if err != nil {
		return false, err
	}
	if err := v.saveKeys(res); err != nil {
		res.undo()
		return false, err
	}
	return v.publishKeys(res), nil
}

// saveKeys saves what a key-file pass of the session recorded
// (sessionState.saveKeys) under one hold of the bound of history queries
// (holdBound), keyfiles and anchors together (the main Claude session's
// decision J26 of 2026-12-15, finding keys-pass-saves-built-not-held of
// the check of the history-limit design: a holder of the current key can
// make these saves large, the plan's 5.5).
func (v *Vault) saveKeys(res *passResult) error {
	defer v.holdBound()()
	return v.ss.saveKeys(v.keys, res)
}

// refreshFolder lists log/ and packs/, classifies what it reads, and saves
// and merges what it admits in batches as it goes (listFolder; the plan's
// 3.2 steps 2 to 7 and 9), each batch in the order of design 5.3 step 9 and
// the plan's 3.5: the facts files, as each segment is admitted; the seen
// shards, then seen/tags (saveFresh); timers (saveTimers); and only then
// the merge's published steps of that batch, so that a failed save stops
// the refresh before it publishes a view that shows a segment of the batch
// (design 6.3), and a planner never acts on a view that state does not
// remember. Once the listing ends, it saves timers, merges the release set
// of the orphan clock, which every merge's step is given, and publishes
// what Status reports of the listing (saveListing; orphans.go); and then it
// merges the rows whose merge a refresh stopped before their step
// (Vault.stopped), which state holds already, reading each where the
// stopped merge read it. It reports whether it published a view; at Open
// (atOpen) it publishes none, Open publishing once at its end (the plan's
// 3.1 step 9). The folders of
// the kinds aside, which an entry stands in the place of (layoutStoodIn),
// are not listed (listFolder). As it ends, Status.Merged becomes what it
// left (Vault.merged): true when it listed log/ and keys/, nothing of log/
// waits (listSession.merged), no segment is held for a newer format under
// a current key (F-036; the count NeedsNewer.NewerFormat gives, the main
// Claude session's decision J62 of 2026-12-19), and the tree holds the
// records of every seen segment it should (seenSet.anyUnmerged); false
// when it failed.
func (v *Vault) refreshFolder(ctx context.Context, now time.Time, atOpen bool, aside map[store.Kind]bool) (published bool, err error) {
	defer func() {
		lf := v.lfacts.Load()
		v.merged.Store(err == nil && !aside[store.KindKey] && !aside[store.KindSegment] && v.list.merged() && !v.seen.anyUnmerged() && (lf == nil || lf.held == 0))
	}()
	published, err = v.listFolder(ctx, now, atOpen, aside)
	if err != nil {
		return published, err
	}
	released, err := v.saveListing(now, atOpen)
	published = published || released
	if err != nil {
		return published, err
	}
	pend := map[wire.ObjectID]*pendingSeg{}
	for id, rel := range v.stopped {
		if r := v.seen.row(id); r != nil && r.unmerged() {
			pend[id] = &pendingSeg{id: id, rel: rel, key: v.seen.keyID(r), size: r.size}
		}
	}
	clear(v.stopped)
	if len(pend) == 0 {
		return published, nil
	}
	merged, err := v.merge(ctx, pend, now, atOpen)
	return published || merged, err
}

// saveFresh saves in the seen set the rows of the segments of pend, a
// batch, admitted now (fresh), the rows of its gone segments that came back
// with their gone marks cleared (back; the main Claude session's decision
// J2 of 2026-12-15), and the listing's updates ups of rows it holds
// (rowUpdate), in their seen/xx files and then, for fresh rows and those
// that came back, seen/tags with fold, which holds what those segments give
// it, the fresh ones' facts files having been written as each was
// admitted (saveSeen; M2R-9; design 6.3 and 5.3 step 9). A failed save
// stops the refresh before it publishes a view that shows them. While S4-7
// holds, no durable file is saved, and the updates go to the rows in
// memory only, which the session reads. A save that finds a durable state
// file damaged or newer starts S4-7: nothing new is merged, the segments
// admitted now and those that came back leave pend, the rows of the second
// staying gone, and the view turns report-only, published again but at
// Open (noteStateBad), which it reports. Segments S4-7 keeps out so leave
// Status.Merged false until S4-7 ends (listSession.keptOut; the main
// Claude session's decision J62 of 2026-12-19).
func (v *Vault) saveFresh(pend map[wire.ObjectID]*pendingSeg, ups map[wire.ObjectID]rowUpdate, fold *tagFold, atOpen bool) (published bool, err error) {
	var fresh, back []*pendingSeg
	for _, p := range pend {
		switch {
		case p.fresh:
			fresh = append(fresh, p)
		case p.back:
			back = append(back, p)
		}
	}
	if len(fresh) == 0 && len(back) == 0 && len(ups) == 0 {
		return false, nil
	}
	if v.ss.durableBad && len(fresh) == 0 && len(back) == 0 {
		v.updateRows(ups)
		return false, nil
	}
	byID := func(a, b *pendingSeg) int { return bytes.Compare(a.id[:], b.id[:]) }
	slices.SortFunc(fresh, byID)
	slices.SortFunc(back, byID)
	stopped, err := v.saveSeen(fresh, back, ups, fold)
	if err != nil {
		for _, p := range back {
			delete(pend, p.id)
		}
		return false, err
	}
	if !stopped {
		return false, nil
	}
	for _, p := range append(fresh, back...) {
		delete(pend, p.id)
	}
	if len(fresh)+len(back) > 0 {
		v.list.keptOut = true
	}
	return v.noteStateBad(atOpen), nil
}

// stepRecords is the most records a published step of a merge holds, but
// for a step of one segment that holds more (layout L-12 and LR-2).
const stepRecords = 16

// overlayHold is the most of the tree's overlay that a merge lets it reach
// while spills to the history file fail: the layout's 4 MiB (its 2.2), four
// times tree.OverlayCap, at which the engine spills (the main Claude
// session's decision G25 of 2026-12-15, findings
// g4-failed-spill-overlay-unbounded and overlay-unbounded-while-spills-fail
// of the reviews of sub-step 9's round 2). Past it, a merge holds the rest
// of its segments as stopped until a spill succeeds or the rebuild comes
// (Vault.merge).
const overlayHold = 4 << 20

// errOverlayHeld ends a merge whose overlay reached overlayHold while
// spills fail; merge gives no error for it (decision G25).
var errOverlayHeld = errors.New("engine: the tree's overlay is held at its bound while spills fail")

// merge merges the segments of pend, whose rows saveFresh saved in the seen
// set, in steps (the slice 4 plan's 3.3; layout L-12 and LR-2). pend holds a
// batch of the listing: the segments it admitted since its last batch, and
// the rows of the seen set whose records the tree does not hold whose
// segment it found, under any name, delivered and opened (lister.classify);
// or, once the listing ends, the rows whose merge a refresh stopped before
// their step (Vault.stopped; refreshFolder). It reads no other row: one
// that a rebuild or a merge could not read or open waits for the listing to
// find it delivered, as design 5.4's back-off has it read again, after 1,
// 2, 4 and so on minutes, once its size or time changes, or once the keys
// held change (LR-10; the plan's 3.4; the main Claude session's decision on
// finding unmerged-seen-rows-reread-every-refresh, which the owner will
// confirm).
//
//  1. The segments of the batch are merged in ascending order of object id,
//     those whose records the listing did not keep being read again by the
//     names they were read under. A step is the next segments of the batch
//     up to stepRecords records, and always at least one whole segment, so
//     a published step ends only at a segment boundary and every view holds
//     each segment's records all or none (LR-2; F-116): a segment of more
//     records, as an import, is a step of its own (LR-2's residual). Each
//     step is given the whole release state the tree holds, so the orphan
//     roots it releases stay released (tree.Input; orphans.go); and, before
//     it is published, its release state is settled at now, the listing's
//     time, so that no view shows released a new root that the orphan
//     clock holds back (Vault.settled; the main Claude session's decision
//     G1 of 2026-12-15). A
//     segment that cannot be read or opened now stays in the seen set,
//     unmerged, and its shard folder of log/ is listed at the next refresh
//     (listSession.recheck), so that the listing classes its file again
//     (LR-10).
//  2. Each step is published, as a view of its own, but at Open, which
//     publishes once at its end. When a step brings the tree's overlay to
//     tree.OverlayCap, the tree spills it to the history file and the
//     spilled tree is published too (layout 2.2, LR-4). At Open during a
//     first sync, whose seen set was empty as the listing began, or at an
//     Open whose step 7 took no cache and kept its Builder open (decision
//     J82 of 2026-12-27), the
//     segments go to the first sync's Builder instead, and no step is
//     merged (buildFirst; the main Claude session's decision J80 of
//     2026-12-26).
//  3. Between steps, the merge stops once the refresh's context or the
//     session has ended (Close): the segments of the batch not merged stay
//     in the seen set, marked stopped, and the next refresh merges them, or
//     the next Open, by its rebuild, which reads a row's segment at its
//     correct name only, or, for a segment whose file sits only under
//     another name, by its listing, which is full (LR-2; the slice 4 plan's
//     question Q29, (b)); the listing, which checks the same between two
//     files, stops too.
//
// Each step holds the bound of history queries (Vault.bound) while it
// merges, settles, publishes and spills (flush), so that no derived set of
// a query stands beside the merge's, and not while the merge reads the
// step's segments again from the vault folder, which can be slow, so that
// a query waits for the step's tree.Merge and spill, not for those reads
// (the main Claude session's decision J26 of 2026-12-15, finding
// hold-spans-folder-reads of the check of the history-limit design). A
// History in progress whose set a step's hold dropped derives it again at
// its next batch, so during a large arrival it can derive its set again
// once for each step, about 45 to 60 ms each on the plan's largest chain
// [recorded], which one hold for the whole batch, the prototype's, did
// not cost; a step waits for the derivation or batch running, and those
// queued before it, as it takes the hold.
//
// An error of the tree that is not a failure of the history file
// (tree.ErrEntry, which a decoded record cannot give) stops the merge; what
// it published stays published, and its segments not merged stay unmerged,
// marked stopped. A failure of the history file (tree.ErrStore; M2R-55) is
// recorded as Status.LastStateWriteFailure, and merge gives no error for
// it, so a listing goes on, and it holds back only the segments it must
// (the main Claude session's decision G4 of 2026-12-15, finding
// arrivals-held-behind-failing-step): a step whose merge, or the settling
// of its release state, fails to read the history file is merged again one
// segment at a time on the tree as it stood, each segment that merges a
// published step of its own, and only a segment whose merge still fails
// stays unmerged, marked stopped, so that the next refresh tries it again
// once its listing ends (refreshFolder); then the merge goes on with the
// rest of the batch. The merge is order-independent (design 3.5), so the
// segments it merges give the tree the batch's other segments would give
// it. A spill that fails to write the history file leaves the steps merged
// and published, the overlay past tree.OverlayCap, and the merge goes on
// without spilling again [judgement: the next merge, or the rebuild, tries
// again; each try encodes the whole overlay], until the overlay reaches
// overlayHold, the layout's 4 MiB: the rest of the merge's segments are
// then held, marked stopped, as a failing step's were before decision G4,
// and each later merge first tries one spill of an overlay past the cap,
// holding all its segments while it fails and the overlay is past that
// bound, so the overlay grows by one step past it at most, until a spill
// succeeds or the rebuild comes (decision G25). The failure asks for a
// rebuild of the tree at the next refresh, also when Open met it (layout
// L-5; rebuildDue; the plan's 3.3 and 3.4, "When"; decision G7). It
// reports whether it published a view.
func (v *Vault) merge(ctx context.Context, pend map[wire.ObjectID]*pendingSeg, now time.Time, atOpen bool) (published bool, err error) {
	return v.mergeUntil(ctx, pend, now, atOpen, v.ended, nil)
}

// mergeUntil is merge, with ended in place of Vault.ended for its checks
// between two segments and two steps, so that a commit's merge of its own
// segment, once that segment's PutNew has succeeded, runs to its end
// whatever the caller's context or Close say (the slice 5 plan's S5-22 and
// its 3.1 step 11.6): Commit gives an ended that never ends the merge, and
// the records of its segment, so nothing is read on ctx. When lost is not
// nil, the first failure of the history file that the merge records and
// goes on past, a merge step's or a spill's, is kept there too, so that
// Commit can return the failure that left its segment unmerged (S5-22).
func (v *Vault) mergeUntil(ctx context.Context, pend map[wire.ObjectID]*pendingSeg, now time.Time, atOpen bool, ended func(context.Context) error, lost *error) (published bool, err error) {
	if len(pend) == 0 {
		return false, nil
	}
	if atOpen && v.first != nil {
		// A first sync's segments go to its Builder, which publishes
		// nothing (firstsync.go; the main Claude session's decision J80 of
		// 2026-12-26).
		return false, v.buildFirst(ctx, pend)
	}
	all := slices.SortedFunc(maps.Values(pend), func(a, b *pendingSeg) int { return bytes.Compare(a.id[:], b.id[:]) })
	unread := map[wire.ObjectID]bool{}
	// An error ends the merge, a failure of the history file never doing so
	// (flush): the segments not merged stay unmerged, marked stopped. The
	// overlay's bound while spills fail ends it so too, with no error
	// (errOverlayHeld; decision G25).
	defer func() {
		if err == nil {
			return
		}
		for _, p := range all {
			if r := v.seen.row(p.id); r != nil && r.unmerged() && !unread[p.id] {
				v.stopped[p.id] = p.rel
			}
		}
		if errors.Is(err, errOverlayHeld) {
			err = nil
		}
	}()

	cur := v.tree
	var step []tree.Entry
	var segs []*pendingSeg
	// ends holds where the records of each segment of segs end in step.
	var ends []int
	spillFailed := false
	// apply merges recs, the records of the segments of in, into cur as one
	// step, and publishes it but at Open.
	apply := func(in []*pendingSeg, recs []tree.Entry) error {
		if len(recs) > 0 {
			next, _, err := tree.Merge(cur, v.list.release.input(recs))
			if err != nil {
				return historyFailure(fmt.Errorf("engine: merging segments: %w", err), true)
			}
			if !atOpen {
				if next, err = v.settled(next, now); err != nil {
					return err
				}
			}
			cur = next
		}
		for _, p := range in {
			if r := v.seen.row(p.id); r != nil {
				r.flags &^= rowUnmerged | rowHidden
			}
		}
		v.cache.merged += len(in)
		v.tree = cur
		if len(recs) > 0 && !atOpen {
			v.publishView(cur)
			published = true
		}
		return nil
	}
	// keep keeps err, a failure of the history file that the merge records
	// and goes on past, in lost when the caller asks for it, the first only.
	keep := func(err error) {
		if lost != nil && *lost == nil {
			*lost = err
		}
	}
	// fail records a failure of the history file that the merge of p meets
	// alone: p stays unmerged, marked stopped.
	fail := func(p *pendingSeg, err error) {
		v.noteFailure(err)
		keep(err)
		v.stopped[p.id] = p.rel
	}
	// spill spills cur's overlay once it has reached tree.OverlayCap, and
	// publishes the spilled tree but at Open; a spill that fails to write
	// the history file is recorded, and the merge tries no other
	// (spillFailed).
	spill := func() error {
		if cur.OverlayBytes() < tree.OverlayCap || spillFailed {
			return nil
		}
		sp, err := cur.Spill()
		if err != nil {
			err = historyFailure(fmt.Errorf("engine: spilling the tree to the history file: %w", err), false)
			if !errors.Is(err, tree.ErrStore) {
				return err
			}
			v.noteFailure(err)
			keep(err)
			spillFailed = true
			return nil
		}
		cur = sp
		v.tree = cur
		v.cache.spilled = true
		if !atOpen {
			v.publishView(cur)
			published = true
		}
		return nil
	}
	flush := func() error {
		if len(segs) == 0 {
			return nil
		}
		defer v.holdBound()()
		// An overlay past tree.OverlayCap that an earlier merge left, its
		// spill having failed, is spilled first; while spills fail, the
		// overlay grows no further once it reaches overlayHold, the rest of
		// the merge held as stopped (decision G25).
		if err := spill(); err != nil {
			return err
		}
		if spillFailed && cur.OverlayBytes() >= overlayHold {
			return errOverlayHeld
		}
		err := apply(segs, step)
		switch {
		case errors.Is(err, tree.ErrStore) && len(segs) == 1:
			fail(segs[0], err)
		case errors.Is(err, tree.ErrStore):
			v.noteFailure(err)
			keep(err)
			start := 0
			for i, p := range segs {
				if i > 0 {
					if err := ended(ctx); err != nil {
						return err
					}
				}
				recs := step[start:ends[i]]
				start = ends[i]
				switch err := apply(segs[i:i+1], recs); {
				case errors.Is(err, tree.ErrStore):
					fail(p, err)
				case err != nil:
					return err
				}
			}
		case err != nil:
			return err
		}
		step, segs, ends = nil, nil, nil
		return spill()
	}
	for _, p := range all {
		if err := ended(ctx); err != nil {
			return published, err
		}
		ents := p.ents
		p.ents = nil
		if ents == nil {
			e, ok, err := v.loadEntries(ctx, p)
			if err != nil {
				return published, err
			}
			if !ok {
				unread[p.id] = true
				v.list.recheck[shardOf(p.rel)] = true
				continue
			}
			ents = e
		}
		if len(segs) > 0 && len(step)+len(ents) > stepRecords {
			if err := flush(); err != nil {
				return published, err
			}
			if err := ended(ctx); err != nil {
				return published, err
			}
		}
		step = append(step, ents...)
		segs = append(segs, p)
		ends = append(ends, len(step))
	}
	return published, flush()
}

// historyFailure returns err, an error of a merge or a spill, as a failed
// access to this device's state when the tree could not read or write the
// history file (tree.ErrStore), a read when read is set (failed); any other
// error is returned as it is.
func historyFailure(err error, read bool) error {
	if errors.Is(err, tree.ErrStore) {
		return failed(err, read)
	}
	return err
}

// ended returns the error that ends a merge between two steps, or a listing
// between two files: the end of ctx, or of the session, which Close ends
// before it takes the gate.
func (v *Vault) ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return v.life.Err()
}

// living returns a context that ends with ctx or with the session, which
// Close ends before it takes the gate (life), whichever ends first, and the
// function that releases it. A refresh runs on it, so that each of its store
// calls that checks its context, as store.Folder's do, the layout check, the
// reading of keys/, the shard times and the listings of shard folders
// included, stops once it ends, a moment after Close begins, and each check
// between two files that the store hands over or two steps, which reads the
// session directly (Vault.ended), stops the refresh once Close begins, so
// that Close waits for one such file or one step, not for a whole step
// (findings close-waits-for-listing of the review of slice 4's part B1 and
// close-waits-for-keys-step of its second fix round). Until it ends, Close
// also waits while the store's own listings read the entries they do not
// hand over, and while the store lists a shard folder of packs/, where the
// listing reads no file and makes no check between files (lister.pack);
// a store whose calls go on whatever their context, which store.Store
// allows, lets such a listing of packs/ go on to the end of its folder
// (finding narrowing-left-in-living-and-segment-docs of the review of the
// fifth fix round of the review of slice 4's part B1). A refresh's
// key-file pass, and an Unlock's, which runs on its caller's context,
// check the session directly before each read of a key file (keyPass.stop),
// so Close waits for one such read (the third choice beside the plan's
// 4.7, the owner's decision of 2026-12-13). An Unlock runs its layout
// check, its reading of keys/ and its tries on it (finding
// close-waits-for-unlock of the third fix round). It ends with the session
// only once context.AfterFunc has run cancel, a moment after Close begins,
// so a check that must see the session's end at once reads life too
// (Vault.ended, opener.stopped, the reading of keys/ through
// keySession.read's stop, and the key-file pass's stop; finding
// keys-reading-sees-close-late of the third fix round). Under the test seam
// Options.lateLiving it does not end with the session at all, only with ctx
// or once released, so that a test sees those checks alone stop a call.
func (v *Vault) living(ctx context.Context) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancel(ctx)
	if v.o.lateLiving {
		return c, cancel
	}
	stop := context.AfterFunc(v.life, cancel)
	return c, func() {
		stop()
		cancel()
	}
}

// noteStateBad makes what a save that found a durable state file damaged
// or newer started (S4-7) the session's at once: the view turns
// report-only, published again but at Open, and Status lists the stop
// (design 6.1, "Versions"). It reports whether it published a view.
func (v *Vault) noteStateBad(atOpen bool) bool {
	if f := v.facts.Load(); f != nil {
		nf := *f
		nf.stateDamaged, nf.stateNewer = len(v.ss.damaged) > 0, len(v.ss.newer) > 0
		v.facts.Store(&nf)
	}
	if atOpen {
		return false
	}
	return v.republish()
}
