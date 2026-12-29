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

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// A first sync's tree, built in one pass (the main Claude session's decision
// J80 of 2026-12-26; layout section 5: "the fresh merge at the year scale is
// a Builder"; its decision J74 of 2026-12-19 recorded the first Open's
// merges as its first-Open item). When Open's listing begins over an empty
// seen set, the segments it admits go to a tree.Builder rather than to the
// tree one merge at a time (Vault.merge): merged so, a year's segments arrive
// in the random order of their object ids, so each file's versions arrive
// out of order, and the incremental merge, which frees the head and chunk
// rows of a node it derives again and reuses them but never gives their
// pages back, and keeps the files deleted since, left a year's tree about
// 24 MiB of live heap larger than a compact one, peaked at about 147 MiB,
// and took about two hours at 1.2 million versions, where the Builder's
// tree is compact and the first sync took minutes [the round of 2026-12-26's
// trial B at 1.2 million versions, measured; the analysis's causes A1 to
// A4].
//
// Each batch of the listing is saved as before, its facts files, its rows in
// the seen set, seen/tags, then timers (design 5.3 step 9; the plan's 3.5),
// and only then given to the Builder (buildFirst), whose rows count as
// merged from then on, so that the listing reads no copy of their segments
// again, as it reads none of a merged row's; the tree stays the one the
// listing started from, which holds no segment, until the listing of log/
// ends, when the Builder is finished with the release state every merge's
// step is given (listSession.release), before the sentinel's verdict, the
// presence checks of packs/ and the orphan clock read the tree
// (finishFirst; listFolder). Open publishes no view before its end, so no
// view shows the empty tree meanwhile.
//
// A failure of the history file that an Add or Finish meets is recorded as
// Status.LastStateWriteFailure, as Open's merges record one (decision G7):
// the Builder is let go, the tree stays the one the listing started from,
// every row of the seen set is left unmerged, and the rest of the listing's
// segments go to no merge, so the session's first refresh rebuilds the tree
// from the seen set (rebuildDue, rebuildInSession), with no wait, since the
// tree holds no row (heldMissing), and no cache is written meanwhile
// (cacheDue). Any other error of the Builder, which no decoded record can
// give, stops the listing, and with it Open, as the merge's does. An end of
// the context, between two segments, stops the listing too, Open then
// failing and saving nothing more; and a listing of log/ that stops so, or
// with any error, leaves every row unmerged (dropFirst). What a first sync
// saved before such a stop, or before a crash, holds nothing that says a row
// is merged: the seen set's files record no merge, the cache, the one file
// that does (heldSegments), is written only at a refresh's end or at Close,
// and the next Open rebuilds the tree from the seen set, or catches up an
// older cache, and removes the generation of the history file the Builder
// wrote (removeOldHistory).

// The same one pass at an Open that rebuilds (the main Claude session's
// decision J82 of 2026-12-27, finding cut-first-sync-resumes-one-at-a-time
// of the review of J80's build): when step 7 can use no cache, its rebuild's
// Builder is kept open through Open's listing rather than finished before it
// (buildAtOpen), so a first sync cut short after its first batch was saved,
// and an Open whose cache was refused or lost, build their tree in one pass
// too, the segments of the seen set first and then those the listing
// admits. Not while timers holds a spell of roots past the share over a seen
// set that holds a row: the orphan clock's first run then reads the record
// of the roots of the tree the listing starts from (decisions G2 and G20, as
// J80 changes G20), which only a finished rebuild gives, so step 7 rebuilds
// as before and the listing merges one batch at a time. A seen set that held
// a row as step 7 began is a device that held a tree, or whose first sync
// was cut: a failure of the history file that its Builder meets, at step 7,
// in the listing or at Finish, fails Open, as a failed rebuild at step 7
// does, with step 7's own error, or after step 7 wrapped in errBuildAtOpen,
// rather than publish a view that holds none of the vault or a part of it;
// the next Open builds again. The tree the listing starts from holds no
// segment, as a first sync's, and the orphan clock does not read it after a
// first sync's build failed (Vault.unbuilt).

// firstBuild is what Open keeps of a tree it builds in one pass while its
// listing of log/ runs: the Builder, made as the first segment is given to
// it, at step 7 or in the listing; how many segments the listing gave it;
// whether the seen set held a row as step 7 began (held); and whether an
// Add failed to write the history file, after which it is let go and takes
// no segment.
type firstBuild struct {
	b      *tree.Builder
	added  int
	held   bool
	failed bool
}

// errBuildAtOpen: the tree Open builds in one pass over a seen set that held
// a row met a failure of the history file, so Open fails, as a rebuild at
// step 7 that meets one does (buildFirst, finishFirst; the main Claude
// session's decision J82 of 2026-12-27).
var errBuildAtOpen = errors.New("engine: the tree of the seen set could not be built at Open")

// startFirst makes Open's listing a first sync's (Vault.first) when step 7
// took the cache (treeAtOpen) and the seen set is empty as the listing
// begins, and the tree holds no segment: none that the loaded cache's key
// lists and the seen set lacks while S4-7 holds (cacheState.only), which a
// Builder would lose. The tree the listing starts from is then the cache's
// of none, with the release state the clock gave (startOrphans). A step 7
// that took no cache made its Builder already (buildAtOpen), or rebuilt
// under a spell.
func (v *Vault) startFirst() {
	if v.first == nil && v.seen.empty() && len(v.cache.only) == 0 {
		v.first = &firstBuild{}
	}
}

// buildAtOpen is Open's step 7 when no cache can be used (treeAtOpen; the
// main Claude session's decision J82 of 2026-12-27): the rebuild's Builder,
// over the session's history store, is given the records of every row of
// the seen set, each segment read again at its correct name and opened under
// its row's key, as the rebuild reads it (Vault.rebuild), a row it cannot
// read now staying unmerged for Open's listing, which is full, to find under
// any name (LR-10), and gone rows not merged (M2R-8); and it is kept open,
// as the first sync's (Vault.first), for that listing's batches (buildFirst)
// and finished once log/ is listed (finishFirst), with the release state
// every merge's step is given, the one the last whole full listing gave
// (startOrphans; decision G1). The tree the listing starts from is the
// rebuild's of no segment, as a first sync's, which the orphan clock takes
// as the one it last read (startFrom: outside a spell it keeps nothing of
// it), and the rebuild forces the next write of the cache and makes the next
// listing full, as a rebuild does (LR-10; decision G5). A failure of the
// history file that an Add meets here is returned, as the rebuild's is, so
// Open fails; so does the end of ctx. The bound of history queries is held
// throughout, as for the rebuild.
func (v *Vault) buildAtOpen(ctx context.Context) error {
	defer v.holdBound()()
	v.list.forgetTree()
	fb := &firstBuild{held: !v.seen.empty()}
	var err error
	v.seen.each(func(r *seenRow) {
		if err != nil {
			return
		}
		// The tree holds no row's records until the Builder has them, and
		// never a gone row's (heldSegments).
		r.flags |= rowUnmerged
		if r.flags&rowGone != 0 {
			return
		}
		if err = ctx.Err(); err != nil {
			return
		}
		p := &pendingSeg{id: r.id, rel: format.SegmentPath(r.id), key: v.seen.keyID(r), size: r.size}
		ents, ok, lerr := v.loadEntries(ctx, p)
		switch {
		case lerr != nil:
			err = lerr
			return
		case !ok:
			return
		}
		if fb.b == nil {
			fb.b = tree.NewBuilder(v.hist)
		}
		if aerr := fb.b.Add(ents); aerr != nil {
			err = historyFailure(fmt.Errorf("engine: rebuilding the tree: %w", aerr), false)
			return
		}
		r.flags &^= rowUnmerged
	})
	if err != nil {
		return err
	}
	t, err := v.list.release.finish(tree.NewBuilder(v.hist))
	if err != nil {
		return historyFailure(fmt.Errorf("engine: rebuilding the tree: %w", err), false)
	}
	v.tree = v.bound.Bind(t)
	v.list.startFrom(v.tree)
	v.cache.forced, v.cache.keyed, v.cache.only = true, v.inputs(), nil
	v.list.fullNext = true
	v.first = fb
	return nil
}

// buildFirst gives the segments of pend, a batch of Open's listing during a
// first sync whose rows the listing saved, to the first sync's Builder, in
// ascending order of object id, as merge would merge them, and marks the
// row of each segment it took merged; a segment that cannot be read or
// opened now stays unmerged, its shard folder listed again at the next
// refresh, as merge leaves it (LR-10). A failure of the history file that an
// Add meets is recorded, the Builder let go, and every row of the seen set
// left unmerged (unmergeFirst), and the batch's other segments, and those of
// the batches after it, go to no merge; it gives no error for it, so the
// listing goes on, as merge gives none (decision G4); but when the seen set
// held a row as step 7 began (firstBuild.held), the failure is returned,
// wrapped in errBuildAtOpen, and Open fails (the main Claude session's
// decision J82 of 2026-12-27). The end of ctx or of the session, between
// two segments, is an error, as is any other error of the Builder. The
// bound of history queries (Vault.bound) is held throughout, the reads of
// segments the listing kept no records of included, as a rebuild holds it
// (Vault.rebuild): the Builder's memory grows with each segment it takes,
// and no view is published yet.
func (v *Vault) buildFirst(ctx context.Context, pend map[wire.ObjectID]*pendingSeg) error {
	fb := v.first
	all := slices.SortedFunc(maps.Values(pend), func(a, b *pendingSeg) int { return bytes.Compare(a.id[:], b.id[:]) })
	defer v.holdBound()()
	for _, p := range all {
		if err := v.ended(ctx); err != nil {
			return err
		}
		ents := p.ents
		p.ents = nil
		if fb.failed {
			continue
		}
		if ents == nil {
			e, ok, err := v.loadEntries(ctx, p)
			if err != nil {
				return err
			}
			if !ok {
				v.list.recheck[shardOf(p.rel)] = true
				continue
			}
			ents = e
		}
		if fb.b == nil {
			fb.b = tree.NewBuilder(v.hist)
		}
		if err := fb.b.Add(ents); err != nil {
			err = historyFailure(fmt.Errorf("engine: building the tree in one pass: %w", err), false)
			if !errors.Is(err, tree.ErrStore) {
				return err
			}
			fb.b, fb.failed = nil, true
			v.unmergeFirst()
			if fb.held {
				// A seen set that held a row: Open fails (decision J82).
				return fmt.Errorf("%w: %w", errBuildAtOpen, err)
			}
			v.noteFailure(err)
			// The first refresh rebuilds, which clears unbuilt, only while
			// the history file is marked failed (Vault.unbuilt).
			v.unbuilt = true
			v.hist.failed.Store(true)
			continue
		}
		if r := v.seen.row(p.id); r != nil {
			r.flags &^= rowUnmerged | rowHidden
		}
		fb.added++
	}
	return nil
}

// finishFirst ends a first sync once its listing of log/ ended (listFolder):
// the Builder, when it took a segment and no Add failed, is finished with
// the session's release state, the one every merge's step is given
// (listSession.release, which startOrphans set and nothing changes before
// the listing ends), and its tree, bound to the bound of history queries,
// becomes the session's; the segments it took count toward the write
// policy of the cache as merged (cacheState.merged). A failure of the
// history file that Finish meets is recorded and leaves every row of the
// seen set unmerged, the tree the one the listing started from, or, when
// the seen set held a row as step 7 began, is returned wrapped in
// errBuildAtOpen, so that Open fails (decision J82); any other error
// leaves every row unmerged too and is returned. The bound of history
// queries is held while it finishes, as a rebuild's Finish is.
func (v *Vault) finishFirst() error {
	fb := v.first
	if fb == nil {
		return nil
	}
	v.first = nil
	if fb.b == nil || fb.failed {
		return nil
	}
	defer v.holdBound()()
	t, err := v.list.release.finish(fb.b)
	if err != nil {
		v.unmergeFirst()
		err = historyFailure(fmt.Errorf("engine: finishing the tree built in one pass: %w", err), false)
		if !errors.Is(err, tree.ErrStore) {
			return err
		}
		if fb.held {
			// A seen set that held a row: Open fails (decision J82).
			return fmt.Errorf("%w: %w", errBuildAtOpen, err)
		}
		v.noteFailure(err)
		v.unbuilt = true
		v.hist.failed.Store(true)
		return nil
	}
	v.tree = v.bound.Bind(t)
	// The segments the listing gave it count toward the write policy as
	// merged, as a merge counts them; those of step 7 are a rebuild's, which
	// forced the next write (buildAtOpen).
	v.cache.merged += fb.added
	return nil
}

// dropFirst lets go of a first sync whose listing of log/ did not end, or
// that a listing which listed no log/ left (listFolder): what its Builder
// took, at step 7 or in the listing, is in no tree, so every row of the seen
// set is left unmerged.
func (v *Vault) dropFirst() {
	fb := v.first
	if fb == nil {
		return
	}
	v.first = nil
	if fb.b != nil && !fb.failed {
		v.unmergeFirst()
	}
}

// unmergeFirst marks every row of the seen set unmerged, as it was before
// the Builder took it: no tree holds a row of the set while Vault.first is
// set, since the tree the listing starts from holds no segment, the
// rebuild's of none (buildAtOpen) or the cache's of none with no segment
// kept under S4-7 (startFirst), so each row is one the Builder took, at step
// 7 or in the listing, or one not read (the main Claude session's decision
// J82 of 2026-12-27 widens J80's reason, an empty seen set as the listing
// began, to this). A gone row is left as it is: step 7 marked it unmerged,
// and no Builder takes it while it is gone.
func (v *Vault) unmergeFirst() {
	v.seen.each(func(r *seenRow) {
		if r.flags&rowGone == 0 {
			r.flags |= rowUnmerged
		}
	})
}
