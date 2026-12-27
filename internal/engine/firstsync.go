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

// firstBuild is what Open keeps of a first sync while its listing of log/
// runs: the Builder, made as the first segment is given to it, how many
// segments it took, and whether an Add failed to write the history file,
// after which it is let go and takes no segment.
type firstBuild struct {
	b      *tree.Builder
	added  int
	failed bool
}

// startFirst makes Open's listing a first sync's (Vault.first) when the
// seen set is empty as it begins, after step 7's tree (treeAtOpen), and the
// tree holds no segment: none that the loaded cache's key lists and the seen
// set lacks while S4-7 holds (cacheState.only), which a Builder would lose.
// The tree the listing starts from is then the rebuild's of no segment, or
// the cache's of none, with the release state the clock gave (startOrphans).
func (v *Vault) startFirst() {
	if v.seen.empty() && len(v.cache.only) == 0 {
		v.first = &firstBuild{}
	}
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
// listing goes on, as merge gives none (decision G4). The end of ctx or of
// the session, between two segments, is an error, as is any other error of
// the Builder. The bound of history queries (Vault.bound) is held
// throughout, the reads of segments the listing kept no records of
// included, as a rebuild holds it (Vault.rebuild): the Builder's memory
// grows with each segment it takes, and no view is published yet.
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
			err = historyFailure(fmt.Errorf("engine: building the first sync's tree: %w", err), false)
			if !errors.Is(err, tree.ErrStore) {
				return err
			}
			v.noteFailure(err)
			fb.b, fb.failed = nil, true
			v.unmergeFirst()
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
// seen set unmerged, the tree the one the listing started from; any other
// error does so too and is returned. The bound of history queries is held
// while it finishes, as a rebuild's Finish is.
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
		err = historyFailure(fmt.Errorf("engine: finishing the first sync's tree: %w", err), false)
		if !errors.Is(err, tree.ErrStore) {
			return err
		}
		v.noteFailure(err)
		return nil
	}
	v.tree = v.bound.Bind(t)
	v.cache.merged += fb.added
	return nil
}

// dropFirst lets go of a first sync whose listing of log/ did not end, or
// that a listing which listed no log/ left (listFolder): what its Builder
// took is in no tree, so every row of the seen set is left unmerged.
func (v *Vault) dropFirst() {
	fb := v.first
	if fb == nil {
		return
	}
	v.first = nil
	if fb.added > 0 && !fb.failed {
		v.unmergeFirst()
	}
}

// unmergeFirst marks every row of the seen set unmerged, as it was before a
// first sync's Builder took it: each row of the set is then one that the
// first sync's listing admitted, given to the Builder or not read, since the
// set was empty as the listing began, so none is a row that a tree holds.
// No row is gone at a first sync; one would be left as it is.
func (v *Vault) unmergeFirst() {
	v.seen.each(func(r *seenRow) {
		if r.flags&rowGone == 0 {
			r.flags |= rowUnmerged
		}
	})
}
