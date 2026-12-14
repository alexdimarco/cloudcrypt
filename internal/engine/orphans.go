// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// The orphan clock (design 5.3.1; the slice 4 plan's 3.2 step 8, built in
// its sub-step 8, part 8 of its revised design, under the main Claude
// session's decision E6 of 2026-12-14, its decision D8). The tree reports
// each orphan root (tree.Snapshot.Orphans; F-207): a node, or a conflict
// copy of one, whose parent id names a node with no version or one whose
// kind is not known yet, which waits for data, with everything under it,
// until the device releases it. The engine keeps the time it first saw each
// root, named by its node and the parent id that holds it back (tree.Root),
// in timers.OrphanRoots, within S4-10's share of the kind, across
// restarts, and the time of the last whole full listing in
// timers.LastFullListing. A root is released:
//   - once Limits.OrphanHold (1 hour) has passed since its first sight and
//     a whole full listing ran after that: a full listing, during which no
//     entry stood in the place of keys/, log/ or packs/ (Refresh's step 0),
//     that listed every shard folder of log/ and packs/ whole, none of them
//     left not ready and none past the budget of folders that it could not
//     list; or else
//   - once Limits.Grace (24 hours) has passed since its first sight, by the
//     next full listing that tried every shard folder of log/ and packs/,
//     during which no entry stood in for any of the three folders, some
//     shard folders not ready or past the budget and not listed. A folder
//     not ready that a full listing passes because its next try has not come
//     counts as tried: it was tried less than Limits.FullListing before
//     (listNow) [judgement]. Status counts the roots released so while no
//     whole full listing has run since their hour
//     (Status.OrphansReleasedUnread): their parent may be in a folder not
//     read.
//
// So no shard folder that cannot be read, and no writer without a key who
// keeps one so, holds a release back past a day, and a listing during which
// keys/, log/ or packs/ is stood in for never counts (the slice 4 plan's
// 3.2 step 0). A released root shows under Recovered, and a late parent
// brings it home with no record (F-210): the tree reports the root no more,
// and its time goes. A root stays released while it is an orphan root, as
// Orphans lists released roots too. The release set is a whole set, given
// to every tree.Input and to the rebuild's tree.Builder.Finish (design 3.2),
// so every view a refresh publishes keeps the roots released; the clock
// runs once each listing ends, and its release is merged, and published,
// only once timers holds what it rests on (design 6.3), so a restart keeps
// it: at Open the rebuild takes the roots that the last whole full listing
// released, and Open's own listing, which is full and tries every shard
// folder, the others.
//
// A root that the share has no room for keeps no time and waits; Status
// counts it in Overflow.Timers, and it takes a time once room frees and the
// clock finds it again, as for the other kinds of timers (timers.go).

// orphanDue reports whether the orphan root first seen at first is due for
// release, and whether a whole full listing released it (whole), with hold
// Limits.OrphanHold and grace Limits.Grace: a whole full listing ran at
// least hold after first, or a full listing that tried every shard folder
// at least grace after it, or hold when hold is the longer.
func (ls *listSession) orphanDue(first int64, hold, grace time.Duration) (due, whole bool) {
	whole = ls.lastWhole >= first+int64(hold)
	return whole || ls.lastTried >= first+int64(max(grace, hold)), whole
}

// startOrphans sets, at Open, before the rebuild, the release set that the
// rebuild and the merges of Open's listing are given: the roots of
// timers.OrphanRoots, as newListSession loaded them, that the last whole
// full listing released (timers.LastFullListing), a time ahead of now being
// set to now first, as after the clock went back (design 6.4). The roots
// that a full listing released because it tried every folder are released
// again once Open's listing ends: it is full and tries every shard folder,
// none being not ready yet in the session.
func (ls *listSession) startOrphans(now time.Time, lim Limits) {
	ls.lastWhole = min(ls.lastWhole, max(now.UnixNano(), 1))
	ls.release = map[tree.Root]bool{}
	for rt, first := range ls.orphans {
		if due, _ := ls.orphanDue(first, lim.OrphanHold, lim.Grace); due {
			ls.release[rt] = true
		}
	}
}

// countListing notes, once a listing of log/ and packs/ ended, what it was
// for the orphan clock: a full listing during which no folder was stood in
// for (counted) tried every shard folder, and it is whole when no shard
// folder kept is left not ready (listSession.unlisted) and it listed every
// folder past the budget of folders (farUnread).
func (l *lister) countListing(counted bool) {
	if !counted {
		return
	}
	ls := l.ls
	at := max(l.now.UnixNano(), 1)
	ls.lastTried = at
	if len(ls.unlisted) == 0 && !l.farUnread {
		ls.lastWhole = at
	}
}

// tickOrphans runs the orphan clock once a listing of log/ and packs/
// ended (listFolder), on the tree it merged into, when that tree is not the
// one the clock last read or the listing counted (countListing): each
// orphan root the tree reports keeps the time it was first seen, a time
// ahead of now being set to now, as after the clock went back (design
// 6.4), and a new one takes the time now while S4-10's share of the kind
// has room, in the order the tree gives them, a root past the share being
// counted (orphanOver); a root the tree reports no more, as one whose
// parent arrived, loses its time. The release set that the times give
// (orphanDue) waits in releaseNext, when it differs from the tree's, until
// timers is saved (Vault.releaseRoots). Timers is saved again
// (listsDirty) once a root, a time, or what a root is released by changed,
// so a restart finds the last whole full listing that released one.
func (l *lister) tickOrphans(counted bool) {
	ls, t := l.ls, l.v.tree
	now := max(l.now.UnixNano(), 1)
	back := ls.lastWhole > now
	if back {
		ls.lastWhole = now
		ls.listsDirty = true
	}
	ls.lastTried = min(ls.lastTried, now)
	if t == nil || t == ls.orphanTree && !counted && !back {
		return
	}
	ls.orphanTree = t
	found := map[tree.Root]bool{}
	var fresh []tree.Root
	for _, o := range t.Orphans() {
		rt := o.Root()
		if found[rt] {
			continue
		}
		found[rt] = true
		switch first, ok := ls.orphans[rt]; {
		case !ok:
			fresh = append(fresh, rt)
		case first > now:
			ls.orphans[rt] = now
			ls.listsDirty = true
		}
	}
	for rt := range ls.orphans {
		if !found[rt] {
			delete(ls.orphans, rt)
			ls.listsDirty = true
		}
	}
	share := l.v.o.timerShares().orphanRoots
	ls.orphanOver = 0
	for _, rt := range fresh {
		if len(ls.orphans) >= share {
			ls.orphanOver++
			continue
		}
		ls.orphans[rt] = now
		ls.listsDirty = true
	}
	lim := l.v.o.Limits
	next := map[tree.Root]bool{}
	whole := 0
	for rt, first := range ls.orphans {
		due, w := ls.orphanDue(first, lim.OrphanHold, lim.Grace)
		if due {
			next[rt] = true
		}
		if w {
			whole++
		}
	}
	if len(next) != ls.orphansDue || whole != ls.orphansWhole {
		ls.orphansDue, ls.orphansWhole = len(next), whole
		ls.listsDirty = true
	}
	ls.releaseNext = nil
	if !maps.Equal(next, ls.release) {
		ls.releaseNext = next
	}
}

// orphanTimers returns the first-seen times of the orphan roots as timers
// keeps them, in ascending byte order of node and then parent id.
func (ls *listSession) orphanTimers() []state.OrphanRoot {
	out := make([]state.OrphanRoot, 0, len(ls.orphans))
	for rt, first := range ls.orphans {
		out = append(out, state.OrphanRoot{Node: rt.Node, Parent: rt.Missing, FirstSeen: first})
	}
	slices.SortFunc(out, func(a, b state.OrphanRoot) int {
		return cmp.Or(bytes.Compare(a.Node[:], b.Node[:]), bytes.Compare(a.Parent[:], b.Parent[:]))
	})
	return out
}

// loadOrphans takes the orphan clock's times from t, timers as loaded
// within S4-10's share of the kind (sessionState.fitTimers): each root's
// first-seen time and the time of the last whole full listing.
func (ls *listSession) loadOrphans(t *state.Timers) {
	ls.orphans = make(map[tree.Root]int64, len(t.OrphanRoots))
	for _, r := range t.OrphanRoots {
		ls.orphans[tree.Root{Node: format.NodeID(r.Node), Missing: format.NodeID(r.Parent)}] = r.FirstSeen
	}
	ls.lastWhole = t.LastFullListing
}

// releasedUnread counts the roots of the tree's release set that no whole
// full listing released, a full listing that tried every shard folder
// having released them while some could not be read
// (Status.OrphansReleasedUnread).
func (ls *listSession) releasedUnread(lim Limits) int {
	n := 0
	for rt := range ls.release {
		if first, ok := ls.orphans[rt]; ok {
			if _, whole := ls.orphanDue(first, lim.OrphanHold, lim.Grace); !whole {
				n++
			}
		}
	}
	return n
}

// releaseRoots merges the release set that the orphan clock's last run
// decided (listSession.releaseNext) into the session's tree, once timers
// holds what it rests on (saveListing; design 6.3), and publishes the view,
// but at Open, which publishes once at its end; the tree spills its overlay
// once it reaches tree.OverlayCap, as a merge's step does (Vault.merge). A
// failed read or write of the history file stops the refresh, the tree
// keeping its release set until the next listing's end tries again
// (historyFailure). It reports whether it published a view.
func (v *Vault) releaseRoots(atOpen bool) (published bool, err error) {
	ls := v.list
	if ls.releaseNext == nil || v.tree == nil {
		return false, nil
	}
	next, _, err := tree.Merge(v.tree, tree.Input{Release: ls.releaseNext})
	if err != nil {
		return false, historyFailure(fmt.Errorf("engine: releasing orphan roots: %w", err), true)
	}
	ls.release, ls.releaseNext = ls.releaseNext, nil
	v.tree, ls.orphanTree = next, next
	if !atOpen {
		v.publishView(next)
		published = true
	}
	if next.OverlayBytes() >= tree.OverlayCap {
		sp, err := next.Spill()
		if err != nil {
			return published, historyFailure(fmt.Errorf("engine: spilling the tree to the history file: %w", err), false)
		}
		v.tree, ls.orphanTree = sp, sp
		if !atOpen {
			v.publishView(sp)
			published = true
		}
	}
	return published, nil
}
