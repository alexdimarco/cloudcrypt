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
	"slices"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// The orphan clock (design 5.3.1; the slice 4 plan's 3.2 step 8, built in
// its sub-step 8, part 8 of its revised design, under the main Claude
// session's decision E6 of 2026-12-14, its decision D8). The tree reports
// each orphan root (tree.Snapshot.OrphanRootsAfter and IsOrphanRoot;
// F-207): a node, or a conflict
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
// keeps one so, holds a release back past a day; but a listing during which
// keys/, log/ or packs/ is stood in for never counts (the slice 4 plan's 3.2
// step 0), so a stand-in holds every release back for as long as it stands,
// Status listing StopLayout meanwhile (finding stand-in-holds-releases of
// the review of part 8). After a day with the device off, the 24 hours have
// run, so Open's own listing, full, releases a root even while a folder
// cannot be read yet, counted (finding release-at-open-after-a-day-off). A
// released root shows under Recovered, and a late parent brings it home with
// no record (F-210): the tree reports the root no more, and its time goes. A
// root stays released while it is an orphan root, as the tree reports
// released roots too, unless the clock goes back behind its release: the
// time of the last whole full listing is then set back to now (design 6.4),
// and the root waits again until a whole full listing runs an hour after its
// first sight (finding clock-back-unreleases of the review of part 8). The
// release set is a whole set, given to every tree.Input and to the rebuild's
// tree.Builder.Finish (design 3.2), so every view a refresh publishes keeps
// the roots released; the clock runs once each listing ends, and its release
// is merged, and published, only once timers holds what it rests on (design
// 6.3), so a restart keeps it: at Open the rebuild takes the roots that the
// last whole full listing released, and Open's own listing, which is full
// and tries every shard folder, the others.
//
// The roots that keep a time of their own are at most S4-10's share of the
// kind (timerShares.orphanRoots), and the clock holds memory for them alone:
// it asks the tree whether each is still a root (tree.Snapshot.IsOrphanRoot)
// and counts the others, and pages through them in bounded pages
// (tree.Snapshot.OrphanRootsAfter), never holding a list of every root. A
// root past the share keeps no time of its own: the roots past it share one
// first-seen time, when the current spell of roots past the share began
// (timers.OrphanOverflowSince), and are released together by the same rules,
// so none waits for ever however many roots a writer with no key makes by
// removing the segments that hold their parents (the main Claude session's
// decision of 2026-12-14 on finding orphan-share-filled-by-writer-without-key);
// a root that takes a time of its own while a spell lasts takes the spell's
// time, so a root released with the others stays released, and a root first
// seen during a spell may be released less than Limits.OrphanHold after its
// own first sight [judgement]. The spell ends once no root is past the
// share. Status counts the roots past the share in Overflow.Timers, and in
// OrphansReleasedUnread those that a full listing released while a folder
// could not be read. The release set names every root released, past the
// share too, as the tree needs it; building it, when it changes, is the one
// step whose memory is as large as the roots it releases.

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
// that a full listing released because it tried every folder, and the roots
// past the share, which only the tree names, are released again once Open's
// listing ends, before Open publishes its one view: the listing is full and
// tries every shard folder, none being not ready yet in the session.
func (ls *listSession) startOrphans(now time.Time, lim Limits) {
	ls.lastWhole = min(ls.lastWhole, max(now.UnixNano(), 1))
	ls.orphanSpell = min(ls.orphanSpell, max(now.UnixNano(), 1))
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
// one the clock last read or the listing counted (countListing), within
// S4-10's share of the kind and with memory for that share alone: each
// orphan root that keeps a time keeps it while the tree reports it
// (tree.Snapshot.IsOrphanRoot), a time ahead of now being set to now, as
// after the clock went back (design 6.4), and loses it once the tree reports
// it no more, as when its parent arrived; the tree counts the other roots
// (tree.Snapshot.OrphanRootsAfter), and while the share has room the least
// of them, in the order of node id and then parent id, take the time now,
// or the spell's time while a spell of roots past the share lasts. The
// roots still past the share are counted (orphanOver) and share the spell's
// time, which begins now when the first goes past the share
// (timers.OrphanOverflowSince) and ends once none is. The release set that
// the times give (orphanDue) waits in releaseNext, when it differs from the
// tree's, until timers is saved (Vault.releaseRoots); the clock finds
// whether it differs without building it, and builds it only then, with
// every root past the share when their spell's time is due (releaseOver).
// Timers is saved again (listsDirty) once a root, a time, the spell, or what
// a root is released by changed, so a restart finds the last whole full
// listing that released one.
func (l *lister) tickOrphans(counted bool) {
	ls, t := l.ls, l.v.tree
	now := max(l.now.UnixNano(), 1)
	back := ls.lastWhole > now || ls.orphanSpell > now
	if back {
		ls.lastWhole, ls.orphanSpell = min(ls.lastWhole, now), min(ls.orphanSpell, now)
		ls.listsDirty = true
	}
	ls.lastTried = min(ls.lastTried, now)
	if t == nil || t == ls.orphanTree && !counted && !back {
		return
	}
	ls.orphanTree = t
	for rt, first := range ls.orphans {
		switch {
		case !t.IsOrphanRoot(rt):
			delete(ls.orphans, rt)
		case first > now:
			ls.orphans[rt] = now
		default:
			continue
		}
		ls.listsDirty = true
	}
	_, total := t.OrphanRootsAfter(nil, 0)
	share := l.v.o.timerShares().orphanRoots
	over := total - len(ls.orphans)
	if room := min(over, share-len(ls.orphans)); room > 0 {
		// The least roots that keep no time are among the least room
		// roots past those that keep one.
		page, _ := t.OrphanRootsAfter(nil, room+len(ls.orphans))
		first := cmp.Or(ls.orphanSpell, now)
		for _, rt := range page {
			if _, ok := ls.orphans[rt]; !ok && room > 0 {
				ls.orphans[rt] = first
				room--
				over--
			}
		}
		ls.listsDirty = true
	}
	switch {
	case over > 0 && ls.orphanSpell == 0:
		ls.orphanSpell = now
		ls.listsDirty = true
	case over == 0 && ls.orphanSpell != 0:
		ls.orphanSpell = 0
		ls.listsDirty = true
	}
	ls.orphanOver = over
	lim := l.v.o.Limits
	var overDue, overWhole bool
	if over > 0 {
		overDue, overWhole = ls.orphanDue(ls.orphanSpell, lim.OrphanHold, lim.Grace)
	}
	due, whole, differ := 0, 0, false
	for rt, first := range ls.orphans {
		d, w := ls.orphanDue(first, lim.OrphanHold, lim.Grace)
		due, whole = due+b2i(d), whole+b2i(w)
		differ = differ || d != ls.release[rt]
	}
	// The release set holds the roots past the share that it should when
	// it holds over roots that keep no time, each still a root, and they are
	// due; none when they are not.
	untimed := 0
	for rt := range ls.release {
		if _, ok := ls.orphans[rt]; !ok {
			untimed++
			differ = differ || !overDue || !t.IsOrphanRoot(rt)
		}
	}
	differ = differ || overDue && untimed != over
	if overDue {
		due += over
	}
	if overWhole {
		whole += over
	}
	if due != ls.orphansDue || whole != ls.orphansWhole {
		ls.orphansDue, ls.orphansWhole = due, whole
		ls.listsDirty = true
	}
	ls.releaseNext = nil
	if differ {
		next := make(map[tree.Root]bool, due)
		for rt, first := range ls.orphans {
			if d, _ := ls.orphanDue(first, lim.OrphanHold, lim.Grace); d {
				next[rt] = true
			}
		}
		if overDue {
			ls.releaseOver(t, next, max(share, 1024))
		}
		ls.releaseNext = next
	}
}

// releaseOver adds to next every root of t that keeps no time, the roots
// past S4-10's share, paging through t's roots page roots at a time.
func (ls *listSession) releaseOver(t *tree.Snapshot, next map[tree.Root]bool, page int) {
	var after *tree.Root
	for {
		roots, _ := t.OrphanRootsAfter(after, page)
		for _, rt := range roots {
			if _, ok := ls.orphans[rt]; !ok {
				next[rt] = true
			}
		}
		if len(roots) < page {
			return
		}
		after = &roots[len(roots)-1]
	}
}

// b2i returns 1 for true and 0 for false.
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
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
// first-seen time, the time of the last whole full listing, and when the
// spell of roots past the share began.
func (ls *listSession) loadOrphans(t *state.Timers) {
	ls.orphans = make(map[tree.Root]int64, len(t.OrphanRoots))
	for _, r := range t.OrphanRoots {
		ls.orphans[tree.Root{Node: format.NodeID(r.Node), Missing: format.NodeID(r.Parent)}] = r.FirstSeen
	}
	ls.lastWhole, ls.orphanSpell = t.LastFullListing, t.OrphanOverflowSince
}

// releasedUnread counts the roots of the tree's release set that no whole
// full listing released, a full listing that tried every shard folder
// having released them while some could not be read
// (Status.OrphansReleasedUnread): each that keeps a time by that time, and
// each past the share by the time of their spell.
func (ls *listSession) releasedUnread(lim Limits) int {
	overWhole := true
	if ls.orphanSpell != 0 {
		_, overWhole = ls.orphanDue(ls.orphanSpell, lim.OrphanHold, lim.Grace)
	}
	n := 0
	for rt := range ls.release {
		first, ok := ls.orphans[rt]
		switch {
		case !ok:
			n += b2i(!overWhole)
		default:
			_, whole := ls.orphanDue(first, lim.OrphanHold, lim.Grace)
			n += b2i(!whole)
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
		v.cache.spilled = true
		if !atOpen {
			v.publishView(sp)
			published = true
		}
	}
	return published, nil
}
