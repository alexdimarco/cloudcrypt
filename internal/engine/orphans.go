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
	"hash/maphash"
	"slices"
	"time"
	"weak"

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
// release state is whole, given to every tree.Input and to the rebuild's
// tree.Builder (design 3.2), so every view a refresh publishes keeps the
// roots released; the clock runs once each listing ends, and its release is
// merged, and published, only once timers holds what it rests on (design
// 6.3), so a restart keeps it: at Open the rebuild takes the state that the
// last whole full listing gave, and Open's own listing, which is full and
// tries every shard folder, the rest.
//
// The roots that keep a time of their own are at most S4-10's share of the
// kind (timerShares.orphanRoots), and the clock holds memory for them alone,
// but for the record below while a spell lasts: it asks the tree whether
// each is still a root (tree.Snapshot.IsOrphanRoot) and counts the others,
// and finds the least of them in one bounded page
// (tree.Snapshot.OrphanRootsAfter), never holding a list of every root. A
// root past the share keeps no time of its own: the roots past it share one
// first-seen time, when the current spell of roots past the share began
// (timers.OrphanOverflowSince), and are released together by the same rules,
// so none waits for ever however many roots a writer with no key makes by
// removing the segments that hold their parents (the main Claude session's
// decision of 2026-12-14 on finding orphan-share-filled-by-writer-without-key);
// so, while that spell is due, a root past the share is released at the
// listing that first sees it (finding spell-releases-new-roots-at-once). A
// root that takes room in the share while a spell lasts keeps the spell's
// time only if the tree the clock last read already reported it as a root,
// so that a root released with the others stays released; otherwise it
// takes the time now, so that a new root that fits gets its hour (the main
// Claude session's decision G2 of 2026-12-15). At a session's first run the
// tree the clock last read is the one Open's listing started from, the
// cache's or the rebuilt one [judgement: a root that the device's seen
// segments held before the restart is not new]; at the first run after a
// rebuild during the session it is the rebuilt tree, the old one let go
// before the Builder ran (decision G19). The clock names the tree it last
// read by identity alone (listSession.lastRead; the main Claude session's
// decision J74 of 2026-12-19) and holds none of these trees: while timers
// holds a spell, the one case in which G2's check runs, it keeps instead a
// record of the roots the tree reported, 8 bytes a root, which that check
// reads and nothing else (rootRecord; listSession.startFrom; decision G20,
// as the main Claude session's decision J80 of 2026-12-26 changes it, and
// so S4-10's memory for the share alone is bent by 8 bytes a root, never
// more than the tree's own count of roots, 1.6 MB at 200,000). The record
// is read again only from another tree, so a run on the very tree the clock
// last read allocates within the share, as before.
// So a new root does not get its hour in two cases, both display only,
// besides a collision of fingerprints, which makes the record report a
// root the tree did not, never the other way, about once in 10^14 for each
// new root at 200,000 roots (rootRecord.has), and F-210 brings each home
// with no record: one held back with the time now
// when the session ends before timers is next saved, as by a crash, which
// takes the spell's time at the next Open (decision G21; Vault.settled);
// and, after a rebuild during the session, one in a row the old tree held
// back, its merge stopped by a failure of the history file (decision G4)
// or held at overlayHold (decision G25), which the rebuilt tree reports, so
// that when it takes room in the share while the spell is due it keeps the
// spell's time and shows under Recovered at once (decision G30 of
// 2026-12-15, finding g19-rebuilt-tree-releases-held-new-root).
// The spell ends once no root is past the share. Status counts the roots past the share in
// Overflow.Timers, and in OrphansReleasedUnread those that a full listing
// released while a folder could not be read.
//
// The release state names at most the share, whatever the number of roots
// (the main Claude session's decision G1 of 2026-12-15, on findings
// f1-release-set-names-every-root and release-set-peak-past-q3-margin):
// while the spell is due it is "every orphan root but these"
// (tree.Input.ReleaseAllBut), naming the roots that keep a time and are not
// due yet; otherwise "only these", naming those that are due. Its map is
// made new at each change and never changed, so the session and the tree
// share one copy. In the first mode a merge's step releases at once a new
// root that the clock may hold back, one that takes room in the share, so
// the state is settled before each view of a step is published: the clock
// runs on the step's tree, counting no listing, and its state is merged
// first (Vault.settled).

// releaseState is a release state of the orphan clock (decision G1): the
// roots of the set and its mode, as tree.Input's Release and ReleaseAllBut
// and tree.Builder's Finish or FinishAllBut take them. Its map is never
// changed once made: the session and the tree share it. Its zero value
// releases no root.
type releaseState struct {
	allBut bool
	roots  map[tree.Root]bool
}

// releases reports whether the state releases orphan root rt.
func (r releaseState) releases(rt tree.Root) bool { return r.roots[rt] != r.allBut }

// input returns the merge's input of the records add with the state.
func (r releaseState) input(add []tree.Entry) tree.Input {
	return tree.Input{Add: add, Release: r.roots, ReleaseAllBut: r.allBut}
}

// finish ends b with the state, refusing no version (slice 6 fills the
// refused-version map).
func (r releaseState) finish(b *tree.Builder) (*tree.Snapshot, error) {
	if r.allBut {
		return b.FinishAllBut(nil, r.roots)
	}
	return b.Finish(nil, r.roots)
}

// orphanDue reports whether the orphan root first seen at first is due for
// release, and whether a whole full listing released it (whole), with hold
// Limits.OrphanHold and grace Limits.Grace: a whole full listing ran at
// least hold after first, or a full listing that tried every shard folder
// at least grace after it, or hold when hold is the longer.
func (ls *listSession) orphanDue(first int64, hold, grace time.Duration) (due, whole bool) {
	whole = ls.lastWhole >= first+int64(hold)
	return whole || ls.lastTried >= first+int64(max(grace, hold)), whole
}

// releaseOf returns the release state the clock's times give (decision G1):
// with allBut, while the spell of roots past the share is due, every orphan
// root but those that keep a time and are not due; otherwise only those
// that keep a time and are due. Its map is new, and at most the share.
func (ls *listSession) releaseOf(allBut bool, lim Limits) releaseState {
	roots := map[tree.Root]bool{}
	for rt, first := range ls.orphans {
		if due, _ := ls.orphanDue(first, lim.OrphanHold, lim.Grace); due != allBut {
			roots[rt] = true
		}
	}
	return releaseState{allBut: allBut, roots: roots}
}

// startOrphans sets, at Open, before the rebuild, the release state that
// the rebuild and the merges of Open's listing are given: the one the times
// of timers give as newListSession loaded them, by the last whole full
// listing (timers.LastFullListing), a time ahead of now being set to now
// first, as after the clock went back (design 6.4); so the roots past the
// share are released at once when their spell is due (decision G1). The
// roots that a full listing released because it tried every folder are
// released again once Open's listing ends, before Open publishes its one
// view: the listing is full and tries every shard folder, none being not
// ready yet in the session.
func (ls *listSession) startOrphans(now time.Time, lim Limits) {
	ls.lastWhole = min(ls.lastWhole, max(now.UnixNano(), 1))
	ls.orphanSpell = min(ls.orphanSpell, max(now.UnixNano(), 1))
	spellDue := false
	if ls.orphanSpell != 0 {
		spellDue, _ = ls.orphanDue(ls.orphanSpell, lim.OrphanHold, lim.Grace)
	}
	ls.release = ls.releaseOf(spellDue, lim)
}

// startFrom makes t, the tree Open's listing starts from (Open) or the one
// a rebuild made (Vault.rebuild), the tree the orphan clock's next run
// takes as the one it last read (the main Claude session's decisions G2
// and, for a rebuild, G19 of 2026-12-15). That run reads what t reported
// only to give a root that takes room in the share the spell's time, which
// it does only while a spell of roots past the share lasts, so while
// timers holds one (orphanSpell, which only a run of the clock changes
// before that run reads it) the session keeps the record of t's roots
// (keepRecord), and never t itself: Open's listing does not hold the tree
// it started from (decision G20, finding
// open-start-tree-held-through-listing of the review of sub-step 8's round
// 3; the main Claude session's decision J80 of 2026-12-26, cause G1 of the
// analysis of the orphans case at 1.2 million versions of that date:
// G20's hold kept 16.8 MiB of that tree through that Open's merges).
// Otherwise such a root takes the time now whatever the clock last read,
// and nothing of t is kept. The clock has read no tree since, so its next
// run is not skipped, whatever tree it is given.
func (ls *listSession) startFrom(t *tree.Snapshot) {
	ls.orphanTree = weak.Pointer[tree.Snapshot]{}
	ls.keepRecord(t, -1)
}

// lastRead makes t the tree the orphan clock last read: by identity alone
// (orphanTree, a weak pointer), and, while timers holds a spell of roots
// past the share, by the record of the roots t reported (keepRecord),
// which the clock's next run reads only then, to give a root that takes
// room in the share the spell's time when t already reported it (decision
// G2); otherwise such a root takes the time now whatever the clock last
// read, and nothing of t is kept. Neither holds t (the main Claude
// session's decisions G20 of 2026-12-15, J74 of 2026-12-19, cause C2 of
// the memory profile of that date: the clock held the tree it last read
// through the merges of the next refresh, and J80 of 2026-12-26, which
// replaced the hold during a spell by the record). It is called once the
// run has set orphanSpell, and nothing else turns orphanSpell to 0 or from
// 0 after a session's start (loadOrphans, startOrphans; a clock that went
// back only lowers it, in the run), so the next run, which reads the record
// only while orphanSpell is not 0, finds it kept then. The record is sized
// for the roots the clock's last run counted, which are t's when the run
// calls it, and also when a merge of the release state alone or a spill
// made t (Vault.releaseRoots, Vault.settled), neither of which changes
// which nodes are roots [judgement: a size, not what the record holds].
// A weak pointer made from a tree since reclaimed gives nil, never a tree
// made later at the same address (lister.objectsOf), so a run is skipped,
// and a record reused, only on the very tree the clock last read.
func (ls *listSession) lastRead(t *tree.Snapshot) {
	ls.orphanTree = weak.Make(t)
	ls.keepRecord(t, len(ls.orphans)+ls.orphanOver)
}

// rootRecord is what the orphan clock keeps, while a spell of roots past
// the share lasts, of the tree it last read, or of the one Open's listing
// or a rebuild starts from, in place of that tree (the main Claude
// session's decision J80 of 2026-12-26): the fingerprint of each orphan
// root the tree reported, released or not, 8 bytes a root under a seed of
// its own, in ascending order (tree.Snapshot.OrphanRootFingerprints), and
// the tree it was read from, by identity alone, so that it is reused while
// the clock reads that very tree again and read anew from any other
// (listSession.keepRecord). It holds as many fingerprints as the tree
// holds roots and no more: 1.6 MB at 200,000 roots, against 16.8 MiB for
// the tree at the year's scale [measured by the analysis of the orphans
// case of 2026-12-26: that tree's pages].
type rootRecord struct {
	of   weak.Pointer[tree.Snapshot]
	seed maphash.Seed
	fp   []uint64
}

// has reports whether the record holds rt's fingerprint: whether the tree
// it was read from reported rt as an orphan root, or, by a collision of
// fingerprints, one that tree reported shares rt's (tree.Root.Fingerprint).
// So it never misses a root that tree reported, and a nil record holds
// none. A collision is display only: a new root that takes room in the
// share while the spell is due keeps the spell's time, and shows under
// Recovered at once rather than an hour on, F-210 bringing it home with no
// record, as a root that a rebuilt tree reports does (decision G30); its
// chance is at most the record's size over 2^64 for each such root, about
// 1 in 10^14 at 200,000 roots [arithmetic, from maphash's spread].
func (r *rootRecord) has(rt tree.Root) bool {
	if r == nil {
		return false
	}
	_, ok := slices.BinarySearch(r.fp, rt.Fingerprint(r.seed))
	return ok
}

// keepRecord keeps, while timers holds a spell of roots past the share,
// the record of t's orphan roots as the one the clock's next run reads
// (rootRecord): the record kept already when it was read from that very
// tree, which the clock read again; otherwise one read anew from t, in one
// walk of its node rows, sized for n roots, or for the roots t holds when n
// is less than 0, which are then counted first. The record it replaces is
// let go before the walk. Outside a spell it keeps none.
func (ls *listSession) keepRecord(t *tree.Snapshot, n int) {
	if rec := ls.orphanRec; ls.orphanSpell != 0 && t != nil && rec != nil && rec.of.Value() == t {
		return
	}
	ls.orphanRec = nil
	if ls.orphanSpell == 0 || t == nil {
		return
	}
	if n < 0 {
		_, n = t.OrphanRootsAfter(nil, 0)
	}
	seed := maphash.MakeSeed()
	ls.orphanRec = &rootRecord{of: weak.Make(t), seed: seed, fp: t.OrphanRootFingerprints(seed, make([]uint64, 0, n))}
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
// ended (listFolder), on the tree it merged into (tickOrphansOn); but not
// on the tree a first sync whose build failed kept (Vault.unbuilt), which
// holds none of the seen set's rows: read, it would drop every root's
// first-seen time and end a spell that timers holds, so that the roots
// shown under Recovered wait their hour again once the tree is rebuilt
// (the main Claude session's decision J82 of 2026-12-27, on finding
// failed-build-resets-orphan-times of the review of J80's build).
func (l *lister) tickOrphans(counted bool) {
	if l.v.unbuilt {
		return
	}
	l.tickOrphansOn(l.v.tree, counted)
}

// tickOrphansOn runs the orphan clock on tree t, when t is not the one the
// clock last read or the listing counted (countListing), within S4-10's
// share of the kind and with memory for that share alone: each orphan root
// that keeps a time keeps it while the tree reports it
// (tree.Snapshot.IsOrphanRoot), a time ahead of now being set to now, as
// after the clock went back (design 6.4), and loses it once the tree
// reports it no more, as when its parent arrived; the tree counts the other
// roots (tree.Snapshot.OrphanRootsAfter), and while the share has room the
// least of them, in the order of node id and then parent id, take a time
// of their own: the time now, or, while a spell of roots past the share
// lasts, the spell's time for a root that the tree the clock last read
// already reported (decision G2). The roots still past the share are
// counted (orphanOver) and share the spell's time, which begins now when the
// first goes past the share (timers.OrphanOverflowSince) and ends once none
// is. The release state that the times give (releaseOf) waits in
// releaseNext, when it differs from the tree's, until timers is saved
// (Vault.releaseRoots), or until a step is settled (Vault.settled); the
// clock finds whether it differs without building it. Timers is saved again
// (listsDirty) once a root, a time, the spell, or what a root is released
// by changed, so a restart finds the last whole full listing that released
// one.
func (l *lister) tickOrphansOn(t *tree.Snapshot, counted bool) {
	ls := l.ls
	now := max(l.now.UnixNano(), 1)
	back := ls.lastWhole > now || ls.orphanSpell > now
	if back {
		ls.lastWhole, ls.orphanSpell = min(ls.lastWhole, now), min(ls.orphanSpell, now)
		ls.listsDirty = true
	}
	ls.lastTried = min(ls.lastTried, now)
	if t == nil || t == ls.orphanTree.Value() && !counted && !back {
		return
	}
	// The record of the roots the tree the clock last read reported, which
	// it reads below only while a spell lasts, the one case in which it is
	// kept (lastRead, startFrom; decision J80).
	rec := ls.orphanRec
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
		for _, rt := range page {
			if _, ok := ls.orphans[rt]; !ok && room > 0 {
				first := now
				if ls.orphanSpell != 0 && rec.has(rt) {
					first = ls.orphanSpell
				}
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
	ls.lastRead(t)
	lim := l.v.o.Limits
	var overDue, overWhole bool
	if over > 0 {
		overDue, overWhole = ls.orphanDue(ls.orphanSpell, lim.OrphanHold, lim.Grace)
	}
	// The state differs from the tree's when its mode does, or when a root
	// that keeps a time is named by one set and not the other; the next
	// set names only roots that keep a time, so one of the tree's that
	// keeps none, or no more, shows as a set of another size.
	due, whole, named := 0, 0, 0
	differ := overDue != ls.release.allBut
	for rt, first := range ls.orphans {
		d, w := ls.orphanDue(first, lim.OrphanHold, lim.Grace)
		due, whole = due+b2i(d), whole+b2i(w)
		in := d != overDue
		named += b2i(in)
		differ = differ || in != ls.release.roots[rt]
	}
	differ = differ || named != len(ls.release.roots)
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
		next := ls.releaseOf(overDue, lim)
		ls.releaseNext = &next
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

// releasedUnread counts the roots that the tree's release state releases
// and that no whole full listing released, a full listing that tried every
// shard folder having released them while some could not be read
// (Status.OrphansReleasedUnread): each that keeps a time by that time, and,
// in the mode "every orphan root but these", the roots past the share by
// the time of their spell.
func (ls *listSession) releasedUnread(lim Limits) int {
	n := 0
	for rt, first := range ls.orphans {
		if _, whole := ls.orphanDue(first, lim.OrphanHold, lim.Grace); !whole && ls.release.releases(rt) {
			n++
		}
	}
	if ls.release.allBut && ls.orphanSpell != 0 {
		if _, whole := ls.orphanDue(ls.orphanSpell, lim.OrphanHold, lim.Grace); !whole {
			n += ls.orphanOver
		}
	}
	return n
}

// releaseRoots merges the release state that the orphan clock's last run
// decided (listSession.releaseNext) into the session's tree, once timers
// holds what it rests on (saveListing; design 6.3), and publishes the view,
// but at Open, which publishes once at its end; the tree spills its overlay
// once it reaches tree.OverlayCap, as a merge's step does (Vault.merge). A
// failed read or write of the history file stops the refresh, the tree
// keeping its release state until the next listing's end tries again
// (historyFailure). The bound of history queries (Vault.bound) is held
// while it merges and spills, as for each step of a merge (Vault.merge).
// It reports whether it published a view.
func (v *Vault) releaseRoots(atOpen bool) (published bool, err error) {
	ls := v.list
	if ls.releaseNext == nil || v.tree == nil {
		return false, nil
	}
	defer v.holdBound()()
	next, _, err := tree.Merge(v.tree, ls.releaseNext.input(nil))
	if err != nil {
		return false, historyFailure(fmt.Errorf("engine: releasing orphan roots: %w", err), true)
	}
	ls.release, ls.releaseNext = *ls.releaseNext, nil
	v.tree = next
	ls.lastRead(next)
	if !atOpen {
		v.publishView(next)
		published = true
	}
	if next.OverlayBytes() >= tree.OverlayCap {
		sp, err := next.Spill()
		if err != nil {
			return published, historyFailure(fmt.Errorf("engine: spilling the tree to the history file: %w", err), false)
		}
		v.tree = sp
		ls.lastRead(sp)
		v.cache.spilled = true
		if !atOpen {
			v.publishView(sp)
			published = true
		}
	}
	return published, nil
}

// settled returns tree t, which a merge's step or a rebuild during the
// session made, with the release state settled before a view of it is
// published (decision G1): while the session's state releases every orphan
// root but those it names, the step released at once each new root, which
// the clock holds back when it takes room in the share (decision G2), so
// the clock runs on t, counting no listing (tickOrphansOn), and the state
// it decides, when it differs, is merged into t. The clock then holds roots
// back, or changes what no view shows, the roots of a spell that ended all
// keeping a time, and releases none that t holds back. A root it holds back
// with the time now, a new root that takes room in the share while the
// spell is due, is not held again when the session ends before timers is
// next saved, as by a crash: timers lacks its time, and the next Open's
// first run of the clock finds it reported by the tree that Open's listing
// starts from, so it takes the spell's time, and the root shows under
// Recovered at that Open; this is display only, F-210 bringing it home with
// no record (the main Claude session's decision G21 of 2026-12-15, finding
// settle-crash-note-false of the review of sub-step 8's round 3, which this
// sentence answers: it said such a root was held again, from a later
// first-seen time). In the mode "only these" a new root waits for the
// clock, so t is settled already. A failed read or write of the history
// file returns its error, t not to be published.
func (v *Vault) settled(t *tree.Snapshot, now time.Time) (*tree.Snapshot, error) {
	ls := v.list
	// The tree a first sync whose build failed kept holds no root, and the
	// clock does not read it (Vault.unbuilt; decision J82).
	if !ls.release.allBut || t == nil || v.unbuilt {
		return t, nil
	}
	(&lister{v: v, ls: ls, now: now}).tickOrphansOn(t, false)
	if ls.releaseNext == nil {
		return t, nil
	}
	next, _, err := tree.Merge(t, ls.releaseNext.input(nil))
	if err != nil {
		return nil, historyFailure(fmt.Errorf("engine: settling the release of orphan roots: %w", err), true)
	}
	ls.release, ls.releaseNext = *ls.releaseNext, nil
	ls.lastRead(next)
	return next, nil
}
