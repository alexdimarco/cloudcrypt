// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The presence of packs (design 5.7, "Missing data over time"; the slice 4
// plan's 3.2 step 8, built in its sub-step 8, part 7 of its revised design).
// A pack must not be found missing only when something reads it, so each
// listing of packs/ checks the packs that kept heads name
// (tree.Snapshot.Objects, location 0x01), each as its shard folder is
// listed (layout condition LR-18), at every full listing and whenever a
// folder's time changes, by name and size only (design 5.4.1): a pack is
// present when its shard folder's listing holds it at its correct name
// (F-013) at least as long as the end of the last frame its entries name
// (tree.ObjectUse.End). Otherwise it gets a first-seen time
// (timers.DataMissing), within S4-10's share of the kind, kept across
// restarts, and once it has been missing or short for Limits.Grace Status
// lists it with the versions whose content it holds (tree.Snapshot.Using),
// so M3 can heal them from the mirror (SC-41); a pack found again clears
// its time, and one that no kept head names any more loses it. The data is
// "not here yet" (F-023): the view shows those versions, and is never
// report-only for it.
//
// A pack whose shard folder of packs/ cannot be listed now, or has gone,
// gets a first-seen time too, since nothing shows it is there (the check of
// the design of sub-step 8, finding
// packs-in-unlistable-folder-never-datamissing); one in a folder the
// listing did not list now keeps what the last check found. A pack is never
// read by content (F-019): one under another name, as a sync client's
// conflict copy, or in another shard folder, a renamed one "<xx> (1)"
// included, counts as missing and is reported after 24 hours, the slice 4
// plan's question Q23, a residual against F-019 that the main Claude session
// decided on 2026-12-10. So the shard folders past the budget of folders,
// listed only at full listings, hold no pack the check counts, and nothing is
// counted missing for them between full listings (the note of 2026-12-12
// beside the plan's sub-step 8).
//
// Not built here: the segments that location-0x03 entries name, which the
// plan's 3.2 step 8 checks the same way, and a pack that Read finds missing,
// of a version that is not a kept head, which the next refresh is to give a
// first-seen time too; Read is the plan's sub-step 10.

// packNeed is a pack that a kept head names, and the end of the last frame
// its entries name, which the pack's length must reach (tree.ObjectUse).
type packNeed struct {
	id  wire.ObjectID
	end uint64
}

// packNeeds is what one listing of packs/ checks: the packs kept heads name,
// in ascending order of object id, so the packs of one shard are a run of
// them, and whether the listing found each at its correct name at least as
// long as its end.
type packNeeds struct {
	list  []packNeed
	found []bool
}

// packNeeds returns the packs this listing checks, taken from the tree the
// listing merged into once, when first needed: the listing of packs/ comes
// after that of log/, whose merges it follows (the plan's 3.2 step 8).
func (l *lister) packNeeds() *packNeeds {
	if l.needs != nil {
		return l.needs
	}
	n := &packNeeds{}
	if t := l.v.tree; t != nil {
		t.Objects(func(o tree.ObjectUse) bool {
			if o.Location != format.InPack {
				return false
			}
			n.list = append(n.list, packNeed{id: o.Object, end: o.End})
			return true
		})
	}
	n.found = make([]bool, len(n.list))
	l.needs = n
	return n
}

// shard returns the run of n's packs of the shard of first byte b.
func (n *packNeeds) shard(b byte) (lo, hi int) {
	lo = sort.Search(len(n.list), func(i int) bool { return n.list[i].id[0] >= b })
	hi = sort.Search(len(n.list), func(i int) bool { return n.list[i].id[0] > b })
	return lo, hi
}

// index returns the place of the pack id among n's, if n holds it.
func (n *packNeeds) index(id wire.ObjectID) (int, bool) {
	return slices.BinarySearchFunc(n.list, id, func(p packNeed, id wire.ObjectID) int { return bytes.Compare(p.id[:], id[:]) })
}

// pack handles a file of packs/ as a listing finds it: one at the correct
// name of a pack that a kept head names, at least as long as the end of the
// last frame its entries name, is found (packNeeds.found). Packs are
// listed by name and size only, never read (design 5.4.1), so a listing of
// packs/ checks the session only between two shard folders.
func (l *lister) pack(it store.Item) error {
	id, ok := packNamed("packs/" + it.Name)
	if !ok {
		return nil
	}
	n := l.packNeeds()
	if i, ok := n.index(id); ok && it.Size >= 0 && uint64(it.Size) >= n.list[i].end {
		n.found[i] = true
	}
	return nil
}

// packNamed returns the object id of rel, a name of packs/ relative to the
// vault folder, when it is the correct name of a pack (F-013): its shard
// folder, its lower-case hexadecimal object id and ".ccp".
func packNamed(rel string) (wire.ObjectID, bool) {
	hash, ok := strings.CutSuffix(rel[strings.LastIndexByte(rel, '/')+1:], ".ccp")
	if !ok {
		return wire.ObjectID{}, false
	}
	id, ok := wire.ParseHash32(hash)
	if !ok || format.PackPath(id) != rel {
		return wire.ObjectID{}, false
	}
	return id, true
}

// checkPacks ends the check of the packs of the shard of first byte b,
// whose shard folder of packs/ the listing listed whole (listed) or found
// not ready or gone (not listed): a pack found clears its first-seen time;
// any other keeps the one it has, or takes the listing's time now while the
// share of the kind has room (timerShares.dataMissing), the oldest kept and
// the newest dropped first, each past it counted (missingOver). A time ahead
// of now, after the clock went back, is set to now (design 6.4).
func (l *lister) checkPacks(b byte, listed bool) {
	ls := l.ls
	n := l.packNeeds()
	lo, hi := n.shard(b)
	now := max(l.now.UnixNano(), 1)
	share := l.v.o.timerShares().dataMissing
	over := 0
	for i := lo; i < hi; i++ {
		id := n.list[i].id
		first, ok := ls.missing[id]
		switch {
		case listed && n.found[i]:
			if ok {
				delete(ls.missing, id)
				ls.listsDirty = true
			}
		case ok && first > now:
			ls.missing[id] = now
			ls.listsDirty = true
		case ok:
		case len(ls.missing) < share:
			ls.missing[id] = now
			ls.listsDirty = true
		default:
			over++
		}
	}
	ls.missingOver[b] = over
}

// endPacks ends a listing of packs/ that checked packs (packNeeds), with
// gone the shard folders of a shard name that the session kept a time of
// and that the listing found gone: the packs of each such shard, and at a
// full listing of every shard whose folder the listing did not find, are
// missing; and a pack that no kept head names any more loses its time, as
// does a shard's count past the share once it has no pack named. It loses
// it only while the tree holds the records of every seen segment
// (seenSet.anyUnmerged): a seen segment that could not be read, as at an
// Open whose rebuild met its shard folder not ready, leaves out of the
// tree the versions that name its packs, and their times stay, so a
// restart while it cannot be read does not start their 24 hours again
// (finding pack-time-dropped-at-open-without-its-segment of the reviews of
// the plan's sub-step 8, parts 6 and 7). A pack no kept head names keeps
// counting meanwhile [judgement: until every seen segment is merged].
func (l *lister) endPacks(there func(shard string) bool, gone map[string]bool) {
	if l.needs == nil && !l.full && len(gone) == 0 {
		return
	}
	n := l.packNeeds()
	for lo := 0; lo < len(n.list); {
		b := n.list[lo].id[0]
		_, hi := n.shard(b)
		if shard := shardNames[b]; !there(shard) && (l.full || gone[shard]) {
			l.checkPacks(b, false)
		}
		lo = hi
	}
	ls := l.ls
	if !l.set.anyUnmerged() {
		for id := range ls.missing {
			if _, ok := n.index(id); !ok {
				delete(ls.missing, id)
				ls.listsDirty = true
			}
		}
	}
	for b := range ls.missingOver {
		if lo, hi := n.shard(byte(b)); lo == hi {
			ls.missingOver[b] = 0
		}
	}
}

// missingDataList is the most packs Status.MissingData lists, the oldest
// first-seen first, and missingVersions the most versions it lists of each
// (MissingDataFact.More counting the rest), so that each listing reads the
// tree's heads at most missingDataList times (tree.Snapshot.Using)
// [judgement: Status.Waiting.DataMissing counts them all].
const (
	missingDataList = 64
	missingVersions = 64
)

// missingData returns what Status lists of the packs missing or short for
// Limits.Grace at now (design 5.7): the oldest missingDataList of them, by
// first-seen time and then object id, each with the versions of the tree
// the session merged last whose content it holds, at most missingVersions,
// copied out of what the tree gives (tree.Snapshot.Using), so the facts a
// listing keeps hold at most missingVersions of each (finding
// missing-data-versions-keep-using-array).
func (v *Vault) missingData(now time.Time) []MissingDataFact {
	type due struct {
		id    wire.ObjectID
		first int64
	}
	var all []due
	for id, first := range v.list.missing {
		if now.Sub(time.Unix(0, first)) >= v.o.Limits.Grace {
			all = append(all, due{id, first})
		}
	}
	if len(all) == 0 {
		return nil
	}
	slices.SortFunc(all, func(a, b due) int {
		return cmp.Or(cmp.Compare(a.first, b.first), bytes.Compare(a.id[:], b.id[:]))
	})
	out := make([]MissingDataFact, 0, min(len(all), missingDataList))
	for _, d := range all[:min(len(all), missingDataList)] {
		f := MissingDataFact{Object: d.id, Since: time.Unix(0, d.first)}
		if v.tree != nil {
			refs := v.tree.Using(d.id)
			f.Versions = slices.Clone(refs[:min(len(refs), missingVersions)])
			f.More = len(refs) - len(f.Versions)
		}
		out = append(out, f)
	}
	return out
}

// missingFirsts returns the first-seen times of the packs found missing or
// short (Status.Waiting.DataMissing).
func (ls *listSession) missingFirsts() []time.Time {
	out := make([]time.Time, 0, len(ls.missing))
	for _, first := range ls.missing {
		out = append(out, time.Unix(0, first))
	}
	return out
}

// missingTimers returns the first-seen times of the packs found missing or
// short as timers keeps them, in ascending order of object id.
func (ls *listSession) missingTimers() []state.MissingObject {
	out := make([]state.MissingObject, 0, len(ls.missing))
	for _, id := range slices.SortedFunc(maps.Keys(ls.missing), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }) {
		out = append(out, state.MissingObject{ObjectID: id, FirstSeen: ls.missing[id]})
	}
	return out
}
