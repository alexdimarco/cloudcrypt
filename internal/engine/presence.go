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
	"weak"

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
// The plan's sub-step 10 adds two things. The segments that location-0x03
// entries of kept heads name (F-176) are checked the same way, as their
// shard folders of log/ are listed (lister.checkSegs): present when the
// listing finds one at its correct name (F-014), of any length within the
// segment cap, the tree giving a segment no end its length must reach
// [judgement], a file listed past the cap being no segment (F-007; the main
// Claude session's decision G23 of 2026-12-15), or holds an
// identification of a copy of it under another name in a folder it can
// list now, which Read reads too (lister.copied; F-019, F-021; the main
// Claude session's decision G12 of 2026-12-15, by which packs under other
// names stay question Q23's residual); the segments
// to check are taken from the tree at each full listing of log/, before the
// listing merges, so a segment that only a version merged since names is
// checked from the next full listing on [judgement: up to
// Limits.FullListing late, against the grace of 24 hours]. And a pack or
// such a segment that Read finds missing, or a pack short of the frame it
// read, as for a version that is not a kept head, read through Content or a
// history Entry, is handed to the next refresh (Vault.found), which gives it
// a first-seen time at once and checks it from then as the others, until a
// listing finds it present (lister.takeFound); what Read handed over is
// kept in memory only, at most maxReadFound, so after a restart such a pack
// or segment loses its time at the first check that no kept head names it,
// until Read finds it missing again [judgement]. Packs and segments share
// S4-10's share of timers.DataMissing, and Status counts and lists both
// (Status.Waiting.DataMissing, Status.MissingData).
//
// *(Note beside the original, 2026-12-27, by an agent for the main Claude
// session: beside the paragraph above, its "so a segment that only a
// version merged since names is checked from the next full listing on
// [judgement: up to Limits.FullListing late, against the grace of 24
// hours]", after the main Claude session's decision J82 of 2026-12-27 and
// note inline-presence-delay-confirmed of the adversarial check of its
// design. An Open whose step 7 takes no cache now lists log/ from a tree
// that holds no segment, its tree being built once that listing ends
// (buildAtOpen, finishFirst), so the segments that its kept heads name are
// taken from the built tree then (needSegs), with the first-missing times
// that timers held for them kept, and are checked from the next listing
// that lists their shard folders, at the latest the next full one, not at
// that Open: a check up to Limits.FullListing, 10 minutes, late, against
// the grace of 24 hours, as the same judgement has it. The check confirmed
// it, 25 hours after the segments went missing: one that came back while
// the device was off stays in Status.MissingData until the full listing
// ten minutes on; and their times are kept, never started again
// (TestInlineTimesKeptAtOpenThatBuilds). A first sync's segments, which the
// same call takes, are checked from the listing after it, sooner than the
// next full listing.)*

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
// after that of log/, whose merges it follows (the plan's 3.2 step 8). The
// tree's packs come from the walk objectsOf keeps until the tree changes.
func (l *lister) packNeeds() *packNeeds {
	if l.needs != nil {
		return l.needs
	}
	n := &packNeeds{}
	n.list, _ = l.objectsOf(l.v.tree)
	// The packs Read handed over, which a pack that a kept head names too
	// takes the larger end of (lister.takeFound), in a copy of the list
	// the walk gave, which is shared.
	heads := len(n.list)
	copied := false
	for id, rn := range l.ls.readNeeds {
		if rn.seg {
			continue
		}
		if !copied {
			n.list, copied = slices.Clone(n.list), true
		}
		i, ok := slices.BinarySearchFunc(n.list[:heads], id, func(p packNeed, id wire.ObjectID) int { return bytes.Compare(p.id[:], id[:]) })
		if ok {
			n.list[i].end = max(n.list[i].end, rn.end)
			continue
		}
		n.list = append(n.list, packNeed{id: id, end: rn.end})
	}
	if len(n.list) > heads {
		slices.SortFunc(n.list, func(a, b packNeed) int { return bytes.Compare(a.id[:], b.id[:]) })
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
// not ready or gone (not listed): a pack found clears its first-seen time,
// and one that Read handed over is checked no more;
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
			if rn, ok := ls.readNeeds[id]; ok && !rn.seg {
				delete(ls.readNeeds, id)
			}
		case ok && first > now:
			ls.missing[id] = now
			ls.listsDirty = true
		case ok:
		case ls.dataMissingLen() < share:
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
	for id, first := range v.list.dataMissing() {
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
// short and of the segments of location-0x03 entries found missing
// (Status.Waiting.DataMissing).
func (ls *listSession) missingFirsts() []time.Time {
	all := ls.dataMissing()
	out := make([]time.Time, 0, len(all))
	for _, first := range all {
		out = append(out, time.Unix(0, first))
	}
	return out
}

// missingTimers returns the first-seen times of the packs and segments
// found missing as timers keeps them, in ascending order of object id.
func (ls *listSession) missingTimers() []state.MissingObject {
	all := ls.dataMissing()
	out := make([]state.MissingObject, 0, len(all))
	for _, id := range slices.SortedFunc(maps.Keys(all), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }) {
		out = append(out, state.MissingObject{ObjectID: id, FirstSeen: all[id]})
	}
	return out
}

// dataMissing returns the first-seen time of each pack and each segment
// found missing, by object id: missing itself while no segment is, and
// otherwise both in one map, an object id that is both, which only records
// written to do so give, keeping the earlier time.
func (ls *listSession) dataMissing() map[wire.ObjectID]int64 {
	if len(ls.segMissing) == 0 {
		return ls.missing
	}
	all := maps.Clone(ls.missing)
	if all == nil {
		all = map[wire.ObjectID]int64{}
	}
	for id, first := range ls.segMissing {
		if old, ok := all[id]; !ok || first < old {
			all[id] = first
		}
	}
	return all
}

// dataMissingLen returns how many first-seen times of packs and segments
// found missing the session keeps, within S4-10's one share of
// timers.DataMissing.
func (ls *listSession) dataMissingLen() int { return len(ls.missing) + len(ls.segMissing) }

// takeFound hands what Read found missing since the last refresh
// (Vault.found) to the presence check, as a listing begins (design 5.7,
// "as does a chunk that Read finds missing"; the slice 4 plan's 3.2 step
// 8, built in its sub-step 10): each pack or segment is kept in readNeeds,
// within maxReadFound, the ascending object ids first, and checked from
// now as those kept heads name, a pack by its name and the end of the frame
// Read read, until a listing finds it present; and it takes a first-seen
// time now, as Read found it so, while S4-10's share of timers.DataMissing
// has room, or keeps the one it has.
func (l *lister) takeFound() {
	ls := l.ls
	found := l.v.found.take()
	if len(found) == 0 {
		return
	}
	now := max(l.now.UnixNano(), 1)
	share := l.v.o.timerShares().dataMissing
	for _, id := range slices.SortedFunc(maps.Keys(found), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }) {
		rn := found[id]
		if old, ok := ls.readNeeds[id]; ok {
			rn.end = max(rn.end, old.end)
		} else if len(ls.readNeeds) >= maxReadFound {
			continue
		}
		ls.readNeeds[id] = rn
		times := ls.missing
		if rn.seg {
			times = ls.segMissing
			if i, ok := slices.BinarySearchFunc(ls.segNeeds, id, compareIDs); !ok {
				ls.segNeeds = slices.Insert(ls.segNeeds, i, id)
			}
		}
		if _, ok := times[id]; !ok && ls.dataMissingLen() < share {
			times[id] = now
			ls.listsDirty = true
		}
	}
}

// compareIDs orders object ids by their bytes.
func compareIDs(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }

// objectsOf returns the packs that the kept heads of the tree t name, with
// the end of the last frame each must reach, and the segments their
// location-0x03 entries name, each in ascending order of object id, from
// one walk of t's kept heads (tree.Snapshot.Objects) that the listing
// session keeps until the tree changes: so the listings of log/ and of
// packs/ walk a tree once between them, and a listing whose tree has not
// changed since walks none (finding objects-walk-per-full-listing-unrecorded
// of the fitness review of the plan's sub-steps 8 to 10, with finding
// packneeds-allocs-per-listing of the review of sub-step 8's parts 6 and 7,
// and the main Claude session's decision G17 of 2026-12-15). The slices are
// shared and never changed, so a caller that adds to them copies them
// first; they are clipped, so slices.Insert and append copy them too. The
// session names the tree walked by a weak pointer alone, so it holds none
// of the tree's pages, which between full listings the merges copy away
// from (listSession.objsTree; the main Claude session's decision J74 of
// 2026-12-19): the walk is taken again for that very tree only. A weak
// pointer made from a tree since reclaimed gives nil, never a tree made
// later at the same address: the runtime gives each object a handle of
// its own, sets it to nil as it sweeps the object unreached, and gives an
// object made later a new one (the weak package's Pointer and the
// runtime's getOrAddWeakHandle and freeSpecial, Go 1.26.0); and t is
// never nil here.
func (l *lister) objectsOf(t *tree.Snapshot) (packs []packNeed, segs []wire.ObjectID) {
	ls := l.ls
	if t == nil {
		return nil, nil
	}
	if ls.objsTree.Value() != t {
		packs, segs = nil, nil
		t.Objects(func(o tree.ObjectUse) bool {
			switch o.Location {
			case format.InPack:
				packs = append(packs, packNeed{id: o.Object, end: o.End})
			case format.InlineElsewhere:
				segs = append(segs, o.Object)
			}
			return true
		})
		ls.objsTree, ls.objPacks, ls.objSegs = weak.Make(t), slices.Clip(packs), slices.Clip(segs)
	}
	return ls.objPacks, ls.objSegs
}

// startSegs begins the check of the segments that location-0x03 entries
// name (F-176), as a listing of log/ begins: at a full listing, those that
// the kept heads of the tree name now, from the walk objectsOf keeps until
// the tree changes, with those Read handed over, in ascending order
// (listSession.segNeeds), each such segment's first-seen time that timers
// held among the packs', as at Open, moving to the segments' times; then,
// while there are any, a mark for each, which the listing sets once it
// finds the segment at its correct name (segAt).
func (l *lister) startSegs() {
	ls := l.ls
	if l.full {
		l.needSegs(l.v.tree)
	}
	l.segFound = nil
	if len(ls.segNeeds) > 0 {
		l.segFound = make([]bool, len(ls.segNeeds))
	}
}

// needSegs makes the segments that location-0x03 entries of t's kept heads
// name, from the walk objectsOf keeps until the tree changes, with those
// Read handed over, the ones to check (listSession.segNeeds), in ascending
// order, each such segment's first-seen time that timers held among the
// packs', as at Open, moving to the segments' times (startSegs). It is
// called too once Open's Builder is finished after the listing of log/
// (listFolder; firstsync.go): the tree that listing started from held no
// segment, so its kept heads named none, and the times timers held for the
// built tree's segments would stay among the packs', where the end of the
// listing of packs/ drops each that no kept head names as a pack, and the
// next full listing would start their 24 hours again; taken so, they are
// kept, and checked from the next listing that lists their shard folders,
// at the latest the next full one, Limits.FullListing on, not at this
// Open's, whose log/ is listed (the main Claude session's decision J82 of
// 2026-12-27) [judgement: a check up to 10 minutes late against a grace of
// 24 hours, as for a first sync before it].
func (l *lister) needSegs(t *tree.Snapshot) {
	ls := l.ls
	_, segs := l.objectsOf(t)
	var read []wire.ObjectID
	for id, rn := range ls.readNeeds {
		if rn.seg {
			read = append(read, id)
		}
	}
	ls.segNeeds = segs
	if len(read) > 0 {
		need := append(slices.Clone(segs), read...)
		slices.SortFunc(need, compareIDs)
		ls.segNeeds = slices.Compact(need)
	}
	for _, id := range ls.segNeeds {
		if first, ok := ls.missing[id]; ok {
			delete(ls.missing, id)
			if _, ok := ls.segMissing[id]; !ok {
				ls.segMissing[id] = first
			}
		}
	}
}

// segAt marks the segment id found, when the listing of log/ checks it: a
// file at its correct name in its shard folder (F-014), of any length
// within the segment cap, as lister.handle lists it (startSegs): a file
// past the cap is never the segment (F-007; the main Claude session's
// decision G23 of 2026-12-15, finding
// past-cap-file-hides-unmerged-0x03-segment of the review of sub-step 10's
// round 2, which narrows the read builder's judgement "at any length").
func (l *lister) segAt(id wire.ObjectID) {
	if l.segFound == nil {
		return
	}
	if i, ok := slices.BinarySearchFunc(l.ls.segNeeds, id, compareIDs); ok {
		l.segFound[i] = true
	}
}

// segShard returns the run of listSession.segNeeds of the shard of first
// byte b.
func (ls *listSession) segShard(b byte) (lo, hi int) {
	lo = sort.Search(len(ls.segNeeds), func(i int) bool { return ls.segNeeds[i][0] >= b })
	hi = sort.Search(len(ls.segNeeds), func(i int) bool { return ls.segNeeds[i][0] > b })
	return lo, hi
}

// checkSegs ends the check of the segments of location-0x03 entries of the
// shard of first byte b, whose shard folder of log/ the listing listed
// whole (listed) or found not ready or gone (not listed), as checkPacks
// does for packs: a segment found, at its correct name or as a copy under
// another name that the listing identified (copied), clears its first-seen
// time, and one that Read handed over is checked no more; any other keeps
// the one it has, or takes the listing's time now while the share of
// timers.DataMissing has room, the others counted past it (segOver). A
// time ahead of now, after the clock went back, is set to now (design 6.4).
// It notes the shard as checked, and whether any of its segments was found
// nowhere (segChecked), for the check again once the listing of log/ ends
// (endSegs).
func (l *lister) checkSegs(b byte, listed bool) {
	if l.segFound == nil {
		return
	}
	ls := l.ls
	lo, hi := ls.segShard(b)
	now := max(l.now.UnixNano(), 1)
	share := l.v.o.timerShares().dataMissing
	over := 0
	l.segChecked[b] = segShardListed
	if !listed {
		l.segChecked[b] = segShardUnlisted
	}
	for i := lo; i < hi; i++ {
		id := ls.segNeeds[i]
		first, ok := ls.segMissing[id]
		found := listed && l.segFound[i] || l.copied(id)
		if !found {
			l.segChecked[b] |= segShardMissing
		}
		switch {
		case found:
			if ok {
				delete(ls.segMissing, id)
				ls.listsDirty = true
			}
			if rn, ok := ls.readNeeds[id]; ok && rn.seg {
				delete(ls.readNeeds, id)
			}
		case ok && first > now:
			ls.segMissing[id] = now
			ls.listsDirty = true
		case ok:
		case ls.dataMissingLen() < share:
			ls.segMissing[id] = now
			ls.listsDirty = true
		default:
			over++
		}
	}
	ls.segOver[b] = over
}

// What checkSegs notes of a shard in lister.segChecked: whether it checked
// it, with its shard folder of log/ listed whole or not, and whether it
// found any of its segments nowhere.
const (
	segShardListed   = 1
	segShardUnlisted = 2
	segShardMissing  = 4
)

// copied reports whether the listing holds an identification of a copy of
// the segment id under another name, in a shard folder it can list now, as
// the sentinel counts one (lister.copyOf): a misnamed file is used exactly
// as if it were correctly named (F-019), any copy of an object being that
// object (F-021), and Read reads it (segmentBytes; the main Claude
// session's decision G12 of 2026-12-15). One in a folder that cannot be
// listed now does not count, as a segment in such a shard folder of its
// own does not.
func (l *lister) copied(id wire.ObjectID) bool {
	present, _ := l.copyOf(l.places(), id)
	return present
}

// endSegs ends a listing of log/ that checked the segments of
// location-0x03 entries, with there the shard folders it found: the
// segments of each shard whose folder it did not find, gone, are missing;
// each shard in which the listing found a segment nowhere is checked again,
// so a segment whose copy sits in a folder listed after its own shard
// folder, as a "<xx> (1)" that a sync client made beside "<xx>", or a
// folder past the budget of folders, counts as found by it (copied); at a
// full listing, a segment that no kept head names any more, and that Read
// did not hand over, loses its time, but while the tree does not hold the
// records of every seen segment (seenSet.anyUnmerged), as endPacks does;
// and a shard with no segment to check counts none past the share.
func (l *lister) endSegs(there func(shard string) bool) {
	ls := l.ls
	if l.segFound != nil {
		for lo := 0; lo < len(ls.segNeeds); {
			b := ls.segNeeds[lo][0]
			_, hi := ls.segShard(b)
			if !there(shardNames[b]) {
				l.checkSegs(b, false)
			}
			lo = hi
		}
		for b, c := range l.segChecked {
			if c&segShardMissing != 0 {
				l.checkSegs(byte(b), c&segShardListed != 0)
			}
		}
	}
	if l.full && !l.set.anyUnmerged() {
		for id := range ls.segMissing {
			if _, ok := slices.BinarySearchFunc(ls.segNeeds, id, compareIDs); !ok {
				delete(ls.segMissing, id)
				ls.listsDirty = true
			}
		}
	}
	for b := range ls.segOver {
		if lo, hi := ls.segShard(byte(b)); lo == hi {
			ls.segOver[b] = 0
		}
	}
}
