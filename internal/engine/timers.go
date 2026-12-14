// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"cmp"
	"slices"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// The budget of timers, S4-10 of the slice 4 plan (its 5.7), with the shape
// and figures of the revised design of the plan's sub-step 8, as the main
// Claude session's decision D7 of 2026-12-14 takes them [judgement for each
// figure; the dated note beside the plan's 5.7 gives what a save at them
// allocates]. Anyone who can write the vault folder decides how many files
// are not delivered or not ready, so timers.NotDelivered would grow without
// bound, past state's cap of 2^20 entries (state.ErrOverCap), which stopped
// every Open. So:
//   - protected clocks never give way: the not-delivered time of a key file
//     at the name of a key file this device records, which decides an older
//     vault (F-223; keyKeeper.exempt keeps its row whatever S4-11's cap), the
//     not-ready time of a shard folder of log/ or packs/ of a shard name, at
//     most 256 of each, which F-188's count in Status reads
//     (Status.Waiting.NotDelivered), and the first-missing time of each seen
//     row, kept in sentinel/xx up to state's cap (sentinel.go). The sentinel
//     reads no folder's time: it reads the folder's entry among the session's
//     unlisted folders, which a shard folder of any name that cannot be
//     listed keeps with a time or without one (lister.notReady,
//     lister.foldersOut; finding shard-folder-clock-untested of the review of
//     the plan's sub-step 8, parts 3 and 4);
//   - every other name of timers.NotDelivered, a file of keys/ or log/ or a
//     shard folder of another name, is an unknown name, and they share one
//     budget, timerShares.names entries and timerShares.nameBytes bytes, each
//     counting nameCost: the oldest first-seen times are kept, a new entry
//     taking a time only while it fits, so the newest are dropped first; an
//     entry past the share keeps no time, is counted in
//     Status.Overflow.Timers, and takes one once room frees and a listing or
//     a key-file pass finds it again. A file of log/ past the share keeps no
//     entry at all (lister.passOver) and marks only the one seen row it could
//     hold, so junk elsewhere never holds back a deletion's report;
//   - the other kinds, which slice 4 does not fill yet (the plan's sub-steps
//     8 to 10 and slice 6 do), each keep the oldest first-seen times within a
//     share of their own (timerShares.fit), so no save of timers passes
//     state's caps whatever fills them, what goes being counted too;
//   - timers.Withheld, DataMissing and OrphanRoots, which withholding, the
//     presence of packs and the orphan clock fill (lister.withhold,
//     lister.checkPacks, lister.tickOrphans; the plan's sub-step 8, parts 6
//     to 8), keep to their shares as those checks add a tag, a pack or a
//     root, one past the share keeping no time and counted; fit cuts them
//     as timers loads too, the oldest kept, and a tag, pack or root that cut
//     drops is counted once its check finds it again, not as dropped
//     (fitTimers).

// timerShares holds S4-10's shares of timers.
type timerShares struct {
	// names and nameBytes bound the entries of unknown names of
	// timers.NotDelivered, counted by nameCost.
	names, nameBytes int
	// waitingForKey, dataMissing, withheld, orphanRoots, waitingRuns and
	// unreadable bound the entries of timers.WaitingForKey, DataMissing,
	// Withheld, OrphanRoots, WaitingRuns and UnreadableKeyFiles.
	// waitingForKey is the most rows by object id that S4-11's table of
	// log/ keeps (tableCaps.segBytes over namedRowCost): a segment waiting
	// for its key gets a time only while that table keeps its row.
	waitingForKey, dataMissing, withheld, orphanRoots, waitingRuns, unreadable int
}

// nameEntryCost is what an entry of an unknown name of timers.NotDelivered
// counts toward timerShares.nameBytes besides its name: more than what the
// session holds for it, an arrival (64 bytes) under its name in a map, or a
// key file's time in timers' form [judgement, the revised design's figure].
const nameEntryCost = 160

// nameCost is what an entry of the unknown name name counts.
func nameCost(name string) int { return nameEntryCost + len(name) }

// defaultTimerShares returns the shares outside tests, with caps the caps of
// S4-11 that this session keeps to.
func defaultTimerShares(caps tableCaps) timerShares {
	return timerShares{
		names: 1 << 16, nameBytes: 2 << 20,
		waitingForKey: caps.segBytes / namedRowCost, dataMissing: 1 << 14,
		withheld: 1 << 16, orphanRoots: 1 << 16, waitingRuns: 1 << 16, unreadable: 1 << 16,
	}
}

// timerShares returns the shares this session keeps to.
func (o *Options) timerShares() timerShares {
	if o.shares != nil {
		return *o.shares
	}
	return defaultTimerShares(o.tableCaps())
}

// shareUse is what entries of unknown names take of the share: n entries
// counting bytes.
type shareUse struct {
	n, bytes int
}

// add counts the entry of the unknown name name.
func (u *shareUse) add(name string) {
	u.n++
	u.bytes += nameCost(name)
}

// sub lets go of the entry of the unknown name name.
func (u *shareUse) sub(name string) {
	u.n--
	u.bytes -= nameCost(name)
}

// fits reports whether one more entry of the unknown name name fits the
// share beside what used take of it.
func (sh timerShares) fits(name string, used ...shareUse) bool {
	n, b := 1, nameCost(name)
	for _, u := range used {
		n += u.n
		b += u.bytes
	}
	return n <= sh.names && b <= sh.nameBytes
}

// shardFolderEntry reports whether name, an entry of timers.NotDelivered,
// is a shard folder of log/ or packs/ of a shard name (F-013, F-014), one of
// S4-10's protected clocks.
func shardFolderEntry(name string) bool {
	for _, kind := range []string{"log/", "packs/"} {
		if rest, ok := strings.CutPrefix(name, kind); ok {
			shard, ok := strings.CutSuffix(rest, "/")
			return ok && isShardName(shard)
		}
	}
	return false
}

// listedUse returns what the entries of t.NotDelivered of log/ and packs/
// take of the share: every file, and every shard folder whose name is not a
// shard name. Open asks it before its listing session exists, which keeps
// them from then on (listSession.use).
func listedUse(t *state.Timers) shareUse {
	var u shareUse
	for _, nd := range t.NotDelivered {
		if (strings.HasPrefix(nd.Name, "log/") || strings.HasPrefix(nd.Name, "packs/")) && !shardFolderEntry(nd.Name) {
			u.add(nd.Name)
		}
	}
	return u
}

// fit returns t with each list of the kinds that slice 4 does not fill,
// and of timers.Withheld, DataMissing and OrphanRoots, within its share,
// the oldest first-seen times kept, in their order, and how many entries it
// dropped; t itself when every list is within its share, which costs no
// allocation.
func (sh timerShares) fit(t *state.Timers) (*state.Timers, int) {
	if len(t.WaitingForKey) <= sh.waitingForKey && len(t.DataMissing) <= sh.dataMissing &&
		len(t.Withheld) <= sh.withheld && len(t.OrphanRoots) <= sh.orphanRoots &&
		len(t.WaitingRuns) <= sh.waitingRuns && len(t.UnreadableKeyFiles) <= sh.unreadable {
		return t, 0
	}
	out := *t
	var n, cut int
	out.WaitingForKey, n = oldest(t.WaitingForKey, sh.waitingForKey, func(x state.WaitingSegment) int64 { return x.FirstSeen })
	cut += n
	out.DataMissing, n = oldest(t.DataMissing, sh.dataMissing, func(x state.MissingObject) int64 { return x.FirstSeen })
	cut += n
	out.Withheld, n = oldest(t.Withheld, sh.withheld, func(x state.WithheldTag) int64 { return x.FirstSeen })
	cut += n
	out.OrphanRoots, n = oldest(t.OrphanRoots, sh.orphanRoots, func(x state.OrphanRoot) int64 { return x.FirstSeen })
	cut += n
	out.WaitingRuns, n = oldest(t.WaitingRuns, sh.waitingRuns, func(x state.WaitingRun) int64 { return x.FirstSeen })
	cut += n
	out.UnreadableKeyFiles, n = oldest(t.UnreadableKeyFiles, sh.unreadable, func(x state.UnreadableKeyFile) int64 { return x.FirstSeen })
	cut += n
	return &out, cut
}

// oldest returns the share entries of list with the oldest first-seen
// times, the earlier in list first among equal ones, in list's order, and
// how many it dropped; list itself when it is within share.
func oldest[T any](list []T, share int, first func(T) int64) ([]T, int) {
	if len(list) <= share {
		return list, 0
	}
	order := make([]int, len(list))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(first(list[a]), first(list[b])) })
	keep := make([]bool, len(list))
	for _, i := range order[:max(share, 0)] {
		keep[i] = true
	}
	out := make([]T, 0, max(share, 0))
	for i, x := range list {
		if keep[i] {
			out = append(out, x)
		}
	}
	return out, len(list) - len(out)
}
