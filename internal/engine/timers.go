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
// of the revised design of the plan's sub-step 8, as the main Claude
// session's decision D7 of 2026-12-14 takes it, and the shares that a
// writer of the vault folder with no key can fill lowered under the owner's
// word of 2026-12-14 on S4-10's figures ("The clock file - lower its
// limits"), so that one changed save of timers with each of them full and
// the protected entries at the plan's scale allocates under 12 MiB
// [judgement for each figure; the dated notes beside the plan's 5.7 give
// what a save at them allocates]. Anyone who can write the vault folder
// decides how many files are not delivered or not ready, so
// timers.NotDelivered would grow without bound, past state's cap of 2^20
// entries (state.ErrOverCap), which stopped every Open. So:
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
//   - the other kinds, which slice 4 does not fill (slice 6 does), each keep
//     the oldest first-seen times within a share of their own
//     (timerShares.fit), so no save of timers passes state's caps whatever
//     fills them, what goes being counted too;
//   - timers.Withheld, DataMissing, WaitingForKey and OrphanRoots, which
//     withholding, the presence of packs, the listing of log/ and the orphan
//     clock fill (lister.withhold, lister.checkPacks, lister.waitForKeys,
//     lister.tickOrphans; the plan's sub-step 8, parts 6 to 8, and its
//     sub-step 10), keep to their shares as those checks add a tag, a pack,
//     a segment or a root, one past the share keeping no time and counted;
//     fit cuts them as timers loads too, the oldest kept, and a tag, pack,
//     segment or root that cut drops is counted once its check finds it
//     again, not as dropped (fitTimers);
//   - the identifications of misnamed files of log/ (timers.Misnamed), which
//     spare a copy its reading after a restart (design 5.4), are kept in the
//     session within S4-11's budget of rows (caps.go), and in timers only
//     within a share of their own, timerShares.misnamed entries and
//     timerShares.misnamedBytes bytes, each counting nameCost, those of the
//     least names (listSession.timers): a copy past it is read again, by
//     content, at the next Open (F-019), which costs time, not memory.
//
// A writer with no key can fill the share of unknown names, the
// identifications of misnamed files, WaitingForKey (segments under a key
// this device lacks), DataMissing (packs removed) and OrphanRoots (the
// segments that hold the parents' records removed), so those shares are the
// lowered ones. Withheld, WaitingRuns and UnreadableKeyFiles keep their
// shares as built: only a key holder's records or later slices fill them,
// and the shape of timers changes, one file per kind or a lighter save,
// before slice 6 fills them (the owner's word above).

// timerShares holds S4-10's shares of timers.
type timerShares struct {
	// names and nameBytes bound the entries of unknown names of
	// timers.NotDelivered, counted by nameCost.
	names, nameBytes int
	// misnamed and misnamedBytes bound the identifications of misnamed
	// files of log/ that timers.Misnamed keeps, counted by nameCost
	// (listSession.timers).
	misnamed, misnamedBytes int
	// waitingForKey, dataMissing, withheld, orphanRoots, waitingRuns and
	// unreadable bound the entries of timers.WaitingForKey, DataMissing,
	// Withheld, OrphanRoots, WaitingRuns and UnreadableKeyFiles.
	// waitingForKey is at most the rows by object id that S4-11's table of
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
// S4-11 that this session keeps to. The shares a writer with no key can
// fill are those of the revised design lowered under the owner's word of
// 2026-12-14: the unknown names' 65,536 entries and 2 MiB to 16,384 and
// 512 KiB, WaitingForKey's 16,384 to 4,096, DataMissing's 16,384 to 4,096
// and OrphanRoots' 65,536 to 4,096, and the identifications of misnamed
// files, which S4-11's 2 MiB of rows alone bounded, to 4,096 and 128 KiB.
// For the unknown names and the identifications, the bytes bind before the
// entries, an entry counting at least nameEntryCost [arithmetic]. Withheld,
// WaitingRuns and UnreadableKeyFiles keep the revised design's 65,536.
func defaultTimerShares(caps tableCaps) timerShares {
	return timerShares{
		names: 1 << 14, nameBytes: 512 << 10,
		misnamed: 1 << 12, misnamedBytes: 128 << 10,
		waitingForKey: min(caps.segBytes/namedRowCost, 1<<12), dataMissing: 1 << 12,
		withheld: 1 << 16, orphanRoots: 1 << 12, waitingRuns: 1 << 16, unreadable: 1 << 16,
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
func (u *shareUse) add(name string) { u.addCost(nameCost(name)) }

// addCost counts an entry of an unknown name that counts cost, its
// nameCost, for a name that is not built (keyFileTimers).
func (u *shareUse) addCost(cost int) {
	u.n++
	u.bytes += cost
}

// sub lets go of the entry of the unknown name name.
func (u *shareUse) sub(name string) {
	u.n--
	u.bytes -= nameCost(name)
}

// fits reports whether one more entry of the unknown name name fits the
// share beside what used take of it.
func (sh timerShares) fits(name string, used ...shareUse) bool {
	return sh.fitsCost(nameCost(name), used...)
}

// fitsCost reports whether one more entry of an unknown name that counts
// cost, its nameCost, fits the share beside what used take of it, for a
// name that is not built (keyFileTimers).
func (sh timerShares) fitsCost(cost int, used ...shareUse) bool {
	n, b := 1, cost
	for _, u := range used {
		n += u.n
		b += u.bytes
	}
	return n <= sh.names && b <= sh.nameBytes
}

// fitsMisnamed reports whether one more identification of the misnamed
// file name fits the share of timers.Misnamed beside what used take of it.
func (sh timerShares) fitsMisnamed(name string, used shareUse) bool {
	return used.n+1 <= sh.misnamed && used.bytes+nameCost(name) <= sh.misnamedBytes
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
// and of timers.Withheld, DataMissing, WaitingForKey and OrphanRoots,
// within its share, the oldest first-seen times kept, in their order, and
// how many entries it dropped; t itself when every list is within its
// share, which costs no allocation.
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
