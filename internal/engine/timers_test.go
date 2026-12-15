// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// junkID returns the object id of the junk file named what.
func junkID(what string) wire.ObjectID {
	sum := sha256.Sum256([]byte(what))
	return wire.ObjectID(sum[:wire.ObjectIDSize])
}

// plantJunk plants n files of junk at well-formed names of log/, in shard
// folders other than skip's, or of keys/ when keys is set (F-013 to F-015),
// none of whose bytes hash to its name, so each is not delivered (F-018);
// it returns their names relative to the vault folder.
func plantJunk(t *testing.T, root, skip, tag string, keys bool, n int) []string {
	t.Helper()
	var names []string
	for i := 0; len(names) < n; i++ {
		id := junkID(fmt.Sprintf("%s %d", tag, i))
		name := format.SegmentPath(id)
		if keys {
			name = format.KeyFilePath(uint64(7+i), id)
		} else if id.Shard() == skip {
			continue
		}
		plantFile(t, root, name, []byte("junk at a well-formed name: "+name))
		names = append(names, name)
	}
	return names
}

// notDeliveredIn returns the entries of t's files not delivered whose names
// begin with prefix.
func notDeliveredIn(t *state.Timers, prefix string) []state.NotDeliveredFile {
	var out []state.NotDeliveredFile
	for _, nd := range t.NotDelivered {
		if strings.HasPrefix(nd.Name, prefix) {
			out = append(out, nd)
		}
	}
	return out
}

// lowShares returns the default S4-10 shares of o with those edit sets.
func lowShares(o *Options, edit func(*timerShares)) *timerShares {
	sh := defaultTimerShares(o.tableCaps())
	edit(&sh)
	return &sh
}

// wantTimersShare fails t unless Status counts count files not delivered
// and over past S4-10's share, and timers keeps keys entries of keys/ and
// logs of log/.
func wantTimersShare(t *testing.T, x *sentFix, when string, count, over, keys, logs int) {
	t.Helper()
	st := x.v.Status()
	tm := loadTimers(t, x.o.StateRoot, x.lv.tv.ID)
	k, l := len(notDeliveredIn(tm, "keys/")), len(notDeliveredIn(tm, "log/"))
	t.Logf("%s: Status counts %d not delivered and %d past the share; timers keeps %d of keys/ and %d of log/", when, st.Waiting.NotDelivered.Count, st.Overflow.Timers, k, l)
	if st.Waiting.NotDelivered.Count != count || st.Overflow.Timers != over || k != keys || l != logs {
		t.Fatalf("%s: Status counts %d not delivered and %d past the share, timers keeps %d of keys/ and %d of log/; want %d, %d, %d and %d",
			when, st.Waiting.NotDelivered.Count, st.Overflow.Timers, k, l, count, over, keys, logs)
	}
}

// TestTimersKeepSentinelClocks checks S4-10, the budget of timers (the
// slice 4 plan's 5.7 and its 6.6; the shape of the revised design of the
// plan's sub-step 8, which the main Claude session's decision D7 of
// 2026-12-14 takes), with the share of unknown names of
// timers.NotDelivered lowered to 4 entries:
//   - junk at well-formed names, three files of log/ and three of keys/,
//     fills the share: the three key files, read first (F-212), and one
//     file of log/ keep first-seen times, and Status counts the other two
//     past the share (Overflow.Timers), with no time; two more junk key
//     files, after a restart, keep none either, and Open succeeds, where an
//     unbounded list past state's cap of 2^20 entries stopped every Open
//     (state.ErrOverCap; the note of 2026-12-12 beside the plan's sub-step
//     8);
//   - a seen segment then cut short at its name (F-018), which the full
//     share passes over, keeps no F-188 entry and is counted past the
//     share, and still turns the view report-only 24 hours after its row's
//     first-missing time and not a minute before (F-222's grace): the file
//     passed over marks the one row it could hold;
//   - another seen segment's file removed while the share is full turns the
//     view report-only at once: the junk past the share holds no deletion
//     back (finding timers-overflow-global-unknown-place of the check of the
//     design of sub-step 8); report-only ends once it is back;
//   - junk put at the name of the key file this device records, the newest
//     of the current key, keeps a first-seen time though the share is full,
//     a protected clock, so the older vault shows 24 hours after it and not
//     a minute before (F-223's 24-hour rule, design 7.1);
//   - the share's bytes: with the share lowered to two entries' worth of
//     bytes, two of three junk files of log/ keep a time;
//   - the other kinds, with their shares lowered to 2: a timers file
//     holding three entries of each, as an earlier build could leave, keeps
//     at the next Open the two oldest of each, and Status counts the six
//     dropped, one of each kind. Withholding judges Withheld at Open
//     (F-233), and the presence of packs DataMissing (design 5.7), so their
//     entries are three tags that a merged segment's seen list names
//     withheld and three packs that files the segment puts name, which
//     packs/ does not hold, as an earlier build would have found them, not
//     junk, which those checks rightly drop (the main Claude session's
//     decision E1 of 2026-12-14): each check keeps the two oldest, Status
//     counting them withheld or missing, and finds the third again past
//     the share, which Status counts once. The orphan clock judges
//     OrphanRoots at Open too (design 5.3.1), so, as E1 arranges those two,
//     its entries are three orphan roots, folders the segment puts under
//     folders that have no version (F-207): the clock keeps the two oldest,
//     each released at Open, an hour and Open's whole full listing having
//     passed since its first sight, and finds the third again past the
//     share, which keeps no time and waits, and which Status counts once.
//     The listing of log/ judges WaitingForKey at Open too (the plan's
//     sub-step 10, part 10.5), so its entries are three segments in log/
//     under a key the device does not hold (F-187), not junk, which the
//     listing rightly drops: it keeps the two oldest, Status counting them
//     waiting for a key, and finds the third again past the share, which
//     Status counts once;
//   - shard folders that cannot be listed while the share, lowered to 2,
//     is full: the fixture's shard folder keeps its first-seen time, a
//     protected clock, which F-188's count in Status reads, past the grace
//     24 hours after it, while the sentinel turns the view report-only 24
//     hours after the rows' first-missing time; and a shard folder renamed
//     "<xx> (1)", a name of another kind, keeps no time, is counted past
//     the share, and keeps its entry, so its rows wait their 24 hours
//     (finding shard-folder-clock-untested of the review of the plan's
//     sub-step 8, parts 3 and 4);
//   - a wrong password while a junk key file above the mark is past the
//     share, lowered to 1: the file keeps no first-seen time, and the
//     password gets format.ErrUnlock at Unlock and at Open, at once and 25
//     hours on, never a wait; the right password then opens (finding
//     wrong-password-waits-while-share-full, the same review).
//
// F-222 and F-223, whose report-only and older vault the test checks, stay
// in ci/rules-later.txt until slice 5, so it cites F-188, whose first-seen
// times the share keeps or drops, and F-018, the files not delivered at
// well-formed names that fill it, the closest rules it checks in full
// (decision Q7), and F-078, the one refusal of a wrong password.
//
// Rules: F-188, F-018, F-078.
// Break it by: keep the oldest not-delivered times within the share
// whatever they are for, the recorded key file's competing with junk and a
// file passed over marking no row (the cut-short segment turns report-only
// at once, and the recorded key file's name keeps no time); or count a file
// passed over as a place that could hold any seen segment (the removal is
// not report-only at once); or give every unknown name a time (the junk
// counts 6 not delivered and none past the share, the bytes case 3 and
// none, and the shard folders' and wrong-password cases find no share
// full); or bound the share by its entries alone, not their bytes (the
// bytes case keeps three); or drop no entry of the other kinds (the other
// kinds' case keeps three of each); or count a withheld tag or a missing
// pack that the share dropped at Open both as dropped and as found past
// the share (the other kinds' case counts 8); or count an orphan root that
// the share dropped at Open both so (the other kinds' case counts 7); or
// count a segment waiting for a key that the share dropped at Open both so
// (the other kinds' case counts 7); or
// run the orphan clock at refreshes only, not at Open (the other kinds'
// case: the two oldest roots wait, and Status counts 5); or give a shard
// folder of a shard name a first-seen time only within the share (the
// shard folders' case: the fixture's folder keeps no time); or drop the
// entry of a shard folder that cannot be listed when its time does not fit
// the share (the shard folders' case: the renamed folder's rows are
// report-only at once); or give a key file that keeps no first-seen time
// the time now when a password opens nothing (the wrong-password case
// waits).
func TestTimersKeepSentinelClocks(t *testing.T) {
	t.Run("the share of unknown names, a cut-short segment, a removal and a recorded key file", func(t *testing.T) {
		x := newSentFix(t, "timers share", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.names = 4 })
		})
		plantJunk(t, x.root, x.shard, "junk of log/", false, 3)
		plantJunk(t, x.root, x.shard, "junk of keys/", true, 3)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		wantTimersShare(t, x, "junk", 4, 2, 3, 1)

		// Two more junk key files, past the share, and a restart.
		plantJunk(t, x.root, x.shard, "more junk of keys/", true, 2)
		x.clock.Advance(time.Minute)
		x.restart()
		wantTimersShare(t, x, "more junk key files, after a restart", 4, 4, 3, 1)

		// A seen segment cut short at its name while the share is full.
		plantFile(t, x.root, "log/"+x.file(0), x.segs[0][:len(x.segs[0])/2])
		x.bumpFolder(x.shard)
		x.clock.Advance(time.Minute)
		cut := x.clock.Now()
		mustRefresh(t, x.v)
		if _, ok := firstSeenOf(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), "log/"+x.file(0)); ok {
			t.Error("the seen segment's file cut short past the share has an F-188 entry; want none")
		}
		wantTimersShare(t, x, "a seen segment cut short", 4, 5, 3, 1)
		x.rowTime(0, cut)
		x.report("a seen segment cut short past the share", false, 0)

		// Another seen segment's file removed while the share is full.
		removeFile(t, x.root, "log/"+x.file(1))
		x.bumpFolder(x.shard)
		x.clock.Advance(time.Minute)
		mustRefresh(t, x.v)
		x.report("another seen segment's file removed while the share is full", true, 1)
		plantFile(t, x.root, "log/"+x.file(1), x.segs[1])
		x.bumpFolder(x.shard)
		x.clock.Advance(time.Minute)
		mustRefresh(t, x.v)
		x.report("the removed file back", false, 0)

		// Junk at the name of the key file this device records.
		kf := format.KeyFilePath(0, wire.ObjectIDOf(x.lv.kf0))
		plantFile(t, x.root, kf, []byte("junk at the recorded key file's name"))
		x.clock.Advance(time.Minute)
		recorded := x.clock.Now()
		mustRefresh(t, x.v)
		if got, ok := firstSeenOf(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), kf); !ok || !got.Equal(recorded) {
			t.Errorf("timers gives %s, the recorded key file's name, the first-seen time %v (%v) while the share is full; want %v, a protected clock", kf, got, ok, recorded)
		}
		wantTimersShare(t, x, "junk at the recorded key file's name", 5, 5, 4, 1)
		if st := x.v.Status(); st.OlderVault != nil {
			t.Errorf("at once, Status shows an older vault %+v; want none for 24 hours", *st.OlderVault)
		}

		// The cut-short segment's 24 hours, then the key file's.
		x.at(cut, x.o.Limits.Grace-time.Minute)
		x.report("a minute before 24 hours after the cut", false, 0)
		x.at(cut, x.o.Limits.Grace)
		x.report("24 hours after the cut", true, 1)
		for _, step := range []struct {
			d     time.Duration
			older bool
		}{{x.o.Limits.Grace - time.Minute, false}, {x.o.Limits.Grace, true}} {
			x.at(recorded, step.d)
			st := x.v.Status()
			t.Logf("%v after junk at the recorded key file's name: older vault %v", step.d, st.OlderVault != nil)
			if got := st.OlderVault != nil; got != step.older || hasStop(st, StopOlderVault) != step.older {
				t.Errorf("%v after junk at the recorded key file's name: Status shows an older vault: %v (%+v); want %v", step.d, got, st.OlderVault, step.older)
			}
		}
	})

	t.Run("the share's bytes", func(t *testing.T) {
		x := newSentFix(t, "timers share bytes", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.nameBytes = 2 * nameCost(format.SegmentPath(wire.ObjectID{})) })
		})
		plantJunk(t, x.root, x.shard, "junk of log/", false, 3)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		wantTimersShare(t, x, "three junk files, two entries' worth of bytes", 2, 1, 0, 2)
	})

	t.Run("the other kinds", func(t *testing.T) {
		x := newSentFix(t, "timers other kinds", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) {
				sh.waitingForKey, sh.dataMissing, sh.withheld, sh.orphanRoots, sh.waitingRuns, sh.unreadable = 2, 2, 2, 2, 2, 2
			})
		})
		// Withholding judges Withheld, and the presence of packs
		// DataMissing, at each listing, Open's included (F-233, design 5.7;
		// sub-step 8's parts 6 and 7), so each entry of them is one those
		// checks keep: a tag that a merged segment's seen list names at a
		// sequence number no delivered segment reaches (F-108), and a pack
		// that a file the segment puts names, which packs/ does not hold
		// (F-023), the packs in ascending order of object id, as timers
		// keeps them. The orphan clock judges OrphanRoots at each listing,
		// Open's included (design 5.3.1; sub-step 8's part 8), so, as the
		// main Claude session's decision E1 of 2026-12-14 arranges the
		// other two, each entry of it is an orphan root the segment makes:
		// a folder whose parent id names a node with no version (F-207), by
		// that node and parent id, in ascending order of node, as timers
		// keeps them. That segment, of a tag of its own, merges at the Open
		// below.
		withheld := []format.SeenEntry{{Tag: [16]byte{0xf1}, Seq: 5}, {Tag: [16]byte{0xf2}, Seq: 5}, {Tag: [16]byte{0xf3}, Seq: 5}}
		packs := []wire.ObjectID{junkID("other kinds pack 0"), junkID("other kinds pack 1"), junkID("other kinds pack 2")}
		slices.SortFunc(packs, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
		recs := []format.Record{folderPut(0xf0, 1, 1)}
		for i, id := range packs {
			recs = append(recs, packPut(0xf0, byte(2+i), id))
		}
		roots := make([]state.OrphanRoot, 3)
		for i := range roots {
			n, parent := byte(5+i), byte(0x15+i)
			recs = append(recs, orphanPut(0xf0, n, parent))
			roots[i] = state.OrphanRoot{Node: [16]byte{0xf0, n}, Parent: [16]byte{0xf0, parent}}
		}
		seg := segmentSeen(x.lv.tv, x.lv.k1, 0xf0, 1, [32]byte{}, withheld, recs...)
		plantFile(t, x.root, "log/"+segName(seg), seg)
		// Three segments under K9, a key this device does not hold, each of
		// a tag of its own, which the listing classes waiting for their key
		// (F-187), in ascending order of object id, as timers keeps them.
		k9 := x.lv.tv.newKey(0)
		var waits []wire.ObjectID
		for i := range 3 {
			b := x.lv.tv.segmentOf(k9, byte(0xe1+i), 1, [32]byte{}, folderPut(byte(0xe1+i), 1, 1))
			plantFile(t, x.root, "log/"+segName(b), b)
			waits = append(waits, wire.ObjectIDOf(b))
		}
		slices.SortFunc(waits, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
		x.v.Close()
		d, err := state.Open(x.o.StateRoot, x.lv.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		tm, err := d.LoadTimers()
		if err != nil {
			t.Fatal(err)
		}
		// Three of each kind, the newest first, so the two oldest are the
		// last two.
		for i := range 3 {
			at := fakeEpoch.Add(time.Duration(3-i) * time.Hour).UnixNano()
			id := junkID(fmt.Sprint("other kinds ", i))
			tm.WaitingForKey = append(tm.WaitingForKey, state.WaitingSegment{ObjectID: waits[i], KeyID: k9.ID, FirstSeen: at})
			tm.DataMissing = append(tm.DataMissing, state.MissingObject{ObjectID: packs[i], FirstSeen: at})
			tm.Withheld = append(tm.Withheld, state.WithheldTag{Tag: withheld[i].Tag, Seq: withheld[i].Seq, FirstSeen: at})
			roots[i].FirstSeen = at
			tm.OrphanRoots = append(tm.OrphanRoots, roots[i])
			tm.WaitingRuns = append(tm.WaitingRuns, state.WaitingRun{Tag: id, FirstSeen: at})
			tm.UnreadableKeyFiles = append(tm.UnreadableKeyFiles, state.UnreadableKeyFile{ObjectID: id, FirstSeen: at})
		}
		if err := d.SaveTimers(tm); err != nil {
			t.Fatal(err)
		}
		d.Close()
		// Withholding and the presence of packs set a first-seen time ahead
		// of the clock to now, as after the clock went back (design 6.4), so
		// the clock is put past the planted times.
		x.clock.Set(fakeEpoch.Add(4 * time.Hour))
		x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
		tm = loadTimers(t, x.o.StateRoot, x.lv.tv.ID)
		oldest := []time.Time{fakeEpoch.Add(2 * time.Hour), fakeEpoch.Add(time.Hour)}
		for _, kind := range []struct {
			name  string
			times []int64
		}{
			{"WaitingForKey", firsts(tm.WaitingForKey, func(x state.WaitingSegment) int64 { return x.FirstSeen })},
			{"DataMissing", firsts(tm.DataMissing, func(x state.MissingObject) int64 { return x.FirstSeen })},
			{"Withheld", firsts(tm.Withheld, func(x state.WithheldTag) int64 { return x.FirstSeen })},
			{"OrphanRoots", firsts(tm.OrphanRoots, func(x state.OrphanRoot) int64 { return x.FirstSeen })},
			{"WaitingRuns", firsts(tm.WaitingRuns, func(x state.WaitingRun) int64 { return x.FirstSeen })},
			{"UnreadableKeyFiles", firsts(tm.UnreadableKeyFiles, func(x state.UnreadableKeyFile) int64 { return x.FirstSeen })},
		} {
			t.Logf("after Open, timers keeps %d entries of %s, first seen %v", len(kind.times), kind.name, kind.times)
			ok := len(kind.times) == len(oldest)
			for i := 0; ok && i < len(oldest); i++ {
				ok = kind.times[i] == oldest[i].UnixNano()
			}
			if !ok {
				t.Errorf("after Open, timers keeps %d entries of %s, first seen %v; want the two oldest, %v", len(kind.times), kind.name, kind.times, oldest)
			}
		}
		st := x.v.Status()
		t.Logf("Status counts %d past the shares, %d tags withheld and %d packs missing", st.Overflow.Timers, st.Waiting.Withheld.Count, st.Waiting.DataMissing.Count)
		if n := st.Overflow.Timers; n != 6 {
			t.Errorf("Status counts %d past the shares; want 6, one of each kind", n)
		}
		// The entries of Withheld and DataMissing were judged at Open, not
		// merely kept as loaded: withholding holds the two oldest tags
		// withheld, and the presence of packs the two oldest packs missing.
		if n := st.Waiting.Withheld.Count; n != 2 {
			t.Errorf("Status counts %d tags withheld; want 2, the two whose times timers keeps", n)
		}
		if n := st.Waiting.DataMissing.Count; n != 2 {
			t.Errorf("Status counts %d packs missing; want 2, the two whose times timers keeps", n)
		}
		if n := st.Waiting.ForKey.Count; n != 2 {
			t.Errorf("Status counts %d segments waiting for a key; want 2, the two whose times timers keeps", n)
		}
		// The orphan clock judged OrphanRoots at Open too: the two roots
		// whose times timers keeps are released, an hour and Open's whole
		// full listing having passed since their first sight, and the
		// third, past the share, keeps no time and waits.
		for i, r := range roots {
			view, ok := x.v.Snapshot().Node(format.NodeID(r.Node))
			t.Logf("orphan root %d: shown %v, in Recovered %v, waiting %v", i, view.Shown, view.InRecovered, view.Waiting)
			if want := i > 0; !ok || view.InRecovered != want || view.Waiting == want {
				t.Errorf("after Open, orphan root %d is in the view %v, in Recovered %v, waiting %v; want it released %v", i, ok, view.InRecovered, view.Waiting, want)
			}
		}
	})

	t.Run("shard folders that cannot be listed while the share is full", func(t *testing.T) {
		// A shard folder of a shard name keeps its first-seen time though
		// the share is full, a protected clock, which F-188's count in
		// Status reads; the sentinel reads the folder's entry, not its time.
		x := newSentFix(t, "timers shard folder", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.names = 2 })
		})
		plantJunk(t, x.root, x.shard, "junk of log/", false, 3)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		wantTimersShare(t, x, "junk", 2, 1, 0, 2)
		x.set(x.closed, x.shard, true)
		x.bumpFolder(x.shard)
		x.clock.Advance(time.Minute)
		closed := x.clock.Now()
		mustRefresh(t, x.v)
		folder := "log/" + x.shard + "/"
		if got, ok := firstSeenOf(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), folder); !ok || !got.Equal(closed) {
			t.Errorf("timers gives %s, a shard folder of a shard name that cannot be listed, the first-seen time %v (%v) while the share is full; want %v, a protected clock", folder, got, ok, closed)
		}
		wantTimersShare(t, x, "its shard folder unlistable", 3, 1, 0, 3)
		x.rowTimes(closed)
		for _, step := range []struct {
			d    time.Duration
			past int
			ro   bool
			n    int
		}{{x.o.Limits.Grace - time.Minute, 2, false, 0}, {x.o.Limits.Grace, 3, true, 3}} {
			x.at(closed, step.d)
			if w := x.v.Status().Waiting.NotDelivered; w.Count != 3 || w.PastGrace != step.past {
				t.Errorf("%v after the folder could not be listed: Status counts %d not delivered, %d past the grace; want 3 and %d, the folder among them at 24 hours", step.d, w.Count, w.PastGrace, step.past)
			}
			x.report(fmt.Sprintf("%v after the folder could not be listed", step.d), step.ro, step.n)
		}

		// A shard folder of another name past the share keeps no time and is
		// counted past it, and its entry stays, so the rows that its name
		// could hold wait their 24 hours (foldersOut).
		y := newSentFix(t, "timers renamed folder", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.names = 2 })
		})
		plantJunk(t, y.root, y.shard, "junk of log/", false, 2)
		y.clock.Advance(y.o.Limits.FullListing)
		mustRefresh(t, y.v)
		renamed := y.shard + " (1)"
		renameFile(t, y.root, "log/"+y.shard, "log/"+renamed)
		y.set(y.closed, renamed, true)
		y.clock.Advance(time.Minute)
		moved := y.clock.Now()
		mustRefresh(t, y.v)
		if got, ok := firstSeenOf(loadTimers(t, y.o.StateRoot, y.lv.tv.ID), "log/"+renamed+"/"); ok {
			t.Errorf("timers gives log/%s/, a shard folder of another name past the share, the first-seen time %v; want none", renamed, got)
		}
		y.rowTimes(moved)
		y.report("its shard folder renamed and unlistable, past the share", false, 0)
		wantTimersShare(t, y, "its shard folder renamed and unlistable", 2, 1, 0, 2)
		y.at(moved, y.o.Limits.Grace-time.Minute)
		y.report("a minute before 24 hours", false, 0)
		y.at(moved, y.o.Limits.Grace)
		y.report("24 hours after", true, 3)
	})

	t.Run("a wrong password while a junk key file is past the share", func(t *testing.T) {
		// Junk past the share keeps no first-seen time; a key file above the
		// mark that keeps none counts as past the grace, so a wrong password
		// gets format's one refusal at Open and at Unlock, not a wait (F-078;
		// finding wrong-password-waits-while-share-full).
		x := newSentFix(t, "timers wrong password", func(o *Options, _ string) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.names = 1 })
		})
		plantJunk(t, x.root, x.shard, "junk of log/", false, 1)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		key := plantJunk(t, x.root, x.shard, "junk of keys/ above the mark", true, 1)[0]
		x.clock.Advance(time.Minute)
		mustRefresh(t, x.v)
		planted := x.clock.Now()
		if got, ok := firstSeenOf(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), key); ok {
			t.Fatalf("timers gives %s, junk past the share, the first-seen time %v; want none", key, got)
		}
		wrong := Unlocker{Password: []byte("not a password of this vault"), VaultID: x.lv.tv.ID}
		refused := func(how string, err error) {
			t.Helper()
			t.Logf("%s: %v", how, err)
			if wire.ClassOf(err) == wire.Waiting || !errors.Is(err, format.ErrUnlock) {
				t.Errorf("%s gives %v; want format.ErrUnlock, not an error of class Waiting", how, err)
			}
		}
		for _, d := range []time.Duration{0, x.o.Limits.Grace + time.Hour} {
			x.clock.Set(planted.Add(d))
			refused(fmt.Sprintf("Unlock with a wrong password %v after the junk key file", d), x.v.Unlock(t.Context(), wrong))
		}
		x.v.Close()
		for _, d := range []time.Duration{0, x.o.Limits.Grace + time.Hour} {
			x.clock.Set(planted.Add(d))
			_, err := Open(t.Context(), x.wrap(), wrong, x.o)
			refused(fmt.Sprintf("Open with a wrong password %v after the junk key file", d), err)
		}
		x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	})
}

// firsts returns the first-seen times of list, in its order.
func firsts[T any](list []T, first func(T) int64) []int64 {
	var out []int64
	for _, x := range list {
		out = append(out, first(x))
	}
	return out
}
