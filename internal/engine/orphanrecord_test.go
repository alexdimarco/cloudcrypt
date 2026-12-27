// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// TestOrphanClockLetsGoOfStartTree checks that the tree Open's listing
// starts from is let go while that listing merges, also while timers holds
// a spell of roots past the share, the orphan clock keeping instead the
// record of the roots that tree reported, which its first run reads (the
// main Claude session's decision J80 of 2026-12-26, cause G1 of the
// analysis of the orphans case at 1.2 million versions of that date: under
// decision G20 that tree was held through the listing while a spell
// lasted, 16.8 MiB of its pages at the year's scale; decision G2). In the
// orphan clock's vault of the roots C1 and C2, S4-10's share of the kind
// lowered to one, so that C2 is past it: 69 minutes on both show under
// Recovered; the session closes, P1's segment arrives, and an Open 75
// minutes on, whose listing merges it, so that C1 goes home:
//   - as that listing of packs/ ends, after its merge of log/ and before the
//     clock's first run, the tree the listing started from, which the seam
//     Options.startTree names by a weak pointer, is let go (runtime.GC, at
//     most gcTries times);
//   - after the Open, C2 has taken C1's room with the spell's time, since
//     the tree the listing started from reported it, and stays under
//     Recovered; timers keeps C2's first sight and no spell.
//
// F-210 and F-023 are cited as TestOrphanReleasedAfterHourAndFullListing
// cites them, a weak citation as decision Q7 allows: no rule covers what
// the engine holds in memory while Open's listing merges.
//
// Rules: F-210, F-023.
// Break it by: hold the tree Open's listing starts from while a spell
// lasts, as decision G20 did (listSession.startFrom keeping t: it is
// reachable as the listing of packs/ ends); or keep no record of it
// (startFrom keeping none: C2 takes the time now and waits after the Open).
func TestOrphanClockLetsGoOfStartTree(t *testing.T) {
	var mu sync.Mutex
	var start weak.Pointer[tree.Snapshot]
	var armed, ended, held bool
	x := newOrphanFix(t, "orphan clock lets go of the start tree", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
		o.startTree = func(w weak.Pointer[tree.Snapshot]) {
			mu.Lock()
			defer mu.Unlock()
			if armed {
				start = w
			}
		}
		o.countFolders = func(c folderCounts) {
			mu.Lock()
			defer mu.Unlock()
			if armed && !ended && c.kind == store.KindPack {
				ended, held = true, !letGo(start)
			}
		}
	})
	t0 := fakeEpoch
	x.at(69 * time.Minute)
	x.released("69 minutes on", orphanC1, orphanC2)
	x.over("69 minutes on", 1, t0)
	x.v.Close()
	plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
	x.clock.Set(t0.Add(75 * time.Minute))
	mu.Lock()
	armed = true
	mu.Unlock()
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	mu.Lock()
	named, didEnd, wasHeld := start != weak.Pointer[tree.Snapshot]{}, ended, held
	armed = false
	mu.Unlock()
	switch {
	case !named || !didEnd:
		t.Fatalf("the Open 75 minutes on named the tree its listing starts from: %v, and ended a listing of packs/: %v; want both", named, didEnd)
	case wasHeld:
		t.Errorf("during a spell of roots past the share, the tree the Open's listing started from is reachable after %d collections as that listing of packs/ ends, after its merge; want it let go, the clock keeping the record of its roots (decision J80)", gcTries)
	}
	x.home("after the Open, P1's segment merged", orphanC1)
	x.released("after the Open, C2 in C1's room", orphanC2)
	x.holds("after the Open", t0.Add(75*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.over("after the Open", 0, time.Time{})
	x.wroteNothing()
}

// manyRoots is a vault of the record's tests: 2,000 orphan roots, the
// folders {O, 1, i}, under 100 folders that have no version, {O, 2, i mod
// 100}, S4-10's share of the kind lowered to 16, its session opened at the
// clock's epoch, so that the 16 least roots keep a time and the others
// share the spell's, which begins then.
type manyRoots struct {
	t     *testing.T
	lv    *listingVault
	o     Options
	clock *fakeClock
	f     *store.Folder
	v     *Vault
	tag   byte // the device tag of the next segment planted
}

const manyRootsN, manyParentsN, manyShare = 2_000, 100, 16

// manyNode returns the node {O, kind, i}: kind 1 the roots, 2 their
// folders, 0 the new roots of the tests and 3 their folder.
func manyNode(kind byte, i int) format.NodeID {
	return format.NodeID{tagO, kind, byte(i >> 8), byte(i)}
}

// manyRoot returns root i as the release set names it.
func manyRoot(i int) tree.Root {
	return tree.Root{Node: manyNode(1, i), Missing: manyNode(2, i%manyParentsN)}
}

// newManyRoots returns the vault, its session opened; edit, when set, is
// given the options before the Open.
func newManyRoots(t *testing.T, name string, edit func(*Options)) *manyRoots {
	x := &manyRoots{t: t, lv: newListingVault(t, name), f: newVaultFolder(t), tag: 0x31}
	x.o, x.clock = testOptions(t, name)
	x.o.shares = lowShares(&x.o, func(sh *timerShares) { sh.orphanRoots = manyShare })
	if edit != nil {
		edit(&x.o)
	}
	putKeyFile(t, x.f, 0, x.lv.kf0)
	recs := make([]format.Record, 0, manyRootsN)
	for i := range manyRootsN {
		r := folderPut(tagO, 0, 1)
		r.NodeID, r.ParentID, r.Name = manyNode(1, i), manyNode(2, i%manyParentsN), fmt.Sprintf("folder %d", i)
		recs = append(recs, r)
	}
	x.plant(recs...)
	x.v = mustOpen(t, x.f, x.lv.u, x.o)
	t.Cleanup(func() { x.v.Close() })
	return x
}

// plant puts a segment of recs in log/, by a device of its own.
func (x *manyRoots) plant(recs ...format.Record) {
	x.t.Helper()
	seg := x.lv.tv.segmentOf(x.lv.k1, x.tag, 1, [32]byte{}, recs...)
	x.tag++
	plantFile(x.t, x.f.Root(), "log/"+segName(seg), seg)
}

// parentsHome returns the puts of the folders of the roots, {O, 2, p} for
// each p of ps, in the root.
func parentsHome(ps ...int) []format.Record {
	var out []format.Record
	for _, p := range ps {
		r := folderPut(tagO, 0, 2)
		r.NodeID, r.Name = manyNode(2, p), fmt.Sprintf("parent %d", p)
		out = append(out, r)
	}
	return out
}

// newRoots returns the puts of n new roots, the folders {O, 0, i} for i
// from 1, under the folder {O, 3, 0}, which has no version: their node ids
// are less than every root's of the vault.
func newRoots(n int) []format.Record {
	var out []format.Record
	for i := 1; i <= n; i++ {
		r := folderPut(tagO, 0, 2)
		r.NodeID, r.ParentID, r.Name = manyNode(0, i), manyNode(3, 0), fmt.Sprintf("new %d", i)
		out = append(out, r)
	}
	return out
}

// at sets the clock to the epoch and d, and refreshes.
func (x *manyRoots) at(d time.Duration) {
	x.t.Helper()
	x.clock.Set(fakeEpoch.Add(d))
	mustRefresh(x.t, x.v)
}

// record fails unless the clock keeps the record of the session's tree,
// which it last read, with one fingerprint for each of the tree's want
// roots and room for no more, and returns it.
func (x *manyRoots) record(when string, want int) *rootRecord {
	x.t.Helper()
	rec := x.v.list.orphanRec
	if rec == nil {
		x.t.Fatalf("%s: the clock keeps no record; want the record of the tree it last read while the spell lasts", when)
	}
	if rec.of.Value() != x.v.tree {
		x.t.Errorf("%s: the clock's record is not of the session's tree, the one it last read", when)
	}
	page, total := x.v.tree.OrphanRootsAfter(nil, want+1)
	if total != want || len(rec.fp) != want || cap(rec.fp) != want {
		x.t.Errorf("%s: the tree holds %d orphan roots, the record %d fingerprints with room for %d; want %d of each", when, total, len(rec.fp), cap(rec.fp), want)
	}
	for _, rt := range page {
		if !rec.has(rt) {
			x.t.Errorf("%s: the record misses root %x of the tree it was read from", when, rt)
			break
		}
	}
	return rec
}

// TestOrphanClockRecordReusedWhileTreeUnchanged checks the orphan clock's
// record of the roots reported by the tree it last read (rootRecord; the
// main Claude session's decision J80 of 2026-12-26): kept while a spell of
// roots past the share lasts and only then, reused while the clock reads
// that very tree again, so that such a run allocates within the share, as
// the many roots' case of TestOrphanReleasedAfterHourAndFullListing pins,
// and read anew from any other tree, with one fingerprint for each of that
// tree's roots and room for no more, naming the tree by a weak pointer
// only. In a vault of 2,000 orphan roots under 100 folders that have no
// version, S4-10's share lowered to 16:
//   - after Open, the record is of the session's tree and holds its 2,000
//     roots;
//   - a run of the clock at a full listing on that tree, and the refresh
//     ten minutes on, at a full listing that merges nothing, keep that very
//     record;
//   - the refresh 20 minutes on merges a segment that brings the first
//     folder home, so its 20 roots go home, and puts one new root under a
//     folder that has no version: the record is read anew from the tree
//     that merge made, and holds the new root, none of the 20, 1,981 in all;
//   - two hours on, the refresh whose clock releases every root merges the
//     release state: the record is read anew from the tree that merge made;
//   - a refresh merges a segment that brings every folder home: no root is
//     past the share, the spell ends, and the clock keeps no record.
//
// F-210 and F-023 are cited as TestOrphanReleasedAfterHourAndFullListing
// cites them, a weak citation as decision Q7 allows: no rule covers what
// the engine keeps in memory between two runs of the orphan clock.
//
// Rules: F-210, F-023.
// Break it by: read the record anew at each run (listSession.keepRecord
// without its reuse: the run on the same tree keeps another record, and
// the many roots' case of TestOrphanReleasedAfterHourAndFullListing
// allocates over 64 KiB); or keep a record once read whatever the tree
// (keepRecord reusing any: after the merge 20 minutes on the record is not
// of the session's tree and misses the new root); or keep it after the
// spell (keepRecord keeping the record outside a spell: the clock keeps one
// at the end); or make it with room for more roots than the tree holds
// (keepRecord making room for twice n: room for more fingerprints than
// roots, at every check).
func TestOrphanClockRecordReusedWhileTreeUnchanged(t *testing.T) {
	x := newManyRoots(t, "orphan clock record reused", nil)
	if st := x.v.Status(); st.Overflow.Timers != manyRootsN-manyShare {
		t.Fatalf("at Open, Status counts %d past the shares; want %d, the roots past the share of %d", st.Overflow.Timers, manyRootsN-manyShare, manyShare)
	}
	r0 := x.record("at Open", manyRootsN)
	(&lister{v: x.v, ls: x.v.list, now: fakeEpoch.Add(5 * time.Minute)}).countListing(true)
	(&lister{v: x.v, ls: x.v.list, now: fakeEpoch.Add(5 * time.Minute)}).tickOrphans(true)
	if x.v.list.orphanRec != r0 {
		t.Error("a run of the clock at a full listing on the tree it last read keeps another record; want the same, reused while the tree is unchanged")
	}
	x.at(10 * time.Minute)
	if x.v.list.orphanRec != r0 {
		t.Error("ten minutes on, after a full listing that merged nothing, the clock keeps another record; want the same, reused while the tree is unchanged")
	}
	x.record("ten minutes on", manyRootsN)
	x.plant(append(parentsHome(0), newRoots(1)...)...)
	x.at(20 * time.Minute)
	r1 := x.record("20 minutes on, after the merge", manyRootsN-manyRootsN/manyParentsN+1)
	if r1 == r0 {
		t.Error("20 minutes on, after a merge, the clock keeps the record of the tree before it; want one read anew from the tree the merge made")
	}
	if !r1.has(tree.Root{Node: manyNode(0, 1), Missing: manyNode(3, 0)}) {
		t.Error("20 minutes on, the record misses the new root")
	}
	for i := 0; i < manyRootsN; i += manyParentsN {
		if r1.has(manyRoot(i)) {
			t.Errorf("20 minutes on, the record holds root %d, which went home with its folder", i)
		}
	}
	x.at(2 * time.Hour)
	if _, _, allBut, _ := clockRelease(x.v.list); !allBut {
		t.Fatal("two hours on, the session's release state is not every orphan root but these; want the spell's release merged")
	}
	if r2 := x.record("two hours on, after the release merge", manyRootsN-manyRootsN/manyParentsN+1); r2 == r1 {
		t.Error("two hours on, after the release merge, the clock keeps the record of the tree before it; want one read anew")
	}
	all := make([]int, manyParentsN)
	for p := range all {
		all[p] = p
	}
	x.plant(parentsHome(all...)...)
	x.at(2*time.Hour + 10*time.Minute)
	if st := x.v.Status(); st.Overflow.Timers != 0 || x.v.list.orphanSpell != 0 {
		t.Fatalf("every folder home, Status counts %d past the shares and the spell is %d; want 0 and none", st.Overflow.Timers, x.v.list.orphanSpell)
	}
	if x.v.list.orphanRec != nil {
		t.Error("every folder home, the spell over, the clock keeps a record; want none outside a spell")
	}
}

// TestOrphanClockRecordKeepsG2 checks that the orphan clock, which keeps
// the record of the roots reported by the tree it last read in place of
// that tree (the main Claude session's decision J80 of 2026-12-26), gives
// each root that takes room in the share while a spell lasts the time that
// the main Claude session's decision G2 of 2026-12-15 gives it by that
// tree: the spell's time to a root the tree reported, so that a root
// released with the others stays released, and the time now to one it did
// not, so that a new root gets its hour. Many roots take room at once, at
// a merge's step settled while the spell is due, after a release merge,
// and at a session's first run, from the tree Open's listing starts from;
// the test keeps each tree the clock last read itself, and checks the time
// of every root that takes one against that tree (IsOrphanRoot). In a
// vault of 2,000 orphan roots under 100 folders that have no version,
// S4-10's share lowered to 16:
//   - 69 minutes on, at a whole full listing, the spell falls due and every
//     root shows under Recovered;
//   - 70 minutes on, one segment brings home the folders of the 16 roots
//     that keep a time, so that 320 roots go home, and puts 8 new roots
//     under a folder that has no version, their node ids less than every
//     other root's: of the 16 rooms, the 8 new roots take the time now and
//     wait, in every view the refresh publishes, and the 8 least roots past
//     the share, which the tree the clock last read reported, keep the
//     spell's time and stay under Recovered;
//   - the session closes, the folders of those 8 roots arrive, and the Open
//     75 minutes on merges them: the 8 rooms go to the next 8 roots past the
//     share, which the tree that Open's listing started from reported, so
//     they keep the spell's time and stay under Recovered, the 8 new roots
//     still waiting.
//
// A guard of G2's display rule, which decision J80 leaves as it was: the
// test passes on the build before it too, whose clock held the tree it
// last read while a spell lasted. F-210 and F-023 are cited as
// TestOrphanReleasedAfterHourAndFullListing cites them (decision Q7).
//
// Rules: F-210, F-023.
// Break it by: make the record report no root (rootRecord.has always
// false: 70 minutes on the 8 roots past the share take the time now and
// wait); or every root (has always true: 70 minutes on the 8 new roots
// take the spell's time and show under Recovered); or keep no record of
// the tree Open's listing starts from (listSession.startFrom keeping none:
// after the Open the next 8 roots take the time now and wait).
func TestOrphanClockRecordKeepsG2(t *testing.T) {
	var mu sync.Mutex
	var views []*Snapshot
	x := newManyRoots(t, "orphan clock record keeps G2", func(o *Options) {
		o.published = func(s *Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			views = append(views, s)
		}
	})
	t0 := fakeEpoch
	spell := x.v.list.orphanSpell
	if spell != t0.UnixNano() {
		t.Fatalf("at Open, the spell past the share began at %d; want the Open's time, %d", spell, t0.UnixNano())
	}
	newRoot := func(i int) tree.Root { return tree.Root{Node: manyNode(0, i), Missing: manyNode(3, 0)} }
	show := func(when string, rt tree.Root, released bool) {
		t.Helper()
		view, ok := x.v.Snapshot().Node(rt.Node)
		if !ok || view.InRecovered != released || view.Waiting == released || !view.OrphanRoot {
			t.Errorf("%s: root %x shows in Recovered %v, waiting %v, orphan root %v (%v); want released %v", when, rt.Node, view.InRecovered, view.Waiting, view.OrphanRoot, ok, released)
		}
	}
	// took checks the time of each root that took one since before against
	// prev, the tree the clock last read, and returns how many took the
	// spell's time and how many the time now.
	took := func(when string, before map[tree.Root]int64, prev *tree.Snapshot, now time.Time) (spelled, fresh []tree.Root) {
		t.Helper()
		for rt, first := range x.v.list.orphans {
			if _, ok := before[rt]; ok {
				continue
			}
			want := now.UnixNano()
			if prev.IsOrphanRoot(rt) {
				want = spell
				spelled = append(spelled, rt)
			} else {
				fresh = append(fresh, rt)
			}
			if first != want {
				t.Errorf("%s: root %x took the first-seen time %d; want %d, the tree the clock last read reporting it %v (decision G2)", when, rt, first, want, prev.IsOrphanRoot(rt))
			}
		}
		return spelled, fresh
	}
	x.at(69 * time.Minute)
	for _, i := range []int{0, 16, manyRootsN - 1} {
		show("69 minutes on", manyRoot(i), true)
	}
	before, prev := maps.Clone(x.v.list.orphans), x.v.tree
	home := make([]int, manyShare)
	for p := range home {
		home[p] = p
	}
	x.plant(append(parentsHome(home...), newRoots(8)...)...)
	mu.Lock()
	views = nil
	mu.Unlock()
	x.at(70 * time.Minute)
	spelled, fresh := took("70 minutes on", before, prev, t0.Add(70*time.Minute))
	slices.SortFunc(spelled, compareRootsForTest)
	slices.SortFunc(fresh, compareRootsForTest)
	wantSpelled, wantFresh := make([]tree.Root, 8), make([]tree.Root, 8)
	for i := range 8 {
		wantSpelled[i], wantFresh[i] = manyRoot(manyShare+i), newRoot(i+1)
	}
	if !slices.Equal(spelled, wantSpelled) || !slices.Equal(fresh, wantFresh) {
		t.Errorf("70 minutes on, the roots that took the spell's time are %x and those that took the time now %x; want %x and %x", spelled, fresh, wantSpelled, wantFresh)
	}
	mu.Lock()
	during := slices.Clone(views)
	mu.Unlock()
	if len(during) == 0 {
		t.Fatal("70 minutes on, the refresh published no view; want the view of its merge's step at least")
	}
	for i, s := range during {
		for _, rt := range wantFresh {
			if view, ok := s.Node(rt.Node); ok && (view.Shown || !view.Waiting) {
				t.Errorf("70 minutes on, view %d of the %d the refresh published shows new root %x shown %v, waiting %v; want it waiting in each", i+1, len(during), rt.Node, view.Shown, view.Waiting)
			}
		}
	}
	for _, rt := range wantFresh {
		show("70 minutes on", rt, false)
	}
	for _, rt := range wantSpelled {
		show("70 minutes on", rt, true)
	}
	before, prev = maps.Clone(x.v.list.orphans), x.v.tree
	x.v.Close()
	x.plant(parentsHome(manyShare, manyShare+1, manyShare+2, manyShare+3, manyShare+4, manyShare+5, manyShare+6, manyShare+7)...)
	x.clock.Set(t0.Add(75 * time.Minute))
	x.v = mustOpen(t, x.f, x.lv.u, x.o)
	spelled, fresh = took("after the Open 75 minutes on", before, prev, t0.Add(75*time.Minute))
	slices.SortFunc(spelled, compareRootsForTest)
	for i := range 8 {
		wantSpelled[i] = manyRoot(manyShare + 8 + i)
	}
	if !slices.Equal(spelled, wantSpelled) || len(fresh) != 0 {
		t.Errorf("after the Open 75 minutes on, the roots that took the spell's time are %x and those that took the time now %x; want %x and none", spelled, fresh, wantSpelled)
	}
	for _, rt := range wantSpelled {
		show("after the Open", rt, true)
	}
	for _, rt := range wantFresh {
		show("after the Open", rt, false)
	}
}

// compareRootsForTest orders roots by node id and then by the parent id
// that holds each back, as the tree does.
func compareRootsForTest(a, b tree.Root) int {
	if c := slices.Compare(a.Node[:], b.Node[:]); c != 0 {
		return c
	}
	return slices.Compare(a.Missing[:], b.Missing[:])
}
