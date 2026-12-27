// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The device tags of the orphan clock's test: O writes the folders whose
// parents have no version, R the record of one of those parents, U a
// segment that has nothing to do with them, and N the segment of the case
// of a new root that takes room in the share, which puts P1 and N.
const (
	tagO byte = 0x0d
	tagR byte = 0x0e
	tagU byte = 0x0f
	tagN byte = 0x10
)

// The fixture's orphan roots, C1 and C2, and the folders P1 and P2 that
// hold them back, each node {tagO, n} by its last byte n; and N, under the
// folder P3, which has no version either, the root that only the case of a
// new root that takes room in the share plants, whose node id is less than
// C2's.
const (
	orphanC1, orphanP1 byte = 1, 0x11
	orphanC2, orphanP2 byte = 2, 0x12
	orphanN, orphanP3  byte = 0, 0x13
)

// orphanParents gives the parent of each of the fixture's orphan roots.
var orphanParents = map[byte]byte{orphanC1: orphanP1, orphanC2: orphanP2, orphanN: orphanP3}

// orphanPut returns a put of a folder node of its own, {tag, n}, under the
// folder {tag, parent}, written at 1 (F-128).
func orphanPut(tag, n, parent byte) format.Record {
	r := folderPut(tag, n, 1)
	r.ParentID = format.NodeID{tag, parent}
	return r
}

// orphanFix is a vault folder whose one segment, of tag O, puts the folders
// C1 and C2 under the folders P1 and P2, which have no version, so each is
// an orphan root (F-207), with a session of it opened at the clock's epoch;
// parent is R's segment that puts P1 in the root, not planted yet, in a
// shard folder of log/ that is not O's segment's. The store fails the
// listing of the shard folders of log/ marked closed, and of packs/ marked
// packsClosed, and its layout check names the folder of each kind marked
// aside as stood in for (store.LayoutError).
type orphanFix struct {
	t           *testing.T
	lv          *listingVault
	o           Options
	clock       *fakeClock
	root        string
	s           *recordingFolder
	v           *Vault
	parent      []byte
	mu          sync.Mutex
	closed      map[string]bool // shard folders of log/
	packsClosed map[string]bool // shard folders of packs/
	aside       map[store.Kind]bool
}

// newOrphanFix returns the fixture, its session opened; edit, when set, is
// given the options before the Open.
func newOrphanFix(t *testing.T, name string, edit func(*Options)) *orphanFix {
	x := &orphanFix{t: t, lv: newListingVault(t, name), closed: map[string]bool{}, packsClosed: map[string]bool{}, aside: map[store.Kind]bool{}}
	x.o, x.clock = testOptions(t, name)
	if edit != nil {
		edit(&x.o)
	}
	f := newVaultFolder(t)
	x.root = f.Root()
	putKeyFile(t, f, 0, x.lv.kf0)
	seg := x.lv.tv.segmentOf(x.lv.k1, tagO, 1, [32]byte{}, orphanPut(tagO, orphanC1, orphanP1), orphanPut(tagO, orphanC2, orphanP2))
	plantFile(t, x.root, "log/"+segName(seg), seg)
	for seq := uint64(1); x.parent == nil; seq++ {
		if seq > 64 {
			t.Fatal("no segment of R in a shard folder other than O's among 64")
		}
		b := x.lv.tv.segmentOf(x.lv.k1, tagR, seq, [32]byte{}, folderPut(tagO, orphanP1, 1))
		if wire.ObjectIDOf(b).Shard() != wire.ObjectIDOf(seg).Shard() {
			x.parent = b
		}
	}
	x.s = newRecordingFolder(f)
	x.s.failCalls(func(c storeCall) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		switch {
		case c.Method == "CheckLayout":
			var errs []error
			for _, kind := range []store.Kind{store.KindKey, store.KindPack, store.KindSegment} {
				if x.aside[kind] {
					errs = append(errs, &store.LayoutError{Kind: kind, Entry: "a stand-in"})
				}
			}
			return errors.Join(errs...)
		case c.Kind == store.KindSegment && (c.Method == "List" || c.Method == "ListEach") && x.closed[c.Name]:
			return errUnlistable
		case c.Kind == store.KindPack && (c.Method == "List" || c.Method == "ListEach") && x.packsClosed[c.Name]:
			return errUnlistable
		}
		return nil
	})
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	t.Cleanup(func() { x.v.Close() })
	return x
}

// at sets the clock to the epoch and d, and refreshes.
func (x *orphanFix) at(d time.Duration) {
	x.t.Helper()
	x.clock.Set(fakeEpoch.Add(d))
	mustRefresh(x.t, x.v)
}

// restart closes the session and opens another, at the clock's time.
func (x *orphanFix) restart() {
	x.t.Helper()
	x.v.Close()
	x.v = mustOpen(x.t, x.s, x.lv.u, x.o)
}

// node returns what the view shows of the node {O, n}, and fails unless
// the view is not report-only: an orphan root's parent is "not here yet"
// (F-023), never damage.
func (x *orphanFix) node(when string, n byte) tree.NodeView {
	x.t.Helper()
	s := x.v.Snapshot()
	if s.ReportOnly() {
		x.t.Errorf("%s: the view is report-only; an orphan root waits for data, never report-only (F-023)", when)
	}
	view, ok := s.Node(format.NodeID{tagO, n})
	if !ok {
		x.t.Fatalf("%s: the view does not hold node %d", when, n)
	}
	return view
}

// waits fails unless the view shows each orphan root of ns waiting for its
// parent, not shown (F-207).
func (x *orphanFix) waits(when string, ns ...byte) {
	x.t.Helper()
	for _, n := range ns {
		view := x.node(when, n)
		x.t.Logf("%s: node %d shown %v, in Recovered %v, orphan root %v, waiting %v", when, n, view.Shown, view.InRecovered, view.OrphanRoot, view.Waiting)
		if view.Shown || !view.OrphanRoot || !view.Waiting || view.Missing != (format.NodeID{tagO, orphanParents[n]}) {
			x.t.Errorf("%s: node %d shown %v, orphan root %v, waiting %v for %x; want an orphan root waiting for its parent %d, not shown", when, n, view.Shown, view.OrphanRoot, view.Waiting, view.Missing, orphanParents[n])
		}
	}
}

// released fails unless the view shows each orphan root of ns directly
// under Recovered, released (tree.WhyReleased), and Recovered shown in the
// root, a folder that no record names (F-210).
func (x *orphanFix) released(when string, ns ...byte) {
	x.t.Helper()
	for _, n := range ns {
		view := x.node(when, n)
		x.t.Logf("%s: node %d shown %v, in Recovered %v, orphan root %v, waiting %v", when, n, view.Shown, view.InRecovered, view.OrphanRoot, view.Waiting)
		if !view.Shown || !view.InRecovered || view.Why != tree.WhyReleased || !view.OrphanRoot || view.Waiting {
			x.t.Errorf("%s: node %d shown %v, in Recovered %v for %v, orphan root %v, waiting %v; want it released, shown under Recovered", when, n, view.Shown, view.InRecovered, view.Why, view.OrphanRoot, view.Waiting)
		}
	}
	if name, ok := x.v.Snapshot().RecoveredName(); !ok || name != "Recovered" {
		x.t.Errorf("%s: Recovered shows as %q (%v); want \"Recovered\" in the root", when, name, ok)
	}
}

// home fails unless the view shows the node {O, n} in its parent folder, an
// orphan root no more.
func (x *orphanFix) home(when string, n byte) {
	x.t.Helper()
	view := x.node(when, n)
	if !view.Shown || view.InRecovered || view.RenderedParent != (format.NodeID{tagO, orphanParents[n]}) || view.OrphanRoot || view.Waiting {
		x.t.Errorf("%s: node %d shown %v in %x, in Recovered %v, orphan root %v, waiting %v; want it at home in its parent %d", when, n, view.Shown, view.RenderedParent, view.InRecovered, view.OrphanRoot, view.Waiting, orphanParents[n])
	}
}

// unread fails unless Status counts want orphan roots released while a
// shard folder could not be read (Status.OrphansReleasedUnread).
func (x *orphanFix) unread(when string, want int) {
	x.t.Helper()
	if got := x.v.Status().OrphansReleasedUnread; got != want {
		x.t.Errorf("%s: Status counts %d orphan roots released while a folder could not be read; want %d", when, got, want)
	}
}

// holds fails unless timers keeps whole as the time of the last whole full
// listing (LastFullListing) and the first-seen time of each orphan root of
// want, by its node {O, n} and the parent that holds it back, and no other.
func (x *orphanFix) holds(when string, whole time.Time, want map[byte]time.Time) {
	x.t.Helper()
	tm := loadTimers(x.t, x.o.StateRoot, x.lv.tv.ID)
	if tm.LastFullListing != whole.UnixNano() {
		x.t.Errorf("%s: timers gives the last whole full listing at %v; want %v", when, time.Unix(0, tm.LastFullListing).UTC(), whole)
	}
	got := map[[16]byte]int64{}
	for _, r := range tm.OrphanRoots {
		got[r.Node] = r.FirstSeen
		if n := r.Node[1]; r.Node != [16]byte{tagO, n} || r.Parent != [16]byte{tagO, orphanParents[n]} {
			x.t.Errorf("%s: timers keeps the orphan root %x waiting for %x; want one of the fixture's, by its node and parent", when, r.Node, r.Parent)
		}
	}
	for n, first := range want {
		if at, ok := got[[16]byte{tagO, n}]; !ok || at != first.UnixNano() {
			x.t.Errorf("%s: timers gives orphan root %d the first-seen time %v (%v); want %v", when, n, time.Unix(0, at).UTC(), ok, first)
		}
	}
	if len(got) != len(want) {
		x.t.Errorf("%s: timers keeps %d orphan roots; want %d", when, len(got), len(want))
	}
}

// over fails unless Status counts want orphan roots past S4-10's share of
// the kind, which keep no time of their own (Status.Overflow.Timers; the
// fixture has nothing else past a share), and timers keeps since as the
// time their spell began (OrphanOverflowSince), zero while none is past it.
func (x *orphanFix) over(when string, want int, since time.Time) {
	x.t.Helper()
	got := x.v.Status().Overflow.Timers
	at := loadTimers(x.t, x.o.StateRoot, x.lv.tv.ID).OrphanOverflowSince
	wantAt := int64(0)
	if !since.IsZero() {
		wantAt = since.UnixNano()
	}
	x.t.Logf("%s: Status counts %d past the shares; timers gives the spell past the share from %d", when, got, at)
	if got != want || at != wantAt {
		x.t.Errorf("%s: Status counts %d past the shares, and timers gives the spell past the share from %v (%d); want %d, from %v", when, got, time.Unix(0, at).UTC(), at, want, since)
	}
}

// wroteNothing fails if the session wrote anything to the vault folder:
// what Recovered holds is derived on every merge and never written back,
// so a late parent brings a node home with no record (F-210).
func (x *orphanFix) wroteNothing() {
	x.t.Helper()
	for _, c := range x.s.Calls() {
		if c.Method == "PutNew" {
			x.t.Errorf("the session wrote %v %s; want nothing written to the vault folder (F-210)", c.Kind, c.Name)
		}
	}
}

// TestOrphanReleasedAfterHourAndFullListing checks the orphan clock (design
// 5.3.1; the slice 4 plan's 3.2 step 8 and its 6.6, built in its sub-step
// 8, part 8, under the main Claude session's decision E6 of 2026-12-14). A
// merged segment puts the folders C1 and C2 under the folders P1 and P2,
// which have no version, so each is an orphan root (F-207) and waits for
// data, the view never report-only for it; the device keeps the time it
// first saw each in timers, across restarts, and releases a root once an
// hour has passed since then and, after that hour, a full listing listed
// every shard folder of log/ and packs/ whole; the root then shows under
// Recovered, which no record names, and a late parent brings it home with
// no record (F-210). Its cases:
//   - at Open both roots wait; 59 minutes on, at a full listing, they wait;
//     an hour and 65 minutes on, at listings that are not full, they wait;
//     69 minutes on, at the first full listing after the hour, both show
//     under Recovered; a segment of U that has nothing to do with them,
//     merged at a listing that is not full, leaves them there, every merge's
//     steps being given the release set; they stay there after a restart;
//     P1's segment then arrives and C1 goes home under P1, its time
//     dropped, C2 still under Recovered, and the session writes nothing to
//     the vault folder;
//   - a shard folder of log/ that cannot be listed, which holds P1's
//     segment: no full listing is whole while it cannot be listed, so both
//     roots wait 70 minutes on and ten minutes before 24 hours after their
//     first sight, at full listings; 24 hours on, the next full listing,
//     which tried every shard folder, releases both, and Status counts the
//     two roots released while a folder could not be read
//     (Status.OrphansReleasedUnread); once the folder can be listed, P1's
//     segment brings C1 home and the count falls to 1, and the next full
//     listing, whole, ends it, C2 staying under Recovered;
//   - the same with P1's segment in a shard folder renamed "<xx> (1)" past
//     the budget of folders, lowered to none, which only full listings try
//     and which keeps no time (the slice 4 plan's S4-11): both roots wait
//     until 24 hours on, then show under Recovered, counted; once the
//     folder can be listed, the next full listing reads P1's segment by
//     content (F-019), brings C1 home and, whole, ends the count;
//   - a shard folder of packs/ that cannot be listed, which holds no pack
//     a root needs: no full listing is whole while it cannot be listed, so
//     both roots wait 70 minutes on and three minutes before 24 hours on, at
//     full listings, and a minute past 24 hours on, at a listing that is not
//     full; the next full listing, which tried every shard folder, releases
//     both, counted, and once the folder can be listed the next full
//     listing, whole, ends the count;
//   - roots past S4-10's share of the kind, lowered to one: C1, the lesser
//     by node id, keeps its own time, and C2 keeps none of its own and
//     shares the time its spell past the share began, which timers keeps,
//     Status counting it past the share (the main Claude session's decision
//     of 2026-12-14 on finding orphan-share-filled-by-writer-without-key):
//     both wait 59 minutes on and show under Recovered 69 minutes on, by the
//     same rules, and after a restart; once P1's segment brings C1 home, C2
//     takes C1's room with the spell's time, stays under Recovered, and the
//     spell ends;
//   - a new orphan root that takes room in the share while the spell of
//     roots past it is due (the main Claude session's decisions G1 and G2
//     of 2026-12-15), the share lowered to one: 69 minutes on, C1 and C2,
//     past the share, show under Recovered; then one segment brings P1, so
//     C1 goes home and frees its room, and N, under the folder P3 that has
//     no version, whose node id is less than C2's, so N takes that room:
//     since the tree the clock last read did not report it, it takes the
//     time now and waits its hour, and no view the refresh publishes shows
//     it released, C2 staying past the share, under Recovered; at a whole
//     full listing 59 minutes after N's first sight it waits, and at the
//     next, ten minutes later, it shows under Recovered;
//   - roots past the share, the share lowered to one, whose room frees
//     while the device is off: P1's segment arrives before an Open, whose
//     listing brings C1 home; the clock's first run of the session takes
//     the tree that listing started from as the one it last read (decision
//     G2 [judgement]), which reported C2, so C2 takes C1's room with the
//     spell's time, stays under Recovered, and the spell ends;
//   - many roots, 20,000 folders under 1,000 folders that have no version,
//     the share lowered to 16 (decision F2 on finding
//     orphan-tick-cost-scales-with-all-roots): a run of the clock at a full
//     listing that changes nothing allocates under 64 KiB, and a first run
//     of a new session over the same tree under 1 MiB, far less than one
//     list of every root (runtime.MemStats.TotalAlloc, which does not
//     depend on the machine's load); two hours on, the run of the clock
//     that releases every root allocates under 64 KiB, its release state
//     "every orphan root but these" naming at most the share (decision G1),
//     and a whole full listing releases every root, those past the share
//     with the rest, the session's release state then naming at most the
//     share;
//   - a folder stood in for, keys/, log/ and packs/ in turn (the plan's 3.2
//     step 0): no listing during which it is counts, so both roots wait 70
//     minutes on and 24 hours on, at full listings, whole or not; once the
//     layout is put right, the next listing, full, releases both.
//
// F-207, whose orphan roots and release the test checks, keeps its line in
// ci/rules-later.txt until doctor's test (M4), so the test cites F-210, the
// Recovered that a released root shows under and that a late parent brings
// it home from, and F-023, a weak citation (the slice 4 plan's decision
// Q7): a parent that has not arrived is not among the referents F-023
// names, but F-023 is the closest rule to how a root waits for it, "not
// here yet", shown as waiting and never as damage.
//
// Rules: F-210, F-023.
// Break it by: count every listing, full or not, as a whole full listing,
// and run the clock at each (every case but the many roots': the first
// releases both roots an hour on, at a listing that is not full, the
// folder, packs/ and stood-in cases 70 minutes on, and the share case keeps
// a listing that is not full as the last whole one); or count a full
// listing that could not list a shard folder kept as whole (the log/ and
// packs/ folder cases release both 70 minutes on); or count one that could
// not list a shard folder past the budget of folders as whole (the far
// folder's case releases both 70 minutes on); or release no root while a
// folder cannot be listed (the three folder cases: both wait at the full
// listing 24 hours on); or count no root released while a folder could not
// be read (the three folder cases: Status counts 0 then); or count a
// listing during which a folder is stood in for (each stood-in case
// releases both 70 minutes on); or give each root the time of each Open
// (the first case: both wait after the restart); or keep the time of a
// root whose parent arrived (the first case and both log/ folder cases:
// timers keeps C1's; the share case: C2 waits once C1 went home); or count
// only the shard folders of log/ that cannot be listed against a whole
// full listing (the packs/ case releases both 70 minutes on); or give a
// merge's steps no release set (the first case: both wait once U's
// segment merged); or release a root 24 hours after its first sight at any
// listing during which no folder is stood in for (the packs/ case releases
// both a minute past 24 hours on, at a listing that is not full); or never
// release a root past the share (the share case: C2 waits 69 minutes on;
// the many roots' case: roots wait two hours on); or give a root that takes
// room while a spell past the share lasts the time now (the share case: C2
// waits once it took C1's room); or keep no spell past the share across a
// restart (the share case: C2 waits after the restart); or list every
// orphan root at each run of the clock (the many roots' case: each run
// allocates over 6 MB); or give a root that takes room while a spell lasts
// the spell's time though the tree the clock last read did not report it
// as a root (the new root's case: N shows under Recovered 70 minutes on);
// or publish a merge's step without settling its release state (the new
// root's case: a view the refresh publishes 70 minutes on shows N
// released); or take no tree as the one the clock last read at a session's
// first run (the case of room at Open: C2 waits after the restart); or
// release the roots past the share in the mode "only these", naming each,
// as the clock did before decision G1 (the many roots' case: the run that
// releases allocates over 64 KiB); or leave the mode out of the cache key's
// Release (the share case: both roots wait after the restart, the cache's
// tree taken as it is).
func TestOrphanReleasedAfterHourAndFullListing(t *testing.T) {
	t.Run("an hour and a full listing, then the parent", orphanHourAndFullListing)
	t.Run("a shard folder of log/ that cannot be listed", func(t *testing.T) { orphanFolderNotReady(t, false) })
	t.Run("a shard folder past the budget of folders that cannot be listed", func(t *testing.T) { orphanFolderNotReady(t, true) })
	t.Run("a shard folder of packs/ that cannot be listed", orphanPacksNotReady)
	t.Run("roots past the share", orphanPastShare)
	t.Run("a new root that takes room in the share during a spell", orphanNewRootTakesRoom)
	t.Run("roots past the share, room in the share at Open", orphanRoomAtOpen)
	t.Run("many roots, the clock within its share", orphanClockWithinShare)
	for _, c := range []struct {
		name string
		kind store.Kind
	}{{"keys/", store.KindKey}, {"log/", store.KindSegment}, {"packs/", store.KindPack}} {
		t.Run(c.name+" stood in for", func(t *testing.T) { orphanFolderStoodIn(t, c.name, c.kind) })
	}
}

func orphanHourAndFullListing(t *testing.T) {
	x := newOrphanFix(t, "orphans an hour", nil)
	t0 := fakeEpoch
	both := map[byte]time.Time{orphanC1: t0, orphanC2: t0}
	x.waits("at Open", orphanC1, orphanC2)
	x.holds("at Open", t0, both)
	x.at(59 * time.Minute)
	x.waits("59 minutes on, at a full listing", orphanC1, orphanC2)
	x.at(time.Hour)
	x.waits("an hour on, at a listing that is not full", orphanC1, orphanC2)
	x.at(65 * time.Minute)
	x.waits("65 minutes on, at a listing that is not full", orphanC1, orphanC2)
	x.at(69 * time.Minute)
	x.released("69 minutes on, at the first full listing after the hour", orphanC1, orphanC2)
	x.unread("69 minutes on", 0)
	x.holds("69 minutes on", t0.Add(69*time.Minute), both)
	// Every merge's steps are given the release set, so a segment that has
	// nothing to do with the roots, merged at a listing that is not full,
	// leaves them released, though the clock decides nothing new.
	other := x.lv.tv.segmentOf(x.lv.k1, tagU, 1, [32]byte{}, folderPut(tagU, 1, 1))
	plantFile(t, x.root, "log/"+segName(other), other)
	x.at(69*time.Minute + 30*time.Second)
	if _, ok := x.v.Snapshot().Node(format.NodeID{tagU, 1}); !ok {
		t.Fatal("69 and a half minutes on, the view does not show U's folder")
	}
	x.released("after U's segment merged at a listing that is not full", orphanC1, orphanC2)
	x.clock.Set(t0.Add(70 * time.Minute))
	x.restart()
	x.released("after a restart", orphanC1, orphanC2)
	plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
	x.at(71 * time.Minute)
	x.home("P1's segment arrived", orphanC1)
	x.released("P1's segment arrived", orphanC2)
	x.holds("P1's segment arrived", t0.Add(70*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.wroteNothing()
}

// orphanFolderNotReady is the case of a shard folder of log/ that cannot be
// listed, which holds P1's segment: of the shard's own name, a protected
// clock that each listing tries as its back-off has it (design 5.4); or,
// when far is set, renamed "<xx> (1)" past the budget of folders, lowered to
// none, which only full listings try and which keeps no time.
func orphanFolderNotReady(t *testing.T, far bool) {
	name, edit := "orphans folder not ready", func(*Options) {}
	if far {
		name, edit = "orphans far folder not ready", func(o *Options) {
			o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: 0}
		}
	}
	x := newOrphanFix(t, name, edit)
	t0 := fakeEpoch
	grace := x.o.Limits.Grace
	both := map[byte]time.Time{orphanC1: t0, orphanC2: t0}
	folder := wire.ObjectIDOf(x.parent).Shard()
	if far {
		folder += " (1)"
	}
	x.mu.Lock()
	x.closed[folder] = true
	x.mu.Unlock()
	plantFile(t, x.root, "log/"+folder+"/"+wire.ObjectIDOf(x.parent).String()+".ccj", x.parent)
	x.at(time.Minute)
	st := x.v.Status()
	switch {
	case far && st.Overflow.ShardFolders != 1:
		t.Fatalf("a minute on, Status counts %d shard folders past the budget of folders; want 1, log/%s/", st.Overflow.ShardFolders, folder)
	case !far && st.Waiting.NotDelivered.Count != 1:
		t.Fatalf("a minute on, Status counts %d not delivered; want 1, the shard folder log/%s/ that cannot be listed", st.Waiting.NotDelivered.Count, folder)
	}
	x.at(70 * time.Minute)
	x.waits("70 minutes on, at a full listing that could not list a shard folder", orphanC1, orphanC2)
	x.at(grace - 10*time.Minute)
	x.waits("ten minutes before 24 hours on, at a full listing", orphanC1, orphanC2)
	x.unread("ten minutes before 24 hours on", 0)
	x.at(grace)
	x.released("24 hours on, at the next full listing, which tried every folder", orphanC1, orphanC2)
	x.unread("24 hours on", 2)
	x.holds("24 hours on", t0, both)
	x.mu.Lock()
	x.closed[folder] = false
	x.mu.Unlock()
	if !far {
		// The folder's time changes, so the next listing, not full, lists
		// it: P1 arrives, and C2 stays released while no whole full listing
		// has run since its hour.
		setModTime(t, x.root, "log/"+folder, t0.Add(grace))
		x.at(grace + time.Minute)
		x.home("the folder listed again, P1's segment merged", orphanC1)
		x.released("the folder listed again", orphanC2)
		x.unread("the folder listed again, at a listing that is not full", 1)
	}
	// A folder past the budget is listed at full listings only, so P1
	// arrives at the full listing that ends the count.
	x.at(grace + 10*time.Minute)
	x.home("at the next full listing, whole", orphanC1)
	x.released("at the next full listing, whole", orphanC2)
	x.unread("at the next full listing, whole", 0)
	x.holds("at the next full listing, whole", t0.Add(grace+10*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.wroteNothing()
}

// orphanPacksNotReady is the case of a shard folder of packs/ that cannot
// be listed, which holds no pack any root needs: no full listing is whole
// while it cannot be listed, and the 24 hours run out only at a full
// listing, not at the listing before it.
func orphanPacksNotReady(t *testing.T) {
	x := newOrphanFix(t, "orphans packs folder not ready", nil)
	t0 := fakeEpoch
	grace := x.o.Limits.Grace
	junk := []byte("a file of packs/ that no head names")
	folder := wire.ObjectIDOf(junk).Shard()
	x.mu.Lock()
	x.packsClosed[folder] = true
	x.mu.Unlock()
	plantFile(t, x.root, "packs/"+folder+"/"+wire.ObjectIDOf(junk).String()+".ccp", junk)
	x.at(time.Minute)
	if n := x.v.Status().Waiting.NotDelivered.Count; n != 1 {
		t.Fatalf("a minute on, Status counts %d not delivered; want 1, the shard folder packs/%s/ that cannot be listed", n, folder)
	}
	x.at(70 * time.Minute)
	x.waits("70 minutes on, at a full listing that could not list a shard folder of packs/", orphanC1, orphanC2)
	x.at(grace - 3*time.Minute)
	x.waits("three minutes before 24 hours on, at a full listing", orphanC1, orphanC2)
	x.at(grace + time.Minute)
	x.waits("a minute past 24 hours on, at a listing that is not full", orphanC1, orphanC2)
	x.unread("a minute past 24 hours on", 0)
	x.at(grace + 7*time.Minute)
	x.released("at the next full listing, which tried every folder", orphanC1, orphanC2)
	x.unread("at the next full listing, which tried every folder", 2)
	x.mu.Lock()
	x.packsClosed[folder] = false
	x.mu.Unlock()
	x.at(grace + 17*time.Minute)
	x.released("the folder listed again, at the next full listing, whole", orphanC1, orphanC2)
	x.unread("the folder listed again, at the next full listing, whole", 0)
	x.holds("the folder listed again", t0.Add(grace+17*time.Minute), map[byte]time.Time{orphanC1: t0, orphanC2: t0})
	x.wroteNothing()
}

// orphanPastShare is the case of roots past S4-10's share of the kind,
// lowered to one: C1, the lesser by node id, keeps its own time, and C2,
// past the share, keeps none of its own and shares the time its spell past
// the share began; both are released by the same rules, so C2 never waits
// for ever, and it stays released across a restart and once it takes C1's
// room with the spell's time.
func orphanPastShare(t *testing.T) {
	x := newOrphanFix(t, "orphans past the share", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
	})
	t0 := fakeEpoch
	x.waits("at Open", orphanC1, orphanC2)
	x.holds("at Open", t0, map[byte]time.Time{orphanC1: t0})
	x.over("at Open", 1, t0)
	x.at(59 * time.Minute)
	x.waits("59 minutes on, at a full listing", orphanC1, orphanC2)
	x.at(69 * time.Minute)
	x.released("69 minutes on, at the first full listing after the hour", orphanC1, orphanC2)
	x.unread("69 minutes on", 0)
	x.over("69 minutes on", 1, t0)
	x.clock.Set(t0.Add(70 * time.Minute))
	x.restart()
	x.released("after a restart", orphanC1, orphanC2)
	x.over("after a restart", 1, t0)
	plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
	x.at(71 * time.Minute)
	x.home("P1's segment arrived", orphanC1)
	x.released("P1's segment arrived, C2 in C1's room", orphanC2)
	x.holds("P1's segment arrived", t0.Add(70*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.over("P1's segment arrived", 0, time.Time{})
	x.wroteNothing()
}

// orphanNewRootTakesRoom is the case of a new orphan root that takes room
// in the share while the spell of roots past it is due (decisions G1 and
// G2): the share lowered to one, C1 keeps its time and C2, past the share,
// the spell's; one segment then brings P1, so C1 goes home, and N, whose
// node id is less than C2's, so N takes C1's room. The tree the clock last
// read did not report N, so N takes the time now and waits its hour, in
// every view the refresh publishes, the view of the merge's step among
// them, which the session settles before it publishes it.
func orphanNewRootTakesRoom(t *testing.T) {
	var mu sync.Mutex
	var views []*Snapshot
	x := newOrphanFix(t, "orphans new root takes room", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
		o.published = func(s *Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			views = append(views, s)
		}
	})
	t0 := fakeEpoch
	x.at(69 * time.Minute)
	x.released("69 minutes on", orphanC1, orphanC2)
	x.over("69 minutes on", 1, t0)
	seg := x.lv.tv.segmentOf(x.lv.k1, tagN, 1, [32]byte{}, folderPut(tagO, orphanP1, 1), orphanPut(tagO, orphanN, orphanP3))
	plantFile(t, x.root, "log/"+segName(seg), seg)
	mu.Lock()
	views = nil
	mu.Unlock()
	x.at(70 * time.Minute)
	mu.Lock()
	during := slices.Clone(views)
	mu.Unlock()
	if len(during) == 0 {
		t.Fatal("70 minutes on, the refresh published no view; want the view of its merge's step at least")
	}
	for i, s := range during {
		if view, ok := s.Node(format.NodeID{tagO, orphanN}); ok && (view.Shown || !view.Waiting) {
			t.Errorf("70 minutes on, view %d of the %d the refresh published shows N shown %v, in Recovered %v, waiting %v; want it waiting in each", i+1, len(during), view.Shown, view.InRecovered, view.Waiting)
		}
	}
	x.home("70 minutes on, P1 arrived", orphanC1)
	x.waits("70 minutes on, N in C1's room", orphanN)
	x.released("70 minutes on, C2 still past the share", orphanC2)
	x.holds("70 minutes on", t0.Add(69*time.Minute), map[byte]time.Time{orphanN: t0.Add(70 * time.Minute)})
	x.over("70 minutes on", 1, t0)
	x.at(129 * time.Minute)
	x.waits("129 minutes on, at a whole full listing 59 minutes after N's first sight", orphanN)
	x.released("129 minutes on", orphanC2)
	x.at(139 * time.Minute)
	x.released("139 minutes on, at the next whole full listing", orphanN, orphanC2)
	x.wroteNothing()
}

// orphanRoomAtOpen is the case of roots past the share, the share lowered
// to one, whose room frees while the device is off: P1's segment arrives
// before the next Open, whose listing brings C1 home. The clock's first run
// of the session takes the tree that listing started from, the cache's,
// as the one it last read (decision G2 [judgement]), which reported C2, so
// C2 takes C1's room with the spell's time and stays under Recovered.
func orphanRoomAtOpen(t *testing.T) {
	x := newOrphanFix(t, "orphans room at Open", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
	})
	t0 := fakeEpoch
	x.at(69 * time.Minute)
	x.released("69 minutes on", orphanC1, orphanC2)
	x.v.Close()
	plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
	x.clock.Set(t0.Add(75 * time.Minute))
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	x.home("after a restart at which P1's segment arrived", orphanC1)
	x.released("after a restart at which P1's segment arrived, C2 in C1's room", orphanC2)
	x.holds("after the restart", t0.Add(75*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.over("after the restart", 0, time.Time{})
	x.wroteNothing()
}

// clockRelease returns the mode of the release state that the orphan
// clock's last run decided (listSession.releaseNext), and how many roots
// its set names, or false and -1 when the run decided none; and the same of
// the state the session's tree holds (listSession.release).
func clockRelease(ls *listSession) (nextAllBut bool, nextNamed int, allBut bool, named int) {
	nextNamed = -1
	if ls.releaseNext != nil {
		nextAllBut, nextNamed = ls.releaseNext.allBut, len(ls.releaseNext.roots)
	}
	return nextAllBut, nextNamed, ls.release.allBut, len(ls.release.roots)
}

// orphanClockWithinShare is the case of many roots: 20,000 folders under
// 1,000 folders that have no version, the share lowered to 16. The clock's
// memory stays within the share, measured by the bytes it allocates
// (runtime.MemStats.TotalAlloc), which do not depend on the machine's load:
// a run at a full listing that changes nothing, and a first run of a new
// session over the same tree, each allocate far less than one list of
// every root; and two hours on, the run that releases every root, its
// release state naming at most the share (decision G1), and a whole full
// listing releases every root.
func orphanClockWithinShare(t *testing.T) {
	const roots, parents, share = 20_000, 1_000, 16
	lv := newListingVault(t, "orphans many")
	o, clock := testOptions(t, "orphans many")
	o.shares = lowShares(&o, func(sh *timerShares) { sh.orphanRoots = share })
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	node := func(kind byte, i int) format.NodeID { return format.NodeID{tagO, kind, byte(i >> 8), byte(i)} }
	recs := make([]format.Record, 0, roots)
	for i := range roots {
		r := folderPut(tagO, 0, 1)
		r.NodeID, r.ParentID, r.Name = node(1, i), node(2, i%parents), fmt.Sprintf("folder %d", i)
		recs = append(recs, r)
	}
	seg := lv.tv.segmentOf(lv.k1, tagO, 1, [32]byte{}, recs...)
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	v := mustOpen(t, f, lv.u, o)
	t.Cleanup(func() { v.Close() })
	if st := v.Status(); st.Overflow.Timers != roots-share {
		t.Fatalf("at Open, Status counts %d past the shares; want %d, the roots past the share of %d", st.Overflow.Timers, roots-share, share)
	}
	allocated := func(l *lister) uint64 {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		l.countListing(true)
		l.tickOrphans(true)
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc
	}
	steady := allocated(&lister{v: v, ls: v.list, now: fakeEpoch.Add(10 * time.Minute)})
	ls := newListSession(&state.Timers{}, o.tableCaps().segBytes, o.timerShares(), shareUse{})
	first := allocated(&lister{v: &Vault{o: v.o, tree: v.tree, list: ls}, ls: ls, now: fakeEpoch.Add(10 * time.Minute)})
	t.Logf("%d roots, a share of %d: a run that changes nothing allocated %d bytes, a first run %d; %d roots timed, %d past the share", roots, share, steady, first, len(ls.orphans), ls.orphanOver)
	if steady > 64<<10 || first > 1<<20 || len(ls.orphans) != share || ls.orphanOver != roots-share {
		t.Errorf("a run that changes nothing allocated %d bytes, a first run %d, timing %d roots with %d past the share; want under 64 KiB and 1 MiB, %d and %d", steady, first, len(ls.orphans), ls.orphanOver, share, roots-share)
	}
	releasing := allocated(&lister{v: v, ls: v.list, now: fakeEpoch.Add(2 * time.Hour)})
	nextAllBut, nextNamed, _, _ := clockRelease(v.list)
	t.Logf("two hours on, the run that releases every root allocated %d bytes; its release state: every orphan root but these %v, naming %d", releasing, nextAllBut, nextNamed)
	if releasing > 64<<10 || !nextAllBut || nextNamed < 0 || nextNamed > share {
		t.Errorf("two hours on, the run that releases every root allocated %d bytes, its release state every orphan root but these %v, naming %d; want under 64 KiB, true, at most the share of %d", releasing, nextAllBut, nextNamed, share)
	}
	clock.Set(fakeEpoch.Add(2 * time.Hour))
	mustRefresh(t, v)
	if _, _, allBut, named := clockRelease(v.list); !allBut || named > share {
		t.Errorf("two hours on, the session's release state is every orphan root but these %v, naming %d; want true, at most the share of %d", allBut, named, share)
	}
	for _, i := range []int{0, roots / 2, roots - 1} {
		if view, ok := v.Snapshot().Node(node(1, i)); !ok || !view.InRecovered || view.Waiting {
			t.Errorf("two hours on, at a whole full listing, root %d shows in Recovered %v, waiting %v (%v); want it released", i, view.InRecovered, view.Waiting, ok)
		}
	}
	if n := v.Status().OrphansReleasedUnread; n != 0 {
		t.Errorf("two hours on, Status counts %d roots released while a folder could not be read; want 0", n)
	}
}

func orphanFolderStoodIn(t *testing.T, name string, kind store.Kind) {
	x := newOrphanFix(t, fmt.Sprintf("orphans %s stood in for", name), nil)
	t0 := fakeEpoch
	grace := x.o.Limits.Grace
	x.mu.Lock()
	x.aside[kind] = true
	x.mu.Unlock()
	for _, d := range []time.Duration{70 * time.Minute, grace, grace + 10*time.Minute} {
		x.at(d)
		when := fmt.Sprintf("%v on, %s stood in for, at a full listing", d, name)
		if !hasStop(x.v.Status(), StopLayout) {
			t.Fatalf("%s: Status lists the stops %+v; want StopLayout", when, x.v.Status().Stops)
		}
		x.waits(when, orphanC1, orphanC2)
		x.unread(when, 0)
	}
	x.mu.Lock()
	x.aside[kind] = false
	x.mu.Unlock()
	x.at(grace + 11*time.Minute)
	x.released("the layout put right, at the next listing, full", orphanC1, orphanC2)
	x.unread("the layout put right", 0)
	x.holds("the layout put right", t0.Add(grace+11*time.Minute), map[byte]time.Time{orphanC1: t0, orphanC2: t0})
	x.wroteNothing()
}

// TestOrphanClockLetsGoOfReadTree checks that the orphan clock holds the
// tree it last read by identity alone, whatever the spell of roots past
// the share: while a spell lasts, the one case in which its next run reads
// what that tree reported, to give a root that takes room in the share the
// spell's time (the main Claude session's decision G2 of 2026-12-15), it
// keeps instead the record of the tree's roots (rootRecord), as it does of
// the tree Open's listing starts from (listSession.startFrom; decision G20):
// cause C2 of the memory profile of 2026-12-19 and the main Claude
// session's decision J74 (layout 2.3, which budgets one tree, and LR-22),
// and its decision J80 of 2026-12-26, which put the record in place of the
// tree held during a spell. In the orphan clock's vault of the roots C1
// and C2, a refresh a minute on merges a segment of another device, and the
// clock reads the tree that merge made; a weak pointer names it; then:
//   - outside a spell, S4-10's share of the kind at its default: at a
//     refresh two minutes on, which merges a segment of a third device, as
//     the session publishes the view of the merge's step, before the clock
//     runs again, that tree is let go (runtime.GC, at most gcTries times);
//     after the refresh both roots wait, and timers keeps both first-seen
//     times and no spell;
//   - during a spell, the share lowered to one, so C2 is past it: the same,
//     that tree let go at that moment too, while the clock keeps the record
//     of its roots, which the clock's next run, as that refresh's listing
//     ends, reads (decision G2): the record of that very tree, since weak
//     pointers made from one tree compare equal, even once it is reclaimed;
//     after the refresh the clock keeps the record of the tree it last
//     read, the session's, which holds C1 and C2, and both roots wait,
//     timers keeping C1's time and the spell's;
//   - during a spell, the share lowered to one, after a restart made to
//     rebuild the tree, which puts the roots' versions in the history file:
//     after a failed read of the history file, the refresh a minute on
//     rebuilds the tree, and as its Builder first appends to the new
//     generation of the history file, the tree the clock last read is let
//     go, and the clock keeps no record of it (listSession.forgetTree;
//     decision G19); after the rebuild both roots wait and the spell lasts.
//
// F-210 and F-023 are cited as TestOrphanReleasedAfterHourAndFullListing
// cites them, a weak citation as decision Q7 allows: no rule covers what
// the engine holds in memory between two runs of the orphan clock.
//
// Rules: F-210, F-023.
// Break it by: hold the tree the clock last read outside a spell, as
// before decision J74 (listSession.lastRead keeping t whatever the spell:
// the first case's tree is reachable as the step is published); or during
// a spell, as before decision J80 (lastRead keeping t while a spell lasts:
// the second case's tree is reachable then); or keep no record during a
// spell (listSession.keepRecord keeping none: the second case finds none
// after the refresh, and the case of roots past the share of
// TestOrphanReleasedAfterHourAndFullListing fails, C2 taking the time now
// once it takes C1's room); or drop the record as a step is published
// (Vault.merge clearing listSession.orphanRec before publishView: the
// second case finds no record of the tree read a minute on as the step is
// published); or keep the record through a rebuild (listSession.forgetTree
// leaving orphanRec: the third case finds it kept as the Builder first
// appends).
func TestOrphanClockLetsGoOfReadTree(t *testing.T) {
	t.Run("outside a spell, let go as the next step is published", func(t *testing.T) { orphanReadTreeAtStep(t, false) })
	t.Run("during a spell, let go as the next step is published, its record kept", func(t *testing.T) { orphanReadTreeAtStep(t, true) })
	t.Run("during a spell, let go as a rebuild's Builder runs", orphanReadTreeRebuild)
}

// orphanReadTreeAtStep is the case of a refresh that merges a segment
// after the clock read a tree, outside a spell of roots past the share, or
// during one when spell is set.
func orphanReadTreeAtStep(t *testing.T, spell bool) {
	const tagV, tagW byte = 0x21, 0x22
	var mu sync.Mutex
	var read weak.Pointer[tree.Snapshot]
	var armed, stepped, held, kept bool
	var fix *orphanFix
	name := "orphan clock lets go"
	if spell {
		name += " during a spell"
	}
	x := newOrphanFix(t, name, func(o *Options) {
		if spell {
			o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
		}
		o.published = func(s *Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			if !armed || stepped || read.Value() == s.Snapshot {
				return
			}
			// The record the clock's next run reads, which must be of the
			// tree read a minute on, by identity.
			rec := fix.v.list.orphanRec
			stepped, held, kept = true, !letGo(read), rec != nil && rec.of == read
		}
	})
	fix = x
	t0 := fakeEpoch
	for i, tag := range []byte{tagV, tagW} {
		seg := x.lv.tv.segmentOf(x.lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		plantFile(t, x.root, "log/"+segName(seg), seg)
		if i == 1 {
			mu.Lock()
			read, armed = weakTree(x.v), true
			mu.Unlock()
		}
		x.at(time.Duration(i+1) * time.Minute)
		if _, ok := x.v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Fatalf("%d minutes on, the view does not show the folder of the segment merged then", i+1)
		}
	}
	mu.Lock()
	didStep, wasHeld, wasKept := stepped, held, kept
	mu.Unlock()
	switch {
	case !didStep:
		t.Fatal("two minutes on, the refresh published no view of a tree other than the one the clock read a minute on; want the view of its merge's step")
	case spell && wasHeld:
		t.Errorf("during a spell of roots past the share, the tree the clock read a minute on is reachable after %d collections as the next refresh publishes its merge's step; want it let go, the clock keeping the record of its roots in its place (decision J80)", gcTries)
	case !spell && wasHeld:
		t.Errorf("outside a spell, the tree the clock read a minute on is reachable after %d collections as the next refresh publishes its merge's step; want it let go, held by identity only (decision J74)", gcTries)
	}
	if spell && !wasKept {
		t.Error("during a spell of roots past the share, as the next refresh published its merge's step, the clock kept no record of the tree it read a minute on; want that record kept until the clock's next run, which reads it (decision G2)")
	}
	if spell {
		c1 := tree.Root{Node: format.NodeID{tagO, orphanC1}, Missing: format.NodeID{tagO, orphanP1}}
		c2 := tree.Root{Node: format.NodeID{tagO, orphanC2}, Missing: format.NodeID{tagO, orphanP2}}
		if rec := x.v.list.orphanRec; rec == nil || rec.of.Value() != x.v.tree || !rec.has(c1) || !rec.has(c2) {
			t.Errorf("during a spell, after the refresh two minutes on, the clock keeps the record %v, of the session's tree %v, holding C1 %v and C2 %v; want the record of the tree it last read, the session's, holding both", rec != nil, rec != nil && rec.of.Value() == x.v.tree, rec.has(c1), rec.has(c2))
		}
	}
	x.waits("two minutes on", orphanC1, orphanC2)
	if spell {
		x.holds("two minutes on", t0, map[byte]time.Time{orphanC1: t0})
		x.over("two minutes on", 1, t0)
	} else {
		x.holds("two minutes on", t0, map[byte]time.Time{orphanC1: t0, orphanC2: t0})
		x.over("two minutes on", 0, time.Time{})
	}
}

// orphanReadTreeRebuild is the case of a rebuild of the tree during a
// session while a spell of roots past the share lasts: the tree the clock
// last read, and the record of its roots that the spell has it keep, are
// let go before the rebuild's Builder runs.
func orphanReadTreeRebuild(t *testing.T) {
	faults := &histFaults{}
	var mu sync.Mutex
	var old weak.Pointer[tree.Snapshot]
	var oldGen [16]byte
	var armed, appended, held, recKept bool
	var fix *orphanFix
	x := newOrphanFix(t, "orphan clock lets go at a rebuild", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
		o.histFault = func(gen [16]byte, write bool) error {
			mu.Lock()
			if armed && write && !appended && gen != oldGen {
				appended, held, recKept = true, !letGo(old), fix.v.list.orphanRec != nil
			}
			mu.Unlock()
			return faults.fault(gen, write)
		}
	})
	fix = x
	t0 := fakeEpoch
	// A restart made to rebuild the tree puts the roots' versions in the
	// history file, which the failed read below reads.
	x.o = forceRebuild(x.o)
	x.restart()
	x.over("after a restart", 1, t0)
	c1 := format.NodeID{tagO, orphanC1}
	faults.failRead(t, x.v.Snapshot(), c1, oneHead(t, x.v.Snapshot(), c1))
	mu.Lock()
	oldGen, _ = x.v.hist.made()
	old, armed = weakTree(x.v), true
	mu.Unlock()
	x.at(time.Minute)
	mu.Lock()
	didAppend, wasHeld, wasKept := appended, held, recKept
	mu.Unlock()
	if !didAppend || wasHeld {
		t.Errorf("during a spell of roots past the share, as the rebuild's Builder first appended to a new generation of the history file (appended %v), the tree the clock last read was reachable: %v; want it let go (decision G19)", didAppend, wasHeld)
	}
	if wasKept {
		t.Error("during a spell of roots past the share, as the rebuild's Builder first appended, the clock kept the record of the tree it last read; want it let go with that tree (listSession.forgetTree; decisions G19 and J80)")
	}
	if x.v.Snapshot().Rebuilding() {
		t.Fatal("a minute on, the view is the placeholder of the rebuild; want the rebuilt view")
	}
	x.waits("a minute on, after the rebuild", orphanC1, orphanC2)
	x.over("a minute on, after the rebuild", 1, t0)
}
