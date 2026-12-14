// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The device tags of the orphan clock's test: O writes the folders whose
// parents have no version, and R the record of one of those parents.
const (
	tagO byte = 0x0d
	tagR byte = 0x0e
)

// The fixture's orphan roots, C1 and C2, and the folders P1 and P2 that
// hold them back, each node {tagO, n} by its last byte n.
const (
	orphanC1, orphanP1 byte = 1, 0x11
	orphanC2, orphanP2 byte = 2, 0x12
)

// orphanParents gives the parent of each of the fixture's orphan roots.
var orphanParents = map[byte]byte{orphanC1: orphanP1, orphanC2: orphanP2}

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
// listing of the shard folders of log/ marked closed, and its layout check
// names the folder of each kind marked aside as stood in for
// (store.LayoutError).
type orphanFix struct {
	t      *testing.T
	lv     *listingVault
	o      Options
	clock  *fakeClock
	root   string
	s      *recordingFolder
	v      *Vault
	parent []byte
	mu     sync.Mutex
	closed map[string]bool // shard folders of log/
	aside  map[store.Kind]bool
}

// newOrphanFix returns the fixture, its session opened; edit, when set, is
// given the options before the Open.
func newOrphanFix(t *testing.T, name string, edit func(*Options)) *orphanFix {
	x := &orphanFix{t: t, lv: newListingVault(t, name), closed: map[string]bool{}, aside: map[store.Kind]bool{}}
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
//     under Recovered, and they stay there after a restart; P1's segment
//     then arrives and C1 goes home under P1, its time dropped, C2 still
//     under Recovered, and the session writes nothing to the vault folder;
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
// Break it by: release a root once an hour has passed since its first
// sight, without waiting for a full listing after the hour (every case: the
// first releases both roots an hour on, the others 70 minutes on); or count
// a full listing that could not list a shard folder kept as whole (the
// folder's case releases both 70 minutes on); or count one that could not
// list a shard folder past the budget of folders as whole (the far folder's
// case releases both 70 minutes on); or release no root while a folder
// cannot be listed (both folder cases: both wait 24 hours on); or count no
// root released while a folder could not be read (both folder cases: Status
// counts 0 at 24 hours); or count a listing during which a folder is stood
// in for (each stood-in case releases both 70 minutes on); or give each
// root the time of each Open (the first case: both wait after the restart);
// or keep the time of a root whose parent arrived (the first case and both
// folder cases: timers keeps C1's).
func TestOrphanReleasedAfterHourAndFullListing(t *testing.T) {
	t.Run("an hour and a full listing, then the parent", orphanHourAndFullListing)
	t.Run("a shard folder of log/ that cannot be listed", func(t *testing.T) { orphanFolderNotReady(t, false) })
	t.Run("a shard folder past the budget of folders that cannot be listed", func(t *testing.T) { orphanFolderNotReady(t, true) })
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
