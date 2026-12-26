// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the accept fixes after sub-step 11's build (the main Claude
// session's decisions J34 to J40 of 2026-12-15).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// viewSeen is what a test notes of one view the session published: whether
// it is report-only and the placeholder of a rebuild, and whether it shows
// the node it watches.
type viewSeen struct {
	reportOnly, rebuilding, shows bool
}

// viewLog notes, through the seam Options.published, each view the session
// publishes and whether it shows node, in phases a test names (mark).
type viewLog struct {
	node  format.NodeID
	mu    sync.Mutex
	phase string
	seen  map[string][]viewSeen
}

func newViewLog(node format.NodeID) *viewLog {
	return &viewLog{node: node, seen: map[string][]viewSeen{}}
}

// note is the seam: it notes s in the current phase.
func (l *viewLog) note(s *Snapshot) {
	_, shows := s.Node(l.node)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen[l.phase] = append(l.seen[l.phase], viewSeen{reportOnly: s.ReportOnly(), rebuilding: s.Rebuilding(), shows: shows})
}

// mark starts the phase name.
func (l *viewLog) mark(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.phase = name
}

// views returns what was noted in the phase name.
func (l *viewLog) views(name string) []viewSeen {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.seen[name])
}

// TestAcceptFailureAfterSeenReset checks that an acceptance that fails from
// step 6 on leaves no tree from before it as the session's tree (findings
// failed-accept-keeps-dropped-tree of the review of sub-step 11's landing
// and accept-error-after-seen-reset-keeps-dropped-versions of the review of
// its gaps; the main Claude session's decision J34 of 2026-12-15): folders
// 2-1 and 3-1 each have a segment, merged, and the one of 2-1 leaves the
// folder, so the acceptance drops it, listing its version and marking its
// row gone in its seen/xx file and in memory; then the acceptance fails
// after that seen reset, in four ways:
//   - its save of seen/tags fails, as on a full disk;
//   - with refused damaged in both copies (S4-7), its save of refused, a
//     write of the rest of step 7 (rebuildRest), fails;
//   - its closing key-file pass cannot list keys/, a passing store error:
//     that pass comes after the tree's rebuild, so the view right after the
//     failure is the rebuilt one, showing 3-1;
//   - the caller's context ends as seen/tags is saved, before the closing
//     key-file pass.
//
// And a fifth case, where the acceptance succeeds. In each case no view the
// session publishes during the acceptance that is not report-only shows
// 2-1, and AcceptFolder gives the failure, what it saved staying (2-1's
// version pending). The session then goes on, with no view after the
// failure showing 2-1: the next refresh, a minute later, rebuilds the tree
// from the rows kept with no wait, the view showing 3-1 and, but while S4-7
// holds, which merges nothing new, folder 4-1's new segment; the cache that
// Close writes names no gone row; and after a reopen the view shows the
// same. F-211 is the rule the tree rebuilt from the rows kept keeps; F-226,
// accepting the folder, stays in ci/rules-later.txt until slice 6, so F-211
// is the closest rule (decision Q7).
//
// Rules: F-211.
// Break it by: in AcceptFolder, keep the tree from before the acceptance as
// the session's tree through steps 6 and 7 (drop the unpublishTree before
// the seen reset: the cases of seen/tags and of refused show 2-1 after the
// failure); or run the closing key-file pass before the tree's rebuild, as
// before decision J34 (the case of keys/ leaves the placeholder, not the
// rebuilt view, right after the failure).
func TestAcceptFailureAfterSeenReset(t *testing.T) {
	type failure struct {
		name string
		// s47 damages refused, so S4-7 holds.
		s47 bool
		// dir fails a call of this device's state once armed, or cancels.
		dir func(call string, cancel context.CancelFunc) error
		// keys fails a call of the vault folder once armed.
		keys bool
		// rebuilt: right after the failure, the view is the rebuilt one.
		rebuilt bool
		ok      bool
	}
	cases := []failure{
		{name: "seen/tags cannot be saved", dir: func(call string, _ context.CancelFunc) error {
			if call == "SaveSeenTags" {
				return fmt.Errorf("%w: the disk is full", errInjected)
			}
			return nil
		}},
		{name: "refused cannot be saved under S4-7", s47: true, dir: func(call string, _ context.CancelFunc) error {
			if call == "SaveRefused" {
				return fmt.Errorf("%w: the disk is full", errInjected)
			}
			return nil
		}},
		{name: "keys/ cannot be listed by the closing pass", keys: true, rebuilt: true},
		{name: "the context ends before the closing pass", dir: func(call string, cancel context.CancelFunc) error {
			if call == "SaveSeenTags" {
				cancel()
			}
			return nil
		}},
		{name: "the acceptance succeeds", ok: true, rebuilt: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept failure after the seen reset")
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			ver := versionOf(t, a, s2)
			a.v.Close()
			if c.s47 {
				spoilState(t, a.o.StateRoot, a.tv.ID, "refused")
			}
			log := newViewLog(format.NodeID{2, 1})
			a.o.published = log.note
			a.o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 0, within: time.Hour}
			fd := a.faultOpen()
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			p := a.plan()
			if len(p.Missing) != 1 || p.Missing[0].ObjectID != wire.ObjectIDOf(s2) || c.s47 != listsDamaged(p, "refused", false) {
				t.Fatalf("setup: the plan drops %+v and lists damaged %+v; want the segment of 2-1, and refused when S4-7 holds", p.Missing, p.Damaged)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			saved, armed := false, false
			fd.failCalls(func(call string) error {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case call == "SaveAccepted":
					saved = true
				case saved && call == "SaveSeenTags":
					armed = true
				}
				if saved && c.dir != nil {
					return c.dir(call, cancel)
				}
				return nil
			})
			a.s.failCalls(func(sc storeCall) error {
				mu.Lock()
				defer mu.Unlock()
				if c.keys && armed && sc.Kind == store.KindKey && (sc.Method == "List" || sc.Method == "ListEach") {
					return fmt.Errorf("%w: keys/ cannot be listed now", errInjected)
				}
				return nil
			})
			log.mark("during")
			_, err := a.v.AcceptFolder(ctx, a.pw(a.p1), p)
			log.mark("after")
			fd.failCalls(nil)
			a.s.failCalls(nil)
			switch {
			case c.ok && err != nil:
				t.Fatalf("AcceptFolder: %v", err)
			case !c.ok && err == nil:
				t.Fatal("AcceptFolder gives no error, so this case does not hold")
			case !c.ok && !errors.Is(err, errInjected) && !errors.Is(err, context.Canceled):
				t.Fatalf("AcceptFolder gives %v, want the injected failure or the context's end", err)
			}
			for _, s := range log.views("during") {
				if s.shows && !s.reportOnly {
					t.Error("during the acceptance, a view that is not report-only shows 2-1, which the acceptance dropped")
				}
			}
			if pend, perr := a.v.PendingAccepted(); perr != nil || !listsVersion(pend, ver) || !seenGone(a.v, wire.ObjectIDOf(s2)) {
				t.Errorf("after the acceptance: pending %+v (%v), 2-1's row gone %v; want 2-1's version pending and its row gone", pend.Versions, perr, seenGone(a.v, wire.ObjectIDOf(s2)))
			}
			view := func(when string, rebuilt, s41 bool) {
				t.Helper()
				s := a.v.Snapshot()
				switch {
				case inView(a.v, format.NodeID{2, 1}):
					t.Errorf("%s, the view shows 2-1, whose version the acceptance dropped and listed", when)
				case rebuilt && (s.Rebuilding() || !inView(a.v, format.NodeID{3, 1})):
					t.Errorf("%s, the view is the placeholder %v and shows 3-1 %v; want the tree rebuilt from the rows kept", when, s.Rebuilding(), inView(a.v, format.NodeID{3, 1}))
				case !rebuilt && !s.Rebuilding():
					t.Errorf("%s, the view is not the placeholder; want the tree from before the acceptance let go", when)
				case s41 && !inView(a.v, format.NodeID{4, 1}):
					t.Errorf("%s, the view does not show folder 4-1, whose segment arrived after the acceptance", when)
				}
			}
			view("right after the acceptance", c.rebuilt, false)
			s4 := a.tv.segmentOf(a.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s4), s4)
			a.clock.Advance(time.Minute)
			mustRefresh(t, a.v)
			view("at the next refresh, a minute later", true, !c.s47)
			a.v.Close()
			key, ok := cacheKeyOf(t, a.o.StateRoot, a.tv.ID)
			if !ok || slices.Contains(key.Segments, wire.ObjectIDOf(s2)) || !slices.Contains(key.Segments, wire.ObjectIDOf(s3)) {
				t.Errorf("the cache Close writes loads %v, its key naming %d segments, 2-1's among them %v, 3-1's %v; want it written, naming 3-1's and not 2-1's", ok, len(key.Segments), slices.Contains(key.Segments, wire.ObjectIDOf(s2)), slices.Contains(key.Segments, wire.ObjectIDOf(s3)))
			}
			a.o.openDir = nil
			a.open()
			view("after a reopen", true, !c.s47)
			for _, s := range log.views("after") {
				if s.shows {
					t.Error("after the acceptance, the session published a view that shows 2-1")
				}
			}
		})
	}
}

// TestCacheKeyNamesGoneRowTreeHolds checks the defence in depth of the main
// Claude session's decision J34 of 2026-12-15 (heldSegments): folders 2-1
// and 3-1 each have a segment, merged; then, as an acceptance that kept its
// tree through the seen reset would leave it, 2-1's segment leaves the
// folder and its row is marked gone, in its seen/xx file and in memory,
// while the tree still holds its records, and the cache is written. Its key
// names 2-1's segment, which the tree holds, so the next Open refuses the
// cache, a key naming a gone row (loadCache), rebuilds from the rows kept,
// and shows 3-1 and not 2-1.
//
// Rules: F-211.
// Break it by: in heldSegments, leave out a gone row, as before decision
// J34 (list the rows merged and not gone).
func TestCacheKeyNamesGoneRowTreeHolds(t *testing.T) {
	a := newAcceptFixture(t, "cache key names a gone row the tree holds")
	s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
	plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
	mustRefresh(t, a.v)
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	id := wire.ObjectIDOf(s2)
	a.v.gate.Lock()
	err := func() error {
		sh, err := a.v.ss.dir.LoadSeenShard(id[0])
		if err != nil {
			return err
		}
		for i := range sh.Entries {
			if sh.Entries[i].ObjectID() == id {
				sh.Entries[i].Gone = true
			}
		}
		if err := a.v.ss.dir.SaveSeenShard(id[0], sh); err != nil {
			return err
		}
		a.v.seen.row(id).flags |= rowGone
		return a.v.writeCache(a.clock.Now())
	}()
	a.v.gate.Unlock()
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !inView(a.v, format.NodeID{2, 1}) {
		t.Fatal("setup: the tree does not hold 2-1, so this case does not hold")
	}
	a.v.Close()
	key, ok := cacheKeyOf(t, a.o.StateRoot, a.tv.ID)
	if !ok || !slices.Contains(key.Segments, id) {
		t.Errorf("the cache loads %v, its key naming 2-1's segment %v; want the segment the tree holds named, gone or not", ok, slices.Contains(key.Segments, id))
	}
	a.open()
	if inView(a.v, format.NodeID{2, 1}) || !inView(a.v, format.NodeID{3, 1}) {
		t.Errorf("after a reopen, the view shows 2-1 %v and 3-1 %v; want 3-1, and not 2-1, whose row is gone", inView(a.v, format.NodeID{2, 1}), inView(a.v, format.NodeID{3, 1}))
	}
}

// TestAcceptKeptUnreadRowStaysReportOnly checks that a row the acceptance
// keeps, whose versions the view showed before it and which its rebuild
// cannot read, keeps the view report-only until it merges again or a later
// acceptance drops it, Status naming it (finding
// kept-arriving-hidden-after-accept of the review of sub-step 11's landing;
// the main Claude session's decision J35 of 2026-12-15, its option 1); and,
// since decision J49 of 2026-12-15, that such a row is one that became
// unreadable between the plan and the rebuild, a row the tree holds and that
// is not delivered when the plan is made being dropped and listed (finding
// j35-hidden-mark-lost-at-restart). Folders 2-1 and 3-1 each have a
// segment, merged, and a writer with no key removes 2-1's; then either:
//   - a minute later the writer zero-fills 3-1's at its name, so a refresh
//     finds 2-1's missing and 3-1's not delivered, within its grace: the
//     plan drops both, counting nothing still arriving, and the acceptance
//     lists 3-1's version, the view right after it not report-only, Status
//     naming no segment and showing neither folder (decision J49, which
//     changed this case's expectation, 3-1 kept and the view report-only for
//     it, that decision J35 had given it); or
//   - 3-1's segment is delivered when the plan is made, which drops 2-1's
//     alone, and the writer zero-fills it during the acceptance, after its
//     list is saved and before its rebuild: right after the acceptance, and
//     at refreshes a minute and an hour later, the view is report-only,
//     shows neither folder, and Status lists StopReportOnly and names 3-1's
//     segment alone; no view published from the acceptance on that is not
//     report-only lacks 3-1 until it merges again or is listed. Then 3-1's
//     segment arrives whole, and the next refresh merges it, the view
//     showing 3-1 and not report-only; or its grace ends, the view is
//     report-only for it, and a later acceptance drops it and lists its
//     version, the view no longer report-only; or, within its grace, a later
//     acceptance drops it and lists its version, the hidden row counting as
//     one the tree holds (decision J49) [judgement, the builder's].
//
// F-018 and F-188 (a file not delivered is never an error for 24 hours) are
// the rules of the row not delivered, and F-129 (the version ids listed)
// that of the list; F-222, report-only, and F-226, accepting the folder,
// stay in ci/rules-later.txt until slices 5 and 6, so these are the closest
// rules (decision Q7).
//
// Rules: F-018, F-188, F-129.
// Break it by: in AcceptFolder, leave unmarked the rows the tree from before
// the acceptance held (drop markHeld: when 3-1 is zero-filled during the
// acceptance, the view right after it is not report-only and lacks 3-1); or
// publish the rebuilt view with no provisional verdict (drop the provisional
// mark before the rebuild: during the acceptance a view that is not
// report-only lacks 3-1); or, in judge, leave a hidden row out of the verdict
// (the view turns not report-only at the refresh a minute later, 3-1 still
// unread); or keep a row the tree holds while it is within its grace, as
// decision J35 had it (dropsRow without its clause for a row not delivered
// that the tree holds: when 3-1 is zero-filled before the plan, the plan
// keeps it and the view right after the acceptance is report-only, its
// version listed nowhere); or count a hidden row as held no more
// (heldByTree without its rowHidden clause: the later acceptance within the
// grace keeps 3-1, the view staying report-only).
func TestAcceptKeptUnreadRowStaysReportOnly(t *testing.T) {
	for _, c := range []struct {
		name string
		// before: 3-1's segment is zero-filled before the plan, else during
		// the acceptance; then, when kept, it arrives whole, or its grace
		// ends before a later acceptance, or a later acceptance comes within
		// its grace.
		before, arrives, graceEnds bool
	}{
		{name: "zero-filled before the plan: listed", before: true},
		{name: "zero-filled during the acceptance, then the segment arrives whole", arrives: true},
		{name: "zero-filled during the acceptance, then its grace ends and a later acceptance drops it", graceEnds: true},
		{name: "zero-filled during the acceptance, then a later acceptance within its grace drops it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept keeps an unread row report-only")
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			id2, id3 := wire.ObjectIDOf(s2), wire.ObjectIDOf(s3)
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			v3 := versionOf(t, a, s3)
			a.v.Close()
			log := newViewLog(format.NodeID{3, 1})
			a.o.published = log.note
			fd := a.faultOpen()
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			a.clock.Advance(time.Minute)
			zeroFill := func() { plantFile(t, a.f.Root(), "log/"+segName(s3), make([]byte, len(s3))) }
			if c.before {
				zeroFill()
				a.clock.Advance(time.Minute)
			}
			mustRefresh(t, a.v)
			p := a.plan()
			dropped := func(p AcceptPlan, id wire.ObjectID) bool {
				return slices.ContainsFunc(p.Missing, func(s SegmentRef) bool { return s.ObjectID == id })
			}
			if c.before {
				if len(p.Missing) != 2 || !dropped(p, id2) || !dropped(p, id3) || p.StillArriving != 0 {
					t.Errorf("3-1 zero-filled before the plan: the plan drops %+v and counts %d still arriving; want 2-1's and 3-1's segments dropped, none still arriving (decision J49)", p.Missing, p.StillArriving)
				}
				r := a.acceptOK(p)
				st := a.v.Status()
				if !listsVersion(r, v3) || a.v.Snapshot().ReportOnly() || hasStop(st, StopReportOnly) || len(st.ReportOnly.Segments)+st.ReportOnly.More != 0 {
					t.Errorf("right after the acceptance: 3-1's version listed %v, the view report-only %v, StopReportOnly %v, Status names %d segments and %d more; want it listed, nothing report-only (decision J49)",
						listsVersion(r, v3), a.v.Snapshot().ReportOnly(), hasStop(st, StopReportOnly), len(st.ReportOnly.Segments), st.ReportOnly.More)
				}
				if inView(a.v, format.NodeID{2, 1}) || inView(a.v, format.NodeID{3, 1}) {
					t.Errorf("right after the acceptance, the view shows 2-1 %v and 3-1 %v; want neither", inView(a.v, format.NodeID{2, 1}), inView(a.v, format.NodeID{3, 1}))
				}
				return
			}
			if len(p.Missing) != 1 || p.Missing[0].ObjectID != id2 || p.StillArriving != 0 {
				t.Fatalf("setup: the plan drops %+v and counts %d still arriving; want 2-1's segment alone dropped and none arriving, 3-1's delivered", p.Missing, p.StillArriving)
			}
			// 3-1's segment becomes unreadable between the plan and the
			// rebuild: zero-filled as the acceptance saves its list, after
			// step 5 and before step 6.
			zeroed := false
			fd.failCalls(func(call string) error {
				if call == "SaveAccepted" && !zeroed {
					zeroed = true
					zeroFill()
				}
				return nil
			})
			log.mark("hidden")
			a.acceptOK(p)
			fd.failCalls(nil)
			if !zeroed {
				t.Fatal("3-1's segment was not zero-filled during the acceptance, so this case does not hold")
			}
			hidden := func(when string) {
				t.Helper()
				st := a.v.Status()
				named := slices.ContainsFunc(st.ReportOnly.Segments, func(s SegmentRef) bool { return s.ObjectID == id3 })
				if !a.v.Snapshot().ReportOnly() || !hasStop(st, StopReportOnly) || !named || len(st.ReportOnly.Segments)+st.ReportOnly.More != 1 {
					t.Errorf("%s: the view report-only %v, StopReportOnly %v, Status names 3-1's segment %v among %d and %d more; want report-only, the stop, and 3-1's segment alone named",
						when, a.v.Snapshot().ReportOnly(), hasStop(st, StopReportOnly), named, len(st.ReportOnly.Segments), st.ReportOnly.More)
				}
				if inView(a.v, format.NodeID{2, 1}) || inView(a.v, format.NodeID{3, 1}) {
					t.Errorf("%s: the view shows 2-1 %v and 3-1 %v; want neither", when, inView(a.v, format.NodeID{2, 1}), inView(a.v, format.NodeID{3, 1}))
				}
			}
			hidden("right after the acceptance")
			for _, d := range []time.Duration{time.Minute, time.Hour} {
				a.clock.Advance(d)
				mustRefresh(t, a.v)
				hidden(fmt.Sprintf("a refresh %v later", d))
			}
			switch {
			case c.arrives:
				plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
				a.clock.Advance(a.o.Limits.FullListing + 1)
				mustRefresh(t, a.v)
				log.mark("merged")
				if !inView(a.v, format.NodeID{3, 1}) || a.v.Snapshot().ReportOnly() || hasStop(a.v.Status(), StopReportOnly) {
					t.Errorf("once 3-1's segment arrived whole, after a refresh: 3-1 in the view %v, report-only %v, StopReportOnly %v; want 3-1 merged again, nothing report-only",
						inView(a.v, format.NodeID{3, 1}), a.v.Snapshot().ReportOnly(), hasStop(a.v.Status(), StopReportOnly))
				}
			default:
				if c.graceEnds {
					a.clock.Advance(a.o.Limits.Grace)
					mustRefresh(t, a.v)
					if !a.v.Snapshot().ReportOnly() {
						t.Error("past its grace, 3-1's segment not delivered does not hold the view report-only")
					}
				}
				p := a.plan()
				if len(p.Missing) != 1 || p.Missing[0].ObjectID != id3 || p.StillArriving != 0 {
					t.Fatalf("the later plan drops %+v and counts %d still arriving, want 3-1's segment dropped (decision J49 within its grace)", p.Missing, p.StillArriving)
				}
				// From this acceptance's save of accepted on, 3-1's version
				// is listed; the views before it, of its step 0, are
				// report-only, 3-1's row counting or hidden.
				log.mark("listed")
				r := a.acceptOK(p)
				if !listsVersion(r, v3) || a.v.Snapshot().ReportOnly() || hasStop(a.v.Status(), StopReportOnly) {
					t.Errorf("the later acceptance lists 3-1's version %v, the view report-only %v, StopReportOnly %v; want it listed, nothing report-only",
						listsVersion(r, v3), a.v.Snapshot().ReportOnly(), hasStop(a.v.Status(), StopReportOnly))
				}
			}
			for _, s := range log.views("hidden") {
				if !s.reportOnly && !s.shows {
					t.Error("before 3-1's segment merged again or was listed, a view that is not report-only lacked 3-1")
				}
			}
		})
	}
}

// TestAcceptListsCandidateStep6CannotRestore checks that a segment of a
// damaged seen/xx file's range that step 5 of accepting the folder found
// present, and so did not list, and that step 6 then cannot restore, is
// listed, accepted being saved again with its entry before that seen/xx
// file is written (finding step7-present-at-step5-gone-at-step6 of the
// review of sub-step 11's landing; the main Claude session's decision J36
// of 2026-12-15, its option 1; from the review's probe): segments sa and sb
// of one chain are merged, then both their seen/xx files are damaged in
// both copies, so S4-7 holds and the plan drops nothing; during the
// acceptance, after step 5 and before step 6 (as the key half of step 7
// saves anchors), a writer removes sb's file. The acceptance lists sb's
// version, PendingAccepted gives it, after a reopen too, and past the grace
// the plan drops nothing and the version is still pending. When the write
// of a seen/xx file that follows that save of accepted fails, as a crash
// there, sb's version is pending after a reopen all the same. A third case
// crashes at the first seen/xx write after the acceptance's first save of
// accepted, step 5's, which since decision J78 holds the HeldUnlisted mark
// and not sb's version, a point the second case reached before that
// decision and no longer reaches (finding j36-test-change-drops-crash-point
// of the check of the durable mark; decision J79 of 2026-12-26): sb's
// seen/xx file is still damaged then, so after a reopen S4-7 holds, the view
// is report-only, and the next acceptance lists sb's version, which past
// the grace is still pending. F-129 (the version ids listed) is the
// closest rule; F-226, accepting the folder, stays in ci/rules-later.txt
// until slice 6 (decision Q7).
//
// Rules: F-129.
// Break it by: in resetSeen, write a damaged seen/xx file again without
// listing the candidates restoreShard could not restore, as before
// decision J36 (the first two cases fail: sb's version is named nowhere,
// and no save of accepted that lists it comes before a seen/xx file's
// write); or, in acceptedList, leave unlisted a candidate of a damaged
// seen/xx file that is not present (the third case fails: the next
// acceptance, whose step 5 finds sb gone, does not list its version).
func TestAcceptListsCandidateStep6CannotRestore(t *testing.T) {
	for _, c := range []struct {
		name string
		// crash fails the first seen/xx write after accepted is saved
		// listing sb's version, or, with early, after the acceptance's
		// first save of accepted, whatever it lists.
		crash, early bool
	}{
		{name: "no crash"},
		{name: "a crash at the seen/xx write after accepted", crash: true},
		{name: "a crash at the first seen/xx write after step 5's save of accepted", crash: true, early: true},
	} {
		crash := c.crash
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept lists a candidate step 6 cannot restore")
			sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			sb := a.tv.segmentOf(a.k1, 2, 2, sha256Of(sa), folderPut(2, 2, 2))
			for _, b := range [][]byte{sa, sb} {
				plantFile(t, a.f.Root(), "log/"+segName(b), b)
			}
			mustRefresh(t, a.v)
			vb := versionOf(t, a, sb)
			a.v.Close()
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sa))
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sb))
			fd := a.faultOpen()
			p := a.plan()
			if len(p.Missing) != 0 || !listsDamaged(p, seenShardOf(sb), false) {
				t.Fatalf("setup: the plan drops %+v and lists damaged %+v; want nothing dropped and sb's seen/xx damaged", p.Missing, p.Damaged)
			}
			var mu sync.Mutex
			removed, saved, failedWrite, before := false, false, false, false
			// listsSB reports whether accepted, as last saved, lists sb's
			// version: the crash comes at the seen/xx write that follows
			// that save, an acceptance's first save of accepted, at step
			// 5, holding the HeldUnlisted mark without sb's version (the
			// main Claude session's decision J78 of 2026-12-26).
			listsSB := func() bool {
				acc, err := fd.inner.LoadAccepted()
				return err == nil && acc != nil && slices.ContainsFunc(acc.Versions, func(x state.AcceptedVersion) bool { return x.Version == vb })
			}
			fd.failCalls(func(call string) error {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case call == "SaveAnchors" && !removed:
					removed = true
					if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(sb)))); err != nil {
						t.Error(err)
					}
				case call == "SaveAccepted":
					saved = true
				case crash && saved && !failedWrite && call == "SaveSeenShard" && (c.early || listsSB()):
					failedWrite, before = true, !listsSB()
					return fmt.Errorf("%w: a crash at the seen/xx write", errInjected)
				}
				return nil
			})
			r, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			fd.failCalls(nil)
			if !removed {
				t.Fatal("sb's file was not removed between step 5 and step 6, so this case does not hold")
			}
			switch {
			case crash && !failedWrite:
				t.Fatalf("no seen/xx file's write came after a save of accepted that lists sb's version (AcceptFolder gives %v)", err)
			case crash && !errors.Is(err, errInjected):
				t.Fatalf("AcceptFolder with the crash gives %v, want the failed write", err)
			case c.early && !before:
				t.Fatal("the crash came after a save of accepted that lists sb's version, not before it, so this case does not hold")
			case !crash && err != nil:
				t.Fatalf("AcceptFolder: %v", err)
			case !crash && !listsVersion(r, vb):
				t.Errorf("the acceptance lists %+v, without sb's version, which step 5 kept and step 6 could not restore", r.Versions)
			}
			pending := func(when string) {
				t.Helper()
				if pend, err := a.v.PendingAccepted(); err != nil || !listsVersion(pend, vb) {
					t.Errorf("%s: PendingAccepted gives %+v (%v), without sb's version", when, pend.Versions, err)
				}
			}
			if c.early {
				// sb's seen/xx file is still damaged: S4-7 holds after a reopen,
				// and the acceptance that ends it lists sb's version.
				a.v.Close()
				a.o.openDir = nil
				a.open()
				if !a.v.Snapshot().ReportOnly() || !hasStop(a.v.Status(), StopStateDamaged) {
					t.Errorf("after a reopen: report-only %v, StopStateDamaged %v; want both, sb's seen/xx file being still damaged", a.v.Snapshot().ReportOnly(), hasStop(a.v.Status(), StopStateDamaged))
				}
				if r := a.acceptOK(a.plan()); !listsVersion(r, vb) {
					t.Errorf("the next acceptance lists %+v, without sb's version, whose segment left the folder", r.Versions)
				}
			} else {
				pending("after the acceptance")
				a.v.Close()
				a.o.openDir = nil
				a.open()
				pending("after a reopen")
				if crash {
					a.acceptOK(a.plan())
				}
			}
			a.clock.Advance(a.o.Limits.Grace + time.Hour)
			mustRefresh(t, a.v)
			if p := a.plan(); len(p.Missing) != 0 || len(p.Damaged) != 0 {
				t.Errorf("past the grace, the plan drops %d and lists damaged %+v; want nothing", len(p.Missing), p.Damaged)
			}
			pending("past the grace")
		})
	}
}

// sha256Of returns the SHA-256 of b, a segment's previous-segment hash for
// the next one of its chain.
func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

// keyFilesWatch wraps this device's state of a vault for
// TestAcceptLetsGoOfKeyFileCopies: once armed, it takes a weak pointer to
// the stored copies each LoadKeyFiles gives.
type keyFilesWatch struct {
	stateDir
	mu     sync.Mutex
	armed  bool
	copies []weak.Pointer[[]byte]
}

func (w *keyFilesWatch) LoadKeyFiles() (*state.KeyFiles, error) {
	kf, err := w.stateDir.LoadKeyFiles()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.armed && kf != nil && len(kf.Files) > 0 {
		w.copies = append(w.copies, weak.Make(&kf.Files[0]))
	}
	return kf, err
}

// held returns how many of the copies watched are reachable, and how many
// were watched.
func (w *keyFilesWatch) held() (reachable, watched int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range w.copies {
		if p.Value() != nil {
			reachable++
		}
	}
	return reachable, len(w.copies)
}

// TestAcceptLetsGoOfKeyFileCopies checks that accepting the folder holds no
// stored copy of a key file, which keyfiles holds up to about 10 MiB of
// (the slice 4 plan's 5.5), through the tree's rebuild (its 2.5; finding
// keyfiles-copies-held-through-rebuild of the review of sub-step 11's
// landing; the main Claude session's decision J37 of 2026-12-15): folders
// 2-1 and 3-1 each have a segment, merged, and the one of 2-1 leaves the
// folder; as the rebuild's Builder first appends, after two collections,
// none of the copies that any load of keyfiles gave during the acceptance
// is reachable, with anchors whole, and with anchors lost, when step 1
// seeds anchors from the copies and the key half of step 7 rebuilds
// keyfiles from them. F-211 is the rule of the tree the rebuild makes, as
// for TestAcceptRebuildsUnpublishedFirst; no rule covers what local state
// holds in memory (decision Q7).
//
// Rules: F-211.
// Break it by: in AcceptFolder, keep step 1's pass result reachable through
// the rebuild (drop the line that sets ap.res and pass to nil).
func TestAcceptLetsGoOfKeyFileCopies(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "anchors whole"
		if lost {
			name = "anchors lost"
		}
		t.Run(name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept lets go of the key file copies")
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			a.v.Close()
			if lost {
				spoilAnchors(t, a.o.StateRoot, a.tv.ID)
			}
			var w *keyFilesWatch
			a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
				d, err := state.Open(root, vault)
				if err != nil {
					return nil, err
				}
				w = &keyFilesWatch{stateDir: d}
				return w, nil
			}
			var armed, appended bool
			reachable, watched := -1, 0
			a.o.histFault = func(gen [16]byte, write bool) error {
				if armed && write && !appended {
					appended = true
					runtime.GC()
					runtime.GC()
					reachable, watched = w.held()
				}
				return nil
			}
			a.open()
			if lost != hasStop(a.v.Status(), StopStateDamaged) {
				t.Fatalf("setup: S4-7 holds %v, want %v", hasStop(a.v.Status(), StopStateDamaged), lost)
			}
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			mustRefresh(t, a.v)
			p := a.plan()
			w.mu.Lock()
			w.armed = true
			w.mu.Unlock()
			armed = true
			if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
				t.Fatalf("AcceptFolder: %v", err)
			}
			if !appended || watched == 0 {
				t.Fatalf("the Builder appended %v, with %d loads of keyfiles watched, so this case does not hold", appended, watched)
			}
			if reachable != 0 {
				t.Errorf("as the rebuild's Builder first appended, %d of the %d stored copies loaded during the acceptance were reachable; want none", reachable, watched)
			}
		})
	}
}

// sameList reports whether r and pend list the same versions and segments,
// in the same order, with the same Incomplete mark.
func sameList(r, pend AcceptResult) bool {
	return slices.Equal(r.Versions, pend.Versions) && slices.Equal(r.Unknown, pend.Unknown) && r.Incomplete == pend.Incomplete
}

// TestAcceptGivesSavedListWithLaterError checks that, once accepting the
// folder has saved its accepted list, AcceptFolder gives that list, filled,
// together with any later error, so that the caller need not ask
// PendingAccepted to learn what left the view (notes
// error-after-commit-hides-result of the review of sub-step 11's landing
// and accept-failed-rebuild-empty-result of the review of the whole
// sub-step; the main Claude session's decision J38 of 2026-12-15): folders
// 2-1 and 3-1 each have a segment, merged, and the one of 2-1 leaves the
// folder, so the acceptance drops it; then:
//   - the save of accepted fails: nothing is listed, and the result is
//     empty;
//   - after it, the save of seen/tags fails; with refused damaged (S4-7),
//     the save of refused fails; the rebuild of the tree fails, every
//     append to the history file failing; or the closing key-file pass
//     cannot list keys/: the result lists 2-1's version with the error.
//
// And, with two seen/xx files damaged and a segment step 5 kept removed
// before step 6 (TestAcceptListsCandidateStep6CannotRestore's case), the
// save of accepted that would list it fails: the result lists what was
// saved, without it. In each case the result is the list PendingAccepted
// gives. F-129 (the version ids listed) is the closest rule; F-226 stays in
// ci/rules-later.txt until slice 6 (decision Q7).
//
// Rules: F-129.
// Break it by: in AcceptFolder, give an empty result with an error that
// comes after the save of accepted, as before decision J38 (the result
// lacks 2-1's version, which PendingAccepted lists); or, in listLost, keep
// in the list what a failed save did not save (the result lists the lost
// candidate's version, which PendingAccepted does not).
func TestAcceptGivesSavedListWithLaterError(t *testing.T) {
	type setup struct {
		name string
		// s47 damages refused; lost is the J36 case.
		s47, lost bool
		// dir fails a call of this device's state (after accepted's first
		// save when saved is set), keys fails the closing pass's listing,
		// hist every append to the history file once armed.
		dir         func(call string, saved bool) error
		keys, hist  bool
		wantVersion bool
	}
	full := func(call string) error { return fmt.Errorf("%w: the disk is full, at %s", errInjected, call) }
	cases := []setup{
		{name: "accepted cannot be saved", dir: func(call string, saved bool) error {
			if call == "SaveAccepted" {
				return full(call)
			}
			return nil
		}},
		{name: "seen/tags cannot be saved", wantVersion: true, dir: func(call string, saved bool) error {
			if saved && call == "SaveSeenTags" {
				return full(call)
			}
			return nil
		}},
		{name: "refused cannot be saved under S4-7", s47: true, wantVersion: true, dir: func(call string, saved bool) error {
			if saved && call == "SaveRefused" {
				return full(call)
			}
			return nil
		}},
		{name: "the rebuild fails", hist: true, wantVersion: true},
		{name: "keys/ cannot be listed by the closing pass", keys: true, wantVersion: true},
		{name: "a lost candidate cannot be listed", lost: true, dir: func(call string, saved bool) error {
			if call == "SaveAccepted" {
				return full(call)
			}
			return nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept gives the saved list with a later error")
			var gone []byte
			if c.lost {
				sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
				gone = a.tv.segmentOf(a.k1, 2, 2, sha256Of(sa), folderPut(2, 2, 2))
				for _, b := range [][]byte{sa, gone} {
					plantFile(t, a.f.Root(), "log/"+segName(b), b)
				}
			} else {
				gone = a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
				s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
				plantFile(t, a.f.Root(), "log/"+segName(gone), gone)
				plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			}
			mustRefresh(t, a.v)
			ver := versionOf(t, a, gone)
			a.v.Close()
			if c.s47 {
				spoilState(t, a.o.StateRoot, a.tv.ID, "refused")
			}
			if c.lost {
				spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(gone))
			}
			var mu sync.Mutex
			armed, saved, removed := false, false, false
			a.o.histFault = func(gen [16]byte, write bool) error {
				mu.Lock()
				defer mu.Unlock()
				if c.hist && armed && write {
					return fmt.Errorf("%w: the disk is full", errInjected)
				}
				return nil
			}
			fd := a.faultOpen()
			if !c.lost {
				if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(gone)))); err != nil {
					t.Fatal(err)
				}
			}
			p := a.plan()
			fd.failCalls(func(call string) error {
				mu.Lock()
				defer mu.Unlock()
				if c.lost && call == "SaveAnchors" && !removed {
					removed = true
					if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(gone)))); err != nil {
						t.Error(err)
					}
				}
				if call == "SaveAccepted" {
					defer func() { saved = true }()
				}
				if call == "SaveSeenTags" && saved {
					armed = true
				}
				if c.dir != nil {
					return c.dir(call, saved)
				}
				return nil
			})
			a.s.failCalls(func(sc storeCall) error {
				mu.Lock()
				defer mu.Unlock()
				if c.keys && armed && sc.Kind == store.KindKey && (sc.Method == "List" || sc.Method == "ListEach") {
					return fmt.Errorf("%w: keys/ cannot be listed now", errInjected)
				}
				return nil
			})
			r, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			fd.failCalls(nil)
			a.s.failCalls(nil)
			mu.Lock()
			armed = false
			mu.Unlock()
			if !errors.Is(err, errInjected) {
				t.Fatalf("AcceptFolder gives %v, want the injected failure", err)
			}
			if c.lost && !removed {
				t.Fatal("the candidate was not removed between step 5 and step 6, so this case does not hold")
			}
			pend, perr := a.v.PendingAccepted()
			if perr != nil {
				t.Fatal(perr)
			}
			if !sameList(r, pend) {
				t.Errorf("AcceptFolder gives the list %+v and %+v with the error; PendingAccepted gives %+v and %+v; want the list saved", r.Versions, r.Unknown, pend.Versions, pend.Unknown)
			}
			if listsVersion(r, ver) != c.wantVersion {
				t.Errorf("the result lists the dropped or lost version %v, want %v", listsVersion(r, ver), c.wantVersion)
			}
		})
	}
}
