// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the accept fixes of the round after the usage-limit pause (the
// main Claude session's decision J59 of 2026-12-19) that extend no earlier
// test.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestAcceptListsHeldRowItsRebuildCannotRead checks that a row whose
// records the tree from before an acceptance held, which the acceptance
// keeps and the rebuild after it cannot read, is listed in accepted as a
// segment of unknown versions, with its tag and sequence number, accepted
// being saved again before the rebuilt view is published, so that its
// version never leaves a view that is not report-only without being
// listed, after a restart too, whatever made it unreadable (finding
// j49-same-size-time-change-hidden-lost-at-restart of the review of the
// accept fixes of 2026-12-15, from its probes; the main Claude session's
// decision J59 of 2026-12-19). Folders 2-1 and 3-1 each have a segment,
// merged, and a writer with no key removes 2-1's, so the owner accepts the
// folder; the plan drops 2-1's segment alone, 3-1's being delivered. Then,
// in four orders:
//   - before the plan, the writer replaces 3-1's bytes, keeping the file's
//     size and modification time, so the listing takes it unread as the
//     row's (F-222) and the plan keeps it, and the acceptance's rebuild
//     cannot read it (the review's probe);
//   - the writer zero-fills 3-1's segment during the acceptance, after its
//     list is saved and before its rebuild;
//   - the acceptance's rebuild fails on the history file, as on a full
//     disk, the writer zero-fills 3-1's segment after it, and the session's
//     next rebuild, once Limits.FullListing has passed (decision G6),
//     cannot read it;
//   - as in the second, and the save of accepted that lists 3-1 fails: the
//     acceptance gives that error with the list it saved before, the
//     placeholder staying the view, and the next refresh, a minute later,
//     rebuilds at once, as after decision J34, and lists it.
//
// The acceptance's result names 3-1's segment when its own rebuild lists
// it. Once the rebuild that lists it has ended, after a Close and a reopen
// within the grace, at refreshes a minute, an hour and 12 hours later, and
// past the grace, the view is report-only or shows 3-1, or 3-1's segment is
// pending (PendingAccepted), which it is after the reopen, as an Unknown
// entry with its tag and sequence number; every view published before that
// listing is report-only or shows 3-1. Then 3-1's segment comes back whole:
// a refresh merges it, the row never having been dropped, and its entry
// stays pending until the caller confirms it.
//
// F-018 and F-188 (a file not delivered is never an error for 24 hours) are
// the rules of the row the rebuild cannot read, and F-103 (the sequence
// number listed) that of the entry; F-222, report-only, and F-226,
// accepting the folder, stay in ci/rules-later.txt until slices 5 and 6, so
// these are the closest rules (decision Q7).
//
// Rules: F-018, F-188, F-103.
// Break it by: in rebuildInSession, publish the rebuilt view without
// listing the held rows it could not read (drop listUnread: every order
// fails, no save listing 3-1's segment: in the first three a view that is
// not report-only lacks 3-1 before it is listed, and in the last the
// acceptance gives no failure, its save of the list never made; since the
// main Claude session's decision J78 of 2026-12-26 the reopen lists it,
// accepted's HeldUnlisted mark staying set); or, when the save of that
// list fails, keep decision G6's wait before the next rebuild (leave
// rebuildFailed set: the last order fails, the refresh a minute later not
// rebuilding); or publish the rebuilt view all the same when
// that save fails, giving its error (the last order fails: the view after
// the failed acceptance is not the placeholder, and no later rebuild lists
// 3-1).
func TestAcceptListsHeldRowItsRebuildCannotRead(t *testing.T) {
	for _, c := range []struct {
		name string
		// sameSig: 3-1's bytes are replaced before the plan, its size and
		// time kept; failRebuild: the acceptance's rebuild fails on the
		// history file, and 3-1 is zero-filled after it; otherwise 3-1 is
		// zero-filled during the acceptance, and with failSave the save of
		// accepted that lists it fails once.
		sameSig, failRebuild, failSave bool
	}{
		{name: "bytes changed before the plan, size and time kept", sameSig: true},
		{name: "zero-filled between the plan and the rebuild"},
		{name: "the acceptance's rebuild fails, then zero-filled", failRebuild: true},
		{name: "zero-filled between the plan and the rebuild, the list's save failing once", failSave: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept lists a held row its rebuild cannot read")
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			id2, id3 := wire.ObjectIDOf(s2), wire.ObjectIDOf(s3)
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			v2, v3 := versionOf(t, a, s2), versionOf(t, a, s3)
			want := AcceptedSegment{ObjectID: id3, Tag: [16]byte{3}, Seq: 1}
			a.v.Close()
			log := newViewLog(format.NodeID{3, 1})
			a.o.published = log.note
			var mu sync.Mutex
			full := false
			a.o.histFault = func(gen [16]byte, write bool) error {
				mu.Lock()
				defer mu.Unlock()
				if full && write {
					return fmt.Errorf("%w: the disk is full", errInjected)
				}
				return nil
			}
			setFull := func(b bool) {
				mu.Lock()
				full = b
				mu.Unlock()
			}
			log.mark("before the list")
			fd := a.faultOpen()
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			a.clock.Advance(time.Minute)
			if c.sameSig {
				p3 := filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s3)))
				fi, err := os.Stat(p3)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p3, bytes.Repeat([]byte{0xA5}, len(s3)), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(p3, fi.ModTime(), fi.ModTime()); err != nil {
					t.Fatal(err)
				}
				if fi2, err := os.Stat(p3); err != nil || fi2.Size() != fi.Size() || !fi2.ModTime().Equal(fi.ModTime()) {
					t.Fatalf("setup: 3-1's file is not at its old size and time (%v)", err)
				}
			}
			mustRefresh(t, a.v)
			if !inView(a.v, format.NodeID{3, 1}) {
				t.Fatal("setup: the view does not show 3-1 before the acceptance, so this case does not hold")
			}
			p := a.plan()
			if len(p.Missing) != 1 || p.Missing[0].ObjectID != id2 || p.StillArriving != 0 {
				t.Fatalf("setup: the plan drops %+v and counts %d still arriving; want 2-1's segment alone dropped, 3-1's delivered", p.Missing, p.StillArriving)
			}
			zeroFill := func() { plantFile(t, a.f.Root(), "log/"+segName(s3), make([]byte, len(s3))) }
			// The first save of accepted is step 5's, which lists 2-1's
			// version; the next lists 3-1's segment, before the rebuilt view
			// is published.
			saves := 0
			fd.failCalls(func(call string) error {
				if call != "SaveAccepted" {
					return nil
				}
				saves++
				switch {
				case saves == 1 && !c.sameSig && !c.failRebuild:
					zeroFill()
				case saves == 2 && c.failSave:
					return errInjected
				case saves >= 2:
					log.mark("listed")
				}
				return nil
			})
			setFull(c.failRebuild)
			r, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			setFull(false)
			if c.failRebuild || c.failSave {
				if !errors.Is(err, errInjected) {
					t.Fatalf("AcceptFolder gives %v; want the injected failure", err)
				}
				if !listsVersion(r, v2) || slices.Contains(r.Unknown, want) {
					t.Errorf("the failed acceptance gives the list %+v, %+v; want 2-1's version, saved before the failure, and not 3-1's segment (decision J38)", r.Versions, r.Unknown)
				}
				if !a.v.Snapshot().Rebuilding() {
					t.Error("after the failed acceptance, the view is not the placeholder")
				}
			} else {
				if err != nil {
					t.Fatalf("AcceptFolder: %v", err)
				}
				if !slices.Contains(r.Unknown, want) {
					t.Errorf("the acceptance lists %+v in Unknown; want 3-1's segment, with its tag and sequence number (decision J59)", r.Unknown)
				}
			}
			switch {
			case c.failRebuild:
				zeroFill()
				// The next try waits Limits.FullListing (decision G6).
				a.clock.Advance(time.Minute)
				mustRefresh(t, a.v)
				a.clock.Advance(a.o.Limits.FullListing)
				mustRefresh(t, a.v)
			case c.failSave:
				// The rebuild is due at once, as after decision J34.
				a.clock.Advance(time.Minute)
				mustRefresh(t, a.v)
				if a.v.Snapshot().Rebuilding() {
					t.Error("the refresh a minute after the failed save of the list did not rebuild; want the rebuild due at once (decisions J59 and J34)")
				}
			}
			fd.failCalls(nil)
			check := func(when string) {
				t.Helper()
				pend, err := a.v.PendingAccepted()
				if err != nil {
					t.Fatalf("%s: PendingAccepted: %v", when, err)
				}
				listed := slices.Contains(pend.Unknown, want) || listsVersion(pend, v3)
				if !a.v.Snapshot().ReportOnly() && !inView(a.v, format.NodeID{3, 1}) && !listed {
					t.Errorf("%s: the view is not report-only, lacks 3-1, and 3-1 is listed nowhere", when)
				}
			}
			check("once the rebuild after the acceptance has ended")
			a.v.Close()
			a.open()
			check("after a reopen within the grace")
			if pend, err := a.v.PendingAccepted(); err != nil || !slices.Contains(pend.Unknown, want) {
				t.Errorf("after a reopen, PendingAccepted lists %+v in Unknown (%v); want 3-1's segment, with its tag and sequence number (decision J59)", pend.Unknown, err)
			}
			for _, d := range []time.Duration{time.Minute, time.Hour, 12 * time.Hour} {
				a.clock.Advance(d)
				mustRefresh(t, a.v)
				check(fmt.Sprintf("a refresh %v later", d))
			}
			a.clock.Advance(a.o.Limits.Grace)
			mustRefresh(t, a.v)
			check("past the grace")
			for _, s := range log.views("before the list") {
				if !s.reportOnly && !s.shows {
					t.Error("before 3-1's segment was listed, a view that is not report-only lacked 3-1")
				}
			}
			if len(log.views("listed")) == 0 {
				t.Error("no view was published once 3-1's segment was listed, so the views were not checked")
			}
			// 3-1's segment comes back whole: its row, never dropped, merges
			// again, and its entry stays until the caller confirms it.
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			a.clock.Advance(a.o.Limits.FullListing + time.Minute)
			mustRefresh(t, a.v)
			pend, err := a.v.PendingAccepted()
			if err != nil || !inView(a.v, format.NodeID{3, 1}) || a.v.Snapshot().ReportOnly() || !slices.Contains(pend.Unknown, want) {
				t.Errorf("once 3-1's segment came back whole, after a refresh: 3-1 in the view %v, report-only %v, its segment pending %v (%v); want it merged again, nothing report-only, and its entry kept until confirmed",
					inView(a.v, format.NodeID{3, 1}), a.v.Snapshot().ReportOnly(), slices.Contains(pend.Unknown, want), err)
			}
		})
	}
}

// TestAcceptMarksIncompleteWhenHeldRowFindsNoRoom checks that a row the
// acceptance's rebuild cannot read, whose segment finds no room within the
// accepted list's budget of segments, marks the list Incomplete, as an
// entry of an acceptance that finds no room does (the main Claude
// session's decisions J17 of 2026-12-15 and J59 of 2026-12-19): with a
// budget of no segment of unknown versions, folders 2-1 and 3-1 each have
// a segment, merged; a writer with no key removes 2-1's, and zero-fills
// 3-1's during the acceptance, after its list is saved and before its
// rebuild. The acceptance's result lists 2-1's version and carries the
// Incomplete mark, with no entry for 3-1's segment, and PendingAccepted
// gives the same after a reopen: the version that left the view is not
// named, and the mark says that some may not be, which M3 reads before it
// confirms anything (AcceptResult.Incomplete). F-129 (the version ids
// listed) is the closest rule, as for decision J17's own test; F-226,
// accepting the folder, stays in ci/rules-later.txt until slice 6
// (decision Q7).
//
// Rules: F-129.
// Break it by: in listRows, which listUnread calls, leave the list as it
// was when a segment finds no room (neither the result nor the list after
// the reopen carries the mark).
func TestAcceptMarksIncompleteWhenHeldRowFindsNoRoom(t *testing.T) {
	a := newAcceptFixture(t, "accept marks incomplete when a held row finds no room")
	s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	id2, id3 := wire.ObjectIDOf(s2), wire.ObjectIDOf(s3)
	plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
	plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
	mustRefresh(t, a.v)
	v2 := versionOf(t, a, s2)
	a.v.Close()
	a.o.acceptCaps = &acceptedBudget{versions: 1 << 15, unknown: 0}
	fd := a.faultOpen()
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	p := a.plan()
	if len(p.Missing) != 1 || p.Missing[0].ObjectID != id2 {
		t.Fatalf("setup: the plan drops %+v; want 2-1's segment alone, 3-1's delivered", p.Missing)
	}
	zeroed := false
	fd.failCalls(func(call string) error {
		if call == "SaveAccepted" && !zeroed {
			zeroed = true
			plantFile(t, a.f.Root(), "log/"+segName(s3), make([]byte, len(s3)))
		}
		return nil
	})
	r := a.acceptOK(p)
	fd.failCalls(nil)
	if !zeroed {
		t.Fatal("setup: 3-1's segment was not zero-filled during the acceptance")
	}
	names3 := func(r AcceptResult) bool {
		return slices.ContainsFunc(r.Unknown, func(s AcceptedSegment) bool { return s.ObjectID == id3 })
	}
	if !r.Incomplete || !listsVersion(r, v2) || names3(r) {
		t.Errorf("the acceptance gives Incomplete %v, 2-1's version listed %v, 3-1's segment listed %v; want the mark, 2-1's version, and no room for 3-1's segment (decisions J17 and J59)", r.Incomplete, listsVersion(r, v2), names3(r))
	}
	a.v.Close()
	a.open()
	pend, err := a.v.PendingAccepted()
	if err != nil || !pend.Incomplete || !listsVersion(pend, v2) || names3(pend) {
		t.Errorf("after a reopen, PendingAccepted gives Incomplete %v, 2-1's version listed %v, 3-1's segment listed %v (%v); want the mark kept, 2-1's version, and no entry for 3-1's segment",
			pend.Incomplete, listsVersion(pend, v2), names3(pend), err)
	}
}
