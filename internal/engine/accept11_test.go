// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the accept fixes of the round after sub-step 11's smaller fixes
// and sub-step 12.3 (the main Claude session's decisions J49 to J57 of
// 2026-12-15) that extend no earlier test.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestAcceptListsHeldRowAcrossRestart checks that accepting the folder
// drops and lists a row whose records the tree holds and that is not
// delivered when the plan is made, rather than keep it while it is within
// its grace, so that its version never leaves a view that is not
// report-only without being listed, after a restart within the grace too
// (finding j35-hidden-mark-lost-at-restart of the reviews of the accept
// fixes; the main Claude session's decision J49 of 2026-12-15, which
// narrows decision J3's item 8, the rows within their 24 hours kept, to
// rows the tree does not hold). In TestAcceptKeptUnreadRowStaysReportOnly's
// order, a writer's with no key: folders 2-1 and 3-1 each have a segment,
// merged; the writer removes 2-1's and, a minute later, zero-fills 3-1's at
// its name, so a refresh finds 2-1's missing and 3-1's not delivered,
// within its grace. The plan drops both and counts nothing still arriving;
// the acceptance lists 3-1's version. Right after it, after a Close and a
// reopen within the grace, at refreshes a minute, an hour and 12 hours
// later, and past the grace, 3-1's version is pending (PendingAccepted) or
// the view is report-only or shows 3-1; every view published before the
// acceptance saved its list shows 3-1 or is report-only, from then on the
// version being listed. Then 3-1's segment comes back whole: a refresh
// merges it again (decision J2), the view showing 3-1, and its entry stays
// pending until the caller confirms it.
//
// F-018 and F-188 (a file not delivered is never an error for 24 hours)
// are the rules of the row not delivered, and F-129 (the version ids
// listed) that of the list; F-222, report-only, and F-226, accepting the
// folder, stay in ci/rules-later.txt until slices 5 and 6, so these are the
// closest rules (decision Q7).
//
// Rules: F-018, F-188, F-129.
// Break it by: keep a row the tree holds while it is within its grace, as
// decision J35 had it (dropsRow without its clause for a row not delivered
// that the tree holds: the plan drops 2-1's segment alone, and after the
// reopen the view is not report-only, lacks 3-1 and lists its version
// nowhere).
func TestAcceptListsHeldRowAcrossRestart(t *testing.T) {
	a := newAcceptFixture(t, "accept lists a held row across a restart")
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
	log.mark("before the list")
	fd := a.faultOpen()
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	a.clock.Advance(time.Minute)
	plantFile(t, a.f.Root(), "log/"+segName(s3), make([]byte, len(s3)))
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{3, 1}) {
		t.Fatal("setup: the view does not show 3-1 before the acceptance, so this case does not hold")
	}
	p := a.plan()
	dropped := func(id wire.ObjectID) bool {
		return slices.ContainsFunc(p.Missing, func(s SegmentRef) bool { return s.ObjectID == id })
	}
	if len(p.Missing) != 2 || !dropped(id2) || !dropped(id3) || p.StillArriving != 0 {
		t.Errorf("the plan drops %+v and counts %d still arriving; want 2-1's and 3-1's segments dropped, 3-1's held by the tree and not delivered, and none still arriving (decision J49)", p.Missing, p.StillArriving)
	}
	fd.failCalls(func(call string) error {
		if call == "SaveAccepted" {
			log.mark("listed")
		}
		return nil
	})
	r := a.acceptOK(p)
	fd.failCalls(nil)
	if !listsVersion(r, v3) {
		t.Errorf("the acceptance lists %+v, without 3-1's version (decision J49)", r.Versions)
	}
	check := func(when string) {
		t.Helper()
		pend, err := a.v.PendingAccepted()
		if err != nil {
			t.Fatalf("%s: PendingAccepted: %v", when, err)
		}
		ro, shows, pending := a.v.Snapshot().ReportOnly(), inView(a.v, format.NodeID{3, 1}), listsVersion(pend, v3)
		if !ro && !shows && !pending {
			t.Errorf("%s: the view is not report-only, lacks 3-1, and 3-1's version is listed nowhere", when)
		}
	}
	check("right after the acceptance")
	a.v.Close()
	a.open()
	check("after a reopen within the grace")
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
			t.Error("before the acceptance saved its list, a view that is not report-only lacked 3-1")
		}
	}
	if len(log.views("listed")) == 0 {
		t.Error("no view was published once the acceptance saved its list, so the views were not checked")
	}
	// 3-1's segment comes back whole: it merges again (decision J2), and its
	// entry stays until the caller confirms it.
	plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
	a.clock.Advance(a.o.Limits.FullListing + time.Minute)
	mustRefresh(t, a.v)
	pend, err := a.v.PendingAccepted()
	if err != nil || !inView(a.v, format.NodeID{3, 1}) || a.v.Snapshot().ReportOnly() || !listsVersion(pend, v3) {
		t.Errorf("once 3-1's segment came back whole, after a refresh: 3-1 in the view %v, report-only %v, its version pending %v (%v); want it merged again (decision J2), nothing report-only, and its entry kept until confirmed",
			inView(a.v, format.NodeID{3, 1}), a.v.Snapshot().ReportOnly(), listsVersion(pend, v3), err)
	}
}
