// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the accept fixes of the round after the final round of slice 4
// (the main Claude session's decisions J65 and J66 of 2026-12-19) that
// extend no earlier test.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestAcceptHeldRowListingWaitsOutS47 checks that a rebuild during the
// session that cannot read a row whose records the tree from before an
// acceptance held saves nothing while S4-7 holds, accepted included, as
// question Q17 has it, and still publishes its view, report-only through
// S4-7, the row keeping J35's mark (rowHidden), so that the session never
// locks on the placeholder, and the acceptance that ends S4-7 lists the row
// (findings listunread-damaged-accepted-locks-session and
// listunread-saves-accepted-under-s4-7 of the review of the fix6 round; the
// main Claude session's decisions J65 and J66 of 2026-12-19). Folders 2-1
// and 3-1 each have a segment, merged, and a writer with no key removes
// 2-1's, so the owner accepts the folder; the plan drops 2-1's segment
// alone. Then, in three orders:
//   - 3-1's segment is zero-filled as the acceptance saves its list, and
//     both copies of accepted are damaged as its seen reset begins, so the
//     acceptance's rebuild, which cannot read 3-1, finds accepted damaged
//     as it lists 3-1, which starts S4-7 (the first finding's order);
//   - the same, but the writer replaced 3-1's bytes before the plan,
//     keeping the file's size and modification time, so the listing took
//     it unread as the row's (F-222);
//   - refused is damaged in both copies at Open, so S4-7 holds, and the
//     acceptance's save of refused, in the rest of step 7, fails once, 3-1's
//     segment zero-filled then: the acceptance gives that error with the
//     placeholder, S4-7 still holding, and the next refresh, a minute
//     later, rebuilds (the second finding's order).
//
// The rebuild that cannot read 3-1 publishes its view, not the
// placeholder, report-only, with StopStateDamaged, and Status names 3-1's
// segment; from the end of the first acceptance to the start of the one
// that ends S4-7, no save of accepted is made while S4-7 holds. Within the
// session, refreshes a minute, Limits.FullListing and an hour later each
// succeed, none rebuilding again (none publishes the placeholder, as a
// rebuild during the session does first; finding
// s47-test-doc-claims-unchecked of the review of the fix7 round, the main
// Claude session's decision J69 of 2026-12-19), and so does
// PlanAcceptFolder; the
// acceptance that ends S4-7, planned in the session with the damaged file
// named, then succeeds and lists 3-1's version or segment, and
// PendingAccepted lists it, after a Close and a reopen too, at refreshes a
// minute, an hour and 12 hours later, and past the grace. Every view
// published before 3-1 is listed is report-only or shows 3-1.
//
// F-018 and F-188 (a file not delivered is never an error for 24 hours) are
// the rules of the row the rebuild cannot read, and F-103 (the sequence
// number listed) that of the entry, as for
// TestAcceptListsHeldRowItsRebuildCannotRead; F-222, report-only, and
// F-226, accepting the folder, stay in ci/rules-later.txt until slices 5
// and 6, so these are the closest rules (decision Q7).
//
// Rules: F-018, F-188, F-103.
// Break it by: in listUnread, save accepted while S4-7 holds (the third
// order fails: a save of accepted while S4-7 holds); or give a list that
// loads damaged as an error again, which drops the rebuild (the first two
// orders fail: the acceptance gives that error and leaves the placeholder,
// and Status does not name 3-1); or, in rebuildInSession, leave a held row
// it could not read without J35's mark while S4-7 holds (every order
// fails: Status does not name 3-1, and the acceptance that ends S4-7 does
// not list it); or have rebuildDue report a rebuild due while S4-7 holds
// (every order fails: a refresh or a plan in the session publishes the
// placeholder).
func TestAcceptHeldRowListingWaitsOutS47(t *testing.T) {
	for _, c := range []struct {
		name string
		// sameSig: 3-1's bytes are replaced before the plan, its size and
		// time kept, else it is zero-filled during the acceptance;
		// s47AtOpen: refused is damaged in both copies at Open, and the
		// acceptance's save of refused fails once, else both copies of
		// accepted are damaged as the acceptance's seen reset begins.
		sameSig, s47AtOpen bool
	}{
		{name: "accepted damaged during the acceptance, 3-1 zero-filled"},
		{name: "accepted damaged during the acceptance, 3-1's bytes changed before the plan, size and time kept", sameSig: true},
		{name: "S4-7 from Open, the rest of step 7 failing once, 3-1 zero-filled", s47AtOpen: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "held row listing waits out S4-7")
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			id2, id3 := wire.ObjectIDOf(s2), wire.ObjectIDOf(s3)
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			v3 := versionOf(t, a, s3)
			want := AcceptedSegment{ObjectID: id3, Tag: [16]byte{3}, Seq: 1}
			a.v.Close()
			dir := filepath.Join(a.o.StateRoot, "vaults", hex.EncodeToString(a.tv.ID[:]))
			damaged := "accepted"
			if c.s47AtOpen {
				damaged = "refused"
				plantFile(t, dir, "refused", []byte("damaged"))
				plantFile(t, dir, "refused.2", []byte("damaged too"))
			}
			log := newViewLog(format.NodeID{3, 1})
			a.o.published = log.note
			log.mark("before the list")
			fd := a.faultOpen()
			if got := hasStop(a.v.Status(), StopStateDamaged); got != c.s47AtOpen {
				t.Fatalf("setup: after Open, StopStateDamaged %v; want %v", got, c.s47AtOpen)
			}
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
			p := a.plan()
			if len(p.Missing) != 1 || p.Missing[0].ObjectID != id2 || p.StillArriving != 0 {
				t.Fatalf("setup: the plan drops %+v and counts %d still arriving; want 2-1's segment alone dropped, 3-1's delivered", p.Missing, p.StillArriving)
			}
			zeroFill := func() { plantFile(t, a.f.Root(), "log/"+segName(s3), make([]byte, len(s3))) }
			// between: from the end of the first acceptance to the start of
			// the one that ends S4-7, when a save of accepted while S4-7
			// holds can only be a refresh's or a plan's.
			var between, failedRefused bool
			accSaves, seenSaves, s47Saves := 0, 0, 0
			fd.failCalls(func(call string) error {
				switch call {
				case "SaveAccepted":
					accSaves++
					if between && a.v.ss.durableBad {
						s47Saves++
					}
					if accSaves == 1 && !c.sameSig && !c.s47AtOpen {
						zeroFill()
					}
				case "SaveSeenShard", "SaveSeenTags":
					if seenSaves++; seenSaves == 1 && !c.s47AtOpen {
						plantFile(t, dir, "accepted", []byte("damaged"))
						plantFile(t, dir, "accepted.2", []byte("damaged too"))
					}
				case "SaveRefused":
					if c.s47AtOpen && !failedRefused {
						failedRefused = true
						zeroFill()
						return errInjected
					}
				}
				return nil
			})
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			between = true
			if c.s47AtOpen {
				if !failedRefused || err == nil {
					t.Fatalf("setup: AcceptFolder gives %v, its save of refused failed %v; want the injected failure", err, failedRefused)
				}
				if !a.v.Snapshot().Rebuilding() {
					t.Fatal("setup: after the failed acceptance, the view is not the placeholder")
				}
				a.clock.Advance(time.Minute)
				if _, err := a.v.Refresh(t.Context()); err != nil {
					t.Errorf("the refresh a minute after the failed acceptance, which rebuilds: %v", err)
				}
			} else if err != nil {
				t.Errorf("AcceptFolder, whose rebuild found accepted damaged: %v; want no error, S4-7 starting", err)
			}
			st := a.v.Status()
			s := a.v.Snapshot()
			named := slices.ContainsFunc(st.ReportOnly.Segments, func(r SegmentRef) bool { return r.ObjectID == id3 })
			if s.Rebuilding() || !s.ReportOnly() || !hasStop(st, StopStateDamaged) || !named {
				t.Errorf("after the rebuild that cannot read 3-1: the placeholder %v, report-only %v, StopStateDamaged %v, Status names 3-1 %v; want the rebuilt view published, report-only through S4-7, 3-1 named (decisions J65 and J66)",
					s.Rebuilding(), s.ReportOnly(), hasStop(st, StopStateDamaged), named)
			}
			log.mark("in the session")
			for _, d := range []time.Duration{time.Minute, a.o.Limits.FullListing, time.Hour} {
				a.clock.Advance(d)
				_, rerr := a.v.Refresh(t.Context())
				_, perr := a.v.PlanAcceptFolder(t.Context())
				if s := a.v.Snapshot(); rerr != nil || perr != nil || s.Rebuilding() || !s.ReportOnly() {
					t.Errorf("in the session, %v later: Refresh %v, PlanAcceptFolder %v, the placeholder %v, report-only %v; want both to succeed on the rebuilt view, report-only",
						d, rerr, perr, s.Rebuilding(), s.ReportOnly())
				}
			}
			// A rebuild during the session publishes the placeholder first
			// (unpublishTree), so a placeholder published by these refreshes
			// and plans is a rebuild again, reading every seen segment, the
			// cost decision G6 avoids.
			if slices.ContainsFunc(log.views("in the session"), func(s viewSeen) bool { return s.rebuilding }) {
				t.Error("in the session, a refresh or a plan published the placeholder: the tree was rebuilt again while S4-7 held; want the rebuilt view kept")
			}
			log.mark("before the list")
			if s47Saves != 0 {
				t.Errorf("accepted was saved %d times while S4-7 held, outside an acceptance; want none (question Q17; decision J65)", s47Saves)
			}
			// The acceptance that ends S4-7, in the same session: its list,
			// saved at step 5, is where 3-1 is listed.
			between = false
			listed := 0
			fd.failCalls(func(call string) error {
				if call == "SaveAccepted" {
					if listed++; listed == 1 {
						log.mark("listed")
					}
				}
				return nil
			})
			p2, err := a.v.PlanAcceptFolder(t.Context())
			if err != nil {
				t.Fatalf("PlanAcceptFolder of the acceptance that ends S4-7: %v", err)
			}
			if !slices.ContainsFunc(p2.Damaged, func(d DamagedFile) bool { return d.Name == damaged }) {
				t.Errorf("the plan of the acceptance that ends S4-7 names the damaged files %+v; want %s among them", p2.Damaged, damaged)
			}
			r2, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p2)
			fd.failCalls(nil)
			if err != nil {
				t.Fatalf("AcceptFolder, which ends S4-7: %v", err)
			}
			if !slices.Contains(r2.Unknown, want) && !listsVersion(r2, v3) {
				t.Errorf("the acceptance that ends S4-7 lists %+v, %+v; want 3-1's version or its segment", r2.Versions, r2.Unknown)
			}
			if hasStop(a.v.Status(), StopStateDamaged) {
				t.Error("after the acceptance that ends S4-7, StopStateDamaged is still listed")
			}
			check := func(when string) {
				t.Helper()
				pend, err := a.v.PendingAccepted()
				if err != nil {
					t.Fatalf("%s: PendingAccepted: %v", when, err)
				}
				if !slices.Contains(pend.Unknown, want) && !listsVersion(pend, v3) {
					t.Errorf("%s: PendingAccepted lists %+v, %+v; want 3-1's version or its segment", when, pend.Versions, pend.Unknown)
				}
				if !a.v.Snapshot().ReportOnly() && !inView(a.v, format.NodeID{3, 1}) && !slices.Contains(pend.Unknown, want) && !listsVersion(pend, v3) {
					t.Errorf("%s: the view is not report-only, lacks 3-1, and 3-1 is listed nowhere", when)
				}
			}
			check("after the acceptance that ends S4-7")
			a.v.Close()
			a.open()
			check("after a reopen")
			for _, d := range []time.Duration{time.Minute, time.Hour, 12 * time.Hour} {
				a.clock.Advance(d)
				mustRefresh(t, a.v)
				check(fmt.Sprintf("a refresh %v later", d))
			}
			a.clock.Advance(a.o.Limits.Grace)
			mustRefresh(t, a.v)
			check("past the grace")
			for _, seen := range append(log.views("before the list"), log.views("in the session")...) {
				if !seen.reportOnly && !seen.shows {
					t.Error("before 3-1 was listed, a view that is not report-only lacked 3-1")
				}
			}
			if len(log.views("listed")) == 0 {
				t.Error("no view was published once 3-1 was listed, so the views were not checked")
			}
		})
	}
}
