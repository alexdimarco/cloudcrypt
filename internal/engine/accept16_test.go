// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of the key half of step 7 ending S4-7 (finding
// keystate-end-status-stale of the check of the durable mark; the main
// Claude session's decision J79 of 2026-12-26).

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestAcceptKeyHalfEndsS47AtOnce checks that when the key half of step 7
// (keyStateRebuild) ends S4-7, anchors or keyfiles having been the only
// durable files damaged, the session takes it at once, as the rest of step
// 7 does when it ends S4-7 (endStop), so that an acceptance that stops
// between the two leaves no stale stop: Status lists no StopStateDamaged,
// the view is published again, not report-only, and the next listing is
// full, which merges a segment that a listing kept out of the merge while
// S4-7 held (finding keystate-end-status-stale of the check of the durable
// mark, older than that mark; the main Claude session's decision J79 of
// 2026-12-26). In two cases, anchors or keyfiles damaged in both copies
// before an Open: 3-1's segment arrives, and a refresh keeps it out of the
// merge; 2-1's segment, merged, is zero-filled at its name, not delivered
// within its grace, so the plan drops it (decision J49), the sentinel not
// counting it, and the acceptance's step 5 saves accepted, a save that fails
// once, after the key half has saved keyfiles and anchors. Right after that
// acceptance, Status lists no stop of local state and the view is not
// report-only; and a refresh a minute later, short of the time of a full
// listing, shows 3-1. A second refresh past that time shows it in any case.
//
// F-213, the record of this device's key files that the key half rebuilds,
// is the closest rule; F-222 (the seen set and report-only) and F-226
// (accepting the folder) stay in ci/rules-later.txt until slices 5 and 6
// (decision Q7).
//
// Rules: F-213.
// Break it by: in keyStateRebuild, end S4-7 without endStop, setting
// durableBad alone, as before decision J79 (both cases fail: right after the
// acceptance Status still lists StopStateDamaged and the view is
// report-only, and the refresh a minute later does not show 3-1).
func TestAcceptKeyHalfEndsS47AtOnce(t *testing.T) {
	for _, file := range []string{"anchors", "keyfiles"} {
		t.Run(file+" damaged", func(t *testing.T) {
			a := newAcceptFixture(t, "the key half ends S4-7 at once, "+file)
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			mustRefresh(t, a.v)
			a.v.Close()
			dir := stateDirOf(a.o.StateRoot, a.tv.ID)
			plantFile(t, dir, file, []byte("damaged"))
			plantFile(t, dir, file+".2", []byte("damaged too"))
			fd := a.faultOpen()
			if !hasStop(a.v.Status(), StopStateDamaged) {
				t.Fatalf("setup: with %s damaged in both copies, Open lists no StopStateDamaged", file)
			}
			// 3-1's segment arrives while S4-7 holds: the refresh keeps it out
			// of the merge, keeping no record of it (lister.classify).
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			a.clock.Advance(time.Minute)
			mustRefresh(t, a.v)
			if inView(a.v, format.NodeID{3, 1}) {
				t.Fatal("setup: the refresh under S4-7 merged 3-1, so this case does not hold")
			}
			plantFile(t, a.f.Root(), "log/"+segName(s2), make([]byte, len(s2)))
			a.clock.Advance(time.Minute)
			p := a.plan()
			if len(p.Missing) != 1 {
				t.Fatalf("setup: the plan drops %+v; want 2-1's segment, not delivered, so that step 5 saves accepted", p.Missing)
			}
			failed := false
			fd.failCalls(func(call string) error {
				if call == "SaveAccepted" && !failed {
					failed = true
					return fmt.Errorf("%w: a failed save of accepted", errInjected)
				}
				return nil
			})
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			fd.failCalls(nil)
			if !failed || !errors.Is(err, errInjected) {
				t.Fatalf("setup: the acceptance gives %v, its save of accepted failed %v; want that failure", err, failed)
			}
			keyStateOK(t, "after the failed acceptance", a.o.StateRoot, a.tv.ID, a.f1)
			st := a.v.Status()
			if hasStop(st, StopStateDamaged) || hasStop(st, StopStateNewer) || a.v.Snapshot().ReportOnly() {
				t.Errorf("right after the acceptance, whose key half rebuilt %s and ended S4-7: Status lists %+v, the view report-only %v; want no stop of local state and the view not report-only (decision J79)", file, st.Stops, a.v.Snapshot().ReportOnly())
			}
			a.clock.Advance(time.Minute)
			mustRefresh(t, a.v)
			if !inView(a.v, format.NodeID{3, 1}) {
				t.Error("the refresh a minute after the acceptance does not show 3-1, which a listing kept out of the merge while S4-7 held; want the next listing full (decision J79)")
			}
			a.clock.Advance(a.o.Limits.FullListing)
			mustRefresh(t, a.v)
			if !inView(a.v, format.NodeID{3, 1}) {
				t.Error("a full listing does not show 3-1 either")
			}
		})
	}
}
