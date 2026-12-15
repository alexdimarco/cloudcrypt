// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests from the port of sub-step 11's prototype onto sub-steps 8 to 10:
// the cases where accepting the folder meets the copy of the ring that Read
// and MatchContent use, the rebuild during a session, and a cache of a
// newer schema.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestAcceptSwapsReadRing checks the swap of decision J16 together with
// sub-step 10's copy of the ring that Read and MatchContent use (readRing):
// after an acceptance where S4-7 held, the session goes on with step 1's
// ring, its old ring wiped, and the copy is taken again from the ring that
// goes on, the old ring's copy wiped, though the two rings, each numbering
// its keys from 1, share a fingerprint (keyRing.order).
//
// Rules: F-213.
// Break it by: in AcceptFolder, drop the reset of Vault.rorder at the swap.
func TestAcceptSwapsReadRing(t *testing.T) {
	a := newAcceptFixture(t, "accept swaps the read ring")
	spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
	const changed = "the changed password"
	putKeyFile(t, a.f, 1, a.tv.keyFile(a.k1, 1, changed))
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopStateDamaged) {
		t.Fatal("the damaged keyfiles found by the refresh does not stop the vault")
	}
	old, oldRing := a.v.rkeys.Load(), a.v.ring
	if old == nil {
		t.Fatal("no copy of the ring before accepting")
	}
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan()); err != nil {
		t.Fatalf("AcceptFolder: %v", err)
	}
	if a.v.ring == oldRing {
		t.Fatal("the session's ring was not swapped, so this case does not hold")
	}
	old.mu.RLock()
	wiped := old.wiped
	old.mu.RUnlock()
	if a.v.rkeys.Load() == old || !wiped {
		t.Error("the copy of the old ring that Read and MatchContent use outlives the swap")
	}
}

// TestPlanAcceptFolderAfterFailedRebuild checks that PlanAcceptFolder looks
// at the folder as a refresh does once a rebuild during the session failed,
// leaving the placeholder and no tree (rebuildInSession): a refresh then
// rebuilds before it lists (Refresh, rebuildDue), and so does the plan's
// refresh, so a segment that arrives meanwhile merges and stops neither.
// Within the wait that a failure of the history file starts (the main
// Claude session's decision G6 of 2026-12-15), a refresh lists and merges
// nothing, the placeholder staying the view, and the plan, which needs its
// listing, gives an error of class wire.Waiting, never a merge into no tree
// (decision J32). F-129 is the closest rule (decision Q7).
//
// Rules: F-129.
// Break it by: in planNow, drop the rebuild that a failure of the history
// file asks for; or list with no tree while the rebuild waits out its time
// (planNow without its check of Vault.tree: the merge of the arriving
// segment meets no tree and panics).
func TestPlanAcceptFolderAfterFailedRebuild(t *testing.T) {
	for _, viaRefresh := range []bool{true, false} {
		a := newAcceptFixture(t, "plan after a failed rebuild")
		s1 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, a.f.Root(), "log/"+segName(s1), s1)
		mustRefresh(t, a.v)
		// What a rebuild during the session that failed leaves.
		a.v.gate.Lock()
		a.v.publishPlaceholder()
		a.v.tree = nil
		a.v.gate.Unlock()
		s2 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 2))
		plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
		a.clock.Advance(a.o.Limits.FullListing + 1)
		var err error
		if viaRefresh {
			_, err = a.v.Refresh(t.Context())
		} else {
			_, err = a.v.PlanAcceptFolder(t.Context())
		}
		if err != nil {
			t.Errorf("after a failed rebuild, with a segment arriving, via Refresh %v: %v", viaRefresh, err)
			continue
		}
		if !inView(a.v, [16]byte{3, 1}) || a.v.Snapshot().Rebuilding() {
			t.Errorf("via Refresh %v: the arriving segment's node is not in the view, or the view is the placeholder", viaRefresh)
		}
	}
	for _, viaRefresh := range []bool{true, false} {
		a := newAcceptFixture(t, "plan within a failed rebuild's wait")
		s1 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, a.f.Root(), "log/"+segName(s1), s1)
		mustRefresh(t, a.v)
		// What a rebuild during the session that a failure of the history
		// file ended leaves (dropRebuild).
		a.v.gate.Lock()
		a.v.publishPlaceholder()
		a.v.tree, a.v.rebuildFailed = nil, a.clock.Now()
		a.v.gate.Unlock()
		s2 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 2))
		plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
		a.clock.Advance(time.Minute)
		var err error
		if viaRefresh {
			_, err = a.v.Refresh(t.Context())
		} else {
			_, err = a.v.PlanAcceptFolder(t.Context())
		}
		if viaRefresh && err != nil {
			t.Errorf("within the failed rebuild's wait, Refresh gives %v, want no error", err)
		}
		if !viaRefresh && (wire.ClassOf(err) != wire.Waiting || !errors.Is(err, errPlanAwaitsRebuild)) {
			t.Errorf("within the failed rebuild's wait, PlanAcceptFolder gives %v, want an error of class wire.Waiting that the plan waits for the rebuild", err)
		}
		if inView(a.v, [16]byte{3, 1}) || !a.v.Snapshot().Rebuilding() {
			t.Errorf("within the failed rebuild's wait, via Refresh %v: the arriving segment's node is in the view, or the view is not the placeholder", viaRefresh)
		}
	}
}

// TestAcceptWithNewerCache checks that a cache of a newer schema, which is
// rebuildable and never a durable file, as timers and sentinel/xx are not,
// does not stop accepting the folder (stateRefusal refuses a durable file
// of a newer schema only, the main Claude session's decision J3, item 3):
// the plan lists tree.cache as newer, the acceptance drops the segment that
// left, and the session still writes no cache over the newer one. F-108 is
// the closest rule, as for TestAcceptRefusesNewerState (decision Q7; no rule
// covers local state's own files, the plan's decision Q15).
//
// Rules: F-108.
// Break it by: in stateRefusal, drop the exemption of cacheFile.
func TestAcceptWithNewerCache(t *testing.T) {
	a := newAcceptFixture(t, "accept with a newer cache")
	seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	mustRefresh(t, a.v)
	a.v.Close()
	dir := stateDirOf(a.o.StateRoot, a.tv.ID)
	if _, err := os.Stat(filepath.Join(dir, cacheFile)); err != nil {
		t.Fatalf("the session wrote no cache at Close: %v", err)
	}
	newer := newerSchema(readFile(t, dir, cacheFile))
	plantFile(t, dir, cacheFile, newer)
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
		t.Fatal(err)
	}
	a.open()
	p := a.plan()
	if !listsDamaged(p, cacheFile, true) || len(p.Missing) != 1 {
		t.Fatalf("the plan lists damaged %+v and %d missing; want tree.cache as newer and the segment that left", p.Damaged, len(p.Missing))
	}
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
		t.Fatalf("AcceptFolder with a newer tree.cache: %v", err)
	}
	if !seenGone(a.v, wire.ObjectIDOf(seg)) {
		t.Error("the segment that left is not dropped")
	}
	a.v.Close()
	if got := readFile(t, dir, cacheFile); string(got) != string(newer) {
		t.Error("the newer tree.cache was written over")
	}
}
