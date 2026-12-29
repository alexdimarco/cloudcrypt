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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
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
// left, and the session still writes no cache over the newer one. So too a
// history file of a newer schema, which the cache names, rebuildable as the
// cache is (decision J32 of 2026-12-15): the plan lists tree.store as
// newer, the acceptance drops the segment that left, and the newer file is
// left as it was. F-108 is the closest rule, as for
// TestAcceptRefusesNewerState (decision Q7; no rule covers local state's
// own files, the plan's decision Q15).
//
// Rules: F-108.
// Break it by: in stateRefusal, drop the exemption of cacheFile (the cache
// case), or of historyFile (the history file's case).
func TestAcceptWithNewerCache(t *testing.T) {
	t.Run("tree.cache", func(t *testing.T) {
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
	})

	t.Run("tree.store", func(t *testing.T) {
		a := newAcceptFixture(t, "accept with a newer history file")
		seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
		mustRefresh(t, a.v)
		a.v.Close()
		// A reopen made to rebuild the tree writes it to the history file,
		// which the cache that its Close writes names.
		a.o = forceRebuild(a.o)
		a.open()
		a.v.Close()
		key, ok := cacheKeyOf(t, a.o.StateRoot, a.tv.ID)
		if !ok || key.StoreLen == 0 {
			t.Fatalf("setup: the cache loads: %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
		}
		dir := stateDirOf(a.o.StateRoot, a.tv.ID)
		name := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
		b := readFile(t, dir, name)
		newer := patchU16(b, 4, binary.BigEndian.Uint16(b[4:])+1)
		plantFile(t, dir, name, newer)
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
			t.Fatal(err)
		}
		a.open()
		p := a.plan()
		if !listsDamaged(p, historyFile, true) || len(p.Missing) != 1 {
			t.Fatalf("the plan lists damaged %+v and %d missing; want tree.store as newer and the segment that left", p.Damaged, len(p.Missing))
		}
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
			t.Fatalf("AcceptFolder with a newer tree.store: %v", err)
		}
		if !seenGone(a.v, wire.ObjectIDOf(seg)) {
			t.Error("the segment that left is not dropped")
		}
		a.v.Close()
		if got := readFile(t, dir, name); string(got) != string(newer) {
			t.Error("the newer tree.store was written over")
		}
	})
}

// TestAcceptRebuildsUnpublishedFirst checks that accepting the folder
// rebuilds the tree as a rebuild during the session does, with no wait
// (rebuildInSession; the slice 4 plan's 3.4, "Unpublish first", and 4.8
// step 6; layout LR-13; the main Claude session's decisions J31 and G19 of
// 2026-12-15): folders 2-1 and 3-1 each have a segment, merged, and the
// one of 2-1 leaves the folder, so the acceptance drops it. The test holds
// no view, and the seam Options.histFault watches the history file:
//   - a rebuild that succeeds: as its Builder first appends, the view is
//     the placeholder, which shows no folder 2-1, and the tree from before
//     the acceptance, which a weak pointer names, is no longer reachable
//     (runtime.GC); after it, the rebuilt view shows 3-1 and not 2-1;
//   - a rebuild that fails, every append from the Builder's first on
//     failing, as on a full disk: as it first appends, the same holds;
//     AcceptFolder gives the failure, what it saved staying (2-1's row
//     gone, its version pending), and the placeholder stays the view, with
//     no 2-1, also at a refresh a minute later, which makes no try
//     (decision G6); once the disk has room and Limits.FullListing has
//     passed, the next refresh rebuilds, the view showing 3-1 and not 2-1.
//
// Rules: F-211.
// Break it by: in AcceptFolder, rebuild with Vault.rebuild and publishView,
// as the port did (the old view stays published while the Builder runs:
// the old tree is reachable, the view as the Builder appends is no
// placeholder and shows 2-1, and after a rebuild that fails the old view,
// showing 2-1, stays); or let the listing session hold the old tree
// through the rebuild (the tree the orphan clock last read held whatever
// the spell, as before the main Claude session's decision J74 of
// 2026-12-19, and listSession.forgetTree leaving it: the old tree is
// reachable as the Builder appends).
func TestAcceptRebuildsUnpublishedFirst(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "a rebuild that succeeds"
		if fail {
			name = "a rebuild that fails"
		}
		t.Run(name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept rebuilds unpublished first")
			var old weak.Pointer[tree.Snapshot]
			var armed, full, appended, reachable, placeholder, shown bool
			a.o.histFault = func(gen [16]byte, write bool) error {
				if !armed || !write {
					return nil
				}
				if !appended {
					appended = true
					runtime.GC()
					runtime.GC()
					reachable = old.Value() != nil
					s := a.v.snap.Load()
					placeholder = s.Rebuilding()
					_, shown = s.Node(format.NodeID{2, 1})
				}
				if full {
					return fmt.Errorf("%w: the disk is full", errInjected)
				}
				return nil
			}
			a.v.Close()
			a.open()
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			if !inView(a.v, format.NodeID{2, 1}) || !inView(a.v, format.NodeID{3, 1}) {
				t.Fatal("setup: the view does not show both folders")
			}
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			p := a.plan()
			if len(p.Missing) != 1 || p.Missing[0].ObjectID != wire.ObjectIDOf(s2) {
				t.Fatalf("setup: the plan drops %+v, want the segment of 2-1", p.Missing)
			}
			old, armed, full = weak.Make(a.v.tree), true, fail
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			if !appended || reachable || !placeholder || shown {
				t.Errorf("as the rebuild's Builder first appended (%v): the tree from before the acceptance reachable %v, the view the placeholder %v, showing 2-1 %v; want it let go, the placeholder, and no 2-1 (LR-13)",
					appended, reachable, placeholder, shown)
			}
			if !fail {
				if err != nil {
					t.Fatalf("AcceptFolder: %v", err)
				}
				if a.v.Snapshot().Rebuilding() || !inView(a.v, format.NodeID{3, 1}) || inView(a.v, format.NodeID{2, 1}) {
					t.Errorf("after the acceptance, the view is the placeholder %v, shows 3-1 %v and 2-1 %v; want the rebuilt view, 3-1 and no 2-1",
						a.v.Snapshot().Rebuilding(), inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{2, 1}))
				}
				return
			}
			if !errors.Is(err, errInjected) {
				t.Fatalf("AcceptFolder whose rebuild fails gives %v, want the failed append", err)
			}
			res, perr := a.v.PendingAccepted()
			if perr != nil || len(res.Versions) != 1 || res.Versions[0].Node != (format.NodeID{2, 1}) || !seenGone(a.v, wire.ObjectIDOf(s2)) {
				t.Errorf("after the acceptance whose rebuild failed, pending %+v (%v), 2-1's row gone %v; want 2-1's version pending and its row gone",
					res.Versions, perr, seenGone(a.v, wire.ObjectIDOf(s2)))
			}
			for _, when := range []string{"right after the acceptance whose rebuild failed", "a minute after"} {
				if when == "a minute after" {
					a.clock.Advance(time.Minute)
					mustRefresh(t, a.v)
				}
				if !a.v.Snapshot().Rebuilding() || inView(a.v, format.NodeID{2, 1}) {
					t.Errorf("%s, the view is the placeholder %v and shows 2-1 %v; want the placeholder, no 2-1", when, a.v.Snapshot().Rebuilding(), inView(a.v, format.NodeID{2, 1}))
				}
			}
			full = false
			a.clock.Advance(a.o.Limits.FullListing)
			mustRefresh(t, a.v)
			if a.v.Snapshot().Rebuilding() || !inView(a.v, format.NodeID{3, 1}) || inView(a.v, format.NodeID{2, 1}) {
				t.Errorf("once the disk has room and Limits.FullListing has passed, the view is the placeholder %v, shows 3-1 %v and 2-1 %v; want the rebuilt view, 3-1 and no 2-1",
					a.v.Snapshot().Rebuilding(), inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{2, 1}))
			}
		})
	}
}
