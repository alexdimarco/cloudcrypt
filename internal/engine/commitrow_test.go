// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of the listing that follows a commit, of its own row's shard
// folder (the slice 5 plan's S5-23 and its 6.2 row of
// TestCommitOwnRowStaysPresent, sub-step 3).

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// seenEntryRead returns the row of the segment id that the seen/xx file of
// its shard, in this device's state of vault under root, holds, read
// without writing.
func seenEntryRead(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) state.SeenEntry {
	tb.Helper()
	sh, err := openStateRO(tb, root, vault).LoadSeenShard(id[0])
	if err != nil {
		tb.Fatal(err)
	}
	i := slices.IndexFunc(sh.Entries, func(e state.SeenEntry) bool { return e.ObjectID() == [16]byte(id) })
	if i < 0 {
		tb.Fatalf("the seen set holds no row of %v", id)
	}
	return sh.Entries[i]
}

// TestCommitOwnRowStaysPresent checks that the refresh after a commit lists
// the shard folder of log/ that holds the commit's segment, whatever the
// store gives as that folder's time (the slice 5 plan's S5-23): a commit's
// own row records no modification time (its 3.1 step 11.7), and only a
// listing that reads the segment at its correct name makes the row present
// (rowAtName), so without that listing the next refresh would judge the
// row missing, every view report-only until the next full listing. Each
// case's vault folder holds every shard folder of log/, empty, before the
// session opens, so that the segment's folder exists when the store's
// times are kept, and the session reads the folder through a store whose
// shard folders' times stay as they were then (stillFolder), with no full
// listing due: after a commit, a refresh leaves the view not report-only
// and Status.Stops empty, the own row present, its row recording the
// segment's time; and with that folder unlistable at the refresh, the view
// is not report-only either, the row waiting its grace, as a folder not
// ready leaves a seen row (design 5.4), until a listing reads it, which
// records its time.
//
// The sentinel's half, a view that a seen row judged missing makes
// report-only (F-222), is the plan's sub-step 4's to cite, F-222's line
// staying in ci/rules-later.txt until then (the plan's 6.2 row). F-228 is
// the rule its cases check, the own segment, recorded own before it was
// written, admitted and kept present by the listing of its folder; that
// the listing reads the folder is no rule's.
//
// Rules: F-228.
// Break it by: leave the own row's shard folder out of listSession.recheck.
func TestCommitOwnRowStaysPresent(t *testing.T) {
	for _, unlistable := range []bool{false, true} {
		name := map[bool]string{false: "listed", true: "unlistable"}[unlistable]
		t.Run(name, func(t *testing.T) {
			tv := newTestVault(t, "own row stays present, "+name)
			k1 := tv.newKey(0)
			const pw = "the password"
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, tv.keyFile(k1, 0, pw))
			for b := range 256 {
				if err := os.MkdirAll(filepath.Join(f.Root(), "log", wire.ObjectID{byte(b)}.Shard()), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			s := newStillFolder(f)
			o, clock := testOptions(t, "own row stays present, "+name)
			v := mustOpen(t, s, Unlocker{Password: []byte(pw), VaultID: tv.ID}, o)
			t.Cleanup(func() { v.Close() })
			if err := s.still(t.Context()); err != nil {
				t.Fatal(err)
			}
			r := mustCommit(t, v, clock, &Batch{Ops: []Op{putFileOp("one.txt", []byte("one"), format.NodeID{})}})
			shard := r.Segment.Shard()
			if unlistable {
				s.failCalls(func(c storeCall) error {
					if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
						return errShardUnlistable
					}
					return nil
				})
			}
			lists := func() int {
				n := 0
				for _, c := range s.Calls() {
					if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
						n++
					}
				}
				return n
			}
			before := lists()
			clock.Advance(time.Second)
			mustRefresh(t, v)
			if v.Snapshot().ReportOnly() || len(v.Status().Stops) > 0 {
				t.Errorf("after the refresh that follows the commit, the view is report-only %v, Status.Stops %v; want neither, the own row's folder listed (S5-23)", v.Snapshot().ReportOnly(), v.Status().Stops)
			}
			if lists() == before {
				t.Errorf("that refresh did not try to list the shard folder %s of the commit's segment; want it listed whatever its time (S5-23)", shard)
			}
			rel := format.SegmentPath(r.Segment)
			if unlistable {
				if e := seenEntryRead(t, o.StateRoot, tv.ID, r.Segment); e.ModTime != 0 {
					t.Errorf("with the folder unlistable, the own row records the time %d; want none yet, the row waiting its grace", e.ModTime)
				}
				s.failCalls(nil)
				clock.Advance(o.Limits.FullListing)
				mustRefresh(t, v)
				if v.Snapshot().ReportOnly() {
					t.Errorf("after the folder lists again, the view is report-only; want it not")
				}
			}
			info, err := os.Stat(filepath.Join(f.Root(), filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			if e := seenEntryRead(t, o.StateRoot, tv.ID, r.Segment); e.ModTime == 0 || e.ModTime != info.ModTime().UnixNano() {
				t.Errorf("the own row records the time %d; want the segment's, %d, read at its correct name (rowUpdate)", e.ModTime, info.ModTime().UnixNano())
			}
			if !inView(v, r.Nodes[0]) {
				t.Errorf("the view does not hold the committed node; want it merged")
			}
		})
	}
}
