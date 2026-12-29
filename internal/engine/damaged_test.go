// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of the slice 4 plan's rule S4-7 (its 2.5) for the seen set,
// seen/tags and the facts files: while a durable state file is damaged or
// newer, none of them is saved, repaired or removed.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// protectedFiles returns the bytes of each file of this device's state of
// vault under root that the slice 4 plan's rule S4-7 keeps from being saved
// while a durable file is damaged or newer (its 2.5): the durable files, both
// copies of each (the manifest, anchors, keyfiles, the seen shards,
// seen/tags, own, refused, accepted), and the facts files, by path relative
// to the vault's state folder. The rebuildable files, timers, tree.cache and
// the history file's generations, are left out.
func protectedFiles(tb testing.TB, root string, vault [16]byte) map[string][]byte {
	tb.Helper()
	dir := filepath.Join(root, "vaults", hex.EncodeToString(vault[:]))
	out := map[string][]byte{}
	for rel, b := range stateFiles(tb, dir) {
		base := path.Base(rel)
		if base == "timers" || base == "timers.2" || base == "tree.cache" || strings.HasPrefix(base, historyFile+"-") {
			continue
		}
		out[rel] = b
	}
	return out
}

// factsIDs returns the object ids of the facts files of this device's state
// of vault under root, read without writing.
func factsIDs(tb testing.TB, root string, vault [16]byte) map[wire.ObjectID]bool {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	ids := map[wire.ObjectID]bool{}
	if err := d.FactsIDs(func(id [16]byte, _ bool) error { ids[wire.ObjectID(id)] = true; return nil }); err != nil {
		tb.Fatal(err)
	}
	return ids
}

// damageShard writes junk over both copies of the seen/xx file of shard in
// this device's state of vault under root, as damage of both copies leaves
// it (M2R-25).
func damageShard(tb testing.TB, root string, vault [16]byte, shard string) {
	tb.Helper()
	dir := filepath.Join(root, "vaults", hex.EncodeToString(vault[:]))
	plantFile(tb, dir, "seen/"+shard, []byte("damaged"))
	plantFile(tb, dir, "seen/"+shard+".2", []byte("damaged too"))
}

// wantKept fails tb unless the protected files of this device's state are
// those of before, but for the files of except, which may have been written.
func wantKept(tb testing.TB, when string, before, after map[string][]byte, except ...string) {
	tb.Helper()
	for name, b := range before {
		if !bytes.Equal(after[name], b) {
			tb.Errorf("%s: the state file %s changed or went", when, name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok && !slices.Contains(except, name) {
			tb.Errorf("%s: the state file %s was written", when, name)
		}
	}
}

// seenHolds reports whether the seen/xx file of the shard of id, in this
// device's state of vault under root, holds a row of id, read without
// writing.
func seenHolds(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) bool {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	sh, err := d.LoadSeenShard(id[0])
	if err != nil {
		tb.Fatal(err)
	}
	return slices.ContainsFunc(sh.Entries, func(e state.SeenEntry) bool { return e.ObjectID() == [16]byte(id) })
}

// factsName returns the path of the facts file of the segment b, relative
// to the vault's state folder (internal/state: facts/<xx>/<object id>).
func factsName(b []byte) string {
	id := wire.ObjectIDOf(b)
	return "facts/" + id.Shard() + "/" + id.String()
}

// TestDamagedSeenStateKept checks the slice 4 plan's rule S4-7 (its 2.5;
// decision Q17; design 6.1, "Versions"; M2-D19) for the seen set, seen/tags
// and the facts files, beside TestOpenKeepsDamagedAndNewerState, which
// checks it at Open for anchors and keyfiles: while a durable state file is
// damaged in both copies, no durable file is saved, no facts file is
// written, nothing new is merged, and nothing is repaired or removed, so the
// stop never ends in silence. Each of the four checks of S4-7 that sub-step
// 7 added is needed here (finding s4-7-listing-guards-untested of the review
// of slice 4's part B1): in lister.classify, a segment admitted gets no
// facts file and joins no batch; in saveSeen, a seen/xx file that loads
// damaged is not saved; in repairSeenTags, seen/tags is not repaired at
// Open; and in cleanFacts, no facts file is removed at Open. The test checks
// only the files S4-7 protects (protectedFiles): the durable files and the
// facts files.
//   - During a session opened with every state file whole, which merged a
//     segment A, both copies of the seen/xx file of the shard folder of a
//     segment E, another than A's, are damaged before E arrives. The refresh that admits E finds the damage when it loads
//     that file to add E's row: it saves neither it nor seen/tags, merges
//     nothing, turns the view report-only with StopStateDamaged, and reports
//     the change. E's facts file was written as E was admitted, before the
//     damage was found (the plan's 3.5 order: a facts file before its seen
//     row), and is not checked here. A segment F that arrives afterwards in
//     another shard folder gets no facts file, and its seen/xx file is not
//     saved either. A reopen still stops, and removes no facts file, E's,
//     which no row names, included.
//   - At Open, with both copies of the seen/xx file of a merged segment A
//     damaged, which leaves A's row out of the seen set as loaded and A's
//     facts file named by no row, beside the facts file of a segment C whose
//     row a failed save never wrote (a stray one), and with a segment D new
//     in log/: Open is report-only with StopStateDamaged, D is not merged
//     and gets no facts file, neither facts file is removed, and seen/tags,
//     which A's seen list made hold 4 tags, is not saved within a budget of
//     2 tags lowered through Options, as a repair would save one over the
//     budget. Open's tree is the cache that the session before wrote, which
//     holds A, so A stays shown, though the seen set as loaded lacks its
//     row (the plan's 2.5); with that cache refused, written under other
//     Unicode tables (forceRebuild), Open rebuilds the tree from the seen
//     set as loaded and A is not shown either (the main Claude session's
//     decision C7 of 2026-12-14, the owner told: before the cache, every
//     Open rebuilt and neither showed).
//   - At Open, with a seen row of a segment B above seen/tags, as a crash
//     between the seen shards and seen/tags leaves it (the plan's 3.5), and
//     A's seen/xx file damaged: seen/tags is not repaired. This case alone
//     does not need repairSeenTags's first check: the repair, once it has
//     the entries of the rows above, also stops when S4-7 holds, before it
//     reads their segments; the case before, with no row above, needs it.
//
// What Open writes under S4-7 in this test, of the files S4-7 leaves
// rebuildable (the plan's 2.5): no timers; tree.cache only at the Close of
// a session whose Open rebuilt the tree, as the reopen with the cache
// refused (LR-10); and a new generation of the history file when it
// rebuilds the tree from a seen set as loaded that holds a row, while an
// Open that takes the cache writes none. These files are not checked.
//
// F-108 is the closest rule: seen/tags keeps the highest sequence numbers
// that the seen lists of merged segments name, which a save over damaged
// copies, or a repair within a budget, would change in silence; no rule
// covers local state's own files (the plan's decision Q15), and F-222,
// whose seen set this is, keeps its line in ci/rules-later.txt until slice
// 5 (decision Q7 allows the weak citation).
//
// Rules: F-108.
// Break it by: drop any one of the four checks of S4-7 named above (in
// lister.classify, saveSeen, repairSeenTags or cleanFacts).
func TestDamagedSeenStateKept(t *testing.T) {
	lv := newListingVault(t, "damaged seen state")
	tv, k1 := lv.tv, lv.k1
	// draw returns a segment under K1 of the device tag tag, at sequence
	// number 1, whose seen list is seen and which puts the folder tag-1, in
	// a shard folder that is none of avoid.
	draw := func(tag byte, seen []format.SeenEntry, avoid ...string) []byte {
		t.Helper()
		for range 1 << 12 {
			b := segmentSeen(tv, k1, tag, 1, [32]byte{}, seen, folderPut(tag, 1, 1))
			if !slices.Contains(avoid, wire.ObjectIDOf(b).Shard()) {
				return b
			}
		}
		t.Fatal("no segment of the test vault falls outside the shard folders to avoid")
		return nil
	}
	shard := func(b []byte) string { return wire.ObjectIDOf(b).Shard() }
	merged := func(v *Vault, tag byte) bool {
		_, ok := v.Snapshot().Node(format.NodeID{tag, 1})
		return ok
	}
	// failOnce returns a failCalls function that fails the first call named
	// call, and no other.
	failOnce := func(call string) func(string) error {
		done := false
		return func(c string) error {
			if c != call || done {
				return nil
			}
			done = true
			return errInjected
		}
	}
	stopped := func(t *testing.T, when string, v *Vault) {
		t.Helper()
		if st := v.Status(); !hasStop(st, StopStateDamaged) || !v.Snapshot().ReportOnly() {
			t.Errorf("%s: Status lists the stops %+v and the view is report-only: %v; want StopStateDamaged and report-only", when, st.Stops, v.Snapshot().ReportOnly())
		}
	}

	t.Run("during a session", func(t *testing.T) {
		o, _ := testOptions(t, "damaged seen state in a session")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		a := draw(0x0A, nil)
		plantFile(t, root, "log/"+segName(a), a)
		v := mustOpen(t, f, lv.u, o)
		defer v.Close()
		if st := v.Status(); len(st.Stops) != 0 || v.Snapshot().ReportOnly() || !merged(v, 0x0A) {
			t.Fatalf("before the damage, Status lists the stops %+v, the view is report-only: %v, and holds A's folder: %v", st.Stops, v.Snapshot().ReportOnly(), merged(v, 0x0A))
		}
		e := draw(0x0E, nil, shard(a))
		damageShard(t, o.StateRoot, tv.ID, shard(e))
		before := protectedFiles(t, o.StateRoot, tv.ID)
		plantFile(t, root, "log/"+segName(e), e)
		changed, err := v.Refresh(t.Context())
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if !changed {
			t.Error("the refresh that found the damage reports no change, though the view turned report-only")
		}
		stopped(t, "after the refresh that found the damage", v)
		if merged(v, 0x0E) {
			t.Error("the refresh merged E, whose seen/xx file it found damaged")
		}
		after := protectedFiles(t, o.StateRoot, tv.ID)
		wantKept(t, "the refresh that found the damage", before, after, factsName(e))

		fseg := draw(0x0F, nil, shard(e))
		plantFile(t, root, "log/"+segName(fseg), fseg)
		before = after
		mustRefresh(t, v)
		if merged(v, 0x0F) {
			t.Error("while S4-7 holds, the refresh merged F")
		}
		if factsIDs(t, o.StateRoot, tv.ID)[wire.ObjectIDOf(fseg)] {
			t.Error("while S4-7 holds, the refresh wrote F's facts file")
		}
		wantKept(t, "the refresh after it", before, protectedFiles(t, o.StateRoot, tv.ID))
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}

		v = mustOpen(t, f, lv.u, o)
		stopped(t, "after a reopen", v)
		v.Close()
		wantKept(t, "the reopen", before, protectedFiles(t, o.StateRoot, tv.ID))
	})

	// session1 opens a vault folder holding K1's key file and a segment A,
	// whose seen list names three tags, so that seen/tags holds 4 tags once
	// A is merged; crash then works in that session, through its faultDir,
	// and the session is closed; then both copies of A's seen/xx file are
	// damaged.
	type fixture struct {
		o    Options
		f    *store.Folder
		root string
		a    []byte
	}
	session1 := func(t *testing.T, name string, crash func(fx *fixture, v *Vault, dir *faultDir)) *fixture {
		t.Helper()
		o, _ := testOptions(t, name)
		o, dir := withFaultDir(o)
		f := newVaultFolder(t)
		fx := &fixture{o: o, f: f, root: f.Root()}
		putKeyFile(t, f, 0, lv.kf0)
		named := []format.SeenEntry{{Tag: [16]byte{0xE1}, Seq: 2}, {Tag: [16]byte{0xE2}, Seq: 2}, {Tag: [16]byte{0xE3}, Seq: 2}}
		fx.a = draw(0x0A, named)
		plantFile(t, fx.root, "log/"+segName(fx.a), fx.a)
		v := mustOpen(t, f, lv.u, o)
		crash(fx, v, dir())
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		if n := len(readState(t, o.StateRoot, tv.ID).tags); n != 4 {
			t.Fatalf("before the damage, seen/tags holds %d tags, want A's and the 3 its seen list names", n)
		}
		damageShard(t, o.StateRoot, tv.ID, shard(fx.a))
		return fx
	}
	// refreshFails refreshes v while the first call named call of dir fails.
	refreshFails := func(t *testing.T, v *Vault, dir *faultDir, call string) {
		t.Helper()
		dir.failCalls(failOnce(call))
		if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the refresh whose %s fails gives %v, want the injected failure", call, err)
		}
		dir.failCalls(nil)
	}

	t.Run("at Open, A's seen/xx file damaged", func(t *testing.T) {
		var c []byte
		fx := session1(t, "damaged seen state at Open", func(fx *fixture, v *Vault, dir *faultDir) {
			c = draw(0x0C, nil, shard(fx.a))
			plantFile(t, fx.root, "log/"+segName(c), c)
			refreshFails(t, v, dir, "SaveSeenShard")
			if err := os.Remove(filepath.Join(fx.root, "log", filepath.FromSlash(segName(c)))); err != nil {
				t.Fatal(err)
			}
		})
		ids := factsIDs(t, fx.o.StateRoot, tv.ID)
		if !ids[wire.ObjectIDOf(fx.a)] || !ids[wire.ObjectIDOf(c)] || len(ids) != 2 {
			t.Fatalf("before the reopen, there are facts files of %d segments, A's: %v, C's: %v; want A's and C's alone", len(ids), ids[wire.ObjectIDOf(fx.a)], ids[wire.ObjectIDOf(c)])
		}
		d := draw(0x0D, nil)
		plantFile(t, fx.root, "log/"+segName(d), d)
		before := protectedFiles(t, fx.o.StateRoot, tv.ID)
		o := fx.o
		o.tagBudget = 2
		v := mustOpen(t, fx.f, lv.u, o)
		stopped(t, "the reopen with the cache", v)
		if merged(v, 0x0D) || !merged(v, 0x0A) {
			t.Errorf("under S4-7, the Open with the cache merged D: %v, and shows A, whose row the damaged file holds: %v; want D not merged and A shown, the cache's tree holding it", merged(v, 0x0D), merged(v, 0x0A))
		}
		v.Close()
		wantKept(t, "the reopen with the cache", before, protectedFiles(t, fx.o.StateRoot, tv.ID))
		v = mustOpen(t, fx.f, lv.u, forceRebuild(o))
		stopped(t, "the reopen with the cache refused", v)
		if merged(v, 0x0D) || merged(v, 0x0A) {
			t.Errorf("under S4-7, the Open with the cache refused merged D: %v, and A, whose row the damaged file holds: %v; want neither", merged(v, 0x0D), merged(v, 0x0A))
		}
		v.Close()
		wantKept(t, "the reopen with the cache refused", before, protectedFiles(t, fx.o.StateRoot, tv.ID))
	})

	t.Run("at Open, a row above seen/tags", func(t *testing.T) {
		var b []byte
		fx := session1(t, "damaged seen state row above", func(fx *fixture, v *Vault, dir *faultDir) {
			b = draw(0x0B, nil, shard(fx.a))
			plantFile(t, fx.root, "log/"+segName(b), b)
			refreshFails(t, v, dir, "SaveSeenTags")
		})
		if !seenHolds(t, fx.o.StateRoot, tv.ID, wire.ObjectIDOf(b)) {
			t.Fatal("before the reopen, B's seen/xx file does not hold B's row")
		}
		before := protectedFiles(t, fx.o.StateRoot, tv.ID)
		v := mustOpen(t, fx.f, lv.u, fx.o)
		stopped(t, "the reopen", v)
		if !merged(v, 0x0B) {
			t.Error("under S4-7, Open's view lacks B, whose row the seen set as loaded holds")
		}
		v.Close()
		wantKept(t, "the reopen", before, protectedFiles(t, fx.o.StateRoot, tv.ID))
	})
}
