// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the engine's history file as a refresh and Open use it (the
// slice 4 plan's 3.3 and 3.4; layout 2.2 and section 4): the spill once the
// overlay reaches tree.OverlayCap, and the old generations Open cannot
// remove.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// manyFolders returns n puts of folders of their own, {tag, i >> 8, i}
// under the root for i from 0 to n-1, each a version of its node (F-199).
func manyFolders(tag byte, n int) []format.Record {
	recs := make([]format.Record, 0, n)
	for i := range n {
		recs = append(recs, format.Record{
			Kind: format.KindPut, NodeID: format.NodeID{tag, byte(i >> 8), byte(i)}, Name: fmt.Sprintf("folder %d-%d", tag, i),
			NodeKind: format.NodeFolder, Modified: 1, Written: 1,
		})
	}
	return recs
}

// historyGens returns, sorted, the names of the generations of the history
// file in this device's state of vault under root.
func historyGens(tb testing.TB, root string, vault [16]byte) []string {
	tb.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "vaults", hex.EncodeToString(vault[:])))
	if err != nil {
		tb.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), historyFile+"-") {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out
}

// TestRefreshSpillsAtOverlayCap checks that a refresh spills the tree's
// overlay to the history file once a merge brings it to tree.OverlayCap
// (the slice 4 plan's 3.3, "Spill", with its note of 2026-12-10; layout 2.2
// and LR-4): the tree enforces no cap, so only the engine keeps the overlay
// within it (finding spill-close-stale-logs-untested of the review of slice
// 4's part B1, which no test reached). An arrival of 11 segments of 1,000
// folders each, about 119 bytes a record in the overlay [measured: darwin/
// arm64, Go 1.26.0, in a scratch test not kept], is merged in published
// steps of one segment each: the ninth step, which brings the overlay to the
// cap, is published, and then the spilled view, whose overlay is empty and
// which gives the same tree listing (F-211); the last two steps merge on
// top of it. No other view holds an overlay at the cap, and the session's
// view, a reopen's and a fresh device's give the same tree listing.
//
// Rules: F-211.
// Break it by: in Vault.merge, never spill (drop the check of the overlay
// against tree.OverlayCap).
func TestRefreshSpillsAtOverlayCap(t *testing.T) {
	const segments, records = 11, 1000
	lv := newListingVault(t, "spill")
	o, _ := testOptions(t, "spill")
	vs := &views{}
	o = vs.watch(o)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	vs.take()
	for i := range segments {
		tag := byte(0x20 + i)
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, manyFolders(tag, records)...)
		plantFile(t, f.Root(), "log/"+segName(b), b)
	}
	mustRefresh(t, v)
	got := vs.take()
	// spill is the place of the spilled view: right after the one view that
	// holds an overlay at the cap.
	spill := -1
	for i, s := range got {
		if s.OverlayBytes() < tree.OverlayCap {
			continue
		}
		if spill >= 0 || i+1 == len(got) {
			t.Fatalf("view %d of the refresh's %d holds an overlay of %d bytes, at or past tree.OverlayCap, with no spilled view right after the first such view", i+1, len(got), s.OverlayBytes())
		}
		spill = i + 1
	}
	if spill < 0 {
		t.Fatalf("no view of the refresh's %d brought the overlay to tree.OverlayCap; the test's arrival is too small", len(got))
	}
	if n := got[spill].OverlayBytes(); n != 0 {
		t.Errorf("the view after the one at the cap holds an overlay of %d bytes; want the spilled view, with none", n)
	}
	if a, b := tsListing(t, got[spill-1].Snapshot), tsListing(t, got[spill].Snapshot); a != b {
		t.Error("the spilled view gives another tree listing than the view before it")
	}
	if len(got) != segments+1 || v.Snapshot() != got[len(got)-1] {
		t.Errorf("the refresh published %d views, the session's view being the last: %v; want a view for each of the %d segments and the spilled view", len(got), v.Snapshot() == got[len(got)-1], segments)
	}
	if n := v.Snapshot().OverlayBytes(); n == 0 || n >= tree.OverlayCap {
		t.Errorf("after the refresh, the session's view holds an overlay of %d bytes; want the last segment's, below the cap", n)
	}
	want := listing(t, v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	o.published = nil
	re := mustOpen(t, f, lv.u, o)
	if got := listing(t, re); got != want {
		t.Error("a reopen gives another tree listing than the session's view")
	}
	re.Close()
	fo, _ := testOptions(t, "spill fresh")
	fresh := mustOpen(t, f, lv.u, fo)
	if got := listing(t, fresh); got != want {
		t.Error("a fresh device's Open gives another tree listing than the session's view")
	}
	fresh.Close()
}

// TestStaleHistoryFilesCounted checks that Open counts in
// Status.StaleStoreFiles the old generations of the history file that it
// cannot remove (the slice 4 plan's 3.1 step 7; layout 4, "Generations"), as
// one another process holds open on Windows, and goes on (finding
// spill-close-stale-logs-untested of the review of slice 4's part B1, which
// no test reached). Each Open with a seen segment rebuilds the tree into a
// new generation and then removes the others (Dir.RemoveLogs), each Open
// here made to rebuild, its cache written under other Unicode tables
// (forceRebuild; the main Claude session's decision C7 of 2026-12-14),
// since an Open that takes the cache makes no generation. The second
// Open of a vault folder of two segments leaves one older generation; the
// third Open's removal fails through the plan's wrapper of the state folder
// (faultDir), whose error names each generation left, joined as
// state.Dir.RemoveLogs gives it: Open succeeds, with the tree listing of a
// fresh device's Open (F-211), and Status counts that generation, which is
// still there. The fourth Open removes both older generations and counts
// none.
//
// F-211 is the closest rule: Open goes on and shows the tree a fresh device
// shows; no rule covers this device's history file (layout 4), and decision
// Q7 allows the weak citation.
//
// Rules: F-211.
// Break it by: in Vault.removeOldHistory, ignore the error of RemoveLogs.
func TestStaleHistoryFilesCounted(t *testing.T) {
	lv := newListingVault(t, "stale history")
	o, _ := testOptions(t, "stale history")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	for _, tag := range []byte{1, 2} {
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(b), b)
	}
	mustOpen(t, f, lv.u, forceRebuild(o)).Close()
	mustOpen(t, f, lv.u, forceRebuild(o)).Close()
	old := historyGens(t, o.StateRoot, lv.tv.ID)
	if len(old) != 1 {
		t.Fatalf("after the second Open, the state folder holds the history files %q; want the one generation its rebuild made", old)
	}

	fo, _ := testOptions(t, "stale history fresh")
	fresh := mustOpen(t, f, lv.u, fo)
	want := listing(t, fresh)
	fresh.Close()

	// The third Open's removal fails as Dir.RemoveLogs fails for a
	// generation that another process holds open: with one error for each
	// generation left, joined.
	o3 := forceRebuild(o)
	o3.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd := newFaultDir(d)
		fd.failCalls(func(call string) error {
			if call != "RemoveLogs" {
				return nil
			}
			var errs []error
			for _, g := range old {
				errs = append(errs, fmt.Errorf("%w: removing %s, left for the next Open", errInjected, g))
			}
			return errors.Join(errs...)
		})
		return fd, nil
	}
	v := mustOpen(t, f, lv.u, o3)
	st := v.Status()
	got := listing(t, v)
	v.Close()
	if st.StaleStoreFiles != len(old) {
		t.Errorf("with the removal of the older generation failing, Status counts %d stale store files, want %d", st.StaleStoreFiles, len(old))
	}
	if got != want {
		t.Error("with the removal failing, Open gives another tree listing than a fresh device's Open")
	}
	if gens := historyGens(t, o.StateRoot, lv.tv.ID); len(gens) != 2 || !slices.Contains(gens, old[0]) {
		t.Errorf("after the third Open, the state folder holds the history files %q; want the older generation left and the third Open's", gens)
	}

	v = mustOpen(t, f, lv.u, forceRebuild(o))
	st = v.Status()
	v.Close()
	if st.StaleStoreFiles != 0 {
		t.Errorf("once the removal succeeds, Status counts %d stale store files, want 0", st.StaleStoreFiles)
	}
	if gens := historyGens(t, o.StateRoot, lv.tv.ID); len(gens) != 1 || slices.Contains(gens, old[0]) {
		t.Errorf("after the fourth Open, the state folder holds the history files %q; want its own generation alone", gens)
	}
}
