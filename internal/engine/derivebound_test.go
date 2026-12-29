// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// folderChain returns n puts of the folder node, each naming the one
// before (F-172), written at from+1 to from+n, and their version ids
// (F-129), the first naming base unless base is zero.
func folderChain(tb testing.TB, node format.NodeID, from, n int, base format.VersionID) ([]format.Record, []format.VersionID) {
	tb.Helper()
	recs := make([]format.Record, 0, n)
	ids := make([]format.VersionID, 0, n)
	for k := range n {
		w := int64(from + k + 1)
		r := format.Record{Kind: format.KindPut, NodeID: node, Name: "chained", NodeKind: format.NodeFolder, Modified: w, Written: w}
		if base != (format.VersionID{}) {
			r.Base = []format.VersionID{base}
		}
		raw, err := format.EncodeRecord(&r)
		if err != nil {
			tb.Fatal(err)
		}
		base = format.VersionID(sha256.Sum256(raw))
		recs = append(recs, r)
		ids = append(ids, base)
	}
	return recs, ids
}

// TestHistoryDerivationsBoundedAcrossViews checks the engine's part of the
// bound on history queries (the slice 4 plan's note of 2026-12-11 beside
// 2.2; tree.DeriveBound): every view a session publishes, from Open's and
// each refresh step's, derives under the session's one bound, and a
// refresh's save and merge of a batch hold it, dropping the set a History
// of an earlier view keeps between its batches, which that History then
// derives again, giving every version of the folder once, in F-205's
// order. A folder of 600 versions, each naming the one before, merged by
// one refresh, is read by a History stopped after its first version; a
// second refresh merges 100 more.
//
// Rules: F-199, F-205.
// Break it by: make Vault.holdBound hold nothing (each of the engine's
// holds goes through it since decision J26, so holding nothing in
// lister.holdBound alone, the part this line named before, leaves the
// batch's saves and its merge's steps holding the bound); or, in
// Vault.rebuild, keep the Builder's tree unbound (v.tree = t).
func TestHistoryDerivationsBoundedAcrossViews(t *testing.T) {
	lv := newListingVault(t, "derive bound")
	o, _ := testOptions(t, "derive bound")
	vs := &views{}
	o = vs.watch(o)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	views := vs.take()
	node := format.NodeID{0x30, 1}
	first, ids := folderChain(t, node, 0, 600, format.VersionID{})
	more, moreIDs := folderChain(t, node, 600, 100, ids[len(ids)-1])
	b1 := lv.tv.segmentOf(lv.k1, 0x30, 1, [32]byte{}, first...)
	plantFile(t, f.Root(), "log/"+segName(b1), b1)
	mustRefresh(t, v)
	merged := vs.take()
	if len(merged) == 0 {
		t.Fatal("the refresh that merges the folder's 600 versions published no view")
	}
	views = append(views, merged...)
	view := merged[len(merged)-1]

	f0 := v.bound.Facts()
	next, stop := iter.Pull2(view.History(node, false))
	defer stop()
	got := []format.VersionID{}
	if h, err, ok := next(); !ok || err != nil {
		t.Fatalf("the History's first version: %v, %v", err, ok)
	} else {
		got = append(got, h.ID)
	}
	f1 := v.bound.Facts()
	if f1.Derives != f0.Derives+1 || f1.Kept == 0 {
		t.Fatalf("a History of the session's view, stopped after its first version: the session's bound counted %+v, from %+v; want one derivation under it, its set kept", f1, f0)
	}

	b2 := lv.tv.segmentOf(lv.k1, 0x31, 1, [32]byte{}, more...)
	plantFile(t, f.Root(), "log/"+segName(b2), b2)
	mustRefresh(t, v)
	views = append(views, vs.take()...)
	f2 := v.bound.Facts()
	if f2.Holds <= f1.Holds || f2.Drops != f1.Drops+1 || f2.Kept != 0 {
		t.Errorf("after a refresh merged 100 more versions, the session's bound counted %+v, from %+v; want the merge to have held it and dropped the History's kept set", f2, f1)
	}
	for {
		h, err, ok := next()
		if !ok {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, h.ID)
	}
	if !slices.Equal(got, ids) {
		t.Errorf("the History of the earlier view gave %d versions, want its 600 in F-205's order", len(got))
	}
	if f3 := v.bound.Facts(); f3.Derives != f2.Derives+1 {
		t.Errorf("the History derived %d times after its set was dropped, want once", f3.Derives-f2.Derives)
	}

	all := slices.Concat(ids, moreIDs)
	asked := 0
	for i, s := range append(views, v.Snapshot()) {
		if _, has := s.Node(node); !has {
			continue
		}
		asked++
		f := v.bound.Facts()
		if _, ok, err := s.Version(node, all[10]); err != nil || !ok {
			t.Errorf("view %d: Version of the folder's eleventh version: %v, %v", i, ok, err)
		}
		if g := v.bound.Facts(); g.Derives != f.Derives+1 {
			t.Errorf("view %d of the session's %d derived %d times under the session's bound for a Version, want once", i, len(views)+1, g.Derives-f.Derives)
		}
	}
	if asked < 2 {
		t.Errorf("%d views of the session hold the folder; want those of both refreshes", asked)
	}
}

// stateWrites names the calls of this device's state folder that can change
// a file of it, as faultDir counts writes, and RemoveLog, which removes one
// generation of the history file.
var stateWrites = map[string]bool{
	"SaveAnchors": true, "SaveKeyFiles": true, "SaveSeenShard": true, "SaveSeenTags": true,
	"SaveOwnChain": true, "SaveOwnTag": true, "SaveRefused": true, "SaveTimers": true,
	"SaveSentinelShard": true, "SaveAccepted": true, "SaveFacts": true, "RemoveFacts": true,
	"SaveCache": true, "CreateLog": true, "OpenLog": true, "RemoveLogs": true, "RemoveLog": true,
	"RebuildManifest": true,
}

// TestEverySaveHoldsTheBound checks that the engine holds the bound of
// history queries around every save it makes during a session (the main
// Claude session's decision J26 of 2026-12-15; heldDir): from the end of
// Open on, each call that can change a file of this device's state finds
// the bound held, through a refresh that merges a new segment, saving its
// facts file, seen/xx and seen/tags, gives a segment half written its
// first-seen time in timers (F-018), and writes the cache; a key
// replacement K2, whose key file Locks the vault at the next refresh, and an
// Unlock with its password, which records it in keyfiles and anchors; a
// refresh that finds a merged segment gone from the folder, which saves
// the sentinel's file; an
// acceptance of the folder, which saves the accepted list and the seen
// reset; AckAccepted, which saves the list again; and Close, which writes
// the cache. The test fails unless each of those saves came, and the
// refreshes' views show the folders merged (F-199).
//
// Rules: F-199.
// Break it by: in opener.start, leave the state folder unwrapped (no
// heldDir); or, in heldDir.SaveFacts, hold nothing.
func TestEverySaveHoldsTheBound(t *testing.T) {
	a := newAcceptFixture(t, "every save holds the bound")
	s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
	mustRefresh(t, a.v)
	if err := a.v.Close(); err != nil {
		t.Fatal(err)
	}
	a.o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 1, within: time.Hour}
	fd := a.faultOpen()
	v := a.v
	var mu sync.Mutex
	var unheld []string
	written := map[string]int{}
	fd.failCalls(func(call string) error {
		if !stateWrites[call] {
			return nil
		}
		held := v.bound.Facts().Held
		mu.Lock()
		defer mu.Unlock()
		written[call]++
		if !held {
			unheld = append(unheld, call)
		}
		return nil
	})

	s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	s4 := a.tv.segmentOf(a.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
	plantFile(t, a.f.Root(), "log/"+segName(s4), s4[:len(s4)/2])
	a.clock.Advance(time.Minute)
	mustRefresh(t, v)
	if !inView(v, format.NodeID{2, 1}) || !inView(v, format.NodeID{3, 1}) {
		t.Fatal("the refresh's view does not show folders 2-1 and 3-1")
	}

	const p2 = "the replacement's password"
	k2 := a.tv.newKey(1)
	putKeyFile(t, a.f, 1, a.tv.keyFile(k2, 1, p2, withHistory(a.k1)))
	a.clock.Advance(time.Minute)
	mustRefresh(t, v)
	if err := v.Unlock(t.Context(), a.pw(p2)); err != nil {
		t.Fatalf("Unlock with the replacement's password: %v", err)
	}

	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	a.clock.Advance(time.Minute)
	mustRefresh(t, v)
	res := a.accept(a.pw(p2))
	if len(res.Versions) != 1 {
		t.Fatalf("the acceptance lists %+v; want the version of 2-1, whose segment left the folder", res.Versions)
	}
	if err := v.AckAccepted([]format.VersionID{res.Versions[0].Version}, nil); err != nil {
		t.Fatalf("AckAccepted: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	t.Logf("the session's writes: %v", written)
	if len(unheld) > 0 {
		t.Errorf("%d writes of this device's state during the session did not hold the bound of history queries: %v", len(unheld), unheld)
	}
	for _, call := range []string{"SaveFacts", "SaveSeenShard", "SaveSeenTags", "SaveTimers", "SaveCache", "SaveKeyFiles", "SaveAnchors", "SaveSentinelShard", "SaveAccepted"} {
		if written[call] == 0 {
			t.Errorf("the session made no %s, which this test is to see held", call)
		}
	}
}

// TestMergeReadsOutsideTheBound checks that a refresh's merge holds the
// bound of history queries only while it merges, settles, publishes and
// spills a step, not while it reads the step's segment again from the vault
// folder (the main Claude session's decision J26 of 2026-12-15, finding
// hold-spans-folder-reads of the check of the history-limit design): with
// the listing keeping no segment's records (Options.batchBytes of 1), the
// merge reads a new segment of a folder a second time; while that read is
// held back, the bound is not held, and a Version of the folder's earlier
// view, which derives the folder's chain, answers; once the read goes on,
// the refresh merges the segment, the view showing its versions (F-199).
//
// Rules: F-199.
// Break it by: in Vault.merge, hold the bound across the whole merge, its
// reads included, rather than in flush.
func TestMergeReadsOutsideTheBound(t *testing.T) {
	lv := newListingVault(t, "merge reads outside the bound")
	o, _ := testOptions(t, "merge reads outside the bound")
	o.batchBytes = 1
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	node := format.NodeID{0x30, 1}
	first, ids := folderChain(t, node, 0, 600, format.VersionID{})
	b1 := lv.tv.segmentOf(lv.k1, 0x30, 1, [32]byte{}, first...)
	plantFile(t, f.Root(), "log/"+segName(b1), b1)
	mustRefresh(t, v)
	view := v.Snapshot()

	more, moreIDs := folderChain(t, node, 600, 100, ids[len(ids)-1])
	b2 := lv.tv.segmentOf(lv.k1, 0x31, 1, [32]byte{}, more...)
	plantFile(t, f.Root(), "log/"+segName(b2), b2)
	reading, goOn := make(chan struct{}), make(chan struct{})
	var gets atomic.Int32
	s.failCalls(func(c storeCall) error {
		if c.Method == "Get" && c.Kind == store.KindSegment && c.Name == segName(b2) && gets.Add(1) == 2 {
			close(reading)
			<-goOn
		}
		return nil
	})
	done := make(chan error, 1)
	go func() {
		_, err := v.Refresh(t.Context())
		done <- err
	}()
	select {
	case <-reading:
	case err := <-done:
		t.Fatalf("the refresh ended (%v) before its merge read the new segment again; it read it %d times", err, gets.Load())
	}
	held := v.bound.Facts().Held
	answered := make(chan error, 1)
	go func() {
		_, ok, err := view.Version(node, ids[10])
		if err == nil && !ok {
			err = fmt.Errorf("Version found no eleventh version")
		}
		answered <- err
	}()
	var verr error
	waited := false
	select {
	case verr = <-answered:
	case <-time.After(30 * time.Second):
		waited = true
	}
	close(goOn)
	if err := <-done; err != nil {
		t.Fatalf("the refresh: %v", err)
	}
	if waited {
		verr = <-answered
		t.Error("while the merge read the new segment again, a Version of the earlier view did not answer within 30 s")
	}
	if held || verr != nil {
		t.Errorf("while the merge read the new segment again: the engine held the bound %v, and the Version of the earlier view gave %v; want the bound not held and the version", held, verr)
	}
	if _, ok, err := v.Snapshot().Version(node, moreIDs[50]); err != nil || !ok {
		t.Errorf("after the refresh, the view gives the new segment's versions %v, %v; want them merged", ok, err)
	}
}

// TestDecodedCacheTreeBound checks that the tree an Open decodes from the
// cache, caught up, derives under the session's bound of history queries
// (the slice 4 plan's notes of 2026-12-14 and 2026-12-15 beside 3.4's
// "The write policy"; the main Claude session's decision J26 of
// 2026-12-15, which keeps the porter's probe as this test): a session
// merges a folder of 50 versions, each naming the one before, and Close
// writes the cache; the next Open takes it, rebuilding nothing, and a
// Version of the folder's eleventh version, which is no head, derives once
// under the bound and gives that version (F-199).
//
// Rules: F-199.
// Break it by: in Vault.loadCache, keep the decoded tree unbound
// (v.tree = t).
func TestDecodedCacheTreeBound(t *testing.T) {
	cv := newCacheVault(t, "decoded cache tree bound")
	o, _ := testOptions(t, "decoded cache tree bound")
	o.cachePol = &cachePolicy{afterRefresh: 2000, atClose: 1, within: time.Hour}
	v := mustOpen(t, cv.f, cv.u, o)
	node := format.NodeID{0x30, 1}
	recs, ids := folderChain(t, node, 0, 50, format.VersionID{})
	b := cv.tv.segmentOf(cv.k1, 0x30, 1, [32]byte{}, recs...)
	plantFile(t, cv.f.Root(), "log/"+segName(b), b)
	mustRefresh(t, v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok {
		t.Fatal("Close wrote no cache")
	}
	re := mustOpen(t, cv.f, cv.u, o)
	defer re.Close()
	if re.cache.forced {
		t.Fatal("the reopen rebuilt the tree; want the cache's tree")
	}
	f0 := re.bound.Facts()
	view, ok, err := re.Snapshot().Version(node, ids[10])
	if err != nil || !ok || view.ID != ids[10] {
		t.Fatalf("Version of the folder's eleventh version: %v, %v, %x", ok, err, view.ID[:4])
	}
	if f1 := re.bound.Facts(); f1.Derives != f0.Derives+1 {
		t.Errorf("a Version of the decoded tree derived %d times under the session's bound, want once: %+v, from %+v", f1.Derives-f0.Derives, f1, f0)
	}
}

// TestContentWaitEndsWithContext checks the main Claude session's decision
// H1 in the engine (decision J26 of 2026-12-15): while the engine holds the
// bound of history queries, as it does around a save, Content of a
// folder's version that is not a head, which derives the folder's chain,
// and EntryContext of it each give up once their context ends, with the
// context's error, not tree.ErrStore and not ErrNoVersion, and ask the next
// refresh for no rebuild; once the hold ends, both give the version, as
// Entry does (F-199).
//
// Rules: F-199.
// Break it by: in Snapshot.EntryContext, ask version with
// context.Background() in place of ctx.
func TestContentWaitEndsWithContext(t *testing.T) {
	lv := newListingVault(t, "content wait ends")
	o, _ := testOptions(t, "content wait ends")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	node := format.NodeID{0x30, 1}
	recs, ids := folderChain(t, node, 0, 50, format.VersionID{})
	b := lv.tv.segmentOf(lv.k1, 0x30, 1, [32]byte{}, recs...)
	plantFile(t, f.Root(), "log/"+segName(b), b)
	mustRefresh(t, v)
	want, ok, err := v.Snapshot().Entry(node, ids[10])
	if err != nil || !ok || want.Version != ids[10] {
		t.Fatalf("Entry of the folder's eleventh version: %+v, %v, %v", want, ok, err)
	}

	v.bound.Hold()
	var cerr, eerr error
	var got Entry
	var gotOK bool
	ended := waitFor(30*time.Second, func() {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, _, cerr = v.Content(ctx, node, ids[10])
		ctx2, cancel2 := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel2()
		got, gotOK, eerr = v.Snapshot().EntryContext(ctx2, node, ids[10])
	})
	v.bound.Release()
	if !ended {
		t.Fatal("while the bound was held, Content and EntryContext did not give up within 30 s of their contexts' end")
	}
	for _, c := range []struct {
		what string
		err  error
	}{{"Content", cerr}, {"EntryContext", eerr}} {
		if !errors.Is(c.err, context.DeadlineExceeded) || errors.Is(c.err, tree.ErrStore) || errors.Is(c.err, ErrNoVersion) {
			t.Errorf("while the bound was held, %s gave %v; want the context's deadline, not tree.ErrStore or ErrNoVersion", c.what, c.err)
		}
	}
	if gotOK || got.Chunks != nil {
		t.Errorf("EntryContext whose context ended gave %+v, %v; want no entry", got, gotOK)
	}
	if v.rebuildDue() {
		t.Error("a lookup whose context ended asked for a rebuild")
	}
	keyID, chunks, err := v.Content(t.Context(), node, ids[10])
	if err != nil || keyID != want.KeyID || !slices.Equal(chunks, want.Chunks) {
		t.Errorf("after the hold, Content gives %x, %v, %v; want Entry's %x, %v", keyID[:4], chunks, err, want.KeyID[:4], want.Chunks)
	}
	if e, ok, err := v.Snapshot().EntryContext(t.Context(), node, ids[10]); err != nil || !ok || fmt.Sprint(e) != fmt.Sprint(want) {
		t.Errorf("after the hold, EntryContext gives %+v, %v, %v; want Entry's %+v", e, ok, err, want)
	}
}

// waitFor runs fn on a goroutine of its own and reports whether it returned
// within d.
func waitFor(d time.Duration, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}
