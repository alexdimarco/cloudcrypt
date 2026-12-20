// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of rebuilds of the tree (the slice 4 plan's 3.4, "When" and
// "Unpublish first", and 6.7, built in its sub-step 9; layout L-5, LR-10 and
// LR-13): a rebuild with a seen segment gone, and a rebuild during a session
// that a failure of the history file asks for.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// histFaults is the tests' seam Options.histFault: while on, every read of
// the history file fails, of the generation gen only when gen is set.
type histFaults struct {
	on  atomic.Bool
	gen atomic.Pointer[[16]byte]
}

func (h *histFaults) fault(gen [16]byte, write bool) error {
	if write || !h.on.Load() {
		return nil
	}
	if g := h.gen.Load(); g != nil && *g != gen {
		return nil
	}
	return fmt.Errorf("%w: a block of the history file cannot be read", errInjected)
}

// failRead makes one query of w read the history file while every read
// fails: Version of version id of node, whose row is in the history file,
// which must give an error wrapping tree.ErrStore.
func (h *histFaults) failRead(t *testing.T, w *Snapshot, node format.NodeID, id format.VersionID) {
	t.Helper()
	h.on.Store(true)
	_, _, err := w.Version(node, id)
	h.on.Store(false)
	if !errors.Is(err, tree.ErrStore) {
		t.Fatalf("with the history file failing, Version gives %v, want an error wrapping tree.ErrStore", err)
	}
}

// oneHead returns the id of the one head of node in w.
func oneHead(t *testing.T, w *Snapshot, node format.NodeID) format.VersionID {
	t.Helper()
	heads, err := w.Heads(node)
	if err != nil || len(heads) != 1 {
		t.Fatalf("the view gives node %x the heads %v (%v); want one", node, heads, err)
	}
	return heads[0].ID
}

// rebuildViews records each view a session publishes, and Status.Rebuilding
// as each is published, through the seam Options.published; and, when
// during is set, calls it as a placeholder of a rebuild is published, while
// the rebuild runs.
type rebuildViews struct {
	v        *Vault
	views    []*Snapshot
	statuses []bool
	during   func()
}

func (r *rebuildViews) watch(o Options) Options {
	o.published = func(s *Snapshot) {
		r.views = append(r.views, s)
		if r.v != nil {
			r.statuses = append(r.statuses, r.v.Status().Rebuilding)
		}
		if s.Rebuilding() && r.during != nil {
			r.during()
		}
	}
	return o
}

// take returns the views and statuses recorded since the last take.
func (r *rebuildViews) take() ([]*Snapshot, []bool) {
	views, statuses := r.views, r.statuses
	r.views, r.statuses = nil, nil
	return views, statuses
}

// placeholders counts the placeholders among views.
func placeholders(views []*Snapshot) int {
	n := 0
	for _, s := range views {
		if s.Rebuilding() {
			n++
		}
	}
	return n
}

// TestRebuildUnpublishes checks a rebuild of the tree during a session (the
// slice 4 plan's 3.4, "When" and "Unpublish first"; layout L-5 and LR-13). A
// node has two versions, the first no longer a head, both rows in the
// history file, which a reopen made to rebuild the tree wrote (forceRebuild).
// A query of the first version from the session's view, made while every
// read of the history file fails through the seam Options.histFault, gives
// tree.ErrStore and asks the next refresh for a rebuild (the plan's 2.4).
// That refresh first publishes a placeholder: Rebuilding and ReportOnly are
// true, Entry gives an error of class wire.Waiting for the head, and
// Status.Rebuilding is true as it is published; then the rebuilt view, not
// Rebuilding, whose Entry gives the head, a folder's, with no content. The
// rebuild writes a new generation of the history file, the old one staying
// open: the view taken before the rebuild still reads its history, the
// first version, until Close, after which that read gives tree.ErrStore
// (layout section 4). Status.Rebuilding is false once the rebuilt view is
// published. A Read of a file's Entry taken before the rebuild goes on while
// the placeholder is the view, and gives the file's content (S4-5; question
// Q13 of the slice 4 plan; its sub-step 10).
//
// Rules: F-211.
// Break it by: rebuild while the old snapshot stays published (no
// placeholder first); or make Read wait while the view is the placeholder
// (the Read during the rebuild fails).
func TestRebuildUnpublishes(t *testing.T) {
	cv := newCacheVault(t, "rebuild unpublishes")
	o, clock := testOptions(t, "rebuild unpublishes")
	faults := &histFaults{}
	o.histFault = faults.fault
	node := format.NodeID{0x70, 1}
	first := format.Record{Kind: format.KindPut, NodeID: node, Name: "first", NodeKind: format.NodeFolder, Modified: 1, Written: 1}
	data := []byte("the content of a file read while the tree is rebuilt")
	pack, refs := packOf(t, cv.tv, cv.k1, data)
	plantFile(t, cv.f.Root(), format.PackPath(refs[0].Object), pack)
	file := format.NodeID{0x70, 2}
	b1 := cv.tv.segmentOf(cv.k1, 0x70, 1, [32]byte{}, first, filePut(file, "a file", 1, refs))
	plantFile(t, cv.f.Root(), "log/"+segName(b1), b1)
	v := mustOpen(t, cv.f, cv.u, o)
	id1 := oneHead(t, v.Snapshot(), node)
	second := format.Record{Kind: format.KindPut, NodeID: node, Name: "second", NodeKind: format.NodeFolder, Modified: 2, Written: 2, Base: []format.VersionID{id1}}
	b2 := cv.tv.segmentOf(cv.k1, 0x70, 2, sha256.Sum256(b1), second)
	plantFile(t, cv.f.Root(), "log/"+segName(b2), b2)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	rv := &rebuildViews{}
	o = rv.watch(forceRebuild(o))
	v = mustOpen(t, cv.f, cv.u, o)
	rv.v = v
	defer v.Close()
	before := v.Snapshot()
	id2 := oneHead(t, before, node)
	if _, ok, err := before.Version(node, id1); err != nil || !ok {
		t.Fatalf("after the reopen, Version of the first version gives %v, %v; want it from the history file", ok, err)
	}
	fe, ok, err := before.Entry(file, oneHead(t, before, file))
	if err != nil || !ok {
		t.Fatalf("after the reopen, Entry of the file gives %v, %v", ok, err)
	}
	var during []byte
	var duringErr error
	rv.during = func() {
		during, duringErr = readAll(t, v, fe)
		rv.during = nil
	}
	gens := historyGens(t, o.StateRoot, cv.tv.ID)
	rv.take()
	faults.failRead(t, before, node, id1)
	if st := v.Status(); st.Rebuilding {
		t.Error("Status gives Rebuilding before the refresh that rebuilds")
	}

	clock.Advance(time.Minute)
	mustRefresh(t, v)
	views, statuses := rv.take()
	if len(views) < 2 || !views[0].Rebuilding() || views[1].Rebuilding() {
		rebuilding := make([]bool, len(views))
		for i, s := range views {
			rebuilding[i] = s.Rebuilding()
		}
		t.Fatalf("the refresh published views of Rebuilding %v; want the placeholder first, then the rebuilt view", rebuilding)
	}
	hold := views[0]
	if !hold.ReportOnly() {
		t.Error("the placeholder is not report-only")
	}
	if duringErr != nil || string(during) != string(data) {
		t.Errorf("a Read of the file's Entry taken before the rebuild, while the placeholder is the view, gives %q, %v; want the file's content", during, duringErr)
	}
	var we *wire.Error
	if _, _, err := hold.Entry(node, id2); !errors.As(err, &we) || we.Class != wire.Waiting {
		t.Errorf("the placeholder's Entry gives %v, want an error of class wire.Waiting", err)
	}
	if len(statuses) < 2 || !statuses[0] || statuses[1] {
		t.Errorf("Status.Rebuilding as each view was published: %v; want true for the placeholder, false for the rebuilt view", statuses)
	}
	rebuilt := views[1]
	e, ok, err := rebuilt.Entry(node, id2)
	if err != nil || !ok || e.Version != id2 || e.Chunks == nil || len(e.Chunks) != 0 || e.Size != 0 {
		t.Errorf("the rebuilt view's Entry of the head gives %+v, %v, %v; want the folder's version with an empty chunk list", e, ok, err)
	}
	if v.Snapshot() == hold || v.Status().Rebuilding {
		t.Error("after the refresh, the session's view is the placeholder, or Status gives Rebuilding")
	}
	if now := historyGens(t, o.StateRoot, cv.tv.ID); len(now) != len(gens)+1 {
		t.Errorf("after the rebuild, the state folder holds the history files %q; want the old %q and a new one", now, gens)
	}
	if _, ok, err := before.Version(node, id1); err != nil || !ok {
		t.Errorf("after the rebuild, the view taken before it gives Version of the first version %v, %v; want it read from the old generation", ok, err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := before.Version(node, id1); !errors.Is(err, tree.ErrStore) {
		t.Errorf("after Close, the view taken before the rebuild gives Version of the first version %v; want an error wrapping tree.ErrStore", err)
	}
}

// TestRebuildWithSeenSegmentGone checks a rebuild of the tree while a seen
// segment is gone from the vault folder (the slice 4 plan's 3.4, "Rebuild"
// and "When"; layout LR-10), and the failures of the history file that ask
// for a rebuild (L-5; the plan's 3.3):
//   - at an Open whose cache was written under other Unicode tables
//     (forceRebuild), with the file of one of three merged segments gone,
//     the rebuild leaves that segment unmerged: the view lacks its folder,
//     and the cache the session's Close writes lists the other two; once the
//     file is back, the next Open takes the cache and merges it (F-023: a
//     segment not delivered is not here yet);
//   - in a session whose history file holds every row, a full listing finds
//     the file of a merged segment gone, and a query that fails to read the
//     history file then asks for a rebuild: the next refresh publishes no
//     placeholder and keeps the tree, while that segment, which the tree
//     holds, is missing (LR-10), and merging goes on meanwhile, a segment
//     that arrives being shown (the main Claude session's decision C5 of
//     2026-12-14, finding merges-frozen-while-rebuild-waits), and no cache
//     is written over the generation that failed, though the policy,
//     lowered through Options.cachePol, would write after each merge; once
//     the file is back, the refresh whose listing finds it still waits, and
//     the refresh after it rebuilds, the placeholder first, the rebuilt view
//     showing every folder, and writes the cache;
//   - while that rebuild waits, every read of the history file failing, a
//     refresh merges a delete of a folder whose versions are in the history
//     file, which fails, and arrivals of new folders, of one record and of
//     sixteen, some sorted after the delete: every arrival is shown, and
//     only the delete stays unmerged, marked stopped, the failure recorded,
//     at that refresh and at the next, which merges one more arrival sorted
//     after it (the main Claude session's decision G4 of 2026-12-15,
//     finding arrivals-held-behind-failing-step); once the file is back,
//     the rebuild merges the delete;
//   - a seen segment that the tree does not hold, which the rebuild at a
//     reopen could not read, its file gone, holds no rebuild back: after a
//     failed read of the history file, the next refresh rebuilds, though
//     the sentinel finds it missing (decision C5, LR-10's wait narrowed to
//     the rows the tree holds);
//   - an Open whose catch-up, merging a seen segment that the cache does not
//     hold, a second copy of a merged record, fails to read the history file
//     the cache names, through the seam Options.histFault, publishes the
//     cache's tree over the generation the cache names, showing the record,
//     that segment unmerged, and Status.LastStateWriteFailure gives the
//     failure, of class StateReadFailed (M2R-55); the first refresh,
//     nothing missing holding it back, rebuilds the tree into a new
//     generation and merges that segment, and the next Open removes the
//     generation that failed, which the session closed at Close (the main
//     Claude session's decision G7 of 2026-12-15; finding
//     windows-removes-held-generation-at-open of the check of the design of
//     sub-steps 9 and 10);
//   - an Open whose catch-up meets a lasting failure of the history file the
//     cache names, while the file of a merged segment that the cache holds
//     is gone, publishes the cache's tree, showing that segment's folder,
//     report-only, the sentinel finding it missing; the first refresh keeps
//     it and publishes no placeholder, LR-10's wait applying (decision G7,
//     finding open-rebuild-skips-lr10-wait of the review of sub-step 9);
//     once the file is back, the refresh after the one whose listing finds
//     it rebuilds the tree.
//
// Rules: F-211, F-023.
// Break it by: let the Builder skip an unreadable seen segment and list it
// in the key (the first case fails); or rebuild while a seen segment the
// tree holds is missing (the second case fails); or stop every merge while
// a rebuild waits (the second case fails at the arrival); or stop the batch
// at the step that fails to read the history file, its segments and every
// later one marked stopped (Vault.merge; the third case fails); or write the
// cache while the current generation of the history file has failed
// (cacheDue; the second case fails); or wait while any seen segment is
// missing, held by the tree or not (the fourth case fails); or rebuild at
// Open when its catch-up meets a failure of the history file, as before
// decision G7 (treeAtOpen: the fifth and sixth cases fail).
func TestRebuildWithSeenSegmentGone(t *testing.T) {
	shows := func(w *Vault, tags ...byte) []byte {
		var got []byte
		for _, tag := range tags {
			if _, ok := w.Snapshot().Node(format.NodeID{tag, 1}); ok {
				got = append(got, tag)
			}
		}
		return got
	}
	remove := func(t *testing.T, cv *cacheVault, name string) []byte {
		t.Helper()
		b := readFile(t, cv.f.Root(), "log/"+name)
		if err := os.Remove(filepath.Join(cv.f.Root(), "log", filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("at an Open with no usable cache", func(t *testing.T) {
		cv := newCacheVault(t, "rebuild gone at Open")
		o, _ := testOptions(t, "rebuild gone at Open")
		names := cv.plant(t, 3, 0)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		gone := wire.ObjectIDOf(readFile(t, cv.f.Root(), "log/"+names[1]))
		b := remove(t, cv, names[1])
		o = forceRebuild(o)
		v := mustOpen(t, cv.f, cv.u, o)
		if got := shows(v, 1, 2, 3); !slices.Equal(got, []byte{1, 3}) {
			t.Errorf("the rebuild with segment 2's file gone shows the folders of segments %v, want 1 and 3", got)
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || len(key.Segments) != 2 || slices.Contains(key.Segments, gone) {
			t.Errorf("the cache the session wrote loads: %v, listing %d segments, the gone one: %v; want the 2 merged and not the gone one", ok, len(key.Segments), slices.Contains(key.Segments, gone))
		}
		plantFile(t, cv.f.Root(), "log/"+names[1], b)
		v = mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		if got := shows(v, 1, 2, 3); len(got) != 3 {
			t.Errorf("once segment 2's file is back, the Open with the cache shows the folders of segments %v, want all 3", got)
		}
	})

	// session opens a vault folder of three merged segments made to rebuild
	// the tree, so its history file holds every row, with the seam
	// Options.histFault; the file of the segment of index gone is removed
	// before that Open when atOpen is set, and otherwise after it, a full
	// listing then finding it gone.
	type session struct {
		cv     *cacheVault
		names  []string
		v      *Vault
		clock  *fakeClock
		faults *histFaults
		rv     *rebuildViews
		gone   []byte
		dir    func() *faultDir
	}
	open := func(t *testing.T, name string, gone int, atOpen bool) *session {
		t.Helper()
		ss := &session{cv: newCacheVault(t, name), faults: &histFaults{}, rv: &rebuildViews{}}
		o, clock := testOptions(t, name)
		ss.clock = clock
		o.histFault = ss.faults.fault
		// The cache would be written after each refresh that merges a
		// segment, so that the write a rebuild waits for can be seen.
		o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 1}
		o, ss.dir = withFaultDir(o)
		ss.names = ss.cv.plant(t, 3, 0)
		if err := mustOpen(t, ss.cv.f, ss.cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		if atOpen {
			ss.gone = remove(t, ss.cv, ss.names[gone])
		}
		o = ss.rv.watch(forceRebuild(o))
		ss.v = mustOpen(t, ss.cv.f, ss.cv.u, o)
		ss.rv.v = ss.v
		t.Cleanup(func() { ss.v.Close() })
		if !atOpen {
			ss.gone = remove(t, ss.cv, ss.names[gone])
			ss.clock.Advance(o.Limits.FullListing)
			mustRefresh(t, ss.v)
		}
		if !ss.v.Snapshot().ReportOnly() {
			t.Fatal("setup: the view is not report-only, with a seen segment's file gone")
		}
		return ss
	}
	// step refreshes the session a minute on and returns how many
	// placeholders the refresh published.
	step := func(t *testing.T, ss *session) int {
		t.Helper()
		ss.rv.take()
		ss.clock.Advance(time.Minute)
		mustRefresh(t, ss.v)
		views, _ := ss.rv.take()
		return placeholders(views)
	}

	t.Run("in a session, a segment the tree holds missing", func(t *testing.T) {
		ss := open(t, "rebuild waits", 1, false)
		tree0 := ss.v.Snapshot().Snapshot
		ss.faults.failRead(t, ss.v.Snapshot(), format.NodeID{1, 1}, oneHead(t, ss.v.Snapshot(), format.NodeID{1, 1}))
		writes := func() int { return countDirCalls(ss.dir().Calls(), "SaveCache") }
		before := writes()
		if n := step(t, ss); n != 0 || ss.v.Snapshot().Snapshot != tree0 {
			t.Errorf("while a segment the tree holds is missing, the refresh after the failed read published %d placeholders, the tree kept: %v; want none, and the tree kept (LR-10)", n, ss.v.Snapshot().Snapshot == tree0)
		}
		if got := shows(ss.v, 1, 2, 3); len(got) != 3 {
			t.Errorf("while the rebuild waits, the view shows the folders of segments %v, want all 3", got)
		}
		ss.cv.plant(t, 1, 0)
		if n := step(t, ss); n != 0 || len(shows(ss.v, ss.cv.tag)) != 1 {
			t.Errorf("while the rebuild waits, the refresh after a segment arrived published %d placeholders and shows its folder: %v; want none, and the folder shown (decision C5)", n, len(shows(ss.v, ss.cv.tag)) == 1)
		}
		if n := writes() - before; n != 0 {
			t.Errorf("while the rebuild waits, the refreshes wrote the cache %d times, want none: its generation of the history file failed", n)
		}
		plantFile(t, ss.cv.f.Root(), "log/"+ss.names[1], ss.gone)
		setModTime(t, ss.cv.f.Root(), "log/"+wire.ObjectIDOf(ss.gone).Shard(), fakeEpoch.Add(time.Hour))
		if n := step(t, ss); n != 0 {
			t.Errorf("the refresh whose listing finds the file back published %d placeholders; want none, its rebuild coming before its listing", n)
		}
		if n := step(t, ss); n != 1 {
			t.Errorf("the refresh after the file was found back published %d placeholders, want 1: the rebuild", n)
		}
		if got := shows(ss.v, 1, 2, 3, ss.cv.tag); len(got) != 4 || ss.v.Snapshot().Rebuilding() {
			t.Errorf("after the rebuild, the view shows the folders of segments %v, Rebuilding %v; want all 4, not Rebuilding", got, ss.v.Snapshot().Rebuilding())
		}
		if n := writes() - before; n != 1 {
			t.Errorf("the refreshes up to the rebuild wrote the cache %d times, want 1: the write the rebuild forces", n)
		}
	})

	t.Run("in a session, a lasting failure while the rebuild waits", func(t *testing.T) {
		// The session reads the vault folder through a store with no
		// store.ShardTimer, whose listing of log/ is one batch, so that
		// every arrival is in the batch of the segment whose merge fails.
		cv := newCacheVault(t, "rebuild lasting failure")
		o, clock := testOptions(t, "rebuild lasting failure")
		faults, rv := &histFaults{}, &rebuildViews{}
		o.histFault = faults.fault
		names := cv.plant(t, 3, 0)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		v := mustOpen(t, newRecordingStore(cv.f), cv.u, rv.watch(forceRebuild(o)))
		rv.v = v
		defer v.Close()
		ss := &session{cv: cv, names: names, v: v, clock: clock, faults: faults, rv: rv}
		ss.gone = remove(t, cv, names[1])
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		if !v.Snapshot().ReportOnly() {
			t.Fatal("setup: the view is not report-only, with a seen segment's file gone")
		}
		head := oneHead(t, v.Snapshot(), format.NodeID{1, 1})
		gen, _ := v.hist.made()
		faults.gen.Store(&gen)
		faults.on.Store(true)
		// The delete takes the merge's slow path, which reads the versions
		// of {1,1} from the history file; the arrivals read nothing of it.
		del := cv.tv.segmentOf(cv.k1, 0x40, 1, [32]byte{}, format.Record{Kind: format.KindDelete, NodeID: format.NodeID{1, 1}, Written: 5, Base: []format.VersionID{head}})
		plantFile(t, cv.f.Root(), "log/"+segName(del), del)
		delID := wire.ObjectIDOf(del)
		type arrival struct {
			id   wire.ObjectID
			node format.NodeID
		}
		var arrivals []arrival
		arrive := func(tag byte, records int) {
			recs, node := []format.Record{folderPut(tag, 1, 1)}, format.NodeID{tag, 1}
			if records > 1 {
				recs, node = manyFolders(tag, records), format.NodeID{tag, 0, 0}
			}
			b := cv.tv.segmentOf(cv.k1, tag, 1, [32]byte{}, recs...)
			plantFile(t, cv.f.Root(), "log/"+segName(b), b)
			arrivals = append(arrivals, arrival{wire.ObjectIDOf(b), node})
		}
		for tag := byte(0x50); tag < 0x58; tag++ {
			arrive(tag, 1)
		}
		for tag := byte(0x60); tag < 0x64; tag++ {
			arrive(tag, 16)
		}
		after := 0
		for _, a := range arrivals {
			if bytes.Compare(a.id[:], delID[:]) > 0 {
				after++
			}
		}
		if after == 0 {
			t.Fatal("setup: no arrival is sorted after the delete")
		}
		// live reports whether the view shows {1,1} live, its delete not
		// merged.
		live := func() bool {
			n, ok := v.Snapshot().Node(format.NodeID{1, 1})
			return ok && n.State == tree.StateLive
		}
		// check checks, after a refresh, that every arrival is shown and the
		// delete is not merged, stopped, the failure recorded.
		check := func(when string) {
			t.Helper()
			for _, a := range arrivals {
				if _, ok := v.Snapshot().Node(a.node); !ok {
					t.Errorf("%s: the arrival %x, sorted after the delete: %v, is not shown", when, a.id[:4], bytes.Compare(a.id[:], delID[:]) > 0)
				}
			}
			if r := v.seen.row(delID); !live() || r == nil || !r.unmerged() || v.stopped[delID] == "" {
				t.Errorf("%s: {1,1} live %v, the delete's row unmerged %v, marked stopped %v; want the delete held back alone", when, live(), r != nil && r.unmerged(), v.stopped[delID] != "")
			}
			if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateReadFailed {
				t.Errorf("%s: Status.LastStateWriteFailure is %+v, want a failed read", when, f)
			}
		}
		if n := step(t, ss); n != 0 {
			t.Errorf("the refresh that met the failure published %d placeholders; want none, the rebuild waiting", n)
		}
		check(fmt.Sprintf("after the refresh that met the failure, %d of %d arrivals sorted after the delete", after, len(arrivals)))
		for tag := byte(0x70); ; tag++ {
			arrive(tag, 1)
			if last := arrivals[len(arrivals)-1].id; bytes.Compare(last[:], delID[:]) > 0 {
				break
			}
		}
		if n := step(t, ss); n != 0 {
			t.Errorf("the next refresh published %d placeholders; want none, the rebuild waiting", n)
		}
		check("after the next refresh, one more arrival sorted after the delete")
		plantFile(t, cv.f.Root(), "log/"+ss.names[1], ss.gone)
		setModTime(t, cv.f.Root(), "log/"+wire.ObjectIDOf(ss.gone).Shard(), fakeEpoch.Add(time.Hour))
		step(t, ss)
		if n := step(t, ss); n != 1 {
			t.Fatalf("once the file is back, the refresh after its listing published %d placeholders, want 1: the rebuild", n)
		}
		if live() {
			t.Error("the rebuilt view shows {1,1} live; want the delete merged")
		}
		if r := v.seen.row(delID); r == nil || r.unmerged() {
			t.Error("after the rebuild, the delete's row is unmerged")
		}
		for _, a := range arrivals {
			if _, ok := v.Snapshot().Node(a.node); !ok {
				t.Errorf("the rebuilt view does not show the arrival %x", a.id[:4])
			}
		}
	})

	t.Run("in a session, a segment the tree does not hold missing", func(t *testing.T) {
		ss := open(t, "rebuild unheld", 1, true)
		if got := shows(ss.v, 1, 2, 3); !slices.Equal(got, []byte{1, 3}) {
			t.Fatalf("setup: the rebuild with segment 2's file gone shows the folders of segments %v, want 1 and 3", got)
		}
		ss.faults.failRead(t, ss.v.Snapshot(), format.NodeID{1, 1}, oneHead(t, ss.v.Snapshot(), format.NodeID{1, 1}))
		if n := step(t, ss); n != 1 {
			t.Errorf("with a seen segment missing that the tree does not hold, the refresh after the failed read published %d placeholders, want 1: the rebuild, which loses nothing of it", n)
		}
	})

	t.Run("an Open whose catch-up fails to read the history file", func(t *testing.T) {
		cv := newCacheVault(t, "catch-up fails")
		o, _ := testOptions(t, "catch-up fails")
		faults := &histFaults{}
		o.histFault = faults.fault
		b1 := cv.tv.segmentOf(cv.k1, 1, 1, [32]byte{}, folderPut(5, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b1), b1)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		o = forceRebuild(o)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || key.StoreLen == 0 {
			t.Fatalf("setup: the cache loads: %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
		}
		// A second segment holds the same record, which the next session
		// merges and writes no cache of.
		b2 := cv.tv.segmentOf(cv.k1, 2, 1, [32]byte{}, folderPut(5, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b2), b2)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		if k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok || k.StoreGen != key.StoreGen || len(k.Segments) != 1 {
			t.Fatalf("setup: the cache loads: %v, listing %d segments; want the one of the rebuild's session", ok, len(k.Segments))
		}
		old := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
		gen := key.StoreGen
		faults.gen.Store(&gen)
		faults.on.Store(true)
		clock := o.Clock.(*fakeClock)
		v := mustOpen(t, cv.f, cv.u, o)
		faults.on.Store(false)
		defer v.Close()
		unmerged := func() bool { r := v.seen.row(wire.ObjectIDOf(b2)); return r != nil && r.unmerged() }
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 1 || gens[0] != old || !unmerged() {
			t.Errorf("after the Open whose catch-up failed, the state folder holds the history files %q, the second segment unmerged %v; want %s alone, the cache's tree published (decision G7), and it unmerged", gens, unmerged(), old)
		}
		if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateReadFailed {
			t.Errorf("Status.LastStateWriteFailure is %+v, want a failed read", f)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{5, 1}); !ok {
			t.Error("the Open whose catch-up failed does not show the folder both segments put")
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 2 || !slices.Contains(gens, old) || unmerged() {
			t.Errorf("after the first refresh, the state folder holds the history files %q, the second segment unmerged %v; want %s and the rebuild's, and it merged", gens, unmerged(), old)
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		re := mustOpen(t, cv.f, cv.u, o)
		defer re.Close()
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 1 || gens[0] == old {
			t.Errorf("after the next Open, the state folder holds the history files %q; want the rebuild's alone, %s removed", gens, old)
		}
	})

	t.Run("an Open whose catch-up meets a lasting failure, a segment the cache holds missing", func(t *testing.T) {
		cv := newCacheVault(t, "catch-up fails, segment missing")
		o, clock := testOptions(t, "catch-up fails, segment missing")
		faults, rv := &histFaults{}, &rebuildViews{}
		o.histFault = faults.fault
		b1 := cv.tv.segmentOf(cv.k1, 1, 1, [32]byte{}, folderPut(5, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b1), b1)
		b3 := cv.tv.segmentOf(cv.k1, 3, 1, [32]byte{}, folderPut(6, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b3), b3)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		o = forceRebuild(o)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || key.StoreLen == 0 || len(key.Segments) != 2 {
			t.Fatalf("setup: the cache loads: %v, naming a history file of %d bytes and %d segments; want the rebuild's, both", ok, key.StoreLen, len(key.Segments))
		}
		// A second segment holds b1's record, which a session that writes no
		// cache merges, so that the next Open's catch-up merges it, reading
		// the history file.
		b2 := cv.tv.segmentOf(cv.k1, 2, 1, [32]byte{}, folderPut(5, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b2), b2)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		gone := remove(t, cv, segName(b3))
		gen := key.StoreGen
		faults.gen.Store(&gen)
		faults.on.Store(true)
		v := mustOpen(t, cv.f, cv.u, rv.watch(o))
		rv.v = v
		defer v.Close()
		shows := func() bool { _, ok := v.Snapshot().Node(format.NodeID{6, 1}); return ok }
		if !shows() || !v.Snapshot().ReportOnly() {
			t.Errorf("after the Open whose catch-up met the failure, with b3's file gone, the view shows b3's folder: %v, report-only %v; want both (the cache's tree, decision G7)", shows(), v.Snapshot().ReportOnly())
		}
		step := func() int {
			rv.take()
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			views, _ := rv.take()
			return placeholders(views)
		}
		if n := step(); n != 0 || !shows() {
			t.Errorf("the first refresh, b3's file gone, published %d placeholders, the view showing b3's folder %v; want none and shown, the rebuild waiting (LR-10)", n, shows())
		}
		plantFile(t, cv.f.Root(), "log/"+segName(b3), gone)
		setModTime(t, cv.f.Root(), "log/"+wire.ObjectIDOf(b3).Shard(), fakeEpoch.Add(time.Hour))
		step()
		if n := step(); n != 1 || !shows() || v.Snapshot().Rebuilding() {
			t.Errorf("once b3's file is back, the refresh after its listing published %d placeholders, the view showing b3's folder %v, Rebuilding %v; want the rebuild, shown, the rebuilt view", n, shows(), v.Snapshot().Rebuilding())
		}
	})
}

// TestListingAfterRebuildIsFull checks that the listing after a rebuild of
// the tree is full (the main Claude session's decision G5 of 2026-12-15,
// finding rebuild-drops-copies-until-full-listing of the review of the
// slice 4 plan's sub-step 9): a rebuild reads each seen segment at its
// correct name only (the plan's question Q29, (b)), so it leaves unmerged a
// segment whose only file sits in a shard folder a sync client renamed to
// "<xx> (1)", which a listing reads by content and uses as if correctly
// named (F-019, F-021):
//   - during a session, a merged segment whose shard folder was renamed, as
//     a full listing found it, and a failed read of the history file: the
//     next refresh rebuilds, its placeholder first, and its listing, full,
//     lists the renamed folder and merges the segment, so the view shows
//     its folder after that refresh, not Limits.FullListing later;
//   - at an Open whose listing merges a new segment from the renamed folder
//     of its only file, while the merge of a delete, which reads the
//     history file the cache names, meets a lasting failure of it: Open
//     publishes the cache's tree, the segment shown, over the generation
//     the cache names (the main Claude session's decision G7 of
//     2026-12-15), and the first refresh rebuilds the tree, nothing missing
//     holding it back, its listing, full, merging the segment again, the
//     delete merged too.
//
// Rules: F-019, F-021.
// Break it by: leave the listing after a rebuild as it would be otherwise,
// full only once Limits.FullListing has passed (Vault.rebuild, the line
// that sets listSession.fullNext: both cases fail); or rebuild at Open
// after its listing meets a failure of the history file, as before
// decision G7 (the second case fails at the Open).
func TestListingAfterRebuildIsFull(t *testing.T) {
	// renamed returns the name, relative to log/, of the file of the
	// segment b in the renamed folder of its shard.
	renamed := func(b []byte) string { return strings.Replace(segName(b), "/", " (1)/", 1) }

	t.Run("a rebuild during a session", func(t *testing.T) {
		cv := newCacheVault(t, "full after rebuild in session")
		o, clock := testOptions(t, "full after rebuild in session")
		faults, rv := &histFaults{}, &rebuildViews{}
		o.histFault = faults.fault
		cv.plant(t, 1, 0)
		br := cv.tv.segmentOf(cv.k1, 30, 1, [32]byte{}, folderPut(30, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(br), br)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		v := mustOpen(t, cv.f, cv.u, rv.watch(forceRebuild(o)))
		defer v.Close()
		sh := wire.ObjectIDOf(br).Shard()
		renameFile(t, cv.f.Root(), "log/"+sh, "log/"+sh+" (1)")
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		shows := func() bool { _, ok := v.Snapshot().Node(format.NodeID{30, 1}); return ok }
		if !shows() || v.Snapshot().ReportOnly() {
			t.Fatalf("setup: after the full listing that finds the shard folder renamed, the view shows the segment's folder: %v, report-only %v; want shown, not report-only", shows(), v.Snapshot().ReportOnly())
		}
		faults.failRead(t, v.Snapshot(), format.NodeID{1, 1}, oneHead(t, v.Snapshot(), format.NodeID{1, 1}))
		rv.take()
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		views, _ := rv.take()
		if n := placeholders(views); n != 1 {
			t.Fatalf("the refresh after the failed read published %d placeholders, want 1: the rebuild", n)
		}
		if r := v.seen.row(wire.ObjectIDOf(br)); !shows() || r == nil || r.unmerged() {
			t.Errorf("after the refresh that rebuilt the tree, the view shows the folder of the segment whose shard folder was renamed: %v, its row merged %v; want both", shows(), r != nil && !r.unmerged())
		}
	})

	t.Run("an Open whose listing meets a failure", func(t *testing.T) {
		cv := newCacheVault(t, "full after rebuild at Open")
		o, clock := testOptions(t, "full after rebuild at Open")
		faults := &histFaults{}
		o.histFault = faults.fault
		cv.plant(t, 2, 0)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		o = forceRebuild(o)
		v := mustOpen(t, cv.f, cv.u, o)
		head := oneHead(t, v.Snapshot(), format.NodeID{1, 1})
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || key.StoreLen == 0 {
			t.Fatalf("setup: the cache loads: %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
		}
		bc := cv.tv.segmentOf(cv.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+renamed(bc), bc)
		del := cv.tv.segmentOf(cv.k1, 4, 1, [32]byte{}, format.Record{Kind: format.KindDelete, NodeID: format.NodeID{1, 1}, Written: 5, Base: []format.VersionID{head}})
		plantFile(t, cv.f.Root(), "log/"+segName(del), del)
		gen := key.StoreGen
		faults.gen.Store(&gen)
		faults.on.Store(true)
		v = mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateReadFailed {
			t.Fatalf("setup: after the Open, Status.LastStateWriteFailure is %+v, want a failed read", f)
		}
		old := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 1 || gens[0] != old {
			t.Errorf("after the Open whose listing met the failure, the state folder holds the history files %q; want %s alone, the cache's tree published (decision G7)", gens, old)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{3, 1}); !ok {
			t.Error("the Open whose listing met the failure does not show the folder of the segment it merged from the renamed folder (decision G7)")
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		_, shown := v.Snapshot().Node(format.NodeID{3, 1})
		deleted, _ := v.Snapshot().Node(format.NodeID{1, 1})
		if r := v.seen.row(wire.ObjectIDOf(bc)); !shown || r == nil || r.unmerged() || deleted.State != tree.StateDeleted {
			t.Errorf("after the first refresh, the view shows the folder of the segment in the renamed folder: %v, its row merged %v, {1,1} in state %v; want shown, merged, and {1,1} deleted", shown, r != nil && !r.unmerged(), deleted.State)
		}
	})
}

// diskFull is the tests' seam Options.histFault with every append to the
// history file failing while full is set, as on a full disk, and every
// read failing as reads, a histFaults, says.
type diskFull struct {
	full  atomic.Bool
	reads histFaults
}

func (d *diskFull) fault(gen [16]byte, write bool) error {
	if write && d.full.Load() {
		return fmt.Errorf("%w: the disk is full", errInjected)
	}
	return d.reads.fault(gen, write)
}

// TestFailedRebuildLetsGo checks a rebuild during a session that fails, its
// appends to the new generation of the history file failing through the
// seam Options.histFault, as on a full disk (the slice 4 plan's 3.4, "When"
// and "Unpublish first"; the main Claude session's decision G6 of
// 2026-12-15, finding failed-rebuild-generations-held-open of the review of
// the plan's sub-step 9). After a failed read of the history file, the
// next refresh publishes the placeholder and gives the rebuild's error; the
// generation the rebuild made is closed and removed at once, no view having
// been published over it, so the state folder holds the old generation
// alone, which stays open for the views held over it, the session's only
// old generation. A refresh a minute later makes no try: it gives no
// error, creates no history file and publishes nothing, the placeholder
// staying the view. Once the disk has room and Limits.FullListing has
// passed since the failure, the next refresh rebuilds, the rebuilt view
// showing every folder over a new generation, and Close gives no error.
//
// Rules: F-211.
// Break it by: keep the generation of a rebuild that failed open in
// oldHists (dropRebuild: its file stays, and the session holds two old
// generations); or try the rebuild again at every refresh (the refresh a
// minute later creates a history file).
func TestFailedRebuildLetsGo(t *testing.T) {
	cv := newCacheVault(t, "failed rebuild")
	o, clock := testOptions(t, "failed rebuild")
	disk, rv := &diskFull{}, &rebuildViews{}
	o.histFault = disk.fault
	o, dir := withFaultDir(o)
	cv.plant(t, 2, 0)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	o = rv.watch(forceRebuild(o))
	v := mustOpen(t, cv.f, cv.u, o)
	rv.v = v
	defer v.Close()
	old := historyGens(t, o.StateRoot, cv.tv.ID)
	if len(old) != 1 {
		t.Fatalf("setup: the state folder holds the history files %q; want the rebuild's alone", old)
	}
	creates := func() int { return countDirCalls(dir().Calls(), "CreateLog") }
	disk.reads.failRead(t, v.Snapshot(), format.NodeID{1, 1}, oneHead(t, v.Snapshot(), format.NodeID{1, 1}))
	disk.full.Store(true)
	refresh := func(d time.Duration) (int, error) {
		rv.take()
		clock.Advance(d)
		_, err := v.Refresh(t.Context())
		views, _ := rv.take()
		return placeholders(views), err
	}
	before := creates()
	if n, err := refresh(time.Minute); n != 1 || !errors.Is(err, errInjected) {
		t.Fatalf("the refresh whose rebuild fails published %d placeholders and gave %v; want 1 and the failed append", n, err)
	}
	if got := historyGens(t, o.StateRoot, cv.tv.ID); creates() != before+1 || !slices.Equal(got, old) || len(v.oldHists) != 1 || !v.Snapshot().Rebuilding() {
		t.Errorf("after the failed rebuild: %d history files created, the state folder holding %q, %d old generations held, the view Rebuilding %v; want 1 created and removed, %q, 1 held and the placeholder",
			creates()-before, got, len(v.oldHists), v.Snapshot().Rebuilding(), old)
	}
	before = creates()
	if n, err := refresh(time.Minute); n != 0 || err != nil || creates() != before || !v.Snapshot().Rebuilding() || len(v.oldHists) != 1 {
		t.Errorf("a minute after the failed rebuild, the refresh published %d placeholders, gave %v, created %d history files, the view Rebuilding %v, %d old generations held; want none, nil, none, the placeholder, 1",
			n, err, creates()-before, v.Snapshot().Rebuilding(), len(v.oldHists))
	}
	disk.full.Store(false)
	if _, err := refresh(o.Limits.FullListing); err != nil {
		t.Fatalf("once the disk has room and Limits.FullListing has passed, the refresh gives %v", err)
	}
	_, one := v.Snapshot().Node(format.NodeID{1, 1})
	_, two := v.Snapshot().Node(format.NodeID{2, 1})
	if got := historyGens(t, o.StateRoot, cv.tv.ID); v.Snapshot().Rebuilding() || !one || !two || len(got) != 2 || !slices.Contains(got, old[0]) {
		t.Errorf("after the rebuild that succeeds, the view Rebuilding %v, showing the two folders %v and %v, the state folder holding %q; want the rebuilt view, both, the old generation and a new one",
			v.Snapshot().Rebuilding(), one, two, got)
	}
	if err := v.Close(); err != nil {
		t.Errorf("Close gives %v", err)
	}
}

// TestFailedSpillGoesOn checks a merge whose spill to the history file
// fails, every append failing through the seam Options.histFault, as on a
// full disk (the slice 4 plan's 3.3, "Spill" and "Errors"; the main Claude
// session's decisions G4 and G6 of 2026-12-15): an arrival of 11 segments
// of 1,000 folders, read through a store with no store.ShardTimer so that
// one batch holds them, brings the overlay to tree.OverlayCap at its ninth
// step, whose spill fails. The merge goes on: every arrival is shown, no
// view is a spilled one, the session's view holds the overlay past the cap,
// and Status.LastStateWriteFailure gives a failed write. Once the disk has
// room, the next refresh rebuilds the tree, nothing missing holding it back
// (layout L-5), and the rebuilt view shows every arrival, its overlay
// below the cap.
//
// Rules: F-211.
// Break it by: stop the batch at the spill that fails, the steps after it
// marked stopped (Vault.merge: an arrival is not shown after the refresh).
func TestFailedSpillGoesOn(t *testing.T) {
	const segments, records = 11, 1000
	cv := newCacheVault(t, "failed spill")
	o, clock := testOptions(t, "failed spill")
	disk, rv := &diskFull{}, &rebuildViews{}
	o.histFault = disk.fault
	v := mustOpen(t, newRecordingStore(cv.f), cv.u, rv.watch(o))
	rv.v = v
	defer v.Close()
	disk.full.Store(true)
	for i := range segments {
		tag := byte(0x20 + i)
		b := cv.tv.segmentOf(cv.k1, tag, 1, [32]byte{}, manyFolders(tag, records)...)
		plantFile(t, cv.f.Root(), "log/"+segName(b), b)
	}
	rv.take()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	views, _ := rv.take()
	shown := func() int {
		n := 0
		for i := range segments {
			tag := byte(0x20 + i)
			last := records - 1
			if _, ok := v.Snapshot().Node(format.NodeID{tag, byte(last >> 8), byte(last)}); ok {
				n++
			}
		}
		return n
	}
	spilled := false
	for i, s := range views {
		if i > 0 && views[i-1].OverlayBytes() >= tree.OverlayCap && s.OverlayBytes() == 0 {
			spilled = true
		}
	}
	if n := shown(); n != segments || spilled || v.Snapshot().OverlayBytes() < tree.OverlayCap {
		t.Errorf("after the refresh whose spill failed, the view shows %d of the %d arrivals, a spilled view published %v, the session's overlay %d bytes; want all, none, and past tree.OverlayCap",
			n, segments, spilled, v.Snapshot().OverlayBytes())
	}
	if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateWriteFailed {
		t.Errorf("Status.LastStateWriteFailure is %+v, want a failed write", f)
	}
	disk.full.Store(false)
	rv.take()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	views, _ = rv.take()
	if n := shown(); placeholders(views) != 1 || n != segments || v.Snapshot().OverlayBytes() >= tree.OverlayCap {
		t.Errorf("once the disk has room, the refresh published %d placeholders, the view shows %d of the %d arrivals, its overlay %d bytes; want the rebuild, all, below tree.OverlayCap",
			placeholders(views), n, segments, v.Snapshot().OverlayBytes())
	}
}

// TestRebuildLetsGoOfOldTree checks that a rebuild of the tree during a
// session holds nothing of the tree it replaces while its Builder runs (the
// slice 4 plan's 3.4, "Unpublish first"; layout LR-13; the main Claude
// session's decision G19 of 2026-12-15, findings
// rebuild-in-session-keeps-old-tree and clock-holds-old-tree-through-rebuild
// of the reviews of the plan's sub-steps 8 to 10), and that the orphan
// clock's first run after it takes the rebuilt tree as the one it last read
// (decision G2):
//   - a session, opened made to rebuild the tree (forceRebuild), whose full
//     listing had the presence checks walk its tree and the orphan clock
//     read it: after a failed read of the history
//     file, the refresh that rebuilds publishes the placeholder, the test
//     holding no view, and when the Builder first appends to the new
//     generation of the history file (Options.histFault), the old tree,
//     which a weak pointer names, is no longer reachable (runtime.GC);
//   - the orphan roots C1 and C2 of
//     TestOrphanReleasedAfterHourAndFullListing, S4-10's share of them
//     lowered to one, so C2 shares the time of the spell past the share,
//     neither due, after a restart made to rebuild the tree: 30 minutes
//     on, after a failed read of the history file,
//     the refresh that rebuilds also merges P1's segment, so C1 goes home
//     and C2 takes its room; the rebuilt tree, which the clock's first run
//     after the rebuild takes as the one it last read, reported C2, so C2
//     keeps the spell's time, and the spell ends; 69 minutes on, at a whole
//     full listing, C2 shows under Recovered.
//
// F-211 (the tree listing the rebuilt view gives) is the closest rule for
// the first case, a weak citation as decision Q7 allows: no rule covers
// what the engine holds in memory while it rebuilds (layout LR-13). F-210
// is the rule the second case checks.
//
// Rules: F-211, F-210.
// Break it by: hold the tree the orphan clock last read whatever the
// spell, as before the main Claude session's decision J74 of 2026-12-19,
// and keep it through a rebuild (listSession.lastRead holding t outside a
// spell too, and forgetTree leaving orphanLast: the first case's old tree
// is reachable as the Builder appends); or hold the tree the presence
// checks last walked by a strong pointer, as before decision J74, and keep
// it through a rebuild (listSession.objsTree a *tree.Snapshot that
// forgetTree leaves: the same); or give the clock's first run after a
// rebuild no tree as the one it last read (Vault.rebuild without
// listSession.startFrom: C2 takes the time now, 31 minutes on, and waits
// 69 minutes on).
func TestRebuildLetsGoOfOldTree(t *testing.T) {
	t.Run("the old tree let go while the Builder runs", func(t *testing.T) {
		cv := newCacheVault(t, "rebuild lets go")
		o, clock := testOptions(t, "rebuild lets go")
		faults := &histFaults{}
		var old weak.Pointer[tree.Snapshot]
		var oldGen [16]byte
		armed, appended, reachable := false, false, false
		o.histFault = func(gen [16]byte, write bool) error {
			if armed && write && !appended && gen != oldGen {
				appended = true
				runtime.GC()
				runtime.GC()
				reachable = old.Value() != nil
			}
			return faults.fault(gen, write)
		}
		cv.plant(t, 4, 50)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		v := mustOpen(t, cv.f, cv.u, forceRebuild(o))
		defer v.Close()
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		if v.list.orphanTree.Value() != v.tree || v.list.objsTree.Value() != v.tree {
			t.Fatalf("setup: after a full listing, the orphan clock last read the session's tree: %v, and the presence checks walked it: %v; want both",
				v.list.orphanTree.Value() == v.tree, v.list.objsTree.Value() == v.tree)
		}
		node := format.NodeID{1, 0, 0}
		faults.failRead(t, v.Snapshot(), node, oneHead(t, v.Snapshot(), node))
		oldGen, _ = v.hist.made()
		old, armed = weak.Make(v.tree), true
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if !appended || reachable {
			t.Errorf("as the rebuild's Builder first appended to a new generation of the history file (appended %v), the tree it replaces was reachable: %v; want it let go (LR-13)", appended, reachable)
		}
		if _, ok := v.Snapshot().Node(node); !ok || v.Snapshot().Rebuilding() {
			t.Errorf("after the refresh that rebuilt the tree, the view shows the folder: %v, and is the placeholder: %v; want the rebuilt view", ok, v.Snapshot().Rebuilding())
		}
	})

	t.Run("the clock's first run after the rebuild reads the rebuilt tree", func(t *testing.T) {
		faults := &histFaults{}
		var rebuilds atomic.Int32
		x := newOrphanFix(t, "rebuild clock reads rebuilt tree", func(o *Options) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
			o.histFault = faults.fault
			o.published = func(s *Snapshot) {
				if s.Rebuilding() {
					rebuilds.Add(1)
				}
			}
		})
		t0 := fakeEpoch
		// A restart made to rebuild the tree puts C1's version in the
		// history file, which the failed read below reads.
		x.o = forceRebuild(x.o)
		x.restart()
		x.at(30 * time.Minute)
		x.waits("30 minutes on", orphanC1, orphanC2)
		x.holds("30 minutes on", t0, map[byte]time.Time{orphanC1: t0})
		x.over("30 minutes on", 1, t0)
		c1 := format.NodeID{tagO, orphanC1}
		faults.failRead(t, x.v.Snapshot(), c1, oneHead(t, x.v.Snapshot(), c1))
		plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
		x.at(31 * time.Minute)
		if n := rebuilds.Load(); n != 1 {
			t.Fatalf("31 minutes on, the refresh after the failed read published %d placeholders; want 1, the rebuild's", n)
		}
		x.home("31 minutes on, P1 arrived", orphanC1)
		x.waits("31 minutes on, C2 in C1's room", orphanC2)
		x.holds("31 minutes on", t0.Add(31*time.Minute), map[byte]time.Time{orphanC2: t0})
		x.over("31 minutes on", 0, time.Time{})
		x.at(69 * time.Minute)
		x.released("69 minutes on, at a whole full listing an hour after the spell began", orphanC2)
	})
}

// TestRebuildEndedByContextTriesAgain checks a rebuild during a session
// that the refresh's context ends, as a caller's deadline or cancellation
// does (the slice 4 plan's 3.4, "When" and "Unpublish first"; the main
// Claude session's decision G26 of 2026-12-15, finding
// g6-cancelled-rebuild-waits-full-listing of the review of sub-step 9's
// round 2): after a failed read of the history file, the refresh whose
// context ends as its placeholder is published gives the context's error,
// the placeholder staying the view; the next refresh, a minute later with a
// live context, rebuilds at once, its view showing the folder, where a
// rebuild that a failure of the history file ended waits
// Limits.FullListing (TestFailedRebuildLetsGo). F-211 (the tree listing the
// rebuilt view gives) is the closest rule, a weak citation as decision Q7
// allows: no rule covers when this device tries a rebuild of its history
// file again.
//
// Rules: F-211.
// Break it by: back off after any error that ends a rebuild, the context's
// end included, as before decision G26 (Vault.dropRebuild: the refresh a
// minute later rebuilds nothing, the placeholder staying the view).
func TestRebuildEndedByContextTriesAgain(t *testing.T) {
	cv := newCacheVault(t, "rebuild ended by context")
	o, clock := testOptions(t, "rebuild ended by context")
	faults, rv := &histFaults{}, &rebuildViews{}
	o.histFault = faults.fault
	cv.plant(t, 2, 0)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	v := mustOpen(t, cv.f, cv.u, rv.watch(forceRebuild(o)))
	rv.v = v
	defer v.Close()
	node := format.NodeID{1, 1}
	faults.failRead(t, v.Snapshot(), node, oneHead(t, v.Snapshot(), node))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rv.during = cancel
	clock.Advance(time.Minute)
	if _, err := v.Refresh(ctx); !errors.Is(err, context.Canceled) || !v.Snapshot().Rebuilding() {
		t.Fatalf("the refresh whose context ended as its placeholder was published gave %v, the view the placeholder %v; want the context's end and the placeholder", err, v.Snapshot().Rebuilding())
	}
	rv.during = nil
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(node); !ok || v.Snapshot().Rebuilding() || v.Snapshot().ReportOnly() {
		t.Errorf("a minute later, the refresh with a live context leaves the view showing folder 1: %v, the placeholder: %v, report-only: %v; want the rebuilt view, showing it", ok, v.Snapshot().Rebuilding(), v.Snapshot().ReportOnly())
	}
}

// TestCloseWithRebuildDueDropsCache checks a session that closes while the
// rebuild that a failure of the history file asked for is due, before a
// refresh made it (the slice 4 plan's 3.4, "At Open"; the main Claude
// session's decision G24 of 2026-12-15, finding
// g7-no-rebuild-without-refresh of the review of sub-step 9's round 2): a
// folder's segment is merged into a cache over a history file that holds
// its version, and a delete of it then merged by a session that writes no
// cache; with every read of that history file failing, an Open whose
// catch-up meets the failure publishes the cache's tree, the folder live,
// the delete held back (decision G7), and closes with no refresh; the next
// Open finds no cache it would take, rebuilds, and shows the folder
// deleted, the generation that failed gone from the state folder. Since
// decision G31 of 2026-12-15, Close removes the generations only after a
// failed read, as here; after failed appends alone it keeps them
// (TestCloseAfterAppendFailuresKeepsCache). F-211 (the tree listing of the
// view the next Open rebuilds) is the closest rule, a weak citation as
// decision Q7 allows: no rule covers this device's history file and cache.
//
// Rules: F-211.
// Break it by: keep the generations of the history file when a session
// closes with a rebuild due after a failed read (Vault.Close: the next Open
// takes the cache and meets the failure again, the folder live).
func TestCloseWithRebuildDueDropsCache(t *testing.T) {
	cv := newCacheVault(t, "close with rebuild due")
	o, _ := testOptions(t, "close with rebuild due")
	faults := &histFaults{}
	o.histFault = faults.fault
	folder := format.NodeID{5, 1}
	b1 := cv.tv.segmentOf(cv.k1, 1, 1, [32]byte{}, folderPut(5, 1, 1))
	plantFile(t, cv.f.Root(), "log/"+segName(b1), b1)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	o = forceRebuild(o)
	v := mustOpen(t, cv.f, cv.u, o)
	head := oneHead(t, v.Snapshot(), folder)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || key.StoreLen == 0 {
		t.Fatalf("setup: the cache loads: %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
	}
	del := cv.tv.segmentOf(cv.k1, 2, 1, [32]byte{}, format.Record{Kind: format.KindDelete, NodeID: folder, Written: 5, Base: []format.VersionID{head}})
	plantFile(t, cv.f.Root(), "log/"+segName(del), del)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	if k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok || len(k.Segments) != 1 || k.StoreGen != key.StoreGen {
		t.Fatalf("setup: the cache loads: %v, listing %d segments; want the folder's alone, over the same generation", ok, len(k.Segments))
	}
	gen := key.StoreGen
	faults.gen.Store(&gen)
	faults.on.Store(true)
	v = mustOpen(t, cv.f, cv.u, o)
	n, _ := v.Snapshot().Node(folder)
	if f := v.Status().LastStateWriteFailure; n.State != tree.StateLive || f == nil || f.Class != StateReadFailed {
		t.Fatalf("setup: the Open whose catch-up met the failure shows the folder in state %v, and Status.LastStateWriteFailure is %+v; want it live, the delete held back, and a failed read", n.State, f)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v = mustOpen(t, cv.f, cv.u, o)
	defer v.Close()
	n, _ = v.Snapshot().Node(folder)
	old := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
	if gens := historyGens(t, o.StateRoot, cv.tv.ID); n.State != tree.StateDeleted || slices.Contains(gens, old) {
		t.Errorf("the next Open shows the folder in state %v, the state folder holding the history files %q; want it deleted, and the generation that failed, %s, gone", n.State, gens, old)
	}
}

// TestCloseAfterAppendFailuresKeepsCache checks a session whose appends to
// the history file fail, as on a full disk, while no read of it fails (the
// slice 4 plan's 3.4, "At Open"; the main Claude session's decision G31 of
// 2026-12-15, finding g24-drop-after-append-failure-fails-next-open of the
// review of sub-step 9's round 3): three folders merged into a cache over
// a generation a rebuild made; then a session in which every append fails
// through the seam Options.histFault, with 12 arrivals of 1,000 folders,
// so that its spill fails and a rebuild is due, Status giving a failed
// write. Close keeps the generation the cache names, since no read of it
// failed, and the next Open, the disk still full, takes the cache and
// opens, showing the cache's folders and the first arrival, Status giving
// the failed write; once the disk has room, the next Open opens too. A
// failed read still removes the generations at Close
// (TestCloseWithRebuildDueDropsCache). F-211 (the tree listing, here the
// cache's tree caught up) is the closest rule (decision Q7).
//
// Rules: F-211.
// Break it by: remove the generations at Close after any failure of the
// history file, an append's included, as decision G24 first had it
// (Vault.Close: the next Open, the disk still full, rebuilds and fails).
func TestCloseAfterAppendFailuresKeepsCache(t *testing.T) {
	const records = 1000
	cv := newCacheVault(t, "close after append failures keeps the cache")
	o, clock := testOptions(t, "close after append failures keeps the cache")
	disk := &diskFull{}
	o.histFault = disk.fault
	cv.plant(t, 3, 0)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	o = forceRebuild(o)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || key.StoreLen == 0 {
		t.Fatalf("setup: the cache loads %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
	}
	gen := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
	v := mustOpen(t, cv.f, cv.u, o)
	disk.full.Store(true)
	first := format.NodeID{0x40, 0, 0}
	for tag := byte(0x40); tag < 0x40+12; tag++ {
		b := cv.tv.segmentOf(cv.k1, tag, 1, [32]byte{}, manyFolders(tag, records)...)
		plantFile(t, cv.f.Root(), "log/"+segName(b), b)
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if f := v.Status().LastStateWriteFailure; !v.rebuildDue() || f == nil || f.Class != StateWriteFailed {
		t.Fatalf("setup: after the refresh with the disk full, a rebuild is due: %v, and Status.LastStateWriteFailure is %+v; want one due, and a failed write", v.rebuildDue(), f)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if gens := historyGens(t, o.StateRoot, cv.tv.ID); !slices.Contains(gens, gen) {
		t.Errorf("after Close, the state folder holds the history files %q; want the generation the cache names, %s, kept, since no read of it failed", gens, gen)
	}
	clock.Advance(time.Minute)
	v, err := Open(t.Context(), cv.f, cv.u, o)
	if err != nil {
		t.Fatalf("the next Open, the disk still full: %v; want it to take the cache and open", err)
	}
	if !inView(v, format.NodeID{1, 1}) || !inView(v, first) {
		t.Errorf("the next Open, the disk still full, shows the cache's folder %v and the first arrival %v; want both", inView(v, format.NodeID{1, 1}), inView(v, first))
	}
	if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateWriteFailed {
		t.Errorf("the next Open, the disk still full: Status.LastStateWriteFailure is %+v, want a failed write", f)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close, the disk still full: %v", err)
	}
	disk.full.Store(false)
	clock.Advance(time.Minute)
	v, err = Open(t.Context(), cv.f, cv.u, o)
	if err != nil {
		t.Fatalf("the Open once the disk has room: %v", err)
	}
	defer v.Close()
	if !inView(v, format.NodeID{1, 1}) || !inView(v, first) {
		t.Errorf("the Open once the disk has room shows the cache's folder %v and the first arrival %v; want both", inView(v, format.NodeID{1, 1}), inView(v, first))
	}
}

// TestCloseKeepsFreshCacheAfterReadFailure checks which failed reads of the
// history file make Close remove its generations (the slice 4 plan's 3.4,
// "At Open"): only a failed read of the generation the cache on disk names,
// the one the cache Open loaded names or the one the session's last
// successful write of the cache named (the main Claude session's decision
// J52 of 2026-12-15, findings g31-drops-recovered-sessions-cache and
// g31-old-generation-read-drops-fresh-cache of the reviews of decision
// G31's build; from their probes). Each case starts from a cache over a
// generation a rebuild made:
//   - a rebuild recovered: folders 5-1 and 6-1 merged into the cache, and a
//     delete of 5-1 merged by a session that writes no cache; with every
//     read of the cache's generation failing, an Open publishes the cache's
//     tree, the delete held back, and its first refresh rebuilds into a new
//     generation and writes a cache over it. Close keeps that generation,
//     and the next Open, the failure gone and 6-1's segment cut short at its
//     name, takes the fresh cache: it shows 6-1, which a rebuild could not
//     read, and 5-1 deleted.
//   - an old generation alone: three folders merged into the cache; a
//     session whose appends fail, as on a full disk, while 12 arrivals of
//     1,000 folders come, so that a rebuild is due, then rebuilds into a new
//     generation once the disk has room and writes a cache over it; then a
//     read of the old generation fails, through a view still held. Close
//     keeps the new generation, which the cache names, and the next Open
//     takes the cache.
//   - every write of the cache failing: as in the first case, but each write
//     of the cache fails after the rebuild, at the refresh and at Close, so
//     the cache on disk still names the generation whose read failed. Close
//     removes the generations, and the next Open, that generation's reads
//     still failing, rebuilds and shows 5-1 deleted (decision G24).
//
// F-211 (the tree listing of the view the next Open shows) is the closest
// rule, a weak citation as decision Q7 allows: no rule covers this device's
// history file and cache.
//
// Rules: F-211.
// Break it by: remove the generations at Close after a failed read of any
// generation the session held, as decision G31 had it (in the first two
// cases Close removes the generation the fresh cache names: the next Open
// of the first rebuilds and does not show 6-1); or only while a rebuild is
// due (in the third case Close keeps the cache over the generation whose
// read failed, and the next Open meets the failure again, 5-1 live).
func TestCloseKeepsFreshCacheAfterReadFailure(t *testing.T) {
	// recovered sets up the first and third cases: a cache over generation
	// gen1, which a rebuild made (forceRebuild, the Options it returns),
	// holding 5-1 and 6-1, a delete of 5-1 merged since by a session that
	// wrote no cache, and an Open with every read of gen1 failing, which
	// publishes the cache's tree, 5-1 live; it returns the session, the
	// Options, gen1, and 6-1's segment.
	recovered := func(t *testing.T, cv *cacheVault, o Options, faults *histFaults) (*Vault, Options, [16]byte, []byte) {
		t.Helper()
		folder := format.NodeID{5, 1}
		b1 := cv.tv.segmentOf(cv.k1, 1, 1, [32]byte{}, folderPut(5, 1, 1))
		b2 := cv.tv.segmentOf(cv.k1, 3, 1, [32]byte{}, folderPut(6, 1, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b1), b1)
		plantFile(t, cv.f.Root(), "log/"+segName(b2), b2)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		o = forceRebuild(o)
		v := mustOpen(t, cv.f, cv.u, o)
		head := oneHead(t, v.Snapshot(), folder)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || key.StoreLen == 0 {
			t.Fatalf("setup: the cache loads %v, naming a history file of %d bytes; want the rebuild's", ok, key.StoreLen)
		}
		del := cv.tv.segmentOf(cv.k1, 2, 1, [32]byte{}, format.Record{Kind: format.KindDelete, NodeID: folder, Written: 5, Base: []format.VersionID{head}})
		plantFile(t, cv.f.Root(), "log/"+segName(del), del)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		if k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok || len(k.Segments) != 2 || k.StoreGen != key.StoreGen {
			t.Fatalf("setup: the cache loads %v, listing %d segments; want 5-1's and 6-1's alone, over the same generation", ok, len(k.Segments))
		}
		gen1 := key.StoreGen
		faults.gen.Store(&gen1)
		faults.on.Store(true)
		v = mustOpen(t, cv.f, cv.u, o)
		if n, _ := v.Snapshot().Node(folder); n.State != tree.StateLive || !v.rebuildDue() {
			t.Fatalf("setup: the Open whose catch-up met the failure shows 5-1 in state %v, a rebuild due %v; want it live, the delete held back, and a rebuild due", n.State, v.rebuildDue())
		}
		return v, o, gen1, b2
	}
	genName := func(gen [16]byte) string { return fmt.Sprintf("%s-%x", historyFile, gen) }

	t.Run("a rebuild recovered", func(t *testing.T) {
		cv := newCacheVault(t, "close keeps a recovered session's cache")
		o, clock := testOptions(t, "close keeps a recovered session's cache")
		faults := &histFaults{}
		o.histFault = faults.fault
		v, o, gen1, b2 := recovered(t, cv, o, faults)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if n, _ := v.Snapshot().Node(format.NodeID{5, 1}); n.State != tree.StateDeleted || v.rebuildDue() || !ok || k.StoreGen == gen1 {
			t.Fatalf("setup: after the refresh, 5-1 is in state %v, a rebuild due %v, the cache loads %v over the failed generation %v; want 5-1 deleted, the rebuild made and a cache written over its generation",
				n.State, v.rebuildDue(), ok, k.StoreGen == gen1)
		}
		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); !slices.Contains(gens, genName(k.StoreGen)) {
			t.Errorf("after Close, the state folder holds the history files %q; want the generation the fresh cache names, %s, kept, no read of it having failed", gens, genName(k.StoreGen))
		}
		plantFile(t, cv.f.Root(), "log/"+segName(b2), b2[:len(b2)/2])
		faults.on.Store(false)
		clock.Advance(time.Minute)
		v = mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		n, _ := v.Snapshot().Node(format.NodeID{5, 1})
		if !inView(v, format.NodeID{6, 1}) || n.State != tree.StateDeleted || v.Snapshot().ReportOnly() {
			t.Errorf("the next Open shows 6-1, whose segment is cut short, %v, 5-1 in state %v, report-only %v; want the fresh cache taken: 6-1 shown, 5-1 deleted, nothing report-only",
				inView(v, format.NodeID{6, 1}), n.State, v.Snapshot().ReportOnly())
		}
	})

	t.Run("an old generation alone", func(t *testing.T) {
		cv := newCacheVault(t, "close keeps the cache after an old generation fails")
		o, clock := testOptions(t, "close keeps the cache after an old generation fails")
		disk := &diskFull{}
		o.histFault = disk.fault
		cv.plant(t, 3, 0)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		o = forceRebuild(o)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		keyA, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if !ok || keyA.StoreLen == 0 {
			t.Fatalf("setup: the cache loads %v, naming a history file of %d bytes; want the rebuild's", ok, keyA.StoreLen)
		}
		genA := keyA.StoreGen
		v := mustOpen(t, cv.f, cv.u, o)
		old := v.Snapshot()
		node := format.NodeID{1, 1}
		head := oneHead(t, old, node)
		disk.full.Store(true)
		first := format.NodeID{0x40, 0, 0}
		for tag := byte(0x40); tag < 0x40+12; tag++ {
			b := cv.tv.segmentOf(cv.k1, tag, 1, [32]byte{}, manyFolders(tag, 1000)...)
			plantFile(t, cv.f.Root(), "log/"+segName(b), b)
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if !v.rebuildDue() {
			t.Fatal("setup: after the refresh with the disk full, no rebuild is due")
		}
		disk.full.Store(false)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		keyB, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if v.rebuildDue() || len(v.oldHists) == 0 || !ok || keyB.StoreGen == genA {
			t.Fatalf("setup: after the next refresh a rebuild is due %v, %d old generations held, the cache loads %v over generation A %v; want the rebuild made, A held for the old view, and a cache over the new generation",
				v.rebuildDue(), len(v.oldHists), ok, keyB.StoreGen == genA)
		}
		disk.reads.gen.Store(&genA)
		disk.reads.failRead(t, old, node, head)
		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); !ok || k.StoreGen != keyB.StoreGen || !slices.Contains(gens, genName(keyB.StoreGen)) {
			t.Errorf("after Close, the cache loads %v over the new generation %v, the state folder holding %q; want the generation the cache names, %s, kept, only an old one having failed", ok, k.StoreGen == keyB.StoreGen, gens, genName(keyB.StoreGen))
		}
		clock.Advance(time.Minute)
		v = mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		if !inView(v, node) || !inView(v, first) {
			t.Errorf("the next Open shows the first folder %v and the first arrival %v; want both", inView(v, node), inView(v, first))
		}
	})

	t.Run("every write of the cache failing", func(t *testing.T) {
		cv := newCacheVault(t, "close drops the cache over a failed generation")
		o, clock := testOptions(t, "close drops the cache over a failed generation")
		faults := &histFaults{}
		o.histFault = faults.fault
		o, dir := withFaultDir(o)
		v, o, gen1, _ := recovered(t, cv, o, faults)
		dir().failCalls(func(call string) error {
			if call == "SaveCache" {
				return fmt.Errorf("%w: the cache cannot be written", errInjected)
			}
			return nil
		})
		clock.Advance(time.Minute)
		if _, err := v.Refresh(t.Context()); err != nil && !errors.Is(err, errInjected) {
			t.Fatalf("the refresh: %v", err)
		}
		if n, _ := v.Snapshot().Node(format.NodeID{5, 1}); n.State != tree.StateDeleted || v.rebuildDue() {
			t.Fatalf("setup: after the refresh, 5-1 is in state %v, a rebuild due %v; want 5-1 deleted, the rebuild made", n.State, v.rebuildDue())
		}
		if k, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok || k.StoreGen != gen1 {
			t.Fatalf("setup: the cache loads %v over the failed generation %v; want the old cache, its writes failing", ok, k.StoreGen == gen1)
		}
		v.Close()
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); slices.Contains(gens, genName(gen1)) {
			t.Errorf("after Close, the state folder holds the history files %q; want the generation the cache names, %s, removed, a read of it having failed", gens, genName(gen1))
		}
		clock.Advance(time.Minute)
		v = mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		if n, _ := v.Snapshot().Node(format.NodeID{5, 1}); n.State != tree.StateDeleted {
			t.Errorf("the next Open, the failed generation's reads still failing, shows 5-1 in state %v; want it deleted, the Open rebuilding (decision G24)", n.State)
		}
	})
}

// TestFailedSpillHoldsOverlay checks the bound of the tree's overlay while
// spills to the history file fail (the slice 4 plan's 3.3, "Spill" and
// "Errors"; the main Claude session's decision G25 of 2026-12-15, findings
// g4-failed-spill-overlay-unbounded and overlay-unbounded-while-spills-fail
// of the reviews of sub-step 9's round 2). A session opened made to
// rebuild the tree (forceRebuild), whose rebuild then waits under LR-10, a
// merged segment's file removed, every append to the history file failing
// through the seam Options.histFault, as on a full disk, over a store with
// no store.ShardTimer, so that one batch holds each refresh's arrivals:
//   - a refresh merges arrivals of 40 segments of 1,000 folders: the
//     overlay passes tree.OverlayCap, whose spill fails, and grows to the
//     layout's 4 MiB (overlayHold) and one step past it at most; the
//     arrivals merged before that are shown, the rest held, marked stopped,
//     and Status.LastStateWriteFailure gives a failed write;
//   - the next refresh, with 4 more such arrivals, shows none of them, the
//     overlay as it was, every arrival not shown marked stopped;
//   - once the disk has room, the next refresh, the rebuild still waiting,
//     spills the overlay and merges every arrival held.
//
// F-211 (the tree listing each view gives) is the closest rule, a weak
// citation as decision Q7 allows: no rule covers the bound of the overlay
// while this device's history file fails.
//
// Rules: F-211.
// Break it by: let a merge go on past overlayHold while spills fail, as
// before decision G25 (Vault.merge: the first refresh shows every arrival,
// its overlay past the bound).
func TestFailedSpillHoldsOverlay(t *testing.T) {
	const records = 1000
	cv := newCacheVault(t, "failed spill holds overlay")
	o, clock := testOptions(t, "failed spill holds overlay")
	disk := &diskFull{}
	o.histFault = disk.fault
	names := cv.plant(t, 3, 0)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	v := mustOpen(t, newRecordingStore(cv.f), cv.u, forceRebuild(o))
	defer v.Close()
	removeFile(t, cv.f.Root(), "log/"+names[1])
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	if !v.heldMissing() {
		t.Fatal("setup: after the full listing that finds a merged segment's file gone, no rebuild would wait; want LR-10's wait")
	}
	disk.full.Store(true)
	tag := byte(0x20)
	var planted []byte
	arrive := func(n int) {
		for range n {
			b := cv.tv.segmentOf(cv.k1, tag, 1, [32]byte{}, manyFolders(tag, records)...)
			plantFile(t, cv.f.Root(), "log/"+segName(b), b)
			planted = append(planted, tag)
			tag++
		}
	}
	shown := func() int {
		n, last := 0, records-1
		for _, tg := range planted {
			if _, ok := v.Snapshot().Node(format.NodeID{tg, byte(last >> 8), byte(last)}); ok {
				n++
			}
		}
		return n
	}
	arrive(40)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	n1, ov1 := shown(), v.Snapshot().OverlayBytes()
	t.Logf("the first refresh: %d of %d arrivals shown, the overlay %d bytes, %d segments stopped", n1, len(planted), ov1, len(v.stopped))
	// One step of 1,000 folders adds about 116 KiB to the overlay
	// [judgement: TestFailedSpillGoesOn's 11 such segments made 1,187,620
	// bytes].
	if n1 == 0 || n1 == len(planted) || ov1 < overlayHold || ov1 >= overlayHold+256<<10 || len(v.stopped) != len(planted)-n1 {
		t.Errorf("the first refresh shows %d of the %d arrivals, its overlay %d bytes, %d segments stopped; want some held, the overlay from %d bytes to one step past, and those held stopped",
			n1, len(planted), ov1, len(v.stopped), overlayHold)
	}
	if f := v.Status().LastStateWriteFailure; f == nil || f.Class != StateWriteFailed {
		t.Errorf("Status.LastStateWriteFailure is %+v, want a failed write", f)
	}
	arrive(4)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if n, ov := shown(), v.Snapshot().OverlayBytes(); n != n1 || ov != ov1 || len(v.stopped) != len(planted)-n1 {
		t.Errorf("the next refresh, with 4 more arrivals, shows %d of the %d, its overlay %d bytes, %d segments stopped; want %d, %d bytes and %d",
			n, len(planted), ov, len(v.stopped), n1, ov1, len(planted)-n1)
	}
	disk.full.Store(false)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if n, ov := shown(), v.Snapshot().OverlayBytes(); n != len(planted) || ov >= tree.OverlayCap || len(v.stopped) != 0 || v.Snapshot().Rebuilding() {
		t.Errorf("once the disk has room, the refresh shows %d of the %d arrivals, its overlay %d bytes, %d segments stopped, the view the placeholder %v; want all, below tree.OverlayCap, none, and no rebuild while LR-10's wait holds",
			n, len(planted), ov, len(v.stopped), v.Snapshot().Rebuilding())
	}
}
