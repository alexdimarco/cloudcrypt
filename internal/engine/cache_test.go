// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the tree's cache (the slice 4 plan's 3.4, 3.5 and 6.7,
// built in its sub-step 9; layout section 7): its write policy, a write
// that fails, and Open with the cache.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// cacheVault is the vault of a test of this file: a vault folder whose
// keys/ holds the key file of K1, to which plant adds segments of K1, each
// of its own device tag and one folder of its own, or of n folders when n
// is given.
type cacheVault struct {
	*listingVault
	f   *store.Folder
	tag byte
}

func newCacheVault(t *testing.T, name string) *cacheVault {
	lv := newListingVault(t, name)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	return &cacheVault{listingVault: lv, f: f}
}

// plant adds count segments to log/ and returns their file names, relative
// to log/: each puts one folder, or n folders of its own when n is above 0.
func (cv *cacheVault) plant(t *testing.T, count, n int) []string {
	t.Helper()
	var names []string
	for range count {
		cv.tag++
		recs := []format.Record{folderPut(cv.tag, 1, 1)}
		if n > 0 {
			recs = manyFolders(cv.tag, n)
		}
		b := cv.tv.segmentOf(cv.k1, cv.tag, 1, [32]byte{}, recs...)
		plantFile(t, cv.f.Root(), "log/"+segName(b), b)
		names = append(names, segName(b))
	}
	return names
}

// cacheKeyOf returns the key of the tree's cache in this device's state of
// vault under root, read without writing, and whether a cache loads.
func cacheKeyOf(t *testing.T, root string, vault [16]byte) (tree.CacheKey, bool) {
	t.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var key tree.CacheKey
	err = d.LoadCache(func(r io.Reader) error {
		var derr error
		_, key, derr = tree.Decode(r, cacheMaxTest, noBlocks{})
		return derr
	})
	return key, err == nil
}

// cacheMaxTest is the most of the cache that cacheKeyOf decodes.
const cacheMaxTest = 1 << 30

// noBlocks is a tree.Store that holds no block, over which cacheKeyOf
// decodes a cache, since tree.Decode reads none.
type noBlocks struct{}

func (noBlocks) Read(tree.Ref) ([]byte, error)                   { return nil, errInjected }
func (noBlocks) Append([][]byte) ([]tree.Ref, error)             { return nil, errInjected }
func (noBlocks) Scan(func(r tree.Ref, block []byte) error) error { return nil }

// forcedRebuilds numbers the Unicode strings that forceRebuild gives.
var forcedRebuilds atomic.Int64

// forceRebuild returns o with Options.unicode set to a string that no Open
// was given before, so that an Open with the Options it returns finds the
// cache, if any, written under other Unicode tables and rebuilds the tree,
// as every Open did before sub-step 9 built the cache (the slice 4 plan's
// 3.4, "At Open"). It serves the tests whose subject is what a rebuild
// reads, or whose checks rest on it, each assertion unchanged (the main
// Claude session's decision C7 of 2026-12-14). The cache that session
// writes is then under that string, so a later Open with the same Options
// takes the cache.
func forceRebuild(o Options) Options {
	o.unicode = fmt.Sprintf("the tables of forced rebuild %d", forcedRebuilds.Add(1))
	return o
}

// countDirCalls returns how many of calls, a faultDir's, are call.
func countDirCalls(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// TestCacheWritePolicy checks the write policy of the tree's cache (the
// slice 4 plan's 3.4, "The write policy"; layout L-11 and LR-10; M2R-39),
// lowered through Options.cachePol to 3 segments after a refresh and 2 at
// Close, the hour kept, each write counted as a SaveCache call of the
// plan's wrapper of the state folder (faultDir):
//   - an Open writes no cache, and the first refresh after an Open that
//     rebuilt the tree writes it, with nothing merged since (LR-10);
//   - a refresh after 2 segments merged writes none; after 3 within the
//     hour of the last write none; the first refresh past that hour writes
//     it;
//   - a refresh whose merges spill the tree's overlay to the history file
//     writes it, past the hour, with 2 segments merged;
//   - a refresh that records a key file whose cutoff block retires a key
//     writes it at once, with nothing merged and within the hour, since an
//     input of the cache key changed (LR-10);
//   - Close after 1 segment merged writes none; Close after 2, or after a
//     spill, writes it, also within the hour;
//   - a reopen that takes the cache (the plan's 3.4, "At Open"), with
//     nothing merged, writes none at a refresh nor at Close.
//
// F-211 is the closest rule, a weak citation as decision Q7 allows: the
// policy decides when the tree is saved for the next Open, which F-211's
// tree listing checks elsewhere (TestOpenLoadsCacheAndCatchesUp); no rule
// covers this device's cache.
//
// Rules: F-211.
// Break it by: write the cache after every refresh.
func TestCacheWritePolicy(t *testing.T) {
	cv := newCacheVault(t, "cache policy")
	o, clock := testOptions(t, "cache policy")
	o.cachePol = &cachePolicy{afterRefresh: 3, atClose: 2, within: time.Hour}
	o, dir := withFaultDir(o)
	writes := func() int { return countDirCalls(dir().Calls(), "SaveCache") }
	refresh := func(v *Vault, what string, want int) {
		t.Helper()
		mustRefresh(t, v)
		if got := writes(); got != want {
			t.Errorf("%s: the session wrote the cache %d times, want %d", what, got, want)
		}
	}

	cv.plant(t, 1, 0)
	v := mustOpen(t, cv.f, cv.u, o)
	if got := writes(); got != 0 {
		t.Errorf("Open wrote the cache %d times, want none", got)
	}
	refresh(v, "the first refresh after the Open that rebuilt the tree", 1)
	cv.plant(t, 2, 0)
	refresh(v, "2 segments merged", 1)
	cv.plant(t, 1, 0)
	refresh(v, "3 segments merged, within the hour", 1)
	clock.Advance(time.Hour)
	refresh(v, "3 segments merged, past the hour", 2)

	// Two segments of 4,500 folders each bring the overlay past
	// tree.OverlayCap, about 119 bytes a record (TestRefreshSpillsAtOverlayCap),
	// so the second step spills: the first history file of the session.
	clock.Advance(time.Hour)
	cv.plant(t, 2, 4500)
	refresh(v, "2 segments merged with a spill, past the hour", 3)
	if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 1 {
		t.Fatalf("after the refresh, the state folder holds the history files %q; want the one generation the spill made", gens)
	}

	// A password change of K1 whose cutoff block, sealed under K1, retires
	// an older key K0 (F-066, F-068).
	k0 := cv.tv.newKey(0)
	putKeyFile(t, cv.f, 1, cv.tv.keyFile(cv.k1, 1, "a password", withHistory(k0), withCutoff(cv.k1, k0)))
	refresh(v, "a key retired, nothing merged, within the hour", 4)
	if a := loadAnchors(t, o.StateRoot, cv.tv.ID); !slices.Contains(a.Retired, k0.ID) {
		t.Fatalf("anchors records the retired keys %x; want K0's among them", a.Retired)
	}

	cv.plant(t, 1, 0)
	refresh(v, "1 segment merged", 4)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if got := writes(); got != 4 {
		t.Errorf("Close after 1 segment merged: the session wrote the cache %d times, want 4", got)
	}

	// Close after its count, and after a spill, each in a session of its
	// own whose Open rebuilds the tree, the cache being written under other
	// Unicode tables (Options.unicode), so that its first refresh writes the
	// cache and the rest is counted from there.
	for _, c := range []struct {
		name  string
		count int
		n     int
	}{{"Close after 2 segments merged", 2, 0}, {"Close after a spill", 2, 4500}} {
		oc := o
		oc.unicode = "cache policy: " + c.name
		v := mustOpen(t, cv.f, cv.u, oc)
		refresh(v, c.name+": the first refresh after the Open that rebuilt the tree", 1)
		cv.plant(t, c.count, c.n)
		refresh(v, c.name+": the refresh within the hour", 1)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		if got := writes(); got != 2 {
			t.Errorf("%s: the session wrote the cache %d times, want 2", c.name, got)
		}
		o = oc
	}

	// A reopen that takes the cache the last Close wrote, with nothing
	// merged, writes none.
	v = mustOpen(t, cv.f, cv.u, o)
	refresh(v, "a reopen with the cache, nothing merged", 0)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if got := writes(); got != 0 {
		t.Errorf("a reopen with the cache, nothing merged: Close wrote the cache %d times, want none", got)
	}
}

// TestFailedCacheWriteBacksOff checks what a failed write of the tree's
// cache does (the slice 4 plan's 3.4; the main Claude session's decisions
// C2 and C8 of 2026-12-14, findings failed-cache-write-retried-every-refresh
// of the check of the design of sub-steps 9 and 10, and the open items on
// reporting a failed cache write and on Close): the write fails through the
// plan's wrapper of the state folder (faultDir), as on a full disk.
//   - The refresh that tries it gives no error, and publishes the segment
//     it merged; Status.LastStateWriteFailure gives the time of the try and
//     the class StateWriteFailed.
//   - The write stays due but backs off: no refresh tries again before an
//     hour has passed since the failed try, a minute and 59 minutes later
//     included; the first refresh at the hour tries again, and its failure
//     is recorded at its time.
//   - Close tries again within the hour, and gives the failure, joined into
//     its error (decision C8), and Status still gives it. No cache file is
//     left.
//   - In a session whose write succeeds once it failed, the next write
//     follows the policy again: no try within the hour of the success.
//
// F-211 is the closest rule, a weak citation as decision Q7 allows: the
// next Open starts from the older cache, or rebuilds the tree a fresh
// device would merge; no rule covers this device's cache.
//
// Rules: F-211.
// Break it by: try the cache write again at every refresh after a failed
// one; or give no error from Close when its write of the cache fails.
func TestFailedCacheWriteBacksOff(t *testing.T) {
	cv := newCacheVault(t, "cache write fails")
	o, clock := testOptions(t, "cache write fails")
	o, dir := withFaultDir(o)
	writes := func() int { return countDirCalls(dir().Calls(), "SaveCache") }
	failing := func(on bool) {
		dir().failCalls(func(call string) error {
			if on && call == "SaveCache" {
				return errInjected
			}
			return nil
		})
	}
	wantFailure := func(v *Vault, what string, at time.Time) {
		t.Helper()
		f := v.Status().LastStateWriteFailure
		if f == nil || !f.Time.Equal(at) || f.Class != StateWriteFailed {
			t.Errorf("%s: Status.LastStateWriteFailure is %+v, want %v and StateWriteFailed", what, f, at)
		}
	}

	cv.plant(t, 1, 0)
	v := mustOpen(t, cv.f, cv.u, o)
	failing(true)
	cv.plant(t, 1, 0)
	changed, err := v.Refresh(t.Context())
	if err != nil || !changed {
		t.Fatalf("the refresh whose write of the cache fails gives %v, changed %v; want no error, and its merge published", err, changed)
	}
	if got := writes(); got != 1 {
		t.Fatalf("the refresh tried to write the cache %d times, want 1", got)
	}
	if n := len(v.Snapshot().List(format.NodeID{})); n != 2 {
		t.Errorf("after the refresh, the view shows %d folders, want the 2 merged", n)
	}
	failedAt := clock.Now()
	wantFailure(v, "after the failed write", failedAt)

	for _, step := range []struct {
		after time.Duration
		want  int
	}{{time.Minute, 1}, {58 * time.Minute, 1}, {time.Minute, 2}} {
		clock.Advance(step.after)
		if _, err := v.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh %v after the failed write: %v", clock.Now().Sub(failedAt), err)
		}
		if got := writes(); got != step.want {
			t.Errorf("%v after the failed write: the session tried to write the cache %d times, want %d", clock.Now().Sub(failedAt), got, step.want)
		}
	}
	wantFailure(v, "after the second failed try", clock.Now())

	clock.Advance(time.Minute)
	closeAt := clock.Now()
	if err := v.Close(); !errors.Is(err, errInjected) {
		t.Errorf("Close, whose write of the cache fails, gives %v; want the injected failure", err)
	}
	if got := writes(); got != 3 {
		t.Errorf("Close tried to write the cache %d times in all, want 3: once more, within the hour", got)
	}
	wantFailure(v, "after Close", closeAt)
	if _, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); ok {
		t.Error("a cache file loads, though every write of it failed")
	}

	// A session whose write fails once and then succeeds keeps to the
	// policy from the success.
	v = mustOpen(t, cv.f, cv.u, o)
	failing(true)
	mustRefresh(t, v)
	failing(false)
	clock.Advance(time.Hour)
	mustRefresh(t, v)
	if got := writes(); got != 2 {
		t.Fatalf("the session tried to write the cache %d times, want 2: the failed try and the one an hour later", got)
	}
	cv.plant(t, 1, 0)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if got := writes(); got != 2 {
		t.Errorf("a minute after the write that succeeded, with 1 segment merged: the session tried to write the cache %d times, want 2", got)
	}
	if err := v.Close(); err != nil {
		t.Errorf("Close with no write due gives %v", err)
	}
}

// TestOpenLoadsCacheAndCatchesUp checks that Open takes the tree from the
// cache and merges only the segments the cache lacks (the slice 4 plan's
// 3.1 step 7 and 3.4, "At Open"; layout section 7, "After a crash"; the M2
// design's 6.2). A first session merges 6 segments, and its Close writes
// the cache, its Open having rebuilt the tree (LR-10): the cache's key
// lists the 6. A second session, whose Open takes the cache, merges 2
// segments more and writes no cache, the policy's count not reached. A
// third Open, through a store that records its calls, then reads exactly
// those 2 segments of log/, each once, before its listing lists log/ (the
// catch-up), and its tree listing is a fresh device's (F-211). An Open
// whose cache was written under other Unicode tables (Options.unicode)
// rebuilds the tree, reading all 8.
//
// Rules: F-211.
// Break it by: ignore the cache at Open.
func TestOpenLoadsCacheAndCatchesUp(t *testing.T) {
	cv := newCacheVault(t, "cache at Open")
	o, _ := testOptions(t, "cache at Open")
	for range 6 {
		cv.tag++
		b := cv.tv.segmentOf(cv.k1, cv.tag, 1, [32]byte{}, folderPut(cv.tag, 1, 1), folderPut(cv.tag, 2, 1))
		plantFile(t, cv.f.Root(), "log/"+segName(b), b)
	}
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || len(key.Segments) != 6 {
		t.Fatalf("after the first session, a cache loads: %v, its key listing %d segments; want the 6 merged", ok, len(key.Segments))
	}

	v := mustOpen(t, cv.f, cv.u, o)
	late := cv.plant(t, 2, 0)
	mustRefresh(t, v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID); !ok || len(key.Segments) != 6 {
		t.Fatalf("after the second session, a cache loads: %v, its key listing %d segments; want the first session's 6", ok, len(key.Segments))
	}

	rs := newRecordingStore(cv.f)
	v = mustOpen(t, rs, cv.u, o)
	got := listing(t, v)
	v.Close()
	calls := rs.Calls()
	firstList := slices.IndexFunc(calls, func(c storeCall) bool { return c.Method == "List" && c.Kind == store.KindSegment })
	for _, name := range late {
		if n := gets(calls, store.KindSegment, name); n != 1 {
			t.Errorf("the Open with the cache read log/%s %d times, want once", name, n)
		}
		if i := slices.IndexFunc(calls, func(c storeCall) bool { return c.Method == "Get" && c.Name == name }); i < 0 || firstList < 0 || i > firstList {
			t.Errorf("the Open with the cache read log/%s at call %d, its listing listing log/ at call %d; want the catch-up to read it first", name, i, firstList)
		}
	}
	if n := rs.Count("Get", store.KindSegment); n != len(late) {
		t.Errorf("the Open with the cache read %d segments of log/; want the %d merged since the cache was written", n, len(late))
	}
	fo, _ := testOptions(t, "cache at Open fresh")
	fresh := mustOpen(t, cv.f, cv.u, fo)
	want := listing(t, fresh)
	fresh.Close()
	if got != want {
		t.Errorf("the Open with the cache gives the tree listing\n%s\nwant a fresh device's\n%s", got, want)
	}

	rs = newRecordingStore(cv.f)
	ou := o
	ou.unicode = "other Unicode tables"
	v = mustOpen(t, rs, cv.u, ou)
	got = listing(t, v)
	v.Close()
	if n := rs.Count("Get", store.KindSegment); n != 8 {
		t.Errorf("the Open whose cache was written under other Unicode tables read %d segments of log/; want all 8, to rebuild the tree", n)
	}
	if got != want {
		t.Error("the Open that rebuilt the tree gives another tree listing than a fresh device's")
	}
}

// waitsClock is a fakeClock whose timers fire at once, each wait asked of it
// recorded, so a test sees how long the engine would wait without moving
// the clock.
type waitsClock struct {
	*fakeClock
	mu    sync.Mutex
	waits []time.Duration
}

func (c *waitsClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	return c.fakeClock.After(0)
}

// asked returns the waits asked so far.
func (c *waitsClock) asked() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.waits)
}

// holdHistory, on Windows only (cache_windows_test.go), opens the file at
// path with a handle that shares reading but not writing or deleting, as
// another process may hold the history file, and returns the function that
// closes it; nil on other systems, where no such handle exists.
var holdHistory func(t *testing.T, path string) (release func())

// TestStoreCutBackAtOpen checks that Open cuts the history file back to the
// length the cache names, and what it does when it cannot open it (the
// slice 4 plan's 3.4, "At Open"; layout L-6, section 4, "Windows", and
// section 7, "After a crash"):
//   - a first session of 10 segments of 1,000 folders spills the tree to
//     the history file, and its Close writes the cache; a second session
//     whose Open takes the cache spills 10 segments more to the same file,
//     and its Close's write of the cache fails through the plan's wrapper of
//     the state folder (faultDir), as a crash before it leaves it, Close
//     giving the failure (the main Claude session's decision C8); the
//     history file is then longer than the cache names. With the second
//     session's segments gone from the folder, so that nothing is merged,
//     the third Open leaves the file exactly the length the cache names,
//     and its tree listing is a fresh device's (F-211);
//   - an Open whose opening of the history file fails 3 times, through the
//     wrapper, tries again after 25, 50 and 100 ms, through Options.Clock,
//     then takes the cache: no new generation of the history file;
//   - an Open whose opening of it fails every time tries 10 times in all,
//     waiting 25 ms doubling to 400 ms, the numbers of
//     platform.RenameWithRetry, then rebuilds the tree into a new
//     generation and removes the old one, with a fresh device's tree
//     listing;
//   - on Windows, an Open while another handle holds the history file
//     without sharing its writing tries 10 times and rebuilds into a new
//     generation, and the old generation, which it cannot remove while that
//     handle is open, is counted in Status.StaleStoreFiles [judgement: run
//     only on Windows, in CI].
//
// Rules: F-211.
// Break it by: open the history file without cutting it back to the
// length the cache names (in state.Dir.OpenLog, since the engine passes
// only that length).
func TestStoreCutBackAtOpen(t *testing.T) {
	cv := newCacheVault(t, "history cut")
	o, _ := testOptions(t, "history cut")
	cv.plant(t, 10, 1000)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || key.StoreLen == 0 {
		t.Fatalf("after the first session, a cache loads: %v, naming a history file of %d bytes; want one the spill wrote", ok, key.StoreLen)
	}
	histPath := filepath.Join(o.StateRoot, "vaults", hex.EncodeToString(cv.tv.ID[:]), fmt.Sprintf("%s-%x", historyFile, key.StoreGen))
	size := func() int64 {
		t.Helper()
		fi, err := os.Stat(histPath)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}

	second := cv.plant(t, 10, 1000)
	o2, dir := withFaultDir(o)
	v := mustOpen(t, cv.f, cv.u, o2)
	dir().failCalls(func(call string) error {
		if call == "SaveCache" {
			return errInjected
		}
		return nil
	})
	if err := v.Close(); !errors.Is(err, errInjected) {
		t.Fatalf("the second session's Close, whose write of the cache fails, gives %v; want the injected failure", err)
	}
	if n := size(); n <= key.StoreLen {
		t.Fatalf("after the second session the history file holds %d bytes; want more than the %d the cache names", n, key.StoreLen)
	}
	for _, name := range second {
		if err := os.Remove(filepath.Join(cv.f.Root(), "log", filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	v = mustOpen(t, cv.f, cv.u, o)
	got := listing(t, v)
	if n := size(); n != key.StoreLen {
		t.Errorf("after the third Open the history file holds %d bytes; want it cut back to the %d the cache names", n, key.StoreLen)
	}
	v.Close()
	fo, _ := testOptions(t, "history cut fresh")
	fresh := mustOpen(t, cv.f, cv.u, fo)
	want := listing(t, fresh)
	fresh.Close()
	if got != want {
		t.Error("after the cut, Open gives another tree listing than a fresh device's")
	}

	gens := historyGens(t, o.StateRoot, cv.tv.ID)
	for _, c := range []struct {
		name  string
		fails int
		waits []time.Duration
	}{
		{"fails 3 times", 3, []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}},
		{"fails every time", 1 << 30, []time.Duration{
			25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond,
			400 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond,
		}},
	} {
		oc := o
		clock := &waitsClock{fakeClock: newFakeClock()}
		oc.Clock = clock
		tries := 0
		oc.openDir = func(root string, vault [16]byte) (stateDir, error) {
			d, err := state.Open(root, vault)
			if err != nil {
				return nil, err
			}
			fd := newFaultDir(d)
			fd.failCalls(func(call string) error {
				if call != "OpenLog" {
					return nil
				}
				if tries++; tries <= c.fails {
					return fmt.Errorf("%w: the history file is held by another process", errInjected)
				}
				return nil
			})
			return fd, nil
		}
		v := mustOpen(t, cv.f, cv.u, oc)
		got := listing(t, v)
		v.Close()
		if w := clock.asked(); !slices.Equal(w, c.waits) {
			t.Errorf("%s: Open waited %v between its tries; want %v", c.name, w, c.waits)
		}
		now := historyGens(t, o.StateRoot, cv.tv.ID)
		switch {
		case c.fails < historyTries:
			if tries != c.fails+1 || !slices.Equal(now, gens) {
				t.Errorf("%s: Open tried %d times and left the history files %q; want %d tries and the cache's %q", c.name, tries, now, c.fails+1, gens)
			}
		default:
			if tries != historyTries || len(now) != 1 || slices.Equal(now, gens) {
				t.Errorf("%s: Open tried %d times and left the history files %q; want %d tries and a new generation alone, not %q", c.name, tries, now, historyTries, gens)
			}
			gens = now
		}
		if got != want {
			t.Errorf("%s: Open gives another tree listing than a fresh device's", c.name)
		}
	}

	if holdHistory == nil {
		return
	}
	// The Close of the session before wrote the cache, its Open having
	// rebuilt the tree: the cache names the generation that Open made.
	key, ok = cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || len(gens) != 1 {
		t.Fatalf("before the Windows case, a cache loads: %v, beside the history files %q; want one", ok, gens)
	}
	held := filepath.Join(o.StateRoot, "vaults", hex.EncodeToString(cv.tv.ID[:]), gens[0])
	release := holdHistory(t, held)
	ow := o
	clock := &waitsClock{fakeClock: newFakeClock()}
	ow.Clock = clock
	v = mustOpen(t, cv.f, cv.u, ow)
	st := v.Status()
	got = listing(t, v)
	v.Close()
	release()
	now := historyGens(t, o.StateRoot, cv.tv.ID)
	if n := len(clock.asked()); n != historyTries-1 || len(now) != 2 || !slices.Contains(now, gens[0]) {
		t.Errorf("with the history file held: Open waited %d times and left the history files %q; want %d waits, the held generation and a new one", n, now, historyTries-1)
	}
	if st.StaleStoreFiles != 1 {
		t.Errorf("with the history file held: Status counts %d stale store files, want 1", st.StaleStoreFiles)
	}
	if got != want {
		t.Error("with the history file held: Open gives another tree listing than a fresh device's")
	}
}

// TestCloseBetweenStepsKeepsEveryVersion checks that Close between two
// published steps of a merge, with the cache written at Close (a lowered
// count of 1, Options.cachePol), loses no version (the slice 4 plan's 3.3
// and 3.4, "The write policy"; layout LR-2): the cache's key lists only the
// segments its tree holds in full, so the next Open merges the rest of the
// seen set. An arrival of 6 segments of 10 records each, through a store
// that cannot name its shard folders (no store.ShardTimer), which a refresh
// lists in one batch, is saved in the seen set and merged in steps of one
// segment each (stepRecords); at the first step's view Close begins, the
// view's seam waiting until the session has ended, so the merge stops
// before its second step. Close then writes the cache, whose key lists
// fewer segments than the 6 the seen set holds; the reopen takes the cache
// and shows every version, its tree listing a fresh device's (F-211, F-116).
// It comes after the cache, since with no cache every Open rebuilds from
// every seen segment and the test could not fail.
//
// Rules: F-116, F-211.
// Break it by: list every seen segment in the cache key, not only those
// held in full.
func TestCloseBetweenStepsKeepsEveryVersion(t *testing.T) {
	cv := newCacheVault(t, "close between steps")
	o, _ := testOptions(t, "close between steps")
	o.cachePol = &cachePolicy{afterRefresh: 2000, atClose: 1, within: time.Hour}
	var (
		v      *Vault
		armed  bool
		closed = make(chan error, 1)
	)
	o.published = func(*Snapshot) {
		if !armed {
			return
		}
		armed = false
		go func() { closed <- v.Close() }()
		<-v.life.Done()
	}
	rs := newRecordingStore(cv.f)
	v = mustOpen(t, rs, cv.u, o)
	var ids []wire.ObjectID
	for range 6 {
		cv.tag++
		recs := make([]format.Record, 0, 10)
		for n := range byte(10) {
			recs = append(recs, folderPut(cv.tag, n+1, 1))
		}
		b := cv.tv.segmentOf(cv.k1, cv.tag, 1, [32]byte{}, recs...)
		plantFile(t, cv.f.Root(), "log/"+segName(b), b)
		ids = append(ids, wire.ObjectIDOf(b))
	}
	armed = true
	if _, err := v.Refresh(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("the refresh that Close ended between two steps gives %v, want context.Canceled", err)
	}
	if err := <-closed; err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, id := range ids {
		if !seenHolds(t, o.StateRoot, cv.tv.ID, id) {
			t.Fatalf("the seen set does not hold the arrival's segment %x; want all 6 saved before the first step", id)
		}
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || len(key.Segments) == 0 || len(key.Segments) >= len(ids) {
		t.Fatalf("Close between two steps wrote a cache: %v, its key listing %d segments; want fewer than the %d saved, and some", ok, len(key.Segments), len(ids))
	}

	o.published = nil
	re := mustOpen(t, cv.f, cv.u, o)
	got := listing(t, re)
	re.Close()
	fo, _ := testOptions(t, "close between steps fresh")
	fresh := mustOpen(t, cv.f, cv.u, fo)
	want := listing(t, fresh)
	fresh.Close()
	if got != want {
		t.Errorf("the reopen gives the tree listing\n%s\nwant a fresh device's\n%s", got, want)
	}
}

// TestCacheKeepsMergedSegments checks what an Open that takes the tree from
// the cache shows of merged segments that a rebuild could not read (the
// slice 4 plan's 3.4, "At Open"; the main Claude session's decision C7 of
// 2026-12-14, finding forced-rebuilds-hide-cached-behaviour of the check of
// the design of sub-steps 9 and 10, the owner told). The cache's tree holds
// every segment its key lists, each authenticated when it merged, and an
// Open that takes it reads none of them again, so it keeps their versions
// where a rebuild drops them until they are delivered again (layout LR-10):
// question Q26's residual narrows to Opens without a usable cache and to
// rebuilds in a session. No key is trusted that was not, and the sentinel
// judges their files as it judges any merged segment's:
//   - a merged segment cut short at its correct name while the device is
//     off: the Open shows its folder, reads its file once, in its listing,
//     which finds it not delivered (F-018) and counts it from then, and the
//     view turns report-only 24 hours after that listing, the segment
//     listed, not a minute before (F-188's grace, which the sentinel keeps
//     for a seen segment);
//   - a segment merged under a key K2 in a session that held K2, then an
//     Open with K1's saved key alone: the Open shows the segment's folder,
//     which the cache holds, reads its file not at all, its file being at
//     its correct name at its recorded size, and the view is not
//     report-only (F-023: a key not held means "not here yet"; a Read of its
//     content waits for the key, which the plan's sub-step 10 builds);
//   - three merged segments whose shard folder cannot be listed, their
//     files not read, as online-only placeholders give: the Open shows their
//     three folders, and the view turns report-only 24 hours after that
//     Open's listing, listing the three, not a minute before.
//
// Rules: F-018, F-188, F-023.
// Break it by: ignore the cache at Open (each case's Open rebuilds the tree
// and its view lacks the segments).
func TestCacheKeepsMergedSegments(t *testing.T) {
	t.Run("cut short at its name", func(t *testing.T) {
		cv := newCacheVault(t, "cache keeps cut short")
		o, clock := testOptions(t, "cache keeps cut short")
		names := cv.plant(t, 1, 0)
		b := readFile(t, cv.f.Root(), "log/"+names[0])
		s := newRecordingFolder(cv.f)
		if err := mustOpen(t, s, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		plantFile(t, cv.f.Root(), "log/"+names[0], b[:len(b)-1])
		before := gets(s.Calls(), store.KindSegment, names[0])
		open := clock.Now()
		v := mustOpen(t, s, cv.u, o)
		defer v.Close()
		if n := gets(s.Calls(), store.KindSegment, names[0]) - before; n != 1 {
			t.Errorf("the Open with the cache read the merged segment cut short %d times, want 1: by its listing, which finds it not delivered", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{cv.tag, 1}); !ok {
			t.Error("the Open with the cache does not show the folder of the merged segment cut short, which the cache's tree holds")
		}
		wantWait(t, "at the Open with the cache", v.Status().Waiting.NotDelivered, 1, 0, open)
		wantReportOnly(t, v, "at the Open with the cache", false, 0)
		clock.Set(open.Add(o.Limits.Grace - time.Minute))
		mustRefresh(t, v)
		wantReportOnly(t, v, "a minute before 24 hours", false, 0)
		clock.Set(open.Add(o.Limits.Grace))
		mustRefresh(t, v)
		wantReportOnly(t, v, "at 24 hours", true, 1)
		wantWait(t, "at 24 hours", v.Status().Waiting.NotDelivered, 1, 1, open)
	})

	t.Run("under a key the session does not hold", func(t *testing.T) {
		lv := newListingVault(t, "cache keeps key not held")
		k2 := lv.tv.newKey(0)
		o, _ := testOptions(t, "cache keeps key not held")
		f := newVaultFolder(t)
		below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
		putKeyFile(t, f, 0, lv.tv.keyFileAt(lowFloor, 1, lv.k1, 0, "a weak password", below))
		putKeyFile(t, f, 1, lv.tv.keyFile(k2, 1, "the second password"))
		b := lv.tv.segmentOf(k2, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(b), b)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, Unlocker{RecoveryKey: lv.tv.recoveryKey(), VaultID: lv.tv.ID}, o)
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Fatal("the segment under K2 did not merge in the session that holds K2's key")
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		before := gets(s.Calls(), store.KindSegment, segName(b))
		v = mustOpen(t, s, Unlocker{VaultKey: &lv.k1.Key, KeyID: lv.k1.ID, VaultID: lv.tv.ID}, o)
		defer v.Close()
		if n := gets(s.Calls(), store.KindSegment, segName(b)) - before; n != 0 {
			t.Errorf("the Open with the cache, holding K1's key alone, read the segment under K2 %d times, want 0", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Error("the Open with the cache, holding K1's key alone, does not show the folder of the segment merged under K2, which the cache's tree holds")
		}
		wantReportOnly(t, v, "at the Open with the cache", false, 0)
	})

	t.Run("a shard folder that cannot be listed", func(t *testing.T) {
		x := newSentFix(t, "cache keeps unlistable", nil)
		if err := x.v.Close(); err != nil {
			t.Fatal(err)
		}
		x.set(x.closed, x.shard, true)
		x.offlineIn(x.shard, true)
		t0 := x.clock.Now()
		x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
		if n := x.shows(); n != 3 {
			t.Errorf("the Open with the cache, the shard folder not listable, shows %d of the 3 folders, want 3, which the cache's tree holds", n)
		}
		x.outcome("three merged segments whose shard folder cannot be listed, at an Open with the cache", t0, false, 3)
	})
}

// TestNewerCacheStopsWrites checks the tree's cache and the history file of
// a newer schema (the slice 4 plan's 2.5 and 3.4, "At Open"; design 6.1,
// "Versions"): each sets StopStateNewer and makes the view report-only, and
// is left as it is. F-211 is cited weakly, as by the plan's other tests of
// the cache: no rule covers local state's own files (the plan's decision
// Q15).
//   - At Open, a cache of a newer schema: the tree is rebuilt, the view
//     showing every folder, and the session writes no cache, at a refresh
//     or at Close.
//   - At Open, the generation of the history file that the cache names, of
//     a newer schema: the tree is rebuilt into a new generation.
//   - During a session, a cache that another process wrote, of a newer
//     schema, which the next write the policy makes finds: the refresh
//     gives no error, the view turns report-only, and no later write is
//     tried (the main Claude session's decision G9 of 2026-12-15, finding
//     cache-newer-mid-session-no-stop of the review of the plan's sub-step
//     9).
//
// Rules: F-211.
// Break it by: in writeCache, leave StopStateNewer unset for a cache of a
// newer schema (the third case fails); or in loadCache (the first case
// fails); or in openHistory (the second case fails).
func TestNewerCacheStopsWrites(t *testing.T) {
	stateOf := func(o Options, cv *cacheVault) string {
		return filepath.Join(o.StateRoot, "vaults", hex.EncodeToString(cv.tv.ID[:]))
	}
	// newerHeader returns b, a history file, with the schema of its header
	// raised; a log has no SHA-256 to fix (state's log.go).
	newerHeader := func(b []byte) []byte { return patchU16(b, 4, binary.BigEndian.Uint16(b[4:])+1) }
	// stopped checks that the session stops with StopStateNewer and that its
	// view is report-only and shows the planted folders.
	stopped := func(t *testing.T, when string, v *Vault, tags ...byte) {
		t.Helper()
		if !hasStop(v.Status(), StopStateNewer) || !v.Snapshot().ReportOnly() {
			t.Errorf("%s: Status.Stops is %+v, the view report-only %v; want StopStateNewer and report-only", when, v.Status().Stops, v.Snapshot().ReportOnly())
		}
		for _, tag := range tags {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
				t.Errorf("%s: the view does not show folder %d", when, tag)
			}
		}
	}

	t.Run("at Open, a cache of a newer schema", func(t *testing.T) {
		cv := newCacheVault(t, "newer cache at Open")
		o, clock := testOptions(t, "newer cache at Open")
		o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 1}
		o, dir := withFaultDir(o)
		cv.plant(t, 2, 0)
		if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
			t.Fatal(err)
		}
		newer := newerSchema(readFile(t, stateOf(o, cv), cacheFile))
		plantFile(t, stateOf(o, cv), cacheFile, newer)
		v := mustOpen(t, cv.f, cv.u, o)
		stopped(t, "after the Open", v, 1, 2)
		cv.plant(t, 1, 0)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		if n := countDirCalls(dir().Calls(), "SaveCache"); n != 0 || !bytes.Equal(readFile(t, stateOf(o, cv), cacheFile), newer) {
			t.Errorf("the session tried to write the cache %d times, the file left as it was: %v; want none, and left", n, bytes.Equal(readFile(t, stateOf(o, cv), cacheFile), newer))
		}
	})

	t.Run("at Open, a history file of a newer schema", func(t *testing.T) {
		cv := newCacheVault(t, "newer history at Open")
		o, _ := testOptions(t, "newer history at Open")
		cv.plant(t, 2, 0)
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
		name := fmt.Sprintf("%s-%x", historyFile, key.StoreGen)
		newer := newerHeader(readFile(t, stateOf(o, cv), name))
		plantFile(t, stateOf(o, cv), name, newer)
		v := mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		stopped(t, "after the Open", v, 1, 2)
		if gens := historyGens(t, o.StateRoot, cv.tv.ID); len(gens) != 2 || !slices.Contains(gens, name) || !bytes.Equal(readFile(t, stateOf(o, cv), name), newer) {
			t.Errorf("after the Open, the state folder holds the history files %q, the newer one left as it was: %v; want it and a new generation", gens, bytes.Equal(readFile(t, stateOf(o, cv), name), newer))
		}
	})

	t.Run("during a session, a cache that turns newer", func(t *testing.T) {
		cv := newCacheVault(t, "newer cache in session")
		o, clock := testOptions(t, "newer cache in session")
		o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 1}
		o, dir := withFaultDir(o)
		cv.plant(t, 2, 0)
		v := mustOpen(t, cv.f, cv.u, o)
		defer v.Close()
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		saves := func() int { return countDirCalls(dir().Calls(), "SaveCache") }
		if saves() != 1 || v.Snapshot().ReportOnly() {
			t.Fatalf("setup: the first refresh wrote the cache %d times, the view report-only %v; want 1, not report-only", saves(), v.Snapshot().ReportOnly())
		}
		newer := newerSchema(readFile(t, stateOf(o, cv), cacheFile))
		plantFile(t, stateOf(o, cv), cacheFile, newer)
		cv.plant(t, 1, 0)
		clock.Advance(time.Minute)
		if _, err := v.Refresh(t.Context()); err != nil {
			t.Fatalf("the refresh whose write of the cache finds it newer gives %v", err)
		}
		stopped(t, "after the refresh whose write finds the cache newer", v, 1, 2, 3)
		cv.plant(t, 1, 0)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if n := saves(); n != 2 || !bytes.Equal(readFile(t, stateOf(o, cv), cacheFile), newer) {
			t.Errorf("the session tried to write the cache %d times, the file left as it was: %v; want 2, the second finding it newer, and left", n, bytes.Equal(readFile(t, stateOf(o, cv), cacheFile), newer))
		}
	})
}

// TestCacheUnderDamagedSeenState checks an Open under S4-7 that takes the
// tree's cache and writes one (the slice 4 plan's 2.5, and 3.4, "At Open",
// item (4) of its note of 2026-12-14; the main Claude session's decision
// G11 of 2026-12-15, finding untested-failure-paths of the review of the
// plan's sub-step 9): a session merges segments A and B, in shard folders
// of their own, and its Close writes the cache, the policy lowered through
// Options.cachePol to write at every Close; then both copies of A's seen/xx
// file are damaged. The next Open takes the cache, whose key lists A, which
// the seen set as loaded lacks: StopStateDamaged holds, and the view shows
// A and B. The cache that session's Close writes still lists A
// (cacheState.only) and B, and the Open after it shows A too. F-211 is
// cited weakly, as by the plan's other tests of the cache.
//
// Rules: F-211.
// Break it by: leave the segments of cacheState.only out of the key that
// writeCache writes (heldSegments: the second session's cache lacks A).
func TestCacheUnderDamagedSeenState(t *testing.T) {
	cv := newCacheVault(t, "cache under S4-7")
	o, _ := testOptions(t, "cache under S4-7")
	o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 0, within: time.Hour}
	names := cv.plant(t, 2, 0)
	a, b := readFile(t, cv.f.Root(), "log/"+names[0]), readFile(t, cv.f.Root(), "log/"+names[1])
	ida, idb := wire.ObjectIDOf(a), wire.ObjectIDOf(b)
	if ida.Shard() == idb.Shard() {
		t.Fatal("setup: A and B share a shard folder")
	}
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	damageShard(t, o.StateRoot, cv.tv.ID, ida.Shard())
	shows := func(v *Vault, tag byte) bool { _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); return ok }
	v := mustOpen(t, cv.f, cv.u, o)
	if !hasStop(v.Status(), StopStateDamaged) || !shows(v, 1) || !shows(v, 2) {
		t.Errorf("the Open under S4-7 with the cache: Status.Stops %+v, shows A %v and B %v; want StopStateDamaged, both", v.Status().Stops, shows(v, 1), shows(v, 2))
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	key, ok := cacheKeyOf(t, o.StateRoot, cv.tv.ID)
	if !ok || !slices.Contains(key.Segments, ida) || !slices.Contains(key.Segments, idb) {
		t.Errorf("the cache the session under S4-7 wrote loads: %v, listing A: %v and B: %v; want both", ok, slices.Contains(key.Segments, ida), slices.Contains(key.Segments, idb))
	}
	v = mustOpen(t, cv.f, cv.u, o)
	defer v.Close()
	if !shows(v, 1) {
		t.Error("the Open after it does not show A")
	}
}

// TestUnreadableCacheRebuilds checks an Open whose cache cannot be read now
// (the slice 4 plan's 3.4, "At Open", item (1) of its note of 2026-12-14;
// the main Claude session's decision G11 of 2026-12-15): the cache is
// rebuildable, so Open rebuilds the tree from the seen set, the view
// showing every folder, with no stop and not report-only, and the
// session's Close writes the cache, which the next Open takes: it loads
// the cache and opens the history file the cache names, creating none, as
// a rebuild would, and shows both folders (a check the main Claude
// session's decision G29 of 2026-12-15 added, after finding
// unreadable-cache-test-doc-overclaims of the review of sub-step 9's round
// 2). The state folder's LoadCache fails through a faultDir. F-211 is cited
// weakly, as by the plan's other tests of the cache.
//
// Rules: F-211.
// Break it by: in loadCache, take a cache that cannot be read as one of a
// newer schema (StopStateNewer holds); or let a rebuild force no write of
// the cache (Vault.rebuild leaves cacheState.forced unset: the session
// writes no cache, and the next Open takes the older one, written before
// any history file was, so it opens none).
func TestUnreadableCacheRebuilds(t *testing.T) {
	cv := newCacheVault(t, "unreadable cache")
	o, _ := testOptions(t, "unreadable cache")
	cv.plant(t, 2, 0)
	if err := mustOpen(t, cv.f, cv.u, o).Close(); err != nil {
		t.Fatal(err)
	}
	// The state folder of the next Open fails every LoadCache.
	var dir *faultDir
	fo := o
	fo.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		dir = newFaultDir(d)
		dir.failCalls(func(call string) error {
			if call == "LoadCache" {
				return errInjected
			}
			return nil
		})
		return dir, nil
	}
	v := mustOpen(t, cv.f, cv.u, fo)
	_, one := v.Snapshot().Node(format.NodeID{1, 1})
	_, two := v.Snapshot().Node(format.NodeID{2, 1})
	if st := v.Status(); len(st.Stops) != 0 || v.Snapshot().ReportOnly() || !one || !two {
		t.Errorf("the Open whose cache cannot be read: Status.Stops %+v, report-only %v, shows the two folders %v and %v; want no stop, not report-only, both", st.Stops, v.Snapshot().ReportOnly(), one, two)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if n := countDirCalls(dir.Calls(), "SaveCache"); n != 1 || countDirCalls(dir.Calls(), "LoadCache") != 1 {
		t.Errorf("the session wrote the cache %d times, its Open tried to load it %d times; want 1, the write its rebuild forces, and 1", n, countDirCalls(dir.Calls(), "LoadCache"))
	}
	ro, next := withFaultDir(o)
	v = mustOpen(t, cv.f, cv.u, ro)
	defer v.Close()
	_, one = v.Snapshot().Node(format.NodeID{1, 1})
	_, two = v.Snapshot().Node(format.NodeID{2, 1})
	calls := next().Calls()
	if countDirCalls(calls, "LoadCache") != 1 || countDirCalls(calls, "OpenLog") != 1 || countDirCalls(calls, "CreateLog") != 0 || !one || !two {
		t.Errorf("the next Open loaded the cache %d times, opened %d history files and created %d, and shows the two folders %v and %v; want the cache taken: 1, 1 and none, and both",
			countDirCalls(calls, "LoadCache"), countDirCalls(calls, "OpenLog"), countDirCalls(calls, "CreateLog"), one, two)
	}
}

// TestCacheWritePolicyClockBack checks the write policy of the tree's
// cache when the clock goes back (the slice 4 plan's 3.4, "The write
// policy", item (1) of its note of 2026-12-14; design 6.4; the main Claude
// session's decision G11 of 2026-12-15): the policy, lowered through
// Options.cachePol to one segment after a refresh, keeps its hour. After a
// write, the clock goes back two hours: the time of that write, now ahead
// of now, is set to now, so a refresh that merges a segment then writes
// nothing, and one that merges a segment an hour later writes the cache,
// not three hours after the clock went back. F-211 is cited weakly, as by
// the plan's other tests of the cache.
//
// Rules: F-211.
// Break it by: leave the time of the last write as it is when it is ahead
// of now (cacheDue: the refresh an hour on writes nothing).
func TestCacheWritePolicyClockBack(t *testing.T) {
	cv := newCacheVault(t, "cache clock back")
	o, clock := testOptions(t, "cache clock back")
	o.cachePol = &cachePolicy{afterRefresh: 1, atClose: 100, within: time.Hour}
	o, dir := withFaultDir(o)
	cv.plant(t, 1, 0)
	v := mustOpen(t, cv.f, cv.u, o)
	defer v.Close()
	saves := func() int { return countDirCalls(dir().Calls(), "SaveCache") }
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if n := saves(); n != 1 {
		t.Fatalf("setup: the first refresh wrote the cache %d times, want 1: the write the rebuild at Open forces", n)
	}
	clock.Set(clock.Now().Add(-2 * time.Hour))
	cv.plant(t, 1, 0)
	mustRefresh(t, v)
	if n := saves(); n != 1 {
		t.Errorf("after the clock went back, a refresh that merged a segment wrote the cache %d more times, want none: the hour runs from now", n-1)
	}
	clock.Advance(time.Hour)
	cv.plant(t, 1, 0)
	mustRefresh(t, v)
	if n := saves(); n != 2 {
		t.Errorf("an hour after the clock went back, a refresh that merged a segment wrote the cache %d more times, want 1", n-1)
	}
}
