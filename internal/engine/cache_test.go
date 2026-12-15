// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the tree's cache (the slice 4 plan's 3.4, 3.5 and 6.7,
// built in its sub-step 9; layout section 7): its write policy, and a
// write that fails.

import (
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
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
//     spill, writes it, also within the hour.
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
