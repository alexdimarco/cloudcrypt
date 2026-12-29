// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// setTime sets the modification time of the file or folder at path.
func setTime(t *testing.T, path string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// listed returns the item List gives for the file name of kind, failing t
// if List gives an error or does not list it.
func listed(t *testing.T, f *Folder, kind Kind, name string) Item {
	t.Helper()
	items, err := f.List(context.Background(), kind, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("List %v does not list %s: %v", kind, name, items)
	return Item{}
}

// TestListModTime checks that List gives each file it lists the file's own
// modification time, so a reader can tell a file that changed from one that
// did not by its name, size and time (design 5.4): files of the three kinds,
// set to three different times, list with exactly those times, and a new
// time on one of them lists as the new time. The times are whole even
// seconds, which every file system the tests run on can hold.
// Rules: F-017.
// Break it by: in listFiles, leave Item.ModTime unset.
func TestListModTime(t *testing.T) {
	f := newFolder(t)
	files := []struct {
		kind      Kind
		name, rel string
		at        time.Time
	}{
		{KindKey, "0-aa.cck", "keys/0-aa.cck", time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)},
		{KindPack, "ab/x.ccp", "packs/ab/x.ccp", time.Date(2026, 2, 3, 4, 5, 8, 0, time.UTC)},
		{KindSegment, "cd/y.ccj", "log/cd/y.ccj", time.Date(2026, 3, 4, 5, 6, 10, 0, time.UTC)},
	}
	for _, c := range files {
		if err := put(f, c.kind, c.name, []byte(c.rel)); err != nil {
			t.Fatal(err)
		}
		setTime(t, filepath.Join(f.Root(), filepath.FromSlash(c.rel)), c.at)
	}
	for _, c := range files {
		if got := listed(t, f, c.kind, c.name); !got.ModTime.Equal(c.at) || got.Size != int64(len(c.rel)) {
			t.Fatalf("List %v %s: time %v, size %d; want %v, %d", c.kind, c.name, got.ModTime, got.Size, c.at, len(c.rel))
		}
	}
	later := files[1].at.Add(time.Hour)
	setTime(t, filepath.Join(f.Root(), "packs", "ab", "x.ccp"), later)
	if got := listed(t, f, KindPack, "ab/x.ccp"); !got.ModTime.Equal(later) {
		t.Fatalf("after the file's time changed, List gives %v, want %v", got.ModTime, later)
	}
}

// TestShardTimes checks the shard-time probe of design 5.4: ShardTimes
// gives the modification time of each shard folder of packs/ or log/ that
// a reader considers (F-017), keyed by its name, and nothing else: not a
// folder whose name begins with ".", and not a file directly inside packs/.
// A kind folder that does not exist yet has no shard. keys/, which has no
// shard folders, and an unknown kind give ErrBadName, as List does for a
// shard of keys/.
// Rules: F-017, F-011.
// Break it by: in ShardTimes, keep every entry of the kind's folder,
// folders or not.
func TestShardTimes(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	for _, name := range []string{"ab/x.ccp", "cd/y.ccp", "0f/z.ccp"} {
		if err := put(f, KindPack, name, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	packs := filepath.Join(f.Root(), "packs")
	if err := os.Mkdir(filepath.Join(packs, ".hidden"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packs, "loose.ccp"), []byte("l"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := map[string]time.Time{
		"ab": time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC),
		"cd": time.Date(2026, 5, 6, 7, 8, 10, 0, time.UTC),
		"0f": time.Date(2026, 6, 7, 8, 9, 12, 0, time.UTC),
	}
	for shard, at := range want {
		setTime(t, filepath.Join(packs, shard), at)
	}
	got, err := f.ShardTimes(ctx, KindPack)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("ShardTimes(packs) = %v, want %v", got, want)
	}
	for shard, at := range want {
		if g, ok := got[shard]; !ok || !g.Equal(at) {
			t.Fatalf("ShardTimes(packs)[%q] = %v, %v; want %v", shard, g, ok, at)
		}
	}

	segs, err := f.ShardTimes(ctx, KindSegment)
	if err != nil || len(segs) != 0 {
		t.Fatalf("ShardTimes(log) with no log/ = %v, %v; want no shard and no error", segs, err)
	}
	for _, kind := range []Kind{KindKey, Kind(0), Kind(99)} {
		if _, err := f.ShardTimes(ctx, kind); !errors.Is(err, ErrBadName) {
			t.Fatalf("ShardTimes(%v): got %v, want ErrBadName", kind, err)
		}
	}
}

// TestShardTimesEach checks the form of the shard-time probe that hands
// each shard folder's time over one at a time (ShardTimer.ShardTimesEach),
// so that a caller never holds every folder's time (the slice 4 plan's 3.2
// step 2 and its notes; the open item listing-bounds/open-18 of the first
// fix round of the review of slice 4's part B1, and the main Claude
// session's decision on it): over a packs/ of more shard folders than one read
// of the folder holds (listBatch), beside a folder whose name begins with
// ".", which is no shard folder, and a file directly inside packs/, it hands
// over each shard folder once, with the time ShardTimes gives it, and
// nothing else (F-017); a log/ that does not exist yet hands over nothing.
// An error from fn stops it at once and comes back as it is; so does ctx's
// error, checked before each folder; and keys/, which has no shard folders,
// and an unknown kind give ErrBadName, with fn never called.
// Rules: F-017.
// Break it by: in ShardTimesEach, hand over every entry of the kind's
// folder, folders or not; or ignore the error fn returns.
func TestShardTimesEach(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	packs := filepath.Join(f.Root(), "packs")
	const folders = listBatch + 100
	for i := range folders {
		if err := os.MkdirAll(filepath.Join(packs, fmt.Sprintf("shard %04d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	setTime(t, filepath.Join(packs, "shard 0007"), time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	if err := os.Mkdir(filepath.Join(packs, ".hidden"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packs, "loose.ccp"), []byte("l"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := f.ShardTimes(ctx, KindPack)
	if err != nil || len(want) != folders {
		t.Fatalf("ShardTimes(packs) gives %d folders, %v; want %d", len(want), err, folders)
	}
	got := map[string]time.Time{}
	err = f.ShardTimesEach(ctx, KindPack, func(shard string, at time.Time) error {
		if _, twice := got[shard]; twice {
			t.Errorf("ShardTimesEach(packs) handed over %q twice", shard)
		}
		got[shard] = at
		return nil
	})
	if err != nil {
		t.Fatalf("ShardTimesEach(packs): %v", err)
	}
	if len(got) != len(want) {
		t.Errorf("ShardTimesEach(packs) handed over %d folders, want the %d ShardTimes gives", len(got), len(want))
	}
	for shard, at := range want {
		if g, ok := got[shard]; !ok || !g.Equal(at) {
			t.Errorf("ShardTimesEach(packs) handed over %q at %v (%v), want %v", shard, g, ok, at)
		}
	}
	if err := f.ShardTimesEach(ctx, KindSegment, func(shard string, _ time.Time) error {
		t.Errorf("ShardTimesEach(log) with no log/ handed over %q", shard)
		return nil
	}); err != nil {
		t.Errorf("ShardTimesEach(log) with no log/: %v, want no error", err)
	}

	stop := errors.New("fn stops the listing")
	calls := 0
	err = f.ShardTimesEach(ctx, KindPack, func(string, time.Time) error {
		calls++
		if calls == 3 {
			return stop
		}
		return nil
	})
	if err != stop || calls != 3 {
		t.Errorf("ShardTimesEach(packs), fn failing on its third folder: %v after %d calls; want that error as it is, after 3 calls", err, calls)
	}
	cctx, cancel := context.WithCancel(ctx)
	calls = 0
	err = f.ShardTimesEach(cctx, KindPack, func(string, time.Time) error {
		calls++
		cancel()
		return nil
	})
	if err != context.Canceled || calls != 1 {
		t.Errorf("ShardTimesEach(packs) with ctx ended at its first folder: %v after %d calls; want context.Canceled as it is, after 1 call", err, calls)
	}
	for _, kind := range []Kind{KindKey, Kind(0), Kind(99)} {
		err := f.ShardTimesEach(ctx, kind, func(shard string, _ time.Time) error {
			t.Errorf("ShardTimesEach(%v) handed over %q", kind, shard)
			return nil
		})
		if !errors.Is(err, ErrBadName) {
			t.Errorf("ShardTimesEach(%v): got %v, want ErrBadName", kind, err)
		}
	}
}
