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
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// listEachAll returns what ListEach hands over for kind and shard: every
// item, copied out of its batch, and the size of each batch. It fails t on
// an error.
func listEachAll(t *testing.T, f *Folder, kind Kind, shard string) ([]Item, []int) {
	t.Helper()
	var items []Item
	var sizes []int
	err := f.ListEach(context.Background(), kind, shard, func(batch []Item) error {
		sizes = append(sizes, len(batch))
		items = append(items, batch...)
		return nil
	})
	if err != nil {
		t.Fatalf("ListEach %v %q: %v", kind, shard, err)
	}
	return items, sizes
}

// firstDifference returns the index of the first item where got and want
// differ in name, size or modification time, or -1 when they are equal.
func firstDifference(got, want []Item) int {
	for i := range min(len(got), len(want)) {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.Size != w.Size || !g.ModTime.Equal(w.ModTime) {
			return i
		}
	}
	if len(got) != len(want) {
		return min(len(got), len(want))
	}
	return -1
}

// TestListEachMatchesList checks the batch listing of BatchLister against
// List, over a vault folder large enough to need several batches: 2,148
// files in keys/, and 1,224 files in one shard folder of packs/ beside two
// small ones. For keys/, for every shard of packs/ and of log/, for one
// shard, for a shard that does not exist and for a kind folder that does
// not exist, Folder.ListEach hands over exactly the files List returns,
// which are the files the test planted for a reader to consider, each once
// and with List's size and time, in batches of at least one item and at
// most 1,024. Like List, it leaves out temporary and other dot files, the
// files of F-236, folders and the files below them, files directly inside
// packs/ and log/, and dot shard folders. An error from fn stops the
// listing at once and comes back as it is; so does ctx's error, checked
// before each batch; and a kind or shard that List refuses gives
// ErrBadName, with fn never called.
// Rules: F-017.
// Break it by: in Folder.eachEntry, read each folder whole with
// ReadDir(-1) instead of listBatch entries at a time; or there, ignore the
// error fn returns.
func TestListEachMatchesList(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	var considered []string // the planted files a reader considers
	plant := func(rel string, keep bool) {
		writeAt(t, filepath.Join(f.Root(), filepath.FromSlash(rel)), rel)
		if keep {
			considered = append(considered, rel)
		}
	}
	for i := range 2*listBatch + 100 {
		plant(fmt.Sprintf("keys/%d-%032x.cck", i, i), true)
	}
	for i := range listBatch + 200 {
		plant(fmt.Sprintf("packs/ab/%064x.ccp", i), true)
	}
	for _, rel := range []string{"packs/cd/x.ccp", "packs/cd/y (conflicted copy).ccp", "packs/a-b/z.ccp", "log/ab/s.ccj", "log/0f/t.ccj"} {
		plant(rel, true)
	}
	for _, rel := range []string{
		"keys/.DS_Store", "keys/.cc-tmp-1", "keys/desktop.ini", "keys/Thumbs.db", "keys/sub/inner.cck",
		"packs/ab/.cc-tmp-9", "packs/ab/DESKTOP.INI", "packs/cd/sub/inner.ccp", "packs/.hidden/z.ccp", "packs/loose.ccp",
		"log/ab/thumbs.db", "log/loose.ccj",
	} {
		plant(rel, false)
	}
	plantedIn := func(kind Kind, shard string) []string {
		prefix := kind.String() + "/"
		if shard != "" {
			prefix += shard + "/"
		}
		var names []string
		for _, rel := range considered {
			if strings.HasPrefix(rel, prefix) {
				names = append(names, strings.TrimPrefix(rel, kind.String()+"/"))
			}
		}
		slices.Sort(names)
		return names
	}

	cases := []struct {
		kind  Kind
		shard string
	}{
		{KindKey, ""}, {KindPack, ""}, {KindPack, "ab"}, {KindPack, "cd"}, {KindPack, "ee"},
		{KindSegment, ""}, {KindSegment, "ab"},
	}
	for _, c := range cases {
		listed, err := f.List(ctx, c.kind, c.shard)
		if err != nil {
			t.Fatalf("List %v %q: %v", c.kind, c.shard, err)
		}
		got, sizes := listEachAll(t, f, c.kind, c.shard)
		for i, n := range sizes {
			if n < 1 || n > listBatch {
				t.Errorf("ListEach %v %q: batch %d holds %d items, want 1 to %d", c.kind, c.shard, i, n, listBatch)
			}
		}
		slices.SortFunc(got, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
		if i := firstDifference(got, listed); i >= 0 {
			t.Errorf("ListEach %v %q hands over %d items in %d batches, List returns %d; first difference at sorted index %d",
				c.kind, c.shard, len(got), len(sizes), len(listed), i)
		}
		var names []string
		for _, it := range got {
			names = append(names, it.Name)
		}
		if want := plantedIn(c.kind, c.shard); !slices.Equal(names, want) {
			t.Errorf("ListEach %v %q hands over %d names, want the %d planted for a reader to consider", c.kind, c.shard, len(names), len(want))
		}
	}
	if got, sizes := listEachAll(t, newFolder(t), KindKey, ""); len(got) != 0 || len(sizes) != 0 {
		t.Errorf("ListEach of a keys/ that does not exist: %d items in %d batches, want none", len(got), len(sizes))
	}

	stop := errors.New("fn stops the listing")
	for _, c := range []struct {
		kind  Kind
		shard string
	}{{KindKey, ""}, {KindPack, ""}, {KindPack, "ab"}} {
		calls := 0
		err := f.ListEach(ctx, c.kind, c.shard, func([]Item) error {
			calls++
			if calls == 2 {
				return stop
			}
			return nil
		})
		if err != stop || calls != 2 {
			t.Errorf("ListEach %v %q, fn failing on its second batch: %v after %d calls; want that error as it is, after 2 calls", c.kind, c.shard, err, calls)
		}
	}

	cctx, cancel := context.WithCancel(ctx)
	calls := 0
	err := f.ListEach(cctx, KindKey, "", func([]Item) error {
		calls++
		cancel()
		return nil
	})
	if err != context.Canceled || calls != 1 {
		t.Errorf("ListEach with ctx ended during its first batch: %v after %d calls; want context.Canceled as it is, after 1 call", err, calls)
	}

	for _, c := range []struct {
		kind  Kind
		shard string
	}{{KindKey, "ab"}, {KindPack, ".."}, {KindPack, "a/b"}, {KindSegment, ".cc-tmp-1"}, {Kind(0), ""}} {
		err := f.ListEach(ctx, c.kind, c.shard, func([]Item) error {
			t.Errorf("ListEach %v %q called fn", c.kind, c.shard)
			return nil
		})
		if !errors.Is(err, ErrBadName) {
			t.Errorf("ListEach %v %q: got %v, want ErrBadName", c.kind, c.shard, err)
		}
	}
}
