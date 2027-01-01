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

// listEachHiddenAll returns what ListEachHidden hands over for kind and
// shard: every item, copied out of its batch and sorted by name, and every
// hidden name, sorted. It fails t on an error.
func listEachHiddenAll(t *testing.T, f *Folder, kind Kind, shard string) ([]Item, []string) {
	t.Helper()
	var items []Item
	var hidden []string
	err := f.ListEachHidden(context.Background(), kind, shard, func(batch []Item) error {
		items = append(items, batch...)
		return nil
	}, func(name string) error {
		hidden = append(hidden, name)
		return nil
	})
	if err != nil {
		t.Fatalf("ListEachHidden %v %q: %v", kind, shard, err)
	}
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(hidden)
	return items, hidden
}

// TestListEachHidden checks the listing that also names hidden files
// (HiddenLister), which the engine uses to count iCloud's hidden stub of
// one of this device's own segments as a place that could hold it (the
// owner's answer to the slice 5 plan's question P-35, its addition,
// decision J98, as the main Claude session's decision J99 of 2026-12-31,
// point 3, builds it). A vault folder holds, in keys/ and in shard folders
// of log/, files a reader considers and hidden regular files ('.a',
// '.cc-tmp-1', a stub '.<hash32>.ccj.icloud'), 1,029 hidden files in one
// shard folder, so that its names come from more than one read of 1,024
// entries, a hidden folder with a file in it, names that are not valid
// after their dot ('..x'), and a hidden shard folder of log/ with files in
// it. For keys/, for every shard of log/, for each of three shards and for
// packs/, ListEachHidden hands fn exactly the items ListEach and List give,
// never a hidden file (F-016, F-017), and hands hidden exactly the names,
// as an Item is named, of the hidden regular files whose names are valid
// after their dot, each once; never a folder, a name not valid after its
// dot, or a file of a hidden shard folder, which no reader lists (F-017).
// An error from hidden stops the listing at once and comes back as it is;
// and Get of a hidden name still gives ErrBadName.
// Rules: F-016, F-017.
// Break it by: hand hidden a hidden folder's name; or hand it a name that
// is not valid after its dot; or drop a batch's items when hidden is set;
// or hand a hidden file to fn as an Item.
func TestListEachHidden(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	root := f.Root()
	plant := func(rel string) { writeAt(t, filepath.Join(root, filepath.FromSlash(rel)), rel) }
	hash := strings.Repeat("ab", 16)
	stub := "." + hash + ".ccj.icloud"
	for _, rel := range []string{
		"keys/0-" + hash + ".cck", "log/ab/" + hash + ".ccj", "log/cd/x.ccj", "packs/ab/" + hash + ".ccp",
		"keys/.a", "keys/.cc-tmp-1", "log/ab/.a", "log/ab/.cc-tmp-1", "log/ab/" + stub, "log/cd/" + stub,
		"keys/..y", "log/ab/..x", "log/ab/.hid/inner", "log/ab/.hid/.inner", "log/.ef/w.ccj", "log/.ef/" + stub,
	} {
		plant(rel)
	}
	var many []string
	for i := range listBatch + 5 {
		name := fmt.Sprintf("ef/.h%d", i)
		plant("log/" + name)
		many = append(many, name)
	}
	slices.Sort(many)
	wantHidden := map[string][]string{
		"keys":   {".a", ".cc-tmp-1"},
		"log ab": {"ab/.a", "ab/.cc-tmp-1", "ab/" + stub},
		"log cd": {"cd/" + stub},
		"log ef": many,
		"packs":  nil,
	}
	wantHidden["log"] = slices.Concat(wantHidden["log ab"], wantHidden["log cd"], many)
	for _, names := range wantHidden {
		slices.Sort(names)
	}

	for _, c := range []struct {
		kind  Kind
		shard string
		key   string
	}{
		{KindKey, "", "keys"}, {KindSegment, "", "log"}, {KindSegment, "ab", "log ab"},
		{KindSegment, "cd", "log cd"}, {KindSegment, "ef", "log ef"}, {KindPack, "", "packs"},
	} {
		items, hidden := listEachHiddenAll(t, f, c.kind, c.shard)
		each, _ := listEachAll(t, f, c.kind, c.shard)
		slices.SortFunc(each, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
		listed, err := f.List(ctx, c.kind, c.shard)
		if err != nil {
			t.Fatalf("List %v %q: %v", c.kind, c.shard, err)
		}
		if i := firstDifference(items, each); i >= 0 {
			t.Errorf("ListEachHidden %v %q hands fn %d items, ListEach %d; first difference at sorted index %d", c.kind, c.shard, len(items), len(each), i)
		}
		if i := firstDifference(items, listed); i >= 0 {
			t.Errorf("ListEachHidden %v %q hands fn %d items, List returns %d; first difference at sorted index %d", c.kind, c.shard, len(items), len(listed), i)
		}
		for _, it := range items {
			if base := it.Name[strings.LastIndexByte(it.Name, '/')+1:]; strings.HasPrefix(base, ".") {
				t.Errorf("ListEachHidden %v %q hands fn the hidden file %q as an item; want none (F-016, F-017)", c.kind, c.shard, it.Name)
			}
		}
		if want := wantHidden[c.key]; !slices.Equal(hidden, want) {
			t.Errorf("ListEachHidden %v %q names %d hidden files %.200q; want the %d regular files valid after their dot %.200q", c.kind, c.shard, len(hidden), hidden, len(want), want)
		}
	}

	stop := errors.New("store test: hidden stops the listing")
	calls := 0
	err := f.ListEachHidden(ctx, KindSegment, "ef", func([]Item) error { return nil }, func(string) error {
		calls++
		return stop
	})
	if err != stop || calls != 1 {
		t.Errorf("ListEachHidden whose hidden fails gives %v after %d calls; want that error as it is, after one call", err, calls)
	}
	if _, err := f.Get(ctx, KindSegment, "ab/"+stub); !errors.Is(err, ErrBadName) {
		t.Errorf("Get of the hidden stub gives %v; want ErrBadName, no reader reading such a file (F-016)", err)
	}
}
