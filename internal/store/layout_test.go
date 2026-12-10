// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// layoutFiles names, for each kind, a file the layout tests put where the
// kind's folder holds its files, and a second file they ask PutNew to
// write.
var layoutFiles = map[Kind][2]string{
	KindKey:     {"0-aa.cck", "1-bb.cck"},
	KindPack:    {"ab/x.ccp", "ab/y.ccp"},
	KindSegment: {"cd/x.ccj", "cd/y.ccj"},
}

// writeAt writes s to the file at path, making the folders it needs.
func writeAt(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// layoutTree describes everything under root without following a link: a
// folder as "folder", a regular file as its bytes, anything else as its type.
func layoutTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			tree[rel] = "folder"
		case d.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			tree[rel] = string(b)
		default:
			tree[rel] = d.Type().String()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// caseSensitive reports whether the disk of the temporary folders tells
// letter case apart, by making "case" and then "CASE" in a new temporary
// folder. Where the disk ignores case, the second folder must be refused as
// existing and be the first one; anything else fails t, so a test never
// takes a broken disk for one that ignores case. It logs what a test that
// needs both names cannot build there.
func caseSensitive(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	lower, upper := filepath.Join(dir, "case"), filepath.Join(dir, "CASE")
	if err := os.Mkdir(lower, 0o700); err != nil {
		t.Fatal(err)
	}
	err := os.Mkdir(upper, 0o700)
	if err == nil {
		return true
	}
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("making %s beside %s: %v", upper, lower, err)
	}
	a, errA := os.Lstat(lower)
	b, errB := os.Lstat(upper)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Fatalf("%s is refused as existing but is not %s (%v, %v)", upper, lower, errA, errB)
	}
	t.Log("the temporary folders' disk ignores letter case: a name and its case variant cannot both exist, so only the real folders are checked")
	return false
}

// checkStandIn checks what a reader and a writer do when the vault folder
// of f holds no real folder for kind, because entry, a link of the kind
// folder's name or a name that differs from it only in letter case, stands
// in its place (proposed F-198): List of the kind, and of the shard of its
// first layoutFiles name, lists nothing; ShardTimes gives no shard; Get and
// GetRange of that name find nothing; PutNew of the second name refuses
// with ErrLayout, naming entry; and CheckLayout gives ErrLayout naming it.
func checkStandIn(t *testing.T, f *Folder, kind Kind, entry string) {
	t.Helper()
	ctx := context.Background()
	names := layoutFiles[kind]
	if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 0 {
		t.Errorf("List %v with %q in its place = %v, %v; want nothing", kind, entry, items, err)
	}
	if shard, _, ok := strings.Cut(names[0], "/"); ok {
		if items, err := f.List(ctx, kind, shard); err != nil || len(items) != 0 {
			t.Errorf("List %v shard %s with %q in its place = %v, %v; want nothing", kind, shard, entry, items, err)
		}
		if times, err := f.ShardTimes(ctx, kind); err != nil || len(times) != 0 {
			t.Errorf("ShardTimes %v with %q in its place = %v, %v; want no shard", kind, entry, times, err)
		}
	}
	if rc, err := f.Get(ctx, kind, names[0]); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			rc.Close()
		}
		t.Errorf("Get %v %s with %q in its place: got %v, want fs.ErrNotExist", kind, names[0], entry, err)
	}
	if rc, err := f.GetRange(ctx, kind, names[0], 0, 1); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			rc.Close()
		}
		t.Errorf("GetRange %v %s with %q in its place: got %v, want fs.ErrNotExist", kind, names[0], entry, err)
	}
	err := put(f, kind, names[1], []byte("new bytes"))
	if !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote(entry)) {
		t.Errorf("PutNew %v %s with %q in its place: got %v, want ErrLayout naming it", kind, names[1], entry, err)
	}
	if err := f.CheckLayout(ctx); !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote(entry)) {
		t.Errorf("CheckLayout with %q in place of %v's folder: got %v, want ErrLayout naming it", entry, kind, err)
	}
}

// TestLayoutCaseVariantInPlace checks that a kind folder present only in
// other letter case is not the kind's folder, whatever the disk (proposed
// F-198): with "KEYS", "Packs" and "lOg" in the vault folder, each holding a
// file where its kind's folder would, and no folder of the exact name, a
// reader finds nothing of any kind, and PutNew refuses with ErrLayout and
// changes nothing. On a disk that ignores letter case, joining the vault
// folder and "keys" would reach "KEYS"; on one that tells case apart,
// PutNew would make "keys" beside it.
// Rules: F-198, F-011.
// Break it by: in lookKind, skip an entry whose name differs from the kind
// folder's only in letter case, as if it were not there.
func TestLayoutCaseVariantInPlace(t *testing.T) {
	f := newFolder(t)
	variants := map[Kind]string{KindKey: "KEYS", KindPack: "Packs", KindSegment: "lOg"}
	for kind, v := range variants {
		writeAt(t, filepath.Join(f.Root(), v, filepath.FromSlash(layoutFiles[kind][0])), "planted")
	}
	before := layoutTree(t, f.Root())
	for kind, v := range variants {
		checkStandIn(t, f, kind, v)
	}
	if after := layoutTree(t, f.Root()); !maps.Equal(after, before) {
		t.Fatalf("the vault folder changed:\n%v\nwant:\n%v", after, before)
	}
}
