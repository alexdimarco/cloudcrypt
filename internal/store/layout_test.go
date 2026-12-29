// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"io"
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
// letter case apart (tellsCase), and logs what a test that needs both
// names cannot build where it does not.
func caseSensitive(t *testing.T) bool {
	t.Helper()
	if tellsCase(t) {
		return true
	}
	t.Log("the temporary folders' disk ignores letter case: a name and its case variant cannot both exist, so only the real folders are checked")
	return false
}

// tellsCase reports whether the disk of the temporary folders tells letter
// case apart, by making "case" and then "CASE" in a new temporary folder.
// Where the disk ignores case, the second folder must be refused as
// existing and be the first one; anything else fails t, so a test never
// takes a broken disk for one that ignores case.
func tellsCase(t *testing.T) bool {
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

// checkReadThrough checks what a reader and a writer do on a disk that
// takes entry for kind's folder, with no folder of the exact name there:
// entry is a name that differs from the folder's only in letter case, on a
// disk that ignores letter case, or another name that the disk takes for
// it. Each call looks up only the exact name, which reaches entry
// (lookKind), so List of the kind, and of the shard of its first
// layoutFiles name, lists that file; ShardTimes gives its shard; Get and
// GetRange read it; and PutNew of the second name writes it in entry, the
// stated residual beside proposed F-198. The store does so before a layout
// check names entry and after: only the engine, told by the check, stops.
func checkReadThrough(t *testing.T, f *Folder, kind Kind, entry string) {
	t.Helper()
	ctx := context.Background()
	names := layoutFiles[kind]
	if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 1 || items[0].Name != names[0] {
		t.Errorf("List %v with %q in its place = %v, %v; want %s read through it", kind, entry, items, err, names[0])
	}
	if shard, _, ok := strings.Cut(names[0], "/"); ok {
		if items, err := f.List(ctx, kind, shard); err != nil || len(items) != 1 || items[0].Name != names[0] {
			t.Errorf("List %v shard %s with %q in its place = %v, %v; want %s read through it", kind, shard, entry, items, err, names[0])
		}
		if times, err := f.ShardTimes(ctx, kind); err != nil || len(times) != 1 || times[shard].IsZero() {
			t.Errorf("ShardTimes %v with %q in its place = %v, %v; want the shard %s read through it", kind, entry, times, err, shard)
		}
	}
	for _, get := range []func() (io.ReadCloser, error){
		func() (io.ReadCloser, error) { return f.Get(ctx, kind, names[0]) },
		func() (io.ReadCloser, error) { return f.GetRange(ctx, kind, names[0], 0, int64(len("planted"))) },
	} {
		rc, err := get()
		if err != nil {
			t.Errorf("Get or GetRange %v %s with %q in its place: %v; want it read through it", kind, names[0], entry, err)
			continue
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || string(b) != "planted" {
			t.Errorf("Get or GetRange %v %s with %q in its place read %q, %v; want the planted file", kind, names[0], entry, b, err)
		}
	}
	if err := put(f, kind, names[1], []byte("new bytes")); err != nil {
		t.Errorf("PutNew %v %s with %q in its place: %v; want it written in %q", kind, names[1], entry, err, entry)
	}
	if b, err := os.ReadFile(filepath.Join(f.Root(), entry, filepath.FromSlash(names[1]))); err != nil || string(b) != "new bytes" {
		t.Errorf("after PutNew %v %s, %q holds %q, %v; want the new bytes", kind, names[1], entry, b, err)
	}
}

// TestLayoutCaseVariantInPlace checks a kind folder present only in other
// letter case, which is not the kind's folder (proposed F-198): with
// "KEYS", "Packs" and "lOg" in the vault folder, each holding a file where
// its kind's folder would, and no folder of the exact name. On every disk,
// the layout check names each of the three (CheckLayout), as the engine
// asks it at the start of each Open, refresh, Unlock and Create. On a disk
// that tells letter case apart, a reader finds nothing of any kind, and
// PutNew refuses with ErrLayout, naming the variant, and changes nothing;
// there, it would make "keys" beside "KEYS". On a disk that ignores letter
// case, as macOS and Windows have by default, joining the vault folder and
// "keys" reaches "KEYS", and each call, which looks up only the exact name
// (the owner's decision on the slice 4 plan's Q30, its choice (a)), takes
// the variant for the folder, before the layout check names it and after:
// a reader reads the planted files and PutNew writes in the variant
// (checkReadThrough), the stated residual beside proposed F-198, which the
// engine, told by the check at the start of each operation, ends. Before
// that decision, each call read the vault folder's entries and found
// nothing there on any disk.
// Rules: F-198, F-011.
// Break it by: in readLayout, skip an entry whose name differs from the
// kind folder's only in letter case, as if it were not there (CheckLayout
// then names no variant: on a disk that tells letter case apart it names
// nothing, and on one that ignores letter case, where the look-up of the
// exact name reaches the variant, it names each folder as reaching an entry
// of another name).
func TestLayoutCaseVariantInPlace(t *testing.T) {
	f := newFolder(t)
	variants := map[Kind]string{KindKey: "KEYS", KindPack: "Packs", KindSegment: "lOg"}
	for kind, v := range variants {
		writeAt(t, filepath.Join(f.Root(), v, filepath.FromSlash(layoutFiles[kind][0])), "planted")
	}
	before := layoutTree(t, f.Root())
	err := f.CheckLayout(t.Context())
	if !errors.Is(err, ErrLayout) {
		t.Fatalf("CheckLayout with the three case variants: %v, want ErrLayout", err)
	}
	if got := layoutErrors(t, err); !maps.Equal(got, variants) {
		t.Fatalf("CheckLayout with the three case variants gives the LayoutErrors %v, want %v", got, variants)
	}
	if !tellsCase(t) {
		t.Log("the temporary folders' disk ignores letter case: each call reads and writes the variants as the folders; only a layout check names them")
		for kind, v := range variants {
			checkReadThrough(t, f, kind, v)
		}
		if got := layoutErrors(t, f.CheckLayout(t.Context())); !maps.Equal(got, variants) {
			t.Fatalf("CheckLayout after the calls gives the LayoutErrors %v, want %v", got, variants)
		}
		return
	}
	for kind, v := range variants {
		checkStandIn(t, f, kind, v)
	}
	if after := layoutTree(t, f.Root()); !maps.Equal(after, before) {
		t.Fatalf("the vault folder changed:\n%v\nwant:\n%v", after, before)
	}
}
