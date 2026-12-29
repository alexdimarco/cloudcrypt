// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package store

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLayoutLinkInPlace checks that a link named exactly keys, packs or
// log, leading to a real folder outside the vault folder that holds a file
// where the kind's folder would, is not the kind's folder (proposed F-198):
// the system does not report it as a folder, a reader finds nothing through
// it, and PutNew refuses with ErrLayout and writes nothing, in the vault
// folder or in the folder the link leads to. plantLink makes a symbolic
// link on Unix and a junction on Windows.
// Rules: F-198, F-011, F-017.
// Break it by: in kindOf, take an entry of the kind folder's exact name for
// the folder whatever its type.
func TestLayoutLinkInPlace(t *testing.T) {
	f := newFolder(t)
	elsewhere := t.TempDir()
	for kind, names := range layoutFiles {
		target := filepath.Join(elsewhere, kind.String())
		writeAt(t, filepath.Join(target, filepath.FromSlash(names[0])), "outside the vault folder")
		link := filepath.Join(f.Root(), kind.String())
		plantLink(t, link, target)
		if fi, err := os.Lstat(link); err != nil || fi.IsDir() {
			t.Fatalf("the link %s: %v, %v; the system must not report it as a folder", link, fi, err)
		}
	}
	vault, outside := layoutTree(t, f.Root()), layoutTree(t, elsewhere)
	for kind := range layoutFiles {
		checkStandIn(t, f, kind, kind.String())
	}
	if after := layoutTree(t, f.Root()); !maps.Equal(after, vault) {
		t.Fatalf("the vault folder changed:\n%v\nwant:\n%v", after, vault)
	}
	if after := layoutTree(t, elsewhere); !maps.Equal(after, outside) {
		t.Fatalf("the folders the links lead to changed:\n%v\nwant:\n%v", after, outside)
	}
}

// TestLayoutVariantBesideRealIgnored checks that an entry whose name
// differs from a kind folder's only in letter case changes neither reading
// nor writing while the real folder is there (F-011; proposed F-198 and
// condition M2R-31): beside real keys/, packs/ and log/, a folder "Keys"
// holding a key file, a link "PACKS" to a folder holding a pack, and a file
// "Log" leave every listing, read and write as it would be without them.
// Only a disk that tells letter case apart, as CI's Linux runner has, can
// hold both names. On one that ignores case, as macOS and Windows have by
// default, caseSensitive checks that the disk really takes the two names
// for one folder and logs it, and the test checks the real folders alone.
// Rules: F-198, F-011.
// Break it by: in readLayout, take an entry whose name differs from the
// kind folder's only in letter case for a stand-in even when the real
// folder is there (red only on a disk that tells letter case apart:
// CheckLayout names it).
func TestLayoutVariantBesideRealIgnored(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	for kind, names := range layoutFiles {
		if err := put(f, kind, names[0], []byte("real "+names[0])); err != nil {
			t.Fatal(err)
		}
	}
	elsewhere := t.TempDir()
	if caseSensitive(t) {
		writeAt(t, filepath.Join(f.Root(), "Keys", "0-cc.cck"), "a key file in other letter case")
		writeAt(t, filepath.Join(elsewhere, "ab", "z.ccp"), "a pack behind a link")
		plantLink(t, filepath.Join(f.Root(), "PACKS"), elsewhere)
		writeAt(t, filepath.Join(f.Root(), "Log"), "a file in other letter case")
	}
	variants := beside(layoutTree(t, f.Root()))
	outside := layoutTree(t, elsewhere)
	for kind, names := range layoutFiles {
		items, err := f.List(ctx, kind, "")
		if err != nil || len(items) != 1 || items[0].Name != names[0] {
			t.Fatalf("List %v = %v, %v; want only %s", kind, items, err, names[0])
		}
		rc, err := f.Get(ctx, kind, names[0])
		if err != nil {
			t.Fatalf("Get %v %s: %v", kind, names[0], err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || string(got) != "real "+names[0] {
			t.Fatalf("Get %v %s read %q, %v", kind, names[0], got, err)
		}
		if err := put(f, kind, names[1], []byte("new")); err != nil {
			t.Fatalf("PutNew %v %s: %v", kind, names[1], err)
		}
		if got := mustRead(t, f, kind.String()+"/"+names[1]); string(got) != "new" {
			t.Fatalf("%s/%s holds %q", kind, names[1], got)
		}
	}
	times, err := f.ShardTimes(ctx, KindPack)
	if err != nil || !slices.Equal(slices.Sorted(maps.Keys(times)), []string{"ab"}) {
		t.Fatalf("ShardTimes(packs) = %v, %v; want the shard ab only", times, err)
	}
	if err := f.CheckLayout(ctx); err != nil {
		t.Fatalf("CheckLayout with the real folders there: %v, want nil", err)
	}
	if after := beside(layoutTree(t, f.Root())); !maps.Equal(after, variants) {
		t.Fatalf("the vault folder outside the real folders changed:\n%v\nwant:\n%v", after, variants)
	}
	if after := layoutTree(t, elsewhere); !maps.Equal(after, outside) {
		t.Fatalf("the folder behind the link changed:\n%v\nwant:\n%v", after, outside)
	}
}

// beside returns the entries of a layoutTree of the vault folder that are
// not in keys/, packs/ or log/.
func beside(tree map[string]string) map[string]string {
	out := map[string]string{}
	for rel, s := range tree {
		top, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		if top != "keys" && top != "packs" && top != "log" {
			out[rel] = s
		}
	}
	return out
}

// TestShardFolderLinks checks that a link inside packs/ is not a shard
// folder (F-017), whatever a reader or writer does: List of every shard and
// of that shard finds nothing through it, ShardTimes leaves it out, Get
// finds nothing, and PutNew of a pack in it fails and writes nothing into
// the folder it leads to.
// Rules: F-017.
// Break it by: in makeFolders, check an existing folder with os.Stat,
// which follows a link, instead of os.Lstat.
func TestShardFolderLinks(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	if err := put(f, KindPack, "ab/x.ccp", []byte("real")); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	writeAt(t, filepath.Join(elsewhere, "y.ccp"), "behind a link")
	plantLink(t, filepath.Join(f.Root(), "packs", "ef"), elsewhere)
	outside := layoutTree(t, elsewhere)

	items, err := f.List(ctx, KindPack, "")
	if err != nil || len(items) != 1 || items[0].Name != "ab/x.ccp" {
		t.Fatalf("List packs = %v, %v; want only ab/x.ccp", items, err)
	}
	if items, err := f.List(ctx, KindPack, "ef"); err != nil || len(items) != 0 {
		t.Fatalf("List packs shard ef, a link = %v, %v; want nothing", items, err)
	}
	if times, err := f.ShardTimes(ctx, KindPack); err != nil || !slices.Equal(slices.Sorted(maps.Keys(times)), []string{"ab"}) {
		t.Fatalf("ShardTimes(packs) = %v, %v; want the shard ab only", times, err)
	}
	if rc, err := f.Get(ctx, KindPack, "ef/y.ccp"); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			rc.Close()
		}
		t.Fatalf("Get through a link shard: got %v, want fs.ErrNotExist", err)
	}
	if rc, err := f.GetRange(ctx, KindPack, "ef/y.ccp", 0, 1); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			rc.Close()
		}
		t.Fatalf("GetRange through a link shard: got %v, want fs.ErrNotExist", err)
	}
	if err := put(f, KindPack, "ef/z.ccp", []byte("new")); err == nil {
		t.Fatal("PutNew wrote a pack into a link shard")
	}
	if after := layoutTree(t, elsewhere); !maps.Equal(after, outside) {
		t.Fatalf("the folder behind the link changed:\n%v\nwant:\n%v", after, outside)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
