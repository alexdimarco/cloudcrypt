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

// aliases are names that differ from keys, packs and log by more than
// letter case: each holds a zero-width non-joiner (U+200C), a code point
// that Mac OS Extended (HFS+) ignores in names, so that such a disk takes
// each for its kind's folder.
var aliases = map[Kind]string{KindKey: "ke‌ys", KindPack: "pa‌cks", KindSegment: "lo‌g"}

// takenFor returns, by kind, the name of each kind's folder that the disk
// of f's vault folder takes for that kind's alias, which must be there:
// the folder's name finds an entry, and it is the alias. Where the name
// finds nothing, the disk tells the two names apart; anything else fails t,
// so a test never takes a disk it does not understand for one of the two.
func takenFor(t *testing.T, f *Folder) map[Kind]string {
	t.Helper()
	taken := map[Kind]string{}
	for kind, a := range aliases {
		dir, _, _ := kind.folder()
		at, err := os.Lstat(filepath.Join(f.Root(), a))
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(filepath.Join(f.Root(), dir))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			t.Fatal(err)
		case !os.SameFile(at, fi):
			t.Fatalf("%s finds an entry that is not %q", dir, a)
		}
		taken[kind] = dir
	}
	if len(taken) != 0 && len(taken) != len(aliases) {
		t.Fatalf("the disk takes some aliases for their folders and not others: %v", taken)
	}
	return taken
}

// lookUpAliases makes lookUpEntry, until the test ends, look up each kind's
// alias in f's vault folder where it is asked for that kind's folder, as a
// disk that takes the aliases for the folders does.
func lookUpAliases(t *testing.T, f *Folder) {
	t.Helper()
	lookUp := lookUpEntry
	t.Cleanup(func() { lookUpEntry = lookUp })
	lookUpEntry = func(p string) (fs.FileInfo, error) {
		for kind, a := range aliases {
			if dir, _, _ := kind.folder(); p == filepath.Join(f.Root(), dir) {
				return lookUp(filepath.Join(f.Root(), a))
			}
		}
		return lookUp(p)
	}
}

// checkAliasesNamed checks that err, CheckLayout's, names each kind's
// folder as reaching an entry of another name.
func checkAliasesNamed(t *testing.T, err error) {
	t.Helper()
	want := map[Kind]string{}
	for kind := range aliases {
		want[kind] = kind.String()
	}
	if !errors.Is(err, ErrLayout) {
		t.Fatalf("CheckLayout with the aliases taken for the folders: %v, want ErrLayout", err)
	}
	if got := layoutErrors(t, err); !maps.Equal(got, want) {
		t.Fatalf("CheckLayout with the aliases taken for the folders gives the LayoutErrors %v, want %v", got, want)
	}
	for kind := range aliases {
		if says := strconv.Quote(kind.String()) + " reaches an entry of another name"; !strings.Contains(err.Error(), says) {
			t.Errorf("CheckLayout's error %q does not say %s", err, says)
		}
	}
}

// TestLayoutAliasInPlace checks an entry whose name differs from a kind
// folder's by more than letter case, which a disk may still take for the
// folder (proposed F-198; finding alias-beyond-letter-case-never-named of
// the check of the design of the owner's decision on the slice 4 plan's
// Q30, and the main Claude session's decision on it): with the aliases
// "ke‌ys", "pa‌cks" and "lo‌g" in the vault folder, each
// holding a file where its kind's folder would, and no folder of an exact
// name. On a disk that takes them for keys, packs and log, as Mac OS
// Extended does, the layout check names each folder as reaching an entry of
// another name (CheckLayout), and each call reads and writes through them,
// as through a case variant on a disk that ignores letter case, before the
// check names them and after (checkReadThrough): the residual stated beside
// proposed F-198, which the engine, told by the check at the start of each
// operation, ends. On a disk that tells them apart, as the macOS disk this
// test was written on does (APFS), they are entries of other names, which a
// reader ignores (F-011): the check passes, a reader finds nothing of any
// kind, and PutNew makes the real folders beside them, which keep their
// files. And on every disk, with the look-up of each folder's name standing
// in for a disk that takes the aliases for the folders (lookUpEntry), the
// check names each folder so.
// Rules: F-198, F-011.
// Break it by: in readLayout, drop the look-up of each folder's exact name
// (the check then names nothing with the look-up standing in for such a
// disk, on every disk, and nothing on a disk that takes the aliases for the
// folders).
func TestLayoutAliasInPlace(t *testing.T) {
	ctx := context.Background()
	f := newFolder(t)
	for kind, a := range aliases {
		writeAt(t, filepath.Join(f.Root(), a, filepath.FromSlash(layoutFiles[kind][0])), "planted")
	}
	err := f.CheckLayout(ctx)
	if taken := takenFor(t, f); len(taken) != 0 {
		t.Log("the temporary folders' disk takes the aliases for keys, packs and log: each call reads and writes them as the folders; only a layout check names them")
		checkAliasesNamed(t, err)
		for kind, a := range aliases {
			checkReadThrough(t, f, kind, a)
		}
		checkAliasesNamed(t, f.CheckLayout(ctx))
	} else {
		t.Log("the temporary folders' disk tells the aliases from keys, packs and log: they are entries of other names")
		if err != nil {
			t.Fatalf("CheckLayout with the aliases, entries of other names: %v, want nil", err)
		}
		for kind, names := range layoutFiles {
			if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 0 {
				t.Errorf("List %v with only its alias there = %v, %v; want nothing", kind, items, err)
			}
			if rc, err := f.Get(ctx, kind, names[0]); !errors.Is(err, fs.ErrNotExist) {
				if err == nil {
					rc.Close()
				}
				t.Errorf("Get %v %s with only its alias there: %v, want fs.ErrNotExist", kind, names[0], err)
			}
			if err := put(f, kind, names[1], []byte("new bytes")); err != nil {
				t.Fatalf("PutNew %v %s with only its alias there: %v", kind, names[1], err)
			}
			if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 1 || items[0].Name != names[1] {
				t.Errorf("List %v once PutNew made its folder = %v, %v; want only %s", kind, items, err, names[1])
			}
			if got := string(mustRead(t, f, aliases[kind]+"/"+names[0])); got != "planted" {
				t.Errorf("the alias of %v holds %q, want the planted file", kind, got)
			}
			if _, err := os.Lstat(filepath.Join(f.Root(), aliases[kind], filepath.FromSlash(names[1]))); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("PutNew %v %s wrote in its alias (%v)", kind, names[1], err)
			}
		}
		if err := f.CheckLayout(ctx); err != nil {
			t.Fatalf("CheckLayout with the real folders beside the aliases: %v, want nil", err)
		}
	}

	t.Run("a look-up standing in for such a disk", func(t *testing.T) {
		f := newFolder(t)
		for kind, a := range aliases {
			writeAt(t, filepath.Join(f.Root(), a, filepath.FromSlash(layoutFiles[kind][0])), "planted")
		}
		lookUpAliases(t, f)
		checkAliasesNamed(t, f.CheckLayout(ctx))
	})
}
