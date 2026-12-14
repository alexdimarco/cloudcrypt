// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package store

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// countVaultReads wraps openVaultFolder until the test ends, and returns a
// function that gives how many readings of the vault folder's own entries
// began since it was last called.
func countVaultReads(t *testing.T) func() int {
	t.Helper()
	open := openVaultFolder
	t.Cleanup(func() { openVaultFolder = open })
	n := 0
	openVaultFolder = func(root string) (*os.File, error) {
		n++
		return open(root)
	}
	return func() int {
		got := n
		n = 0
		return got
	}
}

// storeCall is one call a store makes on a kind, for the tests of this
// file, which count what each reads.
type storeCall struct {
	name string
	call func(f *Folder, kind Kind) error
}

// readerCalls are the calls a reader makes on a kind, each on the first
// name of layoutFiles where it names a file, its error returned. A sharded
// kind's calls of one shard and ShardTimesEach are left out for keys/.
func readerCalls(t *testing.T) []storeCall {
	ctx := t.Context()
	read := func(rc io.ReadCloser, err error) error {
		if err == nil {
			_, err = io.ReadAll(rc)
			rc.Close()
		}
		return err
	}
	return []storeCall{
		{"List", func(f *Folder, kind Kind) error { _, err := f.List(ctx, kind, ""); return err }},
		{"List of a shard", func(f *Folder, kind Kind) error {
			shard, _, ok := strings.Cut(layoutFiles[kind][0], "/")
			if !ok {
				return nil
			}
			_, err := f.List(ctx, kind, shard)
			return err
		}},
		{"ListEach", func(f *Folder, kind Kind) error {
			return f.ListEach(ctx, kind, "", func([]Item) error { return nil })
		}},
		{"ShardTimesEach", func(f *Folder, kind Kind) error {
			if kind == KindKey {
				return nil
			}
			return f.ShardTimesEach(ctx, kind, func(string, time.Time) error { return nil })
		}},
		{"Get", func(f *Folder, kind Kind) error { return read(f.Get(ctx, kind, layoutFiles[kind][0])) }},
		{"GetRange", func(f *Folder, kind Kind) error { return read(f.GetRange(ctx, kind, layoutFiles[kind][0], 0, 1)) }},
	}
}

// TestVaultFolderReadOnlyAtLayoutCheck checks the cost side of the owner's
// decision on the slice 4 plan's Q30 (its choice (a)), by counting the
// readings of the vault folder's own entries, whose number a writer of the
// folder with no key chooses (finding store-calls-read-vault-top-level-whole
// of the review of slice 4's part B1). No call of a reader reads them,
// List, ListEach, ShardTimesEach, Get or GetRange, whether its kind's
// folder is absent or there; PutNew reads them once when its kind's folder
// is absent, before it makes it, and not once it is there; CheckLayout
// reads them once for the three folders. Before the decision, every one of
// these calls read them, and CheckLayout three times.
// Rules: F-198, F-011.
// Break it by: in kindDir, read the vault folder's entries (readLayout)
// before the look-up, as each call did before the decision.
func TestVaultFolderReadOnlyAtLayoutCheck(t *testing.T) {
	reads := countVaultReads(t)
	f := newFolder(t)
	calls := readerCalls(t)
	for _, kind := range layoutKinds {
		names := layoutFiles[kind]
		for _, c := range calls {
			if err := c.call(f, kind); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s of %v with no %v folder: %v", c.name, kind, kind, err)
			}
			if n := reads(); n != 0 {
				t.Errorf("%s of %v with no %v folder read the vault folder's entries %d times, want none", c.name, kind, kind, n)
			}
		}
		if err := put(f, kind, names[0], []byte("first")); err != nil {
			t.Fatal(err)
		}
		if n := reads(); n != 1 {
			t.Errorf("PutNew of %v with no %v folder read the vault folder's entries %d times, want once, before it made the folder", kind, kind, n)
		}
		for _, c := range calls {
			if err := c.call(f, kind); err != nil {
				t.Fatalf("%s of %v: %v", c.name, kind, err)
			}
			if n := reads(); n != 0 {
				t.Errorf("%s of %v with its folder there read the vault folder's entries %d times, want none", c.name, kind, n)
			}
		}
		if err := put(f, kind, names[1], []byte("second")); err != nil {
			t.Fatal(err)
		}
		if n := reads(); n != 0 {
			t.Errorf("PutNew of %v with its folder there read the vault folder's entries %d times, want none", kind, n)
		}
	}
	if err := f.CheckLayout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := reads(); n != 1 {
		t.Errorf("CheckLayout read the vault folder's entries %d times, want once for the three folders", n)
	}
}

// TestLayoutLinkSwappedInFoundAtNextCall checks what the owner's decision
// on the slice 4 plan's Q30 (its choice (a)) keeps at every store call: a
// link that comes to stand in a kind folder's place while the vault folder
// is in use is found by the next call, not at the next layout check
// (proposed F-198). With real keys/, packs/ and log/, each holding a file
// that List finds, each folder is moved aside and a link to it is put at
// its name (a symbolic link on Unix, a junction on Windows). With no
// layout check between, List, ListEach, ShardTimesEach, Get and GetRange
// of each kind then find nothing through the link, PutNew refuses with
// ErrLayout naming it, and nothing is written behind it.
// Rules: F-198, F-017.
// Break it by: in lookKind, keep in the Folder each kind's state once it
// is found to be the real folder, and look its name up again only while it
// is not.
func TestLayoutLinkSwappedInFoundAtNextCall(t *testing.T) {
	ctx := t.Context()
	f := newFolder(t)
	for kind, names := range layoutFiles {
		if err := put(f, kind, names[0], []byte("real")); err != nil {
			t.Fatal(err)
		}
		if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 1 {
			t.Fatalf("List %v = %v, %v; want %s", kind, items, err, names[0])
		}
	}
	aside := map[Kind]string{}
	for kind := range layoutFiles {
		aside[kind] = filepath.Join(f.Root(), kind.String()+", moved aside")
		if err := os.Rename(filepath.Join(f.Root(), kind.String()), aside[kind]); err != nil {
			t.Fatal(err)
		}
		plantLink(t, filepath.Join(f.Root(), kind.String()), aside[kind])
	}
	behind := layoutTree(t, f.Root())
	for _, kind := range layoutKinds {
		for _, c := range readerCalls(t) {
			err := c.call(f, kind)
			switch c.name {
			case "Get", "GetRange":
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s of %v through a link in its folder's place: %v, want fs.ErrNotExist", c.name, kind, err)
				}
			default:
				if err != nil {
					t.Errorf("%s of %v through a link in its folder's place: %v", c.name, kind, err)
				}
			}
		}
		if items, err := f.List(ctx, kind, ""); err != nil || len(items) != 0 {
			t.Errorf("List %v through a link in its folder's place = %v, %v; want nothing", kind, items, err)
		}
		var handed []Item
		if err := f.ListEach(ctx, kind, "", func(b []Item) error { handed = append(handed, b...); return nil }); err != nil || len(handed) != 0 {
			t.Errorf("ListEach %v through a link in its folder's place hands over %v, %v; want nothing", kind, handed, err)
		}
		if kind != KindKey {
			if times, err := f.ShardTimes(ctx, kind); err != nil || len(times) != 0 {
				t.Errorf("ShardTimes %v through a link in its folder's place = %v, %v; want no shard", kind, times, err)
			}
		}
		err := put(f, kind, layoutFiles[kind][1], []byte("new"))
		if !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote(kind.String())) {
			t.Errorf("PutNew %v through a link in its folder's place: %v, want ErrLayout naming %q", kind, err, kind.String())
		}
	}
	if after := layoutTree(t, f.Root()); !maps.Equal(after, behind) {
		t.Fatalf("the vault folder or a folder behind a link changed:\n%v\nwant:\n%v", after, behind)
	}
}

// TestLayoutCaseVariantFoundAtNextCheck checks where the owner's decision
// on the slice 4 plan's Q30 (its choice (a)) finds a case variant that
// comes to stand in a kind folder's place while the vault folder is in use:
// at the next layout check, which the engine asks at the start of its next
// Open, refresh, Unlock or Create, on every disk (proposed F-198). With
// real keys/, packs/ and log/, each holding a file, the check passes; then
// log/ is renamed "LOG", through a name of another spelling, so that no
// rename only changes letter case. A store call before the next check looks
// up only the exact name: on a disk that tells letter case apart it finds
// no log/, and List of log/ lists nothing; on one that ignores letter case
// it reads "LOG" as log/, and List lists the file, the stated residual
// beside proposed F-198. The next check names "LOG" for log/ alone, and
// once "LOG" is renamed back to "log" the check passes again and List lists
// the file.
// Rules: F-198, F-011.
// Break it by: keep the result of a Folder's first CheckLayout, and give
// it again at each later call (red on every disk: "LOG" is not named).
func TestLayoutCaseVariantFoundAtNextCheck(t *testing.T) {
	ctx := t.Context()
	f := newFolder(t)
	for kind, names := range layoutFiles {
		if err := put(f, kind, names[0], []byte("real")); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.CheckLayout(ctx); err != nil {
		t.Fatalf("CheckLayout with the real folders: %v, want nil", err)
	}
	rename := func(from, to string) {
		t.Helper()
		if err := os.Rename(filepath.Join(f.Root(), from), filepath.Join(f.Root(), to)); err != nil {
			t.Fatal(err)
		}
	}
	rename("log", "log, moved aside")
	rename("log, moved aside", "LOG")
	items, err := f.List(ctx, KindSegment, "")
	if tellsCase(t) {
		if err != nil || len(items) != 0 {
			t.Errorf("List log with LOG in its place, on a disk that tells letter case apart = %v, %v; want nothing", items, err)
		}
	} else if err != nil || len(items) != 1 || items[0].Name != layoutFiles[KindSegment][0] {
		t.Errorf("List log with LOG in its place, on a disk that ignores letter case, before the next layout check = %v, %v; want %s read through LOG", items, err, layoutFiles[KindSegment][0])
	}
	err = f.CheckLayout(ctx)
	if !errors.Is(err, ErrLayout) {
		t.Fatalf("CheckLayout with LOG in place of log: %v, want ErrLayout", err)
	}
	if got, want := layoutErrors(t, err), map[Kind]string{KindSegment: "LOG"}; !maps.Equal(got, want) {
		t.Fatalf("CheckLayout with LOG in place of log gives the LayoutErrors %v, want %v", got, want)
	}
	rename("LOG", "log, moved aside")
	rename("log, moved aside", "log")
	if err := f.CheckLayout(ctx); err != nil {
		t.Fatalf("CheckLayout once log is put right: %v, want nil", err)
	}
	if items, err := f.List(ctx, KindSegment, ""); err != nil || len(items) != 1 {
		t.Fatalf("List log once it is put right = %v, %v; want %s", items, err, layoutFiles[KindSegment][0])
	}
}
