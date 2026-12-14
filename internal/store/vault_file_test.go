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
	"strings"
	"syscall"
	"testing"
	"time"
)

// asWindows turns an error that says a path runs through something that is
// not a folder, as Unix says of a path through a file (ENOTDIR), into one
// that says the path is not found, which fs.ErrNotExist matches, as Windows
// says of it [recall: Windows not run; Go 1.26 calls ERROR_PATH_NOT_FOUND
// ENOTDIR on Windows and counts it as fs.ErrNotExist].
func asWindows(err error) error {
	var pe *fs.PathError
	if errors.Is(err, syscall.ENOTDIR) && errors.As(err, &pe) {
		return &fs.PathError{Op: pe.Op, Path: pe.Path, Err: syscall.ENOENT}
	}
	return err
}

// windowsLookUps makes the store's look-ups and readings of entries below
// the vault folder (lookUpEntry, openVaultFolder, openFolderToList and
// readFolder) give their errors as Windows does (asWindows) until the test
// ends. Before a folder below the vault folder is opened or read, each
// calls before(path) when before is not nil.
func windowsLookUps(t *testing.T, before func(path string)) {
	t.Helper()
	look, vault, open, read := lookUpEntry, openVaultFolder, openFolderToList, readFolder
	t.Cleanup(func() { lookUpEntry, openVaultFolder, openFolderToList, readFolder = look, vault, open, read })
	lookUpEntry = func(p string) (fs.FileInfo, error) {
		fi, err := look(p)
		return fi, asWindows(err)
	}
	openVaultFolder = func(root string) (*os.File, error) {
		d, err := vault(root)
		return d, asWindows(err)
	}
	openFolderToList = func(dir string) (*os.File, error) {
		if before != nil {
			before(dir)
		}
		d, err := open(dir)
		return d, asWindows(err)
	}
	readFolder = func(dir string) ([]os.DirEntry, error) {
		if before != nil {
			before(dir)
		}
		entries, err := read(dir)
		return entries, asWindows(err)
	}
}

// replaceByFile moves the vault folder root aside, to the name it returns,
// and writes a file at its path.
func replaceByFile(t *testing.T, root string) string {
	t.Helper()
	aside := root + ", moved aside"
	if err := os.Rename(root, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root, []byte("a file in place of the vault folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	return aside
}

// TestVaultFolderReplacedByFile checks that a vault folder that a file has
// replaced while the store is in use is an error at every call, never a
// vault folder whose kind folders list as empty or whose files are not
// there yet (F-011), on Windows too, which says that the path of an entry
// below it is not found, where Unix says that the path runs through
// something that is not a folder (finding
// vault-folder-replaced-by-file-reads-empty-on-windows of
// the check of the design of the owner's decision on the slice 4 plan's
// Q30, and the main Claude session's decision on it). The store's look-ups
// and readings below the vault folder give their errors as Windows does
// (windowsLookUps). With keys/, packs/ and log/ each holding a file, the
// vault folder is moved aside and a file is put at its path: List, List of
// a shard, ListEach, ShardTimesEach, Get, GetRange, PutNew and CheckLayout
// of each kind then fail, Get and GetRange with an error that
// fs.ErrNotExist does not match, CheckLayout with one that is not
// ErrLayout, and neither the file nor the folder moved aside changes.
// Rules: F-011.
// Break it by: in vaultFolderThere, take a vault folder that is there for a
// folder whatever it is (a reader's calls then succeed with nothing, and
// Get and GetRange say the file is not there yet).
func TestVaultFolderReplacedByFile(t *testing.T) {
	ctx := t.Context()
	f := newFolder(t)
	for kind, names := range layoutFiles {
		if err := put(f, kind, names[0], []byte("real")); err != nil {
			t.Fatal(err)
		}
	}
	windowsLookUps(t, nil)
	aside := replaceByFile(t, f.Root())
	behind := layoutTree(t, aside)
	for _, kind := range layoutKinds {
		names := layoutFiles[kind]
		if items, err := f.List(ctx, kind, ""); err == nil {
			t.Errorf("List %v with a file in place of the vault folder = %v, nil; want an error", kind, items)
		}
		if err := f.ListEach(ctx, kind, "", func([]Item) error { return nil }); err == nil {
			t.Errorf("ListEach %v with a file in place of the vault folder gives nil; want an error", kind)
		}
		if shard, _, ok := strings.Cut(names[0], "/"); ok {
			if items, err := f.List(ctx, kind, shard); err == nil {
				t.Errorf("List %v shard %s with a file in place of the vault folder = %v, nil; want an error", kind, shard, items)
			}
			if err := f.ShardTimesEach(ctx, kind, func(string, time.Time) error { return nil }); err == nil {
				t.Errorf("ShardTimesEach %v with a file in place of the vault folder gives nil; want an error", kind)
			}
		}
		for _, get := range []struct {
			name string
			call func() (io.ReadCloser, error)
		}{
			{"Get", func() (io.ReadCloser, error) { return f.Get(ctx, kind, names[0]) }},
			{"GetRange", func() (io.ReadCloser, error) { return f.GetRange(ctx, kind, names[0], 0, 1) }},
		} {
			rc, err := get.call()
			switch {
			case err == nil:
				rc.Close()
				t.Errorf("%s %v %s with a file in place of the vault folder succeeded; want an error", get.name, kind, names[0])
			case errors.Is(err, fs.ErrNotExist):
				t.Errorf("%s %v %s with a file in place of the vault folder: %v, which says the file is not there yet; want an error that does not", get.name, kind, names[0], err)
			}
		}
		if err := put(f, kind, names[1], []byte("new")); err == nil {
			t.Errorf("PutNew %v %s with a file in place of the vault folder succeeded; want an error", kind, names[1])
		}
	}
	if err := f.CheckLayout(ctx); err == nil || errors.Is(err, ErrLayout) {
		t.Errorf("CheckLayout with a file in place of the vault folder: %v; want an error that is not ErrLayout", err)
	}
	if b, err := os.ReadFile(f.Root()); err != nil || string(b) != "a file in place of the vault folder" {
		t.Errorf("the file in place of the vault folder holds %q, %v; want it unchanged", b, err)
	}
	if got := layoutTree(t, aside); !maps.Equal(got, behind) {
		t.Errorf("the vault folder moved aside changed:\n%v\nwant:\n%v", got, behind)
	}
}
