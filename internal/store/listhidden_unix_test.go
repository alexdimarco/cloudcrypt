// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestListEachHiddenUnixEntries checks the listing that also names hidden
// files (HiddenLister; decision J99 of 2026-12-31, point 3) on the entries
// that Unix lets any user make: in a shard folder of log/, a hidden
// symbolic link to a file, one to a folder, and a hidden named pipe are
// never named, since only regular files are, and the listing never waits
// on the pipe; the hidden regular file beside them is named, and fn is
// handed exactly what ListEach hands it (F-017).
// Rules: F-017.
// Break it by: name every entry whose name begins with ".", whatever its
// type.
func TestListEachHiddenUnixEntries(t *testing.T) {
	f := newFolder(t)
	root := f.Root()
	hash := strings.Repeat("cd", 16)
	dir := filepath.Join(root, "log", "cd")
	writeAt(t, filepath.Join(dir, hash+".ccj"), "a segment's name")
	writeAt(t, filepath.Join(dir, ".plain"), "a hidden regular file")
	plantLink(t, filepath.Join(dir, "."+hash+".ccj.icloud"), filepath.Join(dir, hash+".ccj"))
	plantLink(t, filepath.Join(dir, ".dirlink"), dir)
	if err := syscall.Mkfifo(filepath.Join(dir, ".pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	items, hidden := listEachHiddenAll(t, f, KindSegment, "cd")
	each, _ := listEachAll(t, f, KindSegment, "cd")
	if i := firstDifference(items, each); i >= 0 {
		t.Errorf("ListEachHidden hands fn %d items, ListEach %d; first difference at sorted index %d", len(items), len(each), i)
	}
	if want := []string{"cd/.plain"}; !slices.Equal(hidden, want) {
		t.Errorf("ListEachHidden names the hidden entries %q; want only the regular file %q, never a link or a pipe", hidden, want)
	}
}
