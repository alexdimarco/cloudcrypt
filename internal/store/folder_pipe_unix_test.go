// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestFolderNeverWaitsOnAPipe checks that the folder store, the reader of
// the engine, never waits on a named pipe in the vault folder (F-195): a
// pipe in place of keys/ makes List fail at once, and a pipe under a key
// file's name makes Get refuse it as not a regular file (F-017).
// Rules: F-017, F-195.
// Break it by: in openRegular, drop the IsRegular check before the open and
// the O_NONBLOCK flag, so Get waits on the pipe; or in kindDir, take an
// entry of the kind folder's exact name that is neither a folder nor a link
// for no folder, so List of keys/ as a pipe gives no error.
func TestFolderNeverWaitsOnAPipe(t *testing.T) {
	v := newInspVault(t)
	name := v.keyFile[len("keys/"):]
	pipe := inspSwapForPipe(t, v, v.keyFile)
	var err error
	inspWaitFor(t, "Get of a named pipe", []string{pipe}, func() {
		var rc interface{ Close() error }
		rc, err = v.folder.Get(context.Background(), KindKey, name)
		if err == nil {
			rc.Close()
		}
	})
	if !errors.Is(err, ErrNotRegular) {
		t.Errorf("Get of a named pipe: %v, want ErrNotRegular", err)
	}

	pipe = inspSwapForPipe(t, v, "keys")
	var items []Item
	inspWaitFor(t, "List of keys/ as a named pipe", []string{pipe}, func() {
		items, err = v.folder.List(context.Background(), KindKey, "")
	})
	if err == nil || len(items) != 0 {
		t.Errorf("List of keys/ as a named pipe: %v, %v; want an error and no item", items, err)
	}
}

// TestFolderListNeverWaitsOnASwappedPipe checks F-195's case of a pipe
// swapped in after the reader looked: keys/ is a real folder when List
// looks at the vault folder, and is swapped for a named pipe before List
// reads it. List must fail at once, with no item, not wait on the pipe.
// Rules: F-017, F-195.
// Break it by: make readFolder open the folder with os.Open and
// (*os.File).ReadDir, an open that waits on a named pipe.
func TestFolderListNeverWaitsOnASwappedPipe(t *testing.T) {
	v := newInspVault(t)
	pipe := v.path("keys")
	read := readFolder
	t.Cleanup(func() { readFolder = read })
	swapped := false
	readFolder = func(dir string) ([]os.DirEntry, error) {
		if !swapped && filepath.Clean(dir) == filepath.Clean(pipe) {
			swapped = true
			inspSwapForPipe(t, v, "keys")
		}
		return read(dir)
	}
	var items []Item
	var err error
	inspWaitFor(t, "List of keys/ swapped for a named pipe after the look", []string{pipe}, func() {
		items, err = v.folder.List(context.Background(), KindKey, "")
	})
	if !swapped {
		t.Fatal("List never read keys/, so the pipe was never swapped in")
	}
	if err == nil || len(items) != 0 {
		t.Errorf("List of keys/ swapped for a named pipe: %v, %v; want an error and no item", items, err)
	}
}
