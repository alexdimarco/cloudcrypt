// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestPutNewWindowsHasNoLinkFallback checks that on Windows a file system
// without the create-only move makes PutNew refuse with
// ErrCreateOnlyUnsupported, never trying a hard link, creating nothing and
// leaving no temporary file.
// Rules: F-157.
// Break it by: set linkFallback to true on every system.
func TestPutNewWindowsHasNoLinkFallback(t *testing.T) {
	withSeams(t)
	renameExclusive = func(string, string) error { return errNoExclusiveRename }
	linked := false
	linkFile = func(string, string) error { linked = true; return nil }
	f := newFolder(t)
	if err := put(f, KindPack, "ab/x.ccp", []byte("x")); !errors.Is(err, ErrCreateOnlyUnsupported) {
		t.Fatalf("got %v, want ErrCreateOnlyUnsupported", err)
	}
	if linked {
		t.Fatal("PutNew tried a hard link on Windows")
	}
	if _, err := os.Lstat(filepath.Join(f.Root(), "packs", "ab", "x.ccp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was created (%v)", err)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestClassifyRenameErrWindows checks which MoveFileEx errors mean the file
// system cannot do a create-only move, so PutNew refuses (F-157):
// ERROR_NOT_SUPPORTED and ERROR_INVALID_FUNCTION. A taken name still reads
// as fs.ErrExist and any other error is returned as itself.
// Rules: F-154, F-157.
// Break it by: in classifyRenameErr, return err unchanged.
func TestClassifyRenameErrWindows(t *testing.T) {
	if err := classifyRenameErr(nil); err != nil {
		t.Fatalf("no error: got %v", err)
	}
	for _, e := range []error{windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_FUNCTION} {
		if err := classifyRenameErr(&os.LinkError{Op: "rename", Old: "a", New: "b", Err: e}); err != errNoExclusiveRename {
			t.Fatalf("%v: got %v, want errNoExclusiveRename", e, err)
		}
	}
	err := classifyRenameErr(&os.LinkError{Op: "rename", Old: "a", New: "b", Err: windows.ERROR_ALREADY_EXISTS})
	if !errors.Is(err, fs.ErrExist) || errors.Is(err, errNoExclusiveRename) {
		t.Fatalf("ERROR_ALREADY_EXISTS: got %v, want an exists error", err)
	}
	err = classifyRenameErr(windows.ERROR_ACCESS_DENIED)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, errNoExclusiveRename) {
		t.Fatalf("ERROR_ACCESS_DENIED: got %v, want it as itself", err)
	}
}
