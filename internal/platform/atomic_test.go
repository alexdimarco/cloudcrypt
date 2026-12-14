// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package platform

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
)

// recordFlushes replaces fsyncDir with a hook that records each folder it is
// asked to flush and returns ret, and restores it at test end.
func recordFlushes(t *testing.T, ret error) *[]string {
	t.Helper()
	orig := fsyncDir
	var dirs []string
	fsyncDir = func(dir string) error { dirs = append(dirs, dir); return ret }
	t.Cleanup(func() { fsyncDir = orig })
	return &dirs
}

// TestWriteFileAtomicSucceedsWhenDirFsyncUnsupported checks that a folder
// flush that fails after the publishing rename does not turn an
// already-durable write into a reported failure. On file systems where a
// folder flush is unsupported (some FUSE or network mounts) fsyncDir returns
// EINVAL or ENOTSUP; the file is already renamed into place, so
// WriteFileAtomic reports success and the bytes are on disk. The write also
// creates a parent folder, so the flush of that folder's parent fails too.
// Break it by: in WriteFileAtomic, return every fsyncDir error, the
// unsupported ones included.
func TestWriteFileAtomicSucceedsWhenDirFsyncUnsupported(t *testing.T) {
	dirs := recordFlushes(t, syscall.EINVAL)

	p := filepath.Join(t.TempDir(), "sub", "durable.bin")
	want := []byte("payload-that-is-already-durable")
	if err := WriteFileAtomic(p, want, 0o600); err != nil {
		t.Fatalf("WriteFileAtomic must succeed after a durable rename even when the folder flush is unsupported; got %v", err)
	}
	if len(*dirs) == 0 {
		t.Fatal("fsyncDir was never exercised; the durable path did not run")
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("published file not readable: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("published file content = %q, want %q", got, want)
	}
}

// TestWriteFileAtomicFlushesNewParentFolders checks that when WriteFileAtomic
// creates missing parent folders it also flushes the parent of each folder it
// created, so the new folder entries survive a crash, and then flushes the
// file's own folder (design 6.1 principle 1, the newly created parent folder
// it names). A write into base/a/b/file, where a and b are new, must flush
// base, then base/a, then base/a/b, each exactly once. A second write into the
// now existing folder flushes only base/a/b.
// Break it by: in WriteFileAtomic, skip the flushes of the new folders'
// parents.
func TestWriteFileAtomicFlushesNewParentFolders(t *testing.T) {
	base := t.TempDir()
	a := filepath.Join(base, "a")
	b := filepath.Join(a, "b")
	p := filepath.Join(b, "file")

	dirs := recordFlushes(t, nil)
	if err := WriteFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if want := []string{base, a, b}; !slices.Equal(*dirs, want) {
		t.Fatalf("flushed folders = %q, want %q", *dirs, want)
	}

	*dirs = nil
	if err := WriteFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if want := []string{b}; !slices.Equal(*dirs, want) {
		t.Fatalf("flushed folders on rewrite = %q, want %q", *dirs, want)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "two" {
		t.Fatalf("rewrite: content %q, err %v; want %q", got, err, "two")
	}
}

// TestWriteFileAtomicLeavesNoTempOnFailedRename checks that when the rename
// fails, WriteFileAtomic returns the error, removes its temporary file and
// does not flush the folder, so nothing half-written stays behind.
// Break it by: in WriteFileAtomic, set ok = true before the rename.
func TestWriteFileAtomicLeavesNoTempOnFailedRename(t *testing.T) {
	fail := errors.New("rename refused")
	withRenameSeam(t, nil)
	renameFn = func(_, _ string) error { return fail }
	dirs := recordFlushes(t, nil)

	dir := t.TempDir()
	if err := WriteFileAtomic(filepath.Join(dir, "f"), []byte("x"), 0o600); !errors.Is(err, fail) {
		t.Fatalf("expected the rename error, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("folder not empty after a failed write: %v", entries)
	}
	if len(*dirs) != 0 {
		t.Fatalf("flushed %q after a failed rename", *dirs)
	}
}

// TestWriteFileAtomicFailsOnFolderFlushError checks that a real error from a
// folder flush, such as EIO from the disk, is reported, both for the flush of
// the file's folder after the rename and for the flush of a new folder's
// parent. Until the folder is flushed a crash can undo the rename, so the
// write is not durable and must not report success (design 6.1 principle 1).
// Only the errors that say a folder flush is unsupported are ignored.
// Break it by: in WriteFileAtomic, ignore every fsyncDir error.
func TestWriteFileAtomicFailsOnFolderFlushError(t *testing.T) {
	orig := fsyncDir
	t.Cleanup(func() { fsyncDir = orig })

	dir := t.TempDir()
	fsyncDir = func(d string) error {
		if d == dir {
			return syscall.EIO
		}
		return nil
	}
	if err := WriteFileAtomic(filepath.Join(dir, "f"), []byte("x"), 0o600); !errors.Is(err, syscall.EIO) {
		t.Fatalf("flush of the file's folder failed with EIO; WriteFileAtomic returned %v, want EIO", err)
	}

	base := t.TempDir()
	p := filepath.Join(base, "new", "f")
	fsyncDir = func(d string) error {
		if d == base {
			return syscall.EIO
		}
		return nil
	}
	if err := WriteFileAtomic(p, []byte("x"), 0o600); !errors.Is(err, syscall.EIO) {
		t.Fatalf("flush of a new folder's parent failed with EIO; WriteFileAtomic returned %v, want EIO", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file published although its new folder was not flushed: %v", err)
	}

	for _, unsupported := range []error{syscall.EINVAL, syscall.ENOTSUP, syscall.EOPNOTSUPP} {
		fsyncDir = func(string) error { return unsupported }
		if err := WriteFileAtomic(filepath.Join(t.TempDir(), "sub", "f"), []byte("x"), 0o600); err != nil {
			t.Fatalf("unsupported folder flush (%v) must be ignored, got %v", unsupported, err)
		}
	}
}

// TestWriteFileAtomicSyncsBeforeRename checks the crash ordering of the
// temporary file: its mode is set before it is flushed, and it is flushed
// before the rename publishes it, so a crash never leaves a published file
// with unflushed bytes or mode (design 6.1 principle 1). A flush error fails
// the write and removes the temporary file.
// Break it by: in WriteFileAtomic, delete the syncFile call, or move the
// Chmod below it.
func TestWriteFileAtomicSyncsBeforeRename(t *testing.T) {
	withRenameSeam(t, nil)
	origSync := syncFile
	t.Cleanup(func() { syncFile = origSync })

	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	var events []string
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, "sync "+fi.Mode().Perm().String())
		return origSync(f)
	}
	renameFn = func(oldpath, newpath string) error {
		events = append(events, "rename")
		return os.Rename(oldpath, newpath)
	}
	if err := WriteFileAtomic(p, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Windows keeps no Unix permission bits: a file that is not read-only
	// always shows -rw-rw-rw- there, so only the order is checked on Windows.
	mode := "-rw-r-----"
	if runtime.GOOS == "windows" {
		mode = "-rw-rw-rw-"
	}
	if want := []string{"sync " + mode, "rename"}; !slices.Equal(events, want) {
		t.Fatalf("events = %q, want %q", events, want)
	}

	fail := errors.New("flush failed")
	syncFile = func(*os.File) error { return fail }
	q := filepath.Join(dir, "g")
	if err := WriteFileAtomic(q, []byte("y"), 0o600); !errors.Is(err, fail) {
		t.Fatalf("expected the flush error, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "f" {
		t.Fatalf("folder after a failed flush = %v, want only f", entries)
	}
}

// TestWriteFileAtomicRefusesFolderPath checks that a path whose last element
// is empty or "." is refused before anything is created, so no folder is left
// behind by a write that could never publish a file.
// Break it by: in WriteFileAtomic, drop the check of the last path element.
func TestWriteFileAtomicRefusesFolderPath(t *testing.T) {
	base := t.TempDir()
	sep := string(filepath.Separator)
	for _, p := range []string{
		filepath.Join(base, "trail") + sep,
		filepath.Join(base, "dot") + sep + ".",
		filepath.Join(base, "dots") + sep + "..",
		"",
	} {
		if err := WriteFileAtomic(p, []byte("x"), 0o600); err == nil {
			t.Errorf("WriteFileAtomic(%q) = nil, want refusal", p)
		}
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("refused writes left %v behind", entries)
	}
}
