// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !windows

package platform

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestFsyncDirCalledAfterRenameForFileFolder checks that on unix
// WriteFileAtomic flushes the file's own folder, through the real fsyncDir,
// and only after the rename has published the file (design 6.1 principle 1).
// Break it by: move the fsyncDir call in WriteFileAtomicFunc above the
// rename, or delete it.
func TestFsyncDirCalledAfterRenameForFileFolder(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.bin")

	orig := fsyncDir
	var dirs []string
	var publishedAtFlush bool
	fsyncDir = func(d string) error {
		dirs = append(dirs, d)
		if d == dir {
			_, err := os.Stat(p)
			publishedAtFlush = err == nil
		}
		return orig(d)
	}
	t.Cleanup(func() { fsyncDir = orig })

	if err := WriteFileAtomic(p, []byte("durable-"), 0o600); err != nil {
		t.Fatal(err)
	}
	var flushed bool
	for _, d := range dirs {
		if d == dir {
			flushed = true
		}
	}
	if !flushed {
		t.Fatalf("expected a flush of the file's folder %s; dirs=%v", dir, dirs)
	}
	if !publishedAtFlush {
		t.Fatal("the file's folder was flushed before the rename published the file")
	}
}

// TestSyncDirFlushesFolder checks that SyncDir flushes an existing folder
// without error and reports a folder that does not exist, so the unix flush
// really opens the folder.
// Break it by: make the unix fsyncDir return nil without opening the folder.
func TestSyncDirFlushesFolder(t *testing.T) {
	dir := t.TempDir()
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir on an existing folder: %v", err)
	}
	if err := SyncDir(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatal("SyncDir on a missing folder must report an error on unix")
	}
}

// TestWriteFileAtomicModes checks that the published file has the requested
// permission bits and that a missing parent folder is created with no group or
// other access (mode 0700, design 8.6).
// Break it by: drop tmp.Chmod(perm) in WriteFileAtomicFunc, or create
// parent folders with 0o755.
func TestWriteFileAtomicModes(t *testing.T) {
	sub := filepath.Join(t.TempDir(), "new")
	p := filepath.Join(sub, "f")
	if err := WriteFileAtomic(p, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o640 {
		t.Fatalf("file mode = %v, want 0640", got)
	}
	di, err := os.Stat(sub)
	if err != nil {
		t.Fatal(err)
	}
	if got := di.Mode().Perm(); got&0o077 != 0 {
		t.Fatalf("new folder mode = %v, want no group or other bits (0700)", got)
	}
}

// TestWriteFileAtomicKeepsOnlyPermissionBits checks that WriteFileAtomic sets
// only the permission bits of perm: setuid, setgid and sticky never reach the
// published file, whose mode is set explicitly (design 7.6).
// Break it by: in WriteFileAtomicFunc, pass perm to Chmod without masking it
// with os.ModePerm.
func TestWriteFileAtomicKeepsOnlyPermissionBits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := WriteFileAtomic(p, []byte("x"), 0o750|os.ModeSetuid|os.ModeSetgid|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode(); got != 0o750 {
		t.Fatalf("file mode = %v, want -rwxr-x--- with no special bits", got)
	}
}

// TestWriteFileAtomicFuncModes checks that WriteFileAtomicFunc gives the
// published file the permission bits of perm and only those, as
// WriteFileAtomic does: 0640 stays 0640, and setuid, setgid and sticky are
// dropped from 0750.
// Break it by: in WriteFileAtomicFunc, drop the tmp.Chmod call.
func TestWriteFileAtomicFuncModes(t *testing.T) {
	dir := t.TempDir()
	for i, c := range []struct{ perm, want os.FileMode }{
		{0o640, 0o640},
		{0o750 | os.ModeSetuid | os.ModeSetgid | os.ModeSticky, 0o750},
	} {
		p := filepath.Join(dir, fmt.Sprintf("f%d", i))
		err := WriteFileAtomicFunc(p, c.perm, func(w io.Writer) error {
			_, err := io.WriteString(w, "x")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode(); got != c.want {
			t.Fatalf("perm %v: file mode = %v, want %v", c.perm, got, c.want)
		}
	}
}
