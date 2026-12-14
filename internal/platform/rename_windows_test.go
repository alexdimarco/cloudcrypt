// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build windows

package platform

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestIsRetryableRenameErrorClassifiesWindowsErrnos checks that the errno
// classifier retries exactly the three transient sharing errors and nothing
// else (design 6.1 principle 1).
// Break it by: remove errorLockViolation from the case list in
// isRetryableRenameError.
func TestIsRetryableRenameErrorClassifiesWindowsErrnos(t *testing.T) {
	retry := []syscall.Errno{errorAccessDenied, errorSharingViolation, errorLockViolation}
	for _, e := range retry {
		if !isRetryableRenameError(&os.LinkError{Op: "rename", Err: e}) {
			t.Fatalf("errno %d should be retryable", int(e))
		}
		if !isRetryableRenameError(e) {
			t.Fatalf("bare errno %d should be retryable", int(e))
		}
	}
	notRetry := []error{
		nil,
		errors.New("generic"),
		syscall.Errno(2), // ERROR_FILE_NOT_FOUND
		&os.LinkError{Op: "rename", Err: syscall.Errno(3)},
	}
	for _, e := range notRetry {
		if isRetryableRenameError(e) {
			t.Fatalf("error %v should NOT be retryable", e)
		}
	}
}

// TestWindowsRenamesWriteThrough checks the flags each Windows rename passes
// to MoveFileEx: the create-only rename passes MOVEFILE_WRITE_THROUGH and
// never MOVEFILE_REPLACE_EXISTING, and the replacing rename passes both.
// Rules: F-154, F-182.
// Break it by: drop windows.MOVEFILE_WRITE_THROUGH from RenameNoReplace or
// renameReplace.
func TestWindowsRenamesWriteThrough(t *testing.T) {
	orig := moveFileEx
	t.Cleanup(func() { moveFileEx = orig })
	var got []uint32
	moveFileEx = func(_, _ *uint16, flags uint32) error {
		got = append(got, flags)
		return nil
	}
	if err := RenameNoReplace("a", "b"); err != nil {
		t.Fatal(err)
	}
	if err := renameReplace("a", "b"); err != nil {
		t.Fatal(err)
	}
	want := []uint32{
		windows.MOVEFILE_WRITE_THROUGH,
		windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH,
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("MoveFileEx flags %#x, want %#x", got, want)
	}
}

// writeFiles writes each name's content into dir and returns the paths.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, s := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRenameNoReplaceRefusesTakenName checks, on a real Windows file system,
// that RenameNoReplace moves a file to a free name and refuses a taken one
// with an "exists" error, after one attempt, leaving both files as they were.
// Rules: F-154.
// Break it by: add windows.MOVEFILE_REPLACE_EXISTING to RenameNoReplace's
// flags.
func TestRenameNoReplaceRefusesTakenName(t *testing.T) {
	withRenameSeam(t, nil)
	renameRetryable = isRetryableRenameError
	var sleeps int
	renameSleep = func(time.Duration) { sleeps++ }
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"a": "aaa", "b": "bbb"})
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	if err := RenameNoReplace(a, b); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("rename onto a taken name: got %v, want an exists error", err)
	}
	if sleeps != 0 {
		t.Fatalf("a taken name was retried %d times", sleeps)
	}
	if got, _ := os.ReadFile(b); string(got) != "bbb" {
		t.Fatalf("the taken name now holds %q", got)
	}
	if got, _ := os.ReadFile(a); string(got) != "aaa" {
		t.Fatalf("the source now holds %q", got)
	}
	if err := RenameNoReplace(a, c); err != nil {
		t.Fatalf("rename to a free name: %v", err)
	}
	if got, _ := os.ReadFile(c); string(got) != "aaa" {
		t.Fatalf("the new name holds %q", got)
	}
	if _, err := os.Lstat(a); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the source is still there (%v)", err)
	}
}

// TestRenameReplaceReplaces checks, on a real Windows file system, that the
// write-through replacing rename replaces an existing file, as os.Rename
// does.
// Rules: F-182.
// Break it by: drop windows.MOVEFILE_REPLACE_EXISTING from renameReplace's
// flags.
func TestRenameReplaceReplaces(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"new": "new bytes", "old": "old bytes"})
	if err := renameReplace(filepath.Join(dir, "new"), filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "old")); string(got) != "new bytes" {
		t.Fatalf("target holds %q", got)
	}
}

// TestRenameNoReplaceRetriesSharingViolation checks, on a real Windows file
// system, that RenameNoReplace retries while another handle holds the source
// open with no sharing, and succeeds once that handle closes.
// Rules: F-155.
// Break it by: in retryTransient, return the first error without consulting
// renameRetryable.
func TestRenameNoReplaceRetriesSharingViolation(t *testing.T) {
	withRenameSeam(t, nil)
	renameRetryable = isRetryableRenameError
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"src": "held"})
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	p, err := windows.UTF16PtrFromString(src)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	open := true
	t.Cleanup(func() {
		if open {
			windows.CloseHandle(h)
		}
	})
	var sleeps int
	renameSleep = func(time.Duration) {
		sleeps++
		if open {
			windows.CloseHandle(h)
			open = false
		}
	}
	if err := RenameNoReplace(src, dst); err != nil {
		t.Fatalf("rename after the handle closed: %v", err)
	}
	if sleeps != 1 {
		t.Fatalf("slept %d times, want 1 (one retry after the sharing violation)", sleeps)
	}
	if got, _ := os.ReadFile(dst); string(got) != "held" {
		t.Fatalf("target holds %q", got)
	}
}

// TestRenameWithRetryWritesThrough checks that RenameWithRetry, and so
// WriteFileAtomic, renames with MOVEFILE_REPLACE_EXISTING and
// MOVEFILE_WRITE_THROUGH on Windows, not with os.Rename's flags.
// Rules: F-182.
// Break it by: in rename.go, set renameFn to os.Rename on every system.
func TestRenameWithRetryWritesThrough(t *testing.T) {
	orig := moveFileEx
	t.Cleanup(func() { moveFileEx = orig })
	var got []uint32
	moveFileEx = func(_, _ *uint16, flags uint32) error {
		got = append(got, flags)
		return nil
	}
	if err := RenameWithRetry("a", "b"); err != nil {
		t.Fatal(err)
	}
	if want := uint32(windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH); len(got) != 1 || got[0] != want {
		t.Fatalf("MoveFileEx flags %#x, want one call with %#x", got, want)
	}
}

// TestLongPath checks the long-path form the Windows renames pass to
// MoveFileExW: an absolute path of 248 characters or more gets the \\?\
// prefix (\\?\UNC\ for a share), with each "/" turned into a backslash, and a
// shorter, relative or already prefixed path is passed as it is.
// Rules: F-154.
// Break it by: make longPath return p unchanged.
func TestLongPath(t *testing.T) {
	long := `C:\` + strings.Repeat(`d\`, 130) + "f"
	cases := map[string]string{
		`C:\short\f`:                       `C:\short\f`,
		`rel\` + strings.Repeat("x", 300):  `rel\` + strings.Repeat("x", 300),
		long:                               `\\?\` + long,
		strings.ReplaceAll(long, `\`, "/"): `\\?\` + long,
		`\\server\share\` + strings.Repeat("y", 300): `\\?\UNC\server\share\` + strings.Repeat("y", 300),
		`\\?\` + long: `\\?\` + long,
	}
	for in, want := range cases {
		if got := longPath(in); got != want {
			t.Errorf("longPath(%.40q...) = %.60q..., want %.60q...", in, got, want)
		}
	}
}
