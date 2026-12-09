// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build windows

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows error numbers for a destination another handle is still using.
// os.Rename surfaces them as an *os.LinkError wrapping a syscall.Errno.
const (
	errorAccessDenied     = syscall.Errno(5)  // ERROR_ACCESS_DENIED
	errorSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
	errorLockViolation    = syscall.Errno(33) // ERROR_LOCK_VIOLATION
)

// isRetryableRenameError reports whether a failed rename is a transient Windows
// sharing conflict worth retrying (design 6.1 principle 1).
func isRetryableRenameError(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case errorAccessDenied, errorSharingViolation, errorLockViolation:
		return true
	default:
		return false
	}
}

// moveFileEx is the system call the Windows renames make, a package var so a
// test can check the flags each one passes.
var moveFileEx = windows.MoveFileEx

// moveFile calls MoveFileExW with flags, on the long-path forms of both
// paths, and returns its error as an *os.LinkError wrapping the
// syscall.Errno, as os.Rename does.
func moveFile(oldpath, newpath string, flags uint32) error {
	from, err := windows.UTF16PtrFromString(longPath(oldpath))
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to, err := windows.UTF16PtrFromString(longPath(newpath))
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	if err := moveFileEx(from, to, flags); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

// longPathMin is the path length from which longPath adds the prefix: the
// limit of 260 characters less room for an 8.3 file name, the threshold the
// standard library's os package uses [recall].
const longPathMin = 248

// longPath returns p in the form MoveFileExW accepts beyond 260 characters
// when the system has not turned long paths on: an absolute path of
// longPathMin characters or more, cleaned so each "/" becomes a backslash,
// with the \\?\ prefix, or \\?\UNC\ for a share. A shorter path, a relative one
// and one already prefixed are returned as they are. os.Rename does the
// same for its own calls.
func longPath(p string) string {
	if len(p) < longPathMin || strings.HasPrefix(p, `\\?\`) || !filepath.IsAbs(p) {
		return p
	}
	p = filepath.Clean(p)
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + p[2:]
	}
	return `\\?\` + p
}

// renameReplace renames oldpath to newpath, replacing newpath if it exists,
// with MOVEFILE_REPLACE_EXISTING and MOVEFILE_WRITE_THROUGH. It is the
// write-through rename RenameWithRetry uses on Windows in place of
// os.Rename, which passes MOVEFILE_REPLACE_EXISTING only; fsync_windows.go
// says what the flag guarantees and what is still open.
func renameReplace(oldpath, newpath string) error {
	return moveFile(oldpath, newpath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// RenameNoReplace renames oldpath to newpath only if newpath does not exist,
// with MoveFileEx, MOVEFILE_WRITE_THROUGH and without
// MOVEFILE_REPLACE_EXISTING, for create-only writes (docs/format-spec.md
// F-154, F-182). A taken name fails at once with ERROR_ALREADY_EXISTS or
// ERROR_FILE_EXISTS, which satisfy errors.Is(err, fs.ErrExist). A transient
// sharing violation is retried with the backoff of RenameWithRetry. It
// exists on Windows only.
func RenameNoReplace(oldpath, newpath string) error {
	return retryTransient(func() error {
		return moveFile(oldpath, newpath, windows.MOVEFILE_WRITE_THROUGH)
	})
}

// retryTransient runs op until it succeeds, fails with an error that is not
// a transient sharing conflict, or has run renameAttempts times, sleeping
// with RenameWithRetry's backoff between attempts. It returns the last error.
func retryTransient(op func() error) error {
	backoff := renameBackoffStart
	var err error
	for attempt := 0; attempt < renameAttempts; attempt++ {
		if err = op(); err == nil || !renameRetryable(err) {
			return err
		}
		if attempt == renameAttempts-1 {
			break
		}
		renameSleep(backoff)
		if backoff *= 2; backoff > renameBackoffCap {
			backoff = renameBackoffCap
		}
	}
	return err
}
