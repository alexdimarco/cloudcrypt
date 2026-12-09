// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package platform

import (
	"os"
	"time"
)

// Durable rename with a Windows retry loop (design 6.1 principle 1).
//
// On Windows a concurrent reader — a sync client, an antivirus scanner, another
// open handle — makes os.Rename fail transiently with ERROR_SHARING_VIOLATION,
// ERROR_ACCESS_DENIED or ERROR_LOCK_VIOLATION; the write is safe to retry after
// a short backoff. On every other OS a failed rename is returned immediately:
// POSIX rename(2) replaces the destination atomically and does not raise those
// transient sharing errors, so isRetryableRenameError reports false there and
// this loop runs exactly one attempt — i.e. plain os.Rename (rename_other.go).
//
// renameFn, renameSleep and renameRetryable are package vars so a portable test
// can drive the retry loop on any OS: it injects a renameFn that returns a fake
// sharing violation for the first N-1 attempts, a renameSleep that records the
// backoff without waiting, and a renameRetryable that recognises the fake error.
var (
	renameFn        = renameReplace
	removeFn        = os.Remove
	renameSleep     = time.Sleep
	renameRetryable = isRetryableRenameError
)

const (
	renameAttempts     = 10
	renameBackoffStart = 25 * time.Millisecond
	renameBackoffCap   = 400 * time.Millisecond
)

// RenameWithRetry renames oldpath to newpath, replacing newpath if it exists.
// On Windows it renames with MOVEFILE_WRITE_THROUGH (renameReplace) and
// retries a transient sharing violation up to 10 times, with a backoff from
// 25 ms doubling to a cap of 400 ms (about 2.4 seconds in all); on other
// systems it is one os.Rename. It returns the last error.
func RenameWithRetry(oldpath, newpath string) error {
	backoff := renameBackoffStart
	var err error
	for attempt := 0; attempt < renameAttempts; attempt++ {
		if err = renameFn(oldpath, newpath); err == nil {
			return nil
		}
		if !renameRetryable(err) {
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

// RemoveWithRetry deletes a file with the same Windows sharing-violation retry
// as RenameWithRetry: on Windows a concurrent reader (sync client, antivirus)
// can make os.Remove fail transiently with the same errno set. An
// already-absent file is success, so a caller that removes superseded or
// left-over files can repeat the removal safely after a crash. On non-Windows
// OSes renameRetryable reports false and this is one os.Remove.
func RemoveWithRetry(path string) error {
	backoff := renameBackoffStart
	var err error
	for attempt := 0; attempt < renameAttempts; attempt++ {
		if err = removeFn(path); err == nil || os.IsNotExist(err) {
			return nil
		}
		if !renameRetryable(err) {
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
