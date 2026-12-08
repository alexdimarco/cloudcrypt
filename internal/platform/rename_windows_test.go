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
	"syscall"
	"testing"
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
