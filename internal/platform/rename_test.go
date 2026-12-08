// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// withRenameSeam saves the rename and remove injection points and restores
// them at test end, and installs a classifier that treats retryable (and
// anything wrapping it) as a transient sharing violation. It lets a portable
// test drive the Windows retry loop on any OS (design 6.1 principle 1).
func withRenameSeam(t *testing.T, retryable error) {
	t.Helper()
	origFn, origRemove, origSleep, origRetry := renameFn, removeFn, renameSleep, renameRetryable
	t.Cleanup(func() {
		renameFn, removeFn, renameSleep, renameRetryable = origFn, origRemove, origSleep, origRetry
	})
	renameRetryable = func(err error) bool { return retryable != nil && errors.Is(err, retryable) }
}

// TestRenameWithRetrySucceedsAfterTransientViolations checks that a sharing
// violation on the first renameAttempts-1 tries, then success, is retried to
// completion with the documented exponential backoff.
// Break it by: in RenameWithRetry, return err as soon as renameFn fails.
func TestRenameWithRetrySucceedsAfterTransientViolations(t *testing.T) {
	fake := errors.New("fake ERROR_SHARING_VIOLATION")
	withRenameSeam(t, fake)
	var calls int
	var sleeps []time.Duration
	renameFn = func(_, _ string) error {
		calls++
		if calls < renameAttempts {
			return fake
		}
		return nil
	}
	renameSleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	if err := RenameWithRetry("old", "new"); err != nil {
		t.Fatalf("expected success after transient violations, got %v", err)
	}
	if calls != renameAttempts {
		t.Fatalf("expected %d rename attempts, got %d", renameAttempts, calls)
	}
	if len(sleeps) != renameAttempts-1 {
		t.Fatalf("expected %d backoff sleeps, got %d (%v)", renameAttempts-1, len(sleeps), sleeps)
	}
	want := []time.Duration{25, 50, 100, 200, 400, 400, 400, 400, 400}
	for i, w := range want {
		if sleeps[i] != w*time.Millisecond {
			t.Fatalf("backoff[%d]=%v want %v (full: %v)", i, sleeps[i], w*time.Millisecond, sleeps)
		}
	}
}

// TestRenameWithRetrySurfacesPermanentViolation checks that a permanent
// sharing violation surfaces after exactly renameAttempts tries.
// Break it by: in RenameWithRetry, return nil after the loop instead of err.
func TestRenameWithRetrySurfacesPermanentViolation(t *testing.T) {
	fake := errors.New("permanent ERROR_LOCK_VIOLATION")
	withRenameSeam(t, fake)
	var calls int
	renameFn = func(_, _ string) error { calls++; return fake }
	renameSleep = func(time.Duration) {}

	err := RenameWithRetry("old", "new")
	if !errors.Is(err, fake) {
		t.Fatalf("expected the permanent violation to surface, got %v", err)
	}
	if calls != renameAttempts {
		t.Fatalf("expected %d attempts before giving up, got %d", renameAttempts, calls)
	}
}

// TestRenameWithRetryReturnsNonRetryableImmediately checks that an error that
// is not a sharing violation is returned on the first try with no retry and
// no sleep (POSIX rename semantics; rename_other.go).
// Break it by: in RenameWithRetry, drop the renameRetryable check.
func TestRenameWithRetryReturnsNonRetryableImmediately(t *testing.T) {
	retryable := errors.New("would-retry")
	withRenameSeam(t, retryable)
	other := errors.New("cross-device link, not retryable")
	var calls int
	renameFn = func(_, _ string) error { calls++; return other }
	renameSleep = func(time.Duration) { t.Fatal("must not sleep for a non-retryable error") }

	err := RenameWithRetry("old", "new")
	if !errors.Is(err, other) {
		t.Fatalf("expected the non-retryable error, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected exactly one attempt for a non-retryable error, got %d", calls)
	}
}

// TestGenericErrorIsNeverRetryableRename checks that a generic (non-errno)
// error is never a retryable rename on any OS; the Windows errno mapping that
// does retry is covered by rename_windows_test.go.
// Break it by: make isRetryableRenameError return true.
func TestGenericErrorIsNeverRetryableRename(t *testing.T) {
	if isRetryableRenameError(errors.New("anything")) {
		t.Fatal("a generic error must not be classified as a retryable rename")
	}
	if isRetryableRenameError(nil) {
		t.Fatal("nil must not be classified as a retryable rename")
	}
}

// TestRemoveWithRetryAbsentFileIsSuccess checks that removing a file that is
// not there reports success, both through the real os.Remove and when a
// retried attempt finds the file already gone.
// Break it by: in RemoveWithRetry, drop the os.IsNotExist(err) check.
func TestRemoveWithRetryAbsentFileIsSuccess(t *testing.T) {
	if err := RemoveWithRetry(filepath.Join(t.TempDir(), "never-written")); err != nil {
		t.Fatalf("removing an absent file must succeed, got %v", err)
	}

	fake := errors.New("fake ERROR_SHARING_VIOLATION")
	withRenameSeam(t, fake)
	var calls int
	removeFn = func(name string) error {
		calls++
		if calls == 1 {
			return fake
		}
		return &os.PathError{Op: "remove", Path: name, Err: os.ErrNotExist}
	}
	renameSleep = func(time.Duration) {}
	if err := RemoveWithRetry("gone"); err != nil {
		t.Fatalf("a file gone by the retry must count as removed, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 remove attempts, got %d", calls)
	}
}

// TestRemoveWithRetryRetriesTransientFailure checks that a transient sharing
// violation is retried with the same backoff as a rename, that a permanent one
// surfaces after renameAttempts tries, with the backoff capped at 400 ms and no
// sleep after the last try, and that any other error is returned at once.
// Break it by: in RemoveWithRetry, return err as soon as removeFn fails, drop
// the backoff cap, or sleep after the last try.
func TestRemoveWithRetryRetriesTransientFailure(t *testing.T) {
	fake := errors.New("fake ERROR_SHARING_VIOLATION")
	withRenameSeam(t, fake)
	var calls int
	var sleeps []time.Duration
	removeFn = func(string) error {
		calls++
		if calls < 3 {
			return fake
		}
		return nil
	}
	renameSleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	if err := RemoveWithRetry("busy"); err != nil {
		t.Fatalf("expected success after transient violations, got %v", err)
	}
	if calls != 3 || len(sleeps) != 2 || sleeps[0] != 25*time.Millisecond || sleeps[1] != 50*time.Millisecond {
		t.Fatalf("calls=%d sleeps=%v, want 3 calls and sleeps [25ms 50ms]", calls, sleeps)
	}

	calls = 0
	sleeps = nil
	removeFn = func(string) error { calls++; return fake }
	if err := RemoveWithRetry("locked"); !errors.Is(err, fake) || calls != renameAttempts {
		t.Fatalf("permanent violation: err=%v calls=%d, want the violation after %d calls", err, calls, renameAttempts)
	}
	want := []time.Duration{25, 50, 100, 200, 400, 400, 400, 400, 400}
	if len(sleeps) != len(want) {
		t.Fatalf("permanent violation: sleeps=%v, want %d sleeps and none after the last try", sleeps, len(want))
	}
	for i, w := range want {
		if sleeps[i] != w*time.Millisecond {
			t.Fatalf("permanent violation: backoff[%d]=%v want %v (full: %v)", i, sleeps[i], w*time.Millisecond, sleeps)
		}
	}

	calls = 0
	other := errors.New("not retryable")
	removeFn = func(string) error { calls++; return other }
	if err := RemoveWithRetry("denied"); !errors.Is(err, other) || calls != 1 {
		t.Fatalf("non-retryable: err=%v calls=%d, want it on the first call", err, calls)
	}
}

// TestRemoveWithRetryRemovesFile checks that a real file is removed.
// Break it by: make RemoveWithRetry return nil without calling removeFn.
func TestRemoveWithRetryRemovesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveWithRetry(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file still present after RemoveWithRetry: %v", err)
	}
}
