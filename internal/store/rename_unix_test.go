// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build linux || darwin

package store

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"
)

// TestClassifyRenameErr checks which errors of the system's exclusive
// rename select the hard-link fallback: EINVAL, ENOSYS, ENOTSUP and
// EOPNOTSUPP, which say the file system has no such rename. A taken name
// still reads as fs.ErrExist and any other error, such as EIO, is returned
// as itself, never as a missing rename.
// Rules: F-154, F-157.
// Break it by: in classifyRenameErr, return the raw error instead of
// errNoExclusiveRename.
func TestClassifyRenameErr(t *testing.T) {
	if err := classifyRenameErr("rename", "a", "b", nil); err != nil {
		t.Fatalf("no error: got %v", err)
	}
	for _, e := range []error{syscall.EINVAL, syscall.ENOSYS, syscall.ENOTSUP, syscall.EOPNOTSUPP} {
		if err := classifyRenameErr("rename", "a", "b", e); err != errNoExclusiveRename {
			t.Fatalf("%v: got %v, want errNoExclusiveRename", e, err)
		}
	}
	err := classifyRenameErr("rename", "a", "b", syscall.EEXIST)
	if !errors.Is(err, fs.ErrExist) || errors.Is(err, errNoExclusiveRename) {
		t.Fatalf("EEXIST: got %v, want an exists error", err)
	}
	err = classifyRenameErr("rename", "a", "b", syscall.EIO)
	if !errors.Is(err, syscall.EIO) || errors.Is(err, errNoExclusiveRename) {
		t.Fatalf("EIO: got %v, want EIO itself", err)
	}
}
