// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build linux || darwin

package store

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// classifyRenameErr maps the error of the system call op, an exclusive
// rename of oldpath to newpath, to what PutNew needs. EINVAL, ENOSYS,
// ENOTSUP and EOPNOTSUPP say the kernel or the file system has no exclusive
// rename [recall for which systems answer which], and give
// errNoExclusiveRename so PutNew falls back to a hard link. Any other error,
// EEXIST for a taken name included, is returned as an *os.LinkError around
// itself.
func classifyRenameErr(op, oldpath, newpath string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return errNoExclusiveRename
	}
	return &os.LinkError{Op: op, Old: oldpath, New: newpath, Err: err}
}
