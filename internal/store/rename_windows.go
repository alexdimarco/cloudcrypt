// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"errors"

	"golang.org/x/sys/windows"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// sysRenameExclusive moves oldpath to newpath with MoveFileEx without
// MOVEFILE_REPLACE_EXISTING and with MOVEFILE_WRITE_THROUGH, retrying a
// transient sharing violation (platform.RenameNoReplace). A taken name fails
// with ERROR_ALREADY_EXISTS or ERROR_FILE_EXISTS, which satisfy
// errors.Is(err, fs.ErrExist) (F-154).
func sysRenameExclusive(oldpath, newpath string) error {
	return classifyRenameErr(platform.RenameNoReplace(oldpath, newpath))
}

// classifyRenameErr maps a MoveFileEx error to what PutNew needs. A file
// system that cannot do the move answers ERROR_NOT_SUPPORTED or
// ERROR_INVALID_FUNCTION [recall], which gives errNoExclusiveRename; Windows
// has no fallback, so PutNew then refuses (F-157). Any other error is
// returned as it is.
func classifyRenameErr(err error) error {
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return errNoExclusiveRename
	}
	return err
}
