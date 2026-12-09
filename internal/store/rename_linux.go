// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import "golang.org/x/sys/unix"

// sysRenameExclusive moves oldpath to newpath with renameat2 and
// RENAME_NOREPLACE, which fails with EEXIST if newpath exists (F-154). A
// kernel before 3.15, or a file system without the flag, answers EINVAL (or
// ENOSYS, ENOTSUP) [recall], which classifyRenameErr turns into
// errNoExclusiveRename so the caller falls back to a hard link.
func sysRenameExclusive(oldpath, newpath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	return classifyRenameErr("renameat2", oldpath, newpath, err)
}
