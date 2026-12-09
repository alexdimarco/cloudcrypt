// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import "golang.org/x/sys/unix"

// sysRenameExclusive moves oldpath to newpath with renamex_np and
// RENAME_EXCL, which fails with EEXIST if newpath exists (F-154). A file
// system without the flag answers ENOTSUP (or EINVAL, ENOSYS) [recall], which
// classifyRenameErr turns into errNoExclusiveRename so the caller falls back
// to a hard link.
func sysRenameExclusive(oldpath, newpath string) error {
	return classifyRenameErr("renamex_np", oldpath, newpath, unix.RenamexNp(oldpath, newpath, unix.RENAME_EXCL))
}
