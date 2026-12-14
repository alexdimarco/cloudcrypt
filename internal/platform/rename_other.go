// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !windows

package platform

import "os"

// renameReplace is os.Rename: a POSIX rename replaces the destination
// atomically, and the caller flushes the folder after it.
func renameReplace(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

// isRetryableRenameError reports whether a failed rename should be retried.
// POSIX rename(2) does not raise the transient sharing-violation errors that
// Windows does, so no rename error is worth retrying here: RenameWithRetry runs
// a single attempt and behaves as plain os.Rename.
func isRetryableRenameError(err error) bool { return false }
