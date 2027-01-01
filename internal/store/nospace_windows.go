// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"errors"

	"golang.org/x/sys/windows"
)

// noSpace reports whether err is the system's error for lack of space:
// ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL, or ERROR_DISK_QUOTA_EXCEEDED,
// a storage quota used up, as EDQUOT is on Unix.
func noSpace(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED)
}
