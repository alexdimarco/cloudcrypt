// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import "golang.org/x/sys/windows"

// The codes TestPutNewNoSpace gives the steps of PutNew on Windows: those
// of lack of space, which PutNew wraps with ErrNoSpace, and another, which
// it does not.
var (
	noSpaceTestCodes = []noSpaceCode{
		{"ERROR_DISK_FULL", windows.ERROR_DISK_FULL},
		{"ERROR_HANDLE_DISK_FULL", windows.ERROR_HANDLE_DISK_FULL},
		{"ERROR_DISK_QUOTA_EXCEEDED", windows.ERROR_DISK_QUOTA_EXCEEDED},
	}
	otherTestCodes = []noSpaceCode{{"ERROR_WRITE_FAULT", windows.ERROR_WRITE_FAULT}}
)

// noSpaceSystemSteps is empty on Windows, which has no hard link to stand
// in for a missing exclusive rename (F-157).
var noSpaceSystemSteps []noSpaceStep
