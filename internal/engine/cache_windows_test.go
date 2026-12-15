// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The Windows case of TestStoreCutBackAtOpen: a handle on the history file
// that shares reading but neither writing nor deleting, as another process
// may hold it (layout section 4, "Windows"), so that opening it to write
// and removing it both fail while it is open.
func init() {
	holdHistory = func(t *testing.T, path string) func() {
		t.Helper()
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatalf("holding %s without sharing its writing: %v", path, err)
		}
		return func() { windows.CloseHandle(h) }
	}
}
