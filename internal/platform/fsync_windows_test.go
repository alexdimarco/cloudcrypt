// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build windows

package platform

import (
	"path/filepath"
	"testing"
)

// TestFsyncDirIsNoOpOnWindows checks that fsyncDir, and SyncDir through it,
// is a no-op that never errors, even for a directory that does not exist
// (design 6.1 principle 1; fsync_windows.go names the gap this leaves).
// Break it by: make the Windows fsyncDir open the folder and return its error.
func TestFsyncDirIsNoOpOnWindows(t *testing.T) {
	if err := fsyncDir(t.TempDir()); err != nil {
		t.Fatalf("windows fsyncDir must be a no-op, got %v", err)
	}
	if err := fsyncDir(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("windows fsyncDir must be a no-op even for a missing dir, got %v", err)
	}
	if err := SyncDir(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("windows SyncDir must be a no-op even for a missing dir, got %v", err)
	}
}
