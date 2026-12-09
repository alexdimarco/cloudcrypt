// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build linux || darwin || windows

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestRenameExclusiveNeverReplaces checks the system's exclusive rename
// itself: it moves a file to a free name, and refuses a taken one with an
// "exists" error, leaving both files as they were.
// Rules: F-154, F-155.
// Break it by: make sysRenameExclusive call os.Rename.
func TestRenameExclusiveNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	for p, s := range map[string]string{a: "aaa", b: "bbb"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sysRenameExclusive(a, b); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("rename onto a taken name: got %v, want an exists error", err)
	}
	if got, _ := os.ReadFile(b); string(got) != "bbb" {
		t.Fatalf("the taken name now holds %q", got)
	}
	if got, _ := os.ReadFile(a); string(got) != "aaa" {
		t.Fatalf("the source now holds %q", got)
	}
	if err := sysRenameExclusive(a, c); err != nil {
		t.Fatalf("rename to a free name: %v", err)
	}
	if got, _ := os.ReadFile(c); string(got) != "aaa" {
		t.Fatalf("the new name holds %q", got)
	}
	if _, err := os.Lstat(a); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the source is still there (%v)", err)
	}
}
