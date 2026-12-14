// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package state

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestModesAreOwnerOnly checks 6.1's modes on Unix: the state folder and
// every folder in it 0700, every state file 0600, and an existing state
// folder that others could read narrowed to 0700 at Open. Windows has no
// such bits (dir.go says what it gets instead).
// Break it by: in makeFolder, skip the Chmod of an existing folder.
func TestModesAreOwnerOnly(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	l, err := d.CreateLog("tree.store", fill16(0xf0))
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	err = filepath.WalkDir(vaultPath(root), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", p, got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(vaultPath(root), 0o755); err != nil {
		t.Fatal(err)
	}
	reopen(t, root)
	fi, err := os.Stat(vaultPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o700 {
		t.Fatalf("Open left the state folder at mode %o", got)
	}
}
