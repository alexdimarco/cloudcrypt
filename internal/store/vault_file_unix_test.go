// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"path/filepath"
	"testing"
)

// TestVaultFolderReplacedWhileListing checks that a vault folder that a file
// takes the place of while List or ListEach reads log/ fails the listing,
// which hands over nothing, rather than reading the shard folder it had come
// to as one that does not exist yet, as long as the vault folder is there
// (F-011; finding vault-folder-replaced-by-file-reads-empty-on-windows of
// the check of the design of the owner's decision on the slice 4 plan's
// Q30, and the main Claude session's decision on it). The store's look-ups
// and readings below the vault folder give their errors as Windows does
// (windowsLookUps), so that the shard folder's path, which then runs
// through a file, is not found, as on Windows. The file takes the vault
// folder's place just as the listing comes to read the shard folder cd of
// log/, which holds a segment. The test runs on Unix only: Windows refuses
// to rename a folder while an entry inside it is open [recall], as
// ListEach keeps log/ open while it reads its shard folders.
// Rules: F-011.
// Break it by: in vaultFolderThere, take a vault folder that is there for a
// folder whatever it is (rootGone then reads the shard folder as one that
// does not exist yet, and the listing succeeds with nothing).
func TestVaultFolderReplacedWhileListing(t *testing.T) {
	ctx := t.Context()
	for _, c := range []struct {
		name string
		list func(f *Folder) ([]Item, error)
	}{
		{"List", func(f *Folder) ([]Item, error) { return f.List(ctx, KindSegment, "") }},
		{"ListEach", func(f *Folder) ([]Item, error) {
			var all []Item
			err := f.ListEach(ctx, KindSegment, "", func(items []Item) error {
				all = append(all, items...)
				return nil
			})
			return all, err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFolder(t)
			if err := put(f, KindSegment, layoutFiles[KindSegment][0], []byte("real")); err != nil {
				t.Fatal(err)
			}
			shard := filepath.Join(f.Root(), "log", "cd")
			swapped := false
			windowsLookUps(t, func(path string) {
				if path == shard && !swapped {
					swapped = true
					replaceByFile(t, f.Root())
				}
			})
			items, err := c.list(f)
			if !swapped {
				t.Fatalf("%s of log/ never came to read the shard folder cd", c.name)
			}
			if err == nil || len(items) != 0 {
				t.Errorf("%s of log/ when a file takes the vault folder's place = %v, %v; want an error and nothing", c.name, items, err)
			}
		})
	}
}
