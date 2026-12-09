// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"context"
	"errors"
	"testing"
)

// TestFolderNeverWaitsOnAPipe checks that the folder store, the reader of
// the engine, never waits on a named pipe in the vault folder (F-195): a
// pipe in place of keys/ makes List fail at once, and a pipe under a key
// file's name makes Get refuse it as not a regular file (F-017).
// Rules: F-017, F-195.
// Break it by: in Folder.readDir, open the folder with os.Open and read it
// with ReadDir, which waits on a named pipe as no folder open does.
func TestFolderNeverWaitsOnAPipe(t *testing.T) {
	v := newInspVault(t)
	name := v.keyFile[len("keys/"):]
	pipe := inspSwapForPipe(t, v, v.keyFile)
	var err error
	inspWaitFor(t, "Get of a named pipe", []string{pipe}, func() {
		var rc interface{ Close() error }
		rc, err = v.folder.Get(context.Background(), KindKey, name)
		if err == nil {
			rc.Close()
		}
	})
	if !errors.Is(err, ErrNotRegular) {
		t.Errorf("Get of a named pipe: %v, want ErrNotRegular", err)
	}

	pipe = inspSwapForPipe(t, v, "keys")
	var items []Item
	inspWaitFor(t, "List of keys/ as a named pipe", []string{pipe}, func() {
		items, err = v.folder.List(context.Background(), KindKey, "")
	})
	if err == nil || len(items) != 0 {
		t.Errorf("List of keys/ as a named pipe: %v, %v; want an error and no item", items, err)
	}
}
