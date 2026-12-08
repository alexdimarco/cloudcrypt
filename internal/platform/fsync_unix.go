// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !windows

package platform

import "os"

// fsyncDir flushes a directory's entries to stable storage after a rename, so a
// crash cannot lose the rename while keeping the file's data (design 6.1
// principle 1). It is a package var so a test hook can count invocations and
// assert the durable path is exercised.
var fsyncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
