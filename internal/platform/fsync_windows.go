// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build windows

package platform

// fsyncDir does nothing on Windows, as ported: the standard library offers
// no folder flush there. This leaves a known gap against design 6.1
// principle 1, the folder flush after the rename; closing it is an open M1
// item that needs a test on Windows. os.Rename calls MoveFileEx with MOVEFILE_REPLACE_EXISTING only,
// without MOVEFILE_WRITE_THROUGH, so WriteFileAtomic can return before the
// rename is on disk, and a crash can then lose it [recall, not checked on a
// machine: NTFS writes its journal lazily, and MOVEFILE_WRITE_THROUGH is the
// flag that makes the call wait until the move is on disk]. The proposed fix
// is to rename with MoveFileExW and MOVEFILE_WRITE_THROUGH in
// rename_windows.go, tested on Windows. It stays a package var so the tests
// can wrap it.
var fsyncDir = func(dir string) error { return nil }
