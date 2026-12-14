// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build windows

package platform

// fsyncDir does nothing on Windows: the standard library offers no folder
// flush there (os.File.Sync on a folder handle fails [recall]). On Windows
// the rename itself is made to wait for the disk instead, with
// MOVEFILE_WRITE_THROUGH (design 6.1 principle 1; docs/format-spec.md
// F-182).
//
// What is in place (rename_windows.go): RenameNoReplace, which store.PutNew
// uses, and renameReplace, which RenameWithRetry and so WriteFileAtomic use
// through renameFn, both call MoveFileExW with MOVEFILE_WRITE_THROUGH; tests
// check the flags each passes, and the renames themselves are tested on a
// Windows machine.
//
// What is not yet: a folder that PutNew or WriteFileAtomic creates is made
// with os.Mkdir, which has no write-through, and nothing flushes its entry
// in its parent on Windows (docs/format-spec.md F-183).
//
// What the flag guarantees is not checked here [recall, unchecked]:
// Microsoft documents that with MOVEFILE_WRITE_THROUGH the call does not
// return until the file is moved on the disk, and states it plainly only for
// a move done as a copy and delete (across volumes). For a rename within one
// NTFS volume, whether the folder entry is on disk when the call returns
// rests on that documentation and on NTFS's journal; no power-cut test has
// checked it. It stays a package var so the tests can wrap it.
var fsyncDir = func(dir string) error { return nil }
