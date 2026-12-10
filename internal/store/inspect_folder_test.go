// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"io/fs"
	"testing"
	"time"
)

// TestDoctorFolderModes checks which entries doctor takes as folders, from
// the mode Lstat gives: a folder that is not a link (F-017, proposed
// F-198), as store.Folder takes it. Go never gives a symbolic link, a
// Windows junction or another name surrogate the folder bit, so a folder
// that is also another kind of reparse point, such as a cloud-file folder
// on Windows (the folder bit with the irregular bit), is a folder; a
// junction (the irregular bit alone), a symbolic link, a file and a named
// pipe are not. A report line shows a folder with a final "/".
// Rules: F-017, F-198.
// Break it by: in plainFolder, compare fi.Mode().Type() with fs.ModeDir (a
// folder that is also a reparse point is then not a folder).
func TestDoctorFolderModes(t *testing.T) {
	cases := []struct {
		name   string
		mode   fs.FileMode
		folder bool
	}{
		{"folder", fs.ModeDir | 0o755, true},
		{"folder that is also a reparse point, not a link", fs.ModeDir | fs.ModeIrregular | 0o777, true},
		{"junction or other name surrogate", fs.ModeIrregular | 0o666, false},
		{"symbolic link", fs.ModeSymlink | 0o777, false},
		{"file", 0o644, false},
		{"named pipe", fs.ModeNamedPipe | 0o644, false},
	}
	for _, c := range cases {
		fi := modeInfo(c.mode)
		if got := plainFolder(fi); got != c.folder {
			t.Errorf("%s (%v): plainFolder = %v, want %v", c.name, c.mode, got, c.folder)
		}
		want := "keys"
		if c.folder {
			want = "keys/"
		}
		if got := folderPath("keys", fi); got != want {
			t.Errorf("%s (%v): folderPath = %q, want %q", c.name, c.mode, got, want)
		}
	}
}

// modeInfo is an fs.FileInfo with only a mode.
type modeInfo fs.FileMode

func (m modeInfo) Name() string       { return "keys" }
func (m modeInfo) Size() int64        { return 0 }
func (m modeInfo) Mode() fs.FileMode  { return fs.FileMode(m) }
func (m modeInfo) ModTime() time.Time { return time.Time{} }
func (m modeInfo) IsDir() bool        { return fs.FileMode(m).IsDir() }
func (m modeInfo) Sys() any           { return nil }
