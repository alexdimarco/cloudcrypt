// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"encoding/binary"
	"os"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// plantLink makes link a junction, Windows's link to a folder, that leads
// to the folder target, an absolute path, as internal/store's tests make
// one: unlike a symbolic link, a junction needs no privilege. It sets a
// mount-point reparse point on a new empty folder, as the mklink /J command
// does.
func plantLink(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Mkdir(link, 0o700); err != nil {
		t.Fatal(err)
	}
	// The REPARSE_DATA_BUFFER of a mount point, little-endian: the tag, the
	// length of what follows the first 8 bytes, 2 reserved bytes; then the
	// offset and length in bytes of the substitute name and of the print
	// name in the path buffer; then the path buffer, the two names in
	// UTF-16, each ended by a NUL.
	sub := utf16.Encode([]rune(`\??\` + target))
	shown := utf16.Encode([]rune(target))
	path := append(append(append(sub, 0), shown...), 0)
	b := make([]byte, 16+2*len(path))
	binary.LittleEndian.PutUint32(b[0:], windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(b[4:], uint16(len(b)-8))
	binary.LittleEndian.PutUint16(b[8:], 0)
	binary.LittleEndian.PutUint16(b[10:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*(len(sub)+1)))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*len(shown)))
	for i, c := range path {
		binary.LittleEndian.PutUint16(b[16+2*i:], c)
	}
	name, err := windows.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("opening %s to make it a junction: %v", link, err)
	}
	defer windows.CloseHandle(h)
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &b[0], uint32(len(b)), nil, 0, &n, nil); err != nil {
		t.Fatalf("making %s a junction to %s: %v", link, target, err)
	}
}
