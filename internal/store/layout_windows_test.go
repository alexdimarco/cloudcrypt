// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// linkPhrase is how doctor describes the link plantLink makes, in place of
// a folder: Go reports a junction as irregular, not as a symbolic link.
const linkPhrase = "an irregular file, such as a reparse point"

// plantLink makes link a junction, Windows's link to a folder, that leads
// to the folder target, an absolute path. Unlike a symbolic link, a
// junction needs no privilege. It sets a mount-point reparse point on a new
// empty folder, as the mklink /J command does.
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

// TestLayoutJunctionIsNotAFolder checks what the store's refusal of a
// junction named packs rests on (proposed F-198): Go 1.23 and later report
// a junction neither as a folder nor as a symbolic link but as irregular,
// in Lstat and in the vault folder's listing, and the store takes such an
// entry of a kind folder's exact name for a link: PutNew refuses with
// ErrLayout naming it as a link, where an entry that is neither a folder
// nor a link is named as not a folder (PutNew refuses both), and List finds
// nothing behind it, where such an entry makes List fail.
// Rules: F-198.
// Break it by: in lookKind, test only for fs.ModeSymlink, not
// fs.ModeIrregular, before calling an entry of the exact name a link.
func TestLayoutJunctionIsNotAFolder(t *testing.T) {
	f := newFolder(t)
	target := t.TempDir()
	writeAt(t, filepath.Join(target, "ab", "x.ccp"), "behind a junction")
	link := filepath.Join(f.Root(), "packs")
	plantLink(t, link, target)

	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 || fi.Mode()&fs.ModeIrregular == 0 {
		t.Fatalf("Lstat of a junction gives mode %v; want irregular, not a folder or a symbolic link", fi.Mode())
	}
	entries, err := os.ReadDir(f.Root())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "packs" || entries[0].Type() != fs.ModeIrregular {
		t.Fatalf("the vault folder lists %v; want the junction packs, irregular", entries)
	}
	if err := put(f, KindPack, "ab/y.ccp", []byte("new")); !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote("packs")+" is a link") {
		t.Fatalf("PutNew into a junction named packs: got %v, want ErrLayout naming it as a link", err)
	}
	if items, err := f.List(t.Context(), KindPack, ""); err != nil || len(items) != 0 {
		t.Fatalf("List packs through a junction = %v, %v; want nothing", items, err)
	}
	if _, err := os.Lstat(filepath.Join(target, "ab", "y.ccp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a pack was written behind the junction (%v)", err)
	}
}
