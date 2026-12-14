// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"context"
	"os"
	"path"
	"slices"
	"strconv"
	"testing"
)

// TestSkipsIconFile checks that a file named exactly Icon followed by a
// carriage return, which macOS writes for a folder's custom icon, is never
// listed in keys/ or in a shard folder and is a note in doctor's report
// there and directly inside log/, so the report stays healthy (F-236),
// while a name that differs from it in any way, letter case included, is
// listed and read by content (F-019), and such a file in the vault folder
// itself, which F-236 does not name, is not part of the layout (F-011).
// Windows refuses a control character in a name, so the test runs on Unix
// only. The letter-case variants sit in folders of their own, so the test
// means the same on a disk that ignores letter case.
// Rules: F-236, F-019.
// Break it by: in systemName, drop the comparison with "Icon\r".
func TestSkipsIconFile(t *testing.T) {
	v := newInspVault(t)
	packShard, segShard := path.Dir(v.pack), path.Dir(v.segment)
	icons := []string{"keys/Icon\r", packShard + "/Icon\r", "log/Icon\r"}
	lines := v.clean()
	for _, rel := range icons {
		v.write(rel, sysJunk)
		lines = append(lines, strconv.Quote(rel)+systemNote)
	}
	inspExpect(t, v.root, inspFloor, lines,
		"summary: 1 key file, 1 pack, 1 segment; 3 ok, 3 system; nothing needs attention", OutcomeHealthy)

	keyMisses := []string{"keys/Icon", "keys/Icon\n", "keys/Icon\r\r", "keys/ Icon\r"}
	segMisses := []string{segShard + "/icon\r", "log/zz/ICON\r"}
	for _, rel := range keyMisses {
		v.write(rel, sysJunk)
		lines = append(lines, inspQuoted(rel)+" malformed: misnamed; at byte 0: not a key file (magic)")
	}
	for _, rel := range segMisses {
		v.write(rel, sysJunk)
		lines = append(lines, strconv.Quote(rel)+" malformed: misnamed; at byte 0: not a file of this type (magic)")
	}
	v.write("Icon\r", sysJunk)
	lines = append(lines, strconv.Quote("Icon\r")+" not part of the layout: a file; readers ignore everything but keys/, packs/ and log/")
	inspExpect(t, v.root, inspFloor, lines,
		"summary: 5 key files, 1 pack, 3 segments; 3 ok, 6 malformed, 1 not part of the layout, 3 system; needs attention", OutcomeAttention)

	ctx := context.Background()
	for _, c := range []struct {
		kind Kind
		want []string
	}{
		{KindKey, append([]string{v.keyFile}, keyMisses...)},
		{KindPack, []string{v.pack}},
		{KindSegment, append([]string{v.segment}, segMisses...)},
	} {
		items, err := v.folder.List(ctx, c.kind, "")
		if err != nil {
			t.Fatalf("List %v: %v", c.kind, err)
		}
		var got, want []string
		for _, it := range items {
			got = append(got, c.kind.String()+"/"+it.Name)
		}
		want = append(want, c.want...)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("List %v = %q, want %q", c.kind, got, want)
		}
	}
}

// TestSystemNamesSkipOnlyFiles checks that F-236 skips only regular files,
// the only kind a reader considers (F-017): a symbolic link named
// Thumbs.db or desktop.ini, in keys/, in a shard folder or directly inside
// log/, is listed as doctor listed it before F-236, as not a regular file
// or not part of the layout, and needs attention. Any user may make a
// symbolic link on Unix, so the test runs there only.
// Rules: F-236, F-017.
// Break it by: in inspector.walkKind or inspector.walkShard, drop the
// regular-file test from the case for systemName.
func TestSystemNamesSkipOnlyFiles(t *testing.T) {
	v := newInspVault(t)
	packShard := path.Dir(v.pack)
	for _, rel := range []string{"keys/Thumbs.db", packShard + "/desktop.ini", "log/Thumbs.db"} {
		if err := os.Symlink("elsewhere", v.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	inspExpect(t, v.root, inspFloor, append(v.clean(),
		"keys/Thumbs.db not a regular file: a symbolic link; readers read only regular files",
		packShard+"/desktop.ini not a regular file: a symbolic link; readers read only regular files",
		"log/Thumbs.db not part of the layout: a symbolic link; readers look only in the shard folders inside log/"),
		"summary: 1 key file, 1 pack, 1 segment; 3 ok, 2 not a regular file, 1 not part of the layout; needs attention", OutcomeAttention)
}

// inspQuoted returns rel as doctor's report prints a path, written here
// apart from the code under test: as it is when it holds only ASCII
// letters, digits, ".", "_", "-" and "/", and otherwise in Go's quotes.
func inspQuoted(rel string) string {
	for _, c := range []byte(rel) {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-' || c == '/') {
			return strconv.Quote(rel)
		}
	}
	return rel
}
