// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSkipsSystemFiles reads a copy of the golden vault of vector
// vault-small into which files named desktop.ini and Thumbs.db, which
// Windows writes into folders, are planted in several ASCII letter cases,
// each holding bytes that are no vault file: in keys/, in a shard folder of
// packs/ and of log/, and directly inside packs/ and log/. A reader skips
// them (F-236), and considers no file directly inside packs/ or log/
// (F-017), so the listing must still equal expected.txt. A name that
// differs from them in any other way, a long s (U+017F) for an s included,
// is read by content (F-019); the decoder refuses a vault that holds a file
// it cannot read, so each such name, planted alone in a copy of its own,
// must make it refuse that copy and name the file. Each folder holds one
// form of a name, so the test means the same on a disk that ignores letter
// case.
// Rules: F-236, F-017, F-019.
// Break it by: in eachObject, drop the call of skipped; or in skipped,
// compare the names with strings.EqualFold.
func TestSkipsSystemFiles(t *testing.T) {
	g := loadGolden(t, "vault-small")
	keys, err := recoveryKeys(g.inputs)
	if err != nil {
		t.Fatalf("vector %s: %v", g.name, err)
	}
	dir := copyVault(t, g)
	pack, segment := firstShard(t, dir, "packs"), firstShard(t, dir, "log")
	for _, name := range []string{"keys/desktop.ini", "keys/Thumbs.db", pack + "/DESKTOP.INI", pack + "/thumbs.db",
		segment + "/Desktop.Ini", segment + "/THUMBS.DB", "packs/tHUMBS.dB", "log/dESKTOP.iNI"} {
		plant(t, dir, name)
	}
	got, err := readVault(dir, keys)
	if err != nil {
		t.Fatalf("with the system files planted, the decoder refuses the vault: %v", err)
	}
	if string(got) != string(g.expected) {
		t.Errorf("with the system files planted, the listing differs from expected.txt (- expected, + decoded):\n%s", lineDiff(g.expected, got))
	}

	for _, name := range []string{"keys/deſktop.ini", "keys/thumbſ.db", "keys/xdesktop.ini", "keys/Thumbs.db.cck",
		pack + "/thumbſ.db", segment + "/desktop.in"} {
		dir := copyVault(t, g)
		plant(t, dir, name)
		if _, err := readVault(dir, keys); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("with %q planted: %v; want the decoder to read it by content (F-019) and refuse the vault, naming it", name, err)
		}
	}
}

// copyVault copies the golden vault's folder into a new temporary folder and
// returns that folder's path.
func copyVault(t *testing.T, g golden) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	if err := os.CopyFS(dir, os.DirFS(g.vault)); err != nil {
		t.Fatalf("copying vector %s: %v", g.name, err)
	}
	return dir
}

// firstShard returns the first shard folder of packs/ or log/ in the vault
// folder dir, as "packs/<xx>" or "log/<xx>".
func firstShard(t *testing.T, dir, folder string) string {
	t.Helper()
	entries, err := readDir(filepath.Join(dir, folder))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			return folder + "/" + e.Name()
		}
	}
	t.Fatalf("%s/ holds no shard folder", folder)
	return ""
}

// plant writes bytes that are no vault file at name, a path with "/"
// separators in the vault folder dir.
func plant(t *testing.T, dir, name string) {
	t.Helper()
	(&vaultBuilder{t: t, dir: dir}).write(name, []byte("not a vault file"))
}
