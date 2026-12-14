// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package specdecoder_test

import (
	"strings"
	"testing"
)

// TestSkipsIconFile reads a copy of the golden vault of vector vault-small
// into which a file named exactly Icon followed by the byte 0x0D, which
// macOS writes for a folder's custom icon, is planted in keys/, in a shard
// folder of packs/ and of log/, and directly inside log/, holding bytes
// that are no vault file. A reader skips it (F-236), so the listing must
// still equal expected.txt. A name that differs from it in any way, letter
// case included, is read by content (F-019), so each one, planted alone in
// a copy of its own, must make the decoder refuse that copy and name the
// file. Windows refuses a control character in a name, so the test runs
// on Unix only.
// Rules: F-236, F-019.
// Break it by: in skipped, drop the comparison with "Icon\r".
func TestSkipsIconFile(t *testing.T) {
	g := loadGolden(t, "vault-small")
	keys, err := recoveryKeys(g.inputs)
	if err != nil {
		t.Fatalf("vector %s: %v", g.name, err)
	}
	dir := copyVault(t, g)
	pack, segment := firstShard(t, dir, "packs"), firstShard(t, dir, "log")
	for _, name := range []string{"keys/Icon\r", pack + "/Icon\r", segment + "/Icon\r", "log/Icon\r"} {
		plant(t, dir, name)
	}
	got, err := readVault(dir, keys)
	if err != nil {
		t.Fatalf("with Icon files planted, the decoder refuses the vault: %v", err)
	}
	if string(got) != string(g.expected) {
		t.Errorf("with Icon files planted, the listing differs from expected.txt (- expected, + decoded):\n%s", lineDiff(g.expected, got))
	}

	for _, name := range []string{"keys/Icon", "keys/icon\r", "keys/ICON\r", "keys/Icon\r\r", "keys/Icon\n", segment + "/ Icon\r"} {
		dir := copyVault(t, g)
		plant(t, dir, name)
		if _, err := readVault(dir, keys); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("with %q planted: %v; want the decoder to read it by content (F-019) and refuse the vault, naming it", name, err)
		}
	}
}
