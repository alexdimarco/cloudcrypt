// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package store

import (
	"os"
	"path"
	"path/filepath"
	"testing"
)

// TestInspectListsLayoutStandIns checks that doctor lists what proposed
// F-198 says is not keys/, packs/ or log/, as it already did before that
// rule: an entry whose name differs from one of them only in letter case is
// not part of the layout, in the folder's place ("LOG/" for log/) and,
// where the disk tells letter case apart, beside the real folder ("Keys/"
// beside keys/); and a link in the place of packs/ is not a folder and is
// not followed, so the pack behind it is not counted. The real key file is
// listed as before. On a disk that ignores letter case, caseSensitive logs
// that the case beside the real folder cannot be built.
// Rules: F-198, F-011.
// Break it by: in inspector.walkVault, look an entry up in kindFolders by
// its name in lower case.
func TestInspectListsLayoutStandIns(t *testing.T) {
	v := newInspVault(t)
	if err := os.Rename(v.path("log"), v.path("LOG")); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(t.TempDir(), "packs")
	if err := os.Rename(v.path("packs"), elsewhere); err != nil {
		t.Fatal(err)
	}
	plantLink(t, v.path("packs"), elsewhere)
	stray := " not part of the layout: a folder; readers ignore everything but keys/, packs/ and log/"
	lines := []string{
		v.keyFile + " ok: " + v.keyFacts(0),
		"LOG/" + stray,
		"packs not a folder: " + linkPhrase,
	}
	strays := "1 not part of the layout"
	if caseSensitive(t) {
		v.write("Keys/"+path.Base(v.keyFile), v.keyFileBytes)
		lines = append(lines, "Keys/"+stray)
		strays = "2 not part of the layout"
	}
	inspExpect(t, v.root, inspFloor, lines,
		"summary: 1 key file, 0 packs, 0 segments; 1 ok, 1 not a folder, "+strays+"; needs attention", OutcomeAttention)
}
