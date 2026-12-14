// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

// systemNote is what doctor's line says, after the path, of a file that
// macOS or Windows writes into folders and readers skip (F-236).
const systemNote = " system: a file that macOS or Windows writes into folders; readers skip it"

// sysJunk is the content of the files these tests plant: not a vault file
// of any type.
var sysJunk = []byte("not a vault file")

// TestListSkipsSystemFiles checks that List never lists a file named
// desktop.ini or Thumbs.db, in any ASCII letter case, in keys/ or in a
// shard folder (F-236), while a name that differs from them in any other
// way is listed, since a reader reads it by content (F-019): one with a
// letter more, or with a long s (U+017F) for its s, which only Unicode case
// folding makes equal to an s. A folder of such a name inside packs/ is
// still a shard folder, since the rule skips files (F-017). Each letter-case
// variant sits in a folder of its own, so the test means the same on a disk
// that ignores letter case.
// Rules: F-236, F-017, F-019.
// Break it by: in listFiles, drop the systemName check; or in systemName,
// compare the names with strings.EqualFold.
func TestListSkipsSystemFiles(t *testing.T) {
	f := newFolder(t)
	for rel, s := range map[string]string{
		"keys/0-aa.cck":             "k",
		"keys/desktop.ini":          "d",
		"keys/Thumbs.db":            "t",
		"keys/xdesktop.ini":         "xd",
		"keys/Thumbs.db.cck":        "tdc",
		"packs/ab/x.ccp":            "xx",
		"packs/ab/DESKTOP.INI":      "d",
		"packs/ab/thumbs.db":        "t",
		"packs/cd/Desktop.Ini":      "d",
		"packs/cd/THUMBS.DB":        "t",
		"packs/ef/de\u017fktop.ini": "long",
		"packs/ef/thumb\u017f.db":   "longs",
		"packs/Thumbs.db/z.ccp":     "zzz",
		"log/ab/y.ccj":              "yyyy",
		"log/ab/dESKTOP.iNI":        "d",
		"log/ab/tHUMBS.dB":          "t",
	} {
		writeAt(t, filepath.Join(f.Root(), filepath.FromSlash(rel)), s)
	}
	ctx := context.Background()
	for _, c := range []struct {
		kind  Kind
		shard string
		want  []Item
	}{
		{KindKey, "", []Item{{Name: "0-aa.cck", Size: 1}, {Name: "Thumbs.db.cck", Size: 3}, {Name: "xdesktop.ini", Size: 2}}},
		{KindPack, "", []Item{{Name: "Thumbs.db/z.ccp", Size: 3}, {Name: "ab/x.ccp", Size: 2},
			{Name: "ef/de\u017fktop.ini", Size: 4}, {Name: "ef/thumb\u017f.db", Size: 5}}},
		{KindPack, "ab", []Item{{Name: "ab/x.ccp", Size: 2}}},
		{KindPack, "cd", nil},
		{KindPack, "Thumbs.db", []Item{{Name: "Thumbs.db/z.ccp", Size: 3}}},
		{KindSegment, "", []Item{{Name: "ab/y.ccj", Size: 4}}},
	} {
		got, err := f.List(ctx, c.kind, c.shard)
		if err != nil {
			t.Fatalf("List %v %q: %v", c.kind, c.shard, err)
		}
		for i := range got {
			got[i].ModTime = time.Time{} // TestListModTime checks the times
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("List %v %q = %v, want %v", c.kind, c.shard, got, c.want)
		}
	}
}

// TestInspectListsSystemFiles checks what doctor says of the files that
// macOS or Windows writes into folders (F-236). In keys/, in a shard folder
// and directly inside packs/ and log/, desktop.ini and Thumbs.db, in any
// ASCII letter case and whatever their bytes (here a copy of the vault's
// key file too), are each a note, "system", that needs no attention and is
// not counted, so a vault holding them stays healthy and doctor's exit
// code does not change; a keys/ that holds only such a file has no key
// file; and one beside key files that are all of another build no longer
// stops the refusal of F-186. Directly inside packs/ and log/ a reader
// considers no file anyway (F-017), so there the rule changes only
// doctor's line; the M2 design's question 4, to which the owner said yes,
// named keys/, packs/ and log/. A name that differs from them in any other
// way, a long s (U+017F) for an s included, is read by content as before
// in keys/ and a shard folder (F-019) and is still not part of the layout
// directly inside log/; and such a file in the vault folder itself, which
// the question did not name, is still not part of the layout (F-011).
// Rules: F-236, F-017, F-019, F-186.
// Break it by: in inspector.walkKind, drop the case for systemName, or
// give that case to keys/ alone; or in systemName, compare the names with
// strings.EqualFold.
func TestInspectListsSystemFiles(t *testing.T) {
	t.Run("notes", func(t *testing.T) {
		v := newInspVault(t)
		packShard, segShard := path.Dir(v.pack), path.Dir(v.segment)
		v.write("keys/desktop.ini", v.keyFileBytes)
		lines := append(v.clean(), "keys/desktop.ini"+systemNote)
		for _, rel := range []string{"keys/Thumbs.db", packShard + "/DESKTOP.INI", packShard + "/thumbs.db",
			segShard + "/Desktop.Ini", segShard + "/THUMBS.DB", "packs/tHUMBS.dB", "log/dESKTOP.iNI"} {
			v.write(rel, sysJunk)
			lines = append(lines, rel+systemNote)
		}
		inspExpect(t, v.root, inspFloor, lines,
			"summary: 1 key file, 1 pack, 1 segment; 3 ok, 8 system; nothing needs attention", OutcomeHealthy)
	})

	t.Run("near misses", func(t *testing.T) {
		v := newInspVault(t)
		shard := path.Dir(v.pack)
		lines := v.clean()
		for _, rel := range []string{"keys/xdesktop.ini", "keys/Thumbs.db.cck"} {
			v.write(rel, sysJunk)
			lines = append(lines, rel+" malformed: misnamed; at byte 0: not a key file (magic)")
		}
		for _, rel := range []string{shard + "/de\u017fktop.ini", shard + "/thumb\u017f.db"} {
			v.write(rel, sysJunk)
			lines = append(lines, strconv.Quote(rel)+" malformed: misnamed; at byte 0: not a file of this type (magic)")
		}
		v.write("log/de\u017fktop.ini", sysJunk)
		lines = append(lines, strconv.Quote("log/de\u017fktop.ini")+" not part of the layout: a file; readers look only in the shard folders inside log/")
		v.write("Thumbs.db", sysJunk)
		lines = append(lines, "Thumbs.db not part of the layout: a file; readers ignore everything but keys/, packs/ and log/")
		inspExpect(t, v.root, inspFloor, lines,
			"summary: 3 key files, 3 packs, 1 segment; 3 ok, 4 malformed, 2 not part of the layout; needs attention", OutcomeAttention)
	})

	t.Run("beside key files of another build", func(t *testing.T) {
		v := newInspVault(t)
		v.remove(v.keyFile)
		k := v.putKeyFile(0, inspPatch(v.keyFileBytes, 6, 2))
		v.write("keys/desktop.ini", sysJunk)
		inspExpect(t, v.root, inspFloor, []string{
			k + " unsupported: at byte 6: key file made by a different CloudCrypt build",
			"keys/desktop.ini" + systemNote,
			v.segment + " ok: " + v.segmentFacts(),
			v.pack + " ok: " + v.packFacts(),
		}, "summary: 1 key file, 1 pack, 1 segment; 2 ok, 1 unsupported, 1 system; This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.", OutcomeTooOld)
	})

	t.Run("only a system file in keys", func(t *testing.T) {
		v := newInspVault(t)
		v.remove(v.keyFile)
		v.write("keys/Thumbs.db", sysJunk)
		inspExpect(t, v.root, inspFloor, []string{
			"keys/ no key file: a vault keeps at least one key file here; it may not be delivered yet",
			"keys/Thumbs.db" + systemNote,
			v.segment + " ok: " + v.segmentFacts(),
			v.pack + " ok: " + v.packFacts(),
		}, "summary: 0 key files, 1 pack, 1 segment; 2 ok, 1 no key file, 1 system; needs attention", OutcomeAttention)
	})
}
