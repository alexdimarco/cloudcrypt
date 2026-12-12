// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package engine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/store"
)

// TestOpenRefusesLayout checks that Open asks the store's layout check
// first (design 5.2 step 1 with its notes, 11.6; M2R-31): where no real
// folder of exactly the name keys, packs or log is, an entry standing in
// its place gives ErrLayout naming it, with nothing written to the state
// root: a folder KEYS/ holding the vault's key file, a link in place of
// packs/ (a symbolic link on Unix, a junction on Windows), and a file named
// log. A key file in keys/ beside a folder Keys/ holding another vault's
// key file opens the vault as if Keys/ were not there; only a disk that
// tells letter case apart, as CI's Linux runner has, can hold both names,
// and on one that ignores case, as macOS and Windows have by default, the
// vault opens with keys/ alone. Its in-session half, a layout broken during
// a session giving StopLayout and no report-only, comes with Refresh in
// sub-step 7 of the slice 4 plan.
//
// Rules: F-198, F-011.
// Break it by: remove the CheckLayout call at the start of Open.
func TestOpenRefusesLayout(t *testing.T) {
	tv := newTestVault(t, "layout")
	const password = "a password"
	b := tv.keyFile(tv.newKey(0), 0, password)
	u := Unlocker{Password: []byte(password)}

	for _, c := range []struct {
		name  string
		plant func(t *testing.T, f *store.Folder)
		entry string // what the error names
	}{
		{"KEYS/ in place of keys/", func(t *testing.T, f *store.Folder) {
			plantFile(t, f.Root(), "KEYS/"+keyFileName(b, 0), b)
		}, `"KEYS"`},
		{"a link in place of packs/", func(t *testing.T, f *store.Folder) {
			putKeyFile(t, f, 0, b)
			elsewhere := t.TempDir()
			plantFolder(t, elsewhere, "ab")
			plantLink(t, filepath.Join(f.Root(), "packs"), elsewhere)
		}, `"packs"`},
		{"a file named log", func(t *testing.T, f *store.Folder) {
			putKeyFile(t, f, 0, b)
			plantFile(t, f.Root(), "log", []byte("not a folder"))
		}, `"log"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "layout "+c.name)
			f := newVaultFolder(t)
			c.plant(t, f)
			v, err := Open(t.Context(), f, u, o)
			if err == nil {
				v.Close()
				t.Fatal("Open opened the vault")
			}
			if !errors.Is(err, ErrLayout) {
				t.Fatalf("Open gives %v, want ErrLayout", err)
			}
			if !strings.Contains(err.Error(), c.entry) {
				t.Errorf("Open's error %q does not name %s", err, c.entry)
			}
			if got := filesUnder(t, o.StateRoot); len(got) != 0 {
				t.Errorf("the state root holds %q, want nothing", got)
			}
		})
	}

	t.Run("keys/ beside Keys/", func(t *testing.T) {
		o, _ := testOptions(t, "layout keys/ beside Keys/")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, b)
		if caseSensitiveDisk(t) {
			other := newTestVault(t, "layout another vault")
			ob := other.keyFile(other.newKey(0), 0, "another password")
			plantFile(t, f.Root(), "Keys/"+keyFileName(ob, 0), ob)
		}
		v, err := Open(t.Context(), f, u, o)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		v.Close()
		if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != 1 {
			t.Errorf("anchors holds %d entries, want the key file of keys/ alone", len(a.Entries))
		}
	})
}

// caseSensitiveDisk reports whether the disk of the test's temporary
// folders tells letter case apart, as internal/store's tests decide it: a
// folder and its case variant can both be made. On a disk that ignores
// case, it checks that the second name is the first folder, and logs it.
func caseSensitiveDisk(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	lower, upper := filepath.Join(dir, "case"), filepath.Join(dir, "CASE")
	if err := os.Mkdir(lower, 0o700); err != nil {
		t.Fatal(err)
	}
	err := os.Mkdir(upper, 0o700)
	if err == nil {
		return true
	}
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("making %s beside %s: %v", upper, lower, err)
	}
	a, errA := os.Lstat(lower)
	b, errB := os.Lstat(upper)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Fatalf("%s is refused as existing but is not %s (%v, %v)", upper, lower, errA, errB)
	}
	t.Log("the temporary folders' disk ignores letter case: a name and its case variant cannot both exist, so only keys/ is there")
	return false
}
