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

	"github.com/alexdimarco/cloudcrypt/internal/format"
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
// vault opens with keys/ alone.
//
// And that Refresh asks it first too (the slice 1 note beside design 5.3;
// the slice 4 plan's 3.2 step 0): when, during a session, keys/ comes to be
// named KEYS/, a link comes to stand in place of packs/, or log/ moves away
// and a file named log takes its place, the refresh gives no error and
// Status lists StopLayout, the view is not report-only, no older vault is
// served and no key file Locks the vault, since a folder stood in for is
// not read as empty; a segment that arrived in log/ is not merged while
// any of the three is stood in for. Once the layout is put right, the next
// refresh ends the stop and merges the segment.
//
// Rules: F-198, F-011.
// Break it by: remove the CheckLayout call at the start of Open (the cases
// at Open fail), or the one at the start of Refresh (the cases in a session
// fail).
func TestOpenRefusesLayout(t *testing.T) {
	tv := newTestVault(t, "layout")
	const password = "a password"
	k := tv.newKey(0)
	b := tv.keyFile(k, 0, password)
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

	t.Run("in a session", func(t *testing.T) {
		for _, c := range []struct {
			name string
			// spoil stands an entry in the place of one of the three
			// folders of the vault folder at root, and mend puts it right.
			spoil, mend func(t *testing.T, root string)
		}{
			// Through a name of another spelling, so that no rename only
			// changes letter case, which systems treat apart.
			{"KEYS/ in place of keys/", func(t *testing.T, root string) {
				rename(t, root, "keys", "keys, moved aside")
				rename(t, root, "keys, moved aside", "KEYS")
			}, func(t *testing.T, root string) {
				rename(t, root, "KEYS", "keys, moved aside")
				rename(t, root, "keys, moved aside", "keys")
			}},
			{"a link in place of packs/", func(t *testing.T, root string) {
				elsewhere := t.TempDir()
				plantFolder(t, elsewhere, "ab")
				plantLink(t, filepath.Join(root, "packs"), elsewhere)
			}, func(t *testing.T, root string) {
				rename(t, root, "packs", "packs, a link moved aside")
			}},
			{"a file named log", func(t *testing.T, root string) {
				rename(t, root, "log", "log, moved aside")
				plantFile(t, root, "log", []byte("not a folder"))
			}, func(t *testing.T, root string) {
				rename(t, root, "log", "log, a file moved aside")
				rename(t, root, "log, moved aside", "log")
			}},
		} {
			t.Run(c.name, func(t *testing.T) {
				o, _ := testOptions(t, "layout in a session "+c.name)
				f := newVaultFolder(t)
				root := f.Root()
				putKeyFile(t, f, 0, b)
				s0 := tv.segment(k, 1)
				plantFile(t, root, "log/"+segName(s0), s0)
				v := mustOpen(t, f, u, o)
				defer v.Close()
				if st := v.Status(); len(st.Stops) != 0 {
					t.Fatalf("before the layout changed, Status lists stops %+v", st.Stops)
				}
				s1 := tv.segment(k, 2)
				plantFile(t, root, "log/"+segName(s1), s1)
				c.spoil(t, root)
				if _, err := v.Refresh(t.Context()); err != nil {
					t.Fatalf("Refresh with the layout broken: %v", err)
				}
				st := v.Status()
				if !hasStop(st, StopLayout) {
					t.Errorf("with the layout broken, Status lists the stops %+v; want StopLayout", st.Stops)
				}
				if v.Snapshot().ReportOnly() || st.OlderVault != nil || len(st.Locked) != 0 {
					t.Errorf("with the layout broken, the view is report-only: %v, Status shows an older vault %+v and Locked %+v; want none of them", v.Snapshot().ReportOnly(), st.OlderVault, st.Locked)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
					t.Error("with the layout broken, the view lost the folder merged at Open")
				}
				if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); ok {
					t.Error("with the layout broken, the refresh merged a segment new in log/")
				}
				c.mend(t, root)
				mustRefresh(t, v)
				if st := v.Status(); hasStop(st, StopLayout) || len(st.Stops) != 0 {
					t.Errorf("once the layout is put right, Status lists the stops %+v; want none", st.Stops)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); !ok {
					t.Error("once the layout is put right, the refresh did not merge the segment new in log/")
				}
			})
		}
	})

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

// rename renames the entry from of the folder root to to.
func rename(t *testing.T, root, from, to string) {
	t.Helper()
	if err := os.Rename(filepath.Join(root, from), filepath.Join(root, to)); err != nil {
		t.Fatal(err)
	}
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
