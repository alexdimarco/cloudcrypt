// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
// not read as empty. The refresh lists only the folders not stood in for,
// as the store's error now names each folder stood in for
// (store.LayoutError): a password change that arrived in the keys folder is
// recorded unless keys/ is stood in for; a segment that arrived in log/ is
// merged unless keys/ or log/ is stood in for, F-212 putting keys/ before
// any segment; and a segment cut short at its own name there is counted as
// not delivered unless log/ is stood in for. Once the layout is put right,
// the next refresh ends the stop, records the password change and merges
// the segment.
//
// The in-session half first asked that the segment not be merged while any
// of the three folders was stood in for, packs/ included: the store's
// check named the entries only in its error's text, so a refresh read none
// of them (the note of 2026-12-12 beside the plan's 3.2 step 0). With a
// link in place of packs/, the segment is now merged during the break, as
// the plan's 3.2 step 0 asks (an open item of the builder of sub-step 7,
// which the fix round of the review of slice 4's part B1 closes; the owner
// should confirm the changed case). A store whose check gives store.ErrLayout
// naming no folder by a store.LayoutError, as another store's might, gets
// the first reading: the refresh lists none of the three [judgement: no
// folder is taken as empty].
//
// Rules: F-198, F-011.
// Break it by: remove the CheckLayout call at the start of Open (the cases
// at Open fail), or the one at the start of Refresh (the cases in a session
// fail), or make a refresh list none of the three folders while any is
// stood in for (the case of a link in place of packs/ fails).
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
			// aside is the kind whose folder the case stands an entry in
			// place of, and keys the name of the folder that then holds the
			// key files.
			aside store.Kind
			keys  string
			// spoil stands an entry in the place of one of the three
			// folders of the vault folder at root, and mend puts it right.
			spoil, mend func(t *testing.T, root string)
		}{
			// Through a name of another spelling, so that no rename only
			// changes letter case, which systems treat apart.
			{"KEYS/ in place of keys/", store.KindKey, "KEYS", func(t *testing.T, root string) {
				rename(t, root, "keys", "keys, moved aside")
				rename(t, root, "keys, moved aside", "KEYS")
			}, func(t *testing.T, root string) {
				rename(t, root, "KEYS", "keys, moved aside")
				rename(t, root, "keys, moved aside", "keys")
			}},
			{"a link in place of packs/", store.KindPack, "keys", func(t *testing.T, root string) {
				elsewhere := t.TempDir()
				plantFolder(t, elsewhere, "ab")
				plantLink(t, filepath.Join(root, "packs"), elsewhere)
			}, func(t *testing.T, root string) {
				rename(t, root, "packs", "packs, a link moved aside")
			}},
			{"a file named log", store.KindSegment, "keys", func(t *testing.T, root string) {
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
				rs := newRecordingFolder(f)
				v := mustOpen(t, rs, u, o)
				defer v.Close()
				if st := v.Status(); len(st.Stops) != 0 {
					t.Fatalf("before the layout changed, Status lists stops %+v", st.Stops)
				}
				s1 := tv.segment(k, 2)
				plantFile(t, root, "log/"+segName(s1), s1)
				s2 := tv.segment(k, 3)
				plantFile(t, root, "log/"+segName(s2), s2[:len(s2)/2])
				c.spoil(t, root)
				kf1 := tv.keyFile(k, 1, "a new password")
				plantFile(t, root, c.keys+"/"+keyFileName(kf1, 1), kf1)
				start := len(rs.Calls())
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
				calls := rs.Calls()[start:]
				for _, kind := range []store.Kind{store.KindKey, store.KindPack, store.KindSegment} {
					if got := listsKind(calls, kind); got != (kind != c.aside) {
						t.Errorf("with the layout broken, the refresh lists %v/: %v; want only the folders not stood in for listed", kind, got)
					}
				}
				if got, want := loadAnchors(t, o.StateRoot, tv.ID).MarkFileGen, uint64(1); (got == want) != (c.aside != store.KindKey) {
					t.Errorf("with the layout broken, anchors holds the fileGen mark %d; want the password change recorded (mark %d) unless keys/ is stood in for", got, want)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); ok != (c.aside == store.KindPack) {
					t.Errorf("with the layout broken, the refresh merged the segment new in log/: %v; want it merged unless keys/ or log/ is stood in for", ok)
				}
				if got := st.Waiting.NotDelivered.Count; (got == 1) != (c.aside != store.KindSegment) || got > 1 {
					t.Errorf("with the layout broken, Status counts %d files not delivered; want the segment cut short counted unless log/ is stood in for", got)
				}
				c.mend(t, root)
				mustRefresh(t, v)
				st = v.Status()
				if hasStop(st, StopLayout) || len(st.Stops) != 0 {
					t.Errorf("once the layout is put right, Status lists the stops %+v; want none", st.Stops)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); !ok {
					t.Error("once the layout is put right, the refresh did not merge the segment new in log/")
				}
				if got := loadAnchors(t, o.StateRoot, tv.ID).MarkFileGen; got != 1 {
					t.Errorf("once the layout is put right, anchors holds the fileGen mark %d; want the password change recorded, 1", got)
				}
				if got := st.Waiting.NotDelivered.Count; got != 1 {
					t.Errorf("once the layout is put right, Status counts %d files not delivered; want the segment cut short, 1", got)
				}
			})
		}
	})

	// A store whose check gives store.ErrLayout naming no folder by a
	// store.LayoutError, as another store's might: no folder is taken as
	// empty, so the refresh lists none of the three [judgement].
	t.Run("in a session, a check that names no folder", func(t *testing.T) {
		o, _ := testOptions(t, "layout in a session no folder named")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, b)
		rs := newRecordingFolder(f)
		v := mustOpen(t, rs, u, o)
		defer v.Close()
		s1 := tv.segment(k, 2)
		plantFile(t, root, "log/"+segName(s1), s1)
		kf1 := tv.keyFile(k, 1, "a new password")
		putKeyFile(t, f, 1, kf1)
		rs.failCalls(func(c storeCall) error {
			if c.Method == "CheckLayout" {
				return fmt.Errorf("a store's own check: %w", store.ErrLayout)
			}
			return nil
		})
		start := len(rs.Calls())
		if _, err := v.Refresh(t.Context()); err != nil {
			t.Fatalf("Refresh with the layout broken: %v", err)
		}
		if st := v.Status(); !hasStop(st, StopLayout) {
			t.Errorf("with the layout broken, Status lists the stops %+v; want StopLayout", st.Stops)
		}
		for _, kind := range []store.Kind{store.KindKey, store.KindPack, store.KindSegment} {
			if listsKind(rs.Calls()[start:], kind) {
				t.Errorf("with a check that names no folder, the refresh lists %v/; want none of the three listed", kind)
			}
		}
		if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); ok {
			t.Error("with a check that names no folder, the refresh merged the segment new in log/")
		}
		if got := loadAnchors(t, o.StateRoot, tv.ID).MarkFileGen; got != 0 {
			t.Errorf("with a check that names no folder, anchors holds the fileGen mark %d; want 0, keys/ not read", got)
		}
		rs.failCalls(nil)
		mustRefresh(t, v)
		if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); !ok || loadAnchors(t, o.StateRoot, tv.ID).MarkFileGen != 1 {
			t.Errorf("once the check passes, the segment is merged: %v, and the fileGen mark is %d; want merged and 1", ok, loadAnchors(t, o.StateRoot, tv.ID).MarkFileGen)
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

// TestUnlockRefusesLayout checks that Unlock asks the store's layout check
// before it reads keys/, as Open does and as Refresh's step 0 does (design
// 5.2 step 1, the slice 1 note beside 5.3; the slice 4 plan's 3.2 step 0
// with its notes), as the main Claude session decided on the open item
// tests-loose-ends/open-6 of the first fix round of the review of slice 4's
// part B1, which the owner will confirm. During a session, a link comes to
// stand in place of keys/ (a symbolic link on Unix, a junction on Windows)
// and leads to the real folder, moved aside, which holds the session's key
// file of K1, a key file of a new key K2 whose password the person types,
// and a key file cut short at its own name, whose first-seen time timers
// holds (F-188).
//   - Unlock with K2's password gives ErrLayout naming keys, as Open does
//     for a broken layout, and touches nothing: it makes no call of keys/,
//     through the link or otherwise, writes nothing to the vault folder,
//     changes no file of this device's state, so timers keeps the first-seen
//     time, and leaves the session's rows of keys/ and Status as they were.
//   - Once keys/ is put right and links stand in place of packs/ and log/
//     instead, Unlock goes on, since it reads keys/ alone: K2's password
//     opens K2's key file, which is recorded, and nothing is written to the
//     vault folder.
//
// Rules: F-198, F-011.
// Break it by: remove the layout check at the start of Unlock (the case of
// keys/ fails); or refuse the unlocker whenever the check names a folder,
// whichever it is (the case of packs/ and log/ fails).
func TestUnlockRefusesLayout(t *testing.T) {
	tv := newTestVault(t, "unlock layout")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, _ := testOptions(t, "unlock layout")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	rs := newRecordingFolder(f)
	v := mustOpen(t, rs, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1))
	putKeyFile(t, f, 1, f2)
	cut := tv.keyFile(k1, 2, p1)
	cutRel := "keys/" + keyFileName(cut, 2)
	plantFile(t, root, cutRel, cut[:len(cut)/2])
	mustRefresh(t, v)
	if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, tv.ID), cutRel); !ok {
		t.Fatal("before the layout changed, timers holds no first-seen time for the key file cut short")
	}
	rowNames := func() []string {
		var names []string
		for _, r := range v.keys.rows {
			names = append(names, r.name)
		}
		return names
	}
	u2 := Unlocker{Password: []byte(p2), VaultID: tv.ID}

	rename(t, root, "keys", "keys, moved aside")
	plantLink(t, filepath.Join(root, "keys"), filepath.Join(root, "keys, moved aside"))
	state, rows, st, vault := stateFiles(t, o.StateRoot), rowNames(), v.Status(), filesUnder(t, root)
	start := len(rs.Calls())
	err := v.Unlock(t.Context(), u2)
	if !errors.Is(err, ErrLayout) || !errors.Is(err, store.ErrLayout) || !strings.Contains(err.Error(), `"keys"`) {
		t.Errorf("Unlock with a link in place of keys/ gives %v; want ErrLayout naming \"keys\"", err)
	}
	for _, c := range rs.Calls()[start:] {
		if c.Kind == store.KindKey || c.Method == "PutNew" {
			t.Errorf("with a link in place of keys/, Unlock called %s %v %q; want no call of keys/ and no write", c.Method, c.Kind, c.Name)
		}
	}
	if got := stateFiles(t, o.StateRoot); !maps.EqualFunc(got, state, bytes.Equal) {
		t.Error("with a link in place of keys/, Unlock changed this device's state")
	}
	if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, tv.ID), cutRel); !ok {
		t.Error("with a link in place of keys/, Unlock dropped the first-seen time of the key file cut short from timers")
	}
	if got := rowNames(); !slices.Equal(got, rows) {
		t.Errorf("with a link in place of keys/, Unlock left the session the rows of keys/ %q; want %q, as they were", got, rows)
	}
	if got := v.Status(); !reflect.DeepEqual(got, st) {
		t.Errorf("with a link in place of keys/, Unlock changed Status to %+v; want %+v", got, st)
	}
	if got := filesUnder(t, root); !slices.Equal(got, vault) {
		t.Errorf("with a link in place of keys/, Unlock changed the vault folder to %q; want %q", got, vault)
	}

	rename(t, root, "keys", "keys, a link moved aside")
	rename(t, root, "keys, moved aside", "keys")
	elsewhere := t.TempDir()
	plantFolder(t, elsewhere, "ab")
	plantLink(t, filepath.Join(root, "packs"), elsewhere)
	plantLink(t, filepath.Join(root, "log"), elsewhere)
	vault = filesUnder(t, root)
	start = len(rs.Calls())
	if err := v.Unlock(t.Context(), u2); err != nil {
		t.Fatalf("Unlock with links in place of packs/ and log/ gives %v; want K2's key file opened", err)
	}
	if !listsKind(rs.Calls()[start:], store.KindKey) {
		t.Error("with links in place of packs/ and log/, Unlock did not read keys/")
	}
	for _, c := range rs.Calls()[start:] {
		if c.Method == "PutNew" {
			t.Errorf("with links in place of packs/ and log/, Unlock wrote %v %q to the vault folder", c.Kind, c.Name)
		}
	}
	if a := loadAnchors(t, o.StateRoot, tv.ID); a.MarkFileGen != 1 || !slices.Contains(a.Superseded, k1.ID) {
		t.Errorf("after the Unlock, anchors holds the fileGen mark %d and the superseded keys %x; want K2's key file recorded, mark 1, and K1 superseded", a.MarkFileGen, a.Superseded)
	}
	if got := filesUnder(t, root); !slices.Equal(got, vault) {
		t.Errorf("with links in place of packs/ and log/, Unlock changed the vault folder to %q; want %q", got, vault)
	}
}

// listsKind reports whether calls list the folder of kind: a List or a
// ListEach of keys/, or ShardTimes, List or ListEach of packs/ or log/.
func listsKind(calls []storeCall, kind store.Kind) bool {
	return slices.ContainsFunc(calls, func(c storeCall) bool {
		return c.Kind == kind && (c.Method == "List" || c.Method == "ListEach" || c.Method == "ShardTimes")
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

// TestCreateRefusesLayout checks that Create asks the store's layout check
// before it lists keys/ and writes the vault's first key file (F-198;
// design 5.1; the owner's decision on the slice 4 plan's Q30, by which a
// store call looks up only the exact name keys): with a folder KEYS/ in
// place of keys/, or a link in its place to an empty folder (a symbolic
// link on Unix, a junction on Windows), Create gives ErrLayout naming the
// entry and writes nothing, neither in the vault folder, nor behind the
// link, nor in the state root, and keeps the draft, so that Create may be
// asked again once the layout is put right. On a disk that ignores letter
// case, a store call reaches KEYS/ by the name keys and would write the key
// file in it; only the check, which reads the vault folder's own entries,
// names it. With KEYS/ renamed to keys, Create then makes the vault.
//
// Rules: F-198, F-084.
// Break it by: remove the layout check from Create (with a link in place of
// keys/, and with KEYS/ on a disk that tells letter case apart, Create then
// gives the store's ErrLayout from its write, not ErrLayout; with KEYS/ on
// a disk that ignores letter case, it writes the key file in KEYS/, records
// the new vault in the state root and wipes the draft).
func TestCreateRefusesLayout(t *testing.T) {
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, root, elsewhere string)
		entry string // what the error names
		mend  func(t *testing.T, root string)
	}{
		{"KEYS/ in place of keys/", func(t *testing.T, root, _ string) {
			plantFolder(t, root, "KEYS")
		}, `"KEYS"`, func(t *testing.T, root string) {
			rename(t, root, "KEYS", "keys, moved aside")
			rename(t, root, "keys, moved aside", "keys")
		}},
		{"a link in place of keys/", func(t *testing.T, root, elsewhere string) {
			plantLink(t, filepath.Join(root, "keys"), elsewhere)
		}, `"keys"`, func(t *testing.T, root string) {
			rename(t, root, "keys", "keys, a link moved aside")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "create layout "+c.name)
			f := newVaultFolder(t)
			root, elsewhere := f.Root(), t.TempDir()
			c.plant(t, root, elsewhere)
			vault, behind := filesUnder(t, root), filesUnder(t, elsewhere)
			s := newRecordingFolder(f)
			d, err := NewVault(o)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Wipe()
			confirmTwoGroups(t, d)
			_, err = d.Create(t.Context(), s, []byte("a password"), testArgon)
			if !errors.Is(err, ErrLayout) || !errors.Is(err, store.ErrLayout) || !strings.Contains(err.Error(), c.entry) {
				t.Fatalf("Create with %s gives %v; want ErrLayout naming %s", c.name, err, c.entry)
			}
			if n := countCalls(s.Calls(), "PutNew"); n != 0 {
				t.Errorf("Create with %s made %d PutNew calls, want none", c.name, n)
			}
			if got := filesUnder(t, root); !slices.Equal(got, vault) {
				t.Errorf("Create with %s left the vault folder holding %q, want %q as before", c.name, got, vault)
			}
			if got := filesUnder(t, elsewhere); !slices.Equal(got, behind) {
				t.Errorf("Create with %s left the folder behind the link holding %q, want %q as before", c.name, got, behind)
			}
			if got := filesUnder(t, o.StateRoot); len(got) != 0 {
				t.Errorf("Create with %s left the state root holding %q, want nothing", c.name, got)
			}
			if d.RecoveryKeyText() == "" {
				t.Fatalf("Create with %s wiped the draft", c.name)
			}
			c.mend(t, root)
			v, err := d.Create(t.Context(), s, []byte("a password"), testArgon)
			if err != nil {
				t.Fatalf("Create once the layout is put right: %v", err)
			}
			v.Close()
		})
	}
}
