// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestCreateNeedsReadBack checks the read-back that making a vault needs
// (design 5.1 and 11.6; M2-D59). The recovery key's displayed form has
// F-142's 15 groups. Create refuses with ErrReadBack, writing nothing to the
// vault folder or the state root, until two different key groups, of
// groups 1 to 13, were confirmed: before any, after wrong ones, after
// groups 0 and 14, after one, and after that one again. A wrong group
// confirms nothing: another group's text, a character changed, missing or
// added, no text, a character F-143 refuses (U, a line feed, a carriage
// return), and a group number outside 0 to 14. Nor do groups 0 and 14 typed
// as shown, which hold no key character: the version character with the
// vault id's fingerprint, and the check character alone (the main Claude
// session's decision on finding fit/readback-accepts-non-key-groups of the
// review of slice 4's part A). A right key group typed as F-143 lets a
// person type it, in lower case, with o or O for 0 and l, L, I or i for 1,
// and with spaces, tabs and dashes, confirms it. With two key groups
// confirmed, Create writes one key file at its name,
// which opens with the password and with the recovery key as shown, and
// records it in the device's state, its copy in keyfiles and its entry in
// anchors, timed by the session's clock; and it wipes the draft, which then
// shows no key, confirms nothing and makes no second vault.
//
// Rules: F-142, F-143.
// Break it by: in ConfirmGroup, record a wrong group as confirmed.
func TestCreateNeedsReadBack(t *testing.T) {
	o, clock := testOptions(t, "create read-back")
	f := newVaultFolder(t)
	s := newRecordingStore(f)
	password := []byte("a password typed twice")
	d, err := NewVault(o)
	if err != nil {
		t.Fatal(err)
	}
	create := func() (*Vault, error) { return d.Create(t.Context(), s, password, testArgon) }
	text := d.RecoveryKeyText()
	groups := strings.Split(text, "-")
	if len(groups) != 15 {
		t.Fatalf("RecoveryKeyText gives %d groups, want 15 (F-142)", len(groups))
	}
	for i, g := range groups {
		want := 4
		switch i {
		case 0:
			want = 5 // the version character and four fingerprint characters
		case len(groups) - 1:
			want = 1 // the check character alone
		}
		if len(g) != want {
			t.Fatalf("group %d of the recovery key has %d characters, want %d (F-142)", i, len(g), want)
		}
	}

	wroteNothing := func(when string) {
		t.Helper()
		if n := countCalls(s.Calls(), "PutNew"); n != 0 {
			t.Fatalf("%s: %d PutNew calls, want none", when, n)
		}
		if got := filesUnder(t, f.Root()); len(got) != 0 {
			t.Fatalf("%s: the vault folder holds %q, want nothing", when, got)
		}
		if got := filesUnder(t, o.StateRoot); len(got) != 0 {
			t.Fatalf("%s: the state root holds %q, want nothing", when, got)
		}
	}
	refused := func(when string) {
		t.Helper()
		if _, err := create(); !errors.Is(err, ErrReadBack) {
			t.Fatalf("%s: Create gives %v, want ErrReadBack", when, err)
		}
		wroteNothing(when)
	}
	refused("before any group was confirmed")

	// A key group holding a 1 and another holding a 0, so that each way
	// F-143 lets a person type them is tried.
	one := keyGroupWith(groups, '1', 0)
	zero := keyGroupWith(groups, '0', one)
	if one == 0 || zero == 0 {
		t.Fatal("the test vault's recovery key has no key group with a 1 and another with a 0; change the source name")
	}
	if groups[5] == groups[6] {
		t.Fatal("groups 5 and 6 of the test vault's recovery key are alike; change the source name")
	}

	changed := []byte(groups[2])
	if changed[0] == 'A' {
		changed[0] = 'B'
	} else {
		changed[0] = 'A'
	}
	for _, w := range []struct {
		what  string
		group int
		typed string
	}{
		{"another group's text", 5, groups[6]},
		{"a character changed", 2, string(changed)},
		{"a character missing", 7, groups[7][1:]},
		{"a character added", 9, groups[9] + "0"},
		{"no text", 3, ""},
		{"a U, which F-143 refuses", 4, groups[4][:3] + "U"},
		{"a line feed after the group", 11, groups[11] + "\n"},
		{"a carriage return after the group", 12, groups[12] + "\r"},
		{"group 15, which does not exist", 15, groups[14]},
		{"group -1", -1, groups[0]},
	} {
		if d.ConfirmGroup(w.group, w.typed) {
			t.Errorf("ConfirmGroup(%d) with %s confirmed it", w.group, w.what)
		}
	}
	refused("after wrong groups")

	// Groups 0 and 14, typed as shown, confirm nothing: group 0 is the
	// version character and the vault id's fingerprint, the same for every
	// recovery key of the vault, and group 14 the check character alone, so
	// typing them back proves nothing about the key the person wrote down
	// (finding fit/readback-accepts-non-key-groups of the review of slice
	// 4's part A, and the main Claude session's decision on it).
	for _, g := range []int{0, len(groups) - 1} {
		if d.ConfirmGroup(g, groups[g]) {
			t.Errorf("ConfirmGroup(%d) confirmed group %q, which holds no key character", g, groups[g])
		}
	}
	refused("after groups 0 and 14 as shown")

	for _, alias := range "lLIi" {
		typed := typedAs(groups[one], 'o', alias)
		if !d.ConfirmGroup(one, typed) {
			t.Fatalf("ConfirmGroup(%d, %q) refused group %q typed as F-143 allows", one, typed, groups[one])
		}
		refused(fmt.Sprintf("with group %d confirmed, typed with %c for 1", one, alias))
	}
	if !d.ConfirmGroup(one, " "+groups[one]+"\t") {
		t.Fatalf("ConfirmGroup(%d) refused the group as shown, between a space and a tab", one)
	}
	refused("with one group confirmed again as shown")

	for _, alias := range "oO" {
		typed := typedAs(groups[zero], alias, 'l')
		if !d.ConfirmGroup(zero, typed) {
			t.Fatalf("ConfirmGroup(%d, %q) refused group %q typed as F-143 allows", zero, typed, groups[zero])
		}
	}
	v, err := create()
	if err != nil {
		t.Fatalf("Create with two groups confirmed: %v", err)
	}
	if v == nil {
		t.Fatal("Create returned no vault")
	}

	// One key file, at its name, which the password and the recovery key as
	// shown both open.
	if n := countCalls(s.Calls(), "PutNew"); n != 1 {
		t.Fatalf("%d PutNew calls, want 1", n)
	}
	items, err := f.List(t.Context(), store.KindKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("keys/ holds %d files, want 1", len(items))
	}
	b := readStoreFile(t, f, store.KindKey, items[0].Name)
	kf, err := format.ParseKeyFile(b, testFloor)
	if err != nil {
		t.Fatal(err)
	}
	if name := "keys/" + items[0].Name; name != format.KeyFilePath(kf.Unverified.FileGen, wire.ObjectIDOf(b)) {
		t.Errorf("the key file is at %s, not at its name", name)
	}
	byPassword, err := kf.UnlockPassword(password)
	if err != nil {
		t.Fatalf("the key file does not open with the password: %v", err)
	}
	defer byPassword.Wipe()
	rk, err := format.ParseRecoveryKey(text)
	if err != nil {
		t.Fatal(err)
	}
	defer rk.Wipe()
	byRecovery, err := kf.UnlockRecovery(rk)
	if err != nil {
		t.Fatalf("the key file does not open with the recovery key as shown: %v", err)
	}
	defer byRecovery.Wipe()
	h := byRecovery.Header

	// The device's state records it: its copy, then its entry and the marks.
	dir, err := state.OpenReadOnly(o.StateRoot, h.VaultID)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	copies, err := dir.LoadKeyFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(copies.Files) != 1 || !bytes.Equal(copies.Files[0], b) {
		t.Errorf("keyfiles holds %d copies, want the key file's bytes alone", len(copies.Files))
	}
	a, err := dir.LoadAnchors()
	if err != nil {
		t.Fatal(err)
	}
	want := state.KeyFileEntry{
		SHA256: sha256.Sum256(b), FileGen: h.FileGen, KeyID: h.KeyID, KeyGen: h.KeyGen,
		MinWriter: h.MinWriter, FirstAuthenticated: clock.Now().UnixNano(),
	}
	if a.VaultID != h.VaultID || a.MarkFileGen != h.FileGen || a.MarkKeyGen != h.KeyGen ||
		len(a.Entries) != 1 || !entriesEqual(a.Entries[0], want) {
		t.Errorf("anchors holds vault %x, marks %d and %d, entries %+v; want vault %x, marks %d and %d, entry %+v",
			a.VaultID, a.MarkFileGen, a.MarkKeyGen, a.Entries, h.VaultID, h.FileGen, h.KeyGen, want)
	}

	// The draft is wiped, and makes no second vault.
	if got := d.RecoveryKeyText(); got != "" {
		t.Errorf("RecoveryKeyText after Create gives %q, want nothing", got)
	}
	if d.ConfirmGroup(zero, groups[zero]) {
		t.Error("ConfirmGroup after Create confirmed a group")
	}
	if _, err := create(); !errors.Is(err, ErrReadBack) {
		t.Errorf("a second Create gives %v, want ErrReadBack", err)
	}
	if n := countCalls(s.Calls(), "PutNew"); n != 1 {
		t.Errorf("%d PutNew calls after a second Create, want 1", n)
	}
}

// TestCreateRefusesNonEmptyKeys checks that Create refuses a vault folder
// whose keys/ holds a file a reader would consider, whatever its name and
// bytes (design 5.1 and 11.3; M2-D38): another vault's key file at its
// name, the same file still arriving, an empty file, a sync client's
// conflict copy and a file of any other name each give ErrNotEmpty, with
// nothing written to the vault folder or the state root. Files whose names
// begin with ".", such as .DS_Store and a writer's temporary file, do not
// count, nor does an empty keys/, and Create then makes the vault beside
// them. Each case runs over a store that lists keys/ whole and over one
// that also lists it in batches (store.BatchLister), which a refusal then
// comes from.
//
// Rules: F-084, F-016.
// Break it by: drop the listing of keys/ that Create makes before writing.
func TestCreateRefusesNonEmptyKeys(t *testing.T) {
	other := newTestVault(t, "create keys/ another vault")
	b := other.keyFile(other.newKey(0), 0, "another vault's password")
	name := format.KeyFilePath(0, wire.ObjectIDOf(b))
	conflict := strings.TrimSuffix(name, ".cck") + " (conflicted copy).cck"

	cases := []struct {
		name    string
		files   map[string][]byte // relative to the vault folder
		keysDir bool              // make keys/ before Create
		refused bool
	}{
		{"another vault's key file", map[string][]byte{name: b}, false, true},
		{"a key file still arriving", map[string][]byte{name: b[:len(b)/2]}, false, true},
		{"an empty file", map[string][]byte{"keys/empty.cck": nil}, false, true},
		{"a conflict copy", map[string][]byte{conflict: b}, false, true},
		{"a file of any other name", map[string][]byte{"keys/notes.txt": []byte("not a key file")}, false, true},
		{"files whose names begin with a dot", map[string][]byte{
			"keys/.DS_Store":       {0, 0, 0, 1},
			"keys/.cc-tmp-1a2b3c4": b,
		}, false, false},
		{"an empty keys/", nil, true, false},
	}
	stores := []struct {
		name string
		wrap func(*store.Folder) recorder
	}{
		{"List", func(f *store.Folder) recorder { return newRecordingStore(f) }},
		{"ListEach", func(f *store.Folder) recorder { return newRecordingFolder(f) }},
	}
	for _, c := range cases {
		for _, st := range stores {
			t.Run(c.name+"/"+st.name, func(t *testing.T) {
				o, _ := testOptions(t, "create keys/ "+c.name)
				f := newVaultFolder(t)
				if c.keysDir {
					plantFolder(t, f.Root(), "keys")
				}
				for rel, data := range c.files {
					plantFile(t, f.Root(), rel, data)
				}
				before := filesUnder(t, f.Root())
				s := st.wrap(f)
				d, err := NewVault(o)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Wipe()
				confirmTwoGroups(t, d)
				_, err = d.Create(t.Context(), s, []byte("a password"), testArgon)

				calls := s.Calls()
				puts := countCalls(calls, "PutNew")
				if c.refused {
					if !errors.Is(err, ErrNotEmpty) {
						t.Fatalf("Create gives %v, want ErrNotEmpty", err)
					}
					if puts != 0 {
						t.Errorf("%d PutNew calls, want none", puts)
					}
					if n, other := countCalls(calls, st.name), countCalls(calls, otherListing[st.name]); n != 1 || other != 0 {
						t.Errorf("Create made %d %s and %d %s calls, want one %s alone", n, st.name, other, otherListing[st.name], st.name)
					}
					if after := filesUnder(t, f.Root()); !slices.Equal(after, before) {
						t.Errorf("the vault folder holds %q after Create, want %q as before", after, before)
					}
					if got := filesUnder(t, o.StateRoot); len(got) != 0 {
						t.Errorf("the state root holds %q, want nothing", got)
					}
					return
				}
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				if puts != 1 {
					t.Errorf("%d PutNew calls, want 1", puts)
				}
				items, err := f.List(t.Context(), store.KindKey, "")
				if err != nil {
					t.Fatal(err)
				}
				if len(items) != 1 {
					t.Errorf("keys/ holds %d files a reader considers, want the new key file alone", len(items))
				}
				for rel, data := range c.files {
					if got := readFile(t, f.Root(), rel); !bytes.Equal(got, data) {
						t.Errorf("%s changed", rel)
					}
				}
			})
		}
	}
}

// recorder is a store that records its calls: a recordingStore, or a
// recordingFolder, which adds the folder's optional interfaces.
type recorder interface {
	store.Store
	Calls() []storeCall
}

// otherListing names, for each way of listing a folder, the other one.
var otherListing = map[string]string{"List": "ListEach", "ListEach": "List"}

// keyGroupWith returns the first of the 13 key groups of a recovery key
// shown as groups (F-142), numbered 1 to 13, that holds the character c and
// is not group not, or 0 when there is none.
func keyGroupWith(groups []string, c rune, not int) int {
	for g := 1; g <= 13 && g < len(groups); g++ {
		if g != not && strings.ContainsRune(groups[g], c) {
			return g
		}
	}
	return 0
}

// typedAs returns a recovery key's group as a person may type it under
// F-143: its letters in lower case, each 0 as zero and each 1 as one, and a
// space, a tab or a dash between its characters, in turn.
func typedAs(g string, zero, one rune) string {
	seps := []string{" ", "\t", "-"}
	var b strings.Builder
	for i, c := range strings.ToLower(g) {
		if i > 0 {
			b.WriteString(seps[(i-1)%len(seps)])
		}
		switch c {
		case '0':
			c = zero
		case '1':
			c = one
		}
		b.WriteRune(c)
	}
	return b.String()
}

// countCalls returns how many of calls are of method.
func countCalls(calls []storeCall, method string) int {
	n := 0
	for _, c := range calls {
		if c.Method == method {
			n++
		}
	}
	return n
}

// readStoreFile returns the bytes of the file name of kind in s.
func readStoreFile(tb testing.TB, s store.Store, kind store.Kind, name string) []byte {
	tb.Helper()
	r, err := s.Get(tb.Context(), kind, name)
	if err != nil {
		tb.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// entriesEqual reports whether two anchors entries are equal, field by
// field.
func entriesEqual(a, b state.KeyFileEntry) bool {
	return a.SHA256 == b.SHA256 && a.FileGen == b.FileGen && a.KeyID == b.KeyID &&
		a.KeyGen == b.KeyGen && a.MinWriter == b.MinWriter &&
		slices.Equal(a.History, b.History) && len(a.Cutoffs) == len(b.Cutoffs) &&
		a.FirstAuthenticated == b.FirstAuthenticated && a.AcceptedGone == b.AcceptedGone
}
