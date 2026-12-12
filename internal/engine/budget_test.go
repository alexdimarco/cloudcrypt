// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// keyState returns the bytes of both copies of anchors and of keyfiles in
// this device's state under root, by path relative to it.
func keyState(tb testing.TB, root string) map[string][]byte {
	tb.Helper()
	files := stateFiles(tb, root)
	maps.DeleteFunc(files, func(name string, _ []byte) bool {
		base := name[strings.LastIndex(name, "/")+1:]
		return !slices.Contains([]string{"anchors", "anchors.2", "keyfiles", "keyfiles.2"}, base)
	})
	return files
}

// keyGets returns how many of calls are a Get of one of the files names in
// keys/.
func keyGets(calls []storeCall, names []string) int {
	n := 0
	for _, c := range calls {
		if c.Method == "Get" && c.Kind == store.KindKey && slices.Contains(names, c.Name) {
			n++
		}
	}
	return n
}

// TestSupersededKeyFilesNotRecorded checks Rule A of the slice 4 plan's
// section 5.4 (decision Q1): a key file that authenticates and whose key is
// superseded, by what this device recorded or by the key files present, gets
// no entry in anchors and no copy in keyfiles, since no decision reads it
// (F-167; the plan's 5.2). This device recorded K1, then K2, whose key file
// lists K1, so K1 is superseded. A holder of K1 then writes 100 key files of
// K1, with fileGens far above the mark:
//   - a refresh authenticates them, under K1's key from K2's history, and
//     leaves both copies of anchors and of keyfiles byte for byte as they
//     were; Status counts the 100 (SupersededKeyFiles, warn-only), and shows
//     no Locked state and no stop;
//   - a second refresh neither reads them again nor authenticates them
//     again: the session remembers them by their bytes' SHA-256;
//   - a device with no state of the vault, opening it with K2's saved key
//     while they are present (a password would meet only the flood, which
//     holds the 8 highest fileGens F-077 tries), records K2's key file
//     alone, K1's own key file being among those superseded at first sight,
//     and counts 101.
//
// Rules: F-167, F-081.
// Break it by: record an entry and a copy for a file whose key is superseded.
func TestSupersededKeyFilesNotRecorded(t *testing.T) {
	tv := newTestVault(t, "superseded key files")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, holders = "the first password", "the second password", "the old key holder's password"
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1))
	const flood = 100
	var floodFiles [][]byte
	for i := range flood {
		floodFiles = append(floodFiles, tv.keyFile(k1, uint64(1000+i), holders))
	}

	t.Run("a session", func(t *testing.T) {
		o, _ := testOptions(t, "superseded key files session")
		f := newVaultFolder(t)
		s := newRecordingFolder(f)
		putKeyFile(t, f, 0, f1)
		mustOpen(t, s, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		putKeyFile(t, f, 1, f2)
		v := mustOpen(t, s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		defer v.Close()
		if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k1.ID) {
			t.Fatalf("anchors records %x as superseded; want K1, so the case tests what it says", a.Superseded)
		}
		before := keyState(t, o.StateRoot)
		var names []string
		for i, b := range floodFiles {
			names = append(names, putKeyFile(t, f, uint64(1000+i), b))
		}
		mustRefresh(t, v)
		if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("the refresh changed anchors or keyfiles; a superseded key's key files are recorded nowhere")
		}
		if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != 2 || a.MarkFileGen != 1 {
			t.Errorf("anchors holds %d entries and mark %d; want K1's and K2's key files and K2's mark, 1", len(a.Entries), a.MarkFileGen)
		}
		st := v.Status()
		if st.SupersededKeyFiles != flood || len(st.Locked) != 0 || len(st.Stops) != 0 {
			t.Errorf("Status counts %d superseded key files, Locked %+v and stops %+v; want %d and none", st.SupersededKeyFiles, st.Locked, st.Stops, flood)
		}

		calls := len(s.Calls())
		mustRefresh(t, v)
		if n := keyGets(s.Calls()[calls:], names); n != 0 {
			t.Errorf("the second refresh read the superseded key's key files %d times; want none", n)
		}
		if st := v.Status(); st.SupersededKeyFiles != flood {
			t.Errorf("after the second refresh, Status counts %d superseded key files; want %d", st.SupersededKeyFiles, flood)
		}
		if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("the second refresh changed anchors or keyfiles")
		}
	})

	t.Run("a device with no state", func(t *testing.T) {
		o, _ := testOptions(t, "superseded key files no state")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, f1)
		putKeyFile(t, f, 1, f2)
		for i, b := range floodFiles {
			putKeyFile(t, f, uint64(1000+i), b)
		}
		v, st := openStatus(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if len(a.Entries) != 1 || a.Entries[0].KeyID != k2.ID || !slices.Contains(a.Superseded, k1.ID) {
			t.Errorf("anchors holds %d entries and superseded %x; want K2's key file alone and K1 superseded", len(a.Entries), a.Superseded)
		}
		if got := keyFileCopies(t, o.StateRoot, tv.ID); len(got) != 1 || !bytes.Equal(got[0], f2) {
			t.Errorf("keyfiles holds %d copies; want K2's key file's alone", len(got))
		}
		if st.SupersededKeyFiles != flood+1 || len(st.Locked) != 0 || len(st.Stops) != 0 {
			t.Errorf("Status counts %d superseded key files, Locked %+v and stops %+v; want %d and none", st.SupersededKeyFiles, st.Locked, st.Stops, flood+1)
		}
		if item := v.KeyForKeychain(); item.KeyID != k2.ID {
			t.Errorf("KeyForKeychain gives key %x; want K2's", item.KeyID)
		}
	})
}

// TestCurrentKeyFilesKeptWhileCurrent checks Rule B of the slice 4 plan's
// section 5.4 (decision Q1): no entry or copy of a key file of a key that is
// not superseded is ever dropped, since every one can hold an input a
// decision reads (the plan's 5.2 and 5.3, whose three failures of the
// starting proposal this test reproduces). The current key K2 has 20 key
// files: the oldest, K2's real one, alone carries a cutoff block, K2's real
// key generation, 2, and the history entry of the old key K1; the 19 newer
// ones are a holder's of K2, which claim key generation 2^32 - 1 and list
// nothing, and arrive in a refresh. After a restart with the oldest file
// gone from keys/:
//   - anchors still holds that file's entry with its block's reading and
//     body hash, and keyfiles its copy (failure 1, the block; slice 6 adds
//     that the block counts, F-215);
//   - the current key generation is still 2, the smallest (F-221): K3's key
//     file, of key generation 3 and a fileGen below the mark, which this
//     device cannot authenticate, Locks the vault (failure 2);
//   - K1's key, which only that file's history gives, is still held, so K1's
//     key file still authenticates (failure 3).
//
// KeyForKeychain still gives K2's key, the fork winner among K2's files
// being K2's own (F-085).
//
// Rules: F-221, F-085, F-081.
// Break it by: keep only the 16 newest entries and the newest copy of a
// current key.
func TestCurrentKeyFilesKeptWhileCurrent(t *testing.T) {
	tv := newTestVault(t, "current key files kept")
	k1, k2, k3 := tv.newKey(1), tv.newKey(2), tv.newKey(3)
	huge := testKey{ID: k2.ID, Gen: 1<<32 - 1, Key: k2.Key}
	const p1, p2, p3, holders = "the first password", "the second password", "the third password", "the holder's password"
	block := format.Cutoff{SealingKeyID: k2.ID, Retired: [][16]byte{k1.ID},
		Runs: []format.CutoffRun{{DeviceTag: [16]byte{0x7a, 1}, Count: 2, NewestSeq: 2, NewestHash: [32]byte{0xb1}}}}
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), func(s *format.KeyFileSpec) { s.Cutoffs = []format.Cutoff{block} })
	o2, err := mustParse(t, f2).UnlockWithVaultKey(&k2.Key)
	if err != nil || len(o2.Cutoffs) != 1 {
		t.Fatalf("K2's key file opens with %v and %d cutoff blocks", err, len(o2.Cutoffs))
	}
	bodyHash, _ := o2.Cutoffs[0].BodyHash()
	o2.Wipe()

	o, _ := testOptions(t, "current key files kept")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, f1)
	n2 := putKeyFile(t, f, 1, f2)
	v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	for gen := uint64(2); gen <= 20; gen++ {
		putKeyFile(t, f, gen, tv.keyFile(huge, gen, holders))
	}
	mustRefresh(t, v)
	v.Close()
	if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != 20 || a.MarkFileGen != 20 || !slices.Contains(a.Superseded, k1.ID) {
		t.Errorf("anchors holds %d entries, mark %d and superseded %x; want K2's 20 key files, mark 20 and K1 superseded", len(a.Entries), a.MarkFileGen, a.Superseded)
	}

	if err := os.Remove(filepath.Join(f.Root(), "keys", n2)); err != nil {
		t.Fatal(err)
	}
	f3 := tv.keyFile(k3, 10, p3, withHistory(k2))
	putKeyFile(t, f, 10, f3)
	var st Status
	v, st = openStatus(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)

	a := loadAnchors(t, o.StateRoot, tv.ID)
	sum2 := sha256.Sum256(f2)
	i := slices.IndexFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sum2 })
	if i < 0 || len(a.Entries[i].Cutoffs) != 1 || a.Entries[i].Cutoffs[0].BodyHash != bodyHash {
		t.Errorf("anchors holds K2's own key file's entry at %d; want it, with its block's reading and body hash", i)
	}
	if !slices.ContainsFunc(keyFileCopies(t, o.StateRoot, tv.ID), func(b []byte) bool { return bytes.Equal(b, f2) }) {
		t.Error("keyfiles holds no copy of K2's own key file")
	}
	if !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(f3)) {
		t.Errorf("Status.Locked is %+v; want K3's key file, of key generation 3, above the current key generation 2", st.Locked)
	}
	v.gate.Lock()
	k1Held, f1Auth := v.ring.provenKey(k1.ID) != nil, v.keys.authenticated(sha256.Sum256(f1))
	v.gate.Unlock()
	if !k1Held || !f1Auth {
		t.Errorf("the ring holds K1's key: %v, and K1's key file authenticated: %v; want both", k1Held, f1Auth)
	}
	if item := v.KeyForKeychain(); item.KeyID != k2.ID {
		t.Errorf("KeyForKeychain gives key %x; want K2's", item.KeyID)
	}
}

// mustParse parses key file b at the test floor.
func mustParse(tb testing.TB, b []byte) *format.KeyFile {
	tb.Helper()
	kf, err := format.ParseKeyFile(b, testFloor)
	if err != nil {
		tb.Fatal(err)
	}
	return kf
}

// withBudget returns o with the budgets of key files of the slice 4 plan's
// 5.4 changed by edit from the plan's numbers, through the test seam of
// Options; the code's own numbers never change.
func withBudget(o Options, edit func(*keyBudget)) Options {
	b := defaultKeyBudget()
	edit(&b)
	o.budget = &b
	return o
}

// overBudget reports whether st counts n authenticated key files left
// unrecorded past the budget, and lists the stop they cause when n is not 0.
func overBudget(st Status, n int) bool {
	return st.KeyFilesOverBudget == n && hasStop(st, StopKeyFilesOverBudget) == (n > 0)
}

// TestKeyFilesOverBudget checks Rule C of the slice 4 plan's section 5.4
// (decision Q1), the budget of the recorded key files of keys that are not
// superseded, lowered for the test through Options: 3 files, or 3.5 times
// the size of the vault's first key file in bytes. The current key K1 has
// three recorded key files; then a fourth arrives, listing a key id of its
// own:
//   - a refresh authenticates it and leaves it unrecorded, with no entry, no
//     copy, no retirement of the id it lists and no raised mark; Status
//     counts it (KeyFilesOverBudget) with StopKeyFilesOverBudget, and shows
//     no Locked state, since the file authenticated; reading goes on; a
//     second refresh changes nothing;
//   - then the owner's key replacement K2 arrives, whose key file lists K1:
//     it is recorded, K1 becomes superseded, so K1's files no longer count,
//     and the fourth file is now a superseded key's file, counted as such
//     (Rule A): the stop ends.
//
// A file left unrecorded also proves nothing: past the file budget, a
// holder of K1 writes a K1 key file listing a key K9 it made, and K9's key
// file, whose numbers are below the mark. K9's key, which only the
// unrecorded file gives, is not held, so K9's key file is not
// authenticated and not counted; once the owner's replacement K2 is
// unlocked in the same session, and freed the budget, K9's key file is
// still not recorded and K9 never becomes a current key (F-213), and no
// stop remains.
//
// Rules: F-081, F-213.
// Break it by: check the budget before applying the new file's
// supersessions.
func TestKeyFilesOverBudget(t *testing.T) {
	tv := newTestVault(t, "over budget")
	k1, k2, other := tv.newKey(0), tv.newKey(1), tv.newKey(0)
	const p1, p2 = "the first password", "the second password"
	var files [][]byte
	for gen := range uint64(3) {
		files = append(files, tv.keyFile(k1, gen, p1))
	}
	fourth := tv.keyFile(k1, 3, p1, withHistory(other))
	replacement := tv.keyFile(k2, 4, p2, withHistory(k1))
	size := int64(len(files[0]))
	for _, c := range []struct {
		name string
		edit func(*keyBudget)
	}{
		{"the file budget", func(b *keyBudget) { b.files = 3 }},
		{"the byte budget", func(b *keyBudget) { b.bytes = 3*size + size/2 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "over budget "+c.name)
			o = withBudget(o, c.edit)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, files[0])
			v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
			defer v.Close()
			putKeyFile(t, f, 1, files[1])
			putKeyFile(t, f, 2, files[2])
			mustRefresh(t, v)
			if st := v.Status(); !overBudget(st, 0) || len(loadAnchors(t, o.StateRoot, tv.ID).Entries) != 3 {
				t.Fatalf("with three key files, Status counts %d over the budget; want 0, and all three recorded", st.KeyFilesOverBudget)
			}
			before := keyState(t, o.StateRoot)

			putKeyFile(t, f, 3, fourth)
			for range 2 {
				mustRefresh(t, v)
				st := v.Status()
				if !overBudget(st, 1) || len(st.Locked) != 0 {
					t.Errorf("Status counts %d over the budget, Locked %+v and stops %+v; want 1, none, and StopKeyFilesOverBudget", st.KeyFilesOverBudget, st.Locked, st.Stops)
				}
				if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
					t.Error("anchors or keyfiles changed; the fourth key file is past the budget and recorded nowhere")
				}
				if v.Snapshot().ReportOnly() {
					t.Error("the session's view is report-only; reading goes on past the budget")
				}
			}
			if a := loadAnchors(t, o.StateRoot, tv.ID); a.MarkFileGen != 2 || slices.Contains(a.Retired, other.ID) {
				t.Errorf("anchors holds mark %d and retired %x; want mark 2 and nothing the unrecorded file lists", a.MarkFileGen, a.Retired)
			}
			v.Close()

			putKeyFile(t, f, 4, replacement)
			v, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if !slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k2.ID }) || !slices.Contains(a.Superseded, k1.ID) {
				t.Errorf("after the replacement, anchors records K2: %v, and superseded %x; want K2 recorded and K1 superseded",
					slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k2.ID }), a.Superseded)
			}
			if !overBudget(st, 0) || st.SupersededKeyFiles != 1 || len(st.Locked) != 0 {
				t.Errorf("after the replacement, Status counts %d over the budget and %d superseded key files, stops %+v; want 0, 1, and no stop", st.KeyFilesOverBudget, st.SupersededKeyFiles, st.Stops)
			}
			if item := v.KeyForKeychain(); item.KeyID != k2.ID {
				t.Errorf("after the replacement, KeyForKeychain gives key %x; want K2's", item.KeyID)
			}
		})
	}

	t.Run("an unrecorded file proves nothing", func(t *testing.T) {
		o, _ := testOptions(t, "over budget proves nothing")
		o = withBudget(o, func(b *keyBudget) { b.files = 3 })
		f := newVaultFolder(t)
		for gen, b := range files {
			putKeyFile(t, f, uint64(gen), b)
		}
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		defer v.Close()
		k9 := tv.newKey(0)
		lister := tv.keyFile(k1, 3, "the holder's password", withHistory(k9))
		f9 := tv.keyFile(k9, 1, "the holder's password")
		putKeyFile(t, f, 3, lister)
		putKeyFile(t, f, 1, f9)
		mustRefresh(t, v)
		v.gate.Lock()
		k9Held, f9Auth := v.ring.provenKey(k9.ID) != nil, v.keys.authenticated(sha256.Sum256(f9))
		v.gate.Unlock()
		if st := v.Status(); !overBudget(st, 1) || k9Held || f9Auth {
			t.Errorf("past the budget, Status counts %d over it, the ring holds K9's key: %v, and K9's key file authenticated: %v; want 1, false and false", st.KeyFilesOverBudget, k9Held, f9Auth)
		}

		putKeyFile(t, f, 4, replacement)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
			t.Fatalf("Unlock with K2's password: %v", err)
		}
		for range 2 {
			mustRefresh(t, v)
		}
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k9.ID }) || !slices.Contains(a.Superseded, k1.ID) {
			t.Errorf("after the replacement, anchors records K9's key file: %v, and superseded %x; want K9 recorded nowhere and K1 superseded",
				slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k9.ID }), a.Superseded)
		}
		if st := v.Status(); !overBudget(st, 0) || len(st.Locked) != 0 {
			t.Errorf("after the replacement, Status counts %d over the budget, Locked %+v and stops %+v; want 0 and no stop", st.KeyFilesOverBudget, st.Locked, st.Stops)
		}
		if item := v.KeyForKeychain(); item.KeyID != k2.ID {
			t.Errorf("after the replacement, KeyForKeychain gives key %x; want K2's", item.KeyID)
		}
	})
}

// TestCanceledKeyPassProvesNothing checks that a key-file pass that ends
// early, or whose save fails, leaves no key proven that it alone proved and
// no key file authenticated that it authenticated, so a key never vouches
// for itself in a later pass (the slice 4 plan's 4.3, point 3; finding
// fit/vouching-lost-on-canceled-pass of the review of slice 4's part A). As
// in TestKeyFilesOverBudget's "an unrecorded file proves nothing", past a
// file budget of 3, a holder of the current key K1 writes a K1 key file that
// lists a key K9 it made, and two key files of K9:
//   - a refresh is canceled while the pass reads K9's second key file, after
//     K9's first one authenticated under the key the K1 file gives: the
//     refresh gives context.Canceled, and the ring holds no proven key for
//     K9 and K9's first key file is not authenticated;
//   - the control: the same refresh, not canceled, leaves the same.
//
// In both, the next refresh counts the K1 file alone past the budget, and
// once the owner's replacement K2 is unlocked and two refreshes follow, no
// key file of K9 is recorded and K9 never becomes a current key (F-213),
// with no stop. Within a file budget of 4, where the K1 file is recorded and
// supersedes K9, a refresh whose save of keyfiles fails leaves neither K9's
// key proven nor the K1 file authenticated, and the next refresh records the
// K1 file, with K9 superseded.
//
// Rules: F-213.
// Break it by: drop the undo that keyPass.run defers for an error return.
func TestCanceledKeyPassProvesNothing(t *testing.T) {
	tv := newTestVault(t, "canceled pass")
	k1, k2, k9 := tv.newKey(0), tv.newKey(1), tv.newKey(0)
	const p1, p2, holders = "the first password", "the second password", "the holder's password"
	var files [][]byte
	for gen := range uint64(3) {
		files = append(files, tv.keyFile(k1, gen, p1))
	}
	lister := tv.keyFile(k1, 3, holders, withHistory(k9))
	f9 := [][]byte{tv.keyFile(k9, 1, holders), tv.keyFile(k9, 2, holders)}
	replacement := tv.keyFile(k2, 4, p2, withHistory(k1))
	// held reports whether the session's ring holds a proven key for K9, and
	// whether the session authenticated the key file b.
	held := func(v *Vault, b []byte) (k9Proven, bAuth bool) {
		v.gate.Lock()
		defer v.gate.Unlock()
		return v.ring.provenKey(k9.ID) != nil, v.keys.authenticated(sha256.Sum256(b))
	}

	for _, canceled := range []bool{true, false} {
		name := "canceled while K9's second key file is read"
		if !canceled {
			name = "not canceled"
		}
		t.Run(name, func(t *testing.T) {
			o, _ := testOptions(t, "canceled pass "+name)
			o = withBudget(o, func(b *keyBudget) { b.files = 3 })
			f := newVaultFolder(t)
			s := newRecordingFolder(f)
			for gen, b := range files {
				putKeyFile(t, f, uint64(gen), b)
			}
			v := mustOpen(t, s, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
			defer v.Close()
			putKeyFile(t, f, 3, lister)
			putKeyFile(t, f, 1, f9[0])
			second := putKeyFile(t, f, 2, f9[1])

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gets := 0
			s.failCalls(func(c storeCall) error {
				// The refresh reads each new key file once as it reads
				// keys/, and the pass reads it again to authenticate it.
				if c.Method == "Get" && c.Name == second {
					if gets++; gets == 2 && canceled {
						cancel()
						return errInjected
					}
				}
				return nil
			})
			_, err := v.Refresh(ctx)
			s.failCalls(nil)
			if errors.Is(err, context.Canceled) != canceled || gets != 2 {
				t.Fatalf("the refresh gives %v after %d reads of K9's second key file; want context.Canceled: %v, after 2", err, gets, canceled)
			}
			if k9Proven, f9Auth := held(v, f9[0]); k9Proven || f9Auth {
				t.Errorf("after the refresh, the ring holds K9's key as proven: %v, and K9's first key file is authenticated: %v; want neither, since only the unrecorded K1 file gives K9's key", k9Proven, f9Auth)
			}
			mustRefresh(t, v)
			if st := v.Status(); !overBudget(st, 1) {
				t.Errorf("after the next refresh, Status counts %d over the budget; want 1, the K1 file alone", st.KeyFilesOverBudget)
			}

			putKeyFile(t, f, 4, replacement)
			if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
				t.Fatalf("Unlock with K2's password: %v", err)
			}
			for range 2 {
				mustRefresh(t, v)
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if recordsKey(a, k9) || !slices.Contains(a.Superseded, k1.ID) {
				t.Errorf("after the replacement, anchors records K9's key files: %v, and superseded %x; want K9 recorded nowhere and K1 superseded", recordsKey(a, k9), a.Superseded)
			}
			if st := v.Status(); !overBudget(st, 0) || len(st.Locked) != 0 {
				t.Errorf("after the replacement, Status counts %d over the budget, Locked %+v and stops %+v; want 0 and no stop", st.KeyFilesOverBudget, st.Locked, st.Stops)
			}
			if item := v.KeyForKeychain(); item.KeyID != k2.ID {
				t.Errorf("after the replacement, KeyForKeychain gives key %x; want K2's", item.KeyID)
			}
		})
	}

	t.Run("the save fails", func(t *testing.T) {
		o, _ := testOptions(t, "canceled pass save fails")
		o = withBudget(o, func(b *keyBudget) { b.files = 4 })
		o, dir := withFaultDir(o)
		f := newVaultFolder(t)
		for gen, b := range files {
			putKeyFile(t, f, uint64(gen), b)
		}
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		defer v.Close()
		putKeyFile(t, f, 3, lister)
		putKeyFile(t, f, 1, f9[0])
		dir().failCalls(func(call string) error {
			if call == "SaveKeyFiles" {
				return errInjected
			}
			return nil
		})
		_, err := v.Refresh(t.Context())
		dir().failCalls(nil)
		if !errors.Is(err, errInjected) {
			t.Fatalf("the refresh whose save of keyfiles fails gives %v; want the injected failure", err)
		}
		if k9Proven, listerAuth := held(v, lister); k9Proven || listerAuth {
			t.Errorf("after the failed save, the ring holds K9's key as proven: %v, and the K1 file that lists K9 is authenticated: %v; want neither", k9Proven, listerAuth)
		}
		mustRefresh(t, v)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if len(a.Entries) != 4 || recordsKey(a, k9) || !sameIDs(a.Superseded, [][16]byte{k9.ID}) {
			t.Errorf("after the next refresh, anchors holds %d entries, K9's: %v, and superseded %x; want K1's four, and K9 superseded", len(a.Entries), recordsKey(a, k9), a.Superseded)
		}
	})
}

// randomHistory returns a history edit of n keys of tv that no key file
// holds, as a holder of a key lists to fill a device's budget of ids.
func randomHistory(tv *testVault, n int) func(*format.KeyFileSpec) {
	var keys []testKey
	for range n {
		keys = append(keys, tv.newKey(0))
	}
	return withHistory(keys...)
}

// recordsKey reports whether a records a key file of key k.
func recordsKey(a *state.Anchors, k testKey) bool {
	return slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k.ID })
}

// TestReplacementRecordedPastIDBudget checks Rule C's replacement rule of
// the slice 4 plan's section 5.4 (S4-9, decision Q1): a key replacement, a
// key file of a key left not superseded that supersedes a key current
// before the pass, is recorded whatever Rule C's budgets say, checked only
// against state's caps, so a holder of the current key who fills the
// budgets cannot keep its key current. The budgets are lowered through
// Options: 5 history and retired ids that current keys' files list, and 9
// superseded or retired ids in anchors for any file but a replacement.
// Holders flood with key files of the current key that each list 2 key ids
// of their own:
//   - K2's holder fills the id budget, and its third file is left unrecorded,
//     stopping writes; the owner's replacement K3 is recorded, K2 becomes
//     superseded, the third file is a superseded key's, and writes resume;
//     K2's ids stop counting, so a later key file of K3 listing 4 new ids is
//     recorded;
//   - the same with K3's key file arriving in the same pass as the flood: the
//     replacement is found before any file is recorded, so none of the
//     flood is;
//   - on a device that recorded a flood of the old key K1 before K2 replaced
//     it, K2's flood takes anchors' retired ids to the 9 that the reserve
//     leaves other files; K3's replacement, which retires K2, takes them
//     past it, and is recorded all the same.
//
// That a segment of K2 written after the replacement waits (S4-2) comes with
// the segments, later in slice 4.
//
// Rules: F-213, F-081.
// Break it by: check a replacement against Rule C's reserve of ids, as any
// other file is.
func TestReplacementRecordedPastIDBudget(t *testing.T) {
	tv := newTestVault(t, "replacement past budget")
	k1, k2, k3 := tv.newKey(0), tv.newKey(1), tv.newKey(2)
	const p1, p2, p3, holders = "the first password", "the second password", "the third password", "the holder's password"
	budget := func(b *keyBudget) { b.ids, b.idList = 5, 9 }
	f2 := tv.keyFile(k2, 0, p2)
	var flood2 [][]byte
	for gen := uint64(1); gen <= 3; gen++ {
		flood2 = append(flood2, tv.keyFile(k2, gen, holders, randomHistory(tv, 2)))
	}
	f3 := tv.keyFile(k3, 4, p3, withHistory(k2))

	t.Run("the flood, then the replacement", func(t *testing.T) {
		o, _ := testOptions(t, "replacement past budget flood first")
		o = withBudget(o, budget)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, f2)
		v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		for i, b := range flood2 {
			putKeyFile(t, f, uint64(i+1), b)
		}
		mustRefresh(t, v)
		if st := v.Status(); !overBudget(st, 1) {
			t.Fatalf("after K2's flood, Status counts %d over the budget; want its third file", st.KeyFilesOverBudget)
		}
		v.Close()

		putKeyFile(t, f, 4, f3)
		v, st := openStatus(t, f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if !recordsKey(a, k3) || !slices.Contains(a.Superseded, k2.ID) {
			t.Errorf("anchors records K3: %v, and superseded %x; want K3 recorded and K2 superseded", recordsKey(a, k3), a.Superseded)
		}
		if !overBudget(st, 0) || st.SupersededKeyFiles != 1 {
			t.Errorf("after the replacement, Status counts %d over the budget and %d superseded key files; want 0 and 1", st.KeyFilesOverBudget, st.SupersededKeyFiles)
		}
		later := tv.keyFile(k3, 5, p3, withHistory(k2), randomHistory(tv, 4))
		putKeyFile(t, f, 5, later)
		mustRefresh(t, v)
		a = loadAnchors(t, o.StateRoot, tv.ID)
		if sum := sha256.Sum256(later); !slices.Contains(entrySHAs(a), sum) {
			t.Error("K3's later key file, listing 4 new ids, is not recorded; K2's ids still count")
		}
		if st := v.Status(); !overBudget(st, 0) {
			t.Errorf("after K3's later key file, Status counts %d over the budget; want 0", st.KeyFilesOverBudget)
		}
	})

	t.Run("the replacement in the same pass as the flood", func(t *testing.T) {
		o, _ := testOptions(t, "replacement past budget same pass")
		o = withBudget(o, budget)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, f2)
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		for i, b := range flood2 {
			putKeyFile(t, f, uint64(i+1), b)
		}
		putKeyFile(t, f, 4, f3)
		_, st := openStatus(t, f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if len(a.Entries) != 2 || !recordsKey(a, k3) || !slices.Contains(a.Superseded, k2.ID) || len(a.Retired) != 1 {
			t.Errorf("anchors holds %d entries, records K3: %v, superseded %x and %d retired ids; want K2's own and K3's key files, K2 superseded and retired alone",
				len(a.Entries), recordsKey(a, k3), a.Superseded, len(a.Retired))
		}
		if !overBudget(st, 0) || st.SupersededKeyFiles != 3 {
			t.Errorf("Status counts %d over the budget and %d superseded key files; want 0 and the flood's 3", st.KeyFilesOverBudget, st.SupersededKeyFiles)
		}
	})

	t.Run("a device that recorded a flood of K1", func(t *testing.T) {
		o, _ := testOptions(t, "replacement past budget flood of K1")
		o = withBudget(o, budget)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		putKeyFile(t, f, 1, tv.keyFile(k1, 1, holders, randomHistory(tv, 2)))
		putKeyFile(t, f, 2, tv.keyFile(k1, 2, holders, randomHistory(tv, 2)))
		mustRefresh(t, v)
		v.Close()
		putKeyFile(t, f, 3, tv.keyFile(k2, 3, p2, withHistory(k1)))
		v = mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		for gen := uint64(4); gen <= 6; gen++ {
			putKeyFile(t, f, gen, tv.keyFile(k2, gen, holders, randomHistory(tv, 2)))
		}
		mustRefresh(t, v)
		v.Close()
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if len(a.Retired) != 9 || !slices.Contains(a.Superseded, k1.ID) {
			t.Fatalf("after both floods, anchors records %d retired ids and superseded %x; want the 9 the reserve leaves, and K1 superseded", len(a.Retired), a.Superseded)
		}

		putKeyFile(t, f, 7, tv.keyFile(k3, 7, p3, withHistory(k2)))
		_, st := openStatus(t, f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o)
		a = loadAnchors(t, o.StateRoot, tv.ID)
		if !recordsKey(a, k3) || !slices.Contains(a.Superseded, k2.ID) || len(a.Retired) != 10 {
			t.Errorf("anchors records K3: %v, superseded %x and %d retired ids; want K3 recorded, K2 superseded and retired, 10 ids", recordsKey(a, k3), a.Superseded, len(a.Retired))
		}
		if !overBudget(st, 0) {
			t.Errorf("after the replacement, Status counts %d over the budget and stops %+v; want 0 and no stop", st.KeyFilesOverBudget, st.Stops)
		}
	})
}

// entrySHAs returns the SHA-256 of each entry of a.
func entrySHAs(a *state.Anchors) [][32]byte {
	var out [][32]byte
	for _, e := range a.Entries {
		out = append(out, e.SHA256)
	}
	return out
}

// withFaultDir returns o with this device's state folder opened through a
// faultDir (the slice 4 plan's 2.5), and a function that returns the one
// the last Open made.
func withFaultDir(o Options) (Options, func() *faultDir) {
	var last *faultDir
	o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		last = newFaultDir(d)
		return last, nil
	}
	return o, func() *faultDir { return last }
}

// saves returns the names of the Save calls among calls, in order.
func saves(calls []string) []string {
	return slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return !strings.HasPrefix(c, "Save") })
}

// TestSupersededEntriesTrimmed checks Rule D of the slice 4 plan's section
// 5.4 (decision Q1): when a key becomes superseded, the entries and copies
// of its key files are cut to its newest, by fileGen, and those of all
// superseded keys together to a total of files and of bytes, the files of
// the oldest superseded keys, by key generation and then fileGen, going
// first. No decision reads them (the plan's 5.2), and supersessions and
// retirements stay recorded by key id (F-213, R7-5). The budgets are
// lowered through Options:
//   - 2 files of each superseded key and 3 in all: K1 had four key files
//     when K2 replaced it, and K1's two newest stay; K2 then has three, and
//     when K3 replaces it, K2's two newest stay, and K1's older one goes, to
//     keep three in all. keyfiles holds exactly the copies of the files
//     anchors records, and K1 and K2 stay superseded and retired;
//   - 2.5 times a key file's size in bytes in all: of K1's four files, the
//     two newest stay.
//
// A trim saves anchors before keyfiles, so a crash between the two saves
// leaves copies with no entry, which the next save drops (the plan's 3.5).
//
// Rules: F-213, F-167.
// Break it by: skip the trim when a key becomes superseded.
func TestSupersededEntriesTrimmed(t *testing.T) {
	tv := newTestVault(t, "superseded trimmed")
	k1, k2, k3 := tv.newKey(0), tv.newKey(1), tv.newKey(2)
	const p1, p2, p3 = "the first password", "the second password", "the third password"
	var f1 [][]byte
	for gen := range uint64(4) {
		f1 = append(f1, tv.keyFile(k1, gen, p1))
	}
	f20 := tv.keyFile(k2, 4, p2, withHistory(k1))
	f2 := [][]byte{f20, tv.keyFile(k2, 5, p2, withHistory(k1)), tv.keyFile(k2, 6, p2, withHistory(k1))}
	f30 := tv.keyFile(k3, 7, p3, withHistory(k1, k2))
	want := func(t *testing.T, root, when string, files ...[]byte) {
		t.Helper()
		var shas [][32]byte
		for _, b := range files {
			shas = append(shas, sha256.Sum256(b))
		}
		a := loadAnchors(t, root, tv.ID)
		if got := entrySHAs(a); len(got) != len(shas) || slices.ContainsFunc(shas, func(s [32]byte) bool { return !slices.Contains(got, s) }) {
			t.Errorf("%s, anchors records %d entries; want the %d expected", when, len(got), len(shas))
		}
		copies := keyFileCopies(t, root, tv.ID)
		if len(copies) != len(files) || slices.ContainsFunc(files, func(b []byte) bool {
			return !slices.ContainsFunc(copies, func(c []byte) bool { return bytes.Equal(b, c) })
		}) {
			t.Errorf("%s, keyfiles holds %d copies; want exactly those of the %d files anchors records", when, len(copies), len(files))
		}
	}

	t.Run("2 per key and 3 in all", func(t *testing.T) {
		o, _ := testOptions(t, "superseded trimmed files")
		o = withBudget(o, func(b *keyBudget) { b.perKey, b.supFiles = 2, 3 })
		o, dir := withFaultDir(o)
		f := newVaultFolder(t)
		for gen, b := range f1 {
			putKeyFile(t, f, uint64(gen), b)
		}
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		want(t, o.StateRoot, "with K1 current", f1...)

		putKeyFile(t, f, 4, f20)
		if v, err := Open(t.Context(), f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, withFailingWrite(o, dir, 3)); err == nil {
			v.Close()
			t.Fatal("Open with the third state write failing succeeded")
		}
		if got := saves(dir().Calls()); !slices.Equal(got, []string{"SaveKeyFiles", "SaveAnchors", "SaveKeyFiles"}) {
			t.Errorf("K2's replacement saves %q; want keyfiles with the new copy, then anchors, then keyfiles without the trimmed copies", got)
		}
		if got := len(keyFileCopies(t, o.StateRoot, tv.ID)); got != 5 || len(loadAnchors(t, o.StateRoot, tv.ID).Entries) != 3 {
			t.Errorf("after a crash between anchors and keyfiles, keyfiles holds %d copies; want 5, two of them of the entries trimmed", got)
		}
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		want(t, o.StateRoot, "after K2 replaced K1", f1[2], f1[3], f20)

		putKeyFile(t, f, 5, f2[1])
		putKeyFile(t, f, 6, f2[2])
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		want(t, o.StateRoot, "with K2's three key files", f1[2], f1[3], f2[0], f2[1], f2[2])

		putKeyFile(t, f, 7, f30)
		mustOpen(t, f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o).Close()
		want(t, o.StateRoot, "after K3 replaced K2", f1[3], f2[1], f2[2], f30)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if !sameIDs(a.Superseded, [][16]byte{k1.ID, k2.ID}) || !sameIDs(a.Retired, [][16]byte{k1.ID, k2.ID}) {
			t.Errorf("anchors records superseded %x and retired %x; want K1 and K2 in both", a.Superseded, a.Retired)
		}
	})

	t.Run("2.5 key files' bytes in all", func(t *testing.T) {
		o, _ := testOptions(t, "superseded trimmed bytes")
		size := int64(len(f1[0]))
		o = withBudget(o, func(b *keyBudget) { b.supBytes = 2*size + size/2 })
		f := newVaultFolder(t)
		for gen, b := range f1 {
			putKeyFile(t, f, uint64(gen), b)
		}
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		putKeyFile(t, f, 4, f20)
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		want(t, o.StateRoot, "after K2 replaced K1", f1[2], f1[3], f20)
	})
}

// withFailingWrite returns o with its state folder's n-th write failing,
// through the faultDir that dir returns, which withFaultDir made: the next
// Open's.
func withFailingWrite(o Options, dir func() *faultDir, n int) Options {
	open := o.openDir
	o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := open(root, vault)
		if err == nil {
			dir().failNthWrite(n)
		}
		return d, err
	}
	return o
}
