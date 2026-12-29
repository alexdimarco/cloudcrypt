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
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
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

// withPassCounts returns o with what each key-file pass counts kept, in
// order, and a function that returns what was kept (Options.countPass).
func withPassCounts(o Options) (Options, func() []passCounts) {
	var got []passCounts
	o.countPass = func(c passCounts) { got = append(got, c) }
	return o, func() []passCounts { return got }
}

// bigCutoffs returns an edit that gives a key file blocks cutoff blocks
// sealed under sealing, each retiring retired and holding runs runs, whose
// device tags salt makes differ from those of other key files.
func bigCutoffs(sealing, retired testKey, blocks, runs, salt int) func(*format.KeyFileSpec) {
	return func(spec *format.KeyFileSpec) {
		for b := range blocks {
			c := format.Cutoff{SealingKeyID: sealing.ID, Retired: [][16]byte{retired.ID}}
			for r := range runs {
				var tag [16]byte
				tag[0] = 1
				binary.BigEndian.PutUint32(tag[1:], uint32(b))
				binary.BigEndian.PutUint32(tag[5:], uint32(r))
				binary.BigEndian.PutUint32(tag[9:], uint32(salt))
				c.Runs = append(c.Runs, format.CutoffRun{DeviceTag: tag, Count: 1, NewestSeq: 1, NewestHash: [32]byte{1}})
			}
			spec.Cutoffs = append(spec.Cutoffs, c)
		}
	}
}

// TestSupersededKeyFilesNotHeld checks that a key-file pass keeps of a key
// file of a key this device records as superseded only its SHA-256 and key
// id, from the moment it authenticates (Rule A; the slice 4 plan's 2.3, 5.5
// and R5; finding superseded-key-files-held-whole-in-pass of the review of
// slice 4's part A): no history entry, no cutoff reading and no history key
// for the ring, since no decision reads them and such a file gives no
// candidate (design 7.2), so a holder of an old key costs each Open time,
// not memory. This device recorded K1, then K2, whose key file lists K1, so
// K1 is superseded. A holder of K1 writes 6 key files of K1 of about 3.9 MB
// each, with 4 cutoff blocks of 16,384 runs. The pass of a new session, as
// each Open makes, authenticates them under K1's key from K2's history;
// once it has authenticated every file it can, the most it holds, its key
// files hold one history entry, K2's file's, and no cutoff reading, and
// Status counts the 6 files as a superseded key's, with no stop.
//
// Rules: F-167, F-213.
// Break it by: in take, keep the history and cutoff readings of a key file
// whose key this device records as superseded.
func TestSupersededKeyFilesNotHeld(t *testing.T) {
	tv := newTestVault(t, "superseded key files not held")
	k0, k1, k2 := tv.newKey(0), tv.newKey(0), tv.newKey(1)
	const p1, p2, holders = "the first password", "the second password", "the old key holder's password"
	o, _ := testOptions(t, "superseded key files not held")
	o, counts := withPassCounts(o)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
	mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
	if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k1.ID) {
		t.Fatalf("anchors records %x as superseded; want K1, so the case tests what it says", a.Superseded)
	}
	const flood, blocks, runs = 6, 4, 16384
	for i := range flood {
		b := tv.keyFile(k1, uint64(100+i), holders, withHistory(k0), bigCutoffs(k1, k0, blocks, runs, i))
		if len(b) < 3_900_000 {
			t.Fatalf("a flood key file is %d bytes; want about 3.9 MB", len(b))
		}
		putKeyFile(t, f, uint64(100+i), b)
	}

	_, st := openStatus(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
	all := counts()
	c := all[len(all)-1]
	if c.cutoffs != 0 || c.history != 1 {
		t.Errorf("at its most, the pass of a new session held %d cutoff readings and %d history entries; want none, and K2's key file's one", c.cutoffs, c.history)
	}
	if st.SupersededKeyFiles != flood || len(st.Stops) != 0 {
		t.Errorf("Status counts %d superseded key files, and stops %+v; want %d and none", st.SupersededKeyFiles, st.Stops, flood)
	}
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
// A replacement's supersession frees the budget within its own pass
// (finding fit/over-budget-break-line-false of the review of slice 4's part
// A): K1's three key files fill the file budget of 3, and the owner's
// replacement K2 arrives in one pass with a second key file of K2 that
// lists nothing, which is no replacement. Once the replacement supersedes
// K1, K1's key files no longer count, so both key files of K2 are recorded,
// none is past the budget, and a refresh keeps it so.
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

	// Finding fit/over-budget-break-line-false: the case that the Break-it-by
	// line above turns red.
	t.Run("a replacement and another key file of its key in one pass", func(t *testing.T) {
		o, _ := testOptions(t, "over budget same pass")
		o = withBudget(o, func(b *keyBudget) { b.files = 3 })
		f := newVaultFolder(t)
		for gen, b := range files {
			putKeyFile(t, f, uint64(gen), b)
		}
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		putKeyFile(t, f, 4, replacement)
		putKeyFile(t, f, 5, tv.keyFile(k2, 5, p2))
		v, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		n := 0
		for _, e := range a.Entries {
			if e.KeyID == k2.ID {
				n++
			}
		}
		if n != 2 || !slices.Contains(a.Superseded, k1.ID) || !overBudget(st, 0) {
			t.Errorf("anchors records %d key files of K2 and K1 superseded: %v, and Status counts %d over the budget, stops %+v; want 2, true, and none", n, slices.Contains(a.Superseded, k1.ID), st.KeyFilesOverBudget, st.Stops)
		}
		mustRefresh(t, v)
		if st := v.Status(); !overBudget(st, 0) {
			t.Errorf("after a refresh, Status counts %d over the budget; want none", st.KeyFilesOverBudget)
		}
	})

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

// TestLeftRetiredKeyFileJudgedOnceCurrent checks what becomes of a key
// file that a pass left recorded nowhere as a retired key's file, one of a
// key this device records as retired with no key file of it recorded, that
// is no key replacement (F-213, as draft 7 amends its last sentence;
// keyPass.settle), once a key replacement in another key file makes its key
// current: the pass that records the replacement forgets the file without
// counting it, since the budget has not judged it and no budget was
// lowered, and the next pass judges it within the budget (finding
// left-retired-file-counted-over-budget of the third fix round of the
// review of slice 4's part A). The current key K2's key file lists K1 with
// bytes that are not K1's key, so this device records K1 as retired. K1's
// key file A, whose Argon2id numbers are below this build's floor so that
// only the recovery key opens it (F-083), is opened at Open by the recovery
// key, which opens K2's key file first, and left so. Then K1's key file B
// arrives, below the floor too, listing K2 with K2's own key, as only a
// holder of K2 can write, and Unlock with the recovery key makes K1 current
// through it, K2 superseded:
//   - with the plan's budgets, Status counts no key file past the budget and
//     lists no stop after the Unlock, and the next refresh records A;
//   - with Rule C's file budget lowered to 1 through Options, which K2's key
//     file keeps to and B, a replacement, passes, the Unlock leaves the same,
//     and the next refresh finds A past the budget: Status counts it, with
//     StopKeyFilesOverBudget.
//
// Rules: F-213, F-083.
// Break it by: in settle, count a file left as a retired key's file past
// the budget, before forgetting it, once its key is current.
func TestLeftRetiredKeyFileJudgedOnceCurrent(t *testing.T) {
	tv := newTestVault(t, "left retired judged")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p2, weak = "the second password", "a password under weak settings"
	notK1 := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
	f2 := tv.keyFile(k2, 1, p2, withHistory(notK1))
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	a := tv.keyFileAt(lowFloor, 1, k1, 0, weak, below)
	b := tv.keyFileAt(lowFloor, 1, k1, 3, weak, below, withHistory(k2))
	for _, c := range []struct {
		name   string
		budget func(*keyBudget)
		// over is how many key files the refresh after the Unlock finds past
		// the budget: A, or none.
		over int
	}{
		{"the plan's budgets", func(*keyBudget) {}, 0},
		{"a file budget of 1", func(b *keyBudget) { b.files = 1 }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "left retired judged "+c.name)
			o = withBudget(o, c.budget)
			f := newVaultFolder(t)
			putKeyFile(t, f, 1, f2)
			mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
			putKeyFile(t, f, 0, a)
			rk := Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}
			v, st := openStatus(t, f, rk, o)
			if an := loadAnchors(t, o.StateRoot, tv.ID); recordsKey(an, k1) || !sameIDs(an.Retired, [][16]byte{k1.ID}) || !overBudget(st, 0) {
				t.Fatalf("after Open with the recovery key, anchors records K1's key file: %v, and retired %x, and Status counts %d past the budget; want no key file of K1, K1 retired, and none",
					recordsKey(an, k1), an.Retired, st.KeyFilesOverBudget)
			}
			putKeyFile(t, f, 3, b)
			mustRefresh(t, v)
			if err := v.Unlock(t.Context(), rk); err != nil {
				t.Fatalf("Unlock with the recovery key gives %v; want nil, B opening", err)
			}
			an := loadAnchors(t, o.StateRoot, tv.ID)
			if item := v.KeyForKeychain(); !sameIDs(an.Superseded, [][16]byte{k2.ID}) || len(an.Entries) != 2 || item.KeyID != k1.ID {
				t.Fatalf("after the Unlock, anchors records superseded %x and %d entries, and KeyForKeychain gives key %x; want K2 superseded, K2's key file and B, and K1's key",
					an.Superseded, len(an.Entries), item.KeyID)
			}
			if st := v.Status(); !overBudget(st, 0) {
				t.Errorf("after the Unlock made K1 current, Status counts %d key files past the budget and lists stops %+v; want none, with no budget lowered", st.KeyFilesOverBudget, st.Stops)
			}
			mustRefresh(t, v)
			n := 0
			for _, e := range loadAnchors(t, o.StateRoot, tv.ID).Entries {
				if e.KeyID == k1.ID {
					n++
				}
			}
			if st := v.Status(); !overBudget(st, c.over) || n != 2-c.over {
				t.Errorf("after the next refresh, Status counts %d key files past the budget and lists stops %+v, and anchors records %d key files of K1; want %d past it and %d recorded",
					st.KeyFilesOverBudget, st.Stops, n, c.over, 2-c.over)
			}
		})
	}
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

// recordsAnyKey reports whether a records a key file of any of keys.
func recordsAnyKey(a *state.Anchors, keys []testKey) bool {
	return slices.ContainsFunc(keys, func(k testKey) bool { return recordsKey(a, k) })
}

// supersedesAnyKey reports whether a records any of keys as superseded.
func supersedesAnyKey(a *state.Anchors, keys []testKey) bool {
	return slices.ContainsFunc(keys, func(k testKey) bool { return slices.Contains(a.Superseded, k.ID) })
}

// TestSupersessionsWithinReserve checks Rule C's reserve of the slice 4
// plan's section 5.4 (decision Q1) for the supersessions that come from no
// newly recorded key file (finding
// superseded-ids-bypass-reserve-and-state-cap of the review of slice 4's
// part A): no key file but a key replacement takes anchors' superseded ids
// past the reserve, lowered for the test to 8 ids, whether the supersession
// comes from a key file recorded before or from a key file of a key that
// the pass finds superseded (Rule A). A holder of the current key K2 writes
// a K2 key file that lists a key Ka it made, while no key file of Ka exists,
// which is recorded within every budget; then two key files of Ka, each
// listing 10 keys it made, and a key file of each of those 20 keys:
//   - a refresh records Ka as superseded, through the recorded K2 key file,
//     and nothing more: the listings of Ka's key files would take the
//     superseded ids to 21, so they supersede nothing, and, as a file left
//     unrecorded by the budget, prove nothing (the plan's 4.3, point 3), so
//     the 20 keys, which only those listings give, are not held and their
//     key files are not authenticated; those files Lock the vault, their
//     fileGens being above the mark (design 7.1), and Status counts Ka's two
//     key files as a superseded key's; reading goes on, and a second refresh
//     changes nothing;
//   - the owner's key replacement K3 then supersedes K2, and after two more
//     refreshes none of the 20 keys is recorded, superseded or current: a
//     key that only a listing past the reserve gave never becomes current
//     once the key that listed it is superseded.
//
// Rules: F-213, F-167.
// Break it by: count the supersessions of key files recorded before, and of
// key files of superseded keys, without checking them against Rule C's
// reserve.
func TestSupersessionsWithinReserve(t *testing.T) {
	tv := newTestVault(t, "supersessions within reserve")
	k2, ka, k3 := tv.newKey(1), tv.newKey(0), tv.newKey(2)
	const p2, p3, holders = "the second password", "the third password", "the holder's password"
	o, _ := testOptions(t, "supersessions within reserve")
	o = withBudget(o, func(b *keyBudget) { b.idList = 8 })
	f := newVaultFolder(t)
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2))
	v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	defer v.Close()
	putKeyFile(t, f, 2, tv.keyFile(k2, 2, holders, withHistory(ka)))
	mustRefresh(t, v)
	if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != 2 || len(a.Superseded) != 0 || !sameIDs(a.Retired, [][16]byte{ka.ID}) {
		t.Fatalf("anchors holds %d entries, superseded %x and retired %x; want K2's two key files, none and Ka", len(a.Entries), a.Superseded, a.Retired)
	}

	var xs []testKey
	for range 20 {
		xs = append(xs, tv.newKey(0))
	}
	putKeyFile(t, f, 3, tv.keyFile(ka, 3, holders, withHistory(xs[:10]...)))
	putKeyFile(t, f, 4, tv.keyFile(ka, 4, holders, withHistory(xs[10:]...)))
	var xFiles [][]byte
	var xIDs []wire.ObjectID
	for i, x := range xs {
		b := tv.keyFile(x, uint64(5+i), holders)
		putKeyFile(t, f, uint64(5+i), b)
		xFiles, xIDs = append(xFiles, b), append(xIDs, wire.ObjectIDOf(b))
	}
	mustRefresh(t, v)
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if !sameIDs(a.Superseded, [][16]byte{ka.ID}) || len(a.Entries) != 2 {
		t.Errorf("anchors holds %d superseded ids, Ka among them: %v, and %d entries; want Ka alone, within the reserve of 8, and K2's two key files", len(a.Superseded), slices.Contains(a.Superseded, ka.ID), len(a.Entries))
	}
	before := keyState(t, o.StateRoot)
	held := func() (keys, files int) {
		v.gate.Lock()
		defer v.gate.Unlock()
		for i, x := range xs {
			if v.ring.provenKey(x.ID) != nil {
				keys++
			}
			if v.keys.authenticated(sha256.Sum256(xFiles[i])) {
				files++
			}
		}
		return keys, files
	}
	for refresh := 1; refresh <= 2; refresh++ {
		if refresh == 2 {
			mustRefresh(t, v)
		}
		st := v.Status()
		if keys, files := held(); keys != 0 || files != 0 {
			t.Errorf("refresh %d: the ring holds %d of the 20 keys as proven, and %d of their key files are authenticated; want none", refresh, keys, files)
		}
		if !lockedOnly(st, StopLockedNewKey, xIDs...) || st.SupersededKeyFiles != 2 || !overBudget(st, 0) {
			t.Errorf("refresh %d: Status shows Locked %+v, %d superseded key files and %d over the budget; want the 20 key files Locked, Ka's 2, and none", refresh, st.Locked, st.SupersededKeyFiles, st.KeyFilesOverBudget)
		}
		if v.Snapshot().ReportOnly() {
			t.Errorf("refresh %d: the session's view is report-only; reading goes on", refresh)
		}
		if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Errorf("refresh %d changed anchors or keyfiles", refresh)
		}
	}

	putKeyFile(t, f, 100, tv.keyFile(k3, 100, p3, withHistory(k2)))
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p3), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K3's password: %v", err)
	}
	for range 2 {
		mustRefresh(t, v)
	}
	a = loadAnchors(t, o.StateRoot, tv.ID)
	if !recordsKey(a, k3) || !sameIDs(a.Superseded, [][16]byte{ka.ID, k2.ID}) || recordsAnyKey(a, xs) || recordsKey(a, ka) {
		t.Errorf("after the replacement, anchors records K3: %v, %d superseded ids, and a key file of the 20 keys: %v, of Ka: %v; want K3, Ka and K2 alone superseded, and none", recordsKey(a, k3), len(a.Superseded), recordsAnyKey(a, xs), recordsKey(a, ka))
	}
	if keys, files := held(); keys != 0 || files != 0 {
		t.Errorf("after the replacement, the ring holds %d of the 20 keys as proven, and %d of their key files are authenticated; want none", keys, files)
	}
	if item := v.KeyForKeychain(); item.KeyID != k3.ID {
		t.Errorf("after the replacement, KeyForKeychain gives key %x; want K3's", item.KeyID)
	}
}

// TestSupersessionsBelowStateCap checks that no key-file pass makes a save
// of anchors pass state's cap of superseded ids (the slice 4 plan's 5.5,
// with Rule C of 5.4; finding superseded-ids-bypass-reserve-and-state-cap of
// the review of slice 4's part A), so a holder of a key can never stop a
// device from opening the vault. This device's anchors records the current
// key K2's key file that lists a key Ka its holder made, and, put there
// through internal/state, state's cap of superseded ids less 6, so the
// reserve of Rule C is used up. A key file of Ka listing 10 keys the holder
// made, and a key file of each, are planted:
//   - Open with K2's saved key succeeds, twice: Ka's supersession, from a
//     key file recorded before, and the 10 that Ka's key file lists are past
//     the reserve, so none is recorded, and anchors keeps its superseded ids
//     as they were;
//   - the owner's key replacement K3 is then recorded past the reserve, as
//     Rule C allows, within state's cap: Open with K3's password succeeds,
//     K2 is superseded, and Ka and the 10 keys are neither recorded nor
//     superseded.
//
// Rules: F-213, F-167.
// Break it by: count the supersessions of key files recorded before, and of
// key files of superseded keys, without checking them against state's caps
// or Rule C's reserve.
func TestSupersessionsBelowStateCap(t *testing.T) {
	tv := newTestVault(t, "supersessions below state cap")
	k2, ka, k3 := tv.newKey(1), tv.newKey(0), tv.newKey(2)
	const p2, p3, holders = "the second password", "the third password", "the holder's password"
	o, _ := testOptions(t, "supersessions below state cap")
	f := newVaultFolder(t)
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2))
	v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	putKeyFile(t, f, 2, tv.keyFile(k2, 2, holders, withHistory(ka)))
	mustRefresh(t, v)
	v.Close()

	d, err := state.Open(o.StateRoot, tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := d.LoadAnchors()
	if err != nil {
		t.Fatal(err)
	}
	src := seal.TestOnlySource("supersessions below state cap, seed")
	for range state.MaxKeyIDs - 6 {
		id, err := src.ID()
		if err != nil {
			t.Fatal(err)
		}
		seeded.Superseded = append(seeded.Superseded, id)
	}
	if err := d.SaveAnchors(seeded); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	var xs []testKey
	for range 10 {
		xs = append(xs, tv.newKey(0))
	}
	keys := append([]testKey{ka}, xs...)
	putKeyFile(t, f, 3, tv.keyFile(ka, 3, holders, withHistory(xs...)))
	for i, x := range xs {
		putKeyFile(t, f, uint64(5+i), tv.keyFile(x, uint64(5+i), holders))
	}
	for open := 1; open <= 2; open++ {
		v, err := Open(t.Context(), f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
		if err != nil {
			t.Fatalf("Open %d with K2's saved key: %v", open, err)
		}
		reportOnly := v.Snapshot().ReportOnly()
		v.Close()
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if len(a.Superseded) != len(seeded.Superseded) || supersedesAnyKey(a, keys) {
			t.Errorf("Open %d: anchors holds %d superseded ids, Ka or one of the 10 keys among them: %v; want the %d seeded alone", open, len(a.Superseded), supersedesAnyKey(a, keys), len(seeded.Superseded))
		}
		if reportOnly {
			t.Errorf("Open %d: the session's view is report-only; reading goes on", open)
		}
	}

	putKeyFile(t, f, 100, tv.keyFile(k3, 100, p3, withHistory(k2)))
	v, err = Open(t.Context(), f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o)
	if err != nil {
		t.Fatalf("Open with the replacement K3's password: %v", err)
	}
	defer v.Close()
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if !recordsKey(a, k3) || !slices.Contains(a.Superseded, k2.ID) || len(a.Superseded) != len(seeded.Superseded)+1 ||
		recordsAnyKey(a, keys) || supersedesAnyKey(a, keys) {
		t.Errorf("after the replacement, anchors records K3: %v, K2 superseded: %v, %d superseded ids, and Ka or one of the 10 keys recorded: %v or superseded: %v; want K3, K2 alone added, and none",
			recordsKey(a, k3), slices.Contains(a.Superseded, k2.ID), len(a.Superseded), recordsAnyKey(a, keys), supersedesAnyKey(a, keys))
	}
	if item := v.KeyForKeychain(); item.KeyID != k3.ID {
		t.Errorf("after the replacement, KeyForKeychain gives key %x; want K3's", item.KeyID)
	}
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
