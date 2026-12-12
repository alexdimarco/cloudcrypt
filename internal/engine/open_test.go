// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestOpenCurrentKeyFileGone checks that a device whose state records the
// vault opens it through its stored copy of a current key's key file when
// that file is no longer in keys/ as a file this build can read (design
// 5.2 step 4 and 11.6; the slice 4 plan's 3.1 step 5; M2R-33). The vault
// had the key K1, then the replacement K2, whose key file lists K1; the
// device recorded both, so K1 is superseded. Then:
//   - the K2 key file left the folder, as after a rollback past the
//     replacement: the keychain's K2 opens through keyfiles, as does K2's
//     password, read-only as an older vault, offering to write the file
//     back;
//   - the K2 key file is listed but not delivered: K2 opens waiting, with
//     writes going on and the file counted as not delivered, for 24 hours
//     from first sight, a time kept across sessions, then as an older vault;
//   - the same when that file is all keys/ holds;
//   - keys/ is empty, or missing: an older vault at once.
//
// Each Open succeeds: a device whose state records the vault never gets
// wire.Waiting here. Nothing is written to the vault folder.
//
// Rules: F-213, F-018.
// Break it by: do not try the keyfiles copies when nothing present opens.
func TestOpenCurrentKeyFileGone(t *testing.T) {
	keychain := func(r *replaced) Unlocker {
		return Unlocker{VaultKey: &r.k2.Key, KeyID: r.k2.ID, VaultID: r.tv.ID}
	}
	t.Run("the K2 key file left the folder", func(t *testing.T) {
		for _, u := range []struct {
			name string
			u    func(*replaced) Unlocker
		}{
			{"keychain", keychain},
			{"password", func(r *replaced) Unlocker { return Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID} }},
		} {
			t.Run(u.name, func(t *testing.T) {
				r := newReplaced(t, "current key file gone "+u.name)
				r.remove(r.n1)
				st := r.openStatus(u.u(r))
				r.wantOlder(st, true)
				if !st.OlderVault.WriteBack {
					t.Error("OlderVault.WriteBack is false; the K2 key file left the folder, so accepting would write it back")
				}
			})
		}
	})
	for _, c := range []struct {
		name      string
		removeOld bool
	}{
		{"the K2 key file is listed but not delivered", false},
		{"the K2 key file is listed but not delivered, and all keys/ holds", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReplaced(t, "current key file "+c.name)
			plantFile(t, r.f.Root(), "keys/"+r.n1, r.f1[:len(r.f1)/2])
			if c.removeOld {
				r.remove(r.n0)
			}
			for _, step := range []struct {
				advance time.Duration
				older   bool
			}{{0, false}, {23 * time.Hour, false}, {time.Hour, true}} {
				r.clock.Advance(step.advance)
				st := r.openStatus(keychain(r))
				r.wantOlder(st, step.older)
				if st.Waiting.NotDelivered.Count != 1 {
					t.Errorf("after %v: Status counts %d key files not delivered, want 1", r.clock.Now().Sub(fakeEpoch), st.Waiting.NotDelivered.Count)
				}
				if step.older && !st.OlderVault.WriteBack {
					t.Error("OlderVault.WriteBack is false; the K2 key file has counted as missing, so accepting would write it back")
				}
			}
		})
	}
	for _, c := range []struct {
		name string
		gone func(*replaced)
	}{
		{"keys/ is empty", func(r *replaced) { r.remove(r.n0); r.remove(r.n1) }},
		{"keys/ is missing", func(r *replaced) {
			if err := os.RemoveAll(filepath.Join(r.f.Root(), "keys")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReplaced(t, "current key file gone, "+c.name)
			c.gone(r)
			r.wantOlder(r.openStatus(keychain(r)), true)
		})
	}
}

// replaced is a vault whose first key K1 was replaced by K2, as a device
// that recorded both sees it: K1's key file n0 (fileGen 0, password p1) and
// K2's key file n1 (fileGen 1, password p2), whose history lists K1 with
// its key, so the device records K1 as superseded (F-167, F-213).
type replaced struct {
	t      *testing.T
	tv     *testVault
	k1, k2 testKey
	p1, p2 string
	f0, f1 []byte
	n0, n1 string
	f      *store.Folder
	s      *recordingFolder
	o      Options
	clock  *fakeClock
}

// newReplaced makes the vault, and a device that opened it with p1 while
// keys/ held n0 alone, then with p2 once n1 arrived.
func newReplaced(t *testing.T, name string) *replaced {
	t.Helper()
	r := &replaced{t: t, tv: newTestVault(t, name), p1: "the first password", p2: "the second password"}
	r.k1, r.k2 = r.tv.newKey(0), r.tv.newKey(1)
	r.f0 = r.tv.keyFile(r.k1, 0, r.p1)
	r.f1 = r.tv.keyFile(r.k2, 1, r.p2, withHistory(r.k1))
	r.f = newVaultFolder(t)
	r.s = newRecordingFolder(r.f)
	r.o, r.clock = testOptions(t, name)
	r.n0 = putKeyFile(t, r.f, 0, r.f0)
	mustOpen(t, r.s, Unlocker{Password: []byte(r.p1), VaultID: r.tv.ID}, r.o).Close()
	r.n1 = putKeyFile(t, r.f, 1, r.f1)
	mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o).Close()
	a := loadAnchors(t, r.o.StateRoot, r.tv.ID)
	if len(a.Entries) != 2 || !slices.Contains(a.Superseded, r.k1.ID) {
		t.Fatalf("after the replacement, anchors holds %d entries and superseded %x; want 2 entries and K1 superseded", len(a.Entries), a.Superseded)
	}
	return r
}

// remove removes the file name from keys/.
func (r *replaced) remove(name string) {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.f.Root(), "keys", name)); err != nil {
		r.t.Fatal(err)
	}
}

// openStatus opens the vault with u, which must succeed, and returns its
// Status after checking that the session wrote nothing to the vault folder.
func (r *replaced) openStatus(u Unlocker) Status {
	r.t.Helper()
	puts := countCalls(r.s.Calls(), "PutNew")
	v := mustOpen(r.t, r.s, u, r.o)
	defer v.Close()
	if n := countCalls(r.s.Calls(), "PutNew"); n != puts {
		r.t.Errorf("Open made %d PutNew calls; reading writes nothing to the vault folder", n-puts)
	}
	return v.Status()
}

// wantOlder checks whether st shows an older vault being served, with the
// marks of K2's key file and its stop (F-223; design 7.1).
func (r *replaced) wantOlder(st Status, older bool) {
	r.t.Helper()
	at := r.clock.Now().Sub(fakeEpoch)
	if got := st.OlderVault != nil; got != older {
		r.t.Fatalf("at %v: Status shows an older vault: %v, want %v (Status %+v)", at, got, older, st)
	}
	if got := hasStop(st, StopOlderVault); got != older {
		r.t.Errorf("at %v: Status.Stops holds StopOlderVault: %v, want %v", at, got, older)
	}
	if older && (st.OlderVault.MarkFileGen != 1 || st.OlderVault.MarkKeyGen != 1) {
		r.t.Errorf("at %v: OlderVault's marks are %d and %d, want 1 and 1, K2's key file's", at, st.OlderVault.MarkFileGen, st.OlderVault.MarkKeyGen)
	}
}

// withHistory adds the keys to a key file's history block (F-064).
func withHistory(keys ...testKey) func(*format.KeyFileSpec) {
	return func(spec *format.KeyFileSpec) {
		for _, k := range keys {
			spec.History = append(spec.History, format.HistoryEntry{KeyID: k.ID, KeyGen: k.Gen, Key: k.Key})
		}
	}
}

// mustOpen opens the vault of s with u, failing the test on an error.
func mustOpen(tb testing.TB, s store.Store, u Unlocker, o Options) *Vault {
	tb.Helper()
	v, err := Open(tb.Context(), s, u, o)
	if err != nil {
		tb.Fatalf("Open: %v", err)
	}
	return v
}

// loadAnchors returns anchors as this device's state of vault under root
// holds it, read without writing.
func loadAnchors(tb testing.TB, root string, vault [16]byte) *state.Anchors {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	a, err := d.LoadAnchors()
	if err != nil {
		tb.Fatal(err)
	}
	return a
}

// hasStop reports whether st lists a stop of reason.
func hasStop(st Status, reason StopReason) bool {
	return slices.ContainsFunc(st.Stops, func(w WriteStop) bool { return w.Reason == reason })
}

// TestOpenRefusesOtherBuildVault checks F-164 at Open (design 5.2 step 2,
// 11.3; M2-D66). When every key file of keys/ is of another format minor,
// one refused by F-027 and one whose minReader is above this build's level
// (F-030), whose minor then differs too, and the device authenticated no
// key file of the vault before, Open refuses the vault with ErrOtherBuild,
// whose text is F-164's message, whether joining or expecting the vault,
// and makes no state folder. A key file of another major (F-025), or one
// not delivered yet, which may be of this build, beside them means the
// vault is not refused so (F-186's reading). A device that authenticated a
// key file of the vault before goes on: its keychain key and its password
// open the vault through its stored copy, and it is Locked by each key file
// of another build (design 7.1; F-165, whose citation slice 5 adds with
// Commit's refusal).
//
// The plan's table had two cases, so its line said the second fails; here
// the third does (finding fit/otherbuild-break-names-wrong-case of the
// review of slice 4's part A).
//
// Rules: F-164, F-027.
// Break it by: return ErrOtherBuild without loading anchors (the case of a
// key file authenticated before fails).
func TestOpenRefusesOtherBuildVault(t *testing.T) {
	tv := newTestVault(t, "other build")
	k := tv.newKey(0)
	const password = "a password"
	mine := tv.keyFile(k, 0, password)
	otherMinor := patchU16(mine, 6, 2)
	newerReader := patchU16(patchU16(mine, 6, 2), 8, 2)
	otherMajor := patchU16(mine, 4, 1)
	byPassword := func(vault [16]byte) Unlocker { return Unlocker{Password: []byte(password), VaultID: vault} }

	t.Run("every key file of another build", func(t *testing.T) {
		for _, u := range []struct {
			name string
			u    Unlocker
		}{
			{"joining", byPassword([16]byte{})},
			{"expecting the vault", byPassword(tv.ID)},
			{"by recovery key", Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}},
		} {
			t.Run(u.name, func(t *testing.T) {
				o, _ := testOptions(t, "other build "+u.name)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, otherMinor)
				putKeyFile(t, f, 0, newerReader)
				_, err := Open(t.Context(), f, u.u, o)
				if !errors.Is(err, ErrOtherBuild) {
					t.Fatalf("Open gives %v, want ErrOtherBuild", err)
				}
				if err.Error() != "This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault." {
					t.Errorf("Open's error says %q, not F-164's message", err)
				}
				if got := filesUnder(t, o.StateRoot); len(got) != 0 {
					t.Errorf("the state root holds %q after the refusal, want nothing", got)
				}
			})
		}
	})

	t.Run("not every key file of another build", func(t *testing.T) {
		for _, c := range []struct {
			name string
			b    []byte
		}{
			{"a key file of another major", otherMajor},
			{"a key file not delivered", mine[:len(mine)/2]},
		} {
			t.Run(c.name, func(t *testing.T) {
				o, _ := testOptions(t, "other build beside "+c.name)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, otherMinor)
				plantFile(t, f.Root(), format.KeyFilePath(0, wire.ObjectIDOf(mine)), c.b)
				if _, err := Open(t.Context(), f, byPassword([16]byte{}), o); errors.Is(err, ErrOtherBuild) {
					t.Errorf("Open gives ErrOtherBuild beside %s", c.name)
				}
			})
		}
	})

	t.Run("a key file authenticated before", func(t *testing.T) {
		o, _ := testOptions(t, "other build after one authenticated")
		f := newVaultFolder(t)
		name := putKeyFile(t, f, 0, mine)
		mustOpen(t, f, byPassword(tv.ID), o).Close()
		if err := os.Remove(filepath.Join(f.Root(), "keys", name)); err != nil {
			t.Fatal(err)
		}
		putKeyFile(t, f, 0, otherMinor)
		putKeyFile(t, f, 0, newerReader)
		want := []LockedFact{
			{Reason: StopLockedOtherBuild, KeyFile: wire.ObjectIDOf(otherMinor)},
			{Reason: StopLockedOtherBuild, KeyFile: wire.ObjectIDOf(newerReader)},
		}
		for _, u := range []struct {
			name string
			u    Unlocker
		}{
			{"keychain", Unlocker{VaultKey: &k.Key, KeyID: k.ID, VaultID: tv.ID}},
			{"password", byPassword(tv.ID)},
		} {
			v, err := Open(t.Context(), f, u.u, o)
			if err != nil {
				t.Fatalf("%s: Open: %v", u.name, err)
			}
			st := v.Status()
			v.Close()
			if !sameLocked(st.Locked, want) {
				t.Errorf("%s: Status.Locked is %+v, want %+v", u.name, st.Locked, want)
			}
			if !hasStop(st, StopLockedOtherBuild) {
				t.Errorf("%s: Status.Stops lacks StopLockedOtherBuild", u.name)
			}
		}
	})
}

// patchU16 returns a copy of b with the big-endian u16 at off set to x, as
// a key file's header fields are written (F-001; section 2's table).
func patchU16(b []byte, off int, x uint16) []byte {
	b = bytes.Clone(b)
	binary.BigEndian.PutUint16(b[off:], x)
	return b
}

// sameLocked reports whether got and want hold the same facts, in any
// order.
func sameLocked(got, want []LockedFact) bool {
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			return false
		}
	}
	return true
}

// TestOpenWaitsForKeyFiles checks that a device joining a vault waits, with
// an error of class wire.Waiting and never a format error, while no key
// file has been delivered (design 5.2 step 9; the slice 4 plan's 3.1 step
// 11): with no keys/, an empty one, or one that holds only files not
// delivered, at their names but empty or cut short (F-018), so a key id or
// key file not here yet is "not here yet" (F-023), for a password and for a
// recovery key. A correct new password typed while its key file is still
// arriving, listed at its name with a fileGen above every delivered key
// file's but not delivered, also waits, rather than being called wrong
// (the plan's 3.1 step 5, M2R-21's reason); without that file, or with one
// whose name's fileGen is not above, the same password gets format's one
// refusal (F-078). Nothing is written to the state root. A device whose
// state records the vault does not wait here: TestOpenCurrentKeyFileGone.
//
// Rules: F-018, F-023.
// Break it by: return the parse error of a key file that does not hash to
// its name.
func TestOpenWaitsForKeyFiles(t *testing.T) {
	tv := newTestVault(t, "waits for key files")
	k0, k1 := tv.newKey(0), tv.newKey(1)
	const oldPassword, newPassword = "the old password", "the new password"
	f0 := tv.keyFile(k0, 0, oldPassword)
	f1 := tv.keyFile(k1, 1, newPassword, withHistory(k0))
	n0, n1 := format.KeyFilePath(0, wire.ObjectIDOf(f0)), format.KeyFilePath(1, wire.ObjectIDOf(f1))
	// n1 as a key file of fileGen 0 would be named, not above f0's fileGen.
	n1AtZero := format.KeyFilePath(0, wire.ObjectIDOf(f1))

	for _, c := range []struct {
		name    string
		files   map[string][]byte // relative to the vault folder
		keysDir bool
		u       Unlocker
		waits   bool
	}{
		{"no keys/", nil, false, Unlocker{Password: []byte(newPassword)}, true},
		{"an empty keys/", nil, true, Unlocker{Password: []byte(newPassword)}, true},
		{"an empty keys/, by recovery key", nil, true, Unlocker{RecoveryKey: tv.recoveryKey()}, true},
		{"only files not delivered", map[string][]byte{n0: f0[:len(f0)-1], n1: nil}, false, Unlocker{Password: []byte(oldPassword)}, true},
		{"only files not delivered, by recovery key", map[string][]byte{n0: f0[:40]}, false, Unlocker{RecoveryKey: tv.recoveryKey()}, true},
		{"the new password's key file arriving", map[string][]byte{n0: f0, n1: f1[:len(f1)/2]}, false, Unlocker{Password: []byte(newPassword)}, true},
		{"the new password's key file absent", map[string][]byte{n0: f0}, false, Unlocker{Password: []byte(newPassword)}, false},
		{"a file arriving at a fileGen not above", map[string][]byte{n0: f0, n1AtZero: f1[:len(f1)/2]}, false, Unlocker{Password: []byte(newPassword)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "waits for key files "+c.name)
			f := newVaultFolder(t)
			if c.keysDir {
				plantFolder(t, f.Root(), "keys")
			}
			for rel, b := range c.files {
				plantFile(t, f.Root(), rel, b)
			}
			v, err := Open(t.Context(), f, c.u, o)
			if err == nil {
				v.Close()
				t.Fatal("Open opened the vault")
			}
			if c.waits {
				if !errors.Is(err, wire.Waiting) {
					t.Errorf("Open gives %v (class %v), want an error of class waiting", err, wire.ClassOf(err))
				}
			} else if !errors.Is(err, format.ErrUnlock) {
				t.Errorf("Open gives %v, want format.ErrUnlock", err)
			}
			if got := filesUnder(t, o.StateRoot); len(got) != 0 {
				t.Errorf("the state root holds %q, want nothing", got)
			}
		})
	}
}

// keyFileName returns the name in keys/ of key file b of fileGen (F-015).
func keyFileName(b []byte, fileGen uint64) string {
	return strings.TrimPrefix(format.KeyFilePath(fileGen, wire.ObjectIDOf(b)), "keys/")
}

// TestOpenRefusesOlderKey checks that an unlocker that opens only key files
// of a key this device records as superseded is refused with ErrStaleKey,
// so a device never goes back to an older key because someone typed an old
// password (design 5.2 step 4, 7.2 and 11.6; M2-D22, M2-D68). The vault had
// the key K1, then the replacement K2, whose key file lists K1 with a key
// under which K1's key file authenticates, so the device recorded K1 as
// superseded. The keychain's K1, and the password of K1's key file, which
// opens nothing of K2, also when joining, are each refused: with both key
// files in keys/, and after K2's key file left the folder, since the device
// keeps K1 superseded for good. Joining with K1's password then opens K1's
// key file, which is still in keys/, so the vault is chosen and this
// device's state of it, which records K1 as superseded, refuses it (finding
// fit/older-key-joining-case-skipped of the review of slice 4's part A,
// which ran the case that a skip had left out). Nothing is written to the
// vault folder or to this device's state. K2's password and keychain key
// still open the vault.
//
// Rules: F-213, F-167.
// Break it by: skip the superseded check on the files the unlocker opened.
func TestOpenRefusesOlderKey(t *testing.T) {
	for _, gone := range []bool{false, true} {
		name := "both key files in keys/"
		if gone {
			name = "the K2 key file left the folder"
		}
		t.Run(name, func(t *testing.T) {
			r := newReplaced(t, "older key "+name)
			if gone {
				r.remove(r.n1)
			}
			before := stateFiles(t, r.o.StateRoot)
			for _, u := range []struct {
				name string
				u    Unlocker
			}{
				{"K1's keychain key", Unlocker{VaultKey: &r.k1.Key, KeyID: r.k1.ID, VaultID: r.tv.ID}},
				{"K1's password", Unlocker{Password: []byte(r.p1), VaultID: r.tv.ID}},
				{"K1's password, joining", Unlocker{Password: []byte(r.p1)}},
			} {
				v, err := Open(t.Context(), r.s, u.u, r.o)
				if err == nil {
					v.Close()
				}
				if !errors.Is(err, ErrStaleKey) {
					t.Errorf("%s: Open gives %v, want ErrStaleKey", u.name, err)
				}
			}
			if n := countCalls(r.s.Calls(), "PutNew"); n != 0 {
				t.Errorf("%d PutNew calls, want none", n)
			}
			if after := stateFiles(t, r.o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
				t.Error("the refused Opens changed this device's state")
			}
			for _, u := range []Unlocker{
				{Password: []byte(r.p2), VaultID: r.tv.ID},
				{VaultKey: &r.k2.Key, KeyID: r.k2.ID, VaultID: r.tv.ID},
			} {
				mustOpen(t, r.s, u, r.o).Close()
			}
		})
	}
}

// TestOpenRefusesRetiredKey checks that an unlocker that opens only key
// files of a key this device records as retired, and of which it records no
// key file, is refused with ErrStaleKey, as one of a superseded key is, so a
// device never goes back to an older key because someone typed an old
// password (F-213, as draft 7 amends its last sentence; design 5.2 step 4;
// M2-D68 with its note of 2026-12-12; finding
// old-password-retired-key-becomes-current of the review of slice 4's part
// A). The device joined with K2's password while K1's key file was not in
// keys/, as after a partial sync, so it recorded K1 as retired, from K2's
// history block, and not as superseded. Then K1's key file arrives:
//   - K1's password, K1's keychain key, and K1's password when joining, are
//     each refused, and nothing is written to the vault folder or to this
//     device's state;
//   - a holder of the old key K1 has also written a K1 key file of fileGen
//     1000: K1's password is still refused, so that file's numbers are never
//     recorded;
//   - that holder has instead written a K1 key file that lists a key K9 it
//     made, and K9's key file: K1's password is still refused, since only the
//     keys of the key files an unlocker opens itself count, not those their
//     history blocks give.
//
// In each case K2's password then opens the vault, with K1 superseded, since
// K2's history gives K1's key (F-167), and the marks of K2's key file.
//
// Rules: F-213, F-167.
// Break it by: refuse only an unlocker whose keys are all recorded as
// superseded, as before draft 7's amendment of F-213.
func TestOpenRefusesRetiredKey(t *testing.T) {
	tv := newTestVault(t, "retired key")
	k1, k2, k9 := tv.newKey(0), tv.newKey(1), tv.newKey(0)
	const p1, p2, holders = "the first password", "the second password", "the holder's password"
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1))
	type file struct {
		gen uint64
		b   []byte
	}
	type unlocker struct {
		name string
		u    Unlocker
	}
	byK1 := []unlocker{{"K1's password", Unlocker{Password: []byte(p1), VaultID: tv.ID}}}
	for _, c := range []struct {
		name      string
		files     []file
		unlockers []unlocker
	}{
		{"K1's key file alone", nil, append(byK1,
			unlocker{"K1's keychain key", Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}},
			unlocker{"K1's password, joining", Unlocker{Password: []byte(p1)}})},
		{"a holder's K1 key file of fileGen 1000", []file{{1000, tv.keyFile(k1, 1000, holders)}}, byK1},
		{"a holder's K1 key file listing a key it made", []file{
			{1000, tv.keyFile(k1, 1000, holders, withHistory(k9))},
			{1001, tv.keyFile(k9, 1001, holders)},
		}, byK1},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "retired key "+c.name)
			f := newVaultFolder(t)
			s := newRecordingFolder(f)
			putKeyFile(t, f, 1, f2)
			mustOpen(t, s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
			if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 || recordsKey(a, k1) {
				t.Fatalf("after joining with K2's password, anchors records retired %x and superseded %x; want K1 retired alone, and no key file of K1", a.Retired, a.Superseded)
			}
			putKeyFile(t, f, 0, f1)
			for _, fl := range c.files {
				putKeyFile(t, f, fl.gen, fl.b)
			}

			before := stateFiles(t, o.StateRoot)
			for _, u := range c.unlockers {
				v, err := Open(t.Context(), s, u.u, o)
				if err == nil {
					v.Close()
				}
				if !errors.Is(err, ErrStaleKey) {
					t.Errorf("%s: Open gives %v, want ErrStaleKey", u.name, err)
				}
			}
			if n := countCalls(s.Calls(), "PutNew"); n != 0 {
				t.Errorf("%d PutNew calls, want none", n)
			}
			if after := stateFiles(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
				t.Error("the refused Opens changed this device's state")
			}

			v, st := openStatus(t, s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
			defer v.Close()
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if !slices.Contains(a.Superseded, k1.ID) || recordsKey(a, k1) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 {
				t.Errorf("with K2's password, anchors records superseded %x, K1's key files: %v, and marks %d and %d; want K1 superseded and not recorded, and K2's marks, 1 and 1",
					a.Superseded, recordsKey(a, k1), a.MarkFileGen, a.MarkKeyGen)
			}
			if item := v.KeyForKeychain(); item.KeyID != k2.ID || len(st.Locked) != 0 || len(st.Stops) != 0 {
				t.Errorf("with K2's password, KeyForKeychain gives key %x, Locked %+v and stops %+v; want K2's key, and neither", item.KeyID, st.Locked, st.Stops)
			}
		})
	}
}

// stateFiles returns the bytes of every file under root, by path relative to
// it.
func stateFiles(tb testing.TB, root string) map[string][]byte {
	tb.Helper()
	files := map[string][]byte{}
	for _, rel := range filesUnder(tb, root) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if fi, err := os.Stat(p); err != nil {
			tb.Fatal(err)
		} else if fi.IsDir() {
			continue
		}
		files[rel] = readFile(tb, root, rel)
	}
	return files
}

// TestOpenChoosesVaultWhenJoining checks how a device joining chooses the
// vault when keys/ holds key files of several vault ids (design 5.2 step
// 3): it groups the files by their header vault id, tries the unlocker on
// each group, the group with the highest fileGen first, and records the
// vault of the file that opens (F-171). Vault A's key file has fileGen 5 and
// vault B's fileGen 0, so B's is listed first and A's group is tried first:
// each vault's password opens its own vault (F-077), and each vault's
// recovery key picks its vault by fingerprint (F-146), this device's state
// then holding that vault and none of the other. A recovery key of a third
// vault is refused as belonging to another vault (F-146).
//
// Rules: F-171, F-077, F-146.
// Break it by: try the unlocker only on the group of the first key file
// listed.
func TestOpenChoosesVaultWhenJoining(t *testing.T) {
	a, b, c := newTestVault(t, "joining A"), newTestVault(t, "joining B"), newTestVault(t, "joining C")
	ka, kb := a.newKey(0), b.newKey(0)
	const pa, pb = "vault A's password", "vault B's password"
	fa, fb := a.keyFile(ka, 5, pa), b.keyFile(kb, 0, pb)
	if na, nb := keyFileName(fa, 5), keyFileName(fb, 0); !(nb < na) {
		t.Fatalf("vault B's key file %s is not listed before vault A's %s", nb, na)
	}
	for _, j := range []struct {
		name   string
		u      Unlocker
		want   *testVault
		k      testKey
		gen    uint64
		reason error // the refusal, when no vault opens
	}{
		{"vault A's password", Unlocker{Password: []byte(pa)}, a, ka, 5, nil},
		{"vault B's password", Unlocker{Password: []byte(pb)}, b, kb, 0, nil},
		{"vault A's recovery key", Unlocker{RecoveryKey: a.recoveryKey()}, a, ka, 5, nil},
		{"vault B's recovery key", Unlocker{RecoveryKey: b.recoveryKey()}, b, kb, 0, nil},
		{"another vault's recovery key", Unlocker{RecoveryKey: c.recoveryKey()}, nil, testKey{}, 0, format.ErrRecoveryKeyOtherVault},
	} {
		t.Run(j.name, func(t *testing.T) {
			o, _ := testOptions(t, "joining "+j.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 5, fa)
			putKeyFile(t, f, 0, fb)
			v, err := Open(t.Context(), f, j.u, o)
			if j.want == nil {
				if err == nil {
					v.Close()
				}
				if !errors.Is(err, j.reason) {
					t.Fatalf("Open gives %v, want %v", err, j.reason)
				}
				if got := filesUnder(t, o.StateRoot); len(got) != 0 {
					t.Errorf("the state root holds %q, want nothing", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			v.Close()
			anchors := loadAnchors(t, o.StateRoot, j.want.ID)
			if anchors.VaultID != j.want.ID || len(anchors.Entries) != 1 ||
				anchors.Entries[0].KeyID != j.k.ID || anchors.Entries[0].FileGen != j.gen {
				t.Errorf("anchors holds vault %x and entries %+v; want the vault's key file of fileGen %d alone", anchors.VaultID, anchors.Entries, j.gen)
			}
			if got := filesUnder(t, filepath.Join(o.StateRoot, "vaults")); len(got) == 0 || got[0] != hex.EncodeToString(j.want.ID[:]) || slices.ContainsFunc(got, func(p string) bool { return !strings.HasPrefix(p, hex.EncodeToString(j.want.ID[:])) }) {
				t.Errorf("the state root holds %q; want the state of the vault opened alone", got)
			}
		})
	}
}

// TestOpenKeepsDamagedAndNewerState checks the slice 4 plan's rule S4-7 at
// Open (its 2.5 and 3.1 step 4; decision Q17; design 6.1, "Versions", with
// the note of 2026-12-12): a durable state file whose two copies are
// damaged, or that is of a newer schema, is never saved until accepting the
// folder rebuilds it or a newer build reads it, so its stop never ends in
// silence. The device recorded K1 and its replacement K2. With both copies
// of anchors damaged, Open with K2's password opens the vault read-only and
// report-only with StopStateDamaged, though anchors then holds nothing it
// could record, and changes no state file; a second Open still stops. With
// anchors of a newer schema, it stops with StopStateNewer instead. With
// both copies of refused damaged and a new key file of K2 in keys/, which
// the key-file pass authenticates, neither anchors nor keyfiles is saved.
// And in a session opened while every state file was whole, a refresh that
// loads keyfiles to add the copy of a new key file of K2 and finds both its
// copies damaged stops writes with StopStateDamaged and publishes the view
// again, report-only, as at Open, which Refresh reports as a change; it
// saves no state file, and the next Open still stops.
//
// F-213 is the closest rule: the device records each superseded key and
// never drops it, as a save over anchors' damaged copies would, in silence;
// no rule covers local state's own files (the plan's decision Q15).
//
// Rules: F-213.
// Break it by: save anchors and keyfiles at Open whatever their loads gave.
func TestOpenKeepsDamagedAndNewerState(t *testing.T) {
	for _, c := range []struct {
		name    string
		spoil   func(r *replaced, dir string)
		newFile bool // put a new key file of K2 into keys/
		stop    StopReason
	}{
		{"anchors damaged", func(r *replaced, dir string) {
			plantFile(t, dir, "anchors", []byte("damaged"))
			plantFile(t, dir, "anchors.2", []byte("damaged too"))
		}, false, StopStateDamaged},
		{"anchors of a newer schema", func(r *replaced, dir string) {
			for _, name := range []string{"anchors", "anchors.2"} {
				plantFile(t, dir, name, newerSchema(readFile(t, dir, name)))
			}
		}, false, StopStateNewer},
		{"refused damaged", func(r *replaced, dir string) {
			plantFile(t, dir, "refused", []byte("damaged"))
			plantFile(t, dir, "refused.2", []byte("damaged too"))
		}, true, StopStateDamaged},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReplaced(t, "keeps state "+c.name)
			dir := filepath.Join(r.o.StateRoot, "vaults", hex.EncodeToString(r.tv.ID[:]))
			c.spoil(r, dir)
			if c.newFile {
				putKeyFile(t, r.f, 2, r.tv.keyFile(r.k2, 2, r.p2, withHistory(r.k1)))
			}
			before := stateFiles(t, r.o.StateRoot)
			for range 2 {
				v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
				st, reportOnly := v.Status(), v.Snapshot().ReportOnly()
				v.Close()
				if !hasStop(st, c.stop) {
					t.Errorf("Status.Stops is %+v, want stop %d", st.Stops, c.stop)
				}
				if st.NeedsNewer.StateNewer != (c.stop == StopStateNewer) {
					t.Errorf("Status.NeedsNewer.StateNewer is %v", st.NeedsNewer.StateNewer)
				}
				if !reportOnly {
					t.Error("the session's view is not report-only")
				}
				after := stateFiles(t, r.o.StateRoot)
				for name, b := range before {
					if !bytes.Equal(after[name], b) {
						t.Errorf("Open changed the state file %s", name)
					}
				}
				for name := range after {
					if _, ok := before[name]; !ok {
						t.Errorf("Open wrote the state file %s", name)
					}
				}
			}
		})
	}

	// Damage found during a session: finding
	// fit/in-session-damage-not-report-only of the review of slice 4's part
	// A, where Status listed the stop and the view stayed writable.
	t.Run("keyfiles damaged during a session", func(t *testing.T) {
		r := newReplaced(t, "keeps state keyfiles damaged in a session")
		dir := filepath.Join(r.o.StateRoot, "vaults", hex.EncodeToString(r.tv.ID[:]))
		v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		defer v.Close()
		if st := v.Status(); v.Snapshot().ReportOnly() || len(st.Stops) != 0 {
			t.Fatalf("before the damage, the view is report-only: %v, and Status lists stops %+v; want neither", v.Snapshot().ReportOnly(), st.Stops)
		}
		plantFile(t, dir, "keyfiles", []byte("damaged"))
		plantFile(t, dir, "keyfiles.2", []byte("damaged too"))
		putKeyFile(t, r.f, 2, r.tv.keyFile(r.k2, 2, r.p2, withHistory(r.k1)))
		before := stateFiles(t, r.o.StateRoot)
		changed, err := v.Refresh(t.Context())
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if st := v.Status(); !hasStop(st, StopStateDamaged) {
			t.Errorf("after the refresh, Status.Stops is %+v, want StopStateDamaged", st.Stops)
		}
		if !v.Snapshot().ReportOnly() {
			t.Error("after the refresh found keyfiles damaged, the session's view is not report-only")
		}
		if !changed {
			t.Error("Refresh reports no change, though the view turned report-only")
		}
		if after := stateFiles(t, r.o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("the refresh changed this device's state")
		}
		v.Close()
		v2 := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		st, reportOnly := v2.Status(), v2.Snapshot().ReportOnly()
		v2.Close()
		if !hasStop(st, StopStateDamaged) || !reportOnly {
			t.Errorf("the next Open lists stops %+v and is report-only: %v; want StopStateDamaged, report-only", st.Stops, reportOnly)
		}
		if after := stateFiles(t, r.o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("the next Open changed this device's state")
		}
	})
}

// newerSchema returns the state file b with its schema version, the u16
// after the magic CCST, raised by one and its SHA-256 made again, as a newer
// build would write it (design 6.1).
func newerSchema(b []byte) []byte {
	b = patchU16(b, 4, binary.BigEndian.Uint16(b[4:])+1)
	end := len(b) - sha256.Size
	sum := sha256.Sum256(b[:end])
	copy(b[end:], sum[:])
	return b
}
