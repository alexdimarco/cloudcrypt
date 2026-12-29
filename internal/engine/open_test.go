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
	"fmt"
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

// TestStoredCopiesTriedWithinOwnCaps checks the caps on the stored copies
// that Open tries for a password (unlockStored; the slice 4 plan's 3.1 step
// 5, with the main Claude session's decision on finding
// stored-copies-own-try-budget of the third fix round of the review of
// slice 4's part A): F-077's caps, at most 8 files and 4 sets of Argon2id
// numbers, apply to the copies on their own, not to what the attempt left
// of them in keys/, since the copies are this device's own copies of its
// current keys' key files, recorded within the plan's Rule C, not files a
// writer of the folder chose. This device recorded every key file of its
// current key, each with a password of its own, as after password changes,
// and then all of them left keys/:
//   - of ten copies, the password of the eighth in F-077's order (fileGen 2)
//     opens the vault through its copy, as an older vault, and the passwords
//     of the ninth and tenth (fileGens 1 and 0) open nothing:
//     format.ErrUnlock;
//   - of five copies under five sets of Argon2id numbers, the password of
//     the fourth set's opens the vault, and that of the fifth set's, the
//     last in F-077's order, opens nothing;
//   - with eight key files of keys this device never recorded planted in
//     keys/, at fileGens above those of two copies, each tried, so that
//     keys/ takes a whole budget of 8 tries, the password of the newest
//     copy still opens the vault through it.
//
// Rules: F-077, F-213.
// Break it by: try every stored copy, giving the copies no caps of their
// own.
func TestStoredCopiesTriedWithinOwnCaps(t *testing.T) {
	tv := newTestVault(t, "stored copies caps")
	password := func(gen uint64) string { return fmt.Sprintf("the password of fileGen %d", gen) }
	// gone returns the vault folder, and the Options, of a device that
	// opened the vault with the password of the newest of files, of fileGens
	// 0 and up, all in keys/ at once, and so recorded all of them, once
	// every one has left keys/.
	gone := func(t *testing.T, name string, files [][]byte) (*recordingFolder, Options) {
		t.Helper()
		o, _ := testOptions(t, "stored copies caps "+name)
		f := newVaultFolder(t)
		var names []string
		for gen, b := range files {
			names = append(names, putKeyFile(t, f, uint64(gen), b))
		}
		mustOpen(t, f, Unlocker{Password: []byte(password(uint64(len(files) - 1))), VaultID: tv.ID}, o).Close()
		if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != len(files) {
			t.Fatalf("anchors records %d key files; want all %d", len(a.Entries), len(files))
		}
		for _, n := range names {
			if err := os.Remove(filepath.Join(f.Root(), "keys", n)); err != nil {
				t.Fatal(err)
			}
		}
		return newRecordingFolder(f), o
	}
	// open opens the vault of s with the password of the key file of fileGen
	// gen, and returns the session's Status.
	open := func(t *testing.T, s store.Store, o Options, gen uint64) (Status, error) {
		t.Helper()
		v, err := Open(t.Context(), s, Unlocker{Password: []byte(password(gen)), VaultID: tv.ID}, o)
		if err != nil {
			return Status{}, err
		}
		defer v.Close()
		return v.Status(), nil
	}

	t.Run("ten copies", func(t *testing.T) {
		k := tv.newKey(0)
		var files [][]byte
		for gen := range uint64(10) {
			files = append(files, tv.keyFile(k, gen, password(gen)))
		}
		s, o := gone(t, "ten copies", files)
		if st, err := open(t, s, o, 2); err != nil || st.OlderVault == nil {
			t.Errorf("the password of the eighth copy gives %v, an older vault: %v; want nil, and an older vault", err, st.OlderVault != nil)
		}
		for _, gen := range []uint64{1, 0} {
			if _, err := open(t, s, o, gen); !errors.Is(err, format.ErrUnlock) {
				t.Errorf("the password of the copy of fileGen %d, past F-077's 8 files, gives %v; want format.ErrUnlock", gen, err)
			}
		}
	})

	t.Run("five sets of Argon2id numbers", func(t *testing.T) {
		k := tv.newKey(0)
		var files [][]byte
		for gen := range uint64(5) {
			argon := testArgon
			argon.MemoryKiB *= uint32(5 - gen)
			files = append(files, tv.keyFile(k, gen, password(gen), func(s *format.KeyFileSpec) { s.Argon = argon }))
		}
		s, o := gone(t, "five sets", files)
		if _, err := open(t, s, o, 1); err != nil {
			t.Errorf("the password of the fourth set's copy gives %v; want nil", err)
		}
		if _, err := open(t, s, o, 0); !errors.Is(err, format.ErrUnlock) {
			t.Errorf("the password of the fifth set's copy, past F-077's 4 sets, gives %v; want format.ErrUnlock", err)
		}
	})

	t.Run("keys/ takes a whole budget first", func(t *testing.T) {
		k := tv.newKey(0)
		s, o := gone(t, "planted", [][]byte{tv.keyFile(k, 0, password(0)), tv.keyFile(k, 1, password(1))})
		var planted []string
		for i := range uint64(8) {
			gen := 10 + i
			planted = append(planted, putKeyFile(t, s, gen, tv.keyFile(tv.newKey(5), gen, "a planter's password")))
		}
		if _, err := open(t, s, o, 1); err != nil {
			t.Errorf("with eight planted key files tried first, the password of the newest copy gives %v; want nil", err)
		}
		for _, n := range planted {
			if got := keyGets(s.Calls(), []string{n}); got < 2 {
				t.Errorf("the planted key file %s was read %d times; want twice or more, once when keys/ is read and once tried", n, got)
			}
		}
	})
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
// key file, is refused with ErrStaleKey, as one of a superseded key is, so
// that an old password does not take the device back to an older key in the
// call that takes it (what a later refresh can still do is question Q24 in
// the slice 4 plan) (F-213, as draft 7 amends its last sentence; design 5.2
// step 4;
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
// K2's history gives K1's key (F-167), and the marks of K2's key file. None
// of these key files of K1 lists K2 with K2's key: one that did would be a
// key replacement, which makes its key current instead
// (TestRetiredKeyReplacementBecomesCurrent).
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

// TestRetiredKeyForgedReplacementRefused checks that a key file of a key
// this device records as retired, with no key file of it recorded, is no key
// replacement when its listing of the device's current key gives a key that
// opens none of the key files of that key the device recorded, even when a
// key file bearing that key's id authenticates under the key listed, so an
// old unlocker stays refused (F-213, as draft 7 amends its last sentence
// after the main Claude session's decision on finding
// retired-replacement-forged-pair-goes-back of the third fix round of the
// review of slice 4's part A; F-167). The device joined with K2's password
// while K1's key file was not in keys/, so it records K1 as retired, from
// K2's history block, which lists K1 with K1's key, and no key file of K1.
// Then two key files arrive. One bears K2's id under a key K2x that its
// writer made, with a password and a recovery slot of its own. The other,
// of K1's id, lists K2's id with K2x: either a holder of K1 wrote it under
// K1's key, with K1's password and a recovery slot of K1's old recovery key,
// or a writer who holds no key of the vault wrote it under a key of its own,
// with K1's old password, which it knows. The first authenticates under
// K2x, so by F-213's first sentence the listing supersedes K2; until that
// decision, the old unlocker then made K1's id current again, its fileGen
// raising the fileGen mark, and the owner's K2 password was refused for
// good.
//   - At Open, K1's password, K1's keychain key and K1's old recovery key on
//     the holder's key file, and K1's old password on the writer's, are each
//     refused with ErrStaleKey, and nothing is written to the vault folder or
//     to this device's state.
//   - At Unlock, in a session that holds K2 and read both key files in a
//     refresh, the same unlockers are refused with ErrStaleKey, and anchors
//     and keyfiles do not change. K2's history block gives K1's key, which
//     opens the holder's key file, so that refresh already superseded K1
//     (F-167) and the holder's unlockers are refused as a superseded key's;
//     the writer's key file left K1 retired.
//
// Each time, K2's password then opens the vault, K2 is not superseded, and
// KeyForKeychain gives K2's key. A key file of K1 that lists K2 with the key
// that opens K2's key file, which the device recorded, is still a key
// replacement that makes K1 current
// (TestRetiredKeyNotCurrentWithoutReplacement), as the owner's replacement
// is (TestRetiredKeyReplacementBecomesCurrent).
//
// Rules: F-213, F-167.
// Break it by: count a key file of such a retired key, opened by the
// unlocker itself, as a key replacement whenever it supersedes a current
// key, whatever key its listing of that key gives, as the second fix round
// did.
func TestRetiredKeyForgedReplacementRefused(t *testing.T) {
	tv := newTestVault(t, "retired key forged replacement")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, writers = "the first password", "the second password", "the writer's password"
	rec2, own := tv.newKey(0).Key, tv.newKey(0).Key
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	// k2x bears K2's id and k1x K1's, each with a key that its writer made.
	k2x := testKey{ID: k2.ID, Gen: 0, Key: tv.newKey(0).Key}
	k1x := testKey{ID: k1.ID, Gen: 0, Key: tv.newKey(0).Key}
	fx := tv.keyFile(k2x, 6, writers, withRecovery(&own))
	type unlocker struct {
		name string
		u    Unlocker
	}
	for _, c := range []struct {
		name       string
		fk         []byte
		superseded bool // the refresh at Unlock supersedes K1
		unlockers  []unlocker
	}{
		{"a holder's key file under K1's key", tv.keyFile(k1, 5, p1, withHistory(k2x)), true, []unlocker{
			{"K1's password", Unlocker{Password: []byte(p1), VaultID: tv.ID}},
			{"K1's keychain key", Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}},
			{"K1's old recovery key", Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}},
		}},
		{"a writer's key file under K1's id", tv.keyFile(k1x, 5, p1, withHistory(k2x), withRecovery(&own)), false, []unlocker{
			{"K1's old password", Unlocker{Password: []byte(p1), VaultID: tv.ID}},
		}},
	} {
		for _, atOpen := range []bool{true, false} {
			at := "at Unlock"
			if atOpen {
				at = "at Open"
			}
			for _, u := range c.unlockers {
				name := fmt.Sprintf("%s, %s with %s", c.name, at, u.name)
				t.Run(name, func(t *testing.T) {
					o, _ := testOptions(t, "retired key forged replacement "+name)
					f := newVaultFolder(t)
					s := newRecordingFolder(f)
					putKeyFile(t, f, 1, f2)
					v := mustOpen(t, s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
					if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 || recordsKey(a, k1) {
						v.Close()
						t.Fatalf("after joining with K2's password, anchors records retired %x and superseded %x; want K1 retired alone, and no key file of K1", a.Retired, a.Superseded)
					}
					putKeyFile(t, f, 5, c.fk)
					putKeyFile(t, f, 6, fx)
					var err error
					if atOpen {
						v.Close()
						before := stateFiles(t, o.StateRoot)
						v, err = Open(t.Context(), s, u.u, o)
						if err == nil {
							v.Close()
						}
						if after := stateFiles(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
							t.Error("the refused Open changed this device's state")
						}
					} else {
						mustRefresh(t, v)
						a := loadAnchors(t, o.StateRoot, tv.ID)
						if slices.Contains(a.Superseded, k1.ID) != c.superseded || slices.Contains(a.Superseded, k2.ID) || recordsKey(a, k1) {
							v.Close()
							t.Fatalf("after the refresh, anchors records superseded %x and K1's key files: %v; want K1 superseded: %v, K2 not superseded, and no key file of K1, so the case tests what it says",
								a.Superseded, recordsKey(a, k1), c.superseded)
						}
						before := keyState(t, o.StateRoot)
						err = v.Unlock(t.Context(), u.u)
						if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
							t.Error("the refused Unlock changed anchors or keyfiles")
						}
						if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
							t.Errorf("after the refused Unlock, KeyForKeychain gives key %x; want K2's", item.KeyID)
						}
						v.Close()
					}
					if !errors.Is(err, ErrStaleKey) {
						t.Errorf("%s with %s gives %v; want ErrStaleKey", at, u.name, err)
					}
					if n := countCalls(s.Calls(), "PutNew"); n != 0 {
						t.Errorf("%d PutNew calls, want none", n)
					}

					v, _ = openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
					if a := loadAnchors(t, o.StateRoot, tv.ID); slices.Contains(a.Superseded, k2.ID) || recordsKey(a, k1) {
						t.Errorf("then, with K2's password, anchors records superseded %x and K1's key files: %v; want K2 not superseded, and no key file of K1", a.Superseded, recordsKey(a, k1))
					}
					if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
						t.Errorf("then, with K2's password, KeyForKeychain gives key %x; want K2's", item.KeyID)
					}
				})
			}
		}
	}
}

// TestRetiredKeyForgedPairWithOldRecoveryKey checks that a key file of a key
// this device records as retired, with no key file of it recorded, that
// supersedes a current key through a listing whose key opens no key file of
// that key the device recorded, is no key replacement and makes its key
// current in no other way, also when the unlocker opens a key file bearing
// the current key's id too and so is not refused: it is recorded nowhere
// and supersedes nothing (F-213, as draft 7 amends its last sentence, after
// the main Claude session's decision on finding
// old-recovery-key-forged-pair-one-step of the fourth fix round of the
// review of slice 4's part A; F-083). The device joined with K2's password
// while K1's key file was not in keys/, so it records K1 as retired, from
// K2's history block, and no key file of K1. A holder of K1's old recovery
// key, the one K1's key files wrap (K2's key file wraps a recovery key of
// its own, F-070), writes two key files. Fb bears K2's id under a key K2x
// that it made, lists nothing, and its recovery slot wraps the old recovery
// key, which the holder can seal. Fa, of K1's id under K1's key or under a
// key K1x of the holder's own, lists K2's id with K2x, and its password
// slot's Argon2id numbers are below this build's floor, so only a recovery
// key opens it (F-076, F-083). The old recovery key opens Fb, a key file of
// a current key's id, so the refusal of
// TestRetiredKeyForgedReplacementRefused never applies, and the pass opens
// Fa with it too. Wherever the key files of K2 that the device can read
// reach no key under which Fa authenticates, Fa's listing supersedes K2 by
// F-213's first sentence: at Open, where no key the device holds opens the
// owner's key file of K2, and at Unlock with Fa under K1x. Until that
// decision Fa was then recorded as a key replacement, in one step: K1
// became current, K2 was superseded for good, the key generation mark fell
// to K1's, 0, and the owner's K2 password was refused with ErrStaleKey.
//   - At Open, and at Unlock in a session that holds K2 and read both key
//     files in a refresh, which opens neither, the old recovery key leaves K2
//     not superseded and no key file of K1 recorded, the key generation mark
//     stays K2's, 1, and KeyForKeychain gives K2's id. With Fa under K1's
//     key, at Unlock, K2's history block gives K1's key, which opens Fa, so
//     Fa's listing of K2 never counts (S4-8) and the pass supersedes K1
//     (F-167): that case passed before the decision too.
//   - Then K2's password opens the vault, K2 is not superseded, no key file
//     of K1 is recorded, and KeyForKeychain gives K2's key.
//
// What becomes of Fb, a key file planted under a current key's id, was
// question Q24 of the slice 4 plan's section 8 (finding
// planted-current-id-key-file-recorded). Since the owner's decision of
// 2026-12-13 binds a key id to its key, Fb counts nowhere: its key opens
// no key file of K2 that the device records (TestKeyFileBoundToRecordedKey
// checks the binding). This test asks
// nothing of it, and lets the old recovery key open the vault or be
// refused with ErrStaleKey.
//
// Rules: F-213, F-083.
// Break it by: record a key file of a key that anchors records as retired,
// with no key file of it recorded, that supersedes a current key as a key
// replacement whatever key its listing of that key gives, sparing the
// unlocker the refusal only when that key opens a key file of it that this
// device records, as the third fix round did.
func TestRetiredKeyForgedPairWithOldRecoveryKey(t *testing.T) {
	tv := newTestVault(t, "retired key forged pair old recovery key")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p2, weak, holders = "the second password", "a password under weak settings", "the holder's password"
	rec2 := tv.newKey(0).Key
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	// k2x bears K2's id and k1x K1's, each with a key that the holder made.
	k2x := testKey{ID: k2.ID, Gen: 0, Key: tv.newKey(0).Key}
	k1x := testKey{ID: k1.ID, Gen: 0, Key: tv.newKey(0).Key}
	// Fb's recovery slot wraps the vault's old recovery key.
	fb := tv.keyFile(k2x, 6, holders)
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	rk := Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}
	for _, c := range []struct {
		name string
		fa   []byte
	}{
		{"Fa under K1's key", tv.keyFileAt(lowFloor, 1, k1, 5, weak, below, withHistory(k2x))},
		{"Fa under a key of the holder's own", tv.keyFileAt(lowFloor, 1, k1x, 5, weak, below, withHistory(k2x))},
	} {
		for _, atOpen := range []bool{true, false} {
			at := "at Unlock"
			if atOpen {
				at = "at Open"
			}
			name := c.name + ", " + at
			t.Run(name, func(t *testing.T) {
				o, _ := testOptions(t, "retired key forged pair old recovery key "+name)
				f := newVaultFolder(t)
				putKeyFile(t, f, 1, f2)
				v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
				if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 || recordsKey(a, k1) {
					v.Close()
					t.Fatalf("after joining with K2's password, anchors records retired %x and superseded %x; want K1 retired alone, and no key file of K1", a.Retired, a.Superseded)
				}
				putKeyFile(t, f, 5, c.fa)
				putKeyFile(t, f, 6, fb)
				var err error
				if atOpen {
					v.Close()
					v, err = Open(t.Context(), f, rk, o)
				} else {
					mustRefresh(t, v)
					if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 || recordsKey(a, k1) {
						v.Close()
						t.Fatalf("after the refresh, anchors records retired %x, superseded %x and K1's key files: %v; want K1 retired alone, nothing superseded, and no key file of K1, so the case tests what it says",
							a.Retired, a.Superseded, recordsKey(a, k1))
					}
					err = v.Unlock(t.Context(), rk)
				}
				if err != nil && !errors.Is(err, ErrStaleKey) {
					t.Errorf("%s, the old recovery key gives %v; want nil, or ErrStaleKey", at, err)
				}
				if v != nil {
					a := loadAnchors(t, o.StateRoot, tv.ID)
					if item := v.KeyForKeychain(); slices.Contains(a.Superseded, k2.ID) || recordsKey(a, k1) || a.MarkKeyGen != 1 || item.KeyID != k2.ID {
						t.Errorf("%s, after the old recovery key, anchors records superseded %x, K1's key files: %v, and a key generation mark of %d, and KeyForKeychain gives key %x; want K2 not superseded, no key file of K1, K2's mark, 1, and K2's id",
							at, a.Superseded, recordsKey(a, k1), a.MarkKeyGen, item.KeyID)
					}
					v.Close()
				}

				v, err = Open(t.Context(), f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
				if err != nil {
					t.Fatalf("then, K2's password gives %v; want nil", err)
				}
				defer v.Close()
				if a := loadAnchors(t, o.StateRoot, tv.ID); slices.Contains(a.Superseded, k2.ID) || recordsKey(a, k1) {
					t.Errorf("then, with K2's password, anchors records superseded %x and K1's key files: %v; want K2 not superseded, and no key file of K1", a.Superseded, recordsKey(a, k1))
				}
				if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
					t.Errorf("then, with K2's password, KeyForKeychain gives key %x; want K2's", item.KeyID)
				}
			})
		}
	}
}

// TestRetiredKeyReplacementBecomesCurrent checks that a key this device
// records as retired, with no key file of it recorded, still becomes current
// through a key replacement: a key file of it, opened by the unlocker
// itself, that lists one of the device's current keys with that key's own
// key (F-213, as draft 7 amends its last sentence after the main Claude
// session's decision on finding retired-refusal-blocks-owner-replacement,
// of the second fix round of the review of slice 4's part A; F-167; the
// slice 4 plan's 4.3 and R1; design 7.2, "A current key is never retired").
// So a holder of the key being replaced cannot make a device refuse the
// owner's new key for good. The device holds the key K1. The owner replaces
// it with K2: K2's key file lists K1 with K1's key, and its recovery slot
// wraps a recovery key of its own (F-070). A holder of K1, who read K2's key
// id from the header of K2's key file, writes a K1 key file that lists K2's
// id with bytes that are not K2's key, in its history block, or also in a
// cutoff block's retired list, which F-168 allows only for a key that the
// history block lists. With K1's keychain key, the device records that file,
// and so K2 as retired with no key file of K2 recorded, before K2's key file
// arrives or in the same refresh; K2's key file, which it cannot read, Locks
// it. Then K2's password, K2's keychain key and K2's recovery key, each at
// Unlock and at Open, open K2's key file, which supersedes K1, a current
// key, as a key replacement does: K2 becomes current, with its key file
// recorded and its marks, K1 superseded, the Locked state ends, nothing
// stops, and KeyForKeychain gives K2's key. The record of K2's retirement
// stays, and yields to K2 being current (F-214's text, which slice 6's
// tests cite). A holder of K1 cannot list K2 with K2's key, so K1's password
// stays refused (TestOpenRefusesRetiredKey), also when it lists K2's id with
// a key of its own beside a key file bearing K2's id under that key, since
// the key a replacement lists must open a key file of K2 that the device
// recorded (TestRetiredKeyForgedReplacementRefused).
//
// Rules: F-213, F-167.
// Break it by: refuse an unlocker whose keys are each recorded as retired,
// with no key file of them recorded, whatever its key files supersede, as
// the first fix round did.
func TestRetiredKeyReplacementBecomesCurrent(t *testing.T) {
	tv := newTestVault(t, "retired key replacement")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, holders = "the first password", "the second password", "the holder's password"
	rec2 := tv.newKey(0).Key
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	// notK2 lists K2's id with bytes that are not K2's key, of a key
	// generation no higher than K1's, as F-168 asks of a retired key.
	notK2 := testKey{ID: k2.ID, Gen: 0, Key: tv.newKey(0).Key}
	listings := []struct {
		name string
		fj   []byte
	}{
		{"in a history block", tv.keyFile(k1, 2, holders, withHistory(notK2))},
		{"in a cutoff block's retired list", tv.keyFile(k1, 2, holders, withHistory(notK2), withCutoff(k1, notK2))},
	}
	keychain1 := Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}
	unlockers := []struct {
		name string
		u    Unlocker
	}{
		{"K2's password", Unlocker{Password: []byte(p2), VaultID: tv.ID}},
		{"K2's keychain key", Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}},
		{"K2's recovery key", Unlocker{RecoveryKey: recoveryKeyOf(t, &rec2, tv.ID), VaultID: tv.ID}},
	}
	for _, l := range listings {
		for _, together := range []bool{false, true} {
			order := "the junk listing first"
			if together {
				order = "both key files together"
			}
			for _, atOpen := range []bool{false, true} {
				at := "at Unlock"
				if atOpen {
					at = "at Open"
				}
				for _, u := range unlockers {
					name := fmt.Sprintf("%s, %s, %s with %s", l.name, order, at, u.name)
					t.Run(name, func(t *testing.T) {
						o, _ := testOptions(t, "retired key replacement "+name)
						f := newVaultFolder(t)
						putKeyFile(t, f, 0, f1)
						mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
						if !together {
							putKeyFile(t, f, 2, l.fj)
							mustOpen(t, f, keychain1, o).Close()
						}
						putKeyFile(t, f, 1, f2)
						if together {
							putKeyFile(t, f, 2, l.fj)
						}
						v, st := openStatus(t, f, keychain1, o)
						a := loadAnchors(t, o.StateRoot, tv.ID)
						if !sameIDs(a.Retired, [][16]byte{k2.ID}) || len(a.Superseded) != 0 || recordsKey(a, k2) || !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(f2)) {
							t.Fatalf("with K1's keychain key, anchors records retired %x, superseded %x and K2's key file: %v, and Status.Locked is %+v; want K2 retired alone, no key file of K2, and K2's key file Locking",
								a.Retired, a.Superseded, recordsKey(a, k2), st.Locked)
						}
						if atOpen {
							v.Close()
							v, _ = openStatus(t, f, u.u, o)
						} else if err := v.Unlock(t.Context(), u.u); err != nil {
							t.Fatalf("Unlock with %s gives %v; want nil", u.name, err)
						}
						a = loadAnchors(t, o.StateRoot, tv.ID)
						if !sameIDs(a.Superseded, [][16]byte{k1.ID}) || !recordsKey(a, k2) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 || !slices.Contains(a.Retired, k2.ID) {
							t.Errorf("after %s, anchors records superseded %x, K2's key file: %v, marks %d and %d, and retired %x; want K1 superseded, K2's key file and its marks, 1 and 1, and K2's retirement still recorded",
								u.name, a.Superseded, recordsKey(a, k2), a.MarkFileGen, a.MarkKeyGen, a.Retired)
						}
						if st := v.Status(); len(st.Locked) != 0 || len(st.Stops) != 0 {
							t.Errorf("after %s, Status shows Locked %+v and stops %+v; want none", u.name, st.Locked, st.Stops)
						}
						if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
							t.Errorf("after %s, KeyForKeychain gives key %x; want K2's", u.name, item.KeyID)
						}
					})
				}
			}
		}
	}
}

// TestRetiredKeyReplacementWhenOldFilesLeft checks that the key a key
// replacement's listing gives is checked against every key file of the
// replaced key that this device recorded, also once those files have left
// keys/ (F-213, as draft 7 amends its last sentence after the main Claude
// session's decision on finding retired-replacement-forged-pair-goes-back of
// the third fix round of the review of slice 4's part A; F-167): the half of
// that decision which TestRetiredKeyForgedReplacementRefused does not check.
// The device holds K1 and recorded two key files of it: K1's own, and a
// holder's that lists K2's id with bytes that are not K2's key, so it
// records K2 as retired with no key file of it. Then both key files of K1
// leave the folder and the owner's replacement arrives: K2's key file, which
// lists K1 with K1's key. K2's password, K2's keychain key and K2's recovery
// key each make K2 current: at Open, where K1's key, which K2's history
// block gives, opens this device's stored copies of K1's key files, and at
// Unlock, in a session that holds K1 and authenticated those key files
// before they left keys/. K1 is superseded, K2's key file is recorded with
// its marks, nothing stops, and KeyForKeychain gives K2's key. The test
// passed before that decision too: it guards the replacements the decision
// keeps.
//
// Rules: F-213, F-167.
// Break it by: check a listing's key only against the recorded key files
// in keys/, not against the stored copies or the key files that left keys/
// during the session.
func TestRetiredKeyReplacementWhenOldFilesLeft(t *testing.T) {
	tv := newTestVault(t, "retired key replacement old files left")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, holders = "the first password", "the second password", "the holder's password"
	rec2 := tv.newKey(0).Key
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	notK2 := testKey{ID: k2.ID, Gen: 0, Key: tv.newKey(0).Key}
	fj := tv.keyFile(k1, 2, holders, withHistory(notK2))
	keychain1 := Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}
	for _, atOpen := range []bool{false, true} {
		at := "at Unlock"
		if atOpen {
			at = "at Open"
		}
		for _, u := range []struct {
			name string
			u    Unlocker
		}{
			{"K2's password", Unlocker{Password: []byte(p2), VaultID: tv.ID}},
			{"K2's keychain key", Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}},
			{"K2's recovery key", Unlocker{RecoveryKey: recoveryKeyOf(t, &rec2, tv.ID), VaultID: tv.ID}},
		} {
			name := fmt.Sprintf("%s with %s", at, u.name)
			t.Run(name, func(t *testing.T) {
				o, _ := testOptions(t, "retired key replacement old files left "+name)
				f := newVaultFolder(t)
				gone := []string{putKeyFile(t, f, 0, f1), putKeyFile(t, f, 2, fj)}
				v, _ := openStatus(t, f, keychain1, o)
				if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k2.ID}) || len(a.Superseded) != 0 || !recordsKey(a, k1) || recordsKey(a, k2) {
					t.Fatalf("with K1's keychain key, anchors records retired %x, superseded %x, K1's key files: %v and K2's: %v; want K2 retired alone, and K1's key files alone",
						a.Retired, a.Superseded, recordsKey(a, k1), recordsKey(a, k2))
				}
				for _, n := range gone {
					if err := os.Remove(filepath.Join(f.Root(), "keys", n)); err != nil {
						t.Fatal(err)
					}
				}
				putKeyFile(t, f, 1, f2)
				if atOpen {
					v.Close()
					v, _ = openStatus(t, f, u.u, o)
				} else {
					mustRefresh(t, v)
					if err := v.Unlock(t.Context(), u.u); err != nil {
						t.Fatalf("Unlock with %s gives %v; want nil", u.name, err)
					}
				}
				a := loadAnchors(t, o.StateRoot, tv.ID)
				if !sameIDs(a.Superseded, [][16]byte{k1.ID}) || !recordsKey(a, k2) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 {
					t.Errorf("%s with %s, anchors records superseded %x, K2's key file: %v, and marks %d and %d; want K1 superseded, K2's key file and its marks, 1 and 1",
						at, u.name, a.Superseded, recordsKey(a, k2), a.MarkFileGen, a.MarkKeyGen)
				}
				if st := v.Status(); len(st.Locked) != 0 || len(st.Stops) != 0 {
					t.Errorf("%s with %s, Status shows Locked %+v and stops %+v; want none", at, u.name, st.Locked, st.Stops)
				}
				if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
					t.Errorf("%s with %s, KeyForKeychain gives key %x; want K2's", at, u.name, item.KeyID)
				}
			})
		}
	}
}

// TestRetiredKeyNotCurrentWithoutReplacement checks the other half of the
// rule of TestRetiredKeyReplacementBecomesCurrent: a key this device records
// as retired, with no key file of it recorded, becomes current only through
// a key replacement, whatever opens its key files (F-213, as draft 7 amends
// it; the first fix round's open item on F-083 and the recovery key). The
// current key K2's own key file lists K1 with bytes that are not K1's key,
// so the device records K1 as retired, and cannot read K1's key file once it
// arrives. That key file's password slot F-076 refused, its Argon2id
// numbers being below this build's floor, and the vault's recovery key opens
// its recovery slot (F-083):
//   - at Open, the recovery key opens K2's key file first, and the key-file
//     pass then opens K1's with it too, as the person's own key: K1's key
//     file is recorded nowhere, K1 is no current key and stays retired,
//     KeyForKeychain gives K2's key, and nothing stops;
//   - at Unlock, in a session that holds K2, the recovery key opens K1's key
//     file alone: it is refused with ErrStaleKey, and nothing changes;
//   - when K1's key file also lists K2 with K2's own key, which only a
//     holder of K2 can write, it supersedes K2, a current key, as a key
//     replacement does: at Open and at Unlock, K1 becomes current and K2
//     superseded.
//
// Rules: F-083, F-213.
// Break it by: record a key file of a key that anchors records as retired,
// with no key file of it recorded, as any other, replacement or not.
func TestRetiredKeyNotCurrentWithoutReplacement(t *testing.T) {
	tv := newTestVault(t, "retired key no replacement")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p2, weak = "the second password", "a password under weak settings"
	notK1 := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
	f2 := tv.keyFile(k2, 1, p2, withHistory(notK1))
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	for _, c := range []struct {
		name        string
		low         []byte
		replacement bool
	}{
		{"K1's key file lists nothing", tv.keyFileAt(lowFloor, 1, k1, 0, weak, below), false},
		{"K1's key file lists K2 with K2's key", tv.keyFileAt(lowFloor, 1, k1, 0, weak, below, withHistory(k2)), true},
	} {
		for _, atOpen := range []bool{false, true} {
			at := "at Unlock"
			if atOpen {
				at = "at Open"
			}
			t.Run(c.name+", "+at, func(t *testing.T) {
				o, _ := testOptions(t, "retired key no replacement "+c.name+" "+at)
				f := newVaultFolder(t)
				putKeyFile(t, f, 1, f2)
				v, _ := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
				if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 {
					t.Fatalf("after K2's password, anchors records retired %x and superseded %x; want K1 retired alone", a.Retired, a.Superseded)
				}
				putKeyFile(t, f, 0, c.low)
				mustRefresh(t, v)
				before := keyState(t, o.StateRoot)
				rk := Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}
				var err error
				if atOpen {
					v.Close()
					v, err = Open(t.Context(), f, rk, o)
					if err != nil {
						t.Fatalf("Open with the recovery key gives %v; want nil, K2's key file opening", err)
					}
					t.Cleanup(func() { v.Close() })
				} else {
					err = v.Unlock(t.Context(), rk)
				}
				a := loadAnchors(t, o.StateRoot, tv.ID)
				st := v.Status()
				if c.replacement {
					if err != nil || !recordsKey(a, k1) || !sameIDs(a.Superseded, [][16]byte{k2.ID}) || v.KeyForKeychain().KeyID != k1.ID {
						t.Errorf("%s, the recovery key gives %v, and anchors records K1's key file: %v and superseded %x, KeyForKeychain giving %x; want K1 current, its key file recorded, and K2 superseded",
							at, err, recordsKey(a, k1), a.Superseded, v.KeyForKeychain().KeyID)
					}
					return
				}
				if !atOpen && !errors.Is(err, ErrStaleKey) {
					t.Errorf("Unlock with the recovery key gives %v; want ErrStaleKey", err)
				}
				if !atOpen {
					if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
						t.Error("the refused Unlock changed anchors or keyfiles")
					}
				}
				if recordsKey(a, k1) || len(a.Superseded) != 0 || !sameIDs(a.Retired, [][16]byte{k1.ID}) {
					t.Errorf("%s, anchors records K1's key file: %v, superseded %x and retired %x; want no key file of K1, nothing superseded, and K1 retired", at, recordsKey(a, k1), a.Superseded, a.Retired)
				}
				if item := v.KeyForKeychain(); item.KeyID != k2.ID || len(st.Locked) != 0 || len(st.Stops) != 0 {
					t.Errorf("%s, KeyForKeychain gives key %x, Status Locked %+v and stops %+v; want K2's key and neither", at, item.KeyID, st.Locked, st.Stops)
				}
			})
		}
	}
}

// TestKeyForkLateBranchRefused checks what the binding of a key id to its
// key (the owner's decision of 2026-12-13 on question Q24 of the slice 4
// plan, which accepts this cost) does to a key fork (F-085; F-213, with its
// notes): K1 was replaced twice at once, by K2a and K2b of one key
// generation, each listing K1 with K1's key.
//   - Late branch: this device unlocks K2a, whose key file is a key
//     replacement, so K1 is superseded and K2a current. K2b's key file then
//     lists only K1, no longer a current key, so K2b, a key this device
//     records nothing of, never becomes current here: Unlock with K2b's
//     password gives ErrStaleKey, changes neither anchors nor keyfiles, and
//     KeyForKeychain stays K2a's; only K2a's key file is recorded, K1
//     superseded and neither branch retired. Open with K2b's keychain key
//     gives ErrStaleKey, and with K2b's password ErrStaleKey, or
//     format.ErrUnlock once its key file has left keys/; K2a's password and
//     keychain key open the vault, also through this device's stored copies
//     alone once K2a's key file has left keys/.
//   - Both branches in one pass: when one call opens both key files, as the
//     recovery key does on two key files whose password slots F-076 refused
//     (F-083) and which wrap it [judgement: a test arrangement; F-070 has
//     each replacement draw a recovery key of its own], each lists K1, a
//     current key, with K1's key, so both are key replacements: both are
//     current and recorded, K1 superseded, and neither is retired.
//
// Before the decision this test, TestKeyForkBranchesStayOpen, unlocked both
// branches one after the other in one session and found both current, and
// each branch's keychain key and password opening the vault.
//
// Rules: F-213, F-167, F-083.
// Break it by: let a key this device records nothing of become current
// without a key replacement (have keyPass.unrecorded report no key).
func TestKeyForkLateBranchRefused(t *testing.T) {
	tv := newTestVault(t, "key fork branches")
	k1, k2a, k2b := tv.newKey(0), tv.newKey(1), tv.newKey(1)
	const p1, pa, pb = "the first password", "device A's password", "device B's password"
	t.Run("late branch", func(t *testing.T) {
		o, _ := testOptions(t, "key fork late branch")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		na := putKeyFile(t, f, 1, tv.keyFile(k2a, 1, pa, withHistory(k1)))
		nb := putKeyFile(t, f, 1, tv.keyFile(k2b, 1, pb, withHistory(k1)))
		mustRefresh(t, v)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(pa), VaultID: tv.ID}); err != nil {
			v.Close()
			t.Fatalf("Unlock with K2a's password gives %v; want nil", err)
		}
		before := keyState(t, o.StateRoot)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(pb), VaultID: tv.ID}); !errors.Is(err, ErrStaleKey) {
			t.Errorf("Unlock with K2b's password gives %v; want ErrStaleKey", err)
		}
		if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("the refused Unlock with K2b's password changed anchors or keyfiles")
		}
		if item := v.KeyForKeychain(); item.KeyID != k2a.ID || item.Key != k2a.Key {
			t.Errorf("after the refused Unlock, KeyForKeychain gives key %x; want K2a's", item.KeyID)
		}
		v.Close()
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if !recordsKey(a, k2a) || recordsKey(a, k2b) || !sameIDs(a.Superseded, [][16]byte{k1.ID}) || slices.Contains(a.Retired, k2a.ID) || slices.Contains(a.Retired, k2b.ID) {
			t.Fatalf("anchors records K2a's key file: %v, K2b's: %v, superseded %x and retired %x; want K2a's alone, K1 superseded, and neither branch retired",
				recordsKey(a, k2a), recordsKey(a, k2b), a.Superseded, a.Retired)
		}
		for _, gone := range []bool{false, true} {
			if gone {
				for _, n := range []string{na, nb} {
					if err := os.Remove(filepath.Join(f.Root(), "keys", n)); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, u := range []struct {
				name  string
				u     Unlocker
				stale bool
			}{
				{"K2a's keychain key", Unlocker{VaultKey: &k2a.Key, KeyID: k2a.ID, VaultID: tv.ID}, false},
				{"K2a's password", Unlocker{Password: []byte(pa), VaultID: tv.ID}, false},
				{"K2b's keychain key", Unlocker{VaultKey: &k2b.Key, KeyID: k2b.ID, VaultID: tv.ID}, true},
				{"K2b's password", Unlocker{Password: []byte(pb), VaultID: tv.ID}, true},
			} {
				v, err := Open(t.Context(), f, u.u, o)
				switch {
				case u.stale && !errors.Is(err, ErrStaleKey) && !(gone && errors.Is(err, format.ErrUnlock)):
					t.Errorf("both key files gone: %v; Open with %s gives %v; want ErrStaleKey, or with its key file gone format.ErrUnlock", gone, u.name, err)
				case !u.stale && err != nil:
					t.Errorf("both key files gone: %v; Open with %s gives %v; want nil", gone, u.name, err)
				}
				if v != nil {
					v.Close()
				}
			}
		}
	})
	t.Run("both branches in one pass", func(t *testing.T) {
		o, _ := testOptions(t, "key fork one pass")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		defer v.Close()
		below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
		putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, k2a, 1, pa, below, withHistory(k1)))
		putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, k2b, 1, pb, below, withHistory(k1)))
		mustRefresh(t, v)
		if err := v.Unlock(t.Context(), Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}); err != nil {
			t.Fatalf("Unlock with the recovery key gives %v; want nil", err)
		}
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if !recordsKey(a, k2a) || !recordsKey(a, k2b) || !sameIDs(a.Superseded, [][16]byte{k1.ID}) || slices.Contains(a.Retired, k2a.ID) || slices.Contains(a.Retired, k2b.ID) {
			t.Errorf("anchors records K2a's key file: %v, K2b's: %v, superseded %x and retired %x; want both, K1 superseded, and neither retired",
				recordsKey(a, k2a), recordsKey(a, k2b), a.Superseded, a.Retired)
		}
	})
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

// TestNoKeychainItemWhileAnchorsLost checks that KeyForKeychain gives the
// zero item while this device's anchors must be rebuilt, both its copies
// damaged, or both missing while the manifest names it (S4-7; M2R-25): the
// device cannot then check the key it would give against the supersessions
// it recorded, so M4 stores no key until accepting the folder rebuilds
// anchors (M2R-5; the main Claude session's decision on finding
// damaged-anchors-old-key-keychain of the third fix round of the review of
// slice 4's part A). The device recorded K1 and its replacement K2, so its
// anchors records K1 as superseded. With anchors lost:
//   - K1's old password and K1's keychain key still open the vault, as
//     before this decision, since no key is stale while anchors loads as
//     empty: the view is report-only, with StopStateDamaged, and Locked by
//     K2's key file, which K1 cannot read; KeyForKeychain gives no key, not
//     K1's;
//   - in that session, an Unlock with K2's password ends Locked, and
//     KeyForKeychain still gives no key;
//   - K2's password opens the vault, report-only and not Locked, and
//     KeyForKeychain gives no key either.
//
// With anchors whole and both copies of refused damaged, KeyForKeychain
// still gives K2's key: the device can check it against what anchors
// records.
//
// F-213 is the closest rule: a device records each superseded key, never
// drops it and never goes back to an older key, which a lost anchors keeps
// it from checking; no rule covers local state's own files (the plan's
// decision Q15).
//
// Rules: F-213.
// Break it by: give KeyForKeychain's item whatever anchors' load gave.
func TestNoKeychainItemWhileAnchorsLost(t *testing.T) {
	for _, l := range []struct {
		name string
		lose func(t *testing.T, dir string)
	}{
		{"anchors damaged", func(t *testing.T, dir string) {
			plantFile(t, dir, "anchors", []byte("damaged"))
			plantFile(t, dir, "anchors.2", []byte("damaged too"))
		}},
		{"anchors missing while the manifest names it", func(t *testing.T, dir string) {
			for _, name := range []string{"anchors", "anchors.2"} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		for _, u := range []struct {
			name string
			u    func(r *replaced) Unlocker
			// old: an unlocker of K1, the superseded key.
			old bool
		}{
			{"K1's password", func(r *replaced) Unlocker { return Unlocker{Password: []byte(r.p1), VaultID: r.tv.ID} }, true},
			{"K1's keychain key", func(r *replaced) Unlocker {
				return Unlocker{VaultKey: &r.k1.Key, KeyID: r.k1.ID, VaultID: r.tv.ID}
			}, true},
			{"K2's password", func(r *replaced) Unlocker { return Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID} }, false},
		} {
			t.Run(l.name+", "+u.name, func(t *testing.T) {
				r := newReplaced(t, "no keychain item "+l.name+" "+u.name)
				l.lose(t, filepath.Join(r.o.StateRoot, "vaults", hex.EncodeToString(r.tv.ID[:])))
				v, st := openStatus(t, r.s, u.u(r), r.o)
				if reportOnly := v.Snapshot().ReportOnly(); !hasStop(st, StopStateDamaged) || !reportOnly || (len(st.Locked) > 0) != u.old {
					t.Errorf("Open with %s lists stops %+v and Locked %+v, report-only: %v; want StopStateDamaged, report-only, and Locked by K2's key file for K1's unlockers alone",
						u.name, st.Stops, st.Locked, reportOnly)
				}
				if item := v.KeyForKeychain(); item != (KeychainItem{}) {
					t.Errorf("Open with %s: KeyForKeychain gives key %x; want no key while anchors must be rebuilt", u.name, item.KeyID)
				}
				if !u.old {
					return
				}
				if err := v.Unlock(t.Context(), Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}); err != nil {
					t.Fatalf("Unlock with K2's password gives %v; want nil", err)
				}
				if st := v.Status(); len(st.Locked) != 0 || !hasStop(st, StopStateDamaged) {
					t.Errorf("after the Unlock with K2's password, Status lists Locked %+v and stops %+v; want no Locked state, and StopStateDamaged", st.Locked, st.Stops)
				}
				if item := v.KeyForKeychain(); item != (KeychainItem{}) {
					t.Errorf("after the Unlock with K2's password, KeyForKeychain gives key %x; want no key while anchors must be rebuilt", item.KeyID)
				}
			})
		}
	}

	t.Run("refused damaged", func(t *testing.T) {
		r := newReplaced(t, "no keychain item refused damaged")
		dir := filepath.Join(r.o.StateRoot, "vaults", hex.EncodeToString(r.tv.ID[:]))
		plantFile(t, dir, "refused", []byte("damaged"))
		plantFile(t, dir, "refused.2", []byte("damaged too"))
		v, st := openStatus(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		if item := v.KeyForKeychain(); !hasStop(st, StopStateDamaged) || item.KeyID != r.k2.ID || item.Key != r.k2.Key {
			t.Errorf("with refused damaged and anchors whole, Status lists stops %+v and KeyForKeychain gives key %x; want StopStateDamaged and K2's key", st.Stops, item.KeyID)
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
