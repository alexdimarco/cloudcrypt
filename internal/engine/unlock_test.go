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
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestUnlockWaitsForArrivingKeyFile checks Unlock while the key file a new
// password opens is still arriving (design 7.7, "Unlock", with the M2R-21
// note; the slice 4 plan's 4.7). The session holds the key K1; the owner's
// key replacement K2, whose key file lists K1, is listed at its correct name
// but not delivered: a sync client has written half of it (F-018).
//   - With that file the only one Unlock could try, the new password, a
//     wrong one and the recovery key each give an error of class
//     wire.Waiting, never format.ErrUnlock, so a correct password is never
//     called wrong while its key file arrives; nothing is recorded.
//   - 24 hours after this device first saw the file so, it counts as
//     missing, as it does for an older vault (F-223's 24 hours), and each
//     of them, opening nothing, is refused with format.ErrUnlock, as at Open
//     (the plan's 3.1 step 5) [judgement]. The recovery key is tried on the
//     files this session has not authenticated, so not on K1's.
//   - Once the file is whole, a wrong password gives format.ErrUnlock, and
//     the new password unlocks it: K2 is recorded, K1 superseded, the Locked
//     state the unreadable file caused ends, and KeyForKeychain gives K2's
//     key.
//
// Rules: F-078, F-018.
// Break it by: return format.ErrUnlock when no file opens.
func TestUnlockWaitsForArrivingKeyFile(t *testing.T) {
	tv := newTestVault(t, "unlock waits")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, wrong = "the first password", "the second password", "not a password of this vault"
	o, clock := testOptions(t, "unlock waits")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1))
	name := keyFileName(f2, 1)
	plantFile(t, f.Root(), "keys/"+name, f2[:len(f2)/2])

	unlockers := []struct {
		name string
		u    Unlocker
	}{
		{"the new password", Unlocker{Password: []byte(p2), VaultID: tv.ID}},
		{"a wrong password", Unlocker{Password: []byte(wrong), VaultID: tv.ID}},
		{"the recovery key", Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}},
	}
	before := keyState(t, o.StateRoot)
	for _, step := range []struct {
		advance time.Duration
		waiting bool
	}{{0, true}, {23 * time.Hour, true}, {time.Hour, false}} {
		clock.Advance(step.advance)
		at := clock.Now().Sub(fakeEpoch)
		for _, u := range unlockers {
			err := v.Unlock(t.Context(), u.u)
			if got := wire.ClassOf(err) == wire.Waiting; got != step.waiting {
				t.Errorf("at %v, Unlock with %s gives %v; want an error of class Waiting: %v", at, u.name, err, step.waiting)
			}
			if !step.waiting && !errors.Is(err, format.ErrUnlock) {
				t.Errorf("at %v, Unlock with %s gives %v; want format.ErrUnlock", at, u.name, err)
			}
		}
	}
	if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
		t.Error("an Unlock that opened nothing changed anchors or keyfiles")
	}

	plantFile(t, f.Root(), "keys/"+name, f2)
	mustRefresh(t, v)
	if st := v.Status(); !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(f2)) {
		t.Errorf("with K2's key file whole, Status.Locked is %+v; want K2's key file, which this session cannot read", st.Locked)
	}
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(wrong), VaultID: tv.ID}); !errors.Is(err, format.ErrUnlock) {
		t.Errorf("with K2's key file whole, Unlock with a wrong password gives %v; want format.ErrUnlock", err)
	}
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
		t.Fatalf("with K2's key file whole, Unlock with the new password gives %v", err)
	}
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if !slices.Contains(a.Superseded, k1.ID) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 {
		t.Errorf("after the Unlock, anchors records superseded %x and marks %d and %d; want K1 superseded and K2's marks, 1 and 1", a.Superseded, a.MarkFileGen, a.MarkKeyGen)
	}
	if st := v.Status(); len(st.Locked) != 0 || len(st.Stops) != 0 {
		t.Errorf("after the Unlock, Status shows Locked %+v and stops %+v; want none", st.Locked, st.Stops)
	}
	if item := v.KeyForKeychain(); item.KeyID != k2.ID || item.Key != k2.Key {
		t.Errorf("after the Unlock, KeyForKeychain gives key %x; want K2's", item.KeyID)
	}
}

// TestUnlockRefusesOlderKey checks Unlock with an old key (design 7.7,
// "Unlock", with its note of 2026-12-12; F-213 as draft 7 amends its last
// sentence; M2-D68): an unlocker that opens a key file of a key this device
// records as superseded, or as retired with no key file of the key recorded,
// gets ErrStaleKey, and nothing changes:
//   - K2 replaced K1, and the session holds K2, so it authenticated K1's key
//     file under the key K2's history gives, and Unlock does not try K1's
//     password on it among the files it has not authenticated. When none of
//     those opens, K1's password is tried on the session's authenticated
//     files of stale keys, and gets ErrStaleKey, not format.ErrUnlock
//     (finding unlock-old-password-gives-errunlock). With eight key files
//     the session cannot authenticate tried first, F-077's caps leave no try
//     for K1's key file, which is not even read, and K1's password gets
//     format.ErrUnlock, as F-077's residual says.
//   - K2's key file lists K1 with a key that is not K1's, so this device
//     recorded K1 as retired, and cannot authenticate K1's key file once it
//     arrives: K1's password and K1's keychain key open that file, and each
//     is refused (finding old-password-retired-key-becomes-current), since
//     that file is no key replacement, which would make K1 current instead
//     (TestRetiredKeyReplacementBecomesCurrent).
//
// K2 stays the key KeyForKeychain gives.
//
// Rules: F-213, F-077.
// Break it by: try the unlocker only on the key files the session has not
// authenticated.
func TestUnlockRefusesOlderKey(t *testing.T) {
	type unlocker struct {
		name string
		u    Unlocker
	}
	refused := func(t *testing.T, v *Vault, root string, k2 testKey, want error, unlockers ...unlocker) {
		t.Helper()
		before := keyState(t, root)
		for _, u := range unlockers {
			if err := v.Unlock(t.Context(), u.u); !errors.Is(err, want) {
				t.Errorf("Unlock with %s gives %v; want %v", u.name, err, want)
			}
		}
		if after := keyState(t, root); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("a refused Unlock changed anchors or keyfiles")
		}
		if item := v.KeyForKeychain(); item.KeyID != k2.ID {
			t.Errorf("after the refused Unlock, KeyForKeychain gives key %x; want K2's", item.KeyID)
		}
	}

	t.Run("K1 superseded", func(t *testing.T) {
		r := newReplaced(t, "unlock older key superseded")
		v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		defer v.Close()
		v.gate.Lock()
		f0Auth := v.keys.authenticated(sha256.Sum256(r.f0))
		v.gate.Unlock()
		if !f0Auth {
			t.Fatal("the session holding K2 did not authenticate K1's key file")
		}
		p1 := unlocker{"K1's password", Unlocker{Password: []byte(r.p1), VaultID: r.tv.ID}}
		refused(t, v, r.o.StateRoot, r.k2, ErrStaleKey, p1)

		other := r.tv.newKey(2)
		for gen := uint64(10); gen < 18; gen++ {
			putKeyFile(t, r.f, gen, r.tv.keyFile(other, gen, "another password"))
		}
		mustRefresh(t, v)
		gets := keyGets(r.s.Calls(), []string{r.n0})
		refused(t, v, r.o.StateRoot, r.k2, format.ErrUnlock, p1)
		if n := keyGets(r.s.Calls(), []string{r.n0}) - gets; n != 0 {
			t.Errorf("with eight untried key files tried first, Unlock read K1's key file %d times; want none, F-077's caps being used up", n)
		}
	})

	t.Run("K1 retired, its key file not authenticated", func(t *testing.T) {
		tv := newTestVault(t, "unlock older key retired")
		k1, k2 := tv.newKey(0), tv.newKey(1)
		const p1, p2 = "the first password", "the second password"
		o, _ := testOptions(t, "unlock older key retired")
		f := newVaultFolder(t)
		notK1 := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
		putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(notK1)))
		v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		defer v.Close()
		f1 := tv.keyFile(k1, 0, p1)
		putKeyFile(t, f, 0, f1)
		mustRefresh(t, v)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		v.gate.Lock()
		f1Auth := v.keys.authenticated(sha256.Sum256(f1))
		v.gate.Unlock()
		if !sameIDs(a.Retired, [][16]byte{k1.ID}) || len(a.Superseded) != 0 || f1Auth {
			t.Fatalf("anchors records retired %x and superseded %x, and K1's key file is authenticated: %v; want K1 retired alone, and K1's key file not authenticated", a.Retired, a.Superseded, f1Auth)
		}
		refused(t, v, o.StateRoot, k2, ErrStaleKey,
			unlocker{"K1's password", Unlocker{Password: []byte(p1), VaultID: tv.ID}},
			unlocker{"K1's keychain key", Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}})
		if a := loadAnchors(t, o.StateRoot, tv.ID); recordsKey(a, k1) {
			t.Error("anchors records K1's key file; a retired key never recorded as current stays so")
		}
	})
}

// TestUnlockWaitsOnlyForNewerKeyFile checks which key file still arriving
// keeps Unlock waiting (design 7.7, "Unlock", with its notes; the slice 4
// plan's 3.1 step 5; finding unlock-waits-for-junk-below-current-filegen of
// the review of slice 4's part A): only one listed at its correct name with
// a name's fileGen above the fileGen mark this device records, which the key
// files the session authenticated set, as at Open, since a newer key file's
// fileGen is above every one its writer recorded (F-054). Before the second
// fix round's finding unlock-waiting-unrecorded-filegen this read "above
// that of every delivered key file of the vault", which gives the same
// answers here (TestArrivingKeyFileJudgedByMarks has the cases that differ).
// The session authenticated the current key's file of fileGen 5, its mark;
// bytes that are no key file are left at a correct name:
//   - of fileGen 3 or 5: a wrong password gets format.ErrUnlock at Unlock,
//     as at Open, not an error of class wire.Waiting;
//   - of fileGen 6: Unlock waits, an error of class wire.Waiting.
//
// Rules: F-078, F-054.
// Break it by: take the newest delivered fileGen over the files Unlock
// tries alone, leaving out those the session authenticated.
func TestUnlockWaitsOnlyForNewerKeyFile(t *testing.T) {
	tv := newTestVault(t, "unlock waits newer")
	k := tv.newKey(0)
	const password, wrong = "the password", "not a password of this vault"
	for _, c := range []struct {
		fileGen uint64
		waiting bool
	}{{3, false}, {5, false}, {6, true}} {
		t.Run(fmt.Sprintf("fileGen %d", c.fileGen), func(t *testing.T) {
			o, _ := testOptions(t, fmt.Sprintf("unlock waits newer %d", c.fileGen))
			f := newVaultFolder(t)
			putKeyFile(t, f, 5, tv.keyFile(k, 5, password))
			v := mustOpen(t, f, Unlocker{Password: []byte(password), VaultID: tv.ID}, o)
			defer v.Close()
			var id wire.ObjectID
			id[0] = 0x77
			plantFile(t, f.Root(), format.KeyFilePath(c.fileGen, id), []byte("not a key file at all"))
			u := Unlocker{Password: []byte(wrong), VaultID: tv.ID}
			err := v.Unlock(t.Context(), u)
			if got := wire.ClassOf(err) == wire.Waiting; got != c.waiting || (!c.waiting && !errors.Is(err, format.ErrUnlock)) {
				t.Errorf("Unlock with a wrong password gives %v; want class Waiting: %v, else format.ErrUnlock", err, c.waiting)
			}
			_, err = Open(t.Context(), f, u, o)
			if got := wire.ClassOf(err) == wire.Waiting; got != c.waiting || (!c.waiting && !errors.Is(err, format.ErrUnlock)) {
				t.Errorf("Open with a wrong password gives %v; want class Waiting: %v, else format.ErrUnlock", err, c.waiting)
			}
		})
	}
}

// TestArrivingKeyFileJudgedByMarks checks which key file still arriving
// keeps an unlocker waiting, as the main Claude session refined the slice 4
// plan's 3.1 step 5 toward M2R-21 (finding unlock-waiting-unrecorded-filegen
// of the second fix round of the review of slice 4's part A; design 7.7,
// "Unlock", with its notes): a key file listed at its correct name but not
// delivered may be a new key file when its name's fileGen is above the
// fileGen mark this device recorded, since a new key file's fileGen is above
// every fileGen its writer recorded (F-054), and a device records fileGens
// only from key files that authenticated and are not superseded (F-081). A
// key file delivered says nothing of it, whatever its fileGen, when it is
// junk or of a superseded key. This device recorded K1, then the replacement
// K2 at fileGen 2, so its mark is 2. Delivered at fileGen 1000 is:
//   - a key file of K1 that a holder of K1 wrote, which the device
//     authenticates under K1's key from K2's key file and, K1 being
//     superseded, records nowhere;
//   - or a key file of a key the device does not hold, which Locks the vault
//     (F-082's state, cited with Commit in slice 5).
//
// The owner's next replacement K3 is listed at fileGen 3, not delivered: K3's
// password, at Unlock and at Open, gets an error of class wire.Waiting,
// never format.ErrUnlock. Once K3's key file is whole, K3's password unlocks
// it, and K3 is current.
//
// Rules: F-078, F-054, F-081.
// Break it by: compare a name's fileGen with every delivered key file of
// the vault, as before this change.
func TestArrivingKeyFileJudgedByMarks(t *testing.T) {
	tv := newTestVault(t, "arriving judged by marks")
	k1, k2, k3 := tv.newKey(0), tv.newKey(1), tv.newKey(2)
	const p1, p2, p3, holders = "the first password", "the second password", "the third password", "the holder's password"
	f3 := tv.keyFile(k3, 3, p3, withHistory(k2, k1))
	for _, c := range []struct {
		name string
		high []byte
	}{
		{"a superseded key's key file", tv.keyFile(k1, 1000, holders)},
		{"a key file of a key not held", tv.keyFile(tv.newKey(5), 1000, holders)},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "arriving judged by marks "+c.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
			putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2, withHistory(k1)))
			v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
			defer v.Close()
			putKeyFile(t, f, 1000, c.high)
			mustRefresh(t, v)
			if a := loadAnchors(t, o.StateRoot, tv.ID); a.MarkFileGen != 2 {
				t.Fatalf("after the key file of fileGen 1000, the fileGen mark is %d; want 2, K2's key file's", a.MarkFileGen)
			}
			name := keyFileName(f3, 3)
			plantFile(t, f.Root(), "keys/"+name, f3[:len(f3)/2])
			u := Unlocker{Password: []byte(p3), VaultID: tv.ID}
			if err := v.Unlock(t.Context(), u); wire.ClassOf(err) != wire.Waiting {
				t.Errorf("while K3's key file arrives, Unlock with K3's password gives %v; want an error of class Waiting", err)
			}
			if _, err := Open(t.Context(), f, u, o); wire.ClassOf(err) != wire.Waiting {
				t.Errorf("while K3's key file arrives, Open with K3's password gives %v; want an error of class Waiting", err)
			}
			plantFile(t, f.Root(), "keys/"+name, f3)
			if err := v.Unlock(t.Context(), u); err != nil {
				t.Fatalf("with K3's key file whole, Unlock with K3's password gives %v", err)
			}
			if item := v.KeyForKeychain(); item.KeyID != k3.ID {
				t.Errorf("after the Unlock, KeyForKeychain gives key %x; want K3's", item.KeyID)
			}
		})
	}
}

// TestUnlockTriesPastStaleKeyFiles checks that Open and Unlock keep trying
// their unlocker past a key file of a stale key, one this device records as
// superseded, or as retired with no key file of it recorded, and refuse with
// ErrStaleKey only when no key file of another key opens (the main Claude
// session's decision on the first fix round's open item on the recovery
// key; F-077's order; F-213, as draft 7 amends it). A recovery key can open
// key files of several keys, since a recovery slot binds no fileGen and can
// be copied into a forged key file (F-062), and so can a password a person
// kept across a key replacement. K2 replaced K1, so K1 is superseded, and a
// holder of K1 writes a K1 key file of fileGen 1000 that the vault's
// recovery key opens, or that K2's password does:
//   - Open with that recovery key, also when joining, which reads this
//     device's state of the vault only once a file opens, or with K2's
//     password, opens the vault on K2, though the K1 file comes first in
//     F-077's order, and records nothing of K1;
//   - in a session that holds K2, the owner's next replacement K3 arrives at
//     fileGen 3, beside that K1 file, before a refresh reads either: Unlock
//     with the recovery key, which opens both, unlocks K3, which supersedes
//     K2.
//
// Rules: F-077, F-213.
// Break it by: stop at the first key file that opens, whatever its key, as
// before this change.
func TestUnlockTriesPastStaleKeyFiles(t *testing.T) {
	for _, c := range []struct {
		name string
		u    func(r *replaced) Unlocker
		// holders is the password of the K1 file of fileGen 1000.
		holders func(r *replaced) string
	}{
		{"the recovery key", func(r *replaced) Unlocker { return Unlocker{RecoveryKey: r.tv.recoveryKey(), VaultID: r.tv.ID} },
			func(*replaced) string { return "the holder's password" }},
		{"the recovery key, joining", func(r *replaced) Unlocker { return Unlocker{RecoveryKey: r.tv.recoveryKey()} },
			func(*replaced) string { return "the holder's password" }},
		{"K2's password", func(r *replaced) Unlocker { return Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID} },
			func(r *replaced) string { return r.p2 }},
	} {
		t.Run("Open with "+c.name, func(t *testing.T) {
			r := newReplaced(t, "tries past stale "+c.name)
			putKeyFile(t, r.f, 1000, r.tv.keyFile(r.k1, 1000, c.holders(r)))
			before := keyState(t, r.o.StateRoot)
			v, err := Open(t.Context(), r.s, c.u(r), r.o)
			if err != nil {
				t.Fatalf("Open with %s gives %v; want nil, K2's key file opening", c.name, err)
			}
			defer v.Close()
			if item := v.KeyForKeychain(); item.KeyID != r.k2.ID {
				t.Errorf("Open with %s: KeyForKeychain gives key %x; want K2's", c.name, item.KeyID)
			}
			if after := keyState(t, r.o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
				t.Error("the Open recorded something of the K1 key file")
			}
		})
	}

	t.Run("Unlock with the recovery key", func(t *testing.T) {
		r := newReplaced(t, "tries past stale unlock")
		k3 := r.tv.newKey(2)
		v := mustOpen(t, r.s, Unlocker{VaultKey: &r.k2.Key, KeyID: r.k2.ID, VaultID: r.tv.ID}, r.o)
		defer v.Close()
		putKeyFile(t, r.f, 1000, r.tv.keyFile(r.k1, 1000, "the holder's password"))
		putKeyFile(t, r.f, 3, r.tv.keyFile(k3, 3, "the third password", withHistory(r.k2, r.k1)))
		if err := v.Unlock(t.Context(), Unlocker{RecoveryKey: r.tv.recoveryKey(), VaultID: r.tv.ID}); err != nil {
			t.Fatalf("Unlock with the recovery key gives %v; want nil, K3's key file opening", err)
		}
		a := loadAnchors(t, r.o.StateRoot, r.tv.ID)
		if !recordsKey(a, k3) || !sameIDs(a.Superseded, [][16]byte{r.k1.ID, r.k2.ID}) {
			t.Errorf("after the Unlock, anchors records K3's key file: %v, and superseded %x; want K3's, and K1 and K2 superseded", recordsKey(a, k3), a.Superseded)
		}
		if item := v.KeyForKeychain(); item.KeyID != k3.ID {
			t.Errorf("after the Unlock, KeyForKeychain gives key %x; want K3's", item.KeyID)
		}
	})
}

// TestStaleKeyFilesCountTowardPasswordCaps checks that the tries past key
// files of a stale key, as TestUnlockTriesPastStaleKeyFiles makes them, stay
// within F-077's caps on one password attempt, at most 8 files and 4 sets
// of Argon2id numbers. K2 replaced K1, so K1 is superseded, and a holder of
// K1 who knows K2's password writes key files of K1 that it opens, at
// fileGens above that of K2's key file:
//   - with seven, Open with K2's password tries them, then K2's key file,
//     the eighth, and opens the vault on K2;
//   - with eight, F-077's caps leave no try for K2's key file, which is read
//     only when keys/ is read, and Open refuses with ErrStaleKey: F-077's
//     residual, which the recovery key escapes, since F-077 caps only a
//     password's tries, each an Argon2id derivation [judgement: a recovery
//     key's tries derive no Argon2id key (F-147), and the engine caps none,
//     as format.UnlockWithRecoveryKey does not]; the recovery key opens the
//     vault on K2.
//
// Rules: F-077, F-213.
// Break it by: give the tries past a stale key's file a budget of their
// own.
func TestStaleKeyFilesCountTowardPasswordCaps(t *testing.T) {
	for _, n := range []int{7, 8} {
		t.Run(fmt.Sprintf("%d key files of K1", n), func(t *testing.T) {
			r := newReplaced(t, fmt.Sprintf("stale caps %d", n))
			for i := range n {
				gen := uint64(10 + i)
				putKeyFile(t, r.f, gen, r.tv.keyFile(r.k1, gen, r.p2))
			}
			gets := keyGets(r.s.Calls(), []string{r.n1})
			v, err := Open(t.Context(), r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
			if err == nil {
				v.Close()
			}
			read := keyGets(r.s.Calls(), []string{r.n1}) - gets
			switch {
			case n == 7 && (err != nil || read < 2):
				t.Errorf("Open with K2's password gives %v, reading K2's key file %d times; want nil, K2's key file read again and opened", err, read)
			case n == 8 && (!errors.Is(err, ErrStaleKey) || read != 1):
				t.Errorf("Open with K2's password gives %v, reading K2's key file %d times; want ErrStaleKey, K2's key file read once, when keys/ is read", err, read)
			}
			v, err = Open(t.Context(), r.s, Unlocker{RecoveryKey: r.tv.recoveryKey(), VaultID: r.tv.ID}, r.o)
			if err != nil {
				t.Fatalf("Open with the recovery key gives %v; want nil", err)
			}
			defer v.Close()
			if item := v.KeyForKeychain(); item.KeyID != r.k2.ID {
				t.Errorf("Open with the recovery key: KeyForKeychain gives key %x; want K2's", item.KeyID)
			}
		})
	}
}

// TestUnlockCutShortChangesNothing checks an Unlock that its caller's
// context cuts short (design 7.7, "Unlock"; the main Claude session's
// decision on finding close-waits-for-unlock of the third fix round of the
// review of slice 4's part B1, which the owner will confirm): it gives the
// context's error and changes nothing, and the next Unlock, not cut short,
// opens as before, so a cut leaves nothing that keeps the person out.
// TestCloseEndsListing checks the same of Close, which then wipes the key
// ring and drops the key for the keychain; here the session goes on, so the
// key for the keychain is checked too. The session holds K1; keys/ gains
// K2's key file, which replaces K1, the key file of a third key at a higher
// fileGen, and half the key file of a fourth key at its correct name, not
// delivered (F-018); the store's reads go on whatever their context
// (deafFolder), so only the engine's checks stop the Unlock.
//   - reading keys/: the context ends during the Unlock's read of the first
//     file of keys/, all three new;
//   - password try: a refresh read K2's and the third key's files before the
//     half file was planted, and the context ends during the Unlock's read
//     of the third key's file, which F-077 tries before K2's.
//
// In each, the Unlock of K2's password gives context.Canceled and reads no
// other file of keys/; the session's rows of keys/, this device's timers,
// anchors and keyfiles, Status and the key for the keychain, K1's, are as
// they were before it. The next Unlock of K2's password opens K2's key
// file: the key for the keychain is K2's, anchors records K2's fileGen, and
// timers keeps a first-seen time for the half file (F-188).
//
// Rules: F-188, F-077.
// Break it by: let what an Unlock read of keys/ become the session's
// before its tries, as Refresh's reread does; or check only the session,
// not the context, before each try and once the tries are over (each fails
// the case of a password try).
func TestUnlockCutShortChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		// try: the context ends during a password try, not during the
		// reading of keys/.
		try bool
	}{{"reading keys/", false}, {"password try", true}} {
		t.Run(c.name, func(t *testing.T) {
			lv := newListingVault(t, "unlock cut short "+c.name)
			o, clock := testOptions(t, "unlock cut short "+c.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, lv.kf0)
			s := newRecordingFolder(f)
			v := mustOpen(t, deafFolder{s}, lv.u, o)
			defer v.Close()
			root := f.Root()
			const p2 = "the password of K2"
			k2 := lv.tv.newKey(1)
			kf2 := lv.tv.keyFile(k2, 1, p2, withHistory(lv.k1))
			kf3 := lv.tv.keyFile(lv.tv.newKey(2), 2, "the password of a third key")
			kf4 := lv.tv.keyFile(lv.tv.newKey(3), 3, "the password of a fourth key")
			name3, half := keyFileName(kf3, 2), keyFileName(kf4, 3)
			plantFile(t, root, "keys/"+keyFileName(kf2, 1), kf2)
			plantFile(t, root, "keys/"+name3, kf3)
			if c.try {
				clock.Advance(time.Minute)
				mustRefresh(t, v)
			}
			plantFile(t, root, "keys/"+half, kf4[:len(kf4)/2])
			clock.Advance(time.Minute)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var held atomic.Bool
			var after atomic.Int32
			s.failCalls(func(sc storeCall) error {
				if sc.Method != "Get" || sc.Kind != store.KindKey {
					return nil
				}
				if c.try && !held.Load() && sc.Name != name3 {
					return nil
				}
				if held.CompareAndSwap(false, true) {
					cancel()
					return nil
				}
				after.Add(1)
				return nil
			})
			before, item := keyedOf(t, v, o.StateRoot, lv.tv.ID), v.KeyForKeychain()
			if item.KeyID != lv.k1.ID {
				t.Fatalf("before the Unlock, KeyForKeychain gives key %x; want K1's", item.KeyID)
			}
			if err := v.Unlock(ctx, Unlocker{Password: []byte(p2), VaultID: lv.tv.ID}); !errors.Is(err, context.Canceled) {
				t.Errorf("the Unlock its context cut short gives %v, want context.Canceled", err)
			}
			if !held.Load() {
				t.Fatal("the Unlock did not read the file whose read ends its context")
			}
			if n := after.Load(); n != 0 {
				t.Errorf("after its context ended, the Unlock read %d more files of keys/, want 0", n)
			}
			before.unchanged(t, keyedOf(t, v, o.StateRoot, lv.tv.ID))
			if got := v.KeyForKeychain(); got.KeyID != item.KeyID || got.Key != item.Key {
				t.Errorf("after the Unlock cut short, KeyForKeychain gives key %x; want K1's, as before", got.KeyID)
			}

			s.failCalls(nil)
			if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: lv.tv.ID}); err != nil {
				t.Fatalf("the next Unlock of K2's password, not cut short, gives %v", err)
			}
			if got := v.KeyForKeychain(); got.KeyID != k2.ID || got.Key != k2.Key {
				t.Errorf("after the next Unlock, KeyForKeychain gives key %x; want K2's", got.KeyID)
			}
			if a := loadAnchors(t, o.StateRoot, lv.tv.ID); a.MarkFileGen != 1 {
				t.Errorf("after the next Unlock, anchors records the fileGen mark %d; want K2's, 1", a.MarkFileGen)
			}
			if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "keys/"+half); !ok {
				t.Error("after the next Unlock, timers keeps no first-seen time for the half file")
			}
		})
	}
}
