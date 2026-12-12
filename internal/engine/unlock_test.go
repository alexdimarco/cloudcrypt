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
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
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
//     is refused (finding old-password-retired-key-becomes-current).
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
// a name's fileGen above that of every delivered key file of the vault, the
// ones the session authenticated included, as at Open, since a newer key
// file's fileGen is above every one its writer recorded (F-054). The session
// authenticated the current key's file of fileGen 5; bytes that are no key
// file are left at a correct name:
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
