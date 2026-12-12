// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"errors"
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
