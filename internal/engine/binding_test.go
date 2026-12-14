// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the binding of a key id to its key, the owner's decision of
// 2026-12-13 on question Q24 of the slice 4 plan, with the changes its two
// adversarial checks found (the main Claude session's decisions of
// 2026-12-14), of change 2 of the notes beside Q24 for a key-file pass that
// ends before it decides, and of Close stopping an Unlock's or a refresh's
// key-file pass (the third choice beside the plan's 4.7).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// bindWorld is the vault of a test of the binding: K1, replaced by K2,
// whose key file lists K1 with K1's key and retires it (F-069), and K3,
// which replaces K2 on another device: its key file lists K2 and K1 with
// their keys, copies K2's cutoff block and adds its own (F-168), and wraps a
// recovery key of its own, as K2's does (F-070).
type bindWorld struct {
	tv         *testVault
	k1, k2, k3 testKey
	rec2, rec3 seal.Key
	f1, f2, f3 []byte
	p1, p2, p3 string
}

func newBindWorld(t *testing.T, name string) *bindWorld {
	t.Helper()
	w := &bindWorld{tv: newTestVault(t, name), p1: "the first password", p2: "the second password", p3: "the third password"}
	w.k1, w.k2, w.k3 = w.tv.newKey(0), w.tv.newKey(1), w.tv.newKey(2)
	w.rec2, w.rec3 = w.tv.newKey(0).Key, w.tv.newKey(0).Key
	w.f1 = w.tv.keyFile(w.k1, 0, w.p1)
	w.f2 = w.tv.keyFile(w.k2, 1, w.p2, withHistory(w.k1), withCutoff(w.k2, w.k1), withRecovery(&w.rec2))
	w.f3 = w.tv.keyFile(w.k3, 2, w.p3, withHistory(w.k2, w.k1), withCutoff(w.k2, w.k1), withCutoff(w.k3, w.k2), withRecovery(&w.rec3))
	return w
}

// stateDirOf returns the folder of this device's state of vault under root.
func stateDirOf(root string, vault [16]byte) string {
	return filepath.Join(root, "vaults", hex.EncodeToString(vault[:]))
}

// spoilKeyFiles makes both copies of keyfiles in this device's state of
// vault under root damaged, or, with newer, of a newer schema, so that S4-7
// holds at the next Open (design 6.1).
func spoilKeyFiles(tb testing.TB, root string, vault [16]byte, newer bool) {
	tb.Helper()
	dir := stateDirOf(root, vault)
	if !newer {
		plantFile(tb, dir, "keyfiles", []byte("damaged"))
		plantFile(tb, dir, "keyfiles.2", []byte("damaged too"))
		return
	}
	for _, name := range []string{"keyfiles", "keyfiles.2"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			plantFile(tb, dir, name, newerSchema(readFile(tb, dir, name)))
		}
	}
}

// removeKeyFiles removes the files names from keys/ of the vault folder
// under root.
func removeKeyFiles(tb testing.TB, root string, names ...string) {
	tb.Helper()
	for _, n := range names {
		if err := os.Remove(filepath.Join(root, "keys", n)); err != nil {
			tb.Fatal(err)
		}
	}
}

// closeIfOpen closes v unless it is nil, as when the Open that set it
// failed.
func closeIfOpen(v *Vault) {
	if v != nil {
		v.Close()
	}
}

// ownKey reports whether item is the keychain item of key k of the vault
// vault.
func ownKey(item KeychainItem, vault [16]byte, k testKey) bool {
	return item.VaultID == vault && item.KeyID == k.ID && item.Key == k.Key
}

// TestKeyFileBoundToRecordedKey checks the binding of a key id to its key
// (the owner's decision on question Q24 of the slice 4 plan; F-213 with its
// notes): once this device records key files of a key, a key file bearing
// that key's id authenticates only under the key that opens a key file of it
// that the device records, its stored copies included. This device records
// K2, which replaced K1. A writer who knows K1's old password, or holds K1's
// old recovery key, plants a key file bearing K2's id under a key H of its
// own, with a fileGen of 9 and that password, or a recovery slot wrapping
// that recovery key, and a segment sealed with H under K2's id:
//   - the old password and the old recovery key, at Open and at Unlock, open
//     only K1's key file, which is superseded, and get ErrStaleKey; nothing
//     of the planted file is recorded, the marks stay K2's, KeyForKeychain
//     gives K2's own key, and the owner's next Open shows the vault's own
//     segment and not the planted one, and lists the planted file in
//     Status.Locked, as one this device cannot read;
//   - with no password typed: where this device records K1 as retired, with
//     no key file of it, a holder of K1 adds a K1 key file that lists K2's
//     id with H beside the planted file, of minWriter 2; neither a refresh
//     of the session nor a new Open with K2's keychain key records the
//     planted file, and no stop for a newer writer follows.
//
// Rules: F-213, F-167, F-081.
// Break it by: authenticate a key file of a key current before the pass
// under any key the ring holds for its id (drop the check of
// keyPass.boundKey in keyPass.tryFile and that of keyBinding.opens in
// opener.unlockPresent).
func TestKeyFileBoundToRecordedKey(t *testing.T) {
	tv := newTestVault(t, "key file bound")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	rec2 := tv.newKey(0).Key
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	h := testKey{ID: k2.ID, Gen: k2.Gen, Key: tv.newKey(0).Key}
	own := tv.segmentOf(k2, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	planted := tv.segmentOf(h, 9, 1, [32]byte{}, folderPut(9, 1, 1))
	p2u := Unlocker{Password: []byte(p2), VaultID: tv.ID}
	for _, u := range []struct {
		name string
		fb   []byte
		u    Unlocker
	}{
		{"the old password", tv.keyFile(h, 9, p1), Unlocker{Password: []byte(p1), VaultID: tv.ID}},
		{"the old recovery key", tv.keyFile(h, 9, "the planter's password"), Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}},
	} {
		for _, atOpen := range []bool{true, false} {
			at := "at Unlock"
			if atOpen {
				at = "at Open"
			}
			t.Run(u.name+", "+at, func(t *testing.T) {
				o, _ := testOptions(t, "key file bound "+u.name+at)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, f1)
				putKeyFile(t, f, 1, f2)
				plantFile(t, f.Root(), "log/"+segName(own), own)
				v := mustOpen(t, f, p2u, o)
				putKeyFile(t, f, 9, u.fb)
				plantFile(t, f.Root(), "log/"+segName(planted), planted)
				var err error
				if atOpen {
					v.Close()
					before := keyState(t, o.StateRoot)
					v, err = Open(t.Context(), f, u.u, o)
					if v != nil {
						v.Close()
					}
					if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
						t.Error("the refused Open changed anchors or keyfiles")
					}
				} else {
					mustRefresh(t, v)
					before := keyState(t, o.StateRoot)
					err = v.Unlock(t.Context(), u.u)
					if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
						t.Error("the refused Unlock changed anchors or keyfiles")
					}
					if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
						t.Errorf("after the refused Unlock, KeyForKeychain gives key %x, K2's own key %v; want K2's own key", item.KeyID, item.Key == k2.Key)
					}
					v.Close()
				}
				if !errors.Is(err, ErrStaleKey) {
					t.Errorf("%s with %s gives %v; want ErrStaleKey, since it opens only K1's superseded key file", at, u.name, err)
				}
				a := loadAnchors(t, o.StateRoot, tv.ID)
				plantedRecorded := slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sha256.Sum256(u.fb) })
				if plantedRecorded || a.MarkFileGen != 1 || a.MarkKeyGen != 1 {
					t.Errorf("anchors records the planted key file: %v, marks %d and %d; want it not recorded, and K2's marks, 1 and 1", plantedRecorded, a.MarkFileGen, a.MarkKeyGen)
				}
				v, st := openStatus(t, f, p2u, o)
				defer v.Close()
				_, ownShown := v.Snapshot().Node(format.NodeID{1, 1})
				_, plantedShown := v.Snapshot().Node(format.NodeID{9, 1})
				if !ownShown || plantedShown {
					t.Errorf("the owner's next Open shows the vault's own segment: %v, the planted one: %v; want only the vault's own", ownShown, plantedShown)
				}
				if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
					t.Errorf("the owner's next Open: KeyForKeychain gives key %x, K2's own key %v; want K2's own key", item.KeyID, item.Key == k2.Key)
				}
				if !slices.ContainsFunc(st.Locked, func(l LockedFact) bool { return l.KeyFile == wire.ObjectIDOf(u.fb) }) {
					t.Errorf("Status.Locked is %+v; want the planted key file among the key files this device cannot read", st.Locked)
				}
			})
		}
	}

	// With no password typed.
	z := tv.newKey(0)
	fa := tv.keyFile(k1, 5, "the holder's password", withHistory(h))
	fb := tv.keyFileAt(testFloor, 2, h, 9, "the holder's other password", withHistory(z), withCutoff(h, z))
	for _, viaOpen := range []bool{false, true} {
		how := "a refresh of the session"
		if viaOpen {
			how = "a new Open with K2's keychain key"
		}
		t.Run("no password typed, "+how, func(t *testing.T) {
			o, _ := testOptions(t, "key file bound refresh "+how)
			f := newVaultFolder(t)
			putKeyFile(t, f, 1, f2)
			v := mustOpen(t, f, p2u, o)
			defer func() { closeIfOpen(v) }()
			putKeyFile(t, f, 5, fa)
			putKeyFile(t, f, 9, fb)
			if viaOpen {
				v.Close()
				v = mustOpen(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
			} else {
				mustRefresh(t, v)
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			n := 0
			for _, e := range a.Entries {
				if e.KeyID == k2.ID {
					n++
				}
			}
			st := v.Status()
			if n != 1 || a.MarkFileGen != 1 || st.NeedsNewer.MinWriter != 0 || hasStop(st, StopNeedsNewerWriter) {
				t.Errorf("after %s, anchors records %d key files of K2's id and marks %d and %d, NeedsNewer %+v; want K2's own key file alone, mark 1, and no stop for a newer writer",
					how, n, a.MarkFileGen, a.MarkKeyGen, st.NeedsNewer)
			}
			if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
				t.Errorf("after %s, KeyForKeychain gives key %x, K2's own key %v; want K2's own key", how, item.KeyID, item.Key == k2.Key)
			}
		})
	}
}

// TestUnrecordedKeyCurrentOnlyByReplacement checks the other half of the
// binding of a key id to its key (the owner's decision on question Q24 of
// the slice 4 plan; F-213 with its notes): a key this device records no key
// file of, while it records a current key, becomes current only through a
// key replacement whose listing of a current key gives the key that opens a
// key file of that key the device records. This device records K2, which
// replaced K1:
//   - a key file of a fresh key Y, planted by a writer of the folder under a
//     key of its own with K1's old password at a fileGen of 9, listing
//     nothing: K1's old password gets ErrStaleKey at Open and at Unlock,
//     nothing of Y is recorded, and KeyForKeychain gives K2's key;
//   - a key file of a fresh key X with that password, listing K2's id with
//     a key H of the writer's own, beside a key file bearing K2's id under H:
//     the same, and K2 is not superseded, so K2's password still opens;
//   - the owner's replacement K3, whose key file lists K2 and K1 with their
//     own keys (F-070): K3's password, recovery key and keychain key each
//     make K3 current at Open, and K3's password at Unlock, K2 superseded
//     and KeyForKeychain giving K3's key.
//
// The last case passes on the code before the binding too: it guards the
// flow the binding keeps.
//
// Rules: F-213, F-167, F-070.
// Break it by: record a key file of a key this device records nothing of as
// that of any other key, replacement or not (have keyPass.unrecorded report
// no key).
func TestUnrecordedKeyCurrentOnlyByReplacement(t *testing.T) {
	tv := newTestVault(t, "unrecorded key")
	k1, k2, k3, ky, kx := tv.newKey(0), tv.newKey(1), tv.newKey(2), tv.newKey(1), tv.newKey(2)
	const p1, p2, p3 = "the first password", "the second password", "the third password"
	rec2, rec3 := tv.newKey(0).Key, tv.newKey(0).Key
	f1 := tv.keyFile(k1, 0, p1)
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2))
	h := testKey{ID: k2.ID, Gen: 0, Key: tv.newKey(0).Key}
	p1u, p2u := Unlocker{Password: []byte(p1), VaultID: tv.ID}, Unlocker{Password: []byte(p2), VaultID: tv.ID}
	for _, c := range []struct {
		name  string
		files map[uint64][]byte
	}{
		{"a fresh key's key file", map[uint64][]byte{9: tv.keyFile(ky, 9, p1)}},
		{"a fresh key's key file listing K2 with another key", map[uint64][]byte{5: tv.keyFile(kx, 5, p1, withHistory(h)), 4: tv.keyFile(h, 4, "the writer's other password")}},
	} {
		for _, atOpen := range []bool{true, false} {
			at := "at Unlock"
			if atOpen {
				at = "at Open"
			}
			t.Run(c.name+", "+at, func(t *testing.T) {
				o, _ := testOptions(t, "unrecorded key "+c.name+at)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, f1)
				putKeyFile(t, f, 1, f2)
				v := mustOpen(t, f, p2u, o)
				for _, g := range slices.Sorted(maps.Keys(c.files)) {
					putKeyFile(t, f, g, c.files[g])
				}
				var err error
				if atOpen {
					v.Close()
					v, err = Open(t.Context(), f, p1u, o)
					if v != nil {
						v.Close()
					}
				} else {
					mustRefresh(t, v)
					err = v.Unlock(t.Context(), p1u)
					if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
						t.Errorf("after the Unlock, KeyForKeychain gives key %x; want K2's", item.KeyID)
					}
					v.Close()
				}
				if !errors.Is(err, ErrStaleKey) {
					t.Errorf("%s, K1's old password gives %v; want ErrStaleKey", at, err)
				}
				a := loadAnchors(t, o.StateRoot, tv.ID)
				if recordsKey(a, ky) || recordsKey(a, kx) || slices.Contains(a.Superseded, k2.ID) || len(a.Entries) != 1 || a.MarkFileGen != 1 {
					t.Errorf("anchors records Y: %v, X: %v, K2 superseded: %v, %d entries and fileGen mark %d; want neither key, K2 current, its key file alone recorded and mark 1",
						recordsKey(a, ky), recordsKey(a, kx), slices.Contains(a.Superseded, k2.ID), len(a.Entries), a.MarkFileGen)
				}
				v, err = Open(t.Context(), f, p2u, o)
				if err != nil {
					t.Fatalf("then Open with K2's password gives %v; want nil", err)
				}
				v.Close()
			})
		}
	}
	f3 := tv.keyFile(k3, 2, p3, withHistory(k2, k1), withRecovery(&rec3))
	for _, u := range []struct {
		name string
		u    Unlocker
		open bool
	}{
		{"K3's password at Open", Unlocker{Password: []byte(p3), VaultID: tv.ID}, true},
		{"K3's recovery key at Open", Unlocker{RecoveryKey: recoveryKeyOf(t, &rec3, tv.ID), VaultID: tv.ID}, true},
		{"K3's keychain key at Open", Unlocker{VaultKey: &k3.Key, KeyID: k3.ID, VaultID: tv.ID}, true},
		{"K3's password at Unlock", Unlocker{Password: []byte(p3), VaultID: tv.ID}, false},
	} {
		t.Run("the owner's replacement, "+u.name, func(t *testing.T) {
			o, _ := testOptions(t, "unrecorded key replacement "+u.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, f1)
			putKeyFile(t, f, 1, f2)
			v := mustOpen(t, f, p2u, o)
			defer func() { closeIfOpen(v) }()
			putKeyFile(t, f, 2, f3)
			if u.open {
				v.Close()
				v = mustOpen(t, f, u.u, o)
			} else {
				mustRefresh(t, v)
				if err := v.Unlock(t.Context(), u.u); err != nil {
					t.Fatalf("Unlock with K3's password gives %v; want nil", err)
				}
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if !recordsKey(a, k3) || !slices.Contains(a.Superseded, k2.ID) || a.MarkFileGen != 2 {
				t.Errorf("anchors records K3's key file: %v, K2 superseded: %v, fileGen mark %d; want K3 current, K2 superseded and mark 2", recordsKey(a, k3), slices.Contains(a.Superseded, k2.ID), a.MarkFileGen)
			}
			if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k3) {
				t.Errorf("KeyForKeychain gives key %x; want K3's", item.KeyID)
			}
		})
	}
}

// TestUnlockCutInItsPass checks an Unlock that ends during its key-file
// pass (the owner's decisions of 2026-12-13 on change 2 of the notes beside
// question Q24 of the slice 4 plan, and on Close during an Unlock's key-file
// pass, the third choice beside the plan's 4.7). This device records K2,
// whose key file lists K1's id with bytes that are not K1's key, so K1 is
// retired with no key file of it recorded, a stale key. K1's key file
// (fileGen 5) is in keys/ with two forged copies of it, whose fileGens are
// patched to 1 and 2, so they parse, carry K1's id and never authenticate,
// and which the pass of an unlocker of K1 reads after the tries. Each of
// K1's password, K1's recovery key, which K1's key file wraps, and K1's
// saved key opens K1's key file; run to its end, the pass refuses it with
// ErrStaleKey, and the next refresh leaves K1's key file Locking the vault
// (its fileGen 5 above the mark):
//   - cut by its caller's context at the pass's first read of a forged copy,
//     before the pass decides whether to refuse the unlocker, whose every key
//     is stale, the Unlock gives context.Canceled and takes back what the
//     pass gave the unlocker: the next refresh leaves Status as the full run
//     does, K1's key file Locking the vault, and the same unlocker later
//     gets ErrStaleKey;
//   - Close, begun while the pass reads the first forged copy, stops the
//     pass before its next read: the Unlock gives context.Canceled, the pass
//     reads no other forged copy, anchors and keyfiles are as they were, and
//     the next Open with K2's password opens.
//
// Rules: F-213, F-079.
// Break it by: in keyPass.run, keep what the pass gave the unlocker when it
// ends with an error before plan has decided (skip keyPass.giveBack), which
// fails the cases of the caller's context; or drop the check of
// keyPass.stopped before a load in keyPass.tryFile, which fails those of
// Close.
func TestUnlockCutInItsPass(t *testing.T) {
	type fixture struct {
		v      *Vault
		s      *recordingFolder
		o      Options
		forged map[string]bool
		locked []LockedFact
	}
	tv := newTestVault(t, "unlock cut in its pass")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	notK1 := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
	rec2 := tv.newKey(0).Key
	f2 := tv.keyFile(k2, 1, p2, withHistory(notK1), withRecovery(&rec2))
	f1 := tv.keyFile(k1, 5, p1)
	setup := func(t *testing.T, name string) *fixture {
		x := &fixture{forged: map[string]bool{}}
		x.o, _ = testOptions(t, "unlock cut in its pass "+name)
		f := newVaultFolder(t)
		putKeyFile(t, f, 1, f2)
		x.s = newRecordingFolder(f)
		x.v = mustOpen(t, x.s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, x.o)
		t.Cleanup(func() { x.v.Close() })
		putKeyFile(t, f, 5, f1)
		for g := uint64(1); g <= 2; g++ {
			x.forged[putKeyFile(t, f, g, patchU64(f1, fileGenAt, g))] = true
		}
		mustRefresh(t, x.v)
		x.locked = x.v.Status().Locked
		if len(x.locked) == 0 {
			t.Fatal("K1's key file does not Lock the vault before the Unlock")
		}
		return x
	}
	for _, u := range []struct {
		name string
		u    Unlocker
		// nth is the Get of a forged copy that is the pass's first: an
		// unlocker that tries past a stale key's key file reads each forged
		// copy once in its tries, a saved key reads none.
		nth int
	}{
		{"K1's password", Unlocker{Password: []byte(p1), VaultID: tv.ID}, 2},
		{"K1's recovery key", Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, 2},
		{"K1's saved key", Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}, 1},
	} {
		t.Run(u.name+", run to its end", func(t *testing.T) {
			x := setup(t, u.name+" control")
			if err := x.v.Unlock(t.Context(), u.u); !errors.Is(err, ErrStaleKey) {
				t.Fatalf("Unlock gives %v; want ErrStaleKey", err)
			}
			mustRefresh(t, x.v)
			if got := x.v.Status().Locked; !slices.Equal(got, x.locked) {
				t.Errorf("after the refused Unlock and a refresh, Status.Locked is %+v; want %+v", got, x.locked)
			}
		})
		t.Run(u.name+", cut by its caller's context", func(t *testing.T) {
			x := setup(t, u.name+" cut")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gets := map[string]int{}
			x.s.failCalls(func(sc storeCall) error {
				if sc.Method == "Get" && sc.Kind == store.KindKey && x.forged[sc.Name] {
					gets[sc.Name]++
					if gets[sc.Name] == u.nth {
						cancel()
					}
				}
				return nil
			})
			err := x.v.Unlock(ctx, u.u)
			x.s.failCalls(nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the Unlock cut in its pass gives %v; want context.Canceled", err)
			}
			mustRefresh(t, x.v)
			if got := x.v.Status().Locked; !slices.Equal(got, x.locked) {
				t.Errorf("after the Unlock cut in its pass and a refresh, Status.Locked is %+v; want %+v, as after the full run", got, x.locked)
			}
			if err := x.v.Unlock(t.Context(), u.u); !errors.Is(err, ErrStaleKey) {
				t.Errorf("the same unlocker, run to its end after the cut, gives %v; want ErrStaleKey", err)
			}
		})
		t.Run(u.name+", stopped by Close", func(t *testing.T) {
			x := setup(t, u.name+" close")
			before := keyState(t, x.o.StateRoot)
			started, release := make(chan struct{}), make(chan struct{})
			var after atomic.Int32
			var held atomic.Bool
			gets := map[string]int{}
			x.s.failCalls(func(sc storeCall) error {
				if sc.Method != "Get" || sc.Kind != store.KindKey || !x.forged[sc.Name] {
					return nil
				}
				gets[sc.Name]++
				switch {
				case gets[sc.Name] == u.nth && held.CompareAndSwap(false, true):
					close(started)
					<-release
				case held.Load():
					after.Add(1)
				}
				return nil
			})
			done := make(chan error, 1)
			go func() { done <- x.v.Unlock(t.Context(), u.u) }()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("the Unlock returned %v before its pass read a forged copy", err)
			}
			closed := make(chan error, 1)
			go func() { closed <- x.v.Close() }()
			<-x.v.life.Done()
			close(release)
			err := <-done
			<-closed
			if !errors.Is(err, context.Canceled) {
				t.Errorf("the Unlock that Close stopped in its pass gives %v; want context.Canceled", err)
			}
			if n := after.Load(); n != 0 {
				t.Errorf("after Close began, the pass read %d more forged copies; want 0", n)
			}
			if got := keyState(t, x.o.StateRoot); !maps.EqualFunc(got, before, bytes.Equal) {
				t.Error("the Unlock that Close stopped changed anchors or keyfiles")
			}
			v, err := Open(t.Context(), x.s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, x.o)
			if err != nil {
				t.Fatalf("Open with K2's password after Close gives %v", err)
			}
			v.Close()
		})
	}
}

// TestCloseStopsRefreshKeyPass checks that Close stops a refresh's key-file
// pass between two reads of key files (the owner's decision of 2026-12-13 on
// Close during an Unlock's key-file pass, the third choice beside the slice
// 4 plan's 4.7, whose check stops a refresh's pass too). The session holds
// K1; three forged copies of K1's key file, their fileGens patched so they
// parse, carry K1's id and never authenticate, arrive, and the refresh's
// pass reads each to try K1's key on it. The context the refresh runs on
// does not end with the session (Options.lateLiving), so only the pass's
// own check of the session stops it: Close, begun while the pass reads the
// first copy, ends the pass before its next read; the refresh gives
// context.Canceled, reads no other copy, and records none of them, since a
// key file that never authenticated gives anchors nothing (F-081).
//
// Rules: F-081, F-073.
// Break it by: drop the check of keyPass.stopped before a load in
// keyPass.tryFile.
func TestCloseStopsRefreshKeyPass(t *testing.T) {
	lv := newListingVault(t, "close stops refresh key pass")
	o, clock := testOptions(t, "close stops refresh key pass")
	o.lateLiving = true
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	forged := map[string]bool{}
	var forgedSums [][sha256.Size]byte
	for g := uint64(1); g <= 3; g++ {
		b := patchU64(lv.kf0, fileGenAt, g)
		forged[putKeyFile(t, f, g, b)] = true
		forgedSums = append(forgedSums, sha256.Sum256(b))
	}
	clock.Advance(time.Minute)
	started, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	var after atomic.Int32
	gets := map[string]int{}
	s.failCalls(func(sc storeCall) error {
		if sc.Method != "Get" || sc.Kind != store.KindKey || !forged[sc.Name] {
			return nil
		}
		gets[sc.Name]++
		switch {
		case gets[sc.Name] == 2 && held.CompareAndSwap(false, true):
			close(started)
			<-release
		case held.Load():
			after.Add(1)
		}
		return nil
	})
	done := make(chan error, 1)
	go func() { _, err := v.Refresh(t.Context()); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("the refresh returned %v before its pass read a forged copy", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- v.Close() }()
	<-v.life.Done()
	close(release)
	err := <-done
	<-closed
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the refresh that Close stopped in its pass gives %v; want context.Canceled", err)
	}
	if n := after.Load(); n != 0 {
		t.Errorf("after Close began, the refresh's pass read %d more forged copies; want 0", n)
	}
	a := loadAnchors(t, o.StateRoot, lv.tv.ID)
	for _, sum := range forgedSums {
		if slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sum }) {
			t.Errorf("anchors records a forged copy of K1's key file (%x); want none", sum[:4])
		}
	}
}

// TestUnlockPassUsesBytesItOpened checks that the key-file pass of an
// Unlock authenticates the key file the unlocker opened from the bytes its
// try read (the main Claude session's decision of 2026-12-14 on finding
// store-error-in-unlock-pass-misreports, the first option, which the binding
// of a key id to its key, the owner's decision on question Q24 of the slice
// 4 plan, needs: a key this device records nothing of becomes current only
// through a key replacement the pass verifies, so a store error at a second
// read of the replacement would otherwise refuse the owner's correct new
// password). This device records K1. K2's key file, which replaces K1,
// arrives, and every read of it after the one the Unlock's try makes fails
// with a passing store error: Unlock with K2's password gives nil, reads
// K2's key file once, records it at once, and KeyForKeychain gives K2's
// key.
//
// Rules: F-213, F-073.
// Break it by: have keyPass.load read a file of keys/ again rather than
// take the bytes in keyPass.pinned.
func TestUnlockPassUsesBytesItOpened(t *testing.T) {
	tv := newTestVault(t, "unlock pass pinned bytes")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, _ := testOptions(t, "unlock pass pinned bytes")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	s := newRecordingFolder(f)
	v := mustOpen(t, s, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	n2 := putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
	mustRefresh(t, v)
	gets := 0
	s.failCalls(func(sc storeCall) error {
		if sc.Method == "Get" && sc.Kind == store.KindKey && sc.Name == n2 {
			gets++
			if gets > 1 {
				return errors.New("a passing store error")
			}
		}
		return nil
	})
	err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID})
	s.failCalls(nil)
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if err != nil || gets != 1 || !recordsKey(a, k2) || !ownKey(v.KeyForKeychain(), tv.ID, k2) {
		t.Errorf("Unlock gives %v, reads K2's key file %d times, K2 recorded %v, KeyForKeychain K2's %v; want nil, one read, K2 recorded and its key at once",
			err, gets, recordsKey(a, k2), ownKey(v.KeyForKeychain(), tv.ID, k2))
	}
}

// TestFirstOpenBindsUnlockedKey checks a first Open, of a device that
// records nothing of the vault, against a forged pair (the first change of
// the forgery check of the design of the binding of a key id to its key,
// the owner's decision on question Q24 of the slice 4 plan, finding
// first-open-forged-pair-keychain-gives-planter-key): there the device
// trusts the key its unlocker opened (S4-8), and a key file of that key's
// id counts only under the key the unlocker gave. Before the device joins,
// a holder of the old key K1, which K2 replaced, plants a key file of K1,
// under K1's own key, that lists K2's id with a key H of its own, a key file
// bearing K2's id under H, of fileGen 50 and minWriter 2, that lists K1 with
// K1's key, and a segment under K2's id sealed with H, beside the vault's own
// segment under K2. A first Open with the owner's K2 password records K2's
// own key file alone, not the planted one: the marks are K2's, 1 and 1, K1
// is superseded, no stop for a newer writer follows, the view shows the
// vault's own segment and not the planted one, the planted key file Locks
// the vault as one the device cannot read, and KeyForKeychain gives K2's own
// key. A new Open with that keychain key shows the same, and the owner's
// password change of K2, made on another device, then opens at Unlock.
//
// Rules: F-213, F-081, F-167.
// Break it by: let a key file of the key a first Open's unlocker opened
// authenticate under any key the ring holds for its id (have keyPass.first
// report no key).
func TestFirstOpenBindsUnlockedKey(t *testing.T) {
	tv := newTestVault(t, "first open binds")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, pnew = "the first password", "the second password", "the second key's new password"
	rec2 := tv.newKey(0).Key
	h := testKey{ID: k2.ID, Gen: k2.Gen, Key: tv.newKey(0).Key}
	own := tv.segmentOf(k2, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	planted := tv.segmentOf(h, 9, 1, [32]byte{}, folderPut(9, 1, 1))
	o, _ := testOptions(t, "first open binds")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2)))
	plantFile(t, f.Root(), "log/"+segName(own), own)
	putKeyFile(t, f, 3, tv.keyFile(k1, 3, "the holder's password", withHistory(h)))
	fh := tv.keyFileAt(testFloor, 2, h, 50, "the holder's other password", withHistory(k1))
	putKeyFile(t, f, 50, fh)
	plantFile(t, f.Root(), "log/"+segName(planted), planted)

	check := func(when string, v *Vault) {
		t.Helper()
		a := loadAnchors(t, o.StateRoot, tv.ID)
		hRecorded := slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sha256.Sum256(fh) })
		if hRecorded || !recordsKey(a, k2) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 || !sameIDs(a.Superseded, [][16]byte{k1.ID}) {
			t.Errorf("%s: anchors records the planted key file: %v, K2's: %v, marks %d and %d, superseded %x; want K2's alone, marks 1 and 1, and K1 superseded",
				when, hRecorded, recordsKey(a, k2), a.MarkFileGen, a.MarkKeyGen, a.Superseded)
		}
		st := v.Status()
		_, ownShown := v.Snapshot().Node(format.NodeID{1, 1})
		_, plantedShown := v.Snapshot().Node(format.NodeID{9, 1})
		if !ownShown || plantedShown {
			t.Errorf("%s: the view shows the vault's own segment: %v, the planted one: %v; want only the vault's own", when, ownShown, plantedShown)
		}
		if hasStop(st, StopNeedsNewerWriter) || !slices.ContainsFunc(st.Locked, func(l LockedFact) bool { return l.KeyFile == wire.ObjectIDOf(fh) }) {
			t.Errorf("%s: Status lists stops %+v and Locked %+v; want no stop for a newer writer, and the planted key file Locking the vault", when, st.Stops, st.Locked)
		}
		if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
			t.Errorf("%s: KeyForKeychain gives key %x, K2's own key %v, H %v; want K2's own key", when, item.KeyID, item.Key == k2.Key, item.Key == h.Key)
		}
	}
	v := mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	check("the first Open with K2's password", v)
	item := v.KeyForKeychain()
	v.Close()
	v = mustOpen(t, f, Unlocker{VaultKey: &item.Key, KeyID: item.KeyID, VaultID: tv.ID}, o)
	defer v.Close()
	check("an Open with the key KeyForKeychain gave", v)
	putKeyFile(t, f, 51, tv.keyFile(k2, 51, pnew, withHistory(k1), withRecovery(&rec2)))
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(pnew), VaultID: tv.ID}); err != nil {
		t.Errorf("then Unlock with the owner's new password of K2 gives %v; want nil", err)
	}
}

// TestCutPassGivesBackStaleKeys checks change 2 of the notes beside question
// Q24 of the slice 4 plan per key (the fourth change of the forgery check of
// the design of the binding of a key id to its key, finding
// change2-bypassed-by-unrecorded-key-given): a pass that ends before it
// decided gives back the root and the marks of each stale key the unlocker
// gave, also when the unlocker gave a key that is not stale too. This
// device records K2, whose key file lists K1's id with bytes that are not
// K1's key, so K1 is retired alone. A holder of K1 plants a key file of K1
// that the old recovery key opens, one whose password slot F-076 refuses,
// and a key file of a fresh key X whose password slot is refused too and
// whose recovery slot wraps the old recovery key; two forged copies of K1's
// key file, which never authenticate, lengthen the pass. Unlock with the old
// recovery key, cut by its caller's context at the pass's first read of a
// forged copy, gives context.Canceled. Then a key file of K1 that lists K2
// with K2's own key arrives, which only a holder of both keys can write
// (finding cut-unlock-root-later-replacement-goes-back): the next refresh
// supersedes nothing and records nothing of K1, KeyForKeychain still gives
// K2's key, and, after Close, K2's password opens.
//
// Rules: F-213, F-083.
// Break it by: in keyPass.giveBack, give back nothing when the unlocker
// also gave a key that is not stale (return err unchanged unless every key
// in p.given is stale).
func TestCutPassGivesBackStaleKeys(t *testing.T) {
	tv := newTestVault(t, "cut pass gives back stale keys")
	k1, k2, x := tv.newKey(0), tv.newKey(1), tv.newKey(2)
	const p1, p2 = "the first password", "the second password"
	notK1 := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
	rec2 := tv.newKey(0).Key
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	f1 := tv.keyFile(k1, 5, p1)
	o, _ := testOptions(t, "cut pass gives back stale keys")
	f := newVaultFolder(t)
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(notK1), withRecovery(&rec2)))
	s := newRecordingFolder(f)
	v := mustOpen(t, s, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	defer func() { closeIfOpen(v) }()
	putKeyFile(t, f, 5, f1)
	putKeyFile(t, f, 6, tv.keyFileAt(lowFloor, 1, k1, 6, "the holder's password", below))
	putKeyFile(t, f, 8, tv.keyFileAt(lowFloor, 1, x, 8, "the holder's other password", below))
	forged := map[string]bool{}
	for g := uint64(1); g <= 2; g++ {
		forged[putKeyFile(t, f, g, patchU64(f1, fileGenAt, g))] = true
	}
	mustRefresh(t, v)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.failCalls(func(sc storeCall) error {
		if sc.Method == "Get" && sc.Kind == store.KindKey && forged[sc.Name] {
			cancel()
		}
		return nil
	})
	err := v.Unlock(ctx, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID})
	s.failCalls(nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Unlock with the old recovery key, cut in its pass, gives %v; want context.Canceled", err)
	}
	putKeyFile(t, f, 7, tv.keyFile(k1, 7, "a holder of K1 and K2", withHistory(k2)))
	mustRefresh(t, v)
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if len(a.Superseded) != 0 || recordsKey(a, k1) || !recordsKey(a, k2) || a.MarkFileGen != 1 || a.MarkKeyGen != 1 {
		t.Errorf("after a K1 key file that lists K2 with K2's key, and a refresh: anchors records superseded %x, K1's key file: %v, K2's: %v, marks %d and %d; want nothing superseded, K2's key file alone and K2's marks, 1 and 1",
			a.Superseded, recordsKey(a, k1), recordsKey(a, k2), a.MarkFileGen, a.MarkKeyGen)
	}
	if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
		t.Errorf("after that refresh, KeyForKeychain gives key %x; want K2's", item.KeyID)
	}
	v.Close()
	v, err = Open(t.Context(), f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	if err != nil {
		t.Fatalf("Close, then Open with K2's password gives %v; want nil", err)
	}
}

// TestReplacementTypedAfterPlantedListing checks that a listing of a key
// the person's unlocker gave counts only with the key the unlocker gave,
// both to supersede and in the reach of S4-8 (the third change of the
// forgery check of the design of the binding of a key id to its key, the
// owner's decision on question Q24 of the slice 4 plan; finding
// replaced-key-holder-supersedes-unmet-replacement, its side at Open and at
// Unlock). This device records K1 alone. The owner replaces K1 with K2 on
// another device; before this device meets K2, a holder of K1, whom the
// replacement cuts off, plants a key file of K1, under K1's own key, that
// lists K2's id with a key H of its own, and a key file bearing K2's id under
// H. Then the owner types K2's password, or K2's recovery key, at Open, or
// K2's password at Unlock in the session that holds K1 before any refresh
// reads the new files: K1 is superseded and K2 is current, its own key file
// recorded and the planted one not, and KeyForKeychain gives K2's own key.
// A refresh of a session that holds K1 run before the owner types K2's
// password still records K2 as superseded: that side of the finding is the
// owner's to decide, and is not tested here.
//
// Rules: F-213, F-167, F-070.
// Break it by: in keyPass.edges, count a listing of a key the unlocker gave
// with any key the ring proved.
func TestReplacementTypedAfterPlantedListing(t *testing.T) {
	tv := newTestVault(t, "replacement typed after planted listing")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	rec2 := tv.newKey(0).Key
	h := testKey{ID: k2.ID, Gen: k2.Gen, Key: tv.newKey(0).Key}
	f2 := tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2), withCutoff(k2, k1))
	held1 := tv.keyFile(k1, 5, "the holder's password", withHistory(h))
	heldH := tv.keyFile(h, 6, "the holder's other password")
	for _, c := range []struct {
		name   string
		atOpen bool
		u      Unlocker
	}{
		{"K2's password at Open", true, Unlocker{Password: []byte(p2), VaultID: tv.ID}},
		{"K2's recovery key at Open", true, Unlocker{RecoveryKey: recoveryKeyOf(t, &rec2, tv.ID), VaultID: tv.ID}},
		{"K2's password at Unlock", false, Unlocker{Password: []byte(p2), VaultID: tv.ID}},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "replacement typed after planted listing "+c.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
			v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
			defer func() { closeIfOpen(v) }()
			putKeyFile(t, f, 5, held1)
			putKeyFile(t, f, 6, heldH)
			putKeyFile(t, f, 1, f2)
			if c.atOpen {
				v.Close()
				var err error
				if v, err = Open(t.Context(), f, c.u, o); err != nil {
					t.Fatalf("%s gives %v; want nil", c.name, err)
				}
			} else if err := v.Unlock(t.Context(), c.u); err != nil {
				t.Fatalf("%s gives %v; want nil", c.name, err)
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			hRecorded := slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sha256.Sum256(heldH) })
			if !sameIDs(a.Superseded, [][16]byte{k1.ID}) || !recordsKey(a, k2) || hRecorded {
				t.Errorf("anchors records superseded %x, K2's key file: %v, the planted one: %v; want K1 alone superseded, K2's own key file recorded and the planted one not",
					a.Superseded, recordsKey(a, k2), hRecorded)
			}
			if item := v.KeyForKeychain(); !ownKey(item, tv.ID, k2) {
				t.Errorf("KeyForKeychain gives key %x, K2's own key %v, H %v; want K2's own key", item.KeyID, item.Key == k2.Key, item.Key == h.Key)
			}
		})
	}
}

// TestStoreErrorAtOpenKeepsNewKey checks that a passing store error at Open
// neither refuses the owner's correct new key nor Locks the vault on its
// own new key file (the lockout check of the design of the binding of a key
// id to its key, the owner's decision on question Q24 of the slice 4 plan,
// finding store-error-at-open-refuses-new-key): the key-file pass reads a
// recorded key file whose copy keyfiles holds from that copy, the same
// bytes by SHA-256, not from keys/ again. This device records K2, which
// replaced K1, and every read of K2's recorded key file in keys/ after the
// reading of keys/ fails with a passing store error:
//   - after K3 replaced K2 on another device, Open with K3's password, K3's
//     recovery key and K3's keychain key each open the vault on K3, nothing
//     Locked and KeyForKeychain giving K3's key;
//   - after a password change of K2 on another device, Open with the new
//     password opens it with the new key file recorded, nothing Locked and
//     KeyForKeychain giving K2's key.
//
// It passes on the code before the binding too, which needed no recorded
// key file to accept a new key: it guards that flow under the binding.
//
// Rules: F-213, F-073.
// Break it by: have keyPass.gather leave a recorded key file of keys/
// without the bytes of its copy, so the pass reads it again from keys/.
func TestStoreErrorAtOpenKeepsNewKey(t *testing.T) {
	w := newBindWorld(t, "store error at open")
	const pnew = "the second key's new password"
	f2b := w.tv.keyFile(w.k2, 2, pnew, withHistory(w.k1), withCutoff(w.k2, w.k1), withRecovery(&w.rec2))
	for _, c := range []struct {
		name string
		file []byte
		u    Unlocker
		want testKey
	}{
		{"K3's password", w.f3, Unlocker{Password: []byte(w.p3), VaultID: w.tv.ID}, w.k3},
		{"K3's recovery key", w.f3, Unlocker{RecoveryKey: recoveryKeyOf(t, &w.rec3, w.tv.ID), VaultID: w.tv.ID}, w.k3},
		{"K3's keychain key", w.f3, Unlocker{VaultKey: &w.k3.Key, KeyID: w.k3.ID, VaultID: w.tv.ID}, w.k3},
		{"K2's new password", f2b, Unlocker{Password: []byte(pnew), VaultID: w.tv.ID}, w.k2},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "store error at open "+c.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, w.f1)
			n2 := putKeyFile(t, f, 1, w.f2)
			mustOpen(t, f, Unlocker{Password: []byte(w.p2), VaultID: w.tv.ID}, o).Close()
			putKeyFile(t, f, 2, c.file)
			s := newRecordingFolder(f)
			gets := 0
			s.failCalls(func(sc storeCall) error {
				if sc.Method == "Get" && sc.Kind == store.KindKey && sc.Name == n2 {
					gets++
					if gets > 1 {
						return errors.New("a passing store error")
					}
				}
				return nil
			})
			v, err := Open(t.Context(), s, c.u, o)
			s.failCalls(nil)
			if err != nil {
				t.Fatalf("Open with %s, while K2's recorded key file cannot be read again, gives %v; want nil", c.name, err)
			}
			defer v.Close()
			st := v.Status()
			a := loadAnchors(t, o.StateRoot, w.tv.ID)
			if len(st.Locked) != 0 || a.MarkFileGen != 2 || !ownKey(v.KeyForKeychain(), w.tv.ID, c.want) {
				t.Errorf("after Open with %s: Locked %+v, fileGen mark %d, KeyForKeychain the new key's %v; want nothing Locked, mark 2 and the new key",
					c.name, st.Locked, a.MarkFileGen, ownKey(v.KeyForKeychain(), w.tv.ID, c.want))
			}
		})
	}
}

// TestBlindPassOpensReadOnly checks the rule for a device that can check no
// key against a recorded key file (the main Claude session's decision (3)
// of 2026-12-14 on the binding of a key id to its key, the owner's decision
// on question Q24 of the slice 4 plan, from the lockout check of its
// design): while S4-7 holds, keyfiles damaged in both copies or of a newer
// schema, and the key-file pass can read no recorded key file of any
// current key, the pass runs as at a first Open, with no binding; the
// session saves nothing and merges no new segment, as S4-7 has it, and
// KeyForKeychain gives no key for the rest of the session. This device
// records K2, which replaced K1, and merged a segment of the vault under
// K2; then keyfiles turns damaged, or of a newer schema, and every recorded
// key file leaves keys/, or stays there only as bytes that do not hash to
// its name (not delivered, as a placeholder of a sync client), while a new
// segment arrives:
//   - after a password change of K2 made on another device, the new
//     password, K2's recovery key and K2's keychain key, and after K3
//     replaced K2 on another device, K3's password, recovery key and
//     keychain key, each open the vault report-only: KeyForKeychain gives
//     no key, also after a refresh, anchors and keyfiles are unchanged, the
//     view shows the vault's own segment, and the new segment does not
//     merge;
//   - Open without the vault id, as a device joining does, with the new
//     password and K2's recovery key, opens the same, since the binding it
//     reads from this device's state of the vault holds no key id either
//     while keyfiles cannot be read;
//   - K1's old password, which opens a key file planted under K2's id with
//     a key H of the planter's own, beside a segment the planter sealed with
//     H under K2's id, opens the vault report-only too, and KeyForKeychain
//     gives no key, the planted segment does not show, and anchors and
//     keyfiles are unchanged.
//
// Rules: F-213, F-081.
// Break it by: give a key for the keychain from a pass that ran blind
// (ignore passResult.blind in Vault.publishKeys); or never run blind (have
// keyPass.prepare leave blind unset and keyBinding.blind report false),
// which refuses every unlocker of the double fault.
func TestBlindPassOpensReadOnly(t *testing.T) {
	w := newBindWorld(t, "blind pass")
	const pnew = "the second key's new password"
	f2b := w.tv.keyFile(w.k2, 2, pnew, withHistory(w.k1), withCutoff(w.k2, w.k1), withRecovery(&w.rec2))
	own := w.tv.segmentOf(w.k2, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	// fault makes the double fault: this device records K2 and merged own;
	// then keyfiles is spoiled, the recorded key files leave keys/ or turn
	// into placeholders, file arrives at fileGen 2, and so does next, a new
	// segment under key k.
	fault := func(t *testing.T, name string, newer, placeholders bool, file []byte, k testKey) (*store.Folder, Options) {
		t.Helper()
		o, _ := testOptions(t, "blind pass "+name)
		f := newVaultFolder(t)
		n1 := putKeyFile(t, f, 0, w.f1)
		n2 := putKeyFile(t, f, 1, w.f2)
		plantFile(t, f.Root(), "log/"+segName(own), own)
		v := mustOpen(t, f, Unlocker{Password: []byte(w.p2), VaultID: w.tv.ID}, o)
		if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
			t.Fatal("the vault's own segment under K2 did not merge before the fault")
		}
		v.Close()
		spoilKeyFiles(t, o.StateRoot, w.tv.ID, newer)
		for _, n := range []string{n1, n2} {
			if placeholders {
				plantFile(t, f.Root(), "keys/"+n, []byte("not delivered yet"))
			} else {
				removeKeyFiles(t, f.Root(), n)
			}
		}
		putKeyFile(t, f, 2, file)
		next := w.tv.segmentOf(k, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(next), next)
		return f, o
	}
	// blindOpen opens with u and checks what the rule gives.
	blindOpen := func(t *testing.T, f *store.Folder, o Options, name string, u Unlocker) {
		t.Helper()
		before := keyState(t, o.StateRoot)
		v, err := Open(t.Context(), f, u, o)
		if err != nil {
			t.Errorf("Open with %s gives %v; want the vault opened report-only", name, err)
			return
		}
		defer v.Close()
		for _, when := range []string{"after Open", "after a refresh"} {
			if when == "after a refresh" {
				mustRefresh(t, v)
			}
			_, ownShown := v.Snapshot().Node(format.NodeID{1, 1})
			_, nextShown := v.Snapshot().Node(format.NodeID{2, 1})
			if item := v.KeyForKeychain(); item != (KeychainItem{}) || !v.Snapshot().ReportOnly() || !ownShown || nextShown {
				t.Errorf("with %s, %s: KeyForKeychain gives key %x, report-only %v, the vault's own segment shown %v, the new one %v; want no key, report-only, the vault's own segment alone",
					name, when, item.KeyID, v.Snapshot().ReportOnly(), ownShown, nextShown)
			}
			if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
				t.Errorf("with %s, %s: anchors or keyfiles changed; want nothing saved", name, when)
			}
		}
	}
	for _, c := range []struct {
		name string
		file []byte
		k    testKey
		us   []struct {
			name string
			u    Unlocker
		}
	}{
		{"a password change", f2b, w.k2, []struct {
			name string
			u    Unlocker
		}{
			{"the new password", Unlocker{Password: []byte(pnew), VaultID: w.tv.ID}},
			{"K2's recovery key", Unlocker{RecoveryKey: recoveryKeyOf(t, &w.rec2, w.tv.ID), VaultID: w.tv.ID}},
			{"K2's keychain key", Unlocker{VaultKey: &w.k2.Key, KeyID: w.k2.ID, VaultID: w.tv.ID}},
		}},
		{"a key replacement", w.f3, w.k3, []struct {
			name string
			u    Unlocker
		}{
			{"K3's password", Unlocker{Password: []byte(w.p3), VaultID: w.tv.ID}},
			{"K3's recovery key", Unlocker{RecoveryKey: recoveryKeyOf(t, &w.rec3, w.tv.ID), VaultID: w.tv.ID}},
			{"K3's keychain key", Unlocker{VaultKey: &w.k3.Key, KeyID: w.k3.ID, VaultID: w.tv.ID}},
		}},
	} {
		for _, newer := range []bool{false, true} {
			for _, placeholders := range []bool{false, true} {
				name := c.name + ", keyfiles damaged"
				if newer {
					name = c.name + ", keyfiles of a newer schema"
				}
				if placeholders {
					name += ", the recorded key files placeholders"
				} else {
					name += ", the recorded key files gone"
				}
				t.Run(name, func(t *testing.T) {
					f, o := fault(t, name, newer, placeholders, c.file, c.k)
					for _, u := range c.us {
						blindOpen(t, f, o, u.name, u.u)
					}
				})
			}
		}
	}
	t.Run("a password change, without the vault id", func(t *testing.T) {
		f, o := fault(t, "joining", false, false, f2b, w.k2)
		blindOpen(t, f, o, "the new password, without the vault id", Unlocker{Password: []byte(pnew)})
		blindOpen(t, f, o, "K2's recovery key, without the vault id", Unlocker{RecoveryKey: recoveryKeyOf(t, &w.rec2, w.tv.ID)})
	})
	t.Run("K1's old password and a planted key file", func(t *testing.T) {
		h := testKey{ID: w.k2.ID, Gen: w.k2.Gen, Key: w.tv.newKey(0).Key}
		f, o := fault(t, "old password", false, false, w.tv.keyFile(h, 9, w.p1), w.k2)
		planted := w.tv.segmentOf(h, 9, 1, [32]byte{}, folderPut(9, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(planted), planted)
		before := keyState(t, o.StateRoot)
		v, err := Open(t.Context(), f, Unlocker{Password: []byte(w.p1), VaultID: w.tv.ID}, o)
		if err != nil {
			t.Fatalf("Open with K1's old password gives %v; want the vault opened report-only (the residual of the rule)", err)
		}
		defer v.Close()
		_, plantedShown := v.Snapshot().Node(format.NodeID{9, 1})
		if item := v.KeyForKeychain(); item != (KeychainItem{}) || !v.Snapshot().ReportOnly() || plantedShown {
			t.Errorf("with K1's old password: KeyForKeychain gives key %x, H %v, report-only %v, the planted segment shown %v; want no key, report-only and no planted record",
				item.KeyID, item.Key == h.Key, v.Snapshot().ReportOnly(), plantedShown)
		}
		if after := keyState(t, o.StateRoot); !maps.EqualFunc(after, before, bytes.Equal) {
			t.Error("with K1's old password, anchors or keyfiles changed; want nothing saved")
		}
	})
}

// TestUnlockBindsAgainstStoredCopies checks that Unlock checks a key it
// binds against this device's stored copies when no recorded key file of
// that key is in keys/ or authenticated in the session (the binding of a key
// id to its key, the owner's decision on question Q24 of the slice 4 plan;
// Vault.unlockCopies, for finding unlock-pass-copies-depend-on-binding of
// the forgery check of its design). This device met a key fork in one pass,
// K2a and K2b both current, and a session opened with K2a's password does
// not hold K2b's key. K2b's recorded key file leaves keys/, and K2b's
// password changes on another device: Unlock with K2b's new password opens
// the vault, and records the new key file, as Open with it does.
//
// It passes on the code before the binding too, which checked no key
// against a recorded key file: it guards that flow under the binding.
//
// Rules: F-213, F-085.
// Break it by: load no stored copy at Unlock (have Vault.unlockCopies
// return none).
func TestUnlockBindsAgainstStoredCopies(t *testing.T) {
	tv := newTestVault(t, "unlock binds against copies")
	k1, k2a, k2b := tv.newKey(0), tv.newKey(1), tv.newKey(1)
	const p1, pa, pb, pbn = "the first password", "device A's password", "device B's password", "device B's new password"
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	o, _ := testOptions(t, "unlock binds against copies")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, k2a, 1, pa, below, withHistory(k1)))
	nb := putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, k2b, 1, pb, below, withHistory(k1)))
	mustOpen(t, f, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o).Close()
	putKeyFile(t, f, 2, tv.keyFile(k2a, 2, pa, withHistory(k1)))
	v := mustOpen(t, f, Unlocker{Password: []byte(pa), VaultID: tv.ID}, o)
	defer v.Close()
	removeKeyFiles(t, f.Root(), nb)
	fbn := tv.keyFile(k2b, 3, pbn, withHistory(k1))
	putKeyFile(t, f, 3, fbn)
	mustRefresh(t, v)
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(pbn), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K2b's new password, K2b's recorded key file gone from keys/, gives %v; want nil", err)
	}
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if !slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sha256.Sum256(fbn) }) {
		t.Error("after Unlock with K2b's new password, anchors does not record its key file")
	}
}
