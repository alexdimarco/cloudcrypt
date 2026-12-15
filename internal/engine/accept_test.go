// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// PROTOTYPE tests of sub-step 11 (the slice 4 plan's 6.9), the core cases
// of each, written on a scratch copy of 2ce153c and ported unchanged to
// 8f26e92 by the revision (revise-11-12), but for TestAcceptRefusesBlindBinding's
// expected error.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// acceptFixture is a vault of one key K1, password p1, whose key file n1
// keys/ holds, opened by this device through a recording folder.
type acceptFixture struct {
	t     *testing.T
	tv    *testVault
	k1    testKey
	p1    string
	f1    []byte
	n1    string
	f     *store.Folder
	s     *recordingFolder
	o     Options
	clock *fakeClock
	v     *Vault
}

func newAcceptFixture(t *testing.T, name string) *acceptFixture {
	t.Helper()
	a := &acceptFixture{t: t, tv: newTestVault(t, name), p1: "the first password"}
	a.k1 = a.tv.newKey(0)
	a.f1 = a.tv.keyFile(a.k1, 0, a.p1)
	a.f = newVaultFolder(t)
	a.s = newRecordingFolder(a.f)
	a.o, a.clock = testOptions(t, name)
	a.n1 = putKeyFile(t, a.f, 0, a.f1)
	a.open()
	return a
}

func (a *acceptFixture) open() {
	a.t.Helper()
	a.v = mustOpen(a.t, a.s, a.pw(a.p1), a.o)
	v := a.v
	a.t.Cleanup(func() { v.Close() })
}

func (a *acceptFixture) pw(p string) Unlocker { return Unlocker{Password: []byte(p), VaultID: a.tv.ID} }

func (a *acceptFixture) plan() AcceptPlan {
	a.t.Helper()
	p, err := a.v.PlanAcceptFolder(a.t.Context())
	if err != nil {
		a.t.Fatalf("PlanAcceptFolder: %v", err)
	}
	return p
}

func (a *acceptFixture) accept(u Unlocker) AcceptResult {
	a.t.Helper()
	r, err := a.v.AcceptFolder(a.t.Context(), u, a.plan())
	if err != nil {
		a.t.Fatalf("AcceptFolder: %v", err)
	}
	return r
}

func (a *acceptFixture) puts() int { return countCalls(a.s.Calls(), "PutNew") }

func (a *acceptFixture) protected() map[string][]byte {
	return protectedFiles(a.t, a.o.StateRoot, a.tv.ID)
}

// asideSHAs returns the SHA-256 of each entry of the set-aside list that
// this device's state holds.
func asideSHAs(tb testing.TB, root string, vault [16]byte) map[[32]byte]bool {
	tb.Helper()
	m := map[[32]byte]bool{}
	for _, s := range loadAnchors(tb, root, vault).SetAside {
		m[s.SHA256] = true
	}
	return m
}

// TestAcceptNeedsFreshUnlock checks step 0 of accepting the folder and
// step 1's waiting (design 7.7; the slice 4 plan's 4.8): a saved key is
// refused with ErrFreshUnlock; a folder changed since the plan, here by a
// second planted key file, with ErrPlanChanged; a folder that holds
// another vault, by PlanAcceptFolder and by AcceptFolder, with
// ErrOtherVault (M2R-26); a correct password typed while its key file is
// still arriving gets an error of class wire.Waiting (M2R-21). In each
// case nothing is written: no PutNew in the vault folder and no durable
// state file changed. PROTOTYPE.
//
// Rules: F-171, F-213.
// Break it by: accept a keychain key in AcceptFolder.
func TestAcceptNeedsFreshUnlock(t *testing.T) {
	a := newAcceptFixture(t, "accept needs a fresh unlock")
	kx := a.tv.newKey(5)
	putKeyFile(t, a.f, 7, a.tv.keyFile(kx, 7, "a planter's password"))
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedNewKey) {
		t.Fatal("a planted key file of a newer key does not Lock the vault")
	}
	p := a.plan()
	if len(p.Unreadable) != 1 {
		t.Fatalf("the plan lists %d unreadable key files, want 1", len(p.Unreadable))
	}
	kept := func(when string, before map[string][]byte, puts int) {
		t.Helper()
		wantKept(t, when, before, a.protected())
		if n := a.puts(); n != puts {
			t.Errorf("%s: %d PutNew calls, want none", when, n-puts)
		}
	}

	before, puts := a.protected(), a.puts()
	_, err := a.v.AcceptFolder(t.Context(), Unlocker{VaultKey: &a.k1.Key, KeyID: a.k1.ID, VaultID: a.tv.ID}, p)
	if !errors.Is(err, ErrFreshUnlock) {
		t.Errorf("AcceptFolder with a saved key gives %v, want ErrFreshUnlock", err)
	}
	kept("a saved key", before, puts)

	ky := a.tv.newKey(6)
	putKeyFile(t, a.f, 8, a.tv.keyFile(ky, 8, "another planter's password"))
	before, puts = a.protected(), a.puts()
	_, err = a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
	if !errors.Is(err, ErrPlanChanged) {
		t.Errorf("AcceptFolder with a folder changed since the plan gives %v, want ErrPlanChanged", err)
	}
	kept("a folder changed since the plan", before, puts)

	nf := a.tv.keyFile(a.k1, 9, "the new password")
	plantFile(t, a.f.Root(), format.KeyFilePath(9, wire.ObjectIDOf(nf)), nf[:len(nf)/2])
	p = a.plan()
	before, puts = a.protected(), a.puts()
	_, err = a.v.AcceptFolder(t.Context(), a.pw("the new password"), p)
	if wire.ClassOf(err) != wire.Waiting {
		t.Errorf("AcceptFolder with a correct password while its key file arrives gives %v, want an error of class wire.Waiting", err)
	}
	kept("a password while its key file arrives", before, puts)

	other := newTestVault(t, "accept another vault")
	entries, err := os.ReadDir(filepath.Join(a.f.Root(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(a.f.Root(), "keys", e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	putKeyFile(t, a.f, 0, other.keyFile(other.newKey(0), 0, "another vault's password"))
	before, puts = a.protected(), a.puts()
	if _, err := a.v.PlanAcceptFolder(t.Context()); !errors.Is(err, ErrOtherVault) {
		t.Errorf("PlanAcceptFolder with another vault's key files alone gives %v, want ErrOtherVault", err)
	}
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); !errors.Is(err, ErrOtherVault) {
		t.Errorf("AcceptFolder with another vault's key files alone gives %v, want ErrOtherVault", err)
	}
	kept("another vault", before, puts)
}

// TestPlantedKeyFileSetAside checks SC-35 without the hold (design 7.7;
// the slice 4 plan's 4.5, 4.8 steps 3 and 4, S4-12): a planted key file
// with a higher fileGen and key generation Locks the vault while merged
// segments still read, and no number of it is recorded; accepting sets it
// aside, as it does a key file of another build (F-165), so the next
// refresh shows no Locked state, and Status lists both; a real key file
// planted the same way, a key replacement, set aside by a second
// acceptance, leaves the list once Unlock records it (F-225); and the
// entry of a planted file that has left the folder is dropped at the next
// acceptance (S4-12). PROTOTYPE.
//
// Scenario: SC-35 (partial).
// Rules: F-081.
// Break it by: make the Locked check ignore the set-aside list.
func TestPlantedKeyFileSetAside(t *testing.T) {
	a := newAcceptFixture(t, "planted key file set aside")
	seg := a.tv.segmentOf(a.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	mustRefresh(t, a.v)
	if _, ok := a.v.Snapshot().Node(format.NodeID{1, 1}); !ok {
		t.Fatal("the merged segment's node is not in the view")
	}
	kx := a.tv.newKey(5)
	planted := a.tv.keyFile(kx, 7, "a planter's password")
	putKeyFile(t, a.f, 7, planted)
	other := patchU16(a.tv.keyFile(a.tv.newKey(0), 3, "another build's password"), 6, 2)
	putKeyFile(t, a.f, 3, other)
	before := loadAnchors(t, a.o.StateRoot, a.tv.ID)
	mustRefresh(t, a.v)
	st := a.v.Status()
	if !hasStop(st, StopLockedNewKey) || !hasStop(st, StopLockedOtherBuild) {
		t.Fatalf("the planted files do not Lock the vault: stops %v", st.Stops)
	}
	after := loadAnchors(t, a.o.StateRoot, a.tv.ID)
	if after.MarkFileGen != before.MarkFileGen || after.MarkKeyGen != before.MarkKeyGen || len(after.Entries) != len(before.Entries) {
		t.Errorf("a number of the planted file was recorded: marks %d/%d, %d entries", after.MarkFileGen, after.MarkKeyGen, len(after.Entries))
	}
	if _, ok := a.v.Snapshot().Node(format.NodeID{1, 1}); !ok {
		t.Error("while Locked, the merged segment's node left the view")
	}

	a.accept(a.pw(a.p1))
	aside := asideSHAs(t, a.o.StateRoot, a.tv.ID)
	if !aside[sha256.Sum256(planted)] || !aside[sha256.Sum256(other)] || len(aside) != 2 {
		t.Errorf("after accepting, the set-aside list holds %d entries, want the planted file's and the other build's", len(aside))
	}
	mustRefresh(t, a.v)
	st = a.v.Status()
	if len(st.Locked) != 0 || hasStop(st, StopLockedNewKey) || hasStop(st, StopLockedOtherBuild) {
		t.Errorf("after accepting, the next refresh still shows Locked: %v", st.Locked)
	}
	if len(st.SetAside) != 2 {
		t.Errorf("Status lists %d set-aside key files, want 2", len(st.SetAside))
	}

	k2 := a.tv.newKey(5)
	const p2 = "the replacement's password"
	real := a.tv.keyFile(k2, 9, p2, withHistory(a.k1))
	putKeyFile(t, a.f, 9, real)
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedNewKey) {
		t.Fatal("a real key replacement this device cannot read does not Lock it")
	}
	a.accept(a.pw(a.p1))
	if !asideSHAs(t, a.o.StateRoot, a.tv.ID)[sha256.Sum256(real)] {
		t.Fatal("the second acceptance did not set the key replacement aside")
	}
	if err := a.v.Unlock(t.Context(), a.pw(p2)); err != nil {
		t.Fatalf("Unlock with the replacement's password: %v", err)
	}
	if asideSHAs(t, a.o.StateRoot, a.tv.ID)[sha256.Sum256(real)] {
		t.Error("the key replacement stays set aside after Unlock recorded it")
	}

	if err := os.Remove(filepath.Join(a.f.Root(), "keys", strings.TrimPrefix(format.KeyFilePath(7, wire.ObjectIDOf(planted)), "keys/"))); err != nil {
		t.Fatal(err)
	}
	a.accept(a.pw(p2))
	aside = asideSHAs(t, a.o.StateRoot, a.tv.ID)
	if aside[sha256.Sum256(planted)] {
		t.Error("the entry of a planted file that left the folder is kept at the next acceptance")
	}
	if !aside[sha256.Sum256(other)] {
		t.Error("the entry of a set-aside file still in the folder was dropped")
	}
}

// TestAcceptWritesBackCurrentKeyFile checks step 2 (design 7.7; the slice
// 4 plan's 4.8; M2R-6; decision Q19): after keys/ is rolled back past a key
// replacement, accepting with the current key's password, which opens its
// stored copy, writes the current key's key file back at its name, byte for
// byte, the older vault ends, and a second device opens with the recovery
// key on the current key; with other bytes at that name for over 24 hours,
// the file goes under "-restored-" and 16 hexadecimal characters, the
// other bytes staying. PROTOTYPE. Two cases follow the main Claude
// session's decision J46 of 2026-12-15 (finding
// nocopy-refusal-and-emptied-keys-untested of the review of sub-step 11).
// "keys/ emptied", the plan's 6.9 row: after the only key file leaves
// keys/, a restarted device opens with the password, through its stored
// copy, as an older vault with a write-back; accepting writes the file back
// at its name, byte for byte, the older vault ends, and a second device
// opens with the password. "no stored copy" (decision J6, F-226 as
// written): after a password change, the newest key file and this device's
// stored copy of it are both gone; the device opens with the old password
// as an older vault, the plan shows the write-back marked NoCopy, and
// accepting refuses with ErrWriteBack, writing nothing, in the folder or in
// this device's durable state, the older vault lasting.
//
// Rules: F-154, F-156, F-019.
// Break it by: skip step 2 of AcceptFolder; or, in writeBack, pass over an
// item with no stored copy instead of refusing with ErrWriteBack.
func TestAcceptWritesBackCurrentKeyFile(t *testing.T) {
	t.Run("rolled back", func(t *testing.T) {
		r := newReplaced(t, "accept writes back")
		r.remove(r.n1)
		v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		defer v.Close()
		if st := v.Status(); st.OlderVault == nil || !st.OlderVault.WriteBack {
			t.Fatal("no older vault with a write-back after the rollback")
		}
		p, err := v.PlanAcceptFolder(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != r.k2.ID || p.WriteBack[0].OtherName {
			t.Fatalf("the plan's write-back is %+v, want K2's file at its name", p.WriteBack)
		}
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, p); err != nil {
			t.Fatalf("AcceptFolder: %v", err)
		}
		if got := readFile(t, r.f.Root(), "keys/"+r.n1); !bytes.Equal(got, r.f1) {
			t.Error("keys/ does not hold K2's key file back at its name, byte for byte")
		}
		mustRefresh(t, v)
		if st := v.Status(); st.OlderVault != nil {
			t.Errorf("the older vault lasts after accepting: %+v", st.OlderVault)
		}
		o2, _ := testOptions(t, "accept writes back, a second device")
		v2, err := Open(t.Context(), r.f, Unlocker{RecoveryKey: r.tv.recoveryKey(), VaultID: r.tv.ID}, o2)
		if err != nil {
			t.Fatalf("a second device's Open with the recovery key: %v", err)
		}
		defer v2.Close()
		if it := v2.KeyForKeychain(); it.KeyID != r.k2.ID {
			t.Errorf("the second device's key is %x, want K2's", it.KeyID)
		}
	})
	t.Run("other bytes at its name", func(t *testing.T) {
		r := newReplaced(t, "accept writes back beside junk")
		junk := bytes.Repeat([]byte("junk"), 40)
		plantFile(t, r.f.Root(), "keys/"+r.n1, junk)
		v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		defer v.Close()
		r.clock.Advance(25 * time.Hour)
		p, err := v.PlanAcceptFolder(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(p.WriteBack) != 1 || !p.WriteBack[0].OtherName {
			t.Fatalf("the plan's write-back is %+v, want K2's file under another name", p.WriteBack)
		}
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, p); err != nil {
			t.Fatalf("AcceptFolder: %v", err)
		}
		if !bytes.Equal(readFile(t, r.f.Root(), "keys/"+r.n1), junk) {
			t.Error("the other bytes at K2's name changed")
		}
		re := regexp.MustCompile(`^` + regexp.QuoteMeta(strings.TrimSuffix(r.n1, ".cck")) + `-restored-[0-9a-f]{16}\.cck$`)
		var found bool
		ents, _ := os.ReadDir(filepath.Join(r.f.Root(), "keys"))
		for _, e := range ents {
			if re.MatchString(e.Name()) && bytes.Equal(readFile(t, r.f.Root(), "keys/"+e.Name()), r.f1) {
				found = true
			}
		}
		if !found {
			t.Error("no restored copy of K2's key file in keys/")
		}
		mustRefresh(t, v)
		if st := v.Status(); st.OlderVault != nil {
			t.Errorf("the older vault lasts after accepting: %+v", st.OlderVault)
		}
	})
	t.Run("keys/ emptied", func(t *testing.T) {
		a := newAcceptFixture(t, "accept writes back after keys/ is emptied")
		a.v.Close()
		removeKeyFiles(t, a.f.Root(), a.n1)
		a.open()
		if st := a.v.Status(); st.OlderVault == nil || !st.OlderVault.WriteBack {
			t.Fatalf("after keys/ is emptied and a restart, the older vault is %+v; want one with a write-back", st.OlderVault)
		}
		p := a.plan()
		if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != a.k1.ID || p.WriteBack[0].OtherName || p.WriteBack[0].NoCopy {
			t.Fatalf("the plan's write-back is %+v, want K1's key file at its name, from its stored copy", p.WriteBack)
		}
		a.acceptOK(p)
		if got := readFile(t, a.f.Root(), "keys/"+a.n1); !bytes.Equal(got, a.f1) {
			t.Error("keys/ does not hold K1's key file back at its name, byte for byte")
		}
		mustRefresh(t, a.v)
		if st := a.v.Status(); st.OlderVault != nil {
			t.Errorf("the older vault lasts after accepting: %+v", st.OlderVault)
		}
		o2, _ := testOptions(t, "accept writes back after keys/ is emptied, a second device")
		v2, err := Open(t.Context(), a.f, a.pw(a.p1), o2)
		if err != nil {
			t.Fatalf("a second device's Open with the password: %v", err)
		}
		v2.Close()
	})
	t.Run("no stored copy", func(t *testing.T) {
		a := newAcceptFixture(t, "accept refuses a write-back with no stored copy")
		const changed = "the changed password"
		fb := a.tv.keyFile(a.k1, 1, changed)
		nb := putKeyFile(t, a.f, 1, fb)
		mustRefresh(t, a.v)
		sum := sha256.Sum256(fb)
		if !recordedOf(loadAnchors(t, a.o.StateRoot, a.tv.ID)).sha[sum] {
			t.Fatal("setup: the password change is not recorded")
		}
		a.v.Close()
		removeKeyFiles(t, a.f.Root(), nb)
		// The device's stored copy of the newest key file is gone too, as
		// when no device holds it (the note beside the plan's 4.8 step 2).
		d, err := state.Open(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		kf, err := d.LoadKeyFiles()
		if err != nil {
			t.Fatal(err)
		}
		kf.Files = slices.DeleteFunc(kf.Files, func(b []byte) bool { return sha256.Sum256(b) == sum })
		if err := d.SaveKeyFiles(kf); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		a.open()
		if st := a.v.Status(); st.KeyFileCopiesMissing != 1 || st.OlderVault == nil {
			t.Fatalf("setup: after a restart, %d key file copies are missing and the older vault is %+v; want 1, and an older vault", st.KeyFileCopiesMissing, st.OlderVault)
		}
		p := a.plan()
		if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != a.k1.ID || p.WriteBack[0].FileGen != 1 || !p.WriteBack[0].NoCopy {
			t.Fatalf("the plan's write-back is %+v, want K1's key file of fileGen 1, marked NoCopy", p.WriteBack)
		}
		before, puts := a.protected(), a.puts()
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); !errors.Is(err, ErrWriteBack) {
			t.Errorf("AcceptFolder with no stored copy of the file to write back gives %v, want ErrWriteBack", err)
		}
		wantKept(t, "after the refusal", before, a.protected())
		if n := a.puts() - puts; n != 0 {
			t.Errorf("the refused acceptance made %d PutNew calls, want none", n)
		}
		if st := a.v.Status(); st.OlderVault == nil {
			t.Error("after the refused acceptance, the older vault has ended")
		}
	})
}

// TestAcceptResultNamesOwnVersions checks steps 5 and 6 (design 7.7; the
// slice 4 plan's 4.8; M2R-8, M2R-9; question Q9): another device's segment
// that left the folder before a rebuild, so that the tree no longer holds
// its versions, is dropped, its row kept as a gone entry, its two versions
// listed from its facts file, after the own versions of a planted
// own record whose segment is not in the folder; the view no longer shows
// its nodes; a reopen gives the same list through PendingAccepted, and
// AckAccepted removes what the caller confirms; a crash partway through the
// seen reset leaves the list pending, and a second acceptance lists both
// rounds once each. F-129 is the closest rule (decision Q7). PROTOTYPE.
//
// Rules: F-129.
// Break it by: take the dropped versions from the tree instead of the facts
// files.
func TestAcceptResultNamesOwnVersions(t *testing.T) {
	a := newAcceptFixture(t, "accept names own versions")
	seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1), folderPut(2, 2, 2))
	sid := wire.ObjectIDOf(seg)
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	mustRefresh(t, a.v)
	if _, ok := a.v.Snapshot().Node(format.NodeID{2, 1}); !ok {
		t.Fatal("the segment's node is not in the view")
	}
	a.v.Close()
	own := a.tv.segmentOf(a.k1, 9, 1, [32]byte{}, folderPut(9, 1, 3))
	osum := sha256.Sum256(own)
	oid := wire.ObjectIDOf(own)
	d, err := state.Open(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	ownVersion := [32]byte{9, 1}
	for _, err := range []error{
		d.SaveOwnChain(&state.OwnChain{Tag: [16]byte{9}, NextSeq: 2, Prev: osum}),
		d.SaveOwnTag([16]byte{9}, 0, &state.OwnShard{Lines: []state.OwnLine{{Seq: 1, SHA256: osum, KeyID: a.k1.ID, State: state.OwnPublished}}}),
		d.SaveFacts(oid, &state.Facts{Own: true, Records: []state.RecordFact{{Version: ownVersion, Node: [16]byte{9, 1}, Kind: uint8(format.KindPut)}}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	d.Close()
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
		t.Fatal(err)
	}
	// The segment vanished before a rebuild: the Open rebuilds the tree
	// (forceRebuild), as every Open did before sub-step 9 built the cache,
	// so the tree no longer holds its versions (ported onto sub-step 9:
	// this Open took the cache, whose tree held them, the main Claude
	// session's decision C7 of 2026-12-14).
	a.o = forceRebuild(a.o)
	a.open()
	if _, ok := a.v.Snapshot().Node(format.NodeID{2, 1}); ok {
		t.Fatal("the vanished segment's node is in the rebuilt view")
	}
	p := a.plan()
	if len(p.Missing) != 1 || p.Missing[0].ObjectID != sid || p.Missing[0].Seq != 1 {
		t.Fatalf("the plan lists %+v as missing, want the segment of tag 2, sequence 1", p.Missing)
	}
	res, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
	if err != nil {
		t.Fatalf("AcceptFolder: %v", err)
	}
	if len(res.Versions) != 3 || !res.Versions[0].Own || res.Versions[0].Version != ownVersion {
		t.Fatalf("AcceptResult lists %+v, want the own version first, then the segment's two", res.Versions)
	}
	for _, x := range res.Versions[1:] {
		if x.Own || (x.Node != format.NodeID{2, 1} && x.Node != format.NodeID{2, 2}) {
			t.Errorf("AcceptResult lists %+v among the segment's versions", x)
		}
	}
	if _, ok := a.v.Snapshot().Node(format.NodeID{2, 1}); ok {
		t.Error("the dropped segment's node is still in the view")
	}
	d2, err := state.OpenReadOnly(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := d2.LoadSeenShard(sid[0])
	d2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(sh.Entries, func(e state.SeenEntry) bool { return e.ObjectID() == [16]byte(sid) }); i < 0 || !sh.Entries[i].Gone || sh.Entries[i].Seq != 1 {
		t.Error("the dropped segment's seen/xx entry is not a gone entry that keeps its chain fields")
	}
	a.v.Close()
	a.open()
	pend, err := a.v.PendingAccepted()
	if err != nil || len(pend.Versions) != 3 {
		t.Fatalf("PendingAccepted after a reopen gives %d versions (%v), want 3", len(pend.Versions), err)
	}
	if err := a.v.AckAccepted([]format.VersionID{format.VersionID(ownVersion)}, nil); err != nil {
		t.Fatal(err)
	}
	if pend, _ = a.v.PendingAccepted(); len(pend.Versions) != 2 || pend.Versions[0].Own {
		t.Errorf("after AckAccepted of the own version, PendingAccepted gives %+v", pend.Versions)
	}

	// A crash partway through the seen reset: the save of the dropped
	// segment's seen/xx file fails after accepted was saved, so the row is
	// not gone; after a reopen, PendingAccepted gives the list, and a second
	// acceptance, which drops the same segment, lists both rounds once each.
	b := newAcceptFixture(t, "accept crash in the seen reset")
	seg2 := b.tv.segmentOf(b.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	plantFile(t, b.f.Root(), "log/"+segName(seg2), seg2)
	mustRefresh(t, b.v)
	b.v.Close()
	var fd *faultDir
	b.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd = newFaultDir(d)
		return fd, nil
	}
	b.open()
	if err := os.Remove(filepath.Join(b.f.Root(), "log", filepath.FromSlash(segName(seg2)))); err != nil {
		t.Fatal(err)
	}
	p2 := b.plan()
	fd.failCalls(func(call string) error {
		if call == "SaveSeenShard" {
			return errInjected
		}
		return nil
	})
	if _, err := b.v.AcceptFolder(t.Context(), b.pw(b.p1), p2); !errors.Is(err, errInjected) {
		t.Fatalf("AcceptFolder with the seen reset failing gives %v, want the injected failure", err)
	}
	fd.failCalls(nil)
	b.v.Close()
	b.open()
	pend, err = b.v.PendingAccepted()
	if err != nil || len(pend.Versions) != 1 {
		t.Fatalf("after the crash, PendingAccepted gives %d versions (%v), want 1", len(pend.Versions), err)
	}
	res, err = b.v.AcceptFolder(t.Context(), b.pw(b.p1), b.plan())
	if err != nil {
		t.Fatalf("the second AcceptFolder: %v", err)
	}
	if len(res.Versions) != 1 || len(res.Unknown) != 0 {
		t.Errorf("the second acceptance lists %+v and %+v, want the segment's one version once", res.Versions, res.Unknown)
	}
}

// TestAcceptRefusesBlindBinding checks step 1's rule of the note of
// 2026-12-14 beside the slice 4 plan's 4.8 step 1: accepting never records
// what a key-file pass run blind trusted (keyPass.blind; the main Claude
// session's decision (3) of 2026-12-14). This device records K1's key file,
// whose stored copies are both damaged (S4-7) and which has left keys/,
// while a key file of K1 at a higher fileGen, from a password change this
// device never met, is there: Open with its password opens read-only, its
// pass blind; AcceptFolder with the same password refuses with
// ErrUncheckable and writes nothing. PROTOTYPE: a case of
// TestAcceptWithDamagedState. Changed by the revision of sub-steps 11 and
// 12 (revise-11-12): the expected error was ErrStaleKey, and is
// ErrUncheckable, the accept-whole design's open item 1 as recommended,
// which the main Claude session's decisions J1 and J12 of 2026-12-15
// confirm.
//
// Rules: F-213.
// Break it by: let AcceptFolder authenticate the unlocker under a blind
// binding.
func TestAcceptRefusesBlindBinding(t *testing.T) {
	a := newAcceptFixture(t, "accept refuses a blind binding")
	a.v.Close()
	dir := stateDirOf(a.o.StateRoot, a.tv.ID)
	plantFile(t, dir, "keyfiles", []byte("damaged"))
	plantFile(t, dir, "keyfiles.2", []byte("damaged too"))
	if err := os.Remove(filepath.Join(a.f.Root(), "keys", a.n1)); err != nil {
		t.Fatal(err)
	}
	const changed = "a password changed elsewhere"
	putKeyFile(t, a.f, 1, a.tv.keyFile(a.k1, 1, changed))
	a.v = mustOpen(t, a.s, a.pw(changed), a.o)
	v := a.v
	t.Cleanup(func() { v.Close() })
	if !a.v.Snapshot().ReportOnly() {
		t.Fatal("the blind session is not report-only")
	}
	p := a.plan()
	before, puts := a.protected(), a.puts()
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), p); !errors.Is(err, ErrUncheckable) {
		t.Errorf("AcceptFolder under a blind binding gives %v, want ErrUncheckable", err)
	}
	wantKept(t, "a blind binding", before, a.protected())
	if n := a.puts(); n != puts {
		t.Errorf("a blind binding: %d PutNew calls, want none", n-puts)
	}
}

// TestAcceptEndsForkLock checks the way out of the fork cost that the
// owner accepted with the binding of a key id to its key (the slice 4
// plan's 8.1, the note of 2026-12-14 on Q24 as built, its residual (b)):
// a key fork's other branch, K2b, at a higher fileGen than this device's
// K2a, Locks this device, and K2b's password is refused at Unlock with
// ErrStaleKey; accepting the folder with K2b's password is refused the same
// way, writing nothing; accepting with K2a's password sets K2b's key file
// aside, so neither the next refresh nor the next Open shows Locked.
// PROTOTYPE: a case of TestPlantedKeyFileSetAside.
//
// Rules: F-081, F-213.
// Break it by: make the Locked check ignore the set-aside list.
func TestAcceptEndsForkLock(t *testing.T) {
	tv := newTestVault(t, "accept ends a fork's lock")
	k1, k2a, k2b := tv.newKey(0), tv.newKey(1), tv.newKey(1)
	const p1, pa, pb = "the first password", "device A's password", "device B's password"
	pw := func(p string) Unlocker { return Unlocker{Password: []byte(p), VaultID: tv.ID} }
	o, _ := testOptions(t, "accept ends a fork's lock")
	f := newVaultFolder(t)
	s := newRecordingFolder(f)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	v := mustOpen(t, s, pw(p1), o)
	putKeyFile(t, f, 1, tv.keyFile(k2a, 1, pa, withHistory(k1)))
	if err := v.Unlock(t.Context(), pw(pa)); err != nil {
		v.Close()
		t.Fatalf("Unlock with K2a's password: %v", err)
	}
	putKeyFile(t, f, 2, tv.keyFile(k2b, 2, pb, withHistory(k1)))
	mustRefresh(t, v)
	if !hasStop(v.Status(), StopLockedNewKey) {
		v.Close()
		t.Fatal("the other branch's key file does not Lock this device")
	}
	if err := v.Unlock(t.Context(), pw(pb)); !errors.Is(err, ErrStaleKey) {
		t.Errorf("Unlock with K2b's password gives %v, want ErrStaleKey", err)
	}
	p, err := v.PlanAcceptFolder(t.Context())
	if err != nil {
		v.Close()
		t.Fatal(err)
	}
	before, puts := protectedFiles(t, o.StateRoot, tv.ID), countCalls(s.Calls(), "PutNew")
	if _, err := v.AcceptFolder(t.Context(), pw(pb), p); !errors.Is(err, ErrStaleKey) {
		t.Errorf("AcceptFolder with K2b's password gives %v, want ErrStaleKey", err)
	}
	wantKept(t, "accepting with the other branch's password", before, protectedFiles(t, o.StateRoot, tv.ID))
	if n := countCalls(s.Calls(), "PutNew"); n != puts {
		t.Errorf("accepting with the other branch's password: %d PutNew calls, want none", n-puts)
	}
	if p, err = v.PlanAcceptFolder(t.Context()); err != nil {
		v.Close()
		t.Fatal(err)
	}
	if _, err := v.AcceptFolder(t.Context(), pw(pa), p); err != nil {
		v.Close()
		t.Fatalf("AcceptFolder with K2a's password: %v", err)
	}
	mustRefresh(t, v)
	if hasStop(v.Status(), StopLockedNewKey) {
		t.Error("after accepting, the next refresh still shows Locked")
	}
	v.Close()
	v = mustOpen(t, s, pw(pa), o)
	defer v.Close()
	if hasStop(v.Status(), StopLockedNewKey) {
		t.Error("after accepting, the next Open still shows Locked")
	}
}
