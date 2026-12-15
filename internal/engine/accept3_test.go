// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the revision of sub-step 11, first written for its prototype:
// step 1's anchors as saved, and the key half of step 7, the rebuild of
// anchors and keyfiles.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// keyStateOK fails t unless this device's anchors and keyfiles load whole,
// anchors records exactly the key files of SHA-256 want, and keyfiles holds
// one copy of each of them and no other.
func keyStateOK(t *testing.T, when string, root string, vault [16]byte, want ...[]byte) {
	t.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, err := d.LoadAnchors()
	if err != nil {
		t.Errorf("%s: anchors loads with %v", when, err)
		return
	}
	k, err := d.LoadKeyFiles()
	if err != nil {
		t.Errorf("%s: keyfiles loads with %v", when, err)
		return
	}
	wantSHA := map[[32]byte]bool{}
	for _, b := range want {
		wantSHA[sha256.Sum256(b)] = true
	}
	got := map[[32]byte]bool{}
	for _, e := range a.Entries {
		got[e.SHA256] = true
	}
	if len(got) != len(wantSHA) || len(a.Entries) != len(wantSHA) {
		t.Errorf("%s: anchors records %d entries, want %d", when, len(a.Entries), len(wantSHA))
	}
	for sum := range wantSHA {
		if !got[sum] {
			t.Errorf("%s: anchors does not record a key file it should", when)
		}
	}
	copies := map[[32]byte]int{}
	for _, c := range k.Files {
		copies[sha256.Sum256(c)]++
	}
	for sum := range wantSHA {
		if copies[sum] != 1 {
			t.Errorf("%s: keyfiles holds %d copies of a recorded key file, want 1", when, copies[sum])
		}
	}
	if len(k.Files) != len(wantSHA) {
		t.Errorf("%s: keyfiles holds %d copies, want %d", when, len(k.Files), len(wantSHA))
	}
}

// spoilAnchors makes both copies of anchors in this device's state damaged.
func spoilAnchors(tb testing.TB, root string, vault [16]byte) {
	tb.Helper()
	dir := stateDirOf(root, vault)
	plantFile(tb, dir, "anchors", []byte("damaged"))
	plantFile(tb, dir, "anchors.2", []byte("damaged too"))
}

// notStopped fails t when Status still lists a stop of damaged or newer
// state, or the view is report-only, once accepting the folder rebuilt it.
func notStopped(t *testing.T, when string, v *Vault) {
	t.Helper()
	st := v.Status()
	if hasStop(st, StopStateDamaged) || hasStop(st, StopStateNewer) {
		t.Errorf("%s: Status still lists a stop of local state: %+v", when, st.Stops)
	}
	if v.Snapshot().ReportOnly() {
		t.Errorf("%s: the view is still report-only", when)
	}
}

// TestAcceptRebuildsKeyState checks step 1 as Open runs it, against
// anchors as last saved, and the key half of step 7 (design 7.7's table and
// the slice 4 plan's 4.8 steps 1 and 7, with the notes of 2026-12-14 beside
// both; findings step1-anchors-not-as-saved, step1-binding-before-seeding,
// keyfiles-damage-found-by-accept, both-state-files-damaged-cannot-accept
// and blind-refusal-sticky of the checks of the accept-whole design):
//   - keyfiles damaged on disk after a device's first session saved its
//     state, found by a later save: accepting with the changed password
//     rebuilds keyfiles from the key files present, and S4-7 ends;
//   - S4-7 starting in a later session, after it recorded and saved a
//     password change, while the file Open's anchors recorded has left
//     keys/: step 1 checks against anchors as saved in that session, not as
//     Open loaded them, so the newest password is accepted;
//   - keyfiles damaged and found by the plan itself: the plan lists it, and
//     accepting rebuilds it and saves the set-aside entry and the seen
//     reset;
//   - anchors lost, keyfiles intact: step 1 checks the unlocker against
//     anchors seeded from the stored copies, so the current password
//     rebuilds anchors, and an old key's password, which opens no copy of
//     the newest key, gets ErrStaleKey and writes nothing (M2R-5);
//   - anchors lost, a session opened with an old password, which
//     authenticated a key file planted under the current key's id: after
//     accepting with the current password, anchors records no planted file
//     and KeyForKeychain gives the current key, right after and after the
//     next refresh (the swap of the main Claude session's decision J16 of
//     2026-12-15, finding s4-7-carry-reachable-before-m7); and the plan,
//     judging the key files against anchors as stored, not by what that
//     session authenticated, lists the planted file, which accepting sets
//     aside, so nothing Locks right after accepting (finding
//     s4-7-accept-leaves-planted-file-locking; decision J40 of 2026-12-15);
//   - anchors lost, keyfiles intact, the newest key file of the current
//     key gone from keys/ and the session opened with the older password:
//     the plan computes its write-back over anchors seeded from the stored
//     copies, as step 1 does, so it shows the newest key file's write-back
//     that the acceptance with the newest password then makes (finding
//     write-back-not-in-plan-anchors-lost; decision J19 of 2026-12-15);
//   - anchors lost, keyfiles holding only the copy of K1's key file of
//     fileGen 0, which has left keys/, and the owner's password change made
//     on another device, K1's key file of fileGen 1, in keys/: the session
//     opened with the new password authenticated that file under the key
//     the copies bind to K1, so the plan, as step 1's pass then records it,
//     takes it as K1's newest key file and shows no write-back, and
//     accepting with the new password writes none (finding
//     j19-plan-shows-write-back-step2-skips; decision J39 of 2026-12-15);
//     and the plan lists no key file to set aside, that file being one
//     step 1's pass authenticates, so that accepting sets none aside and
//     nothing Locks (note j40-plan-lists-owner-current-key-file; decision
//     J53 of 2026-12-15);
//   - decision J16's case with the current password's key file gone from
//     keys/ too: the planted key file, which the session opened with the
//     old password authenticated under the planter's key, does not count
//     as K1's newest key file in the plan, the copies binding another key
//     to K1, so the plan shows the write-back of K1's file of fileGen 1,
//     which accepting with the current password makes (decision J39);
//   - anchors and keyfiles both lost: the device records nothing, so the
//     unlocker is checked as at a first Open, and accepting rebuilds both
//     from the key files present (design 13.1 item 7's residual);
//   - a durable file of a newer schema: refused, nothing written;
//   - a session whose key-file pass ran blind: ErrUncheckable, nothing
//     written, also once the recorded key file is back, until the vault is
//     opened again, after which accepting rebuilds keyfiles.
//
// Cases of TestAcceptWithDamagedState.
//
// Rules: F-213, F-022.
// Break it by: rebuild anchors from the folder's key files only, ignoring
// the keyfiles copies (the slice 4 plan's 6.9 row); or, in AcceptFolder,
// keep the session's own key session and ring after an acceptance where
// S4-7 held (drop the swap: the planted key file is recorded); or, in
// buildPlan, compute the write-back items over the session's anchors while
// anchors must be rebuilt; or over the anchors seeded from the copies alone,
// as before decision J39 (the plan shows the write-back of K1's file of
// fileGen 0, which accepting does not make); or add to them every key file
// the session authenticated, whatever the key (the planted file hides the
// write-back of K1's file of fileGen 1); or, in readKeysForAccept, judge
// the key files while S4-7 holds by the session's anchors and what its
// passes authenticated, as before decision J40 (the planted file is not
// listed, not set aside, and Locks right after accepting); or list while
// S4-7 holds every file that would Lock against the stored anchors, as
// before decision J53 (stepAuthenticates false: the plan lists the
// owner's new key file); or leave out every file the session
// authenticated, whatever the key (stepAuthenticates without the
// binding's check: the planted file is not listed, and Locks right after
// accepting).
func TestAcceptRebuildsKeyState(t *testing.T) {
	t.Run("keyfiles damaged after a first session", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds keyfiles, first session")
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
		const changed = "the changed password"
		fb := a.tv.keyFile(a.k1, 1, changed)
		putKeyFile(t, a.f, 1, fb)
		mustRefresh(t, a.v)
		if !hasStop(a.v.Status(), StopStateDamaged) {
			t.Fatal("the damaged keyfiles found by the refresh does not stop the vault")
		}
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan()); err != nil {
			t.Fatalf("AcceptFolder with the changed password: %v", err)
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1, fb)
		mustRefresh(t, a.v)
		notStopped(t, "after accepting", a.v)
		if it := a.v.KeyForKeychain(); it.KeyID != a.k1.ID {
			t.Errorf("after accepting, KeyForKeychain gives key id %x, want K1's", it.KeyID)
		}
		a.v.Close()
		a.v = mustOpen(t, a.s, a.pw(changed), a.o)
		notStopped(t, "after a reopen", a.v)
	})

	t.Run("S4-7 after a recording in the same session", func(t *testing.T) {
		a := newAcceptFixture(t, "accept checks against anchors as saved")
		a.v.Close()
		a.open()
		const pb, pc = "the second password", "the third password"
		fb, fc := a.tv.keyFile(a.k1, 1, pb), a.tv.keyFile(a.k1, 2, pc)
		putKeyFile(t, a.f, 1, fb)
		mustRefresh(t, a.v)
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
		if err := os.Remove(filepath.Join(a.f.Root(), "keys", a.n1)); err != nil {
			t.Fatal(err)
		}
		putKeyFile(t, a.f, 2, fc)
		mustRefresh(t, a.v)
		if !hasStop(a.v.Status(), StopStateDamaged) {
			t.Fatal("the damaged keyfiles found by the refresh does not stop the vault")
		}
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(pc), a.plan()); err != nil {
			t.Fatalf("AcceptFolder with the newest password, its key checked against anchors as saved in this session: %v", err)
		}
		an := loadAnchors(t, a.o.StateRoot, a.tv.ID)
		rec := map[[32]byte]bool{}
		for _, e := range an.Entries {
			rec[e.SHA256] = true
		}
		if !rec[sha256.Sum256(fb)] || !rec[sha256.Sum256(fc)] {
			t.Error("the rebuilt anchors does not record the key files of this session")
		}
		copies := map[[32]byte]bool{}
		for _, c := range keyFileCopies(t, a.o.StateRoot, a.tv.ID) {
			copies[sha256.Sum256(c)] = true
		}
		if !copies[sha256.Sum256(fb)] || !copies[sha256.Sum256(fc)] {
			t.Error("the rebuilt keyfiles does not hold the copies of the key files present")
		}
		mustRefresh(t, a.v)
		notStopped(t, "after accepting", a.v)
	})

	t.Run("keyfiles damage found by the plan", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds keyfiles found damaged")
		seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		sid := wire.ObjectIDOf(seg)
		plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
		mustRefresh(t, a.v)
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
			t.Fatal(err)
		}
		x := a.tv.keyFile(a.tv.newKey(5), 7, "a planter's password")
		putKeyFile(t, a.f, 7, x)
		mustRefresh(t, a.v)
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
		p := a.plan()
		if !slices.ContainsFunc(p.Damaged, func(d DamagedFile) bool { return d.Name == "keyfiles" && !d.Newer }) {
			t.Errorf("the plan lists %+v as damaged, want keyfiles", p.Damaged)
		}
		res, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
		if err != nil {
			t.Fatalf("AcceptFolder: %v", err)
		}
		if len(res.Versions) != 1 {
			t.Errorf("AcceptResult lists %d versions, want the dropped segment's one", len(res.Versions))
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1)
		if !asideSHAs(t, a.o.StateRoot, a.tv.ID)[sha256.Sum256(x)] {
			t.Error("the planted key file's set-aside entry is not saved")
		}
		d, err := state.OpenReadOnly(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		sh, _ := d.LoadSeenShard(sid[0])
		d.Close()
		if i := slices.IndexFunc(sh.Entries, func(e state.SeenEntry) bool { return e.ObjectID() == [16]byte(sid) }); i < 0 || !sh.Entries[i].Gone {
			t.Error("the dropped segment's seen/xx entry is not saved as gone")
		}
		mustRefresh(t, a.v)
		notStopped(t, "after accepting", a.v)
	})

	t.Run("anchors lost, keyfiles intact", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds anchors from the copies")
		const changed = "the changed password"
		fb := a.tv.keyFile(a.k1, 1, changed)
		putKeyFile(t, a.f, 1, fb)
		mustRefresh(t, a.v)
		a.v.Close()
		spoilAnchors(t, a.o.StateRoot, a.tv.ID)
		a.v = mustOpen(t, a.s, a.pw(changed), a.o)
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan()); err != nil {
			t.Fatalf("AcceptFolder with the current password, anchors lost: %v", err)
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1, fb)
		if an := loadAnchors(t, a.o.StateRoot, a.tv.ID); an.MarkFileGen != 1 {
			t.Errorf("the rebuilt anchors marks fileGen %d, want 1", an.MarkFileGen)
		}
		mustRefresh(t, a.v)
		notStopped(t, "after accepting", a.v)
		if it := a.v.KeyForKeychain(); it.KeyID != a.k1.ID {
			t.Errorf("after accepting, KeyForKeychain gives key id %x, want K1's", it.KeyID)
		}
	})

	t.Run("anchors lost, an old key's password", func(t *testing.T) {
		r := newReplaced(t, "accept refuses an old key once anchors is lost")
		spoilAnchors(t, r.o.StateRoot, r.tv.ID)
		v := mustOpen(t, r.s, Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, r.o)
		defer v.Close()
		p, err := v.PlanAcceptFolder(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		before, puts := protectedFiles(t, r.o.StateRoot, r.tv.ID), countCalls(r.s.Calls(), "PutNew")
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(r.p1), VaultID: r.tv.ID}, p); !errors.Is(err, ErrStaleKey) {
			t.Errorf("AcceptFolder with K1's old password, anchors lost, gives %v, want ErrStaleKey", err)
		}
		wantKept(t, "an old key's password", before, protectedFiles(t, r.o.StateRoot, r.tv.ID))
		if n := countCalls(r.s.Calls(), "PutNew"); n != puts {
			t.Errorf("an old key's password: %d PutNew calls, want none", n-puts)
		}
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(r.p2), VaultID: r.tv.ID}, p); err != nil {
			t.Fatalf("AcceptFolder with K2's password, anchors lost: %v", err)
		}
		if an := loadAnchors(t, r.o.StateRoot, r.tv.ID); !slices.Contains(an.Superseded, r.k1.ID) {
			t.Error("the rebuilt anchors does not record K1 as superseded")
		}
	})

	t.Run("anchors lost, a session opened with an old password", func(t *testing.T) {
		// Finding s4-7-carry-reachable-before-m7 (step7 prototype): before
		// M7, one key K1 and a password change are enough. The old
		// password's key file leaves keys/; someone who knows the old
		// password, and never read that file, plants a key file under K1's
		// id with a key of its own and the old password's slot; this
		// device's anchors is lost; the owner opens with the old password,
		// then accepts with the current one. Nothing that session trusted
		// may be recorded, and the keychain key stays K1's.
		tv := newTestVault(t, "accept carries no anchors-lost trust")
		k1 := tv.newKey(0)
		const p0, p1 = "the old password", "the current password"
		o, _ := testOptions(t, "accept carries no anchors-lost trust")
		f := newVaultFolder(t)
		oldName := putKeyFile(t, f, 0, tv.keyFile(k1, 0, p0))
		mustOpen(t, f, Unlocker{Password: []byte(p0), VaultID: tv.ID}, o).Close()
		putKeyFile(t, f, 1, tv.keyFile(k1, 1, p1))
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		removeKeyFiles(t, f.Root(), oldName)
		kx := tv.newKey(0)
		planted := tv.keyFile(testKey{ID: k1.ID, Gen: 0, Key: kx.Key}, 9, p0)
		putKeyFile(t, f, 9, planted)
		spoilAnchors(t, o.StateRoot, tv.ID)
		v := mustOpen(t, f, Unlocker{Password: []byte(p0), VaultID: tv.ID}, o)
		defer v.Close()
		psum := sha256.Sum256(planted)
		if st := v.keys.files[psum]; st == nil || st.auth == nil {
			t.Fatal("the session opened with the old password did not authenticate the planted key file, so this case does not hold")
		}
		p, err := v.PlanAcceptFolder(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(p.Unreadable, func(k KeyFileIssue) bool { return k.KeyFile == wire.ObjectIDOf(planted) }) {
			t.Errorf("the plan lists %+v as key files to set aside, without the planted one, which the session opened with the old password authenticated (decision J40)", p.Unreadable)
		}
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(p1), VaultID: tv.ID}, p); err != nil {
			t.Fatalf("AcceptFolder with the current password: %v", err)
		}
		if st := v.Status(); len(st.Locked) > 0 || !asideSHAs(t, o.StateRoot, tv.ID)[psum] {
			t.Errorf("right after accepting, Status.Locked is %+v and the planted key file set aside %v; want nothing Locked, the planted file set aside (decision J40)", st.Locked, asideSHAs(t, o.StateRoot, tv.ID)[psum])
		}
		check := func(when string) {
			an := loadAnchors(t, o.StateRoot, tv.ID)
			if slices.ContainsFunc(an.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == psum }) {
				t.Errorf("%s: anchors records the planted key file, which the session opened with the old password trusted", when)
			}
			if it := v.KeyForKeychain(); it.Key == kx.Key {
				t.Errorf("%s: KeyForKeychain gives the planter's key under K1's id", when)
			}
		}
		check("right after accepting")
		if it := v.KeyForKeychain(); it.KeyID != k1.ID || it.Key != k1.Key {
			t.Errorf("right after accepting, KeyForKeychain gives key id %x, want K1's real key", it.KeyID)
		}
		mustRefresh(t, v)
		check("after the next refresh")
	})

	t.Run("anchors lost, the newest key file gone", func(t *testing.T) {
		a := newAcceptFixture(t, "accept plans the write-back over seeded anchors")
		const changed = "the changed password"
		fb := a.tv.keyFile(a.k1, 1, changed)
		nb := putKeyFile(t, a.f, 1, fb)
		mustRefresh(t, a.v)
		a.v.Close()
		spoilAnchors(t, a.o.StateRoot, a.tv.ID)
		removeKeyFiles(t, a.f.Root(), nb)
		a.v = mustOpen(t, a.s, a.pw(a.p1), a.o)
		p := a.plan()
		if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != a.k1.ID || p.WriteBack[0].FileGen != 1 || p.WriteBack[0].NoCopy {
			t.Errorf("with anchors lost and the newest key file gone, the plan's write-back is %+v; want K1's key file of fileGen 1, from its stored copy (decision J19)", p.WriteBack)
		}
		puts := a.puts()
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), p); err != nil {
			t.Fatalf("AcceptFolder with the newest password, anchors lost: %v", err)
		}
		if n := a.puts() - puts; n != 1 {
			t.Errorf("accepting made %d PutNew calls, want the one write-back", n)
		}
		if got := readFile(t, a.f.Root(), "keys/"+nb); !bytes.Equal(got, fb) {
			t.Error("the newest key file is not back in keys/ at its name")
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1, fb)
	})

	t.Run("anchors lost, a newer key file only in keys/", func(t *testing.T) {
		a := newAcceptFixture(t, "accept plans the write-back as step 2 makes it")
		a.v.Close()
		const changed = "the changed password"
		f1 := a.tv.keyFile(a.k1, 1, changed)
		putKeyFile(t, a.f, 1, f1)
		removeKeyFiles(t, a.f.Root(), a.n1)
		spoilAnchors(t, a.o.StateRoot, a.tv.ID)
		v := mustOpen(t, a.s, a.pw(changed), a.o)
		t.Cleanup(func() { v.Close() })
		a.v = v
		p := a.plan()
		if len(p.WriteBack) != 0 {
			t.Errorf("with anchors lost and K1's newest key file only in keys/, the plan's write-back is %+v; want none, as step 2 writes none (decision J39)", p.WriteBack)
		}
		if len(p.Unreadable)+p.UnreadableMore != 0 {
			t.Errorf("with anchors lost, the plan lists %+v and %d more as key files to set aside; want none, the owner's new key file being one step 1's pass authenticates (decision J53)", p.Unreadable, p.UnreadableMore)
		}
		puts := a.puts()
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), p); err != nil {
			t.Fatalf("AcceptFolder with the changed password, anchors lost: %v", err)
		}
		if n := a.puts() - puts; n != 0 {
			t.Errorf("accepting made %d PutNew calls, want none", n)
		}
		if st := a.v.Status(); len(st.Locked) > 0 || asideSHAs(t, a.o.StateRoot, a.tv.ID)[sha256.Sum256(f1)] {
			t.Errorf("after accepting, Status.Locked is %+v and the owner's new key file set aside %v; want nothing Locked and the file kept", st.Locked, asideSHAs(t, a.o.StateRoot, a.tv.ID)[sha256.Sum256(f1)])
		}
	})

	t.Run("anchors lost, a planted key file and the current one gone", func(t *testing.T) {
		tv := newTestVault(t, "accept plans past a planted key file")
		k1 := tv.newKey(0)
		const p0, p1 = "the old password", "the current password"
		o, _ := testOptions(t, "accept plans past a planted key file")
		f := newVaultFolder(t)
		s := newRecordingFolder(f)
		oldName := putKeyFile(t, f, 0, tv.keyFile(k1, 0, p0))
		mustOpen(t, f, Unlocker{Password: []byte(p0), VaultID: tv.ID}, o).Close()
		f1 := tv.keyFile(k1, 1, p1)
		curName := putKeyFile(t, f, 1, f1)
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		removeKeyFiles(t, f.Root(), oldName, curName)
		planted := tv.keyFile(testKey{ID: k1.ID, Gen: 0, Key: tv.newKey(0).Key}, 9, p0)
		putKeyFile(t, f, 9, planted)
		spoilAnchors(t, o.StateRoot, tv.ID)
		v := mustOpen(t, s, Unlocker{Password: []byte(p0), VaultID: tv.ID}, o)
		defer v.Close()
		if st := v.keys.files[sha256.Sum256(planted)]; st == nil || st.auth == nil {
			t.Fatal("the session opened with the old password did not authenticate the planted key file, so this case does not hold")
		}
		p, err := v.PlanAcceptFolder(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != k1.ID || p.WriteBack[0].FileGen != 1 {
			t.Errorf("the plan's write-back is %+v; want K1's key file of fileGen 1, the planted file not counting as K1's newest (decision J39)", p.WriteBack)
		}
		puts := countCalls(s.Calls(), "PutNew")
		if _, err := v.AcceptFolder(t.Context(), Unlocker{Password: []byte(p1), VaultID: tv.ID}, p); err != nil {
			t.Fatalf("AcceptFolder with the current password: %v", err)
		}
		if n := countCalls(s.Calls(), "PutNew") - puts; n != 1 {
			t.Errorf("accepting made %d PutNew calls, want the one write-back", n)
		}
		if got := readFile(t, f.Root(), "keys/"+curName); !bytes.Equal(got, f1) {
			t.Error("K1's key file of fileGen 1 is not back in keys/ at its name")
		}
	})

	t.Run("anchors and keyfiles both lost", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds anchors and keyfiles")
		a.v.Close()
		spoilAnchors(t, a.o.StateRoot, a.tv.ID)
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
		a.v = mustOpen(t, a.s, a.pw(a.p1), a.o)
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), a.plan()); err != nil {
			t.Fatalf("AcceptFolder with anchors and keyfiles both lost: %v", err)
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1)
		mustRefresh(t, a.v)
		notStopped(t, "after accepting", a.v)
	})

	t.Run("a durable file of a newer schema", func(t *testing.T) {
		a := newAcceptFixture(t, "accept refuses newer state")
		a.v.Close()
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, true)
		a.v = mustOpen(t, a.s, a.pw(a.p1), a.o)
		p := a.plan()
		before, puts := a.protected(), a.puts()
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); !errors.Is(err, state.ErrNewer) {
			t.Errorf("AcceptFolder with keyfiles of a newer schema gives %v, want an error wrapping state.ErrNewer", err)
		}
		wantKept(t, "newer state", before, a.protected())
		if n := a.puts(); n != puts {
			t.Errorf("newer state: %d PutNew calls, want none", n-puts)
		}
	})

	t.Run("a blind session, then the recorded file back", func(t *testing.T) {
		a := newAcceptFixture(t, "accept after a blind session")
		a.v.Close()
		spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
		if err := os.Remove(filepath.Join(a.f.Root(), "keys", a.n1)); err != nil {
			t.Fatal(err)
		}
		const changed = "a password changed elsewhere"
		fb := a.tv.keyFile(a.k1, 1, changed)
		putKeyFile(t, a.f, 1, fb)
		a.v = mustOpen(t, a.s, a.pw(changed), a.o)
		before, puts := a.protected(), a.puts()
		_, err := a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan())
		if !errors.Is(err, ErrUncheckable) {
			t.Errorf("AcceptFolder in a blind session gives %v, want ErrUncheckable", err)
		}
		wantKept(t, "a blind session", before, a.protected())
		if n := a.puts(); n != puts {
			t.Errorf("a blind session: %d PutNew calls, want none", n-puts)
		}
		plantFile(t, a.f.Root(), "keys/"+a.n1, a.f1)
		mustRefresh(t, a.v)
		_, err = a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan())
		if !errors.Is(err, ErrUncheckable) || !strings.Contains(err.Error(), "open the vault again") {
			t.Errorf("AcceptFolder in the same session once the recorded file is back gives %v, want ErrUncheckable telling to open the vault again", err)
		}
		a.v.Close()
		a.v = mustOpen(t, a.s, a.pw(changed), a.o)
		if _, err := a.v.AcceptFolder(t.Context(), a.pw(changed), a.plan()); err != nil {
			t.Fatalf("AcceptFolder after a reopen: %v", err)
		}
		keyStateOK(t, "after accepting", a.o.StateRoot, a.tv.ID, a.f1, fb)
		if got := readFile(t, a.f.Root(), "keys/"+a.n1); !bytes.Equal(got, a.f1) {
			t.Error("the recorded key file changed")
		}
	})
}
