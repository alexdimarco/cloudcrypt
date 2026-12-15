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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// keyFileAt is testVault.keyFile encoded at the floor floor, with minWriter
// written in the header (format.TestOnlyEncodeKeyFileWithMinWriter, design
// 4.10), so a test can make a key file below the test floor or one that
// this build may not write under.
func (v *testVault) keyFileAt(floor seal.Floor, minWriter uint16, k testKey, fileGen uint64, password string, edits ...func(*format.KeyFileSpec)) []byte {
	v.tb.Helper()
	vk, rk := k.Key, v.Recovery
	spec := &format.KeyFileSpec{
		VaultID: v.ID, KeyID: k.ID, KeyGen: k.Gen, FileGen: fileGen, Argon: testArgon,
		VaultKey: &vk, Password: []byte(password), RecoveryKey: &rk,
	}
	for _, edit := range edits {
		edit(spec)
	}
	b, err := format.TestOnlyEncodeKeyFileWithMinWriter(v.src, floor, spec, minWriter)
	if err != nil {
		v.tb.Fatalf("TestOnlyEncodeKeyFileWithMinWriter: %v", err)
	}
	return b
}

// openStatus opens the vault of s with u, which must succeed, and returns
// the session's Status; the session is closed when the test ends.
func openStatus(tb testing.TB, s store.Store, u Unlocker, o Options) (*Vault, Status) {
	tb.Helper()
	v := mustOpen(tb, s, u, o)
	tb.Cleanup(func() { v.Close() })
	return v, v.Status()
}

// TestKeyFileMinWriterStopsWrites checks the key-file half of the effective
// minWriter (F-189; design 4.10, 7.1 and 12 item 4): the highest minWriter
// among the key files of the vault that the device authenticated and whose
// key is not superseded. A key file of minWriter 2, which a build of level 1
// may not write under (format.TestOnlyEncodeKeyFileWithMinWriter makes it,
// M2-D37), sets Status.NeedsNewer.MinWriter to 2 and the stop
// StopNeedsNewerWriter, while the vault still opens and reads. Such a file
// of a key that a key replacement superseded does not (F-167), nor one of
// another vault in keys/ (F-171), and key files of minWriter 1, which this
// build writes, stop nothing. Slice 5 adds Commit's refusal and F-189's
// citation.
//
// Rules: F-167, F-171.
// Break it by: take the key-file half of minWriter over every authenticated
// file, superseded ones included.
func TestKeyFileMinWriterStopsWrites(t *testing.T) {
	tv, other := newTestVault(t, "min writer"), newTestVault(t, "min writer, another vault")
	k1, k2, kw := tv.newKey(0), tv.newKey(1), other.newKey(0)
	const p1, p2, pw = "the first password", "the second password", "another vault's password"
	if format.BuildLevel != 1 {
		t.Fatalf("this test assumes a build of level 1, not %d", format.BuildLevel)
	}
	f1 := tv.keyFileAt(testFloor, 1, k1, 0, p1)
	f1high := tv.keyFileAt(testFloor, 2, k1, 0, p1)
	f2 := tv.keyFileAt(testFloor, 1, k2, 1, p2, withHistory(k1))
	fw := other.keyFileAt(testFloor, 2, kw, 5, pw)
	type file struct {
		gen uint64
		b   []byte
	}
	for _, c := range []struct {
		name       string
		files      []file
		u          Unlocker
		want       uint16
		superseded bool // K1 must end superseded, as the case says
	}{
		{"a current key's key file of minWriter 2", []file{{0, f1high}}, Unlocker{Password: []byte(p1), VaultID: tv.ID}, 2, false},
		{"key files this build writes", []file{{0, f1}, {1, f2}}, Unlocker{Password: []byte(p2), VaultID: tv.ID}, 0, true},
		{"a superseded key's key file of minWriter 2", []file{{0, f1high}, {1, f2}}, Unlocker{Password: []byte(p2), VaultID: tv.ID}, 0, true},
		{"another vault's key file of minWriter 2", []file{{0, f1}, {5, fw}}, Unlocker{Password: []byte(p1), VaultID: tv.ID}, 0, false},
		{"another vault's key file of minWriter 2, joining", []file{{0, f1}, {5, fw}}, Unlocker{Password: []byte(p1)}, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "min writer "+c.name)
			f := newVaultFolder(t)
			for _, fl := range c.files {
				putKeyFile(t, f, fl.gen, fl.b)
			}
			v, st := openStatus(t, f, c.u, o)
			if st.NeedsNewer.MinWriter != c.want {
				t.Errorf("Status.NeedsNewer.MinWriter is %d, want %d", st.NeedsNewer.MinWriter, c.want)
			}
			if got := hasStop(st, StopNeedsNewerWriter); got != (c.want != 0) {
				t.Errorf("Status.Stops holds StopNeedsNewerWriter: %v, want %v", got, c.want != 0)
			}
			if v.Snapshot() == nil || v.Snapshot().ReportOnly() {
				t.Error("the session's view is missing or report-only; reading goes on")
			}
			if a := loadAnchors(t, o.StateRoot, tv.ID); slices.Contains(a.Superseded, k1.ID) != c.superseded {
				t.Fatalf("anchors records K1 as superseded: %v, want %v, so the case does not test what it says", !c.superseded, c.superseded)
			}
		})
	}
}

// lockedOnly reports whether st is Locked for reason by exactly the key
// files ids, in any order, and lists that reason's stop.
func lockedOnly(st Status, reason StopReason, ids ...wire.ObjectID) bool {
	var want []LockedFact
	for _, id := range ids {
		want = append(want, LockedFact{Reason: reason, KeyFile: id})
	}
	return sameLocked(st.Locked, want) && hasStop(st, reason) == (len(ids) > 0)
}

// TestLockedByHigherKeyGeneration checks that the device's current key
// generation is the smallest key generation among its authenticated, not
// superseded key files of its current keys (F-221; design 7.1, M2-D23), so
// that an extra key file of the current key that claims a huge key
// generation cannot hide a real newer key. The current key K2 has key
// generation 2. A holder of K2 writes a K2 key file that claims key
// generation 2^32 - 1 and fileGen 2^62, which authenticates and is recorded
// with those numbers (F-081). The owner's key replacement K3, of key
// generation 3 and fileGen 6, which this device cannot authenticate, then
// still Locks the vault ("new vault key"), though its fileGen is below the
// recorded mark, and is not recorded; reading goes on. Without K3's file,
// nothing Locks. Slice 6 adds F-224 with the hold.
//
// Rules: F-221, F-081.
// Break it by: compute the current key generation as the largest.
func TestLockedByHigherKeyGeneration(t *testing.T) {
	tv := newTestVault(t, "higher key generation")
	k2, k3 := tv.newKey(2), tv.newKey(3)
	huge := testKey{ID: k2.ID, Gen: 1<<32 - 1, Key: k2.Key}
	const p2, p3, holders = "the second password", "the third password", "the holder's password"
	f2 := tv.keyFile(k2, 5, p2)
	f2huge := tv.keyFile(huge, 1<<62, holders)
	f3 := tv.keyFile(k3, 6, p3, withHistory(k2))
	for _, withF3 := range []bool{true, false} {
		name := "with K3's key file"
		if !withF3 {
			name = "without K3's key file"
		}
		t.Run(name, func(t *testing.T) {
			o, _ := testOptions(t, "higher key generation "+name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 5, f2)
			putKeyFile(t, f, 1<<62, f2huge)
			var want []wire.ObjectID
			if withF3 {
				putKeyFile(t, f, 6, f3)
				want = append(want, wire.ObjectIDOf(f3))
			}
			v, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
			if !lockedOnly(st, StopLockedNewKey, want...) {
				t.Errorf("Status.Locked is %+v and Stops %+v; want Locked for a new key by %v only", st.Locked, st.Stops, want)
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if a.MarkFileGen != 1<<62 || a.MarkKeyGen != 1<<32-1 {
				t.Errorf("the marks are %d and %d; want those of the holder's authenticated key file, 2^62 and 2^32 - 1", a.MarkFileGen, a.MarkKeyGen)
			}
			if len(a.Entries) != 2 || slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k3.ID }) {
				t.Errorf("anchors holds %d entries; want K2's two key files and nothing of K3's", len(a.Entries))
			}
			if v.Snapshot().ReportOnly() {
				t.Error("the session's view is report-only; reading goes on while Locked")
			}
		})
	}
}

// TestForeignVaultKeyFilesIgnored checks that once a device has recorded
// its vault's id, it ignores key files of any other vault id for unlocking,
// recording, Locked, forks and minWriter (F-171; design 7.1 and 11.3). Beside
// the vault's own key file, keys/ holds a key file of another vault that
// claims fileGen 2^62, key generation 2^32 - 1 and minWriter 2, which this
// device cannot authenticate. Opening the vault, expecting it or joining,
// and refreshing, shows no Locked state and no stop, records nothing of the
// foreign file, leaves the marks and KeyForKeychain those of the vault's own
// key file, and shows no older vault. Slice 6 adds that it starts no hold.
//
// Rules: F-171.
// Break it by: drop the vault-id filter before the Locked check.
func TestForeignVaultKeyFilesIgnored(t *testing.T) {
	tv, other := newTestVault(t, "foreign vault"), newTestVault(t, "foreign vault, the other")
	k, kw := tv.newKey(0), other.newKey(1<<32-1)
	const password = "the vault's password"
	mine := tv.keyFile(k, 0, password)
	foreign := other.keyFileAt(testFloor, 2, kw, 1<<62, "the other vault's password")
	for _, u := range []struct {
		name string
		u    Unlocker
	}{
		{"expecting the vault", Unlocker{Password: []byte(password), VaultID: tv.ID}},
		{"joining", Unlocker{Password: []byte(password)}},
	} {
		t.Run(u.name, func(t *testing.T) {
			o, _ := testOptions(t, "foreign vault "+u.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, mine)
			putKeyFile(t, f, 1<<62, foreign)
			v, st := openStatus(t, f, u.u, o)
			if _, err := v.Refresh(t.Context()); err != nil {
				t.Fatalf("Refresh: %v", err)
			}
			for _, st := range []Status{st, v.Status()} {
				if len(st.Locked) != 0 || len(st.Stops) != 0 || st.OlderVault != nil || st.NeedsNewer.MinWriter != 0 {
					t.Errorf("Status shows Locked %+v, stops %+v, older vault %+v and minWriter %d; want none of them", st.Locked, st.Stops, st.OlderVault, st.NeedsNewer.MinWriter)
				}
			}
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if len(a.Entries) != 1 || a.Entries[0].KeyID != k.ID || a.MarkFileGen != 0 || a.MarkKeyGen != 0 {
				t.Errorf("anchors holds %d entries and marks %d and %d; want the vault's own key file alone, and its numbers", len(a.Entries), a.MarkFileGen, a.MarkKeyGen)
			}
			if item := v.KeyForKeychain(); item.VaultID != tv.ID || item.KeyID != k.ID || item.Key != k.Key {
				t.Errorf("KeyForKeychain gives vault %x and key %x; want the vault's own key", item.VaultID, item.KeyID)
			}
			if got := filesUnder(t, filepath.Join(o.StateRoot, "vaults")); slices.ContainsFunc(got, func(p string) bool { return !strings.HasPrefix(p, hex.EncodeToString(tv.ID[:])) }) {
				t.Errorf("the state root holds %q; want the state of the vault alone", got)
			}
		})
	}
}

// TestKeyForkCurrentKey checks KeyForKeychain during an unresolved key fork
// (F-085; design 5.1, 7.2): two devices each replaced the key K1, one with
// K2a and one with K2b, both of key generation 1 and both listing K1, so
// neither supersedes the other and both are current keys (F-213). The key
// M4 stores in the keychain is that of F-085's winner among the current
// keys' key files this device recorded: the file of the highest fileGen,
// ties broken by the larger SHA-256 of its bytes. Under the binding of a key
// id to its key (the owner's decision on question Q24 of the slice 4 plan),
// a device records a fork only when one call meets both branches: here a
// first Open with the recovery key, which both branches' key files wrap
// while F-076 refuses their password slots (F-083) [judgement: a test
// arrangement; F-070 has each replacement draw a recovery key of its own].
// Holding both keys:
//   - K2b's key file has the higher fileGen, whether K2b's key id is the
//     smaller or the larger: KeyForKeychain gives K2b's key;
//   - K2a's has the higher fileGen: KeyForKeychain gives K2a's key;
//   - the two files have one fileGen: KeyForKeychain gives the key of the
//     file with the larger SHA-256;
//
// and no older vault shows. A session opened with the losing key's keychain
// key holds no key of the winner: KeyForKeychain gives no key rather than
// the loser's [judgement], and the winner's key file, recorded and present,
// still counts as present, so no older vault shows. A session opened with
// the winner's keychain key gives the winner's key. Before the fork, with
// K2a's key file alone, KeyForKeychain gives K2a's key, on another device's
// state.
//
// Before the binding, this device recorded K2a's key file in an earlier
// session, then opened with K2b's password; Open with a fork branch's
// password after the other branch was recorded is now refused
// (TestKeyForkLateBranchRefused).
//
// The engine finds F-085's winner itself, in keyPass.decide, from the
// entries it recorded, and never calls format.KeyForkWinner, which compares
// two opened files; the line below names where the comparison is (finding
// fit/fork-break-line-names-absent-call of the review of slice 4's part A).
//
// Rules: F-085.
// Break it by: in keyPass.decide, choose the winner by key id instead of by
// fileGen and the SHA-256 of the file's bytes.
func TestKeyForkCurrentKey(t *testing.T) {
	tv := newTestVault(t, "key fork")
	k1 := tv.newKey(0)
	// Two keys of generation 1, low the one with the smaller key id.
	low, high := tv.newKey(1), tv.newKey(1)
	if bytes.Compare(low.ID[:], high.ID[:]) > 0 {
		low, high = high, low
	}
	const p1 = "the first password"
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	// fork is one case: the key files of K2a and K2b, whose password slots
	// F-076 refuses, each listing K1, and the winner of F-085.
	type fork struct {
		name       string
		k2a, k2b   testKey
		genA, genB uint64
		fa, fb     []byte
		winner     testKey
	}
	newFork := func(name string, k2a, k2b testKey, genA, genB uint64, winner testKey) fork {
		return fork{name, k2a, k2b, genA, genB,
			tv.keyFileAt(lowFloor, 1, k2a, genA, "device A's password", below, withHistory(k1)),
			tv.keyFileAt(lowFloor, 1, k2b, genB, "device B's password", below, withHistory(k1)), winner}
	}
	cases := []fork{
		newFork("K2b newer, with the smaller key id", high, low, 1, 2, low),
		newFork("K2b newer, with the larger key id", low, high, 1, 2, high),
		newFork("K2a newer", low, high, 2, 1, low),
	}
	// For a tie of fileGens, the winner is the key whose file has the
	// larger SHA-256.
	tie := newFork("one fileGen, the larger SHA-256", low, high, 1, 1, high)
	if a, b := sha256.Sum256(tie.fa), sha256.Sum256(tie.fb); bytes.Compare(a[:], b[:]) > 0 {
		tie.winner = low
	}
	cases = append(cases, tie)
	rk := Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "key fork "+c.name)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
			putKeyFile(t, f, c.genA, c.fa)
			before, _ := testOptions(t, "key fork before "+c.name)
			v, _ := openStatus(t, f, rk, before)
			if item := v.KeyForKeychain(); item.KeyID != c.k2a.ID || item.Key != c.k2a.Key || item.VaultID != tv.ID {
				t.Errorf("before the fork, KeyForKeychain gives key %x; want K2a's, %x", item.KeyID, c.k2a.ID)
			}
			v.Close()
			putKeyFile(t, f, c.genB, c.fb)
			v, st := openStatus(t, f, rk, o)
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if !recordsKey(a, c.k2a) || !recordsKey(a, c.k2b) || !sameIDs(a.Superseded, [][16]byte{k1.ID}) {
				t.Fatalf("anchors records K2a's key file: %v, K2b's: %v, and %x as superseded; want both, and K1 alone, so the fork is unresolved",
					recordsKey(a, c.k2a), recordsKey(a, c.k2b), a.Superseded)
			}
			want := KeychainItem{VaultID: tv.ID, KeyID: c.winner.ID, Key: c.winner.Key}
			if item := v.KeyForKeychain(); item != want {
				t.Errorf("holding both keys, KeyForKeychain gives key %x; want the winner's, %x", item.KeyID, want.KeyID)
			}
			if st.OlderVault != nil {
				t.Errorf("Status shows an older vault (%+v); both forks' key files are present", st.OlderVault)
			}
			v.Close()
			loser := c.k2a
			if c.winner == c.k2a {
				loser = c.k2b
			}
			v, st = openStatus(t, f, Unlocker{VaultKey: &loser.Key, KeyID: loser.ID, VaultID: tv.ID}, o)
			if item := v.KeyForKeychain(); item != (KeychainItem{}) {
				t.Errorf("with the losing key's keychain key alone, KeyForKeychain gives key %x; want none", item.KeyID)
			}
			if st.OlderVault != nil {
				t.Errorf("with the losing key alone, Status shows an older vault (%+v); the winner's key file, recorded and present, counts", st.OlderVault)
			}
			v.Close()
			v, _ = openStatus(t, f, Unlocker{VaultKey: &c.winner.Key, KeyID: c.winner.ID, VaultID: tv.ID}, o)
			if item := v.KeyForKeychain(); item != want {
				t.Errorf("with the winner's keychain key, KeyForKeychain gives key %x; want the winner's", item.KeyID)
			}
			v.Close()
		})
	}
}

// patchU64 returns a copy of b with the big-endian u64 at off set to x, as a
// key file's fileGen is written (F-051).
func patchU64(b []byte, off int, x uint64) []byte {
	b = bytes.Clone(b)
	binary.BigEndian.PutUint64(b[off:], x)
	return b
}

// fileGenAt is the offset of a key file's fileGen (section 4's header
// table).
const fileGenAt = 44

// mustRefresh refreshes v, failing the test on an error.
func mustRefresh(tb testing.TB, v *Vault) {
	tb.Helper()
	if _, err := v.Refresh(tb.Context()); err != nil {
		tb.Fatalf("Refresh: %v", err)
	}
}

// TestLockedByUnreadableNewerKeyFile checks F-082's half of Locked, by
// fileGen (design 7.1 and 11.3): on the other side of a key fork, another
// device replaced K1 with its own key K2b, of the same key generation as
// this device's K2a, in a key file of a higher fileGen. This device cannot
// authenticate that file, whose unverified fileGen is above the recorded
// mark while its key generation equals the current one: the vault is
// Locked ("new vault key") by that file alone, and nothing of it is
// recorded (F-081), the entries and marks staying those of the key files
// this device authenticated. Reading goes on: the session's view is not
// report-only. A refresh keeps the Locked state, and once that file has
// left keys/, a refresh ends it. That merged segments still read waits for
// the merge (the slice 4 plan's sub-steps 7 and 10); slice 5 adds that
// Commit writes nothing, and F-082's citation.
//
// Rules: F-081.
// Break it by: compare only the unverified key generation with the current
// one when deciding Locked.
func TestLockedByUnreadableNewerKeyFile(t *testing.T) {
	tv := newTestVault(t, "unreadable newer key file")
	k1, k2a, k2b := tv.newKey(0), tv.newKey(1), tv.newKey(1)
	const p1, pa, pb = "the first password", "this device's password", "the other device's password"
	o, _ := testOptions(t, "unreadable newer key file")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	putKeyFile(t, f, 1, tv.keyFile(k2a, 1, pa, withHistory(k1)))
	newer := tv.keyFile(k2b, 2, pb, withHistory(k1))
	name := putKeyFile(t, f, 2, newer)
	v, st := openStatus(t, f, Unlocker{Password: []byte(pa), VaultID: tv.ID}, o)
	if !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(newer)) {
		t.Errorf("at Open, Status.Locked is %+v and Stops %+v; want Locked for a new key by the other device's key file alone", st.Locked, st.Stops)
	}
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if a.MarkFileGen != 1 || a.MarkKeyGen != 1 || slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k2b.ID }) {
		t.Errorf("anchors holds marks %d and %d and %d entries; want this device's marks, 1 and 1, and nothing of K2b's key file", a.MarkFileGen, a.MarkKeyGen, len(a.Entries))
	}
	if v.Snapshot().ReportOnly() {
		t.Error("the session's view is report-only; reading goes on while Locked")
	}
	mustRefresh(t, v)
	if st := v.Status(); !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(newer)) {
		t.Errorf("after a refresh, Status.Locked is %+v; want the other device's key file alone", st.Locked)
	}
	if err := os.Remove(filepath.Join(f.Root(), "keys", name)); err != nil {
		t.Fatal(err)
	}
	mustRefresh(t, v)
	if st := v.Status(); len(st.Locked) != 0 || len(st.Stops) != 0 {
		t.Errorf("once the file left keys/, Status.Locked is %+v and Stops %+v; want none", st.Locked, st.Stops)
	}
}

// belowFloor are Argon2id numbers below the test floor (F-075, F-076), and
// lowFloor a floor that lets a test write them.
var (
	belowFloor = seal.ArgonParams{MemoryKiB: 8, Passes: 1, Lanes: 1}
	lowFloor   = seal.TestOnlyFloor(8, 1)
)

// TestBelowFloorKeyFileNotRecorded checks that a key file whose password
// slot F-076 refused, its Argon2id numbers being below this build's floor,
// is not recorded until the recovery key authenticates it, after which
// F-081 applies to it like any other (F-083; design 7.1 and the RC-2 note
// beside the main design's 6.2; SC-04). A device holds the key K1 from K1's
// key file at the floor, and keys/ also holds a key file of K1 below the
// floor:
//   - opened with the password, the device does not record the below-floor
//     file, though it holds its key, and when that file's fileGen is above
//     the mark it Locks the vault with the weaker-settings reason (F-191's
//     state, whose text is M4's);
//   - opened with the recovery key, which opens that file's recovery slot,
//     whether it is the newest key file or an older one, the device records
//     it: its entry, its copy, and the marks it raises;
//   - opened with the password again, the recorded file Locks nothing and is
//     recorded once.
//
// Rules: F-083, F-081, F-076.
// Scenario: SC-04.
// Break it by: record such a file from its unverified header (design 11.2's
// break).
func TestBelowFloorKeyFileNotRecorded(t *testing.T) {
	tv := newTestVault(t, "below floor")
	k1 := tv.newKey(0)
	const password, weak = "the password", "a password under weak settings"
	for _, c := range []struct {
		name            string
		floorGen, below uint64 // the fileGens of the two key files
	}{
		{"the below-floor key file newest", 0, 1},
		{"the below-floor key file older", 1, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "below floor "+c.name)
			f := newVaultFolder(t)
			atFloor := tv.keyFile(k1, c.floorGen, password)
			low := tv.keyFileAt(lowFloor, 1, k1, c.below, weak, func(s *format.KeyFileSpec) { s.Argon = belowFloor })
			if kf, err := format.ParseKeyFile(low, testFloor); err != nil || kf.PasswordRefused() == nil {
				t.Fatalf("the low key file parses with %v and its password slot is not refused", err)
			}
			putKeyFile(t, f, c.floorGen, atFloor)
			putKeyFile(t, f, c.below, low)
			lowSum := sha256.Sum256(low)
			recorded := func(a *state.Anchors) bool {
				return slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == lowSum })
			}

			_, st := openStatus(t, f, Unlocker{Password: []byte(password), VaultID: tv.ID}, o)
			a := loadAnchors(t, o.StateRoot, tv.ID)
			if recorded(a) || len(a.Entries) != 1 || a.MarkFileGen != c.floorGen {
				t.Errorf("after the password, anchors holds %d entries (the below-floor one: %v) and mark %d; want the key file at the floor alone", len(a.Entries), recorded(a), a.MarkFileGen)
			}
			var wantLocked []wire.ObjectID
			if c.below > c.floorGen {
				wantLocked = append(wantLocked, wire.ObjectIDOf(low))
			}
			if !lockedOnly(st, StopLockedWeakerSettings, wantLocked...) {
				t.Errorf("after the password, Status.Locked is %+v; want the weaker-settings reason for %v", st.Locked, wantLocked)
			}

			_, st = openStatus(t, f, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o)
			a = loadAnchors(t, o.StateRoot, tv.ID)
			if !recorded(a) || len(a.Entries) != 2 || a.MarkFileGen != max(c.floorGen, c.below) {
				t.Errorf("after the recovery key, anchors holds %d entries (the below-floor one: %v) and mark %d; want both key files", len(a.Entries), recorded(a), a.MarkFileGen)
			}
			if !slices.ContainsFunc(keyFileCopies(t, o.StateRoot, tv.ID), func(b []byte) bool { return bytes.Equal(b, low) }) {
				t.Error("after the recovery key, keyfiles holds no copy of the below-floor key file")
			}
			if len(st.Locked) != 0 {
				t.Errorf("after the recovery key, Status.Locked is %+v; want none", st.Locked)
			}

			_, st = openStatus(t, f, Unlocker{Password: []byte(password), VaultID: tv.ID}, o)
			if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Entries) != 2 {
				t.Errorf("after the password again, anchors holds %d entries; want 2", len(a.Entries))
			}
			if len(st.Locked) != 0 {
				t.Errorf("after the password again, Status.Locked is %+v; want none", st.Locked)
			}
		})
	}
}

// keyFileCopies returns the copies keyfiles holds in this device's state of
// vault under root, read without writing.
func keyFileCopies(tb testing.TB, root string, vault [16]byte) [][]byte {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	k, err := d.LoadKeyFiles()
	if err != nil {
		tb.Fatal(err)
	}
	return k.Files
}

// TestSupersessionCycle checks supersession in rounds (the slice 4 plan's
// S4-8 and decision Q18, with the notes beside F-213 and design 7.2): F-213
// supersedes a key through files that are themselves not superseded, which
// leaves key files that list each other undefined, and a pass that let every
// such listing count would leave no current key for good, since a device
// never drops a superseded key. So the device trusts the current keys its
// state records, or, recording none, the key its unlocker opened, and an
// edge into a trusted key never counts from a key that the trusted key's
// own files reach. A holder of the current key K2 writes:
//   - a K2 key file that lists a key K9 it made, and a K9 key file that lists
//     K2, both with their real keys: K2 stays current and K9 is superseded;
//   - a ring, K2's key file listing K8, K8's listing K9 and K9's listing K2:
//     K2 stays current, and K8 and K9 are superseded;
//
// whether this device recorded K2 before the files arrived, or meets them
// all at once when it joins with K2's password. Superseded keys are
// recorded, and retirements come from the current key's files only, so the
// key K2's file lists is recorded as retired, and neither K2 nor a key that
// only a superseded key's file lists is (F-214's text, cited by slice 6). A
// later real replacement, K3, whose key file lists K2, still supersedes K2.
//
// Rules: F-213, F-167.
// Break it by: let an edge into a trusted key count whatever that key's
// files reach.
func TestSupersessionCycle(t *testing.T) {
	tv := newTestVault(t, "supersession cycle")
	k2, k8, k9, k3 := tv.newKey(2), tv.newKey(8), tv.newKey(9), tv.newKey(3)
	const p2, p3, holders = "the second password", "the third password", "the holder's password"
	f2 := tv.keyFile(k2, 0, p2)
	type file struct {
		gen uint64
		b   []byte
	}
	for _, c := range []struct {
		name         string
		files        []file
		sup, retired []testKey
	}{
		{"a pair", []file{
			{1, tv.keyFile(k2, 1, holders, withHistory(k9))},
			{2, tv.keyFile(k9, 2, holders, withHistory(k2))},
		}, []testKey{k9}, []testKey{k9}},
		{"a ring of three", []file{
			{1, tv.keyFile(k2, 1, holders, withHistory(k8))},
			{2, tv.keyFile(k8, 2, holders, withHistory(k9))},
			{3, tv.keyFile(k9, 3, holders, withHistory(k2))},
		}, []testKey{k8, k9}, []testKey{k8}},
	} {
		for _, joining := range []bool{false, true} {
			name := c.name + ", K2 recorded before"
			if joining {
				name = c.name + ", joining"
			}
			t.Run(name, func(t *testing.T) {
				o, _ := testOptions(t, "supersession cycle "+name)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, f2)
				if !joining {
					mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
				}
				for _, fl := range c.files {
					putKeyFile(t, f, fl.gen, fl.b)
				}
				v, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
				a := loadAnchors(t, o.StateRoot, tv.ID)
				var want [][16]byte
				for _, k := range c.sup {
					want = append(want, k.ID)
				}
				if !sameIDs(a.Superseded, want) {
					t.Errorf("anchors records %x as superseded; want %x, K2 staying current", a.Superseded, want)
				}
				var wantRetired [][16]byte
				for _, k := range c.retired {
					wantRetired = append(wantRetired, k.ID)
				}
				if !sameIDs(a.Retired, wantRetired) {
					t.Errorf("anchors records %x as retired; want %x, never the current key K2", a.Retired, wantRetired)
				}
				if item := v.KeyForKeychain(); item.KeyID != k2.ID {
					t.Errorf("KeyForKeychain gives key %x; want K2's", item.KeyID)
				}
				if len(st.Locked) != 0 || st.OlderVault != nil {
					t.Errorf("Status shows Locked %+v and an older vault %+v; want neither", st.Locked, st.OlderVault)
				}
				v.Close()

				putKeyFile(t, f, 4, tv.keyFile(k3, 4, p3, withHistory(k2)))
				v, _ = openStatus(t, f, Unlocker{Password: []byte(p3), VaultID: tv.ID}, o)
				if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k2.ID) || slices.Contains(a.Superseded, k3.ID) {
					t.Errorf("after the replacement K3, anchors records %x as superseded; want K2 among them and not K3", a.Superseded)
				}
				if item := v.KeyForKeychain(); item.KeyID != k3.ID {
					t.Errorf("after the replacement K3, KeyForKeychain gives key %x; want K3's", item.KeyID)
				}
			})
		}
	}
}

// sameIDs reports whether got and want hold the same ids, in any order.
func sameIDs(got, want [][16]byte) bool {
	if len(got) != len(want) {
		return false
	}
	for _, id := range want {
		if !slices.Contains(got, id) {
			return false
		}
	}
	return true
}

// TestSupersessionReachSkipsSupersededKeys checks what counts in the reach
// of S4-8 (the slice 4 plan's 4.3; the notes beside F-213 and the M2
// design's 7.2): the listings of key files whose key this device's state
// does not record as superseded, whatever the session still holds of a
// recorded key file of a key that became superseded during it, so that what
// the session still holds of such a key file changes nothing a pass
// supersedes (finding
// slim-superseded-files-change-s48-reach of the second fix round of the
// review of slice 4's part A). During a key fork, this device records K and
// Y as current keys, met in one pass, as the binding of a key id to its key
// (the owner's decision on question Q24 of the slice 4 plan) has a device
// record a fork: a first Open with the recovery key, which both their first
// key files wrap while F-076 refuses their password slots (F-083), where
// before the binding the session opened with K's password and Unlock with
// Y's made Y a second current key; then it records a K key file that lists
// Y and a Y key file that lists K, which cannot supersede each other
// (S4-8). The owner's
// replacement T, whose key file lists K, supersedes K, and T and Y stay
// current, while the session still holds K's recorded key file whole, its
// listing of Y included. Then a Y key file that lists T with T's key
// arrives. K is superseded, so its listing of Y does not put Y in the reach
// of T's own key files, and the new file supersedes T (F-213's first
// sentence, F-167): in the session's refresh, as in a new session opened
// with Y's password, which then records nothing more.
//
// Rules: F-213, F-167.
// Break it by: build the reach of rounds() from every edge, those from keys
// this device's state records as superseded included.
func TestSupersessionReachSkipsSupersededKeys(t *testing.T) {
	tv := newTestVault(t, "supersession reach")
	k, y, tk := tv.newKey(0), tv.newKey(0), tv.newKey(1)
	const pk, py, pt = "K's password", "Y's password", "T's password"
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	o, _ := testOptions(t, "supersession reach")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFileAt(lowFloor, 1, k, 0, pk, below))
	putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, y, 1, py, below))
	v := mustOpen(t, f, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o)
	defer v.Close()
	putKeyFile(t, f, 2, tv.keyFile(k, 2, pk, withHistory(y)))
	putKeyFile(t, f, 3, tv.keyFile(y, 3, py, withHistory(k)))
	mustRefresh(t, v)
	if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Superseded) != 0 || len(a.Entries) != 4 {
		t.Fatalf("during the fork, anchors records %x as superseded and %d entries; want none and 4", a.Superseded, len(a.Entries))
	}
	putKeyFile(t, f, 4, tv.keyFile(tk, 4, pt, withHistory(k)))
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(pt), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with T's password: %v", err)
	}
	if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Superseded, [][16]byte{k.ID}) || len(a.Entries) != 5 {
		t.Fatalf("after the replacement T, anchors records %x as superseded and %d entries; want K alone and 5", a.Superseded, len(a.Entries))
	}

	putKeyFile(t, f, 5, tv.keyFile(y, 5, py, withHistory(tk)))
	mustRefresh(t, v)
	want := [][16]byte{k.ID, tk.ID}
	s := loadAnchors(t, o.StateRoot, tv.ID)
	if !sameIDs(s.Superseded, want) {
		t.Errorf("after Y's key file that lists T, the session's refresh records %x as superseded; want K and T", s.Superseded)
	}
	v.Close()

	openStatus(t, f, Unlocker{Password: []byte(py), VaultID: tv.ID}, o)
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if !sameIDs(a.Superseded, want) {
		t.Errorf("a new session records %x as superseded; want K and T", a.Superseded)
	}
	if !sameIDs(a.Retired, s.Retired) || len(a.Entries) != len(s.Entries) || a.MarkFileGen != s.MarkFileGen || a.MarkKeyGen != s.MarkKeyGen {
		t.Errorf("a new session records retired %x, %d entries and marks %d and %d; want what the session's refresh recorded, %x, %d, %d and %d",
			a.Retired, len(a.Entries), a.MarkFileGen, a.MarkKeyGen, s.Retired, len(s.Entries), s.MarkFileGen, s.MarkKeyGen)
	}
}

// TestKeyRingHistoryCandidates checks the key ring (design 7.2, M2-D42; the
// slice 4 plan's 4.2 and Rule E): keys come from the history blocks of the
// authenticated key files of keys not superseded (F-064), each tried, and a
// key under which a key file of its id authenticates is proven (F-073) and
// wins over the other candidates:
//   - two key files of the current key K2 give two keys for K1, a wrong one
//     and the right one: K1's key file authenticates under the right one,
//     which is proven and tried first, and the wrong one stays a candidate;
//   - nine key files of K2 each give a different key for an id with no key
//     file to try them on: the ring keeps 8 unproven candidates and counts
//     the ninth, those of the key file the person's password opened ranking
//     first, then the rest in the order first seen;
//   - nine key files of K2 give eight wrong keys for K1, then the right one,
//     opened with K2's keychain key: every candidate is tried on K1's key
//     file before the cap applies, so the ninth is proven and kept;
//   - a key that only a superseded key's key file lists is no candidate: a
//     holder of the old key K1 lists a key K7 it made in a K1 key file, and
//     K7's key file then stays unreadable and Locks the vault, rather than
//     making K7 a current key (F-213).
//
// That a ninth candidate that opens a frame of a segment waiting for its
// key is proven and kept is the slice 4 plan's 4.2 "segment half", which
// is not built: the main Claude session's decision C1 of 2026-12-14 holds
// it until M7, with the plan's question Q32 (b), since it would change which
// keys the device trusts; a candidate that opens a segment or a frame is
// used and not made proven.
//
// Rules: F-064, F-073, F-213.
// Break it by: keep only the first history key seen for an id.
func TestKeyRingHistoryCandidates(t *testing.T) {
	tv := newTestVault(t, "history candidates")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	f1 := tv.keyFile(k1, 0, p1)
	// wrongKey returns a key for id that is not its key.
	wrongKey := func(id [16]byte) testKey {
		k := tv.newKey(0)
		return testKey{ID: id, Gen: 0, Key: k.Key}
	}

	t.Run("two keys for one id", func(t *testing.T) {
		o, _ := testOptions(t, "history candidates two keys")
		f := newVaultFolder(t)
		wrong := wrongKey(k1.ID)
		putKeyFile(t, f, 0, f1)
		putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(wrong)))
		putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2, withHistory(k1)))
		v, _ := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		proven, cands := v.ring.held(k1.ID)
		if len(proven) != 1 || proven[0] != k1.Key || len(cands) != 1 || cands[0] != wrong.Key {
			t.Errorf("the ring holds %d proven keys and %d candidates for K1; want K1's own key proven and the wrong one a candidate", len(proven), len(cands))
		}
		if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k1.ID) {
			t.Error("K1 is not superseded, though K2's key file lists its right key")
		}
	})

	t.Run("at most 8 candidates, the password's file first", func(t *testing.T) {
		o, _ := testOptions(t, "history candidates cap")
		f := newVaultFolder(t)
		y := tv.newKey(0)
		var keys []seal.Key
		for gen := uint64(1); gen <= 9; gen++ {
			w := wrongKey(y.ID)
			keys = append(keys, w.Key)
			putKeyFile(t, f, gen, tv.keyFile(k2, gen, p2, withHistory(w)))
		}
		v, _ := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		proven, cands := v.ring.held(y.ID)
		// The password opens the key file of fileGen 9 (F-077), whose
		// candidate ranks first; of the others, the first seven seen stay.
		want := append([]seal.Key{keys[8]}, keys[:7]...)
		if len(proven) != 0 || !slices.Equal(cands, want) {
			t.Errorf("the ring holds %d proven keys and candidates %x; want the password's file's key, then the first seven", len(proven), cands)
		}
		if v.ring.dropped != 1 {
			t.Errorf("the ring counts %d candidates past the cap; want 1", v.ring.dropped)
		}
	})

	t.Run("the ninth candidate opens a key file", func(t *testing.T) {
		o, _ := testOptions(t, "history candidates ninth")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, f1)
		for gen := uint64(1); gen <= 8; gen++ {
			putKeyFile(t, f, gen, tv.keyFile(k2, gen, p2, withHistory(wrongKey(k1.ID))))
		}
		putKeyFile(t, f, 9, tv.keyFile(k2, 9, p2, withHistory(k1)))
		v, _ := openStatus(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
		proven, cands := v.ring.held(k1.ID)
		if len(proven) != 1 || proven[0] != k1.Key || len(cands) != 8 {
			t.Errorf("the ring holds %d proven keys and %d candidates for K1; want K1's own key proven and 8 candidates", len(proven), len(cands))
		}
		if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k1.ID) {
			t.Error("K1 is not superseded, though a key file of K2 lists its right key")
		}
	})

	t.Run("no candidate from a superseded key's file", func(t *testing.T) {
		o, _ := testOptions(t, "history candidates superseded source")
		f := newVaultFolder(t)
		k7 := tv.newKey(5)
		putKeyFile(t, f, 0, f1)
		putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		putKeyFile(t, f, 7, tv.keyFile(k1, 7, "the holder's password", withHistory(k7)))
		f7 := tv.keyFile(k7, 8, "the holder's password")
		putKeyFile(t, f, 8, f7)
		v, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		if proven, cands := v.ring.held(k7.ID); len(proven)+len(cands) != 0 {
			t.Errorf("the ring holds %d keys for K7, which only a superseded key's file lists; want none", len(proven)+len(cands))
		}
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k7.ID }) || a.MarkFileGen != 1 {
			t.Errorf("anchors records K7's key file or mark %d; want neither K7 nor its numbers", a.MarkFileGen)
		}
		if !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(f7)) {
			t.Errorf("Status.Locked is %+v; want K7's key file alone, which this device cannot authenticate", st.Locked)
		}
	})
}

// TestKeyRowKeepsOnlyWhatDecisionsRead checks that a row of keys/ keeps of
// a key file's unverified header only what a decision reads, so that a
// keys/ that someone filled costs each row a size no file chooses (the
// slice 4 plan's 2.3, R8 and S4-11; finding key-row-keeps-feature-lists of
// the review of slice 4's part A): the vault id, by which key files are
// grouped and others ignored (F-171); the key id, fileGen and key
// generation, which choose what is tried and what Locks; minWriter; and the
// Argon2id numbers by which F-077 caps a password attempt. Junk planted
// with no key, a real key file's bytes with 16 optional feature names of 32
// bytes spliced into its header, passes F-074's steps 1 to 3; its row keeps
// the header's numbers and neither feature list, and a row holds no slice
// and no map at all.
//
// Rules: F-074, F-077, F-171.
// Break it by: keep the unverified header's feature lists in keyRow.
func TestKeyRowKeepsOnlyWhatDecisionsRead(t *testing.T) {
	tv := newTestVault(t, "key row")
	b := tv.keyFile(tv.newKey(0), 7, "a password")
	if b[83] != 0 || b[84] != 0 {
		t.Fatalf("the key file's feature lists hold %d and %d names; want none, so the junk can splice names in at bytes 83 and 84", b[83], b[84])
	}
	opt := []byte{16}
	for i := range 16 {
		name := fmt.Sprintf("feature-%02d-%s", i, strings.Repeat("x", 21))
		opt = append(append(opt, byte(len(name))), name...)
	}
	junk := slices.Concat(b[:84], opt, b[85:])
	kf, err := format.ParseKeyFile(junk, testFloor)
	if err != nil || len(kf.Unverified.Optional) != 16 {
		t.Fatalf("the junk parses with %v and %d optional feature names; want no error and 16", err, len(kf.Unverified.Optional))
	}
	f := newVaultFolder(t)
	plantFile(t, f.Root(), format.KeyFilePath(7, wire.ObjectIDOf(junk)), junk)
	rows, _, err := readKeys(t.Context(), f, testFloor, newKeyKeeper(defaultTableCaps().keyRows, nil, [16]byte{}, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].class != keyParsed {
		t.Fatalf("keys/ reads as %d rows; want the junk's, parsed", len(rows))
	}
	h, r := kf.Unverified, rows[0].hdr
	if r.VaultID != h.VaultID || r.KeyID != h.KeyID || r.FileGen != h.FileGen || r.KeyGen != h.KeyGen || r.MinWriter != h.MinWriter || r.Argon != h.Argon {
		t.Errorf("the row keeps vault %x, key %x, fileGen %d, key generation %d, minWriter %d and Argon2id %+v; want the junk's header's", r.VaultID, r.KeyID, r.FileGen, r.KeyGen, r.MinWriter, r.Argon)
	}
	if path := listIn(reflect.TypeOf(keyRow{}), "keyRow"); path != "" {
		t.Errorf("a row of keys/ holds %s, a list whose length a planted file chooses; want none", path)
	}
}

// listIn returns the path of the first slice or map that a value of type t
// holds, itself or in an array or a struct it holds, or "" when it holds
// none.
func listIn(t reflect.Type, path string) string {
	switch t.Kind() {
	case reflect.Slice, reflect.Map:
		return path
	case reflect.Array:
		return listIn(t.Elem(), path+"[]")
	case reflect.Struct:
		for i := range t.NumField() {
			if p := listIn(t.Field(i).Type, path+"."+t.Field(i).Name); p != "" {
				return p
			}
		}
	}
	return ""
}

// TestKeyFileChainCostLinear checks that what a key-file pass does grows
// with the key files it authenticates times their history entries, not with
// the square of a chain of key files that each list the next one's key
// (finding chain-authentication-quadratic of the review of slice 4's part
// A): a key file that authenticates gives its history keys to try at once,
// so each key file is read again once per new key of its id, and no step of
// the pass reads every history block again for each link of a chain. A
// holder of the current key K2, past a file budget of 1, writes a K2 key
// file that lists a key C1 it made, a key file of C1 that lists C2, and so
// on, each listing 31 more keys it made, for chains of 40 and 80 key files;
// past the budget the chain is never recorded, so each new session walks it
// again. The pass of a new session opened with K2's saved key reads at most
// 8 history entries per key file and history entry of the chain, and each
// key file at most twice, and the longer chain costs it at most 2.5 times
// the shorter one's history entries.
//
// Two more steps of the pass follow such a chain, and are bounded the same
// way (finding chain-cost-test-misses-vouching-and-cascade of the second
// fix round of that review). Past the budget, K2's key file that lists C1
// is left unrecorded, so the cascade (plan, step 5) leaves the chain's key
// files over link by link: it visits at most 8 edges per key file of the
// chain, and the longer chain costs it at most 2.5 times the shorter one's
// edge visits. Within the plan's budget, K2's key file that lists C1 is
// recorded, the chain's keys are superseded and their key files recorded
// nowhere (Rule A), and the vouching (plan, step 6) follows the chain from
// that recorded file. The same chains, there
// with the fileGens of their key files falling along the chain, so that the
// chain runs against the order in which the pass takes its files (their
// names, by fileGen here), keep every bound above, and Status counts the
// chain's key files as a superseded key's, none past the budget.
//
// Rules: F-064, F-073.
// Break it by: do any of three steps of the pass in rounds, each round
// reading again what the rounds before it read: authenticate, each round
// taking as candidates the history keys of every key file authenticated
// before it, so a chain authenticates one key file a round and each round
// reads every history block again; unvouched, each round reading the history
// of every key file that may vouch until a round vouches for no new key, so
// a chain within the budget whose fileGens fall is vouched for one key a
// round; or cascade, each round counting every edge again until a round
// leaves no new key file over, so a chain past the budget is left over one
// key file a round.
func TestKeyFileChainCostLinear(t *testing.T) {
	const h = 32
	tv := newTestVault(t, "key file chain")
	k2 := tv.newKey(1)
	for _, within := range []bool{false, true} {
		where := "past the budget"
		if within {
			where = "within the budget, fileGens falling"
		}
		scans, visits := map[int]int{}, map[int]int{}
		for _, n := range []int{40, 80} {
			o, _ := testOptions(t, fmt.Sprint("key file chain ", where, " ", n))
			if !within {
				o = withBudget(o, func(b *keyBudget) { b.files = 1 })
			}
			o, counts := withPassCounts(o)
			f := newVaultFolder(t)
			putKeyFile(t, f, 1, tv.keyFile(k2, 1, "the second password"))
			mustOpen(t, f, Unlocker{Password: []byte("the second password"), VaultID: tv.ID}, o).Close()
			chain := make([]testKey, n)
			for i := range chain {
				chain[i] = tv.newKey(0)
			}
			// listing returns next and h-1 keys no key file holds.
			listing := func(next testKey) func(*format.KeyFileSpec) {
				keys := []testKey{next}
				for range h - 1 {
					keys = append(keys, tv.newKey(0))
				}
				return withHistory(keys...)
			}
			putKeyFile(t, f, 2, tv.keyFile(k2, 2, "the holder's password", listing(chain[0])))
			for i := range n {
				var edits []func(*format.KeyFileSpec)
				if i+1 < n {
					edits = append(edits, listing(chain[i+1]))
				}
				gen := uint64(10 + i)
				if within {
					gen = uint64(10 + n - i)
				}
				putKeyFile(t, f, gen, tv.keyFile(chain[i], gen, "the holder's password", edits...))
			}

			_, st := openStatus(t, f, Unlocker{VaultKey: &k2.Key, KeyID: k2.ID, VaultID: tv.ID}, o)
			all := counts()
			c := all[len(all)-1]
			t.Logf("%s, a chain of %d key files with %d history entries each: %d history entries read, %d key files read, %d keys tried, %d edge visits", where, n, h, c.scans, c.loads, c.tries, c.visits)
			if c.scans > 8*n*h || c.loads > 2*(n+2) {
				t.Errorf("%s, a chain of %d key files: the pass read %d history entries and %d key files; want at most %d and %d", where, n, c.scans, c.loads, 8*n*h, 2*(n+2))
			}
			if c.visits > 8*n {
				t.Errorf("%s, a chain of %d key files: the cascade visited %d edges; want at most %d", where, n, c.visits, 8*n)
			}
			switch {
			case !within && !overBudget(st, 1):
				t.Errorf("%s, a chain of %d key files: Status counts %d over the budget; want the K2 key file that lists the chain's first key", where, n, st.KeyFilesOverBudget)
			case within && (!overBudget(st, 0) || st.SupersededKeyFiles != n):
				t.Errorf("%s, a chain of %d key files: Status counts %d over the budget and %d superseded key files; want none and the chain's %d", where, n, st.KeyFilesOverBudget, st.SupersededKeyFiles, n)
			}
			scans[n], visits[n] = c.scans, c.visits
		}
		if 2*scans[80] > 5*scans[40] {
			t.Errorf("%s: the pass read %d history entries for a chain of 40 key files and %d for one of 80; want at most 2.5 times as many", where, scans[40], scans[80])
		}
		if 2*visits[80] > 5*visits[40] {
			t.Errorf("%s: the cascade visited %d edges for a chain of 40 key files and %d for one of 80; want at most 2.5 times as many", where, visits[40], visits[80])
		}
	}
}

// TestAnchorsOnlyFromAuthenticated checks that a device records numbers
// only from key files of its vault that it authenticated and whose key is
// not superseded (F-081; design 7.1 and 11.3), in a session, through
// Refresh:
//   - a copy of the vault's key file with its header's fileGen raised to 9,
//     put at the name its bytes give, does not authenticate, since the
//     keycheck binds the header (F-072, F-073): nothing of it is recorded,
//     the marks stay, and it Locks the vault;
//   - a real password change, a new key file of the same key, is recorded
//     and raises the mark;
//   - after the key replacement K2 superseded K1 (F-167), a key file that a
//     holder of K1 writes with fileGen 5000 authenticates, under K1's key
//     from K2's history, but never raises the marks, and Locks nothing.
//
// Rules: F-081, F-167.
// Break it by: record an entry from KeyFile.Unverified for every parsed key
// file of the vault, whether it authenticated or not.
func TestAnchorsOnlyFromAuthenticated(t *testing.T) {
	tv := newTestVault(t, "anchors only from authenticated")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p1b, p2 = "the first password", "the changed password", "the second password"
	o, _ := testOptions(t, "anchors only from authenticated")
	f := newVaultFolder(t)
	f1 := tv.keyFile(k1, 0, p1)
	putKeyFile(t, f, 0, f1)
	v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()

	forged := patchU64(f1, fileGenAt, 9)
	forgedName := putKeyFile(t, f, 9, forged)
	mustRefresh(t, v)
	a := loadAnchors(t, o.StateRoot, tv.ID)
	if len(a.Entries) != 1 || a.MarkFileGen != 0 {
		t.Errorf("after the forged header, anchors holds %d entries and mark %d; want 1 and 0", len(a.Entries), a.MarkFileGen)
	}
	if st := v.Status(); !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(forged)) {
		t.Errorf("after the forged header, Status.Locked is %+v; want the forged file alone", st.Locked)
	}

	putKeyFile(t, f, 1, tv.keyFile(k1, 1, p1b))
	mustRefresh(t, v)
	a = loadAnchors(t, o.StateRoot, tv.ID)
	if len(a.Entries) != 2 || a.MarkFileGen != 1 || a.MarkKeyGen != 0 {
		t.Errorf("after the password change, anchors holds %d entries and marks %d and %d; want 2, 1 and 0", len(a.Entries), a.MarkFileGen, a.MarkKeyGen)
	}
	v.Close()

	if err := os.Remove(filepath.Join(f.Root(), "keys", forgedName)); err != nil {
		t.Fatal(err)
	}
	putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2, withHistory(k1)))
	v = mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	defer v.Close()
	putKeyFile(t, f, 5000, tv.keyFile(k1, 5000, "the holder's password"))
	mustRefresh(t, v)
	a = loadAnchors(t, o.StateRoot, tv.ID)
	if !slices.Contains(a.Superseded, k1.ID) || a.MarkFileGen != 2 || a.MarkKeyGen != 1 {
		t.Errorf("after K1's holder wrote fileGen 5000, anchors records superseded %x and marks %d and %d; want K1 superseded and K2's marks, 2 and 1", a.Superseded, a.MarkFileGen, a.MarkKeyGen)
	}
	if st := v.Status(); len(st.Locked) != 0 || st.OlderVault != nil {
		t.Errorf("after K1's holder wrote fileGen 5000, Status shows Locked %+v and an older vault %+v; want neither", st.Locked, st.OlderVault)
	}
}

// TestOlderVaultUndeliveredKeyFile checks, in a session, the 24-hour rule
// of an older vault for a key file listed but not delivered (F-223's
// [judgement]; design 7.1, M2-D64): the newest key file of the current key
// is replaced at its name by a truncated copy, as a sync client still
// delivering it, or junk left at its name, leaves it (F-018). Refreshes
// count it as present, with its recorded numbers, for 24 hours from the
// time this device first saw it so, Status counting it as not delivered,
// and then as missing: at 24 hours an older vault shows, with the recorded
// marks, what keys/ shows, and the write-back accepting the folder would
// make, while the recorded numbers stay (F-081). Once the file is whole
// again, a refresh ends the older vault. Slice 5 adds F-223 with Commit.
//
// Rules: F-018, F-081.
// Break it by: count a listed, not delivered key file as present whatever
// its first-seen time.
func TestOlderVaultUndeliveredKeyFile(t *testing.T) {
	tv := newTestVault(t, "older vault undelivered")
	k1 := tv.newKey(0)
	const p0, p1 = "the first password", "the changed password"
	o, clock := testOptions(t, "older vault undelivered")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p0))
	newest := tv.keyFile(k1, 1, p1)
	name := putKeyFile(t, f, 1, newest)
	v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()

	plantFile(t, f.Root(), "keys/"+name, newest[:len(newest)/2])
	for _, step := range []struct {
		advance time.Duration
		older   bool
	}{{0, false}, {23 * time.Hour, false}, {time.Hour, true}} {
		clock.Advance(step.advance)
		mustRefresh(t, v)
		st := v.Status()
		at := clock.Now().Sub(fakeEpoch)
		if got := st.OlderVault != nil; got != step.older || hasStop(st, StopOlderVault) != step.older {
			t.Fatalf("at %v: Status shows an older vault: %v (%+v), want %v", at, got, st.OlderVault, step.older)
		}
		if step.older && (st.OlderVault.MarkFileGen != 1 || st.OlderVault.FolderFileGen != 0 || !st.OlderVault.WriteBack) {
			t.Errorf("at %v: OlderVault is %+v; want mark 1, keys/ showing 0 and a write-back", at, *st.OlderVault)
		}
		if st.Waiting.NotDelivered.Count != 1 {
			t.Errorf("at %v: Status counts %d key files not delivered, want 1", at, st.Waiting.NotDelivered.Count)
		}
	}
	if a := loadAnchors(t, o.StateRoot, tv.ID); a.MarkFileGen != 1 || len(a.Entries) != 2 {
		t.Errorf("anchors holds mark %d and %d entries; want the recorded mark 1 and both entries", a.MarkFileGen, len(a.Entries))
	}

	plantFile(t, f.Root(), "keys/"+name, newest)
	mustRefresh(t, v)
	if st := v.Status(); st.OlderVault != nil || st.Waiting.NotDelivered.Count != 0 {
		t.Errorf("once the file is whole, Status shows an older vault %+v and %d not delivered; want neither", st.OlderVault, st.Waiting.NotDelivered.Count)
	}
}

// TestSupersessionIsPermanent checks that a device records a superseded key
// and never drops it, even after the key file that superseded it leaves the
// folder (F-213; design 7.1, 7.2; M2-D22), and which history entries
// supersede (F-167):
//   - K1's holder wrote a K1 key file of fileGen 1000 before the owner
//     replaced K1 with K2, so this device's mark was 1000 until K2's key
//     files superseded K1 and the mark became 2 (design 7.1): the
//     replacement, of fileGen 1, lists K1, and a password change, of fileGen
//     2, lists no key. Then the replacement and every K1 key file leave
//     keys/, the password change staying, and this device's copy of the
//     replacement is lost too, as a crash of an earlier build could leave
//     keyfiles (the slice 4 plan's 3.5), its copies of K1's key files
//     staying (Rule D). No key file present or stored then lists K1, so
//     only the recorded supersession keeps K1 superseded: reopened with
//     K2's password, the device keeps K1 superseded, recorded once, its
//     marks stay K2's, no older vault shows, and Status counts the one copy
//     missing;
//   - a K2 key file that lists K1 with a wrong key supersedes nothing: K1
//     stays the current key, and K2, a key this device records nothing of
//     that only such a file names, gets no key replacement from it, so
//     Unlock with K2's password gives ErrStaleKey and records nothing of K2
//     (the binding of a key id to its key, the owner's decision on question
//     Q24 of the slice 4 plan), and K2's key file, which the device cannot
//     read, alone Locks the vault, with no older vault shown. Before the
//     binding, Open with K2's password made K2 a current key beside K1, with
//     nothing Locked and no older vault;
//   - one that lists K1 with a key equal to the key the device holds for K1
//     from a K1 key file it authenticated itself supersedes K1, though no K1
//     key file is in keys/ any more, and Unlock with K2's password then makes
//     K2 current. K1's key is one the session holds since its Open with K1's
//     password opened K1's key file, which the wrong key did not (before the
//     binding, since an Unlock with K1's keychain key, design 7.7,
//     "Unlock").
//
// The first case isolates the recorded supersession, and the third proves
// K1's key through the session's own unlock of K1's key file rather than
// through a history key (finding fit/supersession-permanent-not-isolated of
// the review of slice 4's part A): with the replacement's copy, or a K2 key
// file listing K1, left to the pass, a pass that ignored the recorded
// supersession found K1 superseded again from K1's stored copies.
//
// Rules: F-213, F-167.
// Break it by: start the pass from no recorded supersession (an empty p.sup0
// in prepare).
func TestSupersessionIsPermanent(t *testing.T) {
	tv := newTestVault(t, "supersession permanent")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, holders = "the first password", "the second password", "the holder's password"

	t.Run("after the superseding file left", func(t *testing.T) {
		o, _ := testOptions(t, "supersession permanent left")
		f := newVaultFolder(t)
		n1 := putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
		n1x := putKeyFile(t, f, 1000, tv.keyFile(k1, 1000, holders))
		mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o).Close()
		if a := loadAnchors(t, o.StateRoot, tv.ID); a.MarkFileGen != 1000 {
			t.Fatalf("before the replacement, the mark is %d, want 1000", a.MarkFileGen)
		}
		// The owner's device, which never saw K1's key file of fileGen
		// 1000, wrote K2's key files after its own mark, 0: the
		// replacement, then a password change that lists no key.
		replacement := tv.keyFile(k2, 1, p2, withHistory(k1))
		n2 := putKeyFile(t, f, 1, replacement)
		putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2))
		mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
		if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Superseded, [][16]byte{k1.ID}) || a.MarkFileGen != 2 {
			t.Fatalf("after the replacement, anchors records superseded %x and mark %d; want K1 superseded and mark 2", a.Superseded, a.MarkFileGen)
		}
		for _, name := range []string{n1, n1x, n2} {
			if err := os.Remove(filepath.Join(f.Root(), "keys", name)); err != nil {
				t.Fatal(err)
			}
		}
		dropKeyFileCopy(t, o.StateRoot, tv.ID, replacement)
		_, st := openStatus(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
		a := loadAnchors(t, o.StateRoot, tv.ID)
		if !sameIDs(a.Superseded, [][16]byte{k1.ID}) || a.MarkFileGen != 2 || a.MarkKeyGen != 1 {
			t.Errorf("anchors records superseded %x and marks %d and %d; want K1 superseded, once, and K2's marks, 2 and 1", a.Superseded, a.MarkFileGen, a.MarkKeyGen)
		}
		if st.OlderVault != nil {
			t.Errorf("Status shows an older vault (%+v); K1's numbers no longer count", st.OlderVault)
		}
		if st.KeyFileCopiesMissing != 1 {
			t.Errorf("Status counts %d key file copies missing, want 1, the replacement's", st.KeyFileCopiesMissing)
		}
	})

	t.Run("a wrong key, then a key equal to the one held", func(t *testing.T) {
		o, _ := testOptions(t, "supersession permanent wrong key")
		f := newVaultFolder(t)
		n1 := putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
		v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
		defer v.Close()
		wrong := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
		fw := tv.keyFile(k2, 1, p2, withHistory(wrong))
		putKeyFile(t, f, 1, fw)
		mustRefresh(t, v)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); !errors.Is(err, ErrStaleKey) {
			t.Errorf("Unlock with K2's password, whose key file lists K1 with a wrong key, gives %v; want ErrStaleKey", err)
		}
		if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Superseded) != 0 || recordsKey(a, k2) {
			t.Errorf("after a K2 key file listing K1 with a wrong key, anchors records %x as superseded and K2's key file: %v; want neither", a.Superseded, recordsKey(a, k2))
		}
		if st := v.Status(); !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(fw)) || st.OlderVault != nil {
			t.Errorf("Status shows Locked %+v and an older vault %+v; want K2's key file alone Locking the vault, and no older vault", st.Locked, st.OlderVault)
		}

		if err := os.Remove(filepath.Join(f.Root(), "keys", n1)); err != nil {
			t.Fatal(err)
		}
		putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2, withHistory(k1)))
		mustRefresh(t, v)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
			t.Fatalf("Unlock with K2's password, whose newer key file lists K1 with the key held for it: %v", err)
		}
		if a := loadAnchors(t, o.StateRoot, tv.ID); !sameIDs(a.Superseded, [][16]byte{k1.ID}) {
			t.Errorf("after a K2 key file listing K1 with the key held for it, anchors records %x as superseded; want K1", a.Superseded)
		}
	})
}

// TestWrongKeyListingSupersedesNothing checks F-167's check of a listed key
// where nothing else decides it: a key file that lists a current key with a
// key under which no key file of that key authenticates supersedes nothing
// (F-167, F-213), so a writer of the folder cannot take a current key away
// by listing its id with junk bytes. Since the binding of a key id to its
// key (the owner's decision on question Q24 of the slice 4 plan), two other
// rules can decide such a listing first: the refusal of a key this device
// records nothing of, which decides the wrong-key case of
// TestSupersessionIsPermanent (finding wrong-key-case-decided-by-b2 of the
// fitness review of the build of that decision), and the rule that a
// listing of a key the person's unlocker gave in the call counts only with
// the key the unlocker gave. Here:
//   - a first Open with the recovery key records K1 and K2 as current keys
//     in one pass: it opens K2's key file, which lists K1 with a wrong key,
//     and K1's, whose password slot F-076 refuses (F-083), both key files
//     wrapping the recovery key [judgement: a test arrangement; F-070 has
//     each replacement draw a recovery key of its own]; the recovery key
//     gave K1's key in that call, so the second rule decides this listing;
//   - Open with K2's password then gives the pass K2's key alone, and no
//     key the session holds opens K1's recorded key file, so neither rule
//     applies: K2's key file lists K1, a key the unlocker did not give and
//     that this device records as current, with the wrong key, and only
//     F-167's check keeps K1 a current key, not superseded, its key file
//     still recorded;
//   - Open with K1's saved key then still opens the vault.
//
// Rules: F-167, F-213.
// Break it by: let a listing supersede the key it lists whatever its key (in
// keyPass.edges, count an edge whose listed key is not proven).
func TestWrongKeyListingSupersedesNothing(t *testing.T) {
	tv := newTestVault(t, "wrong key listing")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, _ := testOptions(t, "wrong key listing")
	f := newVaultFolder(t)
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	putKeyFile(t, f, 0, tv.keyFileAt(lowFloor, 1, k1, 0, p1, below))
	wrong := testKey{ID: k1.ID, Gen: k1.Gen, Key: tv.newKey(0).Key}
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(wrong)))
	mustOpen(t, f, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o).Close()
	if a := loadAnchors(t, o.StateRoot, tv.ID); !recordsKey(a, k1) || !recordsKey(a, k2) || len(a.Superseded) != 0 {
		t.Fatalf("after the first Open with the recovery key, anchors records K1's key file: %v, K2's: %v, and superseded %x; want both, and none superseded",
			recordsKey(a, k1), recordsKey(a, k2), a.Superseded)
	}

	mustOpen(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o).Close()
	if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.Superseded) != 0 || !recordsKey(a, k1) {
		t.Errorf("after Open with K2's password, whose key file lists K1 with a wrong key, anchors records superseded %x and K1's key file: %v; want none superseded, and K1's key file", a.Superseded, recordsKey(a, k1))
	}
	v, err := Open(t.Context(), f, Unlocker{VaultKey: &k1.Key, KeyID: k1.ID, VaultID: tv.ID}, o)
	if err != nil {
		t.Fatalf("Open with K1's saved key gives %v; want nil, K1 being a current key", err)
	}
	v.Close()
}

// dropKeyFileCopy removes the copy of key file b from keyfiles in this
// device's state of vault under root, through internal/state, as a crash of
// an earlier build could leave keyfiles (the slice 4 plan's 3.5).
func dropKeyFileCopy(tb testing.TB, root string, vault [16]byte, b []byte) {
	tb.Helper()
	d, err := state.Open(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	k, err := d.LoadKeyFiles()
	if err != nil {
		tb.Fatal(err)
	}
	n := len(k.Files)
	k.Files = slices.DeleteFunc(k.Files, func(c []byte) bool { return bytes.Equal(c, b) })
	if len(k.Files) != n-1 {
		tb.Fatalf("keyfiles holds %d copies of the key file, want 1", n-len(k.Files))
	}
	if err := d.SaveKeyFiles(k); err != nil {
		tb.Fatal(err)
	}
	if err := d.Close(); err != nil {
		tb.Fatal(err)
	}
}
