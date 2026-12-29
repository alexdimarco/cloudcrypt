// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The two guards of the whole engine that do not concern Status (the slice
// 4 plan's 6.10, its sub-step 12, part 12.2): reading writes nothing to the
// vault folder, and this device's state holds no secret.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestReadingWritesNothing checks that reading the vault writes nothing to
// the vault folder (design 5.3; F-022; the slice 4 plan's 6.10, its
// sub-step 12, part 12.2; the main Claude session's decision J25 of
// 2026-12-15): through a store that records every call, Open, two
// refreshes, the second a full listing, Unlock, Snapshot and Entry, Read of
// a file in a pack and of an inline one, Content, MatchContent, Status,
// KeyForKeychain, PendingAccepted and PlanAcceptFolder make no PutNew call,
// and the vault folder holds the same files, byte for byte, after them as
// before, but for the one the test removes. The vault, opened with its
// first key K1's password, meets two key files of a key replacement K2,
// which Lock it until Unlock with the password of the newest of them
// records both; that newest key file of the current key then leaves keys/,
// so that accepting the folder would write it back (M2R-6): PlanAcceptFolder
// lists it, and only AcceptFolder may write it.
//
// Rules: F-022.
// Break it by: make Refresh write back a missing key file of the current
// key, as AcceptFolder does.
func TestReadingWritesNothing(t *testing.T) {
	tv := newTestVault(t, "reading writes nothing")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, p2b = "the first password", "the second password", "the second key's changed password"
	o, clock := testOptions(t, "reading writes nothing")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
	newest := putKeyFile(t, f, 2, tv.keyFile(k2, 2, p2b))
	data := bytes.Repeat([]byte("a file in a pack "), 300)
	pack, refs := packOf(t, tv, k1, data)
	plantFile(t, f.Root(), format.PackPath(refs[0].Object), pack)
	small := []byte("a file of one inline chunk")
	ic, iref := inlineOf(t, k1, small)
	packed, inline := format.NodeID{0x21, 1}, format.NodeID{0x21, 2}
	seg := tv.inlineSegmentOf(k1, 0x21, 1, [32]byte{}, []format.InlineChunk{ic},
		filePut(packed, "packed", 1, refs), filePut(inline, "inline", 1, []format.ChunkRef{iref}))
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	before := stateFiles(t, f.Root())

	s := newRecordingFolder(f)
	v := mustOpen(t, s, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if !hasStop(v.Status(), StopLockedNewKey) {
		t.Fatal("setup: K2's key files, which this device cannot read, do not Lock the vault")
	}
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2b), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with the password of K2's newest key file: %v", err)
	}
	removeKeyFiles(t, f.Root(), newest)
	delete(before, "keys/"+newest)
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	for _, c := range []struct {
		node format.NodeID
		want []byte
	}{{packed, data}, {inline, small}} {
		e := headEntry(t, v, c.node)
		if got, err := readAll(t, v, e); err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("Read of %x gives %d bytes, %v; want its %d", c.node[:2], len(got), err, len(c.want))
		}
		keyID, chunks, err := v.Content(t.Context(), c.node, e.Version)
		if err != nil {
			t.Fatalf("Content of %x: %v", c.node[:2], err)
		}
		if ok, err := v.MatchContent(t.Context(), keyID, chunks, bytes.NewReader(c.want)); err != nil || !ok {
			t.Errorf("MatchContent of %x gives %v, %v; want a match", c.node[:2], ok, err)
		}
	}
	v.Status()
	v.KeyForKeychain()
	if _, err := v.PendingAccepted(); err != nil {
		t.Fatalf("PendingAccepted: %v", err)
	}
	p, err := v.PlanAcceptFolder(t.Context())
	if err != nil {
		t.Fatalf("PlanAcceptFolder: %v", err)
	}

	if n := countCalls(s.Calls(), "PutNew"); n != 0 {
		t.Errorf("reading made %d PutNew calls; want none (F-022: only a writer creates files)", n)
	}
	after := stateFiles(t, f.Root())
	if !maps.EqualFunc(after, before, bytes.Equal) {
		for _, name := range slices.Sorted(maps.Keys(after)) {
			if b, ok := before[name]; !ok || !bytes.Equal(b, after[name]) {
				t.Errorf("reading wrote %s in the vault folder", name)
			}
		}
		for name := range before {
			if _, ok := after[name]; !ok {
				t.Errorf("reading removed %s from the vault folder", name)
			}
		}
	}
	// The case tests what it says: a write-back was there to make.
	if len(p.WriteBack) != 1 || p.WriteBack[0].KeyID != k2.ID || p.WriteBack[0].FileGen != 2 {
		t.Errorf("setup: the plan's write-back is %+v; want K2's newest key file, of fileGen 2, which left keys/", p.WriteBack)
	}
}

// secret is a secret TestStateHoldsNoSecret looks for in this device's
// state: its name, and its bytes.
type secret struct {
	name string
	b    []byte
}

// keySecrets returns the secrets of the vault key k: its bytes, each of
// its halves, so that a key cut into two ids is found too, and the
// chunk-id key derived from it (F-045), with its halves.
func keySecrets(tb testing.TB, name string, k seal.Key) []secret {
	tb.Helper()
	id, err := seal.ChunkIDKey(&k)
	if err != nil {
		tb.Fatal(err)
	}
	var out []secret
	for _, s := range []secret{{name, k[:]}, {name + "'s chunk-id key", id[:]}} {
		out = append(out, s, secret{s.name + ", first half", s.b[:len(s.b)/2]}, secret{s.name + ", second half", s.b[len(s.b)/2:]})
	}
	return out
}

// derivedSecrets gathers the keys a scenario derives from its vault keys,
// passwords and recovery key rk, each with its halves (design 6.4, "every
// key a scenario used"; the main Claude session's decision J62 of
// 2026-12-19, finding secret-guard-skips-derived-keys of the review of
// 12.2): each key file's password and recovery wrapping keys, which only
// format can derive, the slots' salts being its own
// (format.TestOnlySlotKeys), and its keycheck and history keys; each
// segment's log key; and each pack's pack and footer keys (seal.FileKey,
// over each file's salt).
type derivedSecrets struct {
	tb  testing.TB
	rk  *format.RecoveryKey
	out []secret
}

// add keeps k, of the name name, and each of its halves.
func (d *derivedSecrets) add(name string, k seal.Key) {
	d.out = append(d.out, secret{name, slices.Clone(k[:])}, secret{name + ", first half", slices.Clone(k[:16])}, secret{name + ", second half", slices.Clone(k[16:])})
}

// keyFile keeps the keys derived for the key file b of the key k, whose
// password slot password opens.
func (d *derivedSecrets) keyFile(b []byte, k testKey, password string) {
	d.tb.Helper()
	kf, err := format.ParseKeyFile(b, testFloor)
	if err != nil {
		d.tb.Fatal(err)
	}
	pw, rec, err := format.TestOnlySlotKeys(kf, []byte(password), d.rk)
	if err != nil {
		d.tb.Fatal(err)
	}
	name := fmt.Sprintf("the key file of fileGen %d's", kf.Unverified.FileGen)
	d.add(name+" password wrapping key", pw)
	d.add(name+" recovery wrapping key", rec)
	for _, p := range []seal.Purpose{seal.PurposeKeycheck, seal.PurposeHistory} {
		fk, err := seal.FileKey(&k.Key, kf.Unverified.FileSalt[:], p)
		if err != nil {
			d.tb.Fatal(err)
		}
		d.add(fmt.Sprintf("%s %s key", name, p), fk)
	}
}

// segment keeps the log key of the segment b of the key k.
func (d *derivedSecrets) segment(b []byte, k testKey) {
	d.tb.Helper()
	h, err := format.ReadSegmentHeader(b)
	if err != nil {
		d.tb.Fatal(err)
	}
	fk, err := seal.FileKey(&k.Key, h.Salt[:], seal.PurposeLog)
	if err != nil {
		d.tb.Fatal(err)
	}
	d.add(fmt.Sprintf("the log key of segment %x", wire.ObjectIDOf(b)), fk)
}

// pack keeps the pack and footer keys of the pack b of the key k.
func (d *derivedSecrets) pack(b []byte, k testKey) {
	d.tb.Helper()
	h, err := format.ReadPackHeader(b)
	if err != nil {
		d.tb.Fatal(err)
	}
	for _, p := range []seal.Purpose{seal.PurposePack, seal.PurposeFooter} {
		fk, err := seal.FileKey(&k.Key, h.Salt[:], p)
		if err != nil {
			d.tb.Fatal(err)
		}
		d.add(fmt.Sprintf("the %s key of pack %x", p, wire.ObjectIDOf(b)), fk)
	}
}

// TestStateHoldsNoSecret checks that no file of this device's state holds a
// secret (design 6.4 and 11.6; the slice 4 plan's 6.10, its sub-step 12,
// part 12.2; the main Claude session's decisions J25 of 2026-12-15 and J62
// of 2026-12-19). The scenario: K1's key file and a segment under K1 that
// puts a file in a pack and an inline one, opened with K1's password; a
// password change, a key file of K1 of fileGen 1, which the refresh's
// key-file pass records under K1; a key replacement, K2's key file listing
// K1 (F-064), unlocked with its password, and two segments under K2; a junk
// file not delivered in log/; a restart opened with the recovery key; and
// an acceptance that sets aside a planted key file of a key this device
// cannot read and drops the second segment under K2, whose file has gone.
// No file under the state root, durable or rebuildable (anchors, keyfiles,
// accepted, the seen set, seen/tags, timers, sentinel/xx, the facts files,
// the cache, the history file's generations and the manifest), holds the
// bytes of K1, K2 or the planted key, of the chunk-id key derived from
// each, or of the recovery key, nor either half of any of them, nor the
// bytes of any password; nor any key the scenario derives, with its halves
// (decision J62, finding secret-guard-skips-derived-keys): each key file's
// password and recovery wrapping keys, which format.TestOnlySlotKeys gives,
// and its keycheck and history keys, each segment's log key, and the
// pack's pack and footer keys. It checks after every Close (decision J62,
// finding secret-guard-skips-first-session-state): after the first
// session, the password open, the password change and the Unlock, whose
// state the second session rewrites in part; after the second, which
// accepts; and after a third, an acceptance that rebuilds the key half of
// this device's state, anchors and keyfiles, both copies of anchors having
// been damaged (the plan's 4.8 step 7, S4-7; decision J25's "also after a
// key-half rebuild"), the rebuilt anchors loading and recording K2. Each
// check finds each kind of state file the scenario has written by then,
// so that it reads what it says, all of them after the second. The session
// draws its random values from a source of its own (testOptions), named
// apart from the vault's (newTestVault), which made the keys: with one
// source name the session's draws repeat the vault's, and a key's bytes
// turn up in state (the test-hygiene finding of 12.2; decision J62).
//
// F-213 is the closest rule (the plan's decision Q7): what a device records
// of the keys of its vault, the superseded keys and the entries of their key
// files, is their ids and readings, never a key; no rule of the format
// covers this device's state.
//
// Rules: F-213.
// Break it by: store each history entry's key in its anchors entry; or
// store the halves of each key file's keycheck key among the key ids of its
// anchors entry's history (the derived keys found at every check); or keep
// the password Unlock was given in anchors, as the hash of a set-aside
// entry, which the second session's acceptance drops (the check after the
// first session alone finds it).
func TestStateHoldsNoSecret(t *testing.T) {
	tv := newTestVault(t, "state holds no secret")
	k1, k2, kx := tv.newKey(0), tv.newKey(1), tv.newKey(5)
	const (
		p1  = "the first password 2a1f"
		p1b = "the changed first password 77c3"
		p2  = "the replacement's password 9e04"
		px  = "the planter's password 41d8"
	)
	secrets := slices.Concat(keySecrets(t, "K1", k1.Key), keySecrets(t, "K2", k2.Key), keySecrets(t, "the planted key", kx.Key))
	secrets = append(secrets,
		secret{"the recovery key", tv.Recovery[:]},
		secret{"the recovery key, first half", tv.Recovery[:16]},
		secret{"the recovery key, second half", tv.Recovery[16:]})
	for _, p := range []string{p1, p1b, p2, px} {
		secrets = append(secrets, secret{"the password " + p, []byte(p)})
	}
	derived := &derivedSecrets{tb: t, rk: tv.recoveryKey()}
	all := func() []secret { return slices.Concat(secrets, derived.out) }
	o, clock := testOptions(t, "state holds no secret, the device")
	f := newVaultFolder(t)
	kf0 := tv.keyFile(k1, 0, p1)
	putKeyFile(t, f, 0, kf0)
	derived.keyFile(kf0, k1, p1)
	data := bytes.Repeat([]byte("a file in a pack "), 300)
	pack, refs := packOf(t, tv, k1, data)
	plantFile(t, f.Root(), format.PackPath(refs[0].Object), pack)
	derived.pack(pack, k1)
	ic, iref := inlineOf(t, k1, []byte("a file of one inline chunk"))
	s1 := tv.inlineSegmentOf(k1, 0x31, 1, [32]byte{}, []format.InlineChunk{ic},
		filePut(format.NodeID{0x31, 1}, "packed", 1, refs), filePut(format.NodeID{0x31, 2}, "inline", 1, []format.ChunkRef{iref}))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	derived.segment(s1, k1)
	pw := func(p string) Unlocker { return Unlocker{Password: []byte(p), VaultID: tv.ID} }
	refresh := func(v *Vault) {
		t.Helper()
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
	}

	v := mustOpen(t, f, pw(p1), o)
	refresh(v)
	// The password change: the refresh's key-file pass authenticates and
	// records it under K1, which the session holds.
	changed := tv.keyFile(k1, 1, p1b)
	putKeyFile(t, f, 1, changed)
	derived.keyFile(changed, k1, p1b)
	refresh(v)
	if !slices.ContainsFunc(loadAnchors(t, o.StateRoot, tv.ID).Entries, func(e state.KeyFileEntry) bool { return e.FileGen == 1 }) {
		t.Fatal("setup: the password change is not recorded")
	}
	kf2 := tv.keyFile(k2, 2, p2, withHistory(k1))
	putKeyFile(t, f, 2, kf2)
	derived.keyFile(kf2, k2, p2)
	if err := v.Unlock(t.Context(), pw(p2)); err != nil {
		t.Fatalf("Unlock with the replacement's password: %v", err)
	}
	s2 := tv.segmentOf(k2, 0x32, 1, [32]byte{}, folderPut(0x32, 1, 2))
	s3 := tv.segmentOf(k2, 0x33, 1, [32]byte{}, folderPut(0x33, 1, 2))
	for _, b := range [][]byte{s2, s3} {
		plantFile(t, f.Root(), "log/"+segName(b), b)
		derived.segment(b, k2)
	}
	plantJunk(t, f.Root(), "", "state holds no secret", false, 1)
	refresh(v)
	for _, tag := range []byte{0x32, 0x33} {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Fatalf("setup: the segment of tag %x under K2 did not merge", tag)
		}
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	holdsNone(t, "after the first session: a password open, a password change and an Unlock", o.StateRoot, all(), firstSessionKinds...)
	v = mustOpen(t, f, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o)
	planted := tv.keyFile(kx, 7, px)
	putKeyFile(t, f, 7, planted)
	derived.keyFile(planted, kx, px)
	removeFile(t, f.Root(), "log/"+segName(s3))
	refresh(v)
	if st := v.Status(); !hasStop(st, StopLockedNewKey) || len(st.ReportOnly.Segments) != 1 {
		t.Fatalf("setup: the planted key file Locks the vault: %v, and Status lists %d missing segments; want it Locked, and the one whose file has gone", hasStop(st, StopLockedNewKey), len(st.ReportOnly.Segments))
	}
	p, err := v.PlanAcceptFolder(t.Context())
	if err != nil {
		t.Fatalf("PlanAcceptFolder: %v", err)
	}
	res, err := v.AcceptFolder(t.Context(), pw(p2), p)
	if err != nil {
		t.Fatalf("AcceptFolder: %v", err)
	}
	if len(res.Versions) != 1 {
		t.Fatalf("setup: the acceptance lists %d versions; want the one of the segment it dropped", len(res.Versions))
	}
	refresh(v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if a := loadAnchors(t, o.StateRoot, tv.ID); len(a.SetAside) != 1 || !slices.Contains(a.Superseded, k1.ID) {
		t.Fatalf("setup: anchors sets aside %d key files and records K1 superseded: %v; want the planted one, and K1 superseded", len(a.SetAside), slices.Contains(a.Superseded, k1.ID))
	}
	holdsNone(t, "after two keys, a password change, the recovery key and an acceptance", o.StateRoot, all(), stateKinds...)

	dir := filepath.Join(o.StateRoot, "vaults", hex.EncodeToString(tv.ID[:]))
	plantFile(t, dir, "anchors", []byte("damaged"))
	plantFile(t, dir, "anchors.2", []byte("damaged too"))
	v = mustOpen(t, f, pw(p2), o)
	if !hasStop(v.Status(), StopStateDamaged) {
		t.Fatal("setup: with both copies of anchors damaged, the session does not stop for damaged state")
	}
	p, err = v.PlanAcceptFolder(t.Context())
	if err != nil {
		t.Fatalf("PlanAcceptFolder with anchors damaged: %v", err)
	}
	if _, err := v.AcceptFolder(t.Context(), pw(p2), p); err != nil {
		t.Fatalf("AcceptFolder with anchors damaged: %v", err)
	}
	refresh(v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if a := loadAnchors(t, o.StateRoot, tv.ID); !slices.ContainsFunc(a.Entries, func(e state.KeyFileEntry) bool { return e.KeyID == k2.ID }) {
		t.Fatal("setup: the rebuilt anchors records no key file of K2")
	}
	holdsNone(t, "after an acceptance that rebuilt anchors and keyfiles", o.StateRoot, all(), stateKinds...)
}

// stateKinds are the kinds of file of a vault's state folder, by the start
// of their names, that TestStateHoldsNoSecret's scenario has written once
// it has accepted the folder: anchors, keyfiles, accepted, timers, the
// manifest, the seen set and seen/tags, sentinel/xx, the facts files, the
// cache and the history file; firstSessionKinds those its first session
// has written, all but accepted, sentinel/xx and the history file, since it
// accepts nothing, finds no seen segment missing, and appends nothing to
// the history file (errNoHistory), its tree spilling nothing.
var (
	stateKinds        = []string{"anchors", "keyfiles", "accepted", "timers", "manifest", "seen/", "seen/tags", "sentinel/", "facts/", "tree.cache", historyFile + "-"}
	firstSessionKinds = []string{"anchors", "keyfiles", "timers", "manifest", "seen/", "seen/tags", "facts/", "tree.cache"}
)

// holdsNone fails t unless no file under root, this device's state, holds
// the bytes of any of secrets, and unless the files it read include each of
// kinds, by the start of a name in a vault's state folder (stateKinds), so
// that the check reads what it says. A test that calls it gives its
// session a random source named apart from the vault's (testOptions and
// newTestVault): with one name, the session's draws repeat the vault's,
// and a key's bytes turn up in state though no secret was written (the
// test-hygiene finding of the build of 12.2, recorded under the main
// Claude session's decision J62 of 2026-12-19).
func holdsNone(t *testing.T, when, root string, secrets []secret, kinds ...string) {
	t.Helper()
	files := stateFiles(t, root)
	var inVault []string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		parts := strings.SplitN(name, "/", 3)
		if len(parts) == 3 {
			inVault = append(inVault, parts[2])
		}
		for _, s := range secrets {
			if bytes.Contains(files[name], s.b) {
				t.Errorf("%s: the state file %s holds %s", when, name, s.name)
			}
		}
	}
	for _, want := range kinds {
		if !slices.ContainsFunc(inVault, func(n string) bool { return strings.HasPrefix(n, want) }) {
			t.Errorf("%s: the state root holds no file of %s among %q, so the check does not read it", when, want, inVault)
		}
	}
}
