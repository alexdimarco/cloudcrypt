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
	"math/bits"
	"strings"
	"sync"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The first key file's numbers: fileGen 0 (F-054), and key generation 0,
// the key the alpha design's 8.1 calls K_0, as the vectors' vaults have it.
const (
	firstFileGen = 0
	firstKeyGen  = 0
)

// recoveryGroups is how many groups a recovery key is shown in (F-142):
// the version character and four fingerprint characters, the 52 key
// characters in 13 groups of four, and the check character alone.
const recoveryGroups = 15

// firstKeyGroup and lastKeyGroup number the groups that hold the recovery
// key's 52 key characters, of the recoveryGroups it is shown in (F-142):
// groups 1 to 13. Only they count toward the read-back.
const (
	firstKeyGroup = 1
	lastKeyGroup  = recoveryGroups - 2
)

// readBackGroups is how many different key groups of the recovery key the
// person must type back before Create writes anything (design 8.1, 5.1;
// M2-D59).
const readBackGroups = 2

// VaultDraft is a new vault that is not written yet (design 5.1, M2-D59):
// its vault id, its first vault key with that key's id, and its recovery
// key, which NewVault drew. Setup shows RecoveryKeyText, asks the person to
// type two of its key groups back, hands each to ConfirmGroup, and then
// calls Create, which refuses until two different key groups were
// confirmed. The recovery key exists only inside the draft, which Create,
// once it has made the vault, and Wipe wipe; setup holds no copy but the
// text it shows. A draft is safe for concurrent use.
type VaultDraft struct {
	o Options

	mu       sync.Mutex
	vaultID  [16]byte
	keyID    [16]byte
	key      seal.Key // the first vault key, of key generation 0
	recovery seal.Key
	// confirmed has bit g set once group g was confirmed.
	confirmed uint16
	wiped     bool
}

// NewVault draws a new vault from o.Source: its vault id, its first vault
// key, that key's id and a recovery key, in that order (F-039), and writes
// nothing (design 5.1, 8.1). It refuses Options that no session could use
// (a StateRoot that is not absolute, no Clock) before it draws, so that
// setup never shows a recovery key for a vault that Create could not make.
func NewVault(o Options) (*VaultDraft, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	d := &VaultDraft{o: o}
	var err error
	if d.vaultID, err = o.Source.ID(); err == nil {
		if d.key, err = o.Source.Key(); err == nil {
			if d.keyID, err = o.Source.ID(); err == nil {
				d.recovery, err = o.Source.Key()
			}
		}
	}
	if err != nil {
		d.Wipe()
		return nil, fmt.Errorf("engine: drawing a new vault: %w", err)
	}
	return d, nil
}

// RecoveryKeyText returns the recovery key's displayed form, for setup to
// show (F-137 to F-142): 15 groups separated by "-", the version character
// and the vault id's fingerprint first. A wiped draft gives "".
func (d *VaultDraft) RecoveryKeyText() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.wiped {
		return ""
	}
	return format.FormatRecoveryKey(&d.recovery, d.vaultID)
}

// ConfirmGroup reports whether typed reads, under the typing rules of F-143,
// as group number group, counted from 0, of the 15 groups the recovery key
// is shown in (F-142), compared in constant time
// (format.RecoveryGroupMatches), when that group is a key group, 1 to 13;
// and when it does, the draft remembers the group as confirmed, for Create.
// Groups 0 and 14 confirm nothing, as a group number outside 0 to 14 does:
// group 0 is the version character and the vault id's fingerprint, the
// same for every recovery key of the vault, and group 14 the check
// character alone, so typing them back proves nothing about the key the
// person wrote down; setup asks for two key groups (design 8.1; the main
// Claude session's decision on finding fit/readback-accepts-non-key-groups
// of the review of slice 4's part A). A text that does not match, or that
// holds a character F-143 refuses, confirms nothing either, and none takes
// back a group confirmed before. A wiped draft confirms nothing.
func (d *VaultDraft) ConfirmGroup(group int, typed string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.wiped || group < firstKeyGroup || group > lastKeyGroup {
		return false
	}
	if !format.RecoveryGroupMatches(format.FormatRecoveryKey(&d.recovery, d.vaultID), group, typed) {
		return false
	}
	d.confirmed |= 1 << uint(group)
	return true
}

// Create makes the vault in the vault folder of s: it writes the vault's
// first key file into an empty keys/ folder, create-only, records it in
// this device's state, and returns the vault's session (design 5.1; F-084,
// F-054, F-154). The key file has fileGen 0 and key generation 0, a password
// slot for password under the Argon2id numbers argon, which M4's setup
// measures on the creating device (design 6.2) and which must meet
// Options.Floor (F-075), and a recovery slot for the draft's recovery key
// (F-061).
//
// Create refuses with ErrReadBack, writing nothing, until two different key
// groups of the recovery key were confirmed (M2-D59); with ErrLayout,
// writing nothing, when the store's layout check names an entry standing in
// the place of keys/ (F-198), as Unlock does; and with ErrNotEmpty,
// writing nothing, when keys/ holds any file a reader would consider
// (F-084): files whose names begin with ".", and the system files F-236
// names, do not count (F-016, F-017). Once the key file is written, the
// device records it as any key file it authenticated, from the header that
// authenticated under the drawn key (F-079, F-081): its copy in keyfiles,
// then its entry in anchors (6.2; the slice 4 plan's 3.5). Then Create
// wipes the draft and opens the vault's session with Open and the key it
// drew, as a device whose keychain holds that key would (design 5.1).
//
// An error before the vault is made, and its state recorded, leaves the
// draft as it was, so the caller may call Create again, or Wipe the draft.
// An error that says the key file is written leaves the vault in the
// folder: Open, given the password, opens and records it, and a second
// Create refuses, since keys/ is no longer empty. An error that says the
// vault is made, from Open, comes after the draft is wiped.
func (d *VaultDraft) Create(ctx context.Context, s store.Store, password []byte, argon seal.ArgonParams) (*Vault, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if bits.OnesCount16(d.confirmed) < readBackGroups {
		return nil, ErrReadBack
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o := d.o
	b, err := format.EncodeKeyFile(o.Source, o.Floor, &format.KeyFileSpec{
		VaultID: d.vaultID, KeyID: d.keyID, KeyGen: firstKeyGen, FileGen: firstFileGen,
		Argon: argon, VaultKey: &d.key, Password: password, RecoveryKey: &d.recovery,
	})
	if err != nil {
		return nil, fmt.Errorf("engine: making the first key file: %w", err)
	}
	// Read the file back as any reader would, and record what authenticated.
	kf, err := format.ParseKeyFile(b, o.Floor)
	if err != nil {
		return nil, fmt.Errorf("engine: reading back the first key file: %w", err)
	}
	opened, err := kf.UnlockWithVaultKey(&d.key)
	if err != nil {
		return nil, fmt.Errorf("engine: reading back the first key file: %w", err)
	}
	defer opened.Wipe()
	h := opened.Header
	now := o.Clock.Now()

	// The store's layout check comes just before keys/ is listed, as at the
	// start of Open, a refresh and Unlock: a store call looks up only the
	// exact name keys, which on a disk that ignores letter case reaches a
	// case variant standing in its place, as it reaches an entry of another
	// name that the disk takes for keys, so without the check the first key
	// file would be written in it (F-198; the owner's decision on the slice 4
	// plan's Q30). While only packs/ or log/ is stood in for, Create goes
	// on, since it writes in keys/ alone, and Open then gives ErrLayout.
	aside, layout, err := standIns(ctx, s)
	if err != nil {
		return nil, err
	}
	if aside[store.KindKey] {
		return nil, fmt.Errorf("%w: %w", ErrLayout, layout)
	}
	// keys/ is listed just before the write, after the slow key derivation,
	// so that the time in which another device could make a vault in the
	// same folder unseen is short (the slice 4 plan's Q22).
	empty, err := keysEmpty(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("engine: listing keys/: %w", err)
	}
	if !empty {
		return nil, ErrNotEmpty
	}
	// State is opened before the vault folder is written, so that a state
	// root that cannot be used stops Create while nothing is written.
	dir, err := state.Open(o.StateRoot, h.VaultID)
	if err != nil {
		return nil, fmt.Errorf("engine: opening this device's state for the new vault: %w", err)
	}
	err = record(ctx, s, dir, b, h, now.UnixNano())
	// Every save is on disk when it returns, so closing writes nothing; Open
	// opens the state folder again.
	dir.Close()
	if err != nil {
		return nil, err
	}
	// The vault is made: open its session with the key drawn, as a device
	// whose keychain holds it would (design 5.1, "and opens the vault").
	// The draft is wiped whatever Open gives, since keys/ is no longer
	// empty and the draft can make no other vault.
	key := d.key
	defer key.Wipe()
	d.wipeLocked()
	v, err := Open(ctx, s, Unlocker{VaultKey: &key, KeyID: h.KeyID, VaultID: h.VaultID}, o)
	if err != nil {
		return nil, fmt.Errorf("engine: the vault is made, but opening it failed: %w", err)
	}
	return v, nil
}

// record writes the first key file b, whose authenticated header is h,
// create-only, and records it in dir as a key file the device authenticated
// at time now: its copy in keyfiles, then its entry in anchors (6.2; the
// slice 4 plan's 3.5).
func record(ctx context.Context, s store.Store, dir *state.Dir, b []byte, h format.KeyFileHeader, now int64) error {
	name := strings.TrimPrefix(format.KeyFilePath(h.FileGen, wire.ObjectIDOf(b)), "keys/")
	if err := s.PutNew(ctx, store.KindKey, name, bytes.NewReader(b)); err != nil {
		return fmt.Errorf("engine: writing the first key file: %w", err)
	}
	if err := dir.SaveKeyFiles(&state.KeyFiles{Files: [][]byte{b}}); err != nil {
		return fmt.Errorf("engine: the first key file is written, but recording it in this device's state failed: %w", err)
	}
	// The first key file has no history and no cutoff block (F-065), so its
	// entry has neither, and it alone sets the marks (F-081).
	if err := dir.SaveAnchors(&state.Anchors{
		VaultID:     h.VaultID,
		MarkFileGen: h.FileGen,
		MarkKeyGen:  h.KeyGen,
		Entries: []state.KeyFileEntry{{
			SHA256: sha256.Sum256(b), FileGen: h.FileGen, KeyID: h.KeyID, KeyGen: h.KeyGen,
			MinWriter: h.MinWriter, FirstAuthenticated: now,
		}},
	}); err != nil {
		return fmt.Errorf("engine: the first key file is written, but recording it in this device's state failed: %w", err)
	}
	return nil
}

// errKeyFileFound ends keysEmpty's batch listing at its first batch.
var errKeyFileFound = errors.New("engine: keys/ holds a file a reader considers")

// keysEmpty reports whether keys/ holds no file a reader would consider:
// none but files whose names begin with "." and the system files F-236
// names, which the store leaves out (F-016, F-017; F-084). Through a
// store.BatchLister it stops at the first batch, so a keys/ that someone
// filled with very many files is never held as one listing (the slice 4
// plan's 2.6, decision Q21).
func keysEmpty(ctx context.Context, s store.Store) (bool, error) {
	if bl, ok := s.(store.BatchLister); ok {
		err := bl.ListEach(ctx, store.KindKey, "", func([]store.Item) error { return errKeyFileFound })
		if errors.Is(err, errKeyFileFound) {
			return false, nil
		}
		return err == nil, err
	}
	items, err := s.List(ctx, store.KindKey, "")
	if err != nil {
		return false, err
	}
	return len(items) == 0, nil
}

// Wipe overwrites the draft's vault key and recovery key, and forgets the
// groups confirmed, so the draft can make no vault: RecoveryKeyText then
// gives "", ConfirmGroup confirms nothing and Create refuses with
// ErrReadBack. It is best effort (design 5.3): the text RecoveryKeyText
// gave cannot be wiped. Create calls it once it has made the vault; a
// caller that gives up a draft calls it too.
func (d *VaultDraft) Wipe() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wipeLocked()
}

// wipeLocked is Wipe, with d.mu held.
func (d *VaultDraft) wipeLocked() {
	d.key.Wipe()
	d.recovery.Wipe()
	d.confirmed = 0
	d.wiped = true
}
