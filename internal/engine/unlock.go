// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// errUnlockOtherVault: Unlock was given an Unlocker that expects another
// vault than the session's.
var errUnlockOtherVault = errors.New("engine: the unlocker expects another vault than this session's")

// Unlock tries u on the key files of keys/ that this session has not
// authenticated yet, set-aside ones included, highest fileGen first and, for
// a password, within F-077's caps (design 7.7, "Unlock"; the slice 4 plan's
// 4.7). keys/ is read again first, as a refresh reads it. When a file opens,
// its key becomes one the session holds, and the key-file pass runs as at a
// refresh: it authenticates the files that key reaches, records them within
// the budget of the plan's 5.4, and saves the keyfiles copies, then anchors
// (design 6.3), unless a durable state file loaded damaged or newer (S4-7),
// when the pass runs in memory and nothing is saved. Merging the segments
// that waited for that key comes with the segments, later in slice 4.
//
// When no file opens, a password or a recovery key gives an error of class
// wire.Waiting while a file it could try is listed at its correct name but
// not delivered, or not ready, with a name's fileGen above that of every
// delivered file it could try, first seen less than Limits.Grace ago: it may
// be the file the unlocker opens, so a correct password is not called wrong
// (M2R-21; the plan's 3.1 step 5, whose rule Open applies too)
// [judgement: the fileGen and the 24 hours are Open's]. Otherwise a password
// or a recovery key gives format.ErrUnlock, and a saved key ErrStaleKey, as
// at Open (design 5.2 step 4). An unlocker
// that opens only a key file of a key this device records as superseded
// gives ErrStaleKey and changes nothing (F-213). A recovery key of another
// vault gives format.ErrRecoveryKeyOtherVault (F-146). Unlock never writes
// to the vault folder.
func (v *Vault) Unlock(ctx context.Context, u Unlocker) error {
	if err := u.check(); err != nil {
		return err
	}
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case u.VaultID != ([16]byte{}) && u.VaultID != v.vaultID:
		return errUnlockOtherVault
	case u.RecoveryKey != nil && !u.RecoveryKey.BelongsTo(v.vaultID):
		return format.ErrRecoveryKeyOtherVault
	}
	now := v.o.Clock.Now()
	rows, err := v.keys.reread(ctx, v.s, v.o.Floor, now, v.o.Limits.FullListing)
	if err != nil {
		return fmt.Errorf("engine: reading keys/: %w", err)
	}
	if err := v.ss.noteKeyFiles(rows, now); err != nil {
		return err
	}
	op := &opener{ctx: ctx, s: v.s, u: &u, o: &v.o, now: now, rows: v.keys.untried(rows)}
	opened, sum, err := op.unlockPresent(v.vaultID, &tryBudget{})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if u.VaultKey == nil && op.arriving(v.vaultID, v.ss.timers) {
			return waiting(errKeyFileArriving)
		}
		if u.RecoveryKey != nil && errors.Is(err, format.ErrRecoveryKeyOtherVault) {
			// The recovery key belongs to the vault, and no file was left to
			// try it on.
			_, err = format.UnlockWithPassword(nil, nil)
		}
		return err
	}
	keyID := opened.Header.KeyID
	if slices.Contains(v.anchors.Superseded, keyID) {
		opened.Wipe()
		return ErrStaleKey
	}
	v.ring.root(keyID, &opened.VaultKey)
	opened.Wipe()
	switch {
	case u.Password != nil:
		v.keys.pwOpened[sum] = true
	case u.RecoveryKey != nil:
		v.keys.recOpened[sum] = true
	}
	res, err := v.runKeys(ctx, now, nil, u.RecoveryKey)
	if err != nil {
		return err
	}
	if err := v.ss.saveKeys(v.keys, res); err != nil {
		return err
	}
	v.publishKeys(res)
	return nil
}
