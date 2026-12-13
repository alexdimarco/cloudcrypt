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
	"github.com/alexdimarco/cloudcrypt/internal/store"
)

// errUnlockOtherVault: Unlock was given an Unlocker that expects another
// vault than the session's.
var errUnlockOtherVault = errors.New("engine: the unlocker expects another vault than this session's")

// Unlock tries u on the key files of keys/ that this session has not
// authenticated yet, set-aside ones included, highest fileGen first and, for
// a password, within F-077's caps (design 7.7, "Unlock"; the slice 4 plan's
// 4.7). It first asks the store's layout check, as Refresh's step 0 does
// (standIns; the plan's 3.2 step 0): while an entry stands in the place of
// keys/, with no real folder of exactly that name there (F-198), Unlock
// reads nothing through it and gives ErrLayout naming it, as Open does,
// before it changes the rows of keys/, their first-seen times in timers or
// any other state; while only packs/ or log/ is stood in for, it goes on,
// since it reads keys/ alone (the main Claude session's decision on the open
// item tests-loose-ends/open-6 of the first fix round of the review of
// slice 4's part B1, which the owner will confirm). keys/ is read again
// then, as a refresh reads it, within the cap of
// the plan's S4-11 (keySession.reread): a file past it keeps no row, so an
// Unlock does not try it. When a file opens,
// its key becomes one the session holds, and the key-file pass runs as at a
// refresh: it authenticates the files that key reaches, records them within
// the budget of the plan's 5.4, and saves the keyfiles copies, then anchors
// (design 6.3), unless a durable state file loaded damaged or newer (S4-7),
// when the pass runs in memory and nothing is saved; a save that loads
// keyfiles and finds it so makes the view report-only, as a refresh does.
// Merging the segments that waited for that key comes with the segments,
// later in slice 4.
//
// A stale key is one this device records as superseded, or as retired with
// no key file of the key recorded (F-213 as draft 7 amends it; M2-D68). A
// file of a stale key that opens does not end the attempt: the unlocker is
// tried on the untried files after it, within F-077's caps for a password,
// and a file of a key that is not stale wins (the main Claude session's
// decision on the first fix round's open item on the recovery key). An
// unlocker that opens only files of stale keys gives ErrStaleKey and
// changes nothing, as at Open: at once for a superseded key, whose key
// files supersede nothing, and for a retired one once the key-file pass has
// found that no key file of it that the unlocker opened is a key
// replacement, a file that supersedes a key current before the pass through
// a listing of that key with the key that opens a key file of it this
// device records, which would make the key current as any replacement does
// (keyPass.refused; the main Claude session's decisions on findings
// retired-refusal-blocks-owner-replacement and
// retired-replacement-forged-pair-goes-back of the second and third fix
// rounds of the review of slice 4's part A); the pass then gives back what
// it proved, authenticated and took from the unlocker. Whether or not the
// unlocker is refused, a key file of such a retired key that supersedes a
// key current before the pass but is no such key replacement is recorded
// nowhere (keyPass.plan, step 2; the main Claude session's decision on
// finding old-recovery-key-forged-pair-one-step of the fourth fix round).
// When no untried file opens, the unlocker is also tried, within what is
// left of F-077's caps, on the files of keys/ of stale keys that the
// session has authenticated, which it never tries otherwise, so an old
// password is told it is old there too.
//
// When no file opens, a password or a recovery key gives an error of class
// wire.Waiting while a file is listed at its correct name but not
// delivered, or not ready, with a name's fileGen above the fileGen mark this
// device records, first seen less than Limits.Grace ago: it may be the file
// the unlocker opens, so a correct password is not called wrong (M2R-21;
// the plan's 3.1 step 5, the rule Open applies, as the main Claude session
// refined it; finding unlock-waiting-unrecorded-filegen) [judgement: the
// mark and the 24 hours are Open's]. Otherwise a password or a recovery key
// gives format.ErrUnlock, and a saved key ErrStaleKey, as at Open (design
// 5.2 step 4). A recovery key of another vault gives
// format.ErrRecoveryKeyOtherVault (F-146). Unlock never writes to the vault
// folder. A failed access to this device's state stops it before it acts,
// and Status gives its time and class as LastStateWriteFailure (design 6.3;
// M2R-55).
func (v *Vault) Unlock(ctx context.Context, u Unlocker) (err error) {
	if err := u.check(); err != nil {
		return err
	}
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return ErrClosed
	}
	defer func() { v.noteFailure(err) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case u.VaultID != ([16]byte{}) && u.VaultID != v.vaultID:
		return errUnlockOtherVault
	case u.RecoveryKey != nil && !u.RecoveryKey.BelongsTo(v.vaultID):
		return format.ErrRecoveryKeyOtherVault
	}
	aside, layout, err := standIns(ctx, v.s)
	switch {
	case err != nil:
		return err
	case aside[store.KindKey]:
		return fmt.Errorf("%w: %w", ErrLayout, layout)
	}
	now := v.o.Clock.Now()
	rows, err := v.keys.reread(ctx, v.s, v.o.Floor, now, v.o.Limits.FullListing, v.keyKeeper())
	if err != nil {
		return fmt.Errorf("engine: reading keys/: %w", err)
	}
	if err := v.ss.noteKeyFiles(rows, now); err != nil {
		return err
	}
	stale := staleKeys(v.anchors)
	budget := &tryBudget{}
	op := &opener{ctx: ctx, s: v.s, u: &u, o: &v.o, now: now, rows: v.keys.untried(rows)}
	opened, sum, err := op.unlockPresent(v.vaultID, budget, stale)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		old := &opener{ctx: ctx, s: v.s, u: &u, o: &v.o, now: now, rows: v.keys.authenticatedOf(rows, stale)}
		if found, _, oerr := old.unlockPresent(v.vaultID, budget, nil); oerr == nil {
			found.Wipe()
			return ErrStaleKey
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if u.VaultKey == nil && op.arriving(rows, v.vaultID, v.ss.timers, v.anchors) {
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
	_, unroot := v.ring.rootUndoable(keyID, &opened.VaultKey)
	opened.Wipe()
	unmark := v.keys.markOpened(sum, &u)
	res, err := v.runKeys(ctx, now, nil, u.RecoveryKey, keyID)
	if errors.Is(err, ErrStaleKey) {
		unmark()
		unroot()
		return ErrStaleKey
	}
	if err != nil {
		return err
	}
	if err := v.ss.saveKeys(v.keys, res); err != nil {
		res.undo()
		return err
	}
	v.publishKeys(res)
	return nil
}
