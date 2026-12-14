// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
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
// the plan's S4-11 (keySession.read): a file past it keeps no row, so an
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
// The binding of a key id to its key (the owner's decision on question Q24
// of the plan, with the changes its checks found) applies as at Open: a key
// file of a key this device records as current counts as opened only under
// a key that opens a key file of that key it records, the session's key for
// one decided first, then its stored copy, loaded only when a recorded key
// file of a current key is neither in keys/ nor authenticated in the
// session (unlockCopies), then its file in keys/ (keyBinding); and a key the
// device records nothing of, while
// it records a current key, becomes current only through a key replacement
// the pass verifies, an unlocker that gives only such keys getting
// ErrStaleKey, as an old password does. So a branch of a key fork that
// arrives once the other branch has superseded the old key gets ErrStaleKey
// on this device, the cost the owner accepted, until M7's fork handling.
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
//
// Its layout check and its reading of keys/ run, as a refresh's do, on a
// context that ends with ctx or with the session, which Close ends before
// it takes the gate (living), so a store call they make that checks its
// context, as store.Folder's do, stops once that context ends, a moment
// after Close begins; and before each try it checks that ctx and the
// session have not ended (opener.stopped). The reading of keys/ checks the
// session directly too (Vault.ended), between two key files that the store
// hands over and when a read fails, since that context ends with the
// session only once context.AfterFunc has run (keySession.read; the main
// Claude session's decision on finding keys-reading-sees-close-late of the
// third fix round of the review of slice 4's part B1, which the owner will
// confirm). So Close waits for one key file or one try, not for the other
// key files of keys/ that a writer filled, nor for every try F-077 allows
// (finding close-waits-for-unlock of the third fix round of the review of
// slice 4's part B1; the main Claude session's decision, which the owner
// will confirm); until that context ends, it also waits for the store call
// in flight, as the layout check's reads of the vault folder's top level,
// and while the store's listing of keys/ reads the entries it does not hand
// over, up to the next key file it hands over (listKeys; finding
// direct-check-sees-only-files-handed-over of the review of the fourth fix
// round, and the main Claude session's decision to narrow this claim rather
// than close that window, which the owner will confirm). What the reading
// of keys/ found becomes the session's only once the tries are over
// (keySession.read): the rows of keys/, and then their first-seen times in
// timers, saved before what the tries found is acted on. So an Unlock that
// Close or ctx cuts short before then gives the context's error and changes
// nothing: neither those rows nor timers, nor the key ring, the key for the
// keychain or Status. Once the tries are over, its key-file pass runs on
// ctx, and stops before its next read of a key file once ctx or the session
// has ended (keyPass.stop, Vault.ended): Close stops it there, with nothing
// to undo (the third choice beside the plan's 4.7, the owner's decision of
// 2026-12-13), and Unlock gives context.Canceled. On disk an Unlock cut in
// its pass leaves only the rows' first-seen times in timers, true values,
// and nothing else: the pass saves nothing before it has ended. In memory,
// a pass that ends before it decided whether it refuses the unlocker gives
// back the root and the marks of each key of the unlocker that is stale,
// superseded or retired alone, as a refusal would, and Unlock its own key's
// when it is among them (keyPass.giveBack, change 2 of the notes beside the
// plan's question Q24, per key), so that a later refresh of the session
// cannot record, under such a root, what a full run would refuse; it keeps
// the root of any other key, so a retry of the owner's own key replacement
// goes on where the cut pass stopped. A key of the unlocker that this
// device records nothing of keeps its root then, until Close: it becomes
// current only through a verified key replacement, and the binding wipes it
// once its key id is bound. That kept root is not harmless: a writer who
// knew an old password can plant, for the owner's next key, which this
// device has not met, a key file bearing that key's id under a key of the
// writer's own that the old password opens, which a cut Unlock with that
// password keeps as a root, and a second key file that it lists and that
// lists it back; a later refresh with nothing typed then records that key
// as superseded for good, and the owner's correct unlockers of it, its
// password, recovery key and saved key, get ErrStaleKey at Unlock and at
// Open on this device; and keyPass.edges counts a listing of a key the
// unlocker gave under any root the session holds for that key, not only
// under the key the unlocker gave in the call, so the owner's own Unlock
// of that key with any of the three before the refresh is refused too
// (finding cut-unlock-root-supersedes-unmet-key of the forgery check of
// the build of the binding, MAJOR, recorded with no change to the code
// beside the plan's question Q24, for the owner, where the runs of all
// three are quoted). A pass cut once it decided keeps what it gave, its
// files authenticated again by the next refresh.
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
	live, stop := v.living(ctx)
	defer stop()
	aside, layout, err := standIns(live, v.s)
	switch {
	case err != nil:
		if lerr := v.ended(live); lerr != nil {
			return lerr
		}
		return err
	case aside[store.KindKey]:
		return fmt.Errorf("%w: %w", ErrLayout, layout)
	}
	now := v.o.Clock.Now()
	ended := func() error { return v.ended(live) }
	rows, commit, err := v.keys.read(live, ended, v.s, v.o.Floor, now, v.o.Limits.FullListing, v.keyKeeper())
	if err != nil {
		return fmt.Errorf("engine: reading keys/: %w", err)
	}
	stale := staleKeys(v.anchors)
	budget := &tryBudget{}
	// The binding of a key id to its key: a key file the unlocker opens of a
	// current key counts only under a key that opens a key file of that key
	// this device records, the session's key for one first, then its stored
	// copy, then its file in keys/ (unlockCopies).
	copies, spoiled, err := v.unlockCopies(rows)
	if err != nil {
		return err
	}
	bind := newKeyBinding(live, v.s, v.o.Floor, v.anchors, rows, copies, v.sessionKeyOf, v.ss.durableBad || spoiled != nil)
	op := &opener{ctx: live, life: v.life, s: v.s, u: &u, o: &v.o, now: now, rows: v.keys.untried(rows), bind: bind}
	opened, sum, err := op.unlockPresent(v.vaultID, budget, stale)
	staleOpened := false
	if err != nil && op.stopped() == nil {
		old := &opener{ctx: live, life: v.life, s: v.s, u: &u, o: &v.o, now: now, rows: v.keys.authenticatedOf(rows, stale)}
		if found, _, oerr := old.unlockPresent(v.vaultID, budget, nil); oerr == nil {
			found.Wipe()
			staleOpened = true
		}
	}
	// The tries are over. Until now nothing of the session has changed but
	// keySession.read's guard against a clock that went back, so an Unlock
	// that Close or ctx ended during them, or during the reading of keys/,
	// gives the context's error and leaves the session as it was. From here
	// on it runs on ctx, and its key-file pass stops before its next read of
	// a key file once ctx or the session has ended (keyPass.stop).
	if lerr := v.ended(live); lerr != nil {
		if opened != nil {
			opened.Wipe()
		}
		return lerr
	}
	commit()
	if nerr := v.ss.noteKeyFiles(rows, now); nerr != nil {
		if opened != nil {
			opened.Wipe()
		}
		return nerr
	}
	if spoiled != nil {
		// keyfiles loaded damaged or newer: S4-7 holds from now on, as when
		// saveKeys finds it so, and the view turns report-only at once.
		v.ss.note("keyfiles", true, spoiled)
		v.noteStateBad(false)
	}
	if err != nil {
		if staleOpened {
			return ErrStaleKey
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
	res, err := v.runKeys(ctx, now, copies, map[[sha256.Size]byte][]byte{sum: op.opened}, u.RecoveryKey, keyID)
	if errors.Is(err, ErrStaleKey) {
		unmark()
		unroot()
		return ErrStaleKey
	}
	var pu passUndone
	if errors.As(err, &pu) {
		if pu.ids[keyID] {
			unmark()
			unroot()
		}
		return pu.error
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

// unlockCopies loads keyfiles for an Unlock when the binding of a key id to
// its key may need a stored copy: a recorded key file of a current key that
// is neither among rows, the reading of keys/, nor authenticated in the
// session, as the key file of a fork's other branch, whose key the session
// does not hold, once it has left keys/. Otherwise, and while S4-7 holds,
// it loads nothing, as saveKeys does, so whether an Unlock's binding and
// key-file pass see the copies depends on this device's state alone, not on
// which key file the unlocker opens (finding
// unlock-pass-copies-depend-on-binding of the forgery check of the design of
// the plan's question Q24). A keyfiles that loads damaged or of a newer
// schema gives no copies, and its error as spoiled, which the binding takes
// as S4-7 and Unlock notes once its tries are over; any other error of the
// load is a failed access to this device's state, which stops the Unlock
// before it acts (design 6.3).
func (v *Vault) unlockCopies(rows []keyRow) (copies [][]byte, spoiled, err error) {
	if v.ss.durableBad {
		return nil, nil, nil
	}
	have := rowsBySHA(rows)
	need := false
	for _, sums := range currentRecorded(v.anchors) {
		for _, sum := range sums {
			need = need || (have[sum] == nil && !v.keys.authenticated(sum))
		}
	}
	if !need {
		return nil, nil, nil
	}
	k, lerr := v.ss.dir.LoadKeyFiles()
	switch {
	case errors.Is(lerr, state.ErrDamaged), errors.Is(lerr, state.ErrNewer):
		return nil, lerr, nil
	case lerr != nil:
		return nil, nil, failed(fmt.Errorf("engine: loading keyfiles of this device's state: %w", lerr), true)
	case k == nil:
		return nil, nil, nil
	}
	return k.Files, nil, nil
}

// sessionKeyOf returns the key under which the session authenticated the
// key file of SHA-256 sum, or nil (keyBinding.known).
func (v *Vault) sessionKeyOf(sum [sha256.Size]byte) *seal.Key {
	if st := v.keys.files[sum]; st != nil && st.auth != nil && st.auth.via != nil && !st.auth.via.dropped {
		return &st.auth.via.key
	}
	return nil
}
