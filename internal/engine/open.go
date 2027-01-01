// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync/atomic"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Unlocker carries exactly one of Password, RecoveryKey and VaultKey
// (design 5.1). The engine copies what it keeps, and the caller wipes its
// own copies.
type Unlocker struct {
	Password    []byte
	RecoveryKey *format.RecoveryKey
	// VaultKey is a key from the keychain, with KeyID and VaultID set.
	VaultKey *seal.Key
	KeyID    [16]byte
	// VaultID is the vault the caller expects; zero when joining.
	VaultID [16]byte
}

// check refuses an Unlocker that carries none or several of its three, or
// a VaultKey without its key id and vault id.
func (u *Unlocker) check() error {
	n := 0
	for _, set := range []bool{u.Password != nil, u.RecoveryKey != nil, u.VaultKey != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("engine: an Unlocker carries exactly one of Password, RecoveryKey and VaultKey")
	}
	if u.VaultKey != nil && (u.KeyID == [16]byte{} || u.VaultID == [16]byte{}) {
		return errors.New("engine: an Unlocker's VaultKey needs its KeyID and VaultID")
	}
	return nil
}

// Open opens a session of the vault in the vault folder of s with u (design
// 5.2; the slice 4 plan's 3.1). It writes nothing to the vault folder.
//
//  1. The store's layout check, when the store has one: an entry standing
//     in the place of keys/, packs/ or log/, with no real folder of exactly
//     that name there, gives ErrLayout naming it (F-198).
//  2. keys/ is listed, and each file read once, at most its cap and one
//     byte, and classed: not delivered, not ready, of another build,
//     refused, or parsed, its header unverified (F-007, F-018, F-161). The
//     rows are kept within the cap of the plan's S4-11 (keyKeeper), a key
//     file that parses, of the vault u expects, first; when this reading
//     passed the cap, keys/ is read again once this device's state of the
//     vault is open, so the rows of the key files it records are kept
//     first.
//  3. When every key file is of another build and this device's state of
//     the vault u expects records no key file it authenticated, Open
//     refuses with ErrOtherBuild, F-164's message, and makes no state
//     folder (F-164).
//  4. The vault is u.VaultID's; joining, it is the vault of the first key
//     file u opens, group by group (design 5.2 step 3; F-171). While no key
//     file of the vault, or of any vault when joining, is delivered and
//     this device's state records none, Open gives an error of class
//     wire.Waiting (design 5.2 step 9). This device's state of the vault is
//     then opened, made if it is new, and loaded; a file of it of a newer
//     schema, or a durable one damaged in both copies, opens the vault
//     read-only and report-only, and no durable file is saved until a newer
//     build or accepting the folder ends it (design 6.1; S4-7). Key files
//     not delivered get their first-seen times.
//  5. u is tried on the key files of keys/, then on this device's stored
//     copies of its current keys' key files that are not in keys/ as files
//     it can read (F-213). A key file of a stale key, one this device
//     records as superseded, or as retired with no key file of it recorded,
//     does not end the attempt: u is tried on, within F-077's caps for a
//     password, and the stored copies are tried too, until a file of a key
//     that is not stale opens; only when none does is the stale key's file
//     the one u opened (the main Claude session's decision on the first fix
//     round's open item on the recovery key). A key file of a key this
//     device records as current that u opens under another key than the one
//     that opens a key file of that key this device records, its stored
//     copy first, then its file in keys/, does not count as opened either:
//     u is tried past it, and it gives format's one refusal (keyBinding; B1
//     of the binding of a key id to its key, the owner's decision on
//     question Q24 of the plan), so an old password that opens a key file
//     planted under the current key's id opens nothing. While S4-7 holds and
//     no recorded key file of any current key can be read, no key id is
//     bound so, as at a first Open. When none opens, a saved key
//     gives ErrStaleKey; a password or recovery key gives an error of class
//     wire.Waiting while a key file that may be new is still arriving, and
//     otherwise format.ErrUnlock (F-078), or format.ErrRecoveryKeyOtherVault
//     for a recovery key of another vault (F-146).
//  6. The key-file pass authenticates every key file of the vault whose key
//     u gives, directly or through the history blocks of key files whose
//     key is not recorded as superseded, present or stored, and records
//     each one in this device's state, its copy, then its entry; finds the
//     superseded keys in rounds from the keys the device trusts (S4-8), the
//     current and retired keys, the marks, the current key generation, the
//     key-file half of minWriter and the key KeyForKeychain gives, an older
//     vault, and the key files that Lock the vault (design 7.1, 7.2). A key
//     file whose password slot F-076 refused is recorded only once a
//     recovery key authenticated it (F-083). A key this device records as
//     retired, with no key file of it recorded, becomes current only through
//     a key replacement that u opened itself whose listing of a current key
//     gives the key that opens a key file of that key this device records;
//     a key file of it that supersedes a current key otherwise is recorded
//     nowhere, also when u opens a key file of a key that is not stale too,
//     and so are its other key files until such a replacement makes it
//     current (keyPass.plan, steps 2 and 4). When every key whose key files
//     u opened itself, not through a history block, is stale, and no key
//     file of them that u opened is such a key replacement, Open gives
//     ErrStaleKey and saves nothing (F-213, as draft 7 amends its last
//     sentence; M2-D68; keyPass.refused).
//     With the binding of a key id to its key (the owner's decision on
//     question Q24 of the plan, with the changes its checks found): a key
//     file of a current key that this device does not record authenticates
//     only under the key that opens a key file of that key it records (B1);
//     a key it records nothing of, while it records a current key, becomes
//     current only through a key replacement verified as above, and an
//     unlocker that gives only such keys is refused with ErrStaleKey too
//     (B2); at a first Open a key file of the key u opened counts only under
//     the key u gave (first); a listing of a key u gave counts only with the
//     key u gave; and the key KeyForKeychain gives is the one that opened
//     the winner's recorded key file (B3). While S4-7 holds and no recorded
//     key file of any current key can be read, the pass runs as at a first
//     Open, with neither B1 nor B2, saves nothing, merges no new segment,
//     and KeyForKeychain gives no key for the rest of the session
//     (keyPass.blind). The pass authenticates the file u opened from the
//     bytes the try read, and a recorded key file whose copy keyfiles holds
//     from that copy, so a store error at a second read cannot refuse a
//     correct new key (keyPass.pinned, keyPass.gather).
//     The pass also repairs what a crash between a keyfiles copy and its
//     anchors entry leaves (the plan's 3.5): a recorded key file present
//     whose copy is missing is copied again, and a copy of no entry dropped;
//     and seen/tags is brought up to rows of the seen set above it, and at
//     a fork's tie to the row of the smaller object id, as a crash between
//     the seen/xx files and seen/tags leaves them (repairSeenTags).
//  7. The tree of the seen set is loaded from the tree's cache, when its
//     key's inputs are the session's and every segment it lists a row of
//     the seen set not dropped, with the history file cut back to the
//     length the cache names, and the rows it lacks merged (loadCache,
//     catchUp); or else rebuilt, each segment of the seen set read again
//     (the plan's 3.1 step 7 and 3.4): by a tree.Builder that step 8's
//     listing keeps open (buildAtOpen; the main Claude session's decision
//     J82 of 2026-12-27), or, while timers holds a spell of roots past the
//     share over a seen set that holds a row, by a rebuild finished here
//     (rebuild); then the other generations of the history file are
//     removed (treeAtOpen). The facts files that no row of the seen set
//     names, and that are not own, are removed (cleanFacts; the plan's 3.1
//     step 8).
//  8. A full listing of log/ and packs/, one shard folder at a time, which
//     reads, identifies and classifies each file of log/, and merges the
//     segments admitted under a current key, saved in the seen set first
//     (refreshFolder; the plan's 3.1 step 9 as far as its 3.2 steps 2 to 7
//     and 9), whose sentinel judges the seen set once log/ is listed, so
//     the view Open publishes carries its verdict (sentinel.go; its 3.2
//     step 3); the presence of packs is checked as packs/ is listed
//     (presence.go), and the orphan clock runs once the listing ends, so
//     the view Open publishes releases the orphan roots that are due
//     (orphans.go; its 3.2 step 8). The rebuild of step 7 is given the
//     release state that the last whole full listing gave, its set and its
//     mode (the main Claude session's decision G1 of 2026-12-15), and a
//     tree from the cache is merged with it (catchUp). At a first sync,
//     when the seen set is empty as the listing begins, the segments it
//     admits, each batch saved first as before, go to a tree.Builder
//     rather than to the tree one merge at a time, and the Builder is
//     finished with that release state once log/ is listed, before the
//     sentinel's verdict, the presence checks and the orphan clock read
//     the tree (firstsync.go; the main Claude session's decision J80 of
//     2026-12-26); a failure of the history file that the Builder meets is
//     recorded, the tree the listing started from kept and every row left
//     unmerged, so that the first refresh rebuilds, as below. When step 7
//     takes no cache, its rebuild's Builder is that Builder, kept open
//     through the listing, but while timers holds a spell of roots past the
//     share over a seen set that holds a row (buildAtOpen; the main Claude
//     session's decision J82 of 2026-12-27); over a seen set that held a row
//     as step 7 began, a failure of the history file that it meets fails
//     Open, as a failed rebuild at step 7 does.
//  9. When accepted's HeldUnlisted mark is set, as an acceptance that a
//     Close, the end of its caller's context or a crash cut short between
//     its step 5 and its rebuild's listing leaves it, or accepted loaded
//     damaged or newer, which takes the mark as set: each row of the seen
//     set the tree does not hold is listed in accepted as a segment of
//     unknown versions and the mark cleared, in one save; or, while S4-7
//     holds, each such row is hidden, nothing being saved, so that the view
//     Open publishes is report-only and Status names it (relistAtOpen; the
//     main Claude session's decision J78 of 2026-12-26). A failed save of
//     the list hides each such row too, the mark staying set, and is
//     recorded as Status.LastStateWriteFailure; Open goes on, so that a
//     state folder where accepted cannot be saved still opens, report-only
//     (decision J79 of 2026-12-26).
//
// A failure of the history file that the catch-up of step 7 or the merges
// of step 8 meet is recorded as Status.LastStateWriteFailure, and holds back
// only the segments whose merge meets it: Open publishes the cache's tree as
// far as it is caught up, and the rebuild that the failure asks for comes
// at the first refresh, where LR-10's wait applies (rebuildInSession; the
// main Claude session's decision G7 of 2026-12-15). Only when settling the
// release state of the view Open publishes fails to read the history file
// does Open rebuild the tree into a new generation before it publishes
// (rebuildAtOpen) [judgement]. With no cache to use there is no cached tree
// to publish: a failure of the history file that step 7's Builder meets
// over a seen set that held a row, at step 7, in step 8's listing or as it
// is finished, fails Open (errBuildAtOpen; decision J82), and only a first
// sync's is recorded, as step 8 says.
//
// Open publishes one view, at its end. Status lists the stops that hold.
func Open(ctx context.Context, s store.Store, u Unlocker, o Options) (*Vault, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	if err := u.check(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkLayout(ctx, s); err != nil {
		return nil, err
	}
	// Before this device's state of the vault is open, the cap of S4-11
	// cannot keep the rows of the key files it records first; open reads
	// keys/ again once it is, if this reading passed the cap.
	rows, over, err := readKeys(ctx, s, o.Floor, newKeyKeeper(o.tableCaps().keyRows, nil, u.VaultID, nil, nil))
	if err != nil {
		return nil, fmt.Errorf("engine: reading keys/: %w", err)
	}
	op := &opener{ctx: ctx, s: s, u: &u, o: &o, now: o.Clock.Now(), rows: rows, over: over}
	if err := op.otherBuild(); err != nil {
		return nil, err
	}
	return op.open()
}

// checkLayout asks a store that can tell (store.LayoutChecker) whether an
// entry stands in the place of keys/, packs/ or log/ while no real folder
// of exactly that name is there (F-198; design 5.2 step 1 with its notes,
// M2R-31), and gives ErrLayout naming it. A case variant beside the real
// folder is no error (F-011). Without the check, keys/ stood in for would
// list as empty and the vault would wait for ever, saying nothing of why.
func checkLayout(ctx context.Context, s store.Store) error {
	lc, ok := s.(store.LayoutChecker)
	if !ok {
		return nil
	}
	err := lc.CheckLayout(ctx)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrLayout):
		return fmt.Errorf("%w: %w", ErrLayout, err)
	}
	return fmt.Errorf("engine: checking the vault folder's layout: %w", err)
}

// otherBuild refuses the vault with ErrOtherBuild, whose text is F-164's
// message, when keys/ holds at least one file a reader considers, every
// one of another build (F-027, F-030), and this device's state of the
// expected vault records no key file it authenticated (F-164; design 5.2
// step 2). Joining, no vault is expected, so the answer is ErrOtherBuild. A
// device that authenticated one goes on, and the key-file pass Locks it
// (F-165; M2-D66). State is read with state.OpenReadOnly, so a refusal makes
// no state folder (the slice 4 plan's 2.5).
func (op *opener) otherBuild() error {
	if len(op.rows) == 0 || op.over.notOther {
		return nil
	}
	for i := range op.rows {
		if op.rows[i].class != keyOtherBuild {
			return nil
		}
	}
	if op.u.VaultID != ([16]byte{}) {
		recorded, err := op.records()
		if err != nil || recorded {
			return err
		}
	}
	return ErrOtherBuild
}

// records reports, once per Open, whether this device's state of the
// expected vault records a key file it authenticated (stateRecords).
func (op *opener) records() (bool, error) {
	if op.recorded == nil {
		r, err := stateRecords(op.o.StateRoot, op.u.VaultID)
		if err != nil {
			return false, err
		}
		op.recorded = &r
	}
	return *op.recorded, nil
}

// errNoKeyFile: no key file of the vault, or when joining of any vault, has
// been delivered, and this device's state records none, so there is no
// stored copy to try either: a device joining, or one whose state was lost
// (design 5.2 step 9; the slice 4 plan's 3.1 step 11).
var errNoKeyFile = errors.New("engine: no key file of the vault has been delivered yet")

// errKeyFileArriving: the password or recovery key opens no key file
// delivered and no stored copy while a newer key file is still arriving,
// which it may open (the slice 4 plan's 3.1 step 5, M2R-21's reason).
var errKeyFileArriving = errors.New("engine: a newer key file is still arriving; try again once it has")

// waiting returns reason as an error of class wire.Waiting, never a format
// error (design 5.2 step 9, J3).
func waiting(reason error) error { return &wire.Error{Class: wire.Waiting, Offset: -1, Err: reason} }

// hasVaultFile reports whether keys/ holds a delivered key file that
// parsed, of the vault vault, or of any vault for the zero id. Past the cap
// of S4-11 it need not look: a key file that parses, of the vault Open
// expects or of any vault when joining, ranks first, so one keeps a row
// whenever one is there (keyKeeper).
func (op *opener) hasVaultFile(vault [16]byte) bool {
	for i := range op.rows {
		if r := &op.rows[i]; r.class == keyParsed && (vault == [16]byte{} || r.hdr.VaultID == vault) {
			return true
		}
	}
	return false
}

// arriving reports whether a key file of rows, the whole reading of keys/,
// is listed at its name (F-015) but not delivered, or not ready, first seen
// less than Limits.Grace ago, with a name's fileGen above the fileGen mark
// that a, this device's anchors of the vault, records (the slice 4 plan's
// 3.1 step 5, as the main Claude session refined it toward M2R-21)
// [judgement]: it may be the file a new password or recovery key opens, so
// that one is not called wrong. A new key file's fileGen is above every
// fileGen its writer recorded (F-054), and a device records fileGens only
// from key files that authenticated and are not superseded (F-081), so the
// mark says where a new key file's fileGen can be, and a delivered key file
// does not: junk, or a key file of a superseded key, at any fileGen, neither
// keeps a wrong password waiting nor makes a right one wrong (finding
// unlock-waiting-unrecorded-filegen of the second fix round of the review of
// slice 4's part A). A device whose anchors record no key file, as one
// joining (a nil a), has no mark, and compares with the newest delivered key
// file of the vault, or of any vault for the zero id: a residual, since that
// file may be junk or of a superseded key. The first-seen time is the one
// timers holds, which Open and Unlock bring up to the reading of keys/
// before they ask (sessionState.noteKeyFiles), or now for a device joining,
// which keeps none. When timers is given, a key file it holds no time for,
// one past S4-10's share of unknown names (keyFileTimers; timers.go),
// counts as past Limits.Grace, so a wrong password gets format's one
// refusal, not a wait, whatever junk sits past the share (finding
// wrong-password-waits-while-share-full of the review of the slice 4
// plan's sub-step 8, parts 3 and 4) [judgement: fail closed; while junk
// fills the share, the right new password whose key file is still arriving
// past it is called wrong until that file is delivered, against M2R-21, a
// residual].
//
// Two residuals stay, each recorded in the plan. A device joining without
// the vault id opens no state before a file opens, so it keeps no timers,
// and every first-seen time is now: a wrong password is told to wait for as
// long as bytes stay at a correct name whose fileGen is above that of every
// delivered key file, with no limit, while a device joining with the vault
// id opens its state first and stops waiting after Limits.Grace; a correct
// password still opens its file (the plan's 3.1 step 5; finding
// joining-wrong-password-waits-without-limit of the third fix round of the
// review of slice 4's part A). And the mark is this device's, while F-054
// bounds a new key file's fileGen by its writer's: when this device
// recorded a key file of a current key newer than any the writer of a key
// replacement had seen, as after a password change on another device, the
// replacement's name is at or below the mark, and while its file arrives
// the right new password is called wrong, against M2R-21, which the owner
// weighs (the plan's section 8; finding
// waiting-mark-misses-concurrent-current-key-file of the same round).
func (op *opener) arriving(rows []keyRow, vault [16]byte, timers *state.Timers, a *state.Anchors) bool {
	var top uint64
	delivered := false
	if a != nil && len(a.Entries) > 0 {
		top, delivered = a.MarkFileGen, true
	} else {
		for i := range rows {
			if r := &rows[i]; r.class == keyParsed && (vault == [16]byte{} || r.hdr.VaultID == vault) {
				top, delivered = max(top, r.hdr.FileGen), true
			}
		}
	}
	first := map[string]int64{}
	if timers != nil {
		for _, nd := range timers.NotDelivered {
			first[nd.Name] = nd.FirstSeen
		}
	}
	now := op.now.UnixNano()
	for i := range rows {
		r := &rows[i]
		if !r.arriving() || !r.fits || (delivered && r.nameGen <= top) {
			continue
		}
		seen, ok := first["keys/"+r.name]
		switch {
		case !ok && timers != nil:
			continue
		case !ok || seen > now:
			seen = now
		}
		if op.now.Sub(time.Unix(0, seen)) < op.o.Limits.Grace {
			return true
		}
	}
	return false
}

// stateRecords reports whether this device's state of the vault records a
// key file it authenticated: an entry in anchors or a copy in keyfiles,
// read without writing. Either file damaged in both copies, or of a newer
// schema, counts as recording one, since each is written only once a key
// file authenticated (design 6.2, 6.3) [judgement]. No state folder records
// none.
func stateRecords(root string, vault [16]byte) (bool, error) {
	d, err := state.OpenReadOnly(root, vault)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("engine: reading this device's state of the vault: %w", err)
	}
	defer d.Close()
	unreadable := func(err error) bool { return errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer) }
	a, err := d.LoadAnchors()
	switch {
	case unreadable(err):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("engine: reading anchors of this device's state: %w", err)
	case len(a.Entries) > 0:
		return true, nil
	}
	k, err := d.LoadKeyFiles()
	switch {
	case unreadable(err):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("engine: reading keyfiles of this device's state: %w", err)
	}
	return len(k.Files) > 0, nil
}

// opener is one run of Open, or the tries of an Unlock.
type opener struct {
	ctx context.Context
	// life is, for an Unlock, the session's context, which Close ends
	// before it takes the gate (Vault.life), checked before each try
	// (stopped); nil at Open.
	life context.Context
	s    store.Store
	u    *Unlocker
	o    *Options
	now  time.Time
	rows []keyRow
	// over is what the reading of keys/ counted past the cap of S4-11.
	over keyOverflow
	// recorded caches records.
	recorded *bool
	// bind, when set, is the binding of a key id to its key on this device
	// (keyBinding): a key file the unlocker opens under another key than
	// the one that opens a key file of its key id that this device records
	// does not count as opened (unlockPresent).
	bind *keyBinding
	// opened holds the bytes of the key file the attempt returned, as it
	// read them, which the key-file pass takes rather than read that file
	// again (keyPass.pinned).
	opened []byte
	// first, when set, holds the SHA-256 of the key files of its current
	// keys that this device records, which step 1 of accepting the folder
	// tries before any other file (unlockRecordedFirst; the main Claude
	// session's decision J21 of 2026-12-15); Open and Unlock leave it nil.
	first map[[sha256.Size]byte]bool
}

// keyBinding answers, at the unlocker's tries, whether a key under which
// the unlocker opened a key file is the key this device binds to that key
// id (B1 of the binding of a key id to its key, the owner's decision on
// question Q24 of the slice 4 plan): for a key current in this device's
// anchors, a key that opens one of its recorded key files, among those the
// session authenticated (known), the stored copies and the files of keys/;
// for any other key id, any key, the key-file pass deciding (keyPass.plan,
// B2). While S4-7 holds and no recorded key file of any current key can be
// read, it binds no key id, as at a first Open (blind; the main Claude
// session's decision (3) of 2026-12-14), as the key-file pass then runs.
type keyBinding struct {
	ctx   context.Context
	s     store.Store
	floor seal.Floor
	// recorded holds, by current key, the SHA-256 of each of its recorded
	// key files; rows the parsed rows of keys/ by SHA-256.
	recorded map[[16]byte][][sha256.Size]byte
	rows     map[[sha256.Size]byte]*keyRow
	// known, when set, gives the key under which the session authenticated
	// the recorded key file of SHA-256 sum, or nil (Unlock).
	known func(sum [sha256.Size]byte) *seal.Key
	// copies gives the stored copies by SHA-256, made once when first asked.
	copies func() map[[sha256.Size]byte][]byte
	// unreadable: S4-7 holds, or for a device joining, keyfiles loaded
	// damaged or newer.
	unreadable bool
	// load, when set, fills the binding's fields from this device's state
	// once it is first asked (storedBinding).
	load func(b *keyBinding)
	// blindOnce and isBlind cache blind's answer.
	blindOnce bool
	isBlind   bool
}

// newKeyBinding returns the binding of anchors a, with rows the rows of
// keys/, copies the keyfiles copies the caller holds, known as for
// keyBinding.known, and unreadable as S4-7 says.
func newKeyBinding(ctx context.Context, s store.Store, floor seal.Floor, a *state.Anchors, rows []keyRow, copies [][]byte, known func([sha256.Size]byte) *seal.Key, unreadable bool) *keyBinding {
	return &keyBinding{
		ctx: ctx, s: s, floor: floor, recorded: currentRecorded(a), rows: rowsBySHA(rows),
		known: known, copies: copiesBySHA(copies), unreadable: unreadable,
	}
}

// currentRecorded returns, for each key that a records as current, the
// SHA-256 of each of its recorded key files.
func currentRecorded(a *state.Anchors) map[[16]byte][][sha256.Size]byte {
	sup := setOf(a.Superseded)
	m := map[[16]byte][][sha256.Size]byte{}
	for _, e := range a.Entries {
		if !sup[e.KeyID] {
			m[e.KeyID] = append(m[e.KeyID], e.SHA256)
		}
	}
	return m
}

// rowsBySHA returns the parsed rows of rows by SHA-256.
func rowsBySHA(rows []keyRow) map[[sha256.Size]byte]*keyRow {
	m := map[[sha256.Size]byte]*keyRow{}
	for i := range rows {
		if rows[i].class == keyParsed {
			m[rows[i].sha] = &rows[i]
		}
	}
	return m
}

// copiesBySHA returns a function that gives copies by SHA-256, hashed once,
// when first called.
func copiesBySHA(copies [][]byte) func() map[[sha256.Size]byte][]byte {
	var m map[[sha256.Size]byte][]byte
	return func() map[[sha256.Size]byte][]byte {
		if m == nil {
			m = make(map[[sha256.Size]byte][]byte, len(copies))
			for _, c := range copies {
				m[sha256.Sum256(c)] = c
			}
		}
		return m
	}
}

// blind reports whether S4-7 holds while no recorded key file of any
// current key can be read: none is among the rows of keys/, the stored
// copies or the files the session authenticated, as the key-file pass
// finds (keyPass.blind).
func (b *keyBinding) blind() bool {
	if !b.unreadable {
		return false
	}
	if !b.blindOnce {
		b.blindOnce, b.isBlind = true, true
		for _, sums := range b.recorded {
			for _, sum := range sums {
				if b.rows[sum] != nil || b.copies()[sum] != nil || (b.known != nil && b.known(sum) != nil) {
					b.isBlind = false
				}
			}
		}
	}
	return b.isBlind
}

// opens reports whether key, under which the unlocker opened a key file of
// id, may stand for id on this device: when id is a current key of this
// device's anchors, only a key that opens a recorded key file of id, the
// session's key for one decided first, then its stored copy, then its file
// in keys/, read again; otherwise any key.
func (b *keyBinding) opens(id [16]byte, key *seal.Key) bool {
	if b.load != nil {
		b.load(b)
		b.load = nil
	}
	sums, ok := b.recorded[id]
	if !ok || b.blind() {
		return true
	}
	try := func(kf *format.KeyFile) bool {
		o, err := kf.UnlockWithVaultKey(key)
		if err != nil {
			return false
		}
		o.Wipe()
		return true
	}
	for _, sum := range sums {
		if b.known != nil {
			if k := b.known(sum); k != nil {
				if seal.Equal(k[:], key[:]) {
					return true
				}
				continue
			}
		}
		if c := b.copies()[sum]; c != nil {
			if kf, err := format.ParseKeyFile(c, b.floor); err == nil && try(kf) {
				return true
			}
			continue
		}
		if r := b.rows[sum]; r != nil {
			if kf, _, err := loadKeyFile(b.ctx, b.s, r, b.floor); err == nil && try(kf) {
				return true
			}
		}
	}
	return false
}

// unboundRefusal is the refusal a key file gives that the unlocker opened
// under another key than the one this device binds to its key id
// (keyBinding): format's one refusal (F-078), as for a wrong password.
func unboundRefusal() error {
	_, err := format.UnlockWithPassword(nil, nil)
	return err
}

// reread reads keys/ again once this device's state of the vault is open,
// as ss, when the first reading passed the cap of S4-11 without the rows of
// the key files this device records, so that they are kept first
// (keyKeeper), with the file of SHA-256 pin, the one an unlocker opened,
// when it is set.
func (op *opener) reread(ss *sessionState, vault [16]byte, pin *[sha256.Size]byte) error {
	if op.over.files == 0 {
		return nil
	}
	keep := newKeyKeeper(op.o.tableCaps().keyRows, recordedOf(ss.anchors), vault, setAsideOf(ss.anchors), nil)
	if pin != nil {
		keep.pinned[*pin] = true
	}
	rows, over, err := readKeys(op.ctx, op.s, op.o.Floor, keep)
	if err != nil {
		return fmt.Errorf("engine: reading keys/: %w", err)
	}
	op.rows, op.over = rows, over
	return nil
}

// open chooses the vault, authenticates u, loads state and runs the
// key-file pass.
func (op *opener) open() (*Vault, error) {
	var ss *sessionState
	var opened *format.OpenedKeyFile
	var sum [sha256.Size]byte
	var err error
	if vault := op.u.VaultID; vault != ([16]byte{}) {
		if !op.hasVaultFile(vault) {
			recorded, err := op.records()
			if err != nil {
				return nil, err
			}
			if !recorded {
				return nil, waiting(errNoKeyFile)
			}
		}
		if ss, err = openState(op.o, vault); err != nil {
			return nil, err
		}
		if err := op.reread(ss, vault, nil); err != nil {
			ss.close()
			return nil, err
		}
		if err := ss.noteKeyFiles(op.rows, op.now, recordedOf(ss.anchors), op.o.timerShares(), listedUse(ss.timers)); err != nil {
			ss.close()
			return nil, err
		}
		op.bind = newKeyBinding(op.ctx, op.s, op.o.Floor, ss.anchors, op.rows, ss.keyFiles.Files, nil, ss.durableBad)
		if opened, sum, err = op.unlockOwn(ss, vault); err != nil {
			if op.u.VaultKey == nil && op.arriving(op.rows, vault, ss.timers, ss.anchors) {
				err = waiting(errKeyFileArriving)
			}
			ss.close()
			return nil, err
		}
	} else {
		if !op.hasVaultFile([16]byte{}) {
			return nil, waiting(errNoKeyFile)
		}
		if opened, sum, err = op.chooseVault(); err != nil {
			if op.arriving(op.rows, [16]byte{}, nil, nil) {
				err = waiting(errKeyFileArriving)
			}
			return nil, err
		}
		if ss, err = openState(op.o, opened.Header.VaultID); err != nil {
			opened.Wipe()
			return nil, err
		}
		if err := op.reread(ss, opened.Header.VaultID, &sum); err != nil {
			opened.Wipe()
			ss.close()
			return nil, err
		}
		if err := ss.noteKeyFiles(op.rows, op.now, recordedOf(ss.anchors), op.o.timerShares(), listedUse(ss.timers)); err != nil {
			opened.Wipe()
			ss.close()
			return nil, err
		}
	}
	v, err := op.start(ss, opened, sum)
	if err != nil {
		ss.close()
		return nil, err
	}
	return v, nil
}

// chooseVault chooses the vault a device joins (design 5.2 step 3; the
// slice 4 plan's 3.1 step 4): it groups the parsed key files of keys/ by
// their unverified header vault id, and tries u on each group, the group
// with the highest fileGen first, then by vault id [judgement]; a password
// within F-077's caps in total over every group, and a recovery key only on
// the groups whose vault id its fingerprint matches (F-146). The first group
// in which a file opens chooses the vault (F-171), and of that group the
// file unlockPresent gives, which tries past key files of keys that this
// device's state of that vault, if it has one, records as stale
// (storedStale), and key files of a key it records as current that u
// opened under another key than that key's bound key (storedBinding); its
// SHA-256 comes with it. When none opens, it returns the
// last refusal, format's one refusal for a password or recovery key that was
// tried (F-078), or the refusal of a recovery key that belongs to none of
// the vaults.
func (op *opener) chooseVault() (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	type group struct {
		id  [16]byte
		top uint64
	}
	var groups []group
	at := map[[16]byte]int{}
	for i := range op.rows {
		r := &op.rows[i]
		if r.class != keyParsed {
			continue
		}
		if g, ok := at[r.hdr.VaultID]; ok {
			groups[g].top = max(groups[g].top, r.hdr.FileGen)
			continue
		}
		at[r.hdr.VaultID] = len(groups)
		groups = append(groups, group{id: r.hdr.VaultID, top: r.hdr.FileGen})
	}
	slices.SortFunc(groups, func(a, b group) int {
		if c := cmp.Compare(b.top, a.top); c != 0 {
			return c
		}
		return bytes.Compare(a.id[:], b.id[:])
	})
	var err error = format.ErrRecoveryKeyOtherVault
	if op.u.Password != nil {
		_, err = format.UnlockWithPassword(nil, op.u.Password)
	}
	budget := &tryBudget{}
	for _, g := range groups {
		if op.u.RecoveryKey != nil && !op.u.RecoveryKey.BelongsTo(g.id) {
			continue
		}
		op.bind = op.storedBinding(g.id)
		o, sum, gerr := op.unlockPresent(g.id, budget, op.storedStale(g.id))
		op.bind = nil
		if gerr == nil {
			return o, sum, nil
		}
		if ctxErr := op.ctx.Err(); ctxErr != nil {
			return nil, [sha256.Size]byte{}, ctxErr
		}
		err = gerr
	}
	return nil, [sha256.Size]byte{}, err
}

// storedStale returns, for a device joining, the test of stale keys
// (staleKeys) of this device's state of the vault vault, read without
// writing, and only once a file opens: a vault whose state this device does
// not hold, or cannot read now, reports no key [judgement: Open opens the
// chosen vault's state properly afterwards, and the key-file pass then
// refuses a stale key's unlocker as at any Open].
func (op *opener) storedStale(vault [16]byte) func(id [16]byte) bool {
	var stale func(id [16]byte) bool
	return func(id [16]byte) bool {
		if stale == nil {
			stale = func([16]byte) bool { return false }
			if d, err := state.OpenReadOnly(op.o.StateRoot, vault); err == nil {
				if a, err := d.LoadAnchors(); err == nil && a != nil {
					stale = staleKeys(a)
				}
				d.Close()
			}
		}
		return stale(id)
	}
}

// storedBinding returns, for a device joining, the binding of a key id to
// its key of this device's state of the vault vault (keyBinding), read
// without writing, and only once a file opens, as storedStale reads it: a
// vault whose state this device does not hold, or whose anchors it cannot
// read now, binds no key id, Open then opening that state properly and its
// key-file pass binding as at any Open; keyfiles damaged or of a newer
// schema make the binding blind when no recorded key file of a current key
// is in keys/, as the pass then runs (the lockout check of the design of the
// plan's question Q24, finding joining-path-skips-n1).
func (op *opener) storedBinding(vault [16]byte) *keyBinding {
	b := &keyBinding{ctx: op.ctx, s: op.s, floor: op.o.Floor, rows: rowsBySHA(op.rows), copies: copiesBySHA(nil)}
	b.load = func(b *keyBinding) {
		d, err := state.OpenReadOnly(op.o.StateRoot, vault)
		if err != nil {
			return
		}
		defer d.Close()
		a, err := d.LoadAnchors()
		if err != nil || a == nil {
			return
		}
		b.recorded = currentRecorded(a)
		k, err := d.LoadKeyFiles()
		switch {
		case errors.Is(err, state.ErrDamaged), errors.Is(err, state.ErrNewer):
			b.unreadable = true
		case err == nil && k != nil:
			b.copies = copiesBySHA(k.Files)
		}
	}
	return b
}

// unlockOwn tries u on the key files of the vault vault, whose state this
// device opened as ss (the slice 4 plan's 3.1 step 5): on the key files of
// keys/ (unlockPresent), then on this device's stored copies of its current
// keys' key files that are not in keys/ as files it can read
// (unlockStored), both when nothing in keys/ opens and when only key files
// of stale keys do, since a stored copy is a current key's (the main Claude
// session's decision on the first fix round's open item on the recovery
// key). It returns the first file that opens of a key that is not stale, or
// else the first key file of a stale key that u opened, which the key-file
// pass then refuses unless it is a key replacement (keyPass.refused).
func (op *opener) unlockOwn(ss *sessionState, vault [16]byte) (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	stale := staleKeys(ss.anchors)
	if op.first != nil {
		return op.unlockRecordedFirst(ss, vault, stale)
	}
	opened, sum, err := op.unlockPresent(vault, &tryBudget{}, stale)
	if err == nil && !stale(opened.Header.KeyID) {
		return opened, sum, nil
	}
	presentErr := err
	if opened != nil {
		presentErr = ErrStaleKey
	}
	o, s, serr := op.unlockStored(ss, presentErr)
	switch {
	case serr == nil:
		if opened != nil {
			opened.Wipe()
		}
		return o, s, nil
	case opened != nil:
		return opened, sum, nil
	}
	return nil, [sha256.Size]byte{}, serr
}

// unlockPresent tries u on the parsed key files of the vault vault in keys/
// (F-171): a password on the files F-077 picks within budget
// (format.UnlockWithPassword); a recovery key on the files whose vault id
// its fingerprint matches, in F-077's order (format.UnlockWithRecoveryKey,
// F-146); a saved key on the files of its key id (UnlockWithVaultKey,
// F-079). Files are read again one at a time, so the attempt holds no more
// of keys/ than one file, and tried one at a time, so the engine knows
// which file opened: the SHA-256 of its bytes comes with it, since the
// history keys of a file whose password slot the person's password opened
// rank first among candidates (the slice 4 plan's 4.2).
//
// A file that opens of a key that stale reports, one this device records
// as superseded, or as retired with no key file of it recorded, does not
// end the attempt: u is tried on the files after it, still within budget
// for a password, so a key file of an old key that comes first in F-077's
// order cannot hide a current key's file that u also opens, as a recovery
// key does, whose recovery slot many key files hold (F-062) (the main
// Claude session's decision on the first fix round's open item on the
// recovery key). It returns the first file that opens of a key stale does
// not report, or, when none does, the first that opened [judgement: the
// key-file pass then refuses it unless it is a key replacement], and keeps
// the bytes it read of that file (opened). A nil stale reports no key, and
// a saved key needs none: every file it opens is of its own key. With a
// binding (bind), a file that opens under another key than its key id's
// bound key does not count as opened: u is tried past it, and it gives
// format's one refusal (keyBinding.opens).
//
// Before each try it checks that the attempt has not ended (stopped): once
// ctx has ended, or for an Unlock the session, which Close ends before it
// takes the gate, it tries no other file and gives that error, so Close
// waits for one try, not for the rest (finding close-waits-for-unlock of
// the third fix round of the review of slice 4's part B1).
func (op *opener) unlockPresent(vault [16]byte, budget *tryBudget, stale func(id [16]byte) bool) (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	return op.unlockPresentOf(vault, budget, stale, nil)
}

// unlockPresentOf is unlockPresent over the parsed key files of the vault
// that only reports true of, or over all of them when only is nil.
func (op *opener) unlockPresentOf(vault [16]byte, budget *tryBudget, stale func(id [16]byte) bool, only func(r *keyRow) bool) (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	if op.u.VaultKey != nil {
		stale = nil
	}
	var none [sha256.Size]byte
	var idx []int
	for i := range op.rows {
		if op.rows[i].class == keyParsed && op.rows[i].hdr.VaultID == vault && (only == nil || only(&op.rows[i])) {
			idx = append(idx, i)
		}
	}
	order := f077Order(op.rows, idx)
	try := order
	if op.u.Password != nil {
		try = budget.pick(op.rows, order)
	}
	err := format.ErrRecoveryKeyOtherVault
	if op.u.Password != nil {
		_, err = format.UnlockWithPassword(nil, op.u.Password)
	}
	// held is the first file that opened of a key stale reports, with its
	// SHA-256 and bytes.
	var held *format.OpenedKeyFile
	var heldSum [sha256.Size]byte
	var heldBytes []byte
	for _, i := range try {
		r := &op.rows[i]
		switch {
		case op.u.RecoveryKey != nil && !op.u.RecoveryKey.BelongsTo(r.hdr.VaultID),
			op.u.VaultKey != nil && r.hdr.KeyID != op.u.KeyID:
			continue
		}
		if serr := op.stopped(); serr != nil {
			if held != nil {
				held.Wipe()
			}
			return nil, none, serr
		}
		kf, kb, lerr := loadKeyFile(op.ctx, op.s, r, op.o.Floor)
		if lerr != nil {
			if serr := op.stopped(); serr != nil {
				if held != nil {
					held.Wipe()
				}
				return nil, none, serr
			}
			continue
		}
		o, uerr := op.unlockOne(kf)
		if uerr == nil && op.bind != nil && !op.bind.opens(o.Header.KeyID, &o.VaultKey) {
			o.Wipe()
			o, uerr = nil, unboundRefusal()
		}
		switch {
		case uerr == nil && (stale == nil || !stale(o.Header.KeyID)):
			if held != nil {
				held.Wipe()
			}
			op.opened = kb
			return o, r.sha, nil
		case uerr == nil && held == nil:
			held, heldSum, heldBytes = o, r.sha, kb
		case uerr == nil:
			o.Wipe()
		case op.u.RecoveryKey != nil:
			err = uerr
		}
	}
	if held != nil {
		op.opened = heldBytes
		return held, heldSum, nil
	}
	if op.u.VaultKey != nil {
		return nil, none, ErrStaleKey
	}
	return nil, none, err
}

// stopped returns the error that ends an attempt before its next try: the
// end of ctx, or, for an Unlock, of the session (life), which Close ends
// before it takes the gate, read directly, since the context an Unlock runs
// on ends with the session only once context.AfterFunc has run
// (Vault.living).
func (op *opener) stopped() error {
	if err := op.ctx.Err(); err != nil {
		return err
	}
	if op.life != nil {
		return op.life.Err()
	}
	return nil
}

// unlockOne tries u on the one key file kf: a password on its password
// slot (format.UnlockWithPassword of that file alone, within the caps the
// caller already applied, F-077), a recovery key on its recovery slot
// (F-146, F-079), a saved key on its keycheck (F-079).
func (op *opener) unlockOne(kf *format.KeyFile) (*format.OpenedKeyFile, error) {
	switch {
	case op.u.Password != nil:
		return format.UnlockWithPassword([]*format.KeyFile{kf}, op.u.Password)
	case op.u.RecoveryKey != nil:
		return format.UnlockWithRecoveryKey([]*format.KeyFile{kf}, op.u.RecoveryKey)
	}
	return kf.UnlockWithVaultKey(op.u.VaultKey)
}

// unlockStored tries u, which opened no key file in keys/, on this device's
// stored copies of its current keys' key files that are not in keys/ as
// files this build can read (F-213; design 5.2 step 4; the slice 4 plan's
// 3.1 step 5). A copy that opens only lets the device recognise its own
// key: the key-file pass then shows an older vault (F-223), or, while that
// copy's file is listed but not delivered and was first seen less than
// Limits.Grace ago, counts it as present, so the vault is waiting with
// writes going on (M2R-33). The copies are tried as keys/ is, in F-077's
// order and, for a password, within F-077's caps, one at a time, and the
// SHA-256 of the copy that opened comes with it. Those caps are the
// copies' own, not what the attempt left of them in keys/: the copies are
// this device's own copies of its current keys' key files, recorded within
// the plan's Rule C, not files a writer of the folder chose, so one
// password attempt at Open tries at most 8 files of keys/ and 4 sets of
// Argon2id numbers, then at most 8 copies and 4 sets (the main Claude
// session's decision on finding stored-copies-own-try-budget of the third
// fix round of the review of slice 4's part A). When no copy opens, it
// returns presentErr, what keys/ gave, but for a recovery key that a copy's
// vault id matched and that opened none, which gets format's one refusal
// (F-078).
func (op *opener) unlockStored(ss *sessionState, presentErr error) (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	var none [sha256.Size]byte
	readable := map[[sha256.Size]byte]bool{}
	for i := range op.rows {
		if op.rows[i].class == keyParsed {
			readable[op.rows[i].sha] = true
		}
	}
	superseded := setOf(ss.anchors.Superseded)
	current := map[[sha256.Size]byte]bool{}
	for _, e := range ss.anchors.Entries {
		if !superseded[e.KeyID] {
			current[e.SHA256] = true
		}
	}
	// rows describe the copies as keyRows, so F-077's order and caps apply
	// to them as to keys/.
	var rows []keyRow
	var files []*format.KeyFile
	var copies [][]byte
	for _, c := range ss.keyFiles.Files {
		sum := sha256.Sum256(c)
		if !current[sum] || readable[sum] {
			continue
		}
		kf, err := format.ParseKeyFile(c, op.o.Floor)
		if err != nil {
			continue
		}
		rows = append(rows, keyRow{class: keyParsed, sha: sum, hdr: headOf(&kf.Unverified), pwRefused: kf.PasswordRefused() != nil})
		files = append(files, kf)
		copies = append(copies, c)
	}
	idx := make([]int, len(rows))
	for i := range idx {
		idx[i] = i
	}
	order := f077Order(rows, idx)
	if op.u.Password != nil {
		order = (&tryBudget{}).pick(rows, order)
	}
	err := presentErr
	for _, i := range order {
		if op.u.VaultKey != nil && rows[i].hdr.KeyID != op.u.KeyID {
			continue
		}
		o, uerr := op.unlockOne(files[i])
		if uerr == nil {
			op.opened = copies[i]
			return o, rows[i].sha, nil
		}
		if op.u.RecoveryKey != nil && !errors.Is(uerr, format.ErrRecoveryKeyOtherVault) {
			err = uerr
		}
	}
	return nil, none, err
}

// start runs the key-file pass from the key that opened the key file of
// SHA-256 sum (the slice 4 plan's 3.1 step 6), saves what it recorded, and
// returns the session. opened is wiped. A password that opened the file
// ranks its history keys first (the plan's 4.2), and a recovery key that
// opened it lets the device record it even when F-076 refused its password
// slot (F-083); a recovery key is also tried on the other such files. The
// pass refuses an unlocker whose keys are each stale, or recorded nothing
// of, unless a key file of one of them that it opened is a key replacement
// it verified (keyPass.refused): Open then gives ErrStaleKey and saves
// nothing. The pass takes the bytes of the opened file from the try
// (opener.opened). Open gives the error of a pass that ends early as it is,
// taking it out of passUndone: its session is dropped whole.
func (op *opener) start(ss *sessionState, opened *format.OpenedKeyFile, sum [sha256.Size]byte) (*Vault, error) {
	vault, keyID := opened.Header.VaultID, opened.Header.KeyID
	ring := newKeyRing()
	ring.root(keyID, &opened.VaultKey)
	opened.Wipe()
	ks := newKeySession(vault, keyID, op.rows, op.over, op.now, op.o.Limits.FullListing, ss.keyFiles.Files)
	switch {
	case op.u.Password != nil:
		ks.pwOpened[sum] = true
	case op.u.RecoveryKey != nil:
		ks.recOpened[sum] = true
	}
	v := &Vault{o: *op.o, s: op.s, ss: ss, vaultID: vault, ring: ring, keys: ks, anchors: ss.anchors, bound: tree.NewDeriveBound(deriveBoundBytes)}
	// From here on each save holds the bound of history queries (heldDir).
	ss.dir = heldDir{stateDir: ss.dir, v: v}
	res, err := v.runKeys(op.ctx, op.now, ss.keyFiles.Files, map[[sha256.Size]byte][]byte{sum: op.opened}, op.u.RecoveryKey, keyID)
	if err != nil {
		ring.wipe()
		var pu passUndone
		if errors.As(err, &pu) {
			err = pu.error
		}
		return nil, err
	}
	if err := ss.saveKeys(ks, res); err != nil {
		ring.wipe()
		return nil, err
	}
	// The pass's other-vault fact makes the one view Open publishes
	// report-only (M2R-26), as publishKeys does for a refresh or an Unlock.
	v.otherVault = res.facts.otherVault
	// keyfiles is held only while it is used (the slice 4 plan's 2.5).
	ss.keyFiles = nil
	// The repair of seen/tags of the plan's 3.5 (its 3.1 step 6; the repair
	// of a keyfiles copy and its anchors entry is the key-file pass's);
	// the tree of the seen set, from the cache and caught up, or rebuilt
	// (step 7); the clean-up of facts files (step 8); then a full listing
	// of log/ and packs/, which
	// classifies what it reads by the keys this pass found current, and
	// merges what it admits (step 9); and, when accepted's HeldUnlisted mark
	// is set, the listing, or under S4-7 the hiding, of each row the tree
	// does not hold (relistAtOpen; decision J78). Open publishes once, at
	// its end.
	v.anchors = res.anchors
	v.seen = ss.seen
	v.stopped = map[wire.ObjectID]string{}
	v.hist = v.newSessionStore()
	v.life, v.end = context.WithCancel(context.Background())
	v.list = newListSession(ss.timers, op.o.tableCaps().segBytes, op.o.timerShares(), ss.keyUse)
	v.list.startOrphans(op.now, op.o.Limits)
	v.sent = newSentinel(op.o, ss)
	// A failure of the history file that the steps below record and go on
	// past keeps Open from resolving the pending own lines (resolveAtOpen).
	failure := v.failure.Load()
	if err := v.repairSeenTags(op.ctx); err != nil {
		v.abandon()
		return nil, err
	}
	if err := v.treeAtOpen(op.ctx); err != nil {
		v.abandon()
		return nil, err
	}
	// The orphan clock's first run takes the tree Open's listing starts
	// from as the one it last read (orphans.go; the main Claude session's
	// decision G2 of 2026-12-15), of which the session keeps through the
	// listing, while timers holds a spell of roots past the share, the
	// record of its roots, and never the tree (decision G20, as the main
	// Claude session's decision J80 of 2026-12-26 changes it).
	v.list.startFrom(v.tree)
	if v.o.startTree != nil {
		v.o.startTree(weak.Make(v.tree))
	}
	if err := v.cleanFacts(op.ctx); err != nil {
		v.abandon()
		return nil, err
	}
	// A first sync, whose seen set is empty, builds its tree in one pass
	// from what the listing admits (firstsync.go; the main Claude session's
	// decision J80 of 2026-12-26), and so does an Open whose step 7 took no
	// cache, with the Builder that step 7 kept open (buildAtOpen; decision
	// J82 of 2026-12-27); startFirst makes one for a first sync over a
	// cache of no segment.
	v.startFirst()
	listed := true
	if _, err := v.refreshFolder(op.ctx, op.now, true, nil); err != nil {
		// A tree built in one pass over a seen set that held a row, which
		// met a failure of the history file, fails Open, as a failed rebuild
		// at step 7 does (errBuildAtOpen; decision J82 of 2026-12-27).
		if !errors.Is(err, tree.ErrStore) || errors.Is(err, errBuildAtOpen) {
			v.abandon()
			return nil, err
		}
		v.noteFailure(err)
		listed = false
	}
	// Once the listing of log/ has ended, the current tag's pending own
	// lines are resolved and own/chain is repaired, before Open publishes
	// (resolveAtOpen; the slice 5 plan's 3.6, S5-5, S5-12 and S5-28). When
	// Open goes on past a failure of the history file, recorded by the
	// catch-up's steps, the listing's merges or a first sync's build
	// rather than returned (decisions G7 and J80), or returned by the
	// listing, nothing is resolved: the lines stay pending for the first
	// commit's step 6, as the plan's 3.6 says [judgement: from the cache
	// to the listing's end, Open records no other failure and goes on].
	if listed && v.failure.Load() == failure {
		if err := v.resolveAtOpen(op.ctx, &res.facts); err != nil {
			v.abandon()
			return nil, err
		}
	}
	// A failure of the history file that the catch-up's steps or the
	// listing's merges met leaves the rebuild it asks for to the first
	// refresh, where LR-10's wait applies (the main Claude session's
	// decision G7 of 2026-12-15); one that the catch-up's merge of the
	// release state alone met has made treeAtOpen rebuild already
	// (decision G27). The one view Open publishes has its release state
	// settled: a rebuild at Open, or a merge after the listing's end of the
	// rows a stopped merge left, can bring a root that the orphan clock
	// holds back (Vault.settled; decision G1). A settling that fails to read
	// the history file makes Open rebuild now, into a new generation, and
	// settle the rebuilt tree [judgement: no view may show such a root].
	t, err := v.settled(v.tree, op.now)
	if errors.Is(err, tree.ErrStore) {
		v.noteFailure(err)
		if err = v.rebuildAtOpen(op.ctx); err == nil {
			t, err = v.settled(v.tree, op.now)
		}
	}
	if err != nil {
		v.abandon()
		return nil, err
	}
	v.tree = t
	// An acceptance that a quit, a cancel or a crash cut short left
	// accepted's HeldUnlisted mark: each row this Open's tree does not hold
	// is listed in accepted before the view is published, or, while S4-7
	// holds, hidden until the acceptance that ends it (relistAtOpen; the
	// main Claude session's decision J78 of 2026-12-26). A failed save of
	// the list hides each such row too, recorded, and Open goes on (decision
	// J79); a failed load of it stops Open, as loadState's do (design 6.3).
	if err := v.relistAtOpen(op.now); err != nil {
		v.abandon()
		return nil, err
	}
	v.publishView(v.tree)
	v.publishKeys(res)
	// What the session waits for of its own segments, as Open's resolution
	// left it (Status.Waiting.Own; the slice 5 plan's S5-33).
	v.publishOwnWaits()
	return v, nil
}

// abandon lets go of what start made of a session that does not open: its
// keys are wiped and its history file closed. The caller closes its state.
func (v *Vault) abandon() {
	v.ring.wipe()
	v.end()
	v.hist.close()
}

// staleKeys returns a test of the keys that a, this device's anchors, says
// are stale (F-213 as amended in draft 7; M2-D68, with the decisions of the
// main Claude session on findings old-password-retired-key-becomes-current
// and retired-refusal-blocks-owner-replacement): a key it records as
// superseded, and a key it records as retired (F-214) with no key file of
// the key recorded, which is then not one of its current keys. Such a
// retired key was listed by a current key's own key file; a session that
// holds that current key still supersedes it once the key's file is there
// (F-167), as before. An unlocker that opens only key files of stale keys
// is refused, unless a key file of a retired one that it opens is a key
// replacement (keyPass.refused), so a retired key becomes current only so.
func staleKeys(a *state.Anchors) func(id [16]byte) bool {
	superseded, retired := setOf(a.Superseded), setOf(a.Retired)
	recorded := map[[16]byte]bool{}
	for _, e := range a.Entries {
		recorded[e.KeyID] = true
	}
	return func(id [16]byte) bool { return superseded[id] || (retired[id] && !recorded[id]) }
}

// sessionState is this device's state of one vault as Open loaded it (the
// slice 4 plan's 2.5 and 3.1 step 4).
type sessionState struct {
	dir      stateDir
	anchors  *state.Anchors
	keyFiles *state.KeyFiles
	timers   *state.Timers
	// damaged and newer name the files whose load gave state.ErrDamaged or
	// state.ErrNewer. While a durable one did (durableBad), no durable file
	// is saved until accepting the folder rebuilds it (S4-7); timersNewer
	// says timers is not written either.
	damaged, newer []string
	durableBad     bool
	timersNewer    bool
	// anchorsLost: anchors must be rebuilt, its load having given
	// state.ErrDamaged, both copies damaged or both missing while the
	// manifest names it (M2R-25), so this device cannot check a key
	// against the supersessions it recorded, and KeyForKeychain gives no key
	// until accepting the folder rebuilds anchors (M2R-5; the main Claude
	// session's decision on finding damaged-anchors-old-key-keychain of the
	// third fix round of the review of slice 4's part A).
	anchorsLost bool
	// heldUnlisted is accepted's HeldUnlisted mark as this session last
	// read or saved it: an acceptance has begun to reset the seen set, and
	// rows whose records the tree from before it held may have left the
	// view unlisted (state.Accepted.HeldUnlisted). An accepted that loaded
	// damaged or of a newer schema gives no mark to read, so the mark is
	// taken as set, failing closed (the main Claude session's decision J78
	// of 2026-12-26).
	heldUnlisted bool
	// seen is the seen set as the 256 seen/xx files loaded, each row
	// unmerged until the tree holds its records, and seenTags seen/tags as
	// loaded, then as last saved (the plan's 2.3 and 2.5). A shard that
	// loaded damaged or newer gives no row.
	seen     *seenSet
	seenTags *state.SeenTags
	// own is this device's own record as loaded, never nil once loadState
	// returns (ownSession; the slice 5 plan's S5-32).
	own *ownSession
	// sentinel holds, for each shard of the seen set that has rows, the
	// first-missing times its sentinel/xx file held, until the sentinel
	// takes them (newSentinel), and sentinelNewer the shards whose file is
	// of a newer schema, never written (design 6.1).
	sentinel      [256][]state.MissingRow
	sentinelNewer [256]bool
	// keyUse is what the key files given a first-seen time take of S4-10's
	// share of unknown names (keyFileTimers), as the last noteKeyFiles left
	// it. timersCut counts the entries of the kinds of timers that slice 4
	// does not fill that S4-10's shares dropped in this session
	// (timerShares.fit), which Status reads, and timersCutUnsaved is set
	// while such a cut is not saved yet.
	keyUse           shareUse
	timersCut        atomic.Int64
	timersCutUnsaved bool
}

// openState opens this device's state of the vault vault under o.StateRoot,
// creating its folder if it is new (design 6.1), and loads it. A test may
// open it through o.openDir instead.
func openState(o *Options, vault [16]byte) (*sessionState, error) {
	open := o.openDir
	if open == nil {
		open = func(root string, vault [16]byte) (stateDir, error) { return state.Open(root, vault) }
	}
	d, err := open(o.StateRoot, vault)
	if err != nil {
		return nil, fmt.Errorf("engine: opening this device's state of the vault: %w", err)
	}
	ss, err := loadState(d)
	if err != nil {
		d.Close()
		return nil, err
	}
	// timers as loaded keeps to S4-10's shares from the first: what an
	// earlier build saved past them goes now, and at the next save.
	ss.timers, ss.timersCutUnsaved = ss.fitTimers(ss.timers, o.timerShares())
	return ss, nil
}

// fitTimers returns t with each kind that slice 4 does not fill, and
// timers.Withheld, DataMissing, WaitingForKey and OrphanRoots, within its
// S4-10 share (timerShares.fit), counting what it dropped (timersCut), and
// reports whether it dropped any. It counts no tag of timers.Withheld, no
// pack of DataMissing, no segment of WaitingForKey and no root of
// OrphanRoots that it drops: withholding, the presence of packs, the
// listing of log/ and the orphan clock, which fill those kinds
// (lister.withhold, lister.checkPacks, lister.waitForKeys,
// lister.tickOrphans), find such a tag, pack, segment or root again while it
// stays withheld, missing, waiting or an orphan root and count it past the
// share themselves, so that Status counts it once.
func (ss *sessionState) fitTimers(t *state.Timers, sh timerShares) (*state.Timers, bool) {
	out, n := sh.fit(t)
	judged := len(t.Withheld) - len(out.Withheld) + len(t.DataMissing) - len(out.DataMissing) +
		len(t.WaitingForKey) - len(out.WaitingForKey) + len(t.OrphanRoots) - len(out.OrphanRoots)
	ss.timersCut.Add(int64(n - judged))
	return out, n > 0
}

// note notes that the load of the state file name gave err: a file of a
// newer schema, or a durable one damaged in both copies, is noted, and then
// S4-7 holds for a durable one; any other error is returned, as a read that
// failed for now (design 6.3; M2R-55).
func (ss *sessionState) note(name string, durable bool, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, state.ErrNewer):
		ss.newer = append(ss.newer, name)
	case errors.Is(err, state.ErrDamaged):
		ss.damaged = append(ss.damaged, name)
	default:
		return failed(fmt.Errorf("engine: loading %s of this device's state: %w", name, err), true)
	}
	ss.durableBad = ss.durableBad || durable
	return nil
}

// reportOnly reports whether a state file loaded damaged or newer, so every
// view is report-only (design 6.1, "Versions"; S4-7).
func (ss *sessionState) reportOnly() bool { return len(ss.damaged) > 0 || len(ss.newer) > 0 }

// loadState loads the state files Open reads (the slice 4 plan's 3.1 step
// 4): the manifest, anchors, keyfiles, the 256 seen shards, seen/tags,
// own/chain with the own shard of its latest line and, while the manifest
// loaded whole, the own shard of its next number when that is another
// file (the main Claude session's decision J93), refused, timers and
// accepted, and the sentinel/xx file of each shard of the seen set that has
// rows (the first-missing times of sub-step 8's sentinel), a rebuildable
// file that loads as empty but for one of a newer schema, as timers does.
// A file of a newer schema, or a durable one damaged in both copies, is
// noted, and Open goes on read-only and report-only (design 6.1,
// M2R-25, S4-7); any other error, such as a copy that cannot be read now,
// stops Open (design 6.3). Own, refused and accepted are loaded so that a
// damaged one stops the vault now; the parts of the session that use them
// keep them, own/chain and its own shards as they load whole (ownSession;
// the slice 5 plan's S5-32). The seen set is kept as
// rows of the seenSet, one shard file held at a time, each shard's rows and
// index sized from the entries of its file (seenSet.reserve), and seen/tags
// as loaded.
func loadState(d stateDir) (*sessionState, error) {
	ss := &sessionState{dir: d}
	note := ss.note
	_, err := d.LoadManifest()
	manifestWhole := err == nil
	if err := note("the manifest", true, err); err != nil {
		return nil, err
	}
	ss.anchors, err = d.LoadAnchors()
	ss.anchorsLost = errors.Is(err, state.ErrDamaged)
	if err := note("anchors", true, err); err != nil {
		return nil, err
	}
	if ss.anchors == nil {
		ss.anchors = &state.Anchors{}
	}
	ss.keyFiles, err = d.LoadKeyFiles()
	if err := note("keyfiles", true, err); err != nil {
		return nil, err
	}
	if ss.keyFiles == nil {
		ss.keyFiles = &state.KeyFiles{}
	}
	ss.seen = newSeenSet()
	for b := 0; b < 256; b++ {
		sh, err := d.LoadSeenShard(byte(b))
		if err := note(fmt.Sprintf("seen/%02x", b), true, err); err != nil {
			return nil, err
		}
		if sh != nil {
			ss.seen.reserve(byte(b), len(sh.Entries))
			for i := range sh.Entries {
				ss.seen.add(&sh.Entries[i], rowUnmerged)
			}
		}
	}
	ss.seenTags, err = d.LoadSeenTags()
	if err := note("seen/tags", true, err); err != nil {
		return nil, err
	}
	if ss.seenTags == nil {
		ss.seenTags = &state.SeenTags{}
	}
	chain, err := d.LoadOwnChain()
	if err := note("own/chain", true, err); err != nil {
		return nil, err
	}
	// What loads whole of own is kept for the session, each file loaded
	// once (ownSession; the slice 5 plan's S5-32).
	ss.own = &ownSession{chain: chain}
	latest, hasLatest := uint32(0), false
	if chain != nil && chain.NextSeq > 1 {
		if n, ok := state.OwnShardOf(chain.NextSeq - 1); ok {
			latest, hasLatest = n, true
			sh, err := d.LoadOwnTag(chain.Tag, n)
			if err := note(ownShardName(chain.Tag, n), true, err); err != nil {
				return nil, err
			}
			if sh != nil {
				ss.own.keep(n, sh)
			}
		}
	}
	// The shard of own/chain's next number, where the next pending line
	// goes, when it is another file than the latest line's, at sequence 1
	// or just past a multiple of 256: loaded only while the manifest loaded
	// whole (the main Claude session's decision J93). Under a damaged or
	// newer manifest a durable file missing in both copies loads damaged or
	// newer whether or not it was ever written, so the load could only note
	// a file that may never have existed; S4-7 holds already, and nothing
	// resolves a pending line or writes while it does, so the shard stays
	// not loaded (ownSession), as does any later shard S5-12's repair would
	// read forward from it. With the manifest whole the load is exact: a
	// file never written loads empty, and one the manifest names written
	// but that is missing in both copies is noted damaged, as any own shard
	// is.
	if chain != nil && chain.Tag != ([16]byte{}) && manifestWhole {
		if n, ok := state.OwnShardOf(chain.NextSeq); ok && (!hasLatest || n != latest) {
			sh, err := d.LoadOwnTag(chain.Tag, n)
			if err := note(ownShardName(chain.Tag, n), true, err); err != nil {
				return nil, err
			}
			if sh != nil {
				ss.own.keep(n, sh)
			}
		}
	}
	_, err = d.LoadRefused()
	if err := note("refused", true, err); err != nil {
		return nil, err
	}
	acc, err := d.LoadAccepted()
	// Only the mark is kept of the list (relistAtOpen); one that cannot be
	// read, damaged or newer, is taken as set (decision J78).
	ss.heldUnlisted = acc != nil && acc.HeldUnlisted || errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer)
	if err := note("accepted", true, err); err != nil {
		return nil, err
	}
	ss.timers, err = d.LoadTimers()
	ss.timersNewer = errors.Is(err, state.ErrNewer)
	if err := note("timers", false, err); err != nil {
		return nil, err
	}
	if ss.timers == nil {
		ss.timers = &state.Timers{}
	}
	for b := range ss.seen.shards {
		if len(ss.seen.shards[b].rows) == 0 {
			continue
		}
		sh, err := d.LoadSentinelShard(byte(b))
		ss.sentinelNewer[b] = errors.Is(err, state.ErrNewer)
		if err := note(fmt.Sprintf("sentinel/%02x", b), false, err); err != nil {
			return nil, err
		}
		if sh != nil {
			ss.sentinel[b] = sh.Rows
		}
	}
	return ss, nil
}

// saveKeys saves what a key-file pass recorded, in the order of the slice
// 4 plan's 3.5: when files are recorded, keyfiles with their new copies and
// every copy it held, then anchors, so a key is never recorded before its
// copy; when entries were trimmed (Rule D), anchors, then keyfiles without
// their copies, so a crash leaves at worst a copy with no entry, which the
// next save drops, as it drops one left by a crash of either order.
// keyfiles is loaded for it when the session does not hold it, and saved
// with the new copies, in a call of its own (addCopies). While S4-7 holds,
// no durable file is saved, and a keyfiles that loads damaged or newer
// here starts it. A failed save stops the operation before it acts
// (design 6.3).
func (ss *sessionState) saveKeys(ks *keySession, res *passResult) error {
	if ss.durableBad {
		return nil
	}
	recorded := map[[sha256.Size]byte]bool{}
	for _, e := range res.anchors.Entries {
		recorded[e.SHA256] = true
	}
	stale := false
	for sum := range ks.copies {
		stale = stale || !recorded[sum]
	}
	if len(res.newCopies) == 0 && !stale {
		return ss.saveAnchors(res)
	}
	files, err := ss.addCopies(ks, res, stale)
	if err != nil || ss.durableBad {
		return err
	}
	if err := ss.saveAnchors(res); err != nil {
		return err
	}
	if stale {
		files = slices.DeleteFunc(slices.Clone(files), func(c []byte) bool { return !recorded[sha256.Sum256(c)] })
		if err := ss.saveKeyFiles(ks, files); err != nil {
			return err
		}
	}
	return nil
}

// addCopies is the first half of saveKeys: it loads keyfiles when the
// session does not hold it, saves it with the new copies of the pass res
// when there are any, and then lets res hold none. It returns the copies
// keyfiles holds now when stale, for saveKeys' trim after anchors, and
// none otherwise; a load that starts S4-7 saves nothing (durableBad). It
// is a call of its own so that, once it returns, no copy, loaded or new, is
// reachable through the save of anchors unless the trim needs them: the
// copies are needed by this save alone, and the locals of saveKeys that
// held them stayed reachable through that save even when set to nil (the
// main Claude session's decision J80 of 2026-12-26, cause C2 of round 2's
// analysis of the keys/ flood, 5.82 MiB at the flood's size;
// TestKeyPassLetsGoOfCopiesBeforeAnchors). At Open the session holds
// keyfiles until saveKeys returns (opener.start), so there the copies stay
// reachable through it.
func (ss *sessionState) addCopies(ks *keySession, res *passResult, stale bool) ([][]byte, error) {
	kf := ss.keyFiles
	if kf == nil {
		loaded, err := ss.dir.LoadKeyFiles()
		if err := ss.note("keyfiles", true, err); err != nil {
			return nil, err
		}
		if ss.durableBad {
			return nil, nil
		}
		kf = loaded
	}
	files := kf.Files
	if len(res.newCopies) > 0 {
		files = append(slices.Clone(files), res.newCopies...)
		if err := ss.saveKeyFiles(ks, files); err != nil {
			return nil, err
		}
		res.newCopies = nil
	}
	if !stale {
		return nil, nil
	}
	return files, nil
}

// saveAnchors saves the anchors a pass changed.
func (ss *sessionState) saveAnchors(res *passResult) error {
	if !res.anchorsChanged {
		return nil
	}
	if err := ss.dir.SaveAnchors(res.anchors); err != nil {
		return failed(fmt.Errorf("engine: saving anchors: %w", err), false)
	}
	return nil
}

// saveKeyFiles saves files as keyfiles, and makes them what the session
// knows keyfiles holds.
func (ss *sessionState) saveKeyFiles(ks *keySession, files [][]byte) error {
	if err := ss.dir.SaveKeyFiles(&state.KeyFiles{Files: files}); err != nil {
		return failed(fmt.Errorf("engine: saving keyfiles: %w", err), false)
	}
	ks.noteCopies(files)
	if ss.keyFiles != nil {
		ss.keyFiles = &state.KeyFiles{Files: files}
	}
	return nil
}

// noteKeyFiles gives each key file of rows listed but not delivered, or not
// ready, its first-seen time once state is open, whatever the unlock then
// gives (the slice 4 plan's 3.1 step 2): the 24 hours after which such a
// file counts as missing (F-223) and a password is no longer kept waiting
// for it (3.1 step 5) run from the first time this device saw it, across
// sessions. timers is rebuildable, so it is saved while S4-7 holds too, but
// never when it is of a newer schema (design 6.1). The key files' times keep
// to S4-10's shares sh beside listed, what the files and folders of log/
// and packs/ take of the share of unknown names (keyFileTimers; timers.go),
// as does every other kind (fitTimers), so no save of timers passes
// state's caps (state.ErrOverCap).
func (ss *sessionState) noteKeyFiles(rows []keyRow, now time.Time, rec *recordedKeys, sh timerShares, listed shareUse) error {
	t, use, changed := keyFileTimers(rows, ss.timers, now, rec, sh, listed)
	t, cut := ss.fitTimers(t, sh)
	ss.timers, ss.keyUse = t, use
	if !changed && !cut && !ss.timersCutUnsaved || ss.timersNewer {
		return nil
	}
	if err := ss.dir.SaveTimers(t); err != nil {
		return failed(fmt.Errorf("engine: saving timers: %w", err), false)
	}
	ss.timersCutUnsaved = false
	return nil
}

// firstSeen returns the first-seen times of the key files timers holds, by
// name relative to the vault folder.
func (ss *sessionState) firstSeen() map[string]int64 { return ss.firstSeenOf("keys/") }

// close closes the state of a session that did not open.
func (ss *sessionState) close() { ss.dir.Close() }
