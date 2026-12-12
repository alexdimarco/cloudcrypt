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
	"strings"
	"time"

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
//     refused, or parsed, its header unverified (F-007, F-018, F-161).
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
//     it can read (F-213). When none opens, a saved key gives ErrStaleKey; a
//     password or recovery key gives an error of class wire.Waiting while a
//     newer key file is still arriving, and otherwise format.ErrUnlock
//     (F-078), or format.ErrRecoveryKeyOtherVault for a recovery key of
//     another vault (F-146).
//  6. The key-file pass authenticates every key file of the vault whose key
//     u gives, directly or through history blocks, present or stored, and
//     records each one in this device's state, its copy, then its entry;
//     finds the superseded keys and the marks, an older vault and the key
//     files of another build that Lock the vault (design 7.1, 7.2). When
//     every key file u opened is of a key this device records as
//     superseded, Open gives ErrStaleKey and saves nothing.
//
// The tree's cache, a full listing of log/ and packs/, and the merge (the
// plan's 3.1 steps 7 to 9) come with later parts of slice 4; until then the
// session's view holds no record. Status lists the stops that hold.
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
	rows, err := readKeys(ctx, s, o.Floor)
	if err != nil {
		return nil, fmt.Errorf("engine: reading keys/: %w", err)
	}
	op := &opener{ctx: ctx, s: s, u: &u, o: &o, now: o.Clock.Now(), rows: rows}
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
	if len(op.rows) == 0 {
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
// parsed, of the vault vault, or of any vault for the zero id.
func (op *opener) hasVaultFile(vault [16]byte) bool {
	for i := range op.rows {
		if r := &op.rows[i]; r.class == keyParsed && (vault == [16]byte{} || r.hdr.VaultID == vault) {
			return true
		}
	}
	return false
}

// arriving reports whether a key file is listed at its name (F-015) but not
// delivered, or not ready, first seen less than Limits.Grace ago, with a
// name's fileGen above that of every delivered key file of the vault, or of
// any vault for the zero id (the slice 4 plan's 3.1 step 5) [judgement]:
// it may be the file a new password or recovery key opens, so that one is
// not called wrong. The first-seen time is the one timers holds, or now,
// as for a device joining, which keeps none.
func (op *opener) arriving(vault [16]byte, timers *state.Timers) bool {
	var top uint64
	delivered := false
	for i := range op.rows {
		if r := &op.rows[i]; r.class == keyParsed && (vault == [16]byte{} || r.hdr.VaultID == vault) {
			top, delivered = max(top, r.hdr.FileGen), true
		}
	}
	first := map[string]int64{}
	if timers != nil {
		for _, nd := range timers.NotDelivered {
			first[nd.Name] = nd.FirstSeen
		}
	}
	now := op.now.UnixNano()
	for i := range op.rows {
		r := &op.rows[i]
		if !r.arriving() || !r.fits || (delivered && r.nameGen <= top) {
			continue
		}
		seen, ok := first["keys/"+r.name]
		if !ok || seen > now {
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

// opener is one run of Open.
type opener struct {
	ctx  context.Context
	s    store.Store
	u    *Unlocker
	o    *Options
	now  time.Time
	rows []keyRow
	// recorded caches records.
	recorded *bool
}

// open chooses the vault, authenticates u, loads state and runs the
// key-file pass.
func (op *opener) open() (*Vault, error) {
	var ss *sessionState
	var opened *format.OpenedKeyFile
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
		if ss, err = openState(op.o.StateRoot, vault); err != nil {
			return nil, err
		}
		if err := ss.noteKeyFiles(op.rows, op.now); err != nil {
			ss.close()
			return nil, err
		}
		if opened, err = op.unlockPresent(vault, &tryBudget{}); err != nil {
			if opened, err = op.unlockStored(ss, err); err != nil {
				if op.u.VaultKey == nil && op.arriving(vault, ss.timers) {
					err = waiting(errKeyFileArriving)
				}
				ss.close()
				return nil, err
			}
		}
	} else {
		if !op.hasVaultFile([16]byte{}) {
			return nil, waiting(errNoKeyFile)
		}
		if opened, err = op.chooseVault(); err != nil {
			if op.arriving([16]byte{}, nil) {
				err = waiting(errKeyFileArriving)
			}
			return nil, err
		}
		if ss, err = openState(op.o.StateRoot, opened.Header.VaultID); err != nil {
			opened.Wipe()
			return nil, err
		}
		if err := ss.noteKeyFiles(op.rows, op.now); err != nil {
			opened.Wipe()
			ss.close()
			return nil, err
		}
	}
	v, err := op.start(ss, opened)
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
// the groups whose vault id its fingerprint matches (F-146). The first file
// that opens chooses the vault (F-171). When none opens, it returns the
// last refusal, format's one refusal for a password or recovery key that
// was tried (F-078), or the refusal of a recovery key that belongs to none
// of the vaults.
func (op *opener) chooseVault() (*format.OpenedKeyFile, error) {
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
		o, gerr := op.unlockPresent(g.id, budget)
		if gerr == nil {
			return o, nil
		}
		if ctxErr := op.ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		err = gerr
	}
	return nil, err
}

// unlockPresent tries u on the parsed key files of the vault vault in keys/
// (F-171): a password on the files F-077 picks within budget
// (format.UnlockWithPassword); a recovery key on the files whose vault id
// its fingerprint matches, in F-077's order (format.UnlockWithRecoveryKey,
// F-146); a saved key on the files of its key id (UnlockWithVaultKey,
// F-079). Files are read again one at a time, or the password's few at
// once, so the attempt holds no more of keys/ than it tries.
func (op *opener) unlockPresent(vault [16]byte, budget *tryBudget) (*format.OpenedKeyFile, error) {
	var idx []int
	for i := range op.rows {
		if op.rows[i].class == keyParsed && op.rows[i].hdr.VaultID == vault {
			idx = append(idx, i)
		}
	}
	order := f077Order(op.rows, idx)
	switch {
	case op.u.Password != nil:
		var files []*format.KeyFile
		for _, i := range budget.pick(op.rows, order) {
			kf, _, err := loadKeyFile(op.ctx, op.s, &op.rows[i], op.o.Floor)
			if err != nil {
				if ctxErr := op.ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				continue
			}
			files = append(files, kf)
		}
		return format.UnlockWithPassword(files, op.u.Password)
	case op.u.RecoveryKey != nil:
		err := format.ErrRecoveryKeyOtherVault
		for _, i := range order {
			if !op.u.RecoveryKey.BelongsTo(op.rows[i].hdr.VaultID) {
				continue
			}
			kf, _, lerr := loadKeyFile(op.ctx, op.s, &op.rows[i], op.o.Floor)
			if lerr != nil {
				if ctxErr := op.ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				continue
			}
			var o *format.OpenedKeyFile
			if o, err = format.UnlockWithRecoveryKey([]*format.KeyFile{kf}, op.u.RecoveryKey); err == nil {
				return o, nil
			}
		}
		return nil, err
	default:
		for _, i := range order {
			if op.rows[i].hdr.KeyID != op.u.KeyID {
				continue
			}
			kf, _, err := loadKeyFile(op.ctx, op.s, &op.rows[i], op.o.Floor)
			if err != nil {
				if ctxErr := op.ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				continue
			}
			if o, err := kf.UnlockWithVaultKey(op.u.VaultKey); err == nil {
				return o, nil
			}
		}
		return nil, ErrStaleKey
	}
}

// unlockStored tries u, which opened no key file in keys/, on this device's
// stored copies of its current keys' key files that are not in keys/ as
// files this build can read (F-213; design 5.2 step 4; the slice 4 plan's
// 3.1 step 5). A copy that opens only lets the device recognise its own
// key: the key-file pass then shows an older vault (F-223), or, while that
// copy's file is listed but not delivered and was first seen less than
// Limits.Grace ago, counts it as present, so the vault is waiting with
// writes going on (M2R-33). When no copy opens, it returns presentErr, what
// keys/ gave, but for a recovery key that a copy's vault id matched and
// that opened none, which gets format's one refusal (F-078).
func (op *opener) unlockStored(ss *sessionState, presentErr error) (*format.OpenedKeyFile, error) {
	readable := map[[32]byte]bool{}
	for i := range op.rows {
		if op.rows[i].class == keyParsed {
			readable[op.rows[i].sha] = true
		}
	}
	superseded := setOf(ss.anchors.Superseded)
	current := map[[32]byte]bool{}
	for _, e := range ss.anchors.Entries {
		if !superseded[e.KeyID] {
			current[e.SHA256] = true
		}
	}
	var files []*format.KeyFile
	for _, c := range ss.keyFiles.Files {
		sum := sha256.Sum256(c)
		if !current[sum] || readable[sum] {
			continue
		}
		kf, err := format.ParseKeyFile(c, op.o.Floor)
		if err != nil {
			continue
		}
		files = append(files, kf)
	}
	switch {
	case len(files) == 0:
		return nil, presentErr
	case op.u.Password != nil:
		if o, err := format.UnlockWithPassword(files, op.u.Password); err == nil {
			return o, nil
		}
	case op.u.RecoveryKey != nil:
		o, err := format.UnlockWithRecoveryKey(files, op.u.RecoveryKey)
		if err == nil {
			return o, nil
		}
		if !errors.Is(err, format.ErrRecoveryKeyOtherVault) {
			return nil, err
		}
	default:
		for _, kf := range files {
			if kf.Unverified.KeyID != op.u.KeyID {
				continue
			}
			if o, err := kf.UnlockWithVaultKey(op.u.VaultKey); err == nil {
				return o, nil
			}
		}
	}
	return nil, presentErr
}

// start runs the key-file pass from the key that opened (the slice 4 plan's
// 3.1 step 6), saves what it recorded, and returns the session. opened is
// wiped.
func (op *opener) start(ss *sessionState, opened *format.OpenedKeyFile) (*Vault, error) {
	vault := opened.Header.VaultID
	ring := newKeyRing()
	ring.add(opened.Header.KeyID, &opened.VaultKey, true)
	opened.Wipe()
	p := &keyPass{
		ctx: op.ctx, s: op.s, floor: op.o.Floor, now: op.now, grace: op.o.Limits.Grace,
		vaultID: vault, rows: op.rows, ring: ring,
		anchors: ss.anchors, copies: ss.keyFiles.Files, firstSeen: ss.firstSeen(),
	}
	res, err := p.run()
	if err != nil {
		ring.wipe()
		return nil, err
	}
	if staleOnly(res.opened, ss.anchors.Superseded) {
		ring.wipe()
		return nil, ErrStaleKey
	}
	if err := ss.save(res); err != nil {
		ring.wipe()
		return nil, err
	}
	res.facts.stateDamaged = len(ss.damaged) > 0
	res.facts.stateNewer = len(ss.newer) > 0
	v := &Vault{o: *op.o, s: op.s, dir: ss.dir, vaultID: vault, ring: ring, anchors: res.anchors}
	v.facts.Store(&res.facts)
	v.snap.Store(&Snapshot{Snapshot: tree.Empty(noHistory{}), reportOnly: res.facts.stateDamaged || res.facts.stateNewer})
	return v, nil
}

// staleOnly reports whether every key file the unlocker opened, directly or
// through the history keys of the files it opened (the slice 4 plan's 3.1
// step 5), is of a key this device's state records as superseded: then the
// unlocker is an old password, an old recovery key or a stale keychain
// item, refused before anything is saved, so a device never goes back to
// an older key (F-213; design 5.2 step 4; M2-D22, M2-D68).
func staleOnly(opened map[[16]byte]bool, recorded [][16]byte) bool {
	if len(opened) == 0 {
		return false
	}
	superseded := setOf(recorded)
	for id := range opened {
		if !superseded[id] {
			return false
		}
	}
	return true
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
}

// openState opens this device's state of the vault vault under root,
// creating its folder if it is new (design 6.1), and loads it.
func openState(root string, vault [16]byte) (*sessionState, error) {
	d, err := state.Open(root, vault)
	if err != nil {
		return nil, fmt.Errorf("engine: opening this device's state of the vault: %w", err)
	}
	ss, err := loadState(d)
	if err != nil {
		d.Close()
		return nil, err
	}
	return ss, nil
}

// loadState loads the state files Open reads (the slice 4 plan's 3.1 step
// 4): the manifest, anchors, keyfiles, the 256 seen shards, seen/tags,
// own/chain with the own shard of its latest line, refused, timers and
// accepted. A file of a newer schema, or a durable one damaged in both
// copies, is noted, and Open goes on read-only and report-only (design 6.1,
// M2R-25, S4-7); any other error, such as a copy that cannot be read now,
// stops Open (design 6.3). The seen set, own, refused and accepted are
// loaded so that a damaged one stops the vault now; the parts of the
// session that use them keep them.
func loadState(d stateDir) (*sessionState, error) {
	ss := &sessionState{dir: d}
	note := func(name string, durable bool, err error) error {
		switch {
		case err == nil:
			return nil
		case errors.Is(err, state.ErrNewer):
			ss.newer = append(ss.newer, name)
		case errors.Is(err, state.ErrDamaged):
			ss.damaged = append(ss.damaged, name)
		default:
			return fmt.Errorf("engine: loading %s of this device's state: %w", name, err)
		}
		ss.durableBad = ss.durableBad || durable
		return nil
	}
	_, err := d.LoadManifest()
	if err := note("the manifest", true, err); err != nil {
		return nil, err
	}
	ss.anchors, err = d.LoadAnchors()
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
	for b := 0; b < 256; b++ {
		_, err := d.LoadSeenShard(byte(b))
		if err := note(fmt.Sprintf("seen/%02x", b), true, err); err != nil {
			return nil, err
		}
	}
	_, err = d.LoadSeenTags()
	if err := note("seen/tags", true, err); err != nil {
		return nil, err
	}
	chain, err := d.LoadOwnChain()
	if err := note("own/chain", true, err); err != nil {
		return nil, err
	}
	if chain != nil && chain.NextSeq > 1 {
		if n, ok := state.OwnShardOf(chain.NextSeq - 1); ok {
			_, err := d.LoadOwnTag(chain.Tag, n)
			if err := note("an own shard", true, err); err != nil {
				return nil, err
			}
		}
	}
	_, err = d.LoadRefused()
	if err := note("refused", true, err); err != nil {
		return nil, err
	}
	_, err = d.LoadAccepted()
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
	return ss, nil
}

// save saves what a key-file pass recorded, in the order of the slice 4
// plan's 3.5: the keyfiles copies, then anchors, so a key is never recorded
// before its copy. While S4-7 holds, no durable file is saved. A failed
// save stops Open (design 6.3).
func (ss *sessionState) save(res *passResult) error {
	if !ss.durableBad {
		if res.copiesChanged {
			if err := ss.dir.SaveKeyFiles(&state.KeyFiles{Files: res.copies}); err != nil {
				return fmt.Errorf("engine: saving keyfiles: %w", err)
			}
		}
		if res.anchorsChanged {
			if err := ss.dir.SaveAnchors(res.anchors); err != nil {
				return fmt.Errorf("engine: saving anchors: %w", err)
			}
		}
	}
	return nil
}

// noteKeyFiles gives each key file of rows listed but not delivered, or not
// ready, its first-seen time once state is open, whatever the unlock then
// gives (the slice 4 plan's 3.1 step 2): the 24 hours after which such a
// file counts as missing (F-223) and a password is no longer kept waiting
// for it (3.1 step 5) run from the first time this device saw it, across
// sessions. timers is rebuildable, so it is saved while S4-7 holds too, but
// never when it is of a newer schema (design 6.1).
func (ss *sessionState) noteKeyFiles(rows []keyRow, now time.Time) error {
	t, changed := keyFileTimers(rows, ss.timers, now)
	ss.timers = t
	if !changed || ss.timersNewer {
		return nil
	}
	if err := ss.dir.SaveTimers(t); err != nil {
		return fmt.Errorf("engine: saving timers: %w", err)
	}
	return nil
}

// firstSeen returns the first-seen times of the key files timers holds, by
// name relative to the vault folder.
func (ss *sessionState) firstSeen() map[string]int64 {
	m := map[string]int64{}
	for _, nd := range ss.timers.NotDelivered {
		if strings.HasPrefix(nd.Name, "keys/") {
			m[nd.Name] = nd.FirstSeen
		}
	}
	return m
}

// close closes the state of a session that did not open.
func (ss *sessionState) close() { ss.dir.Close() }
