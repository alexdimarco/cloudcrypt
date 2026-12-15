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
	"encoding/binary"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// keyClass is what one read of a file of keys/ found, in the order of
// F-161 (the slice 4 plan's 2.3 and 4.1).
type keyClass uint8

const (
	// keyParsed: the file passed F-074 steps 1 to 3. Its header is
	// unverified: it may choose which files to try (F-077, F-146), never
	// give a number to record (F-081).
	keyParsed keyClass = iota + 1
	// keyNotDelivered: its name fits F-015 and its bytes do not hash to it
	// (F-018): it may be empty, truncated or still arriving, and is read
	// again later, never an error.
	keyNotDelivered
	// keyNotReady: it could not be read now, as an online-only placeholder
	// or a file another program holds; it is treated as not delivered
	// (design 5.4, "Read errors").
	keyNotReady
	// keyOtherBuild: refused for a format minor other than this build's
	// level (F-027), or for a minReader above it (F-030), whose minor then
	// differs too (F-029).
	keyOtherBuild
	// keyRefused: too large, malformed, of another format major, or with a
	// required feature this build does not know (F-007, F-008, F-025,
	// F-032).
	keyRefused
)

// keyRow is one file of keys/ that a reader considers (F-017), as one read
// of keys/ found it: the facts a decision reads, and none of its bytes (the
// slice 4 plan's 2.3).
type keyRow struct {
	// name is the file's name in keys/; size and modTime are as listed.
	name    string
	size    int64
	modTime time.Time
	// fits says that the name fits F-015's pattern; nameGen and nameID are
	// then the fileGen and object id it claims.
	fits    bool
	nameGen uint64
	nameID  wire.ObjectID
	class   keyClass
	// sha is the SHA-256 of the bytes read, for every class but
	// keyNotReady.
	sha [sha256.Size]byte
	// hdr is what the row keeps of a keyParsed file's unverified header,
	// and pwRefused says that F-076 refused its password slot.
	hdr       keyHead
	pwRefused bool
}

// keyHead is what a row keeps of a key file's unverified header: the
// numbers a decision reads before the file authenticates, and no list, so
// that each row of a keys/ that someone filled costs a size that no file
// chooses (the slice 4 plan's 2.3, R8 and S4-11; finding
// key-row-keeps-feature-lists of the review of slice 4's part A). The vault
// id groups the key files and leaves other vaults' aside (F-171); the key
// id chooses the keys tried on a file; fileGen orders an unlock (F-077),
// says whether a file still arriving keeps an unlocker waiting, and, with
// the key generation, whether a file the device cannot authenticate Locks
// (F-082, F-224); the Argon2id numbers cap a password attempt (F-077).
// MinWriter is kept beside them, though no decision reads it from an
// unverified header [repo]: the effective minWriter counts authenticated key
// files only (F-189). The feature lists, which F-074's parse alone reads
// (F-032, F-033), are not kept.
type keyHead struct {
	VaultID, KeyID [16]byte
	FileGen        uint64
	KeyGen         uint32
	MinWriter      uint16
	Argon          seal.ArgonParams
}

// headOf returns what a row keeps of the unverified header h.
func headOf(h *format.KeyFileHeader) keyHead {
	return keyHead{
		VaultID: h.VaultID, KeyID: h.KeyID, FileGen: h.FileGen, KeyGen: h.KeyGen,
		MinWriter: h.MinWriter, Argon: h.Argon,
	}
}

// id returns the object id of the bytes read (F-012).
func (r *keyRow) id() wire.ObjectID { return wire.ObjectID(r.sha[:wire.ObjectIDSize]) }

// arriving reports whether the file is listed and may still be on its way:
// not delivered, or not ready (F-018; design 5.4).
func (r *keyRow) arriving() bool { return r.class == keyNotDelivered || r.class == keyNotReady }

// misnamedRefusal reports whether the file was refused while its name does
// not fit F-015: a reader never remembers such a refusal by the file's
// name (F-162).
func (r *keyRow) misnamedRefusal() bool {
	return !r.fits && (r.class == keyRefused || r.class == keyOtherBuild)
}

// listKeys hands fn each file of keys/ that a reader considers (F-016,
// F-017, F-236), listed on ctx. Through a store.BatchLister it never holds
// the listing whole (the slice 4 plan's 2.6, decision Q21). It calls stop
// before each file, and stops with stop's error once it gives one, as with
// an error of fn. At Open stop gives ctx's error; for a refresh or an Unlock
// it gives ctx's or else the session's, read directly (Vault.ended), so
// that Close waits for one file, not for the files of keys/ that the store
// hands over after it (finding close-waits-for-keys-step of the second fix
// round of the review of slice 4's part B1), also while ctx, which ends
// with the session only once context.AfterFunc has run (Vault.living), has
// not ended yet (finding keys-reading-sees-close-late of its third fix
// round). stop runs only between two files the store hands over: the
// store's own listing stops through ctx alone. store.Folder reads the
// entries of keys/ that a reader does not consider (anything but a regular
// file, names that begin with ".", F-236's system names) 1,024 at a time,
// checking ctx before each read and handing over nothing of a read that
// holds no file a reader considers, so until ctx ends, a moment after Close
// begins, Close also waits while it reads them, up to the next file it
// hands over or to the end of keys/ (finding
// direct-check-sees-only-files-handed-over of the review of the fourth fix
// round, and the main Claude session's decision to narrow this claim rather
// than close that window, which the owner will confirm).
func listKeys(ctx context.Context, stop func() error, s store.Store, fn func(store.Item) error) error {
	each := func(items []store.Item) error {
		for _, it := range items {
			if err := stop(); err != nil {
				return err
			}
			if err := fn(it); err != nil {
				return err
			}
		}
		return nil
	}
	if bl, ok := s.(store.BatchLister); ok {
		return bl.ListEach(ctx, store.KindKey, "", each)
	}
	items, err := s.List(ctx, store.KindKey, "")
	if err != nil {
		return err
	}
	return each(items)
}

// readKeys lists keys/ and reads each file a reader considers once, at
// most its cap and one byte (F-007, F-086), and classes it (F-161): a row
// of facts per file and none of its bytes, so a keys/ that someone filled
// costs time, not memory (the slice 4 plan's 2.3, R5 and R8), and at most
// the rows keep keeps within the cap of S4-11, the others counted (caps.go).
// A file that leaves keys/ between the listing and its read is not a row.
// The rows come in name order. It is Open's reading, which stops once ctx
// has ended.
func readKeys(ctx context.Context, s store.Store, floor seal.Floor, keep *keyKeeper) ([]keyRow, keyOverflow, error) {
	err := listKeys(ctx, ctx.Err, s, func(it store.Item) error {
		row, ok, err := readKeyRow(ctx, ctx.Err, s, it, floor)
		if ok {
			keep.keep(row)
		}
		return err
	})
	if err != nil {
		return nil, keyOverflow{}, err
	}
	rows, over := keep.done()
	return rows, over, nil
}

// sortRows puts rows in name order.
func sortRows(rows []keyRow) {
	slices.SortFunc(rows, func(a, b keyRow) int { return strings.Compare(a.name, b.name) })
}

// readKeyRow reads the file it and classes it in the order of F-161: the
// size cap; for a name that fits F-015, the bytes against the name; then
// the header and the block framing (format.ParseKeyFile), read on ctx. It
// reports false for a file no longer there. A read that fails once stop
// gives an error (listKeys), as when Close begins during a refresh or an
// Unlock, classes nothing: it gives stop's error, so a file is never taken
// as not ready because the session ended (finding close-waits-for-keys-step
// of the second fix round of the review of slice 4's part B1).
func readKeyRow(ctx context.Context, stop func() error, s store.Store, it store.Item, floor seal.Floor) (keyRow, bool, error) {
	row := keyRow{name: it.Name, size: it.Size, modTime: it.ModTime}
	row.nameGen, row.nameID, row.fits = format.ParseKeyFilePath("keys/" + it.Name)
	b, err := getCapped(ctx, s, it.Name)
	if err != nil {
		if serr := stop(); serr != nil {
			return row, false, serr
		}
	}
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		return row, false, nil
	case wire.ClassOf(err) == wire.TooLarge:
		row.class = keyRefused
		return row, true, nil
	default:
		row.class = keyNotReady
		return row, true, nil
	}
	row.sha = sha256.Sum256(b)
	if row.fits && row.id() != row.nameID {
		row.class = keyNotDelivered
		return row, true, nil
	}
	kf, err := format.ParseKeyFile(b, floor)
	switch {
	case errors.Is(err, format.ErrKeyFileOtherBuild), errors.Is(err, format.ErrNewerReader):
		row.class = keyOtherBuild
	case err != nil:
		row.class = keyRefused
	default:
		row.class, row.hdr, row.pwRefused = keyParsed, headOf(&kf.Unverified), kf.PasswordRefused() != nil
	}
	return row, true, nil
}

// getCapped reads the key file name of s whole, at most its cap and one
// byte (F-007, F-086).
func getCapped(ctx context.Context, s store.Store, name string) ([]byte, error) {
	rc, err := s.Get(ctx, store.KindKey, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, format.KeyFileMaxSize)
}

// errKeyFileChanged: a key file's bytes changed between the listing and a
// later read in the same pass. The pass leaves it unauthenticated, and the
// next one reads it again.
var errKeyFileChanged = errors.New("engine: a key file changed while it was read")

// loadKeyFile reads the file of row again and parses it, for an unlock or
// an authentication: a pass keeps no key file's bytes between its reads (the
// slice 4 plan's 2.3), but those of the key file the person's unlocker
// opened in the call, which the try read and the pass takes rather than
// read again (keyPass.pinned). Bytes that differ from the first read give
// errKeyFileChanged.
func loadKeyFile(ctx context.Context, s store.Store, row *keyRow, floor seal.Floor) (*format.KeyFile, []byte, error) {
	b, err := getCapped(ctx, s, row.name)
	if err != nil {
		return nil, nil, err
	}
	if sha256.Sum256(b) != row.sha {
		return nil, nil, errKeyFileChanged
	}
	kf, err := format.ParseKeyFile(b, floor)
	if err != nil {
		return nil, nil, err
	}
	return kf, b, nil
}

// f077Order returns the rows at idx in the order F-077 tries key files:
// descending fileGen, then ascending object id, each object once however
// many copies hold it (F-021). Every row at idx is keyParsed.
func f077Order(rows []keyRow, idx []int) []int {
	out := slices.Clone(idx)
	slices.SortFunc(out, func(a, b int) int {
		if c := cmp.Compare(rows[b].hdr.FileGen, rows[a].hdr.FileGen); c != 0 {
			return c
		}
		ida, idb := rows[a].id(), rows[b].id()
		return bytes.Compare(ida[:], idb[:])
	})
	return slices.CompactFunc(out, func(a, b int) bool { return rows[a].sha == rows[b].sha })
}

// F-077's caps on one password attempt.
const (
	maxPasswordFiles = 8
	maxArgonSets     = 4
)

// tryBudget is F-077's caps over one password attempt: at most 8 files
// tried and 4 distinct sets of Argon2id numbers, files whose password slot
// F-076 refused not counting.
type tryBudget struct {
	files int
	sets  []seal.ArgonParams
}

// pick returns the rows of order, in F-077's order, that the attempt tries
// within what is left of b, and takes them from b.
func (b *tryBudget) pick(rows []keyRow, order []int) []int {
	var picked []int
	for _, i := range order {
		if b.files == maxPasswordFiles {
			break
		}
		r := &rows[i]
		if r.pwRefused {
			continue
		}
		if !slices.Contains(b.sets, r.hdr.Argon) {
			if len(b.sets) == maxArgonSets {
				continue
			}
			b.sets = append(b.sets, r.hdr.Argon)
		}
		b.files++
		picked = append(picked, i)
	}
	return picked
}

// maxCandidates is the most unproven candidate keys the ring keeps for one
// key id (the slice 4 plan's 4.2 and Rule E) [judgement].
const maxCandidates = 8

// keyRing holds the vault keys of one session, in memory only (design 6.4,
// 7.2): for each key id, each distinct key known for it. A key is proven
// once a key file of its id authenticated under it on this device: the key
// the unlocker opened, or a candidate checked so. The other keys are
// candidates from the history blocks of key files whose key is not
// superseded, at most maxCandidates for an id (M2-D42; the slice 4 plan's
// 4.2 and Rule E). A proven key is tried first, and is dropped only when a
// key file of its id that this device's state records, or that a pass
// records, authenticated under another key: for such an id the ring keeps
// only the keys those files authenticated under (keyPass.trim, B3 of the
// binding of a key id to its key, the owner's decision on question Q24 of
// the slice 4 plan). Close wipes the ring (design 5.3, best effort).
type keyRing struct {
	// keys holds each id's keys, in the order they are tried: the proven
	// ones, then the candidates as the last pass ranked them.
	keys map[[16]byte][]*ringKey
	seq  uint64
	// dropped counts the candidates the cap dropped in this session.
	dropped int
}

// ringKey is one key of a keyRing.
type ringKey struct {
	key    seal.Key
	proven bool
	// root: the person's unlocker gave the key, a password, a recovery key
	// or a saved key, at Open or Unlock. A root key needs no key file to
	// vouch for it; any other key is proven only through the history block
	// of a key file that a pass may use (the slice 4 plan's 4.2 and Rule C).
	root bool
	// dropped: the key left the ring, and is wiped; a history entry that
	// still names it gives no key and no edge.
	dropped bool
	// seq orders the keys in the order first recorded.
	seq uint64
}

func newKeyRing() *keyRing { return &keyRing{keys: map[[16]byte][]*ringKey{}} }

// add returns the ring's key for id that equals k, compared in constant
// time (F-192), adding k as a new candidate when the ring holds none.
func (r *keyRing) add(id [16]byte, k *seal.Key) *ringKey {
	for _, rk := range r.keys[id] {
		if seal.Equal(rk.key[:], k[:]) {
			return rk
		}
	}
	r.seq++
	rk := &ringKey{key: *k, seq: r.seq}
	r.keys[id] = append(r.keys[id], rk)
	return rk
}

// prove adds k for id and makes it proven: a key file of id authenticated
// under it on this device (design 7.2).
func (r *keyRing) prove(id [16]byte, k *seal.Key) *ringKey {
	rk := r.add(id, k)
	rk.proven = true
	return rk
}

// root adds k for id as a key the person's unlocker gave, which opened a key
// file of id: proven, and a root of the keys a pass proves.
func (r *keyRing) root(id [16]byte, k *seal.Key) *ringKey {
	rk := r.prove(id, k)
	rk.root = true
	return rk
}

// rootUndoable is root, and also returns a function that puts the ring back
// as it was before, for an unlocker that is then refused (F-213, as draft 7
// amends its last sentence): a key that was new to the ring leaves it, wiped,
// and one the ring held already gets back what it was, a candidate or a key
// proven before.
func (r *keyRing) rootUndoable(id [16]byte, k *seal.Key) (*ringKey, func()) {
	for _, rk := range r.keys[id] {
		if seal.Equal(rk.key[:], k[:]) {
			proven, root := rk.proven, rk.root
			rk.proven, rk.root = true, true
			return rk, func() { rk.proven, rk.root = proven, root }
		}
	}
	rk := r.root(id, k)
	return rk, func() {
		r.keys[id] = slices.DeleteFunc(r.keys[id], func(x *ringKey) bool { return x == rk })
		if len(r.keys[id]) == 0 {
			delete(r.keys, id)
		}
		r.discard(rk)
	}
}

// provenKey returns the first proven key the ring holds for id, or nil.
func (r *keyRing) provenKey(id [16]byte) *ringKey {
	for _, k := range r.keys[id] {
		if k.proven {
			return k
		}
	}
	return nil
}

// rooted reports whether the ring holds k for id as a key the person's
// unlocker gave (root), compared in constant time (F-192).
func (r *keyRing) rooted(id [16]byte, k *seal.Key) bool {
	for _, rk := range r.keys[id] {
		if rk.root && seal.Equal(rk.key[:], k[:]) {
			return true
		}
	}
	return false
}

// held returns the keys the ring holds for id: the proven ones and the
// unproven candidates, each in the order it tries them.
func (r *keyRing) held(id [16]byte) (proven, candidates []seal.Key) {
	for _, k := range r.keys[id] {
		if k.proven {
			proven = append(proven, k.key)
		} else {
			candidates = append(candidates, k.key)
		}
	}
	return proven, candidates
}

// inOrder returns a copy of the keys the ring holds for id, in the order
// held gives them, the proven ones first, in one slice the caller wipes.
func (r *keyRing) inOrder(id [16]byte) []seal.Key {
	ks := make([]seal.Key, 0, len(r.keys[id]))
	for _, proven := range []bool{true, false} {
		for _, k := range r.keys[id] {
			if k.proven == proven {
				ks = append(ks, k.key)
			}
		}
	}
	return ks
}

// order fingerprints what the ring holds in the order held gives it: for
// each key id, in byte order, the count of its keys and the sequence
// number of each, the proven ones first. A ring key's bytes never change
// while it is in the ring, and each new one takes a new sequence number
// (add), so two rings of one session with the same fingerprint hold the
// same keys in the same order (Vault.publishReadRing).
func (r *keyRing) order() []byte {
	var out []byte
	for _, id := range slices.SortedFunc(maps.Keys(r.keys), func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }) {
		out = append(out, id[:]...)
		out = binary.AppendUvarint(out, uint64(len(r.keys[id])))
		for _, proven := range []bool{true, false} {
			for _, k := range r.keys[id] {
				if k.proven == proven {
					out = binary.AppendUvarint(out, k.seq)
				}
			}
		}
	}
	return out
}

// discard wipes k, which the caller takes out of the ring, and marks it
// dropped.
func (r *keyRing) discard(k *ringKey) {
	k.key.Wipe()
	k.dropped = true
}

// wipe overwrites every key and empties the ring.
func (r *keyRing) wipe() {
	for id, ks := range r.keys {
		for _, k := range ks {
			r.discard(k)
		}
		delete(r.keys, id)
	}
}

// retryFirst is the first wait before a key file listed but not delivered,
// or not ready, at an unchanged size and time is read again; each wait
// doubles, up to Limits.FullListing (design 5.4's back-off) [judgement].
const retryFirst = time.Minute

// retryAt is when a key file still arriving is read again, and the wait
// that gave that time.
type retryAt struct {
	next time.Time
	wait time.Duration
}

// keySession is what one vault session keeps about the key files of its
// vault from one key-file pass to the next (the slice 4 plan's 2.3 and 3.2
// step 1): the rows of the last reading of keys/, what each file's bytes
// gave, by SHA-256, and when each file still arriving is read again. It is
// read and changed only under the gate.
type keySession struct {
	vaultID [16]byte
	// unlocked is the key id that the unlocker opened at Open: the trusted
	// key while this device's state records no current key (S4-8).
	unlocked [16]byte
	// rows are the rows of the last reading of keys/, in name order.
	rows []keyRow
	// files holds, by SHA-256, each key file of the vault that a pass of
	// this session considered: present, or a stored copy, or authenticated
	// before and since gone from keys/.
	files map[[sha256.Size]byte]*fileState
	// pwOpened holds the key files whose password slot the person's
	// password opened in this session, whose history keys rank first among
	// candidates (the slice 4 plan's 4.2); recOpened the key files whose
	// recovery slot the recovery key opened, which a device records even
	// when F-076 refused their password slot (F-083).
	pwOpened, recOpened map[[sha256.Size]byte]bool
	// copies holds the length of each copy keyfiles holds, by its SHA-256,
	// as last loaded or saved: the bytes Rules C and D count (the slice 4
	// plan's 5.4).
	copies map[[sha256.Size]byte]int64
	// retry holds, by name in keys/, when each file listed but not
	// delivered, or not ready, is read again (design 5.4), in memory only
	// (the slice 4 plan's 2.3).
	retry map[string]retryAt
	// lastFull is when keys/ was last read with its refused misnamed files
	// (F-162): at Open, then at each Limits.FullListing.
	lastFull time.Time
	// over is what the last reading of keys/ counted past the cap of the
	// plan's S4-11, and kept of those files for the decisions that read
	// them (caps.go).
	over keyOverflow
}

// fileState is what a session knows of one key file's bytes: the facts
// taken when it authenticated, or the keys that failed on it.
type fileState struct {
	auth  *authFile
	tried map[*ringKey]bool
}

// authFile is what a session keeps of a key file that authenticated: the
// entry anchors records, from the authenticated header only (F-081), the
// ring's key for each of its history entries, and the key it authenticated
// under. Once a pass leaves the file recorded nowhere (left), only its
// SHA-256 and key id are kept, so a keys/ flooded with such files costs the
// session no readings and no keys (the slice 4 plan's 2.3 and Rule A).
type authFile struct {
	entry   state.KeyFileEntry
	history []histRef
	via     *ringKey
	left    leftReason
}

// leftReason says why a key file that authenticated is recorded nowhere
// (the slice 4 plan's 5.4).
type leftReason uint8

const (
	// leftNone: the file is recorded, or the pass that authenticated it has
	// not decided yet.
	leftNone leftReason = iota
	// leftSuperseded: its key is superseded (Rule A), or Rule D trimmed its
	// entry. Its key stays superseded for good (F-213), so the session never
	// judges it again while it is listed.
	leftSuperseded
	// leftOver: recording it would pass the budget of Rule C, and its key is
	// not superseded. The session judges it again once a pass supersedes a
	// key, which may free the budget.
	leftOver
	// leftRetired: its key is one this device records as retired, with no
	// key file of it recorded, and the file is no key replacement, so the key
	// stays no current key (F-213, as draft 7 amends its last sentence, with
	// the main Claude session's decision on finding
	// retired-refusal-blocks-owner-replacement of the second fix round of the
	// review of slice 4's part A). It stops nothing and is counted in no fact
	// [judgement]. The session judges it again once its key is recorded as
	// current, by a replacement in another key file, or as superseded.
	leftRetired
	// leftUnbound: its key is one this device records no key file of, while
	// it records a current key, and no key replacement that this pass
	// verified makes the key current (keyPass.plan, steps 2 and 4; the
	// binding of a key id to its key, the owner's decision on question Q24
	// of the slice 4 plan). It stops nothing and is counted in no fact, as a
	// file left as leftRetired is [judgement]. The session judges it again
	// once its key is recorded, as current or as superseded.
	leftUnbound
)

// histRef is one history entry of an authenticated key file: the key id it
// lists, and the ring's key equal to the one it gives.
type histRef struct {
	id [16]byte
	k  *ringKey
}

// newKeySession returns the session of a vault opened with the key keyID,
// whose keys/ Open read as rows at now, past the cap of S4-11 as over,
// while keyfiles holds copies.
func newKeySession(vault, keyID [16]byte, rows []keyRow, over keyOverflow, now time.Time, fullEvery time.Duration, copies [][]byte) *keySession {
	ks := &keySession{
		vaultID: vault, unlocked: keyID, rows: rows, over: over, lastFull: now,
		files:    map[[sha256.Size]byte]*fileState{},
		pwOpened: map[[sha256.Size]byte]bool{}, recOpened: map[[sha256.Size]byte]bool{},
		copies: map[[sha256.Size]byte]int64{}, retry: map[string]retryAt{},
	}
	ks.noteCopies(copies)
	read := map[string]bool{}
	for i := range rows {
		read[rows[i].name] = true
	}
	ks.noteRetries(read, nil, now, fullEvery)
	return ks
}

// noteCopies makes copies what the session knows keyfiles holds.
func (ks *keySession) noteCopies(copies [][]byte) {
	clear(ks.copies)
	for _, c := range copies {
		ks.copies[sha256.Sum256(c)] = int64(len(c))
	}
}

// file returns the session's state of the key file of SHA-256 sum.
func (ks *keySession) file(sum [sha256.Size]byte) *fileState {
	st := ks.files[sum]
	if st == nil {
		st = &fileState{}
		ks.files[sum] = st
	}
	return st
}

// reread reads keys/ again for a refresh (design 5.3 step 1 and 5.4; the
// slice 4 plan's 3.2 step 1). keys/ is listed in full. A file is read again
// when its name is new or its size or modification time changed; when it
// was not delivered, or not ready, and its wait has run out, so a file
// whose first read failed at an unchanged size and time, as an online-only
// placeholder filled in later [recall], is still read (F-188); and, at each
// Limits.FullListing, when it was refused while its name does not fit
// F-015, whatever its size and time, since a refusal is never remembered by
// name (F-162). Every other row is kept as it was.
//
// The rows are kept within the cap of the plan's S4-11 by keep (caps.go): a
// file past it is counted, not kept, and read again at each
// Limits.FullListing. Between them, the files no row of the last reading
// keeps are only fingerprinted (sigPrint) while keys/ is listed: when the
// fingerprint and the count are those the last reading left past the cap,
// they are the same files, unchanged, and are counted as that reading
// counted them, those that Locked the vault still Locking it; otherwise
// keys/ is listed again and each of them is read, as a file new or changed
// may be among them [judgement: the plan's "read again only at each full
// listing" for files past the cap, while a file that arrives is still read
// at once]. The keys held changing does not read them again, as the plan's
// S4-11 asks of the files that cannot merge: a file of keys/ is tried,
// authenticated or Locks only from a row, and the cap gives rows by rank,
// not by the keys held [judgement].
//
// The rows become the session's at once (read, then its commit).
func (ks *keySession) reread(ctx context.Context, stop func() error, s store.Store, floor seal.Floor, now time.Time, fullEvery time.Duration, keep *keyKeeper) ([]keyRow, error) {
	rows, commit, err := ks.read(ctx, stop, s, floor, now, fullEvery, keep)
	if err != nil {
		return nil, err
	}
	commit()
	return rows, nil
}

// read is reread without its commit: it returns the rows of keys/ and a
// function that makes them the session's, with the count past the cap, the
// waits of the files still arriving and the time of the last full listing,
// as reread does at once. An Unlock calls that function only once its tries
// are over, so that an Unlock that Close or its context cuts short changes
// none of them (Vault.Unlock; finding close-waits-for-unlock of the third
// fix round of the review of slice 4's part B1). A read that fails, as one
// cut short, gives no rows and no function. Only the guard against a clock
// that went back changes the session before the commit: it moves a next
// try more than its wait ahead of now to now, as a later reading would.
//
// Its store calls run on ctx, and stop, which a refresh and an Unlock give
// as Vault.ended of that context, ends the reading between two files of
// keys/ that the store hands over and when a read fails (listKeys,
// readKeyRow): it gives ctx's error, or else the session's, read directly,
// since ctx ends with the session only once context.AfterFunc has run, a
// moment after Close begins (Vault.living; the main Claude session's
// decision on finding keys-reading-sees-close-late of the third fix round
// of the review of slice 4's part B1, which the owner will confirm). The
// store calls themselves, the store's listing of the entries of keys/ that
// it does not hand over included, stop through ctx alone, that moment after
// Close begins (listKeys; finding direct-check-sees-only-files-handed-over
// of the review of the fourth fix round).
func (ks *keySession) read(ctx context.Context, stop func() error, s store.Store, floor seal.Floor, now time.Time, fullEvery time.Duration, keep *keyKeeper) ([]keyRow, func(), error) {
	// After the clock went back, neither a retry nor the full listing is put
	// off (design 6.4), as the listing of log/ has it (listSession.dueShards,
	// Vault.listFolder): a next try more than its wait ahead of now is moved
	// to now, and a last full listing ahead of now makes this one full; a
	// first-seen time ahead of now is reset to now when timers is written
	// (keyFileTimers). Sub-step 6's builder left these guards to the main
	// Claude session, which gave them to the fix round of the review of
	// slice 4's part B1.
	for name, r := range ks.retry {
		if r.next.Sub(now) > r.wait {
			r.next = now
			ks.retry[name] = r
		}
	}
	full := now.Before(ks.lastFull) || !now.Before(ks.lastFull.Add(fullEvery))
	prev := map[string]*keyRow{}
	for i := range ks.rows {
		prev[ks.rows[i].name] = &ks.rows[i]
	}
	// unrowed: the last reading left files past the cap, which this reading
	// may leave unread.
	unrowed := !full && ks.over.files > 0
	var files int
	var print uint64
	read, again := map[string]bool{}, map[string]bool{}
	readRow := func(it store.Item, same bool) error {
		row, ok, err := readKeyRow(ctx, stop, s, it, floor)
		if ok {
			keep.keep(row)
			read[it.Name], again[it.Name] = true, same
		}
		return err
	}
	err := listKeys(ctx, stop, s, func(it store.Item) error {
		p := prev[it.Name]
		switch {
		case p == nil && unrowed:
			files++
			print ^= sigPrint(it.Name, it.Size, it.ModTime.UnixNano())
		case p == nil:
			return readRow(it, false)
		default:
			same := p.size == it.Size && p.modTime.Equal(it.ModTime)
			if same && !ks.due(p, now, full) {
				keep.keep(*p)
				return nil
			}
			return readRow(it, same)
		}
		return nil
	})
	if err == nil && unrowed && (files != ks.over.files || print != ks.over.print) {
		err = listKeys(ctx, stop, s, func(it store.Item) error {
			if prev[it.Name] == nil {
				return readRow(it, false)
			}
			return nil
		})
		unrowed = false
	}
	if err != nil {
		return nil, nil, err
	}
	rows, over := keep.done()
	if unrowed {
		over.stick(ks.over)
	}
	return rows, func() {
		ks.rows, ks.over = rows, over
		ks.noteRetries(read, again, now, fullEvery)
		if full {
			ks.lastFull = now
		}
	}, nil
}

// due reports whether the row p, listed again at its size and time, is to
// be read again now.
func (ks *keySession) due(p *keyRow, now time.Time, full bool) bool {
	switch {
	case p.arriving():
		r, ok := ks.retry[p.name]
		return !ok || !now.Before(r.next)
	case p.misnamedRefusal():
		return full
	}
	return false
}

// noteRetries sets when each row still arriving is read again (design 5.4):
// a file read now waits retryFirst, or twice its last wait when it was read
// again at the same size and time, never more than fullEvery; a row kept
// keeps its time.
func (ks *keySession) noteRetries(read, again map[string]bool, now time.Time, fullEvery time.Duration) {
	next := map[string]retryAt{}
	for i := range ks.rows {
		r := &ks.rows[i]
		if !r.arriving() {
			continue
		}
		old, had := ks.retry[r.name]
		switch {
		case !read[r.name]:
			next[r.name] = old
		case had && again[r.name]:
			w := min(2*old.wait, fullEvery)
			next[r.name] = retryAt{next: now.Add(w), wait: w}
		default:
			w := min(retryFirst, fullEvery)
			next[r.name] = retryAt{next: now.Add(w), wait: w}
		}
	}
	ks.retry = next
}

// untried returns the files of keys/ that an Unlock tries (design 7.7): the
// parsed files the session has not authenticated, set-aside ones included.
// Whether a file still arriving keeps the unlocker waiting is judged against
// this device's fileGen mark, as at Open (opener.arriving; finding
// unlock-waiting-unrecorded-filegen of the second fix round of the review of
// slice 4's part A), not against these files (finding
// unlock-waits-for-junk-below-current-filegen).
func (ks *keySession) untried(rows []keyRow) []keyRow {
	var out []keyRow
	for i := range rows {
		if r := &rows[i]; r.class == keyParsed && !ks.authenticated(r.sha) {
			out = append(out, *r)
		}
	}
	return out
}

// authenticatedOf returns the parsed files of keys/ that the session
// authenticated and whose key, as their authenticated header names it, keep
// reports: those of stale keys, which an Unlock tries last, so that an old
// password whose key file the session already holds is told it is old
// (finding unlock-old-password-gives-errunlock).
func (ks *keySession) authenticatedOf(rows []keyRow, keep func(id [16]byte) bool) []keyRow {
	var out []keyRow
	for i := range rows {
		r := &rows[i]
		if st := ks.files[r.sha]; r.class == keyParsed && st != nil && st.auth != nil && keep(st.auth.entry.KeyID) {
			out = append(out, *r)
		}
	}
	return out
}

// markOpened marks the key file of SHA-256 sum as one whose password slot
// the person's password, or whose recovery slot the recovery key, u opened
// in this session (pwOpened, recOpened), and returns a function that takes
// the mark back, for an unlocker that is then refused.
func (ks *keySession) markOpened(sum [sha256.Size]byte, u *Unlocker) func() {
	var marks map[[sha256.Size]byte]bool
	switch {
	case u.Password != nil:
		marks = ks.pwOpened
	case u.RecoveryKey != nil:
		marks = ks.recOpened
	}
	if marks == nil || marks[sum] {
		return func() {}
	}
	marks[sum] = true
	return func() { delete(marks, sum) }
}

// authenticated reports whether the key file of SHA-256 sum authenticated
// in this session.
func (ks *keySession) authenticated(sum [sha256.Size]byte) bool {
	st := ks.files[sum]
	return st != nil && st.auth != nil
}

// prune forgets the key files that keys/ no longer holds and that are not
// recorded: those that never authenticated, and those a pass left recorded
// nowhere, whose memory Rule A drops when the file leaves the listing.
func (ks *keySession) prune() {
	listed := map[[sha256.Size]byte]bool{}
	for i := range ks.rows {
		listed[ks.rows[i].sha] = true
	}
	for sum, st := range ks.files {
		if !listed[sum] && (st.auth == nil || st.auth.left != leftNone) {
			delete(ks.files, sum)
		}
	}
}

// passFile is one key file that a key-file pass may authenticate, or that
// authenticated: a parsed file of keys/ of the vault; a stored copy of a
// current key's file that keys/ does not hold, whose history keys survive
// only in it (design 7.2, 5.2 step 4; the slice 4 plan's 5.2); or a file
// the session authenticated before that has left keys/.
type passFile struct {
	row   int    // the index of its keyRow, or -1
	copy  []byte // a stored copy's bytes
	sha   [sha256.Size]byte
	keyID [16]byte
	// size is its length in bytes, as listed or copied; 0 when the session
	// knows neither, for a file gone from keys/ whose copy is missing.
	size int64
	// pwRefused: F-076 refused its password slot (F-083).
	pwRefused bool
	// fresh: it authenticated in this pass.
	fresh bool
	st    *fileState
}

// keyPass is one pass over the key files of a vault (design 7.1 and 7.2;
// the slice 4 plan's sections 4 and 5): it authenticates every key file it
// can with the keys the ring holds and the history keys those files give,
// finds the superseded keys in rounds (S4-8), records an entry and a copy
// for each file that authenticated within the budget of section 5.4, and
// decides the current keys, the retirements, the marks, the current key
// generation, the key-file half of minWriter, the fork's winner, an older
// vault and the key files that Lock the vault.
type keyPass struct {
	ctx   context.Context
	s     store.Store
	floor seal.Floor
	now   time.Time
	grace time.Duration
	ks    *keySession
	ring  *keyRing
	// anchors is this device's anchors as the session keeps it; copies are
	// the keyfiles copies when the caller loaded them (Open), else nil.
	anchors *state.Anchors
	copies  [][]byte
	// firstSeen holds, by name relative to the vault folder, the first-seen
	// time of each key file listed but not delivered or not ready.
	firstSeen map[string]int64
	// rk is the recovery key the person typed for this call, if any, tried
	// on the key files whose password slot F-076 refused (F-083).
	rk *format.RecoveryKey
	// given holds the ids of the keys the person's unlocker gave in this
	// call, at Open or Unlock, those rk opened in the pass included; it is
	// empty for a refresh. When each is stale, or one this device records
	// nothing of, the pass refuses the unlocker unless a key file of one of
	// them is a key replacement it records and verified (refused). rollback
	// puts back what the pass gave the unlocker, the ring's roots and the
	// files the recovery key opened, each step under the key id it gave:
	// all of it when the pass refuses the unlocker, and the steps of each
	// stale key when the pass ends with an error before it decided
	// (giveBack).
	given    map[[16]byte]bool
	rollback []givenStep
	// noCopies: no durable file is saved while S4-7 holds, so no copy is
	// gathered for keyfiles.
	noCopies bool
	// pinned holds, by SHA-256, the bytes of the key file the person's
	// unlocker opened in this call, as the try read them: load and
	// gatherCopies take them rather than read that file again, so that a
	// store error at a second read cannot leave the unlocker's own file
	// unauthenticated (finding store-error-in-unlock-pass-misreports). The
	// pass holds these bytes, at most F-086's cap, while it runs, and no
	// other key file's but the keyfiles copies its caller loaded.
	pinned map[[sha256.Size]byte][]byte
	// stop, when set, gives the error that ends the pass before each load of
	// a key file: Vault.ended of the call's context, for an Unlock and a
	// refresh, so that Close, which ends the session before it takes the
	// gate, stops the pass between two loads (the third choice beside the
	// plan's 4.7, the owner's decision of 2026-12-13).
	stop func() error
	// decided: plan has run, and refused has decided whether the pass
	// refuses the person's unlocker. A pass that ends with an error before
	// then gives back what it gave each stale key of that unlocker
	// (giveBack; change 2 of the notes beside the plan's question Q24).
	decided bool
	// budget is section 5.4's numbers.
	budget keyBudget
	// counts is what the pass counted, and countPass, when set, a test's
	// function that run gives it to as the pass ends (Options.countPass).
	counts    passCounts
	countPass func(passCounts)

	files    []*passFile
	recorded map[[sha256.Size]byte]bool
	sup0     map[[16]byte]bool
	trusted  map[[16]byte]bool
	recTried map[[sha256.Size]byte]bool
	// retiredOnly holds the keys this device's state records as retired
	// while it records no key file of them and no supersession: such a key
	// becomes current only through a key replacement (F-213, as draft 7
	// amends its last sentence).
	retiredOnly map[[16]byte]bool
	// newly holds the ring's keys that first became proven in this pass,
	// and sizes the length of each file of the pass, by SHA-256.
	newly map[*ringKey]bool
	sizes map[[sha256.Size]byte]int64

	// current0 holds the keys current before the pass, those of the key
	// files this device's state records that it does not record as
	// superseded, and recordedIDs every key id it records a key file of.
	// They carry the binding of a key id to its key (the owner's decision on
	// question Q24 of the slice 4 plan, with the changes its two checks
	// found): a key file of a key in current0 that the state does not record
	// authenticates only under a key that opens a key file of that key the
	// state records (B1, boundKey); a key the state records nothing of,
	// while it records a current key, becomes current only through a key
	// replacement this pass verifies (B2, unrecorded). bound caches
	// boundKey's answers for the pass.
	current0, recordedIDs map[[16]byte]bool
	bound                 map[[16]byte]map[*ringKey]bool
	// blind: S4-7 holds and the pass can read no key file of a current key
	// that the state records, present, stored or authenticated in the
	// session, so it cannot check a key against them. The pass then runs as
	// at a first Open, with neither B1 nor B2, a key file of a key the
	// device trusts counting only under a key the person's unlocker gave
	// (first); S4-7 saves nothing and merges no new segment, and
	// KeyForKeychain gives no key for the rest of the session (the main
	// Claude session's decision (3) of 2026-12-14 on the double fault of the
	// checks of the design of Q24).
	blind bool
}

// givenStep is one step that puts back what a pass gave the person's
// unlocker for the key id id: a ring entry's root, or a key file's mark
// that the recovery key opened it.
type givenStep struct {
	id   [16]byte
	undo func()
}

// passUndone is the error of a pass that ended with err before it decided
// whether it refuses the person's unlocker, and that gave back what it gave
// the stale keys ids of that unlocker (giveBack). Unlock then takes back the
// root and the mark of its own key when that key is among ids.
type passUndone struct {
	error
	ids map[[16]byte]bool
}

func (e passUndone) Unwrap() error { return e.error }

// stopped returns the error that ends the pass before its next load of a
// key file (stop), or nil.
func (p *keyPass) stopped() error {
	if p.stop != nil {
		return p.stop()
	}
	return nil
}

// unrecorded reports whether id is a key this device's state records no
// key file of and neither as superseded nor as retired, while it records a
// current key, in a pass that is not blind: such a key becomes current only
// through a key replacement this pass verifies (B2; keyPass.plan, steps 2
// and 4).
func (p *keyPass) unrecorded(id [16]byte) bool {
	return !p.blind && len(p.current0) > 0 && !p.recordedIDs[id] && !p.sup0[id] && !p.retiredOnly[id]
}

// bindsTo reports whether a key file of id that the state does not record
// authenticates only under a key that opens a key file of id the state
// records (B1): id is a current key, in a pass that is not blind.
func (p *keyPass) bindsTo(id [16]byte) bool { return !p.blind && p.current0[id] }

// first reports whether a key file of id counts only under a key the
// person's unlocker gave: id is a key the device trusts while the pass runs
// as at a first Open, its state recording no current key or the pass being
// blind (S4-8; the first change of the forgery check of the design of
// Q24).
func (p *keyPass) first(id [16]byte) bool {
	return (len(p.current0) == 0 || p.blind) && p.trusted[id]
}

// boundKey reports whether the ring's key k opens a key file of id that
// this device's state records (B1): one the session authenticated under k,
// or one of the pass, in keys/ or a stored copy, that k authenticates now.
// Each answer is kept for the pass.
func (p *keyPass) boundKey(id [16]byte, k *ringKey) (bool, error) {
	if ok, seen := p.bound[id][k]; seen {
		return ok, nil
	}
	ok, err := p.opensRecorded(id, &k.key, k)
	if err != nil {
		return false, err
	}
	if p.bound[id] == nil {
		p.bound[id] = map[*ringKey]bool{}
	}
	p.bound[id][k] = ok
	return ok, nil
}

// opensRecorded reports whether key opens a key file of id that this
// device's state records, among the files of the pass: one that
// authenticated under it in this session, or one it authenticates now,
// read. A recorded file the ring's key k, when given, was tried on without
// opening it is not read again. It stops before each read once the pass is
// to stop.
func (p *keyPass) opensRecorded(id [16]byte, key *seal.Key, k *ringKey) (bool, error) {
	for _, g := range p.files {
		if g.keyID != id || !p.recorded[g.sha] {
			continue
		}
		if a := g.st.auth; a != nil {
			if a.via != nil && !a.via.dropped && seal.Equal(a.via.key[:], key[:]) {
				return true, nil
			}
			continue
		}
		if k != nil && g.st.tried[k] {
			continue
		}
		if err := p.stopped(); err != nil {
			return false, err
		}
		p.counts.loads++
		kf, err := p.load(g)
		if err != nil {
			if cerr := p.ctx.Err(); cerr != nil {
				return false, cerr
			}
			continue
		}
		p.counts.tries++
		o, err := kf.UnlockWithVaultKey(key)
		if err != nil {
			if k != nil {
				if g.st.tried == nil {
					g.st.tried = map[*ringKey]bool{}
				}
				g.st.tried[k] = true
			}
			continue
		}
		o.Wipe()
		return true, nil
	}
	return false, nil
}

// readsCurrent reports whether the pass holds a key file of a current key
// that this device's state records: in keys/, a stored copy, or one the
// session authenticated that has left keys/.
func (p *keyPass) readsCurrent() bool {
	for _, f := range p.files {
		if p.recorded[f.sha] && p.current0[f.keyID] {
			return true
		}
	}
	return false
}

// giveBack is change 2 of the notes beside the plan's question Q24, per
// key, as the forgery check of its design found it needed: a pass that
// ends with err before it decided whether it refuses the person's unlocker
// gives back what it gave each stale key of that unlocker, one this
// device's state records as superseded or as retired alone, as a refusal
// would, and keeps what it gave any other key, so that a retry of the
// owner's own replacement goes on where the pass stopped (finding
// undo-on-any-pass-error-loses-retry-progress). It returns err as
// passUndone, naming the keys given back, when there was one.
func (p *keyPass) giveBack(err error) error {
	stale := map[[16]byte]bool{}
	for id := range p.given {
		if p.sup0[id] || p.retiredOnly[id] {
			stale[id] = true
		}
	}
	if len(stale) == 0 {
		return err
	}
	p.undoGiven(func(id [16]byte) bool { return stale[id] })
	return passUndone{err, stale}
}

// undoGiven runs, newest first, the steps of rollback whose key id keep
// reports, and drops them.
func (p *keyPass) undoGiven(keep func(id [16]byte) bool) {
	var left []givenStep
	for i := len(p.rollback) - 1; i >= 0; i-- {
		if s := p.rollback[i]; keep(s.id) {
			s.undo()
		} else {
			left = append(left, s)
		}
	}
	slices.Reverse(left)
	p.rollback = left
}

// passCounts is what one key-file pass counted, for the engine's tests of
// what a pass does and holds (findings chain-authentication-quadratic and
// superseded-key-files-held-whole-in-pass of the review of slice 4's part
// A): counts that do not depend on timing or on the garbage collector.
type passCounts struct {
	// scans counts the history entries the pass read, at every step;
	// loads the key files it read again to authenticate them; tries the
	// keys it tried on them; visits the edges that cascade visited, as it
	// counted them and as it took them back (finding
	// chain-cost-test-misses-vouching-and-cascade of the second fix round
	// of the review of slice 4's part A).
	scans, loads, tries, visits int
	// history and cutoffs are the history entries, and the cutoff
	// readings (runs and retired ids), that the session's key files held
	// once the pass had authenticated every file it could: the most a pass
	// holds, since only authenticating a file adds readings.
	history, cutoffs int
}

// held counts the history entries and cutoff readings that the files of
// the pass hold now.
func (p *keyPass) held() (history, cutoffs int) {
	for _, f := range p.files {
		a := f.st.auth
		if a == nil {
			continue
		}
		history += len(a.history)
		for _, c := range a.entry.Cutoffs {
			cutoffs += len(c.Runs) + len(c.Retired)
		}
	}
	return history, cutoffs
}

// passResult is what a key-file pass decided.
type passResult struct {
	// anchors is anchors with the files that authenticated recorded, and
	// the superseded and retired keys and the marks brought up to date;
	// anchorsChanged says it differs from the one the pass began with.
	anchors        *state.Anchors
	anchorsChanged bool
	// newCopies are the bytes of the key files of keys/ that anchors
	// records and keyfiles holds no copy of (design 6.2; the slice 4 plan's
	// 3.5).
	newCopies [][]byte
	// superseded and current are the superseded and the current keys after
	// the pass (F-213).
	superseded map[[16]byte]bool
	current    map[[16]byte]bool
	// curKeyGen is the current key generation (F-221).
	curKeyGen uint32
	// winner is the key id of F-085's winner among the recorded key files
	// of the current keys, when hasWinner, and winnerSHA the SHA-256 of that
	// key file, whose key KeyForKeychain gives (Vault.boundKeyOf).
	winner    [16]byte
	winnerSHA [sha256.Size]byte
	hasWinner bool
	// blind: the pass ran as at a first Open (keyPass.blind), so the
	// session gives no key for the keychain from now on.
	blind bool
	facts keyFacts
	// undo takes back what the pass proved and authenticated; its caller
	// runs it when the save of what the pass recorded fails (keyPass.undo).
	undo func()
}

// run runs the pass: it authenticates every file it can, then section 5.4
// decides which files are recorded (plan), and everything else is decided
// from the files recorded and the superseded keys that follow from them. A
// pass that ends with an error, as when its context is canceled while it
// reads a key file, or when Close stops it before a read (stop), takes back
// what it proved and authenticated (undo), and, when it ends before plan
// and refused have decided, what it gave each stale key of the person's
// unlocker (giveBack), giving its error as passUndone then. A pass that
// refuses the person's unlocker (refused) gives ErrStaleKey, and also takes
// back everything it gave that unlocker (rollback).
func (p *keyPass) run() (res *passResult, err error) {
	defer func() {
		if err != nil {
			if !p.decided {
				err = p.giveBack(err)
			}
			p.undo()
		}
		if p.countPass != nil {
			p.countPass(p.counts)
		}
	}()
	p.prepare()
	if err := p.authenticate(); err != nil {
		return nil, err
	}
	p.counts.history, p.counts.cutoffs = p.held()
	pl := p.plan()
	p.decided = true
	if p.refused(pl) {
		p.undoGiven(func([16]byte) bool { return true })
		return nil, ErrStaleKey
	}
	p.dropReadings(pl)
	res = &passResult{superseded: pl.sup, undo: p.undo, blind: p.blind}
	p.trim(pl)
	if err := p.record(res, pl); err != nil {
		return nil, err
	}
	p.decide(res)
	p.olderVault(res)
	p.locked(res)
	p.otherVault(res)
	for i := range p.ks.rows {
		r := &p.ks.rows[i]
		if !r.arriving() {
			continue
		}
		// A key file past S4-10's share of unknown names has no first-seen
		// time (keyFileTimers), and is counted past it, not as one first
		// seen in 1970.
		if first, ok := p.firstSeen["keys/"+r.name]; ok {
			res.facts.notDelivered = append(res.facts.notDelivered, time.Unix(0, first))
		} else {
			res.facts.overTimers++
		}
	}
	res.facts.overKeyFiles = p.ks.over.files
	p.settle(res, pl)
	p.ks.prune()
	return res, nil
}

// undo takes back what the pass proved and authenticated, when the pass
// ends with an error or the save of what it recorded fails: a key first
// proven in it, other than one the person's unlocker gave, is proven no
// more, and a key file that authenticated in it is no longer authenticated,
// so the next pass authenticates them again and finds again which file
// vouches for each such key. Only plan decides that a key first proven in a
// pass stays proven (the slice 4 plan's 4.3, point 3); without the undo, a
// key that a pass ended early had proven would count in the next pass as
// proven before it, and vouch for itself (finding
// fit/vouching-lost-on-canceled-pass). The roots stay: the person's
// unlocker gave them.
func (p *keyPass) undo() {
	for k := range p.newly {
		if !k.root {
			k.proven = false
		}
	}
	for _, f := range p.files {
		if f.fresh {
			f.st.auth, f.fresh = nil, false
		}
	}
}

// refused reports whether the pass refuses the person's unlocker, so that
// an old password does not take the device back to an older key in the
// call that takes it (F-213, as draft 7 amends its last sentence; design
// 5.2 step 4; M2-D22, M2-D68), and does not make current a key this device
// records nothing of, which a writer of the folder may have made (the
// binding of a key id to its key, the owner's decision on question Q24 of
// the slice 4 plan, B2): every key the unlocker gave in this call is one
// this device's state records as superseded, or as retired with no key
// file of it recorded, or records nothing of while it records a current
// key (unrecorded), and no key file of such a key that the unlocker opened
// itself, under the key it gave, is a key replacement that pl records, one
// that supersedes a key current before the pass (the slice 4 plan's 4.3),
// whose listing of that current key gives the key under which a key file
// of it that this device records authenticated: its file in keys/, its
// stored copy, or its file that left keys/ in this session (pl.replacedBy;
// for a key recorded nothing of, plan records no other replacement of it).
// Such a replacement makes its key current as any
// replacement does, so the owner's replacement of a key passes even when a
// holder of the replaced key listed the new key's id with bytes that are
// not its key, and this device recorded that listing as a retirement (the
// main Claude session's decision on finding
// retired-refusal-blocks-owner-replacement of the second fix round of the
// review of slice 4's part A). A holder of an old key cannot list a current
// key with the key that opens that key's recorded key files. It can write a
// key file bearing the current key's id under a key of its own, and list
// the id with that key in a key file of the old key, which supersedes the
// current key by F-213's first sentence: counted as a replacement, that
// listing let an old password, keychain key or recovery key take the device
// back to the old key for good, so the listing's key is checked against the
// key files this device recorded, not against every key file with that id
// (the main Claude session's decision on finding
// retired-replacement-forged-pair-goes-back of the third fix round).
// Whether or not the pass refuses the unlocker, a key file of such a
// retired key that supersedes a current key but is no such replacement is
// recorded nowhere (keyPass.plan, step 2): until the main Claude session's
// decision on finding old-recovery-key-forged-pair-one-step of the fourth
// fix round it was recorded as a replacement, so an unlocker that also
// opened a key file of a key that is not stale, as an old recovery key opens
// a planted key file bearing the current key's id whose recovery slot wraps
// it, took the device back to the old key in one step. A superseded key
// never passes, since its key files supersede nothing (F-213). Only the
// keys of the key files the unlocker opens itself count, not keys that
// their history blocks give: otherwise a holder of a retired key could list
// a key it made, beside that key's own key file, and the old password would
// open the vault on the retired key again, its holder's fileGen raising the
// marks. With the binding, a later refresh of a session that an old
// recovery key opened no longer takes the device back either (finding
// old-recovery-key-session-goes-back-by-refresh): a key file bearing a
// current key's id authenticates only under that key's bound key (B1).
func (p *keyPass) refused(pl *recordPlan) bool {
	if len(p.given) == 0 {
		return false
	}
	for id := range p.given {
		if stale := p.sup0[id] || p.retiredOnly[id] || p.unrecorded(id); !stale || pl.replacedBy[id] {
			return false
		}
	}
	return true
}

// prepare reads what the pass starts from: the recorded key files, the
// recorded superseded keys, the keys recorded as retired alone, the keys
// current before the pass and every key id recorded, and the trusted keys,
// the current keys this device's state records, or, when it records none,
// the key the unlocker opened (S4-8); then it gathers the files, and finds
// whether the pass is blind: S4-7 holds and no file of the pass is a
// recorded key file of a current key, so it can check no key against one.
func (p *keyPass) prepare() {
	p.recorded = map[[sha256.Size]byte]bool{}
	p.sup0 = setOf(p.anchors.Superseded)
	p.trusted = map[[16]byte]bool{}
	p.current0, p.recordedIDs = map[[16]byte]bool{}, map[[16]byte]bool{}
	p.bound = map[[16]byte]map[*ringKey]bool{}
	for _, e := range p.anchors.Entries {
		p.recorded[e.SHA256] = true
		p.recordedIDs[e.KeyID] = true
		if !p.sup0[e.KeyID] {
			p.trusted[e.KeyID] = true
			p.current0[e.KeyID] = true
		}
	}
	if len(p.trusted) == 0 {
		p.trusted[p.ks.unlocked] = true
	}
	p.retiredOnly = map[[16]byte]bool{}
	stale := staleKeys(p.anchors)
	for _, id := range p.anchors.Retired {
		if stale(id) && !p.sup0[id] {
			p.retiredOnly[id] = true
		}
	}
	p.recTried = map[[sha256.Size]byte]bool{}
	p.newly = map[*ringKey]bool{}
	p.gather()
	p.blind = p.noCopies && len(p.current0) > 0 && !p.readsCurrent()
}

// gather lists the files of the pass: the parsed files of keys/ of the
// vault, by unverified header (F-171), a recorded one whose copy the
// caller loaded taking its bytes from that copy, the same bytes by
// SHA-256, so that a store error at its read again cannot leave it
// unauthenticated (finding store-error-at-open-refuses-new-key of the
// lockout check of the design of the plan's question Q24); the files the
// session authenticated before that keys/ no longer holds; and, when the
// caller loaded keyfiles, the stored copies of the current keys' files, by
// recorded entry, whose bytes no file of keys/ holds.
func (p *keyPass) gather() {
	seen := map[[sha256.Size]byte]bool{}
	p.sizes = map[[sha256.Size]byte]int64{}
	add := func(f *passFile) {
		seen[f.sha] = true
		p.files = append(p.files, f)
		p.sizes[f.sha] = f.size
	}
	sums := make([][sha256.Size]byte, len(p.copies))
	copyOf := map[[sha256.Size]byte][]byte{}
	for i, c := range p.copies {
		sums[i] = sha256.Sum256(c)
		copyOf[sums[i]] = c
	}
	for i := range p.ks.rows {
		r := &p.ks.rows[i]
		if r.class != keyParsed || r.hdr.VaultID != p.ks.vaultID || seen[r.sha] {
			continue
		}
		var c []byte
		if p.recorded[r.sha] {
			c = copyOf[r.sha]
		}
		add(&passFile{row: i, copy: c, sha: r.sha, keyID: r.hdr.KeyID, size: r.size, pwRefused: r.pwRefused, st: p.ks.file(r.sha)})
	}
	var gone []*passFile
	for sum, st := range p.ks.files {
		if st.auth != nil && !seen[sum] {
			gone = append(gone, &passFile{row: -1, sha: sum, keyID: st.auth.entry.KeyID, size: p.ks.copies[sum], st: st})
		}
	}
	slices.SortFunc(gone, func(a, b *passFile) int { return bytes.Compare(a.sha[:], b.sha[:]) })
	for _, f := range gone {
		add(f)
	}
	current := map[[sha256.Size]byte][16]byte{}
	for _, e := range p.anchors.Entries {
		if !p.sup0[e.KeyID] {
			current[e.SHA256] = e.KeyID
		}
	}
	for i, c := range p.copies {
		sum := sums[i]
		id, ok := current[sum]
		if !ok || seen[sum] {
			continue
		}
		add(&passFile{row: -1, copy: c, sha: sum, keyID: id, size: int64(len(c)), st: p.ks.file(sum)})
	}
}

// sizeOf returns the length of the recorded key file of SHA-256 sum: its
// copy's, or its file's in keys/, or 0 when the session knows neither, for
// an entry whose copy is missing while its file is gone (the slice 4 plan's
// 3.5) [judgement: such an entry counts no bytes toward Rules C and D].
func (p *keyPass) sizeOf(sum [sha256.Size]byte) int64 {
	if n, ok := p.ks.copies[sum]; ok {
		return n
	}
	return p.sizes[sum]
}

// authenticate authenticates every gathered file it can, with
// UnlockWithVaultKey (F-073, F-079, F-080), until no file authenticates
// under a key not tried on it yet: each file of a key id with the keys the
// ring holds for it, proven ones first. The candidates are the history keys
// of the authenticated files whose key this device's state does not record
// as superseded (design 7.2; F-213 keeps a superseded key so for good), so
// a key that only a superseded key's file gives never authenticates
// anything. A key under which a file authenticates becomes proven. A file
// whose password slot F-076 refused is authenticated only once it is
// recorded, after the recovery key authenticated it (F-083), or with the
// recovery key the person typed for this call. A file that leaves keys/ or
// changes meanwhile stays unauthenticated in this pass.
//
// It works from a list (finding chain-authentication-quadratic of the
// review of slice 4's part A): the history keys of a file that
// authenticates are candidates at once, and the files of their key ids are
// then tried with the keys new to them, so each history entry is read once
// and each file again once per batch of new keys of its id. A chain of key
// files that each list the next one's key then costs a pass the chain's
// length times its history entries, not the square of its length.
//
// The binding of a key id to its key (the owner's decision on question
// Q24 of the slice 4 plan) narrows which key may authenticate a file of a
// current key that this device's state does not record (tryFile, B1), and
// of a key the device trusts while the pass runs as at a first Open
// (first). Of each key id, the recorded key files are tried first, so that
// the key under which they authenticate is known before the other files of
// that id are tried.
func (p *keyPass) authenticate() error {
	w := &authWork{valid: map[*ringKey]bool{}, pw: map[*ringKey]bool{}, waiting: map[[16]byte][]*passFile{}, queued: map[[16]byte]bool{}}
	for _, keys := range p.ring.keys {
		for _, k := range keys {
			if k.proven {
				w.valid[k] = true
			}
		}
	}
	var recovery []*passFile
	for _, f := range p.files {
		switch {
		case f.st.auth != nil:
			p.give(w, f)
		case f.pwRefused && !p.recorded[f.sha] && !p.ks.recOpened[f.sha]:
			recovery = append(recovery, f)
		default:
			w.waiting[f.keyID] = append(w.waiting[f.keyID], f)
			w.push(f.keyID)
		}
	}
	for _, files := range w.waiting {
		slices.SortStableFunc(files, func(a, b *passFile) int {
			if ra, rb := p.recorded[a.sha], p.recorded[b.sha]; ra != rb {
				if ra {
					return -1
				}
				return 1
			}
			return 0
		})
	}
	for _, f := range recovery {
		ok, err := p.tryRecovery(f)
		if err != nil {
			return err
		}
		if ok {
			w.valid[f.st.auth.via] = true
			w.push(f.keyID)
			p.give(w, f)
		}
	}
	for len(w.queue) > 0 {
		id := w.queue[0]
		w.queue = w.queue[1:]
		delete(w.queued, id)
		var left []*passFile
		for _, f := range w.waiting[id] {
			ok, err := p.tryFile(f, w.valid, w.pw)
			if err != nil {
				return err
			}
			if ok {
				p.give(w, f)
			} else {
				left = append(left, f)
			}
		}
		w.waiting[id] = left
	}
	return nil
}

// authWork is the work list of authenticate: the keys a pass may try and
// those a file gives whose password slot the person's password opened (as
// candidates gives them), the files not authenticated yet by key id, and
// the key ids whose files have keys to try that are new to them.
type authWork struct {
	valid, pw map[*ringKey]bool
	waiting   map[[16]byte][]*passFile
	queue     [][16]byte
	queued    map[[16]byte]bool
}

// push queues id, whose files have a key to try that is new to them.
func (w *authWork) push(id [16]byte) {
	if !w.queued[id] {
		w.queued[id] = true
		w.queue = append(w.queue, id)
	}
}

// give makes the history keys of f, which authenticated, keys the pass may
// try, when this device's state does not record f's key as superseded, and
// queues the ids of those new to the pass.
func (p *keyPass) give(w *authWork, f *passFile) {
	a := f.st.auth
	if p.sup0[f.keyID] {
		return
	}
	pw := p.ks.pwOpened[f.sha]
	p.counts.scans += len(a.history)
	for _, h := range a.history {
		if h.k.dropped {
			continue
		}
		if pw {
			w.pw[h.k] = true
		}
		if !w.valid[h.k] {
			w.valid[h.k] = true
			w.push(h.id)
		}
	}
}

// candidates returns the keys a pass may try (design 7.2; the slice 4
// plan's 4.2): every proven key, and each history key of an authenticated
// file that source accepts; pw marks those a file gives whose password slot
// the person's password opened.
func (p *keyPass) candidates(source func(f *passFile) bool) (valid, pw map[*ringKey]bool) {
	valid, pw = map[*ringKey]bool{}, map[*ringKey]bool{}
	for _, keys := range p.ring.keys {
		for _, k := range keys {
			if k.proven {
				valid[k] = true
			}
		}
	}
	for _, f := range p.files {
		a := f.st.auth
		if a == nil || !source(f) {
			continue
		}
		p.counts.scans += len(a.history)
		for _, h := range a.history {
			if h.k.dropped {
				continue
			}
			valid[h.k] = true
			if p.ks.pwOpened[f.sha] {
				pw[h.k] = true
			}
		}
	}
	return valid, pw
}

// tryFile tries on f the keys of its id that valid holds and that were not
// tried on it yet, proven ones first, and reports whether it authenticated.
// For a file of a key current before the pass that this device's state does
// not record, it tries only the keys that open a key file of that key the
// state records (B1, boundKey; the binding of a key id to its key, the
// owner's decision on question Q24 of the slice 4 plan), so a key file
// planted under a current key's id with a key of the planter's own never
// authenticates, whichever key file lists that key; and for a file of a key
// the device trusts while the pass runs as at a first Open, only the keys
// the person's unlocker gave (first). It stops before the read once the
// pass is to stop (stopped).
func (p *keyPass) tryFile(f *passFile, valid, pw map[*ringKey]bool) (bool, error) {
	if f.pwRefused && !p.recorded[f.sha] && !p.ks.recOpened[f.sha] {
		return p.tryRecovery(f)
	}
	bind := p.bindsTo(f.keyID) && !p.recorded[f.sha]
	first := p.first(f.keyID)
	var keys []*ringKey
	for _, k := range p.ring.keys[f.keyID] {
		if !valid[k] || f.st.tried[k] || (first && !k.root) {
			continue
		}
		if bind {
			ok, err := p.boundKey(f.keyID, k)
			if err != nil {
				return false, err
			}
			if !ok {
				continue
			}
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return false, nil
	}
	slices.SortStableFunc(keys, func(a, b *ringKey) int { return rankKeys(a, b, pw) })
	if err := p.stopped(); err != nil {
		return false, err
	}
	p.counts.loads++
	kf, err := p.load(f)
	if err != nil {
		return false, p.ctx.Err()
	}
	for _, k := range keys {
		p.counts.tries++
		o, err := kf.UnlockWithVaultKey(&k.key)
		if err != nil {
			if f.st.tried == nil {
				f.st.tried = map[*ringKey]bool{}
			}
			f.st.tried[k] = true
			continue
		}
		if !k.proven {
			k.proven, p.newly[k] = true, true
		}
		p.take(f, o, k)
		return true, nil
	}
	return false, nil
}

// rankKeys orders two keys of one id as a pass tries them and the ring
// keeps them: proven keys first; then candidates a file gives whose
// password slot the person's password opened, since only the person's
// password opens those slots; then the rest, in the order first recorded
// (the slice 4 plan's 4.2) [judgement].
func rankKeys(a, b *ringKey, pw map[*ringKey]bool) int {
	if a.proven != b.proven {
		if a.proven {
			return -1
		}
		return 1
	}
	if pw[a] != pw[b] {
		if pw[a] {
			return -1
		}
		return 1
	}
	return cmp.Compare(a.seq, b.seq)
}

// tryRecovery tries the recovery key the person typed for this call on f,
// a key file whose password slot F-076 refused and that this device has not
// recorded: once the recovery key authenticates it, F-081 applies to it
// like any other (F-083; design 7.1). Its key is then proven, as the
// person's own, and is one the unlocker gave (given), which the pass takes
// back if it refuses the unlocker (rollback). A key this device records as
// retired, with no key file of it recorded, still becomes current only
// through a key replacement (plan; the first fix round's open item on a
// recovery key that opens such a key's file beside a current key's).
//
// With the binding of a key id to its key (the owner's decision on question
// Q24 of the slice 4 plan), the key the recovery key gives for a key
// current before the pass counts only when it opens a key file of that key
// that this device's state records (B1), and the key it gives for a key the
// device trusts while the pass runs as at a first Open only when it is the
// key the person's unlocker gave for it (first): any other such key is
// never rooted, so an old recovery key whose recovery slot a writer of the
// folder copied into a key file bearing the current key's id under a key of
// its own gives the device nothing. It stops before the read once the pass
// is to stop (stopped).
func (p *keyPass) tryRecovery(f *passFile) (bool, error) {
	if p.rk == nil || p.recTried[f.sha] {
		return false, nil
	}
	if err := p.stopped(); err != nil {
		return false, err
	}
	p.recTried[f.sha] = true
	p.counts.loads++
	kf, err := p.load(f)
	if err != nil {
		return false, p.ctx.Err()
	}
	p.counts.tries++
	o, err := kf.UnlockRecovery(p.rk)
	if err != nil {
		return false, nil
	}
	id := o.Header.KeyID
	if p.bindsTo(id) && !p.recorded[f.sha] {
		ok, err := p.opensRecorded(id, &o.VaultKey, nil)
		if err != nil || !ok {
			o.Wipe()
			return false, err
		}
	}
	if p.first(id) && !p.ring.rooted(id, &o.VaultKey) {
		o.Wipe()
		return false, nil
	}
	if !p.ks.recOpened[f.sha] {
		p.ks.recOpened[f.sha] = true
		p.rollback = append(p.rollback, givenStep{id, func() { delete(p.ks.recOpened, f.sha) }})
	}
	rk, undo := p.ring.rootUndoable(id, &o.VaultKey)
	p.rollback = append(p.rollback, givenStep{id, undo})
	p.given[id] = true
	p.take(f, o, rk)
	return true, nil
}

// load reads and parses f: the bytes of the key file the person's unlocker
// opened in this call (pinned), a stored copy, or a file of keys/ read
// again. A pass keeps no other file's bytes once it has taken what the file
// gives, so it holds at most two key files at a time (the slice 4 plan's
// 2.3).
func (p *keyPass) load(f *passFile) (*format.KeyFile, error) {
	if b := p.pinned[f.sha]; b != nil {
		return format.ParseKeyFile(b, p.floor)
	}
	switch {
	case f.copy != nil:
		return format.ParseKeyFile(f.copy, p.floor)
	case f.row >= 0:
		kf, _, err := loadKeyFile(p.ctx, p.s, &p.ks.rows[f.row], p.floor)
		return kf, err
	}
	return nil, fs.ErrNotExist
}

// take keeps what f's authenticated file o gives, which authenticated under
// the ring's key via: its entry, from the authenticated header only (F-081),
// and its history keys, which join the ring as candidates. Of a file whose
// key this device's state records as superseded it keeps only the SHA-256
// and the key id, from the moment it authenticates: such a file is recorded
// nowhere (Rule A), gives no candidate (design 7.2) and supersedes nothing
// (F-213), so no step reads its readings, and a keys/ flooded with an old
// key's files costs the pass time, not memory (the slice 4 plan's 2.3, 5.5
// and R5; finding superseded-key-files-held-whole-in-pass of the review of
// slice 4's part A). It wipes o.
func (p *keyPass) take(f *passFile, o *format.OpenedKeyFile, via *ringKey) {
	defer o.Wipe()
	h := o.Header
	a := &authFile{via: via, entry: state.KeyFileEntry{SHA256: f.sha, KeyID: h.KeyID}}
	f.st.auth, f.fresh = a, true
	if p.sup0[h.KeyID] {
		return
	}
	a.entry.FileGen, a.entry.KeyGen, a.entry.MinWriter = h.FileGen, h.KeyGen, h.MinWriter
	for i := range o.History {
		he := &o.History[i]
		a.entry.History = append(a.entry.History, he.KeyID)
		a.history = append(a.history, histRef{id: he.KeyID, k: p.ring.add(he.KeyID, &he.Key)})
	}
	for _, c := range o.Cutoffs {
		a.entry.Cutoffs = append(a.entry.Cutoffs, cutoffReading(c))
	}
}

// dropReadings keeps of each key file that the pass authenticated, and that
// is neither recorded nor one pl records, only its SHA-256 and key id, as
// soon as plan has decided (the slice 4 plan's 2.3, 5.5 and R5; finding
// superseded-key-files-held-whole-in-pass of the review of slice 4's part
// A): after plan, no step reads such a file's history or cutoff readings,
// since the ring's candidates come from recorded key files only (trim) and
// only the files pl records give an entry (record). settle then says why
// each is recorded nowhere.
func (p *keyPass) dropReadings(pl *recordPlan) {
	recording := map[*passFile]bool{}
	for _, f := range pl.order {
		recording[f] = true
	}
	for _, f := range p.files {
		a := f.st.auth
		if a == nil || a.left != leftNone || p.recorded[f.sha] || recording[f] {
			continue
		}
		f.st.auth = &authFile{entry: state.KeyFileEntry{SHA256: f.sha, KeyID: f.keyID}, via: a.via}
	}
}

// cutoffReading is the reading of one cutoff block that anchors records,
// with its body hash (design 6.2; F-066, F-068).
func cutoffReading(c format.Cutoff) state.Cutoff {
	sum, _ := c.BodyHash()
	r := state.Cutoff{BodyHash: sum, SealingKeyID: c.SealingKeyID, Retired: slices.Clone(c.Retired)}
	for _, run := range c.Runs {
		r.Runs = append(r.Runs, state.Run{Tag: run.DeviceTag, Count: run.Count, NewestSeq: run.NewestSeq, NewestHash: run.NewestHash})
	}
	return r
}

// edge is one listing that may supersede (F-167, F-213; design 7.2): the
// authenticated key file f, of key from, lists to in its history block with
// a key under which a key file of to authenticated on this device, or with a
// key equal to the one the device holds for to from such a file: the ring's
// key for that entry is proven.
type edge struct {
	from, to [16]byte
	f        *passFile
}

// edges returns the edges of the files of the pass that authenticated. A
// listing of a key that the person's unlocker gave in this call counts only
// with the key the unlocker gave (a root), both to supersede and in the
// reach of the rounds (the binding of a key id to its key, the owner's
// decision on question Q24 of the slice 4 plan, applied to the unlocker's
// own key ids, as the forgery check of its design found it needed): a
// holder of an old key cannot then, with a key file under a key of its own
// that bears the id of the key the person typed, supersede that key, nor
// make the old key's own files reach it so that the rounds stop its key
// replacement (finding replaced-key-holder-supersedes-unmet-replacement,
// its side at Open and Unlock).
func (p *keyPass) edges() []edge {
	var out []edge
	for _, f := range p.files {
		a := f.st.auth
		if a == nil {
			continue
		}
		p.counts.scans += len(a.history)
		for _, h := range a.history {
			if p.given[h.id] && !h.k.root {
				continue
			}
			if h.k.proven && !h.k.dropped {
				out = append(out, edge{f.keyID, h.id, f})
			}
		}
	}
	return out
}

// rounds returns the superseded keys (F-167, F-213; design 7.2), in rounds
// over edges from the keys the device trusts (the slice 4 plan's S4-8,
// decision Q18), and the edges that counted. Supersession starts from the
// keys this device's state records as superseded, which it never drops, and
// in each round every edge whose source key is not superseded at the start
// of the round supersedes its target, except an edge into a trusted key T
// from a key that T's own files reach through edges, which never counts.
// The rounds stop when one adds nothing. So key files that list each other,
// in a pair or a ring, cannot supersede the key the device trusts, and the
// other keys among them are superseded by it, while a real key replacement,
// whose new key no file of the old key can list with its real key, still
// supersedes the old key.
//
// The reach leaves out the edges from keys this device's state records as
// superseded (the notes beside F-213 and design 7.2 count only the listings
// of key files that are not superseded): a key file of such a key keeps no
// history from the moment it authenticates (take), while one recorded
// before its key became superseded keeps its history for the rest of the
// session, so with those edges the reach, and what the rounds supersede,
// depended on what the session held (finding
// slim-superseded-files-change-s48-reach of the second fix round of the
// review of slice 4's part A). The edges from keys that the rounds of this
// pass supersede stay in the reach for this pass [judgement].
func (p *keyPass) rounds(edges []edge) (map[[16]byte]bool, []edge) {
	next := map[[16]byte][][16]byte{}
	for _, e := range edges {
		if !p.sup0[e.from] {
			next[e.from] = append(next[e.from], e.to)
		}
	}
	reach := map[[16]byte]map[[16]byte]bool{}
	for t := range p.trusted {
		seen := map[[16]byte]bool{}
		queue := slices.Clone(next[t])
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if !seen[id] {
				seen[id] = true
				queue = append(queue, next[id]...)
			}
		}
		reach[t] = seen
	}
	sup := maps.Clone(p.sup0)
	var counted []edge
	for {
		var add []edge
		for _, e := range edges {
			if sup[e.from] || sup[e.to] || (p.trusted[e.to] && reach[e.to][e.from]) {
				continue
			}
			add = append(add, e)
		}
		if len(add) == 0 {
			return sup, counted
		}
		for _, e := range add {
			sup[e.to] = true
		}
		counted = append(counted, add...)
	}
}

// trim brings the ring to what the pass decided (the slice 4 plan's 4.2
// and Rule E): for each key id, the proven keys, and at most maxCandidates
// candidates among the history keys of the recorded key files of the
// current keys (design 7.2), ranked by rankKeys; a file that Rule C left
// unrecorded gives no candidate. It runs after every candidate was tried
// on the key files of its id, so one that opens is proven and kept whatever
// the cap says, and eight wrong candidates recorded first cannot push out
// the true one. The candidates past the cap are counted, and they and the
// history keys of other files are wiped and leave the ring for the rest of
// the session. That a candidate is first tried on a segment of its id
// waiting for its key comes with the segments, later in slice 4.
//
// For each key id whose key files that this device's state records, or
// that this pass records, authenticated in the session, of a key that is
// not superseded, the ring keeps only the keys those files authenticated
// under, its bound keys, and wipes every other key it holds for that id,
// a root of an earlier call or a proven key included (B3 of the binding of
// a key id to its key, the owner's decision on question Q24 of the slice 4
// plan): so a segment of that id opens only under its bound key
// (openSegment), and KeyForKeychain gives that key (Vault.boundKeyOf).
func (p *keyPass) trim(pl *recordPlan) {
	valid, pw := p.candidates(func(f *passFile) bool { return !pl.over[f] && !pl.sup[f.keyID] })
	bound := map[[16]byte]map[*ringKey]bool{}
	bind := func(id [16]byte, k *ringKey) {
		if k == nil {
			return
		}
		if bound[id] == nil {
			bound[id] = map[*ringKey]bool{}
		}
		bound[id][k] = true
	}
	for _, f := range p.files {
		if a := f.st.auth; a != nil && p.recorded[f.sha] && !pl.sup[f.keyID] {
			bind(f.keyID, a.via)
		}
	}
	for _, f := range pl.order {
		bind(f.keyID, f.st.auth.via)
	}
	for id, keys := range p.ring.keys {
		var kept []*ringKey
		for _, k := range keys {
			if b := bound[id]; (b != nil && !b[k]) || (!k.proven && !valid[k]) {
				p.ring.discard(k)
				continue
			}
			kept = append(kept, k)
		}
		slices.SortStableFunc(kept, func(a, b *ringKey) int { return rankKeys(a, b, pw) })
		out := kept[:0]
		cands := 0
		for _, k := range kept {
			if !k.proven {
				if cands == maxCandidates {
					p.ring.discard(k)
					p.ring.dropped++
					continue
				}
				cands++
			}
			out = append(out, k)
		}
		if len(out) == 0 {
			delete(p.ring.keys, id)
			continue
		}
		p.ring.keys[id] = out
	}
}

// record records in anchors an entry for each file that pl records, in its
// order (F-081; design 6.2; the slice 4 plan's 5.4), the superseded keys
// (F-213), the retired keys (F-214) and the marks (design 7.1); trims the
// entries of superseded keys to Rule D's budget; and gathers the bytes of
// each file of keys/ that anchors records and keyfiles lacks, which also
// repairs an entry whose copy is missing while its file is present (the
// plan's 3.5).
func (p *keyPass) record(res *passResult, pl *recordPlan) error {
	a := cloneAnchors(p.anchors)
	if a.VaultID == ([16]byte{}) {
		a.VaultID = p.ks.vaultID
	}
	for _, f := range pl.order {
		e := f.st.auth.entry
		e.FirstAuthenticated = p.now.UnixNano()
		a.Entries = append(a.Entries, e)
		res.anchorsChanged = true
	}

	var added [][16]byte
	for id := range res.superseded {
		if !p.sup0[id] {
			added = append(added, id)
		}
	}
	slices.SortFunc(added, func(x, y [16]byte) int { return bytes.Compare(x[:], y[:]) })
	if len(added) > 0 {
		a.Superseded = append(a.Superseded, added...)
		res.anchorsChanged = true
	}

	// The current keys are the keys of the recorded files that are not
	// superseded (F-213); a device records retirements only from their
	// files, and never retires a current key (F-214; design 7.2).
	res.current = map[[16]byte]bool{}
	for _, e := range a.Entries {
		if !res.superseded[e.KeyID] {
			res.current[e.KeyID] = true
		}
	}
	retired := setOf(a.Retired)
	for i := range a.Entries {
		e := &a.Entries[i]
		if !res.current[e.KeyID] {
			continue
		}
		for _, id := range idsOf(e) {
			if !res.current[id] && !retired[id] {
				retired[id] = true
				a.Retired = append(a.Retired, id)
				res.anchorsChanged = true
			}
		}
	}

	if p.trimSuperseded(a, res.superseded) {
		res.anchorsChanged = true
	}
	recorded := map[[sha256.Size]byte]bool{}
	for _, e := range a.Entries {
		recorded[e.SHA256] = true
	}
	if err := p.gatherCopies(res, recorded); err != nil {
		return err
	}

	present := p.presentSHAs()
	var fileGen uint64
	var keyGen uint32
	for _, e := range a.Entries {
		if res.superseded[e.KeyID] || (e.AcceptedGone && !present[e.SHA256]) {
			continue
		}
		fileGen, keyGen = max(fileGen, e.FileGen), max(keyGen, e.KeyGen)
	}
	if fileGen != a.MarkFileGen || keyGen != a.MarkKeyGen {
		a.MarkFileGen, a.MarkKeyGen = fileGen, keyGen
		res.anchorsChanged = true
	}
	res.anchors = a
	return nil
}

// idsOf returns the key ids an entry lists: those of its history block and
// those its cutoff blocks retire, each once (F-064, F-068). F-168 keeps
// every retired id in the history block, so for a correct file the second
// list adds nothing.
func idsOf(e *state.KeyFileEntry) [][16]byte {
	ids := slices.Clone(e.History)
	for _, c := range e.Cutoffs {
		for _, id := range c.Retired {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// gatherCopies gathers in res.newCopies the bytes of each parsed file of
// keys/ that anchors records, by SHA-256, and keyfiles holds no copy of,
// read again, since a pass keeps no file's bytes, but for the key file the
// person's unlocker opened, whose bytes the pass holds (pinned), and counts
// the entries whose copy is missing while their file is not in keys/ (the
// slice 4 plan's 3.5). It gathers nothing while no durable file may be
// saved (S4-7). It stops before each read once the pass is to stop.
func (p *keyPass) gatherCopies(res *passResult, recorded map[[sha256.Size]byte]bool) error {
	queued := map[[sha256.Size]byte]bool{}
	for _, f := range p.files {
		if _, ok := p.ks.copies[f.sha]; p.noCopies || f.row < 0 || !recorded[f.sha] || ok || queued[f.sha] {
			continue
		}
		b := p.pinned[f.sha]
		if b == nil {
			if err := p.stopped(); err != nil {
				return err
			}
			var err error
			if _, b, err = loadKeyFile(p.ctx, p.s, &p.ks.rows[f.row], p.floor); err != nil {
				if ctxErr := p.ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				continue
			}
		}
		queued[f.sha] = true
		res.newCopies = append(res.newCopies, b)
	}
	present := p.presentSHAs()
	for sum := range recorded {
		if _, ok := p.ks.copies[sum]; !ok && !queued[sum] && !present[sum] {
			res.facts.copiesMissing++
		}
	}
	return nil
}

// presentSHAs returns the SHA-256 of each parsed key file of keys/.
func (p *keyPass) presentSHAs() map[[sha256.Size]byte]bool {
	m := map[[sha256.Size]byte]bool{}
	for i := range p.ks.rows {
		if r := &p.ks.rows[i]; r.class == keyParsed {
			m[r.sha] = true
		}
	}
	return m
}

// decide computes, over the recorded key files of the current keys,
// present or remembered: the current key generation, the smallest key
// generation among them, so that an extra key file of the current key that
// claims a huge key generation cannot hide a real newer key (F-221; design
// 7.1, M2-D23); the key-file half of the effective minWriter, the highest
// minWriter among them (F-189; design 4.10, 7.1), which a superseded key's
// files never raise (F-167); and the winner of a key fork, the file of the
// highest fileGen, ties broken by the larger SHA-256 of its bytes, which
// format.KeyForkWinner compares for two opened files (F-085), so that every
// device that holds both files derives the same key to seal with.
func (p *keyPass) decide(res *passResult) {
	var win *state.KeyFileEntry
	for i := range res.anchors.Entries {
		e := &res.anchors.Entries[i]
		if !res.current[e.KeyID] {
			continue
		}
		if win == nil || e.KeyGen < res.curKeyGen {
			res.curKeyGen = e.KeyGen
		}
		res.facts.minWriter = max(res.facts.minWriter, e.MinWriter)
		if win == nil || e.FileGen > win.FileGen || (e.FileGen == win.FileGen && bytes.Compare(e.SHA256[:], win.SHA256[:]) > 0) {
			win = e
		}
	}
	if win != nil {
		res.winner, res.winnerSHA, res.hasWinner = win.KeyID, win.SHA256, true
	}
}

// keyFileTimers returns t with a first-seen time for each key file of rows
// listed but not delivered or not ready (F-018, F-188; design 5.4 and 6.2's
// timers, "key files included"): the time t holds, or now for a file first
// seen now or whose time is in the future after the clock went back (design
// 6.4). Key files no longer listed so lose theirs, and the times of other
// files are kept. A key file at the name of a key file that rec records,
// its fileGen and object id, always has a time, one of S4-10's protected
// clocks, since it decides an older vault (F-223; the slice 4 plan's 5.7),
// and keyKeeper.exempt keeps its row whatever S4-11's cap. Any other is an
// unknown name, which has a time only within S4-10's share sh of unknown
// names beside used, what the files and folders of log/ and packs/ take of
// it (timers.go): those t holds first, the oldest first, then those first
// seen now, in the order of rows, each while it fits, so the newest are
// dropped first; one past the share keeps none, and the key-file pass
// counts it in Status.Overflow.Timers (keyPass.run), until a later pass
// finds room. It returns what the unknown names given a time take of the
// share, and reports whether the key files' times changed. It looks each
// row up by its name in keys/, and builds an entry's name, "keys/" and the
// row's, once, for the rows given a time alone, so that a pass over S4-11's
// rows of keys/, files that cannot be read now with names of up to 765
// bytes, the most APFS and NTFS allow in one name, allocates no name for a
// row past the share (the main Claude session's decision G3 of 2026-12-15,
// finding keys-junk-save-over-12mib-reachable-on-macos: each pass built
// every such row's name twice before, 9.03 MiB at names of 770 bytes).
func keyFileTimers(rows []keyRow, t *state.Timers, now time.Time, rec *recordedKeys, sh timerShares, used shareUse) (*state.Timers, shareUse, bool) {
	// loaded holds the times t holds of files of keys/, by their names in
	// keys/, which are part of the entries' names.
	loaded := map[string]int64{}
	out := *t
	out.NotDelivered = nil
	for _, nd := range t.NotDelivered {
		if rest, ok := strings.CutPrefix(nd.Name, "keys/"); ok {
			loaded[rest] = nd.FirstSeen
		} else {
			out.NotDelivered = append(out.NotDelivered, nd)
		}
	}
	at := now.UnixNano()
	type candidate struct {
		name  string // in keys/
		first int64
	}
	kept := map[string]int64{}
	var unknown []candidate
	for i := range rows {
		r := &rows[i]
		if !r.arriving() {
			continue
		}
		first, ok := loaded[r.name]
		if !ok || first > at {
			first = at
		}
		if g, ok := rec.genOf(r.nameID); r.fits && ok && g == r.nameGen {
			kept[r.name] = first
			continue
		}
		unknown = append(unknown, candidate{r.name, first})
	}
	slices.SortStableFunc(unknown, func(a, b candidate) int { return cmp.Compare(a.first, b.first) })
	var use shareUse
	for _, c := range unknown {
		// The nameCost of the entry's name, "keys/" and c.name.
		cost := nameCost(c.name) + len("keys/")
		if sh.fitsCost(cost, used, use) {
			use.addCost(cost)
			kept[c.name] = c.first
		}
	}
	changed := false
	for i := range rows {
		r := &rows[i]
		first, ok := kept[r.name]
		if !r.arriving() || !ok {
			continue
		}
		if old, had := loaded[r.name]; !had || old != first {
			changed = true
		}
		delete(loaded, r.name)
		out.NotDelivered = append(out.NotDelivered, state.NotDeliveredFile{Name: "keys/" + r.name, FirstSeen: first})
	}
	return &out, use, changed || len(loaded) > 0
}

// olderVault decides whether an older vault is being served (F-223; design
// 7.1): while the highest fileGen or key generation among the recorded key
// files of keys/ whose key is not superseded is below the recorded mark,
// or none such is there while an entry sets the marks. A file of keys/
// counts by its recorded numbers, so a recorded file the session cannot
// authenticate now, as a fork's other key's, still counts as present. A
// recorded key file of such a key that is listed at its name but not
// delivered, or not ready, counts as present, with its entry's numbers,
// until Limits.Grace has passed since the device first saw it so, and as
// missing after that (M2-D64, M2R-33) [judgement: only a file whose name
// claims a recorded entry's object id counts so, since an unrecorded name's
// numbers are unverified; this is what keeps junk at the newest key file's
// name from hiding a rollback beyond the grace]. It also says whether the
// newest recorded key file of a current key counts as missing, so that
// accepting the folder would write it back (design 5.8, 7.7 step 2; M2R-6).
func (p *keyPass) olderVault(res *passResult) {
	a := res.anchors
	type gens struct {
		fileGen uint64
		keyGen  uint32
	}
	bySHA := map[[sha256.Size]byte]*state.KeyFileEntry{}
	byID := map[wire.ObjectID]*state.KeyFileEntry{}
	for i := range a.Entries {
		bySHA[a.Entries[i].SHA256] = &a.Entries[i]
		byID[a.Entries[i].ObjectID()] = &a.Entries[i]
	}
	var folder []gens
	presentSHA := map[[sha256.Size]byte]bool{}
	for i := range p.ks.rows {
		r := &p.ks.rows[i]
		var e *state.KeyFileEntry
		switch {
		case r.class == keyParsed:
			e = bySHA[r.sha]
		case r.arriving() && r.fits:
			e = byID[r.nameID]
			if e != nil && (e.AcceptedGone || p.now.Sub(time.Unix(0, p.firstSeen["keys/"+r.name])) >= p.grace) {
				e = nil
			}
		}
		if e == nil || res.superseded[e.KeyID] {
			continue
		}
		presentSHA[e.SHA256] = true
		folder = append(folder, gens{e.FileGen, e.KeyGen})
	}
	marked := false
	newest := map[[16]byte]*state.KeyFileEntry{}
	for i := range a.Entries {
		e := &a.Entries[i]
		if res.superseded[e.KeyID] {
			continue
		}
		if !e.AcceptedGone || presentSHA[e.SHA256] {
			marked = true
		}
		if n := newest[e.KeyID]; n == nil || e.FileGen > n.FileGen ||
			(e.FileGen == n.FileGen && bytes.Compare(e.SHA256[:], n.SHA256[:]) > 0) {
			newest[e.KeyID] = e
		}
	}
	if !marked {
		return
	}
	var top gens
	for _, g := range folder {
		top.fileGen, top.keyGen = max(top.fileGen, g.fileGen), max(top.keyGen, g.keyGen)
	}
	if len(folder) > 0 && top.fileGen >= a.MarkFileGen && top.keyGen >= a.MarkKeyGen {
		return
	}
	older := &OlderVaultFact{MarkFileGen: a.MarkFileGen, MarkKeyGen: a.MarkKeyGen, FolderFileGen: top.fileGen, FolderKeyGen: top.keyGen}
	for _, e := range newest {
		if !presentSHA[e.SHA256] {
			older.WriteBack = true
		}
	}
	res.facts.older = older
}

// otherVault sets the other-vault fact (M2R-26; F-222; design 5.6's note
// beside "The vault id"; the slice 4 plan's 3.2 step 8): no key file of
// keys/ carries the vault id this device records (F-171), by its unverified
// header, and at least one carries another. The device ignores key files of
// another vault id for unlocking and for F-081, F-082, F-085 and F-189
// (F-171), so it never authenticates them, and the fact is judged from the
// headers of the files of the last reading of keys/ that parse (keyParsed),
// its rows and those past the cap of S4-11 (keyOverflow): a file not
// delivered, not ready, of another build or refused carries no vault id
// that was read, so it counts for neither side [judgement: fail closed, as
// keys/ holding another vault's key file beside only such files of the
// vault is no state an honest sync leaves]. The view is report-only while
// the fact holds (Vault.viewReportOnly); PlanAcceptFolder refuses such a
// folder (ErrOtherVault; the plan's sub-step 11).
func (p *keyPass) otherVault(res *passResult) {
	ours, foreign := p.ks.over.ours, p.ks.over.foreign
	for i := range p.ks.rows {
		if r := &p.ks.rows[i]; r.class == keyParsed {
			ours = ours || r.hdr.VaultID == p.ks.vaultID
			foreign = foreign || r.hdr.VaultID != p.ks.vaultID
		}
	}
	res.facts.otherVault = foreign && !ours
}

// locked lists what Locks the vault (design 7.1), each object once (F-021)
// and none set aside (F-225): each key file of keys/ of another build
// (F-027, F-030), whatever its vault, since its vault id cannot be read
// (F-165); and each parsed key file of the vault by its unverified header
// (F-171) that the device did not authenticate and does not record, whose
// unverified fileGen is above the recorded mark (F-082) or whose
// unverified key generation is above the current key generation (F-224,
// without the hold), with the weaker-settings reason when F-076 refused its
// password slot (F-191). A session exists only once the device
// authenticated a key file of the vault, as F-165 asks. The key files past
// the cap of the plan's S4-11, which keep no row, Lock it through what the
// reading kept of them (keyOverflow): at most one fact for another build,
// and two for each reason of a new key.
func (p *keyPass) locked(res *passResult) {
	skip := map[[sha256.Size]byte]bool{}
	for _, s := range res.anchors.SetAside {
		skip[s.SHA256] = true
	}
	recorded := map[[sha256.Size]byte]bool{}
	for _, e := range res.anchors.Entries {
		recorded[e.SHA256] = true
	}
	for i := range p.ks.rows {
		r := &p.ks.rows[i]
		if skip[r.sha] {
			continue
		}
		var reason StopReason
		switch {
		case r.class == keyOtherBuild:
			reason = StopLockedOtherBuild
		case r.class == keyParsed && r.hdr.VaultID == p.ks.vaultID && !recorded[r.sha] && !p.ks.authenticated(r.sha) &&
			(r.hdr.FileGen > res.anchors.MarkFileGen || r.hdr.KeyGen > res.curKeyGen):
			reason = StopLockedNewKey
			if r.pwRefused {
				reason = StopLockedWeakerSettings
			}
		default:
			continue
		}
		skip[r.sha] = true
		res.facts.locked = append(res.facts.locked, LockedFact{Reason: reason, KeyFile: r.id()})
	}
	// The files of keys/ past the cap of the plan's S4-11 keep no row, and
	// still Lock the vault, by the files of each kind the reading kept of
	// them (keyOverflow; caps.go).
	o := &p.ks.over
	fold := func(f *foldedKey, reason StopReason) {
		if f == nil || skip[f.sha] || recorded[f.sha] || p.ks.authenticated(f.sha) {
			return
		}
		skip[f.sha] = true
		res.facts.locked = append(res.facts.locked, LockedFact{Reason: reason, KeyFile: f.id()})
	}
	fold(o.other, StopLockedOtherBuild)
	for i, reason := range []StopReason{StopLockedNewKey, StopLockedWeakerSettings} {
		c := &o.newKey[i]
		if c.byFileGen != nil && c.byFileGen.fileGen > res.anchors.MarkFileGen {
			fold(c.byFileGen, reason)
		}
		if c.byKeyGen != nil && c.byKeyGen.keyGen > res.curKeyGen {
			fold(c.byKeyGen, reason)
		}
	}
}

// setOf returns the ids as a set.
func setOf(ids [][16]byte) map[[16]byte]bool {
	m := make(map[[16]byte]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// cloneAnchors returns a copy of a whose lists can be appended to without
// changing a's.
func cloneAnchors(a *state.Anchors) *state.Anchors {
	c := *a
	c.Entries = slices.Clone(a.Entries)
	c.Superseded = slices.Clone(a.Superseded)
	c.Retired = slices.Clone(a.Retired)
	c.SetAside = slices.Clone(a.SetAside)
	return &c
}
