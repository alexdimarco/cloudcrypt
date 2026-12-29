// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Associated-data labels of F-048.
const (
	kfADPassword = "cc0/ad/password"
	kfADRecovery = "cc0/ad/recovery"
	kfADHistory  = "cc0/ad/history"
	kfADCutoff   = "cc0/ad/cutoff"
	kfADKeycheck = "cc0/ad/keycheck"
)

// Unlock caps of F-077.
const (
	kfMaxTriedFiles = 8
	kfMaxArgonSets  = 4
)

// passwordKey is seal.PasswordKey. Tests replace it to prove that a refused
// password slot costs no Argon2id work (F-076).
var passwordKey = seal.PasswordKey

// OpenedKeyFile is a key file whose keycheck block has authenticated (F-073)
// and whose history and cutoff blocks have opened and passed every rule of
// section 4 (F-080).
type OpenedKeyFile struct {
	// Header is the authenticated header. Within the limits of F-167 and
	// F-171, a device may record its fileGen and key generation (F-081).
	Header KeyFileHeader
	// VaultKey is the vault key named by Header.KeyID (F-063).
	VaultKey seal.Key
	// History holds the older keys, ascending (F-064, F-065).
	History []HistoryEntry
	// Cutoffs holds the cutoff blocks in stored order (F-066, F-169).
	Cutoffs []Cutoff

	file *KeyFile
}

// Wipe overwrites the vault key and the history keys. It is best effort
// (design 5.3).
func (o *OpenedKeyFile) Wipe() {
	o.VaultKey.Wipe()
	for i := range o.History {
		o.History[i].Key.Wipe()
	}
}

// UnlockPassword opens the password slot with password and authenticates the
// file (F-043, F-060, F-073, F-080). The password is NFC-normalised first
// (F-044). A slot refused by F-076 returns PasswordRefused's error before
// any Argon2id work. A wrong password, or any slot or keycheck failure,
// returns the one ErrUnlock refusal (F-078, F-009).
func (kf *KeyFile) UnlockPassword(password []byte) (*OpenedKeyFile, error) {
	if !kf.parsed() {
		return nil, kfUnlockErr()
	}
	if kf.passwordErr != nil {
		return nil, kf.passwordErr
	}
	h := &kf.Unverified
	key, err := passwordKey([]byte(names.NFC(string(password))), kf.passwordSlot[:seal.SaltSize], h.Argon, kf.floor)
	if err != nil {
		return nil, fmt.Errorf("key file password slot: %w", err)
	}
	defer key.Wipe()
	return kf.openSlot(&key, kf.passwordSlot, kfHeaderAD(kfADPassword, kf.raw[:kf.headerEnd]))
}

// UnlockRecovery opens the recovery slot with a typed recovery key and
// authenticates the file (F-061, F-073, F-079, F-080, F-147). A key whose
// fingerprint does not match the file's vault id is refused with
// ErrRecoveryKeyOtherVault before any key work (F-146). A wrong recovery key
// returns the same ErrUnlock refusal as a wrong password (F-078).
func (kf *KeyFile) UnlockRecovery(rk *RecoveryKey) (*OpenedKeyFile, error) {
	if !kf.parsed() {
		return nil, kfUnlockErr()
	}
	if !rk.BelongsTo(kf.Unverified.VaultID) {
		return nil, ErrRecoveryKeyOtherVault
	}
	key, err := seal.RecoveryWrappingKey(&rk.Key, kf.recoverySlot[:seal.SaltSize])
	if err != nil {
		return nil, fmt.Errorf("key file recovery slot: %w", err)
	}
	defer key.Wipe()
	h := &kf.Unverified
	return kf.openSlot(&key, kf.recoverySlot, kfRecoveryAD(h.VaultID, h.KeyID))
}

// TestOnlySlotKeys returns the wrapping keys of kf's two slots, as
// UnlockPassword and UnlockRecovery derive them: the password slot's from
// password, NFC-normalised first (F-043, F-044), zero when password is
// nil, and the recovery slot's from rk (F-061), zero when rk is nil. It
// opens and checks nothing. The test that searches a device's state for
// every key a scenario derives needs them, and the slots' salts are not
// exported (TestStateHoldsNoSecret in internal/engine; the main Claude
// session's decision J62 of 2026-12-19).
//
// It is for tests only (design M2 2.2), as TestOnlyEncodeKeyFileWithMinWriter
// is. It stays in a non-test file so other packages' tests can use it; the
// internal/archtest rule fails any non-test file that refers to it.
func TestOnlySlotKeys(kf *KeyFile, password []byte, rk *RecoveryKey) (pw, rec seal.Key, err error) {
	if !kf.parsed() {
		return seal.Key{}, seal.Key{}, kfUnlockErr()
	}
	if password != nil {
		if pw, err = passwordKey([]byte(names.NFC(string(password))), kf.passwordSlot[:seal.SaltSize], kf.Unverified.Argon, kf.floor); err != nil {
			return seal.Key{}, seal.Key{}, fmt.Errorf("key file password slot: %w", err)
		}
	}
	if rk != nil {
		if rec, err = seal.RecoveryWrappingKey(&rk.Key, kf.recoverySlot[:seal.SaltSize]); err != nil {
			pw.Wipe()
			return seal.Key{}, seal.Key{}, fmt.Errorf("key file recovery slot: %w", err)
		}
	}
	return pw, rec, nil
}

// UnlockWithVaultKey authenticates the file with a vault key the device
// already holds under the header's key id, skipping both slots (F-079).
func (kf *KeyFile) UnlockWithVaultKey(vaultKey *seal.Key) (*OpenedKeyFile, error) {
	if !kf.parsed() || vaultKey == nil {
		return nil, kfUnlockErr()
	}
	return kf.open(vaultKey)
}

// parsed reports whether kf came from ParseKeyFile, rather than being a nil
// or zero KeyFile a caller built.
func (kf *KeyFile) parsed() bool { return kf != nil && kf.raw != nil }

// openSlot opens a slot under its wrapping key and associated data, then
// authenticates the file with the vault key inside.
func (kf *KeyFile) openSlot(key *seal.Key, slot, ad []byte) (*OpenedKeyFile, error) {
	pt, err := seal.Open(key, slot[seal.SaltSize:], ad)
	if err != nil || len(pt) != seal.KeySize {
		return nil, kfUnlockErr()
	}
	var vk seal.Key
	copy(vk[:], pt)
	clear(pt)
	defer vk.Wipe()
	return kf.open(&vk)
}

// open authenticates the file with vaultKey (F-073), then opens and checks
// the history and cutoff blocks (F-080).
func (kf *KeyFile) open(vaultKey *seal.Key) (*OpenedKeyFile, error) {
	if !kf.authenticate(vaultKey) {
		return nil, kfUnlockErr()
	}
	o := &OpenedKeyFile{Header: kf.Unverified, VaultKey: *vaultKey, file: kf}
	var err error
	if o.History, err = kf.openHistory(vaultKey); err != nil {
		o.Wipe()
		return nil, err
	}
	for _, body := range kf.cutoffBodies {
		c, err := o.openCutoff(body)
		if err != nil {
			o.Wipe()
			return nil, err
		}
		o.Cutoffs = append(o.Cutoffs, c)
	}
	return o, nil
}

// authenticate reports whether the keycheck block opens under a key derived
// from vaultKey and holds the header's vault id and key id (F-072, F-073).
func (kf *KeyFile) authenticate(vaultKey *seal.Key) bool {
	key, err := seal.FileKey(vaultKey, kf.Unverified.FileSalt[:], seal.PurposeKeycheck)
	if err != nil {
		return false
	}
	defer key.Wipe()
	pt, err := seal.Open(&key, kf.keycheck, kfHeaderAD(kfADKeycheck, kf.raw[:kf.keycheckAt]))
	if err != nil {
		return false
	}
	return decodeKeycheckPlain(pt, kf.Unverified.VaultID, kf.Unverified.KeyID) == nil
}

// openHistory opens the history block and checks its plaintext (F-064,
// F-065). Any failure, after the keycheck authenticated, refuses the file as
// malformed (F-080).
func (kf *KeyFile) openHistory(vaultKey *seal.Key) ([]HistoryEntry, error) {
	key, err := seal.FileKey(vaultKey, kf.Unverified.FileSalt[:], seal.PurposeHistory)
	if err != nil {
		return nil, fmt.Errorf("key file history block: %w", err)
	}
	defer key.Wipe()
	pt, err := seal.Open(&key, kf.history, kfHeaderAD(kfADHistory, kf.raw[:kf.headerEnd]))
	if err != nil {
		return nil, kfErr(wire.Malformed, -1, fmt.Errorf("%w: %w", errKFHistory, err))
	}
	defer clear(pt)
	return decodeHistoryPlain(pt, kf.Unverified.KeyID)
}

// openCutoff opens one cutoff block under the key its sealing key id names
// and checks it against this file (F-066 to F-068, F-168, F-080).
func (o *OpenedKeyFile) openCutoff(body []byte) (Cutoff, error) {
	var c Cutoff
	copy(c.SealingKeyID[:], body)
	vk, ok := o.keyByID(c.SealingKeyID)
	if !ok {
		return Cutoff{}, kfErr(wire.Malformed, -1, fmt.Errorf("%w: unknown sealing key id", errKFCutoff))
	}
	var err error
	if c.Retired, c.Runs, err = openCutoffBody(vk, o.Header.VaultID, body); err != nil {
		return Cutoff{}, err
	}
	if err := checkCutoff(&c, o.Header.KeyID, o.Header.KeyGen, o.History); err != nil {
		return Cutoff{}, err
	}
	c.body = body
	return c, nil
}

// openCutoffBody opens a cutoff body, at least kfCutoffHead bytes, under
// the cutoff key derived from vk and the body's salt, with vaultID and the
// body's sealing key id in the associated data (F-048, F-066), and decodes
// its plaintext. A failure is a malformed refusal (F-080).
func openCutoffBody(vk *seal.Key, vaultID [seal.IDSize]byte, body []byte) ([][seal.IDSize]byte, []CutoffRun, error) {
	var id [seal.IDSize]byte
	copy(id[:], body)
	key, err := seal.FileKey(vk, body[seal.IDSize:kfCutoffHead], seal.PurposeCutoff)
	if err != nil {
		return nil, nil, fmt.Errorf("key file cutoff block: %w", err)
	}
	defer key.Wipe()
	pt, err := seal.Open(&key, body[kfCutoffHead:], kfCutoffAD(vaultID, id))
	if err != nil {
		return nil, nil, kfErr(wire.Malformed, -1, fmt.Errorf("%w: %w", errKFCutoff, err))
	}
	defer clear(pt)
	return decodeCutoffPlain(pt)
}

// keyByID returns the vault key with id: the header's or a history entry's.
func (o *OpenedKeyFile) keyByID(id [seal.IDSize]byte) (*seal.Key, bool) {
	if id == o.Header.KeyID {
		return &o.VaultKey, true
	}
	for i := range o.History {
		if o.History[i].KeyID == id {
			return &o.History[i].Key, true
		}
	}
	return nil, false
}

// decodeKeycheckPlain checks a keycheck plaintext: exactly the vault id then
// the key id of the header (F-072, F-073).
func decodeKeycheckPlain(pt []byte, vaultID, keyID [seal.IDSize]byte) error {
	if len(pt) != kfKeycheckPlain || !bytes.Equal(pt[:seal.IDSize], vaultID[:]) || !bytes.Equal(pt[seal.IDSize:], keyID[:]) {
		return kfUnlockErr()
	}
	return nil
}

// decodeHistoryPlain decodes a history plaintext: a u16 count then 52-byte
// entries (F-064), ascending by (key generation, key id), with unique,
// non-zero key ids none of which is the header's (F-065).
func decodeHistoryPlain(pt []byte, headerKeyID [seal.IDSize]byte) ([]HistoryEntry, error) {
	r := wire.NewReader(pt)
	n16, err := r.U16()
	if err != nil {
		return nil, kfPlainErr(errKFHistory, err)
	}
	n, err := r.Count(uint64(n16), kfMaxHistory, kfHistoryEntry)
	if err != nil {
		return nil, kfPlainErr(errKFHistory, err)
	}
	entries := make([]HistoryEntry, n)
	for i := range entries {
		e := &entries[i]
		// The count check above guarantees these reads succeed.
		_ = r.Copy(e.KeyID[:])
		e.KeyGen, _ = r.U32()
		_ = r.Copy(e.Key[:])
	}
	if err := r.End(); err != nil {
		return nil, kfPlainErr(errKFHistory, err)
	}
	if err := checkHistory(entries, headerKeyID); err != nil {
		return nil, err
	}
	return entries, nil
}

// checkHistory applies F-065 to history entries.
func checkHistory(entries []HistoryEntry, headerKeyID [seal.IDSize]byte) error {
	if len(entries) > kfMaxHistory {
		return kfPlainErr(errKFHistory, wire.ErrOverCap)
	}
	seen := make(map[[seal.IDSize]byte]bool, len(entries))
	for i, e := range entries {
		if kfZero(e.KeyID) || e.KeyID == headerKeyID || seen[e.KeyID] {
			return kfPlainErr(errKFHistory, fmt.Errorf("entry %d: zero, repeated or current key id", i))
		}
		seen[e.KeyID] = true
		if i > 0 && kfCompareHistory(entries[i-1], e) >= 0 {
			return kfPlainErr(errKFHistory, fmt.Errorf("entry %d out of order", i))
		}
	}
	return nil
}

// kfCompareHistory orders history entries by (key generation, key id).
func kfCompareHistory(a, b HistoryEntry) int {
	if c := cmp.Compare(a.KeyGen, b.KeyGen); c != 0 {
		return c
	}
	return bytes.Compare(a.KeyID[:], b.KeyID[:])
}

// decodeCutoffPlain decodes a cutoff plaintext (F-066 table) and applies the
// rules of F-068 that need nothing outside it: retired ids non-zero and
// strictly ascending, runs strictly ascending by (device tag, newest
// sequence number), and each run's count at least 1 and at most its newest
// sequence number.
func decodeCutoffPlain(pt []byte) ([][seal.IDSize]byte, []CutoffRun, error) {
	r := wire.NewReader(pt)
	n16, err := r.U16()
	if err != nil {
		return nil, nil, kfPlainErr(errKFCutoff, err)
	}
	if n16 == 0 {
		return nil, nil, kfPlainErr(errKFCutoff, fmt.Errorf("no retired key"))
	}
	n, err := r.Count(uint64(n16), kfMaxRetired, seal.IDSize)
	if err != nil {
		return nil, nil, kfPlainErr(errKFCutoff, err)
	}
	retired := make([][seal.IDSize]byte, n)
	for i := range retired {
		_ = r.Copy(retired[i][:])
	}
	n32, err := r.U32()
	if err != nil {
		return nil, nil, kfPlainErr(errKFCutoff, err)
	}
	m, err := r.Count(uint64(n32), kfMaxRuns, kfRunSize)
	if err != nil {
		return nil, nil, kfPlainErr(errKFCutoff, err)
	}
	runs := make([]CutoffRun, m)
	for i := range runs {
		run := &runs[i]
		_ = r.Copy(run.DeviceTag[:])
		run.Count, _ = r.U32()
		run.NewestSeq, _ = r.U64()
		_ = r.Copy(run.NewestHash[:])
	}
	if err := r.End(); err != nil {
		return nil, nil, kfPlainErr(errKFCutoff, err)
	}
	if err := checkCutoffPlain(retired, runs); err != nil {
		return nil, nil, err
	}
	return retired, runs, nil
}

// checkCutoffPlain applies the self-contained rules of F-068.
func checkCutoffPlain(retired [][seal.IDSize]byte, runs []CutoffRun) error {
	if len(retired) == 0 || len(retired) > kfMaxRetired || len(runs) > kfMaxRuns {
		return kfPlainErr(errKFCutoff, fmt.Errorf("retired or run count out of range"))
	}
	for i, id := range retired {
		if kfZero(id) || (i > 0 && bytes.Compare(retired[i-1][:], id[:]) >= 0) {
			return kfPlainErr(errKFCutoff, fmt.Errorf("retired id %d zero or out of order", i))
		}
	}
	for i, run := range runs {
		if kfZero(run.DeviceTag) {
			return kfPlainErr(errKFCutoff, fmt.Errorf("run %d: all-zero device tag", i))
		}
		if run.Count < 1 || run.NewestSeq < uint64(run.Count) {
			return kfPlainErr(errKFCutoff, fmt.Errorf("run %d: bad count", i))
		}
		if i > 0 && kfCompareRuns(runs[i-1], run) >= 0 {
			return kfPlainErr(errKFCutoff, fmt.Errorf("run %d out of order", i))
		}
	}
	return nil
}

// kfCompareRuns orders runs by (device tag, newest sequence number).
func kfCompareRuns(a, b CutoffRun) int {
	if c := bytes.Compare(a.DeviceTag[:], b.DeviceTag[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.NewestSeq, b.NewestSeq)
}

// checkCutoff applies every rule of F-067, F-068 and F-168 to a cutoff in
// a key file whose header key is keyID of generation keyGen and whose
// history is history.
func checkCutoff(c *Cutoff, keyID [seal.IDSize]byte, keyGen uint32, history []HistoryEntry) error {
	if err := checkCutoffPlain(c.Retired, c.Runs); err != nil {
		return err
	}
	gens := make(map[[seal.IDSize]byte]uint32, len(history))
	for _, e := range history {
		gens[e.KeyID] = e.KeyGen
	}
	sealGen, ok := gens[c.SealingKeyID]
	if c.SealingKeyID == keyID {
		sealGen, ok = keyGen, true
	}
	if !ok {
		return kfPlainErr(errKFCutoff, fmt.Errorf("sealing key id not in this file (F-067)"))
	}
	for _, id := range c.Retired {
		gen, inHistory := gens[id]
		if id == keyID || id == c.SealingKeyID || !inHistory || gen > sealGen {
			return kfPlainErr(errKFCutoff, fmt.Errorf("retired key breaks F-068 or F-168"))
		}
	}
	return nil
}

// UnlockWithPassword tries password on files as F-077 says: in descending
// fileGen order, at most 8 files and 4 distinct sets of Argon2id numbers,
// not counting files whose password slot F-076 refused. It returns the first
// file that opens. When none does, it returns the one ErrUnlock refusal,
// whichever files were tried and however each failed (F-078). The caller
// passes only key files of its vault (F-171).
func UnlockWithPassword(files []*KeyFile, password []byte) (*OpenedKeyFile, error) {
	tried := 0
	sets := make([]seal.ArgonParams, 0, kfMaxArgonSets)
	for _, kf := range kfByFileGen(files) {
		if tried == kfMaxTriedFiles {
			break
		}
		if kf.passwordErr != nil {
			continue
		}
		if p := kf.Unverified.Argon; !slices.Contains(sets, p) {
			if len(sets) == kfMaxArgonSets {
				continue
			}
			sets = append(sets, p)
		}
		tried++
		if o, err := kf.UnlockPassword(password); err == nil {
			return o, nil
		}
	}
	return nil, kfUnlockErr()
}

// UnlockWithRecoveryKey tries rk on the files whose vault id matches its
// fingerprint, in descending fileGen order (F-079, F-146), and returns the
// first that opens. A key whose fingerprint matches none of files is refused
// with ErrRecoveryKeyOtherVault before any key work; a key that opens none of
// them gives the one ErrUnlock refusal (F-078).
func UnlockWithRecoveryKey(files []*KeyFile, rk *RecoveryKey) (*OpenedKeyFile, error) {
	matched := false
	for _, kf := range kfByFileGen(files) {
		if !rk.BelongsTo(kf.Unverified.VaultID) {
			continue
		}
		matched = true
		if o, err := kf.UnlockRecovery(rk); err == nil {
			return o, nil
		}
	}
	if !matched {
		return nil, ErrRecoveryKeyOtherVault
	}
	return nil, kfUnlockErr()
}

// kfByFileGen returns files in the order of F-077: descending fileGen, and
// among equal fileGens ascending object id, whatever order they were given
// in, with each object once however many copies were given (F-021).
func kfByFileGen(files []*KeyFile) []*KeyFile {
	type byID struct {
		kf *KeyFile
		id wire.ObjectID
	}
	var sorted []byID
	for _, kf := range files {
		if kf.parsed() {
			sorted = append(sorted, byID{kf, wire.ObjectIDOf(kf.raw)})
		}
	}
	slices.SortFunc(sorted, func(a, b byID) int {
		if c := cmp.Compare(b.kf.Unverified.FileGen, a.kf.Unverified.FileGen); c != 0 {
			return c
		}
		return bytes.Compare(a.id[:], b.id[:])
	})
	sorted = slices.CompactFunc(sorted, func(a, b byID) bool { return a.id == b.id })
	out := make([]*KeyFile, len(sorted))
	for i, f := range sorted {
		out[i] = f.kf
	}
	return out
}

// Supersedes reports whether the authenticated key file o supersedes g
// (F-167): both are of the same vault, o's history block lists g's header key
// id, and g's keycheck block authenticates under that entry's key.
func (o *OpenedKeyFile) Supersedes(g *KeyFile) bool {
	if o == nil || !g.parsed() || g.Unverified.VaultID != o.Header.VaultID || g.Unverified.KeyID == o.Header.KeyID {
		return false
	}
	for i := range o.History {
		if o.History[i].KeyID == g.Unverified.KeyID {
			return g.authenticate(&o.History[i].Key)
		}
	}
	return false
}

// KeyForkWinner returns the winner of a key fork between two authenticated
// key files (F-085): the one with the higher fileGen, ties broken by the
// larger SHA-256 of the file's bytes, compared bytewise. When one of them is
// nil it returns the other; an OpenedKeyFile not returned by an unlock has
// no bytes and counts as empty.
func KeyForkWinner(a, b *OpenedKeyFile) *OpenedKeyFile {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	if a.Header.FileGen != b.Header.FileGen {
		if a.Header.FileGen > b.Header.FileGen {
			return a
		}
		return b
	}
	ha, hb := sha256.Sum256(a.rawBytes()), sha256.Sum256(b.rawBytes())
	if bytes.Compare(ha[:], hb[:]) >= 0 {
		return a
	}
	return b
}

// rawBytes returns the bytes of the file o was opened from, or nil when o
// was not returned by an unlock.
func (o *OpenedKeyFile) rawBytes() []byte {
	if o.file == nil {
		return nil
	}
	return o.file.raw
}

// kfHeaderAD returns label || SHA-256(covered), the associated data of the
// password slot, the history block and the keycheck block (F-048).
func kfHeaderAD(label string, covered []byte) []byte {
	sum := sha256.Sum256(covered)
	return append([]byte(label), sum[:]...)
}

// kfRecoveryAD returns the recovery slot's associated data (F-048, F-062):
// the label, then SHA-256 of magic || format major || vault id || key id.
func kfRecoveryAD(vaultID, keyID [seal.IDSize]byte) []byte {
	b := make([]byte, 0, len(kfMagic)+2+2*seal.IDSize)
	b = append(b, kfMagic...)
	b = append(b, 0, kfFormatMajor)
	b = append(b, vaultID[:]...)
	b = append(b, keyID[:]...)
	return kfHeaderAD(kfADRecovery, b)
}

// kfCutoffAD returns a cutoff block's associated data (F-048): the label,
// the vault id and the sealing key id.
func kfCutoffAD(vaultID, sealingKeyID [seal.IDSize]byte) []byte {
	b := make([]byte, 0, len(kfADCutoff)+2*seal.IDSize)
	b = append(b, kfADCutoff...)
	b = append(b, vaultID[:]...)
	return append(b, sealingKeyID[:]...)
}

// kfUnlockErr returns the one refusal of a failed unlock (F-009, F-078).
func kfUnlockErr() error { return kfErr(wire.NotAuthentic, -1, ErrUnlock) }

// kfPlainErr returns a malformed refusal of a block's plaintext (F-080).
func kfPlainErr(reason, detail error) error {
	return kfErr(wire.Malformed, -1, fmt.Errorf("%w: %w", reason, detail))
}
