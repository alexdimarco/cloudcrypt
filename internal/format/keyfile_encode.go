// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// ErrKeyFileSpec means a key file to be written would break a rule or cap of
// docs/format-spec.md, so nothing was sealed (F-177). The wrapped text names
// the rule.
var ErrKeyFileSpec = errors.New("format: key file would break the specification")

// KeyFileSpec is what EncodeKeyFile writes. The file salt and every slot and
// block salt and nonce are drawn from the Source, never given here.
type KeyFileSpec struct {
	// VaultID names the vault; not all zero (F-053).
	VaultID [seal.IDSize]byte
	// KeyID names VaultKey; not all zero (F-053).
	KeyID [seal.IDSize]byte
	// KeyGen is VaultKey's key generation.
	KeyGen uint32
	// FileGen is the new file's generation, below 2^63 (F-054, F-166).
	FileGen uint64
	// Argon holds the password slot's Argon2id numbers, at or above the
	// floor (F-075).
	Argon seal.ArgonParams
	// VaultKey is the key both slots wrap (F-063).
	VaultKey *seal.Key
	// Password is the typed password; it is NFC-normalised (F-044).
	Password []byte
	// RecoveryKey, when set, seals a new recovery slot (F-061).
	RecoveryKey *seal.Key
	// RecoveryFrom, when set instead, is an authenticated key file of the
	// same vault and key whose recovery slot is copied byte for byte, so a
	// password change needs no recovery key (F-062).
	RecoveryFrom *OpenedKeyFile
	// History lists the older keys (F-064, F-065). Any order; the encoder
	// sorts a copy.
	History []HistoryEntry
	// Cutoffs lists cutoff blocks: those from opened key files are copied
	// byte for byte (F-069), after their stored body is opened again under
	// the key this file names for its sealing key id and checked against
	// this file (F-170); their exported fields are not read. Those a caller
	// builds are sealed afresh under the key their SealingKeyID names, the
	// header's or a history entry's (F-070, F-071). Byte-equal blocks are
	// written once, in ascending order of body hash (F-169).
	Cutoffs []Cutoff
}

// EncodeKeyFile checks spec against every rule of section 4, then writes the
// key file's bytes (F-051 to F-072), drawing every salt and nonce from src.
// floor is this build's floor, seal.ProductionFloor outside tests. A spec
// that breaks a rule returns an error wrapping ErrKeyFileSpec before any key
// is derived or anything is sealed (F-177).
//
// The order of draws, which the test vectors depend on (F-151): the file
// salt, the password slot's salt and nonce, the recovery slot's salt and
// nonce (when not copied), the history block's nonce, each new cutoff
// block's salt and nonce in the order given, then the keycheck block's
// nonce.
func EncodeKeyFile(src *seal.Source, floor seal.Floor, spec *KeyFileSpec) ([]byte, error) {
	return encodeKeyFile(src, floor, spec, kfMinWriter)
}

// TestOnlyEncodeKeyFileWithMinWriter is EncodeKeyFile with minWriter
// written in the header instead of this build's level, for the tests of the
// effective minWriter's read-only branch (F-189; design M2 4.10): no key
// file this build writes has a minWriter above 1. It checks spec as
// EncodeKeyFile does and draws from src in the same order, so with
// minWriter 1 it writes EncodeKeyFile's bytes. A minWriter of 0, which a
// reader refuses as malformed (F-031), returns an error wrapping
// ErrKeyFileSpec before anything is drawn or sealed (F-177).
//
// It is for tests only (design M2 2.2). It stays in a non-test file so
// other packages' tests can use it; the internal/archtest rule fails any
// non-test file that refers to it.
func TestOnlyEncodeKeyFileWithMinWriter(src *seal.Source, floor seal.Floor, spec *KeyFileSpec, minWriter uint16) ([]byte, error) {
	return encodeKeyFile(src, floor, spec, minWriter)
}

// encodeKeyFile is EncodeKeyFile with minWriter in the header (F-031).
func encodeKeyFile(src *seal.Source, floor seal.Floor, spec *KeyFileSpec, minWriter uint16) ([]byte, error) {
	if minWriter < 1 {
		return nil, kfSpecErr("minWriter is 0 (F-031)")
	}
	if err := kfCheckSpec(floor, spec); err != nil {
		return nil, err
	}
	history := slices.Clone(spec.History)
	slices.SortFunc(history, kfCompareHistory)
	cutoffs := slices.Clone(spec.Cutoffs)
	for i := range cutoffs {
		c := &cutoffs[i]
		if c.body != nil {
			// F-170: the copied body, not the caller's fields, is what
			// the new file will hold, so its reading is what is checked.
			reopened, err := kfReopenCutoff(spec, history, c.body)
			if err != nil {
				return nil, kfSpecErr(fmt.Sprintf("copied cutoff %d does not open under this file's keys (F-170): %v", i, err))
			}
			*c = reopened
		} else {
			c.Retired = slices.Clone(c.Retired)
			slices.SortFunc(c.Retired, func(a, b [seal.IDSize]byte) int { return bytes.Compare(a[:], b[:]) })
			c.Runs = slices.Clone(c.Runs)
			slices.SortFunc(c.Runs, kfCompareRuns)
		}
		if err := checkCutoff(c, spec.KeyID, spec.KeyGen, history); err != nil {
			return nil, kfSpecErr(fmt.Sprintf("cutoff %d: %v", i, err))
		}
	}
	size, blocks := kfEncodedSize(history, cutoffs)
	if blocks > kfMaxCutoffs {
		return nil, kfSpecErr("more than 256 cutoff blocks (F-058)")
	}
	if size > KeyFileMaxSize {
		return nil, kfSpecErr("the file would be larger than 4 MiB (F-086)")
	}

	fileSalt, err := src.Salt()
	if err != nil {
		return nil, fmt.Errorf("key file salt: %w", err)
	}
	h := KeyFileHeader{
		FormatMinor:  kfFormatMinor,
		MinReader:    kfMinReader,
		MinWriter:    minWriter,
		VaultID:      spec.VaultID,
		FileSalt:     fileSalt,
		FileGen:      spec.FileGen,
		KeyID:        spec.KeyID,
		KeyGen:       spec.KeyGen,
		NamesProfile: names.ProfileID,
		Argon:        spec.Argon,
	}
	if len(cutoffs) > 0 {
		h.Required = []string{kfFeatureCutoff}
	}
	out := appendKeyFileHeader(make([]byte, 0, size), &h)
	header := out

	slot, err := kfSealPasswordSlot(src, floor, spec, header)
	if err != nil {
		return nil, err
	}
	out = kfAppendBlock(out, kfBlockPassword, slot)

	if spec.RecoveryFrom != nil {
		slot = spec.RecoveryFrom.file.recoverySlot
	} else if slot, err = kfSealRecoverySlot(src, spec); err != nil {
		return nil, err
	}
	out = kfAppendBlock(out, kfBlockRecovery, slot)

	sealed, err := kfSealHistory(src, spec.VaultKey, fileSalt, header, history)
	if err != nil {
		return nil, err
	}
	out = kfAppendBlock(out, kfBlockHistory, sealed)

	bodies, err := kfCutoffBodies(src, spec, history, cutoffs)
	if err != nil {
		return nil, err
	}
	for _, body := range bodies {
		out = kfAppendBlock(out, kfBlockCutoff, body)
	}

	key, err := seal.FileKey(spec.VaultKey, fileSalt[:], seal.PurposeKeycheck)
	if err != nil {
		return nil, fmt.Errorf("key file keycheck key: %w", err)
	}
	defer key.Wipe()
	plain := append(spec.VaultID[:], spec.KeyID[:]...)
	if sealed, err = seal.Seal(src, &key, plain, kfHeaderAD(kfADKeycheck, out)); err != nil {
		return nil, fmt.Errorf("key file keycheck block: %w", err)
	}
	return kfAppendBlock(out, kfBlockKeycheck, sealed), nil
}

// kfCheckSpec applies the rules a spec can break before anything is drawn
// or sealed (F-177).
func kfCheckSpec(floor seal.Floor, spec *KeyFileSpec) error {
	switch {
	case spec == nil || spec.VaultKey == nil:
		return kfSpecErr("no vault key")
	case kfZero(spec.VaultID) || kfZero(spec.KeyID):
		return kfSpecErr("vault id or key id is all zero (F-053)")
	case spec.FileGen > kfMaxGen:
		return kfSpecErr("fileGen is 2^63 or more (F-166)")
	case (spec.RecoveryKey == nil) == (spec.RecoveryFrom == nil):
		return kfSpecErr("give exactly one of RecoveryKey and RecoveryFrom")
	case spec.RecoveryFrom != nil && spec.RecoveryFrom.file == nil:
		return kfSpecErr("RecoveryFrom was not returned by an unlock")
	case spec.RecoveryFrom != nil && (spec.RecoveryFrom.Header.VaultID != spec.VaultID || spec.RecoveryFrom.Header.KeyID != spec.KeyID):
		return kfSpecErr("a copied recovery slot must come from a file of the same vault and key (F-062)")
	case spec.RecoveryFrom != nil && !seal.Equal(spec.VaultKey[:], spec.RecoveryFrom.VaultKey[:]):
		return kfSpecErr("the copied recovery slot wraps a different vault key (F-062, F-063)")
	}
	if err := floor.Check(spec.Argon); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyFileSpec, err)
	}
	// The encoder sorts the entries, so only the other parts of F-065 can
	// fail here.
	sorted := slices.Clone(spec.History)
	slices.SortFunc(sorted, kfCompareHistory)
	if err := checkHistory(sorted, spec.KeyID); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyFileSpec, err)
	}
	return nil
}

// kfEncodedSize returns the size of the file and its number of cutoff
// blocks, with byte-equal copied blocks counted once.
func kfEncodedSize(history []HistoryEntry, cutoffs []Cutoff) (size, blocks int) {
	size = 84 + 1 // fixed header, both feature counts
	if len(cutoffs) > 0 {
		size += 1 + len(kfFeatureCutoff)
	}
	size += 2 * (5 + kfSlotSize)
	size += 5 + 2 + len(history)*kfHistoryEntry + seal.Overhead
	seen := make(map[[sha256.Size]byte]bool)
	for _, c := range cutoffs {
		blocks++
		if c.body != nil {
			sum := sha256.Sum256(c.body)
			if seen[sum] {
				blocks--
				continue
			}
			seen[sum] = true
			size += 5 + len(c.body)
			continue
		}
		size += 5 + kfCutoffHead + 2 + len(c.Retired)*seal.IDSize + 4 + len(c.Runs)*kfRunSize + seal.Overhead
	}
	return size + 5 + kfKeycheckPlain + seal.Overhead, blocks
}

// appendKeyFileHeader appends h's stored bytes (F-051), with format major 0.
func appendKeyFileHeader(dst []byte, h *KeyFileHeader) []byte {
	dst = append(dst, kfMagic...)
	dst = binary.BigEndian.AppendUint16(dst, kfFormatMajor)
	dst = binary.BigEndian.AppendUint16(dst, h.FormatMinor)
	dst = binary.BigEndian.AppendUint16(dst, h.MinReader)
	dst = binary.BigEndian.AppendUint16(dst, h.MinWriter)
	dst = append(dst, h.VaultID[:]...)
	dst = append(dst, h.FileSalt[:]...)
	dst = binary.BigEndian.AppendUint64(dst, h.FileGen)
	dst = append(dst, h.KeyID[:]...)
	dst = binary.BigEndian.AppendUint32(dst, h.KeyGen)
	dst = binary.BigEndian.AppendUint16(dst, h.NamesProfile)
	dst = binary.BigEndian.AppendUint32(dst, h.Argon.MemoryKiB)
	dst = binary.BigEndian.AppendUint32(dst, h.Argon.Passes)
	dst = append(dst, h.Argon.Lanes)
	for _, list := range [][]string{h.Required, h.Optional} {
		dst = append(dst, byte(len(list)))
		for _, name := range list {
			dst = append(dst, byte(len(name)))
			dst = append(dst, name...)
		}
	}
	return dst
}

// kfAppendBlock appends one block: type byte, u32 body length, body (F-056).
func kfAppendBlock(dst []byte, typ byte, body []byte) []byte {
	dst = append(dst, typ)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(body)))
	return append(dst, body...)
}

// kfSealPasswordSlot returns the password slot's body: a fresh salt and the
// vault key sealed under the password wrapping key (F-043, F-060).
func kfSealPasswordSlot(src *seal.Source, floor seal.Floor, spec *KeyFileSpec, header []byte) ([]byte, error) {
	salt, err := src.Salt()
	if err != nil {
		return nil, fmt.Errorf("password slot salt: %w", err)
	}
	key, err := passwordKey([]byte(names.NFC(string(spec.Password))), salt[:], spec.Argon, floor)
	if err != nil {
		return nil, fmt.Errorf("password slot key: %w", err)
	}
	defer key.Wipe()
	sealed, err := seal.Seal(src, &key, spec.VaultKey[:], kfHeaderAD(kfADPassword, header))
	if err != nil {
		return nil, fmt.Errorf("password slot: %w", err)
	}
	return append(salt[:], sealed...), nil
}

// kfSealRecoverySlot returns the recovery slot's body: a fresh salt and the
// vault key sealed under the recovery wrapping key (F-061, F-147).
func kfSealRecoverySlot(src *seal.Source, spec *KeyFileSpec) ([]byte, error) {
	salt, err := src.Salt()
	if err != nil {
		return nil, fmt.Errorf("recovery slot salt: %w", err)
	}
	key, err := seal.RecoveryWrappingKey(spec.RecoveryKey, salt[:])
	if err != nil {
		return nil, fmt.Errorf("recovery slot key: %w", err)
	}
	defer key.Wipe()
	sealed, err := seal.Seal(src, &key, spec.VaultKey[:], kfRecoveryAD(spec.VaultID, spec.KeyID))
	if err != nil {
		return nil, fmt.Errorf("recovery slot: %w", err)
	}
	return append(salt[:], sealed...), nil
}

// kfSealHistory returns the history block's body (F-064).
func kfSealHistory(src *seal.Source, vaultKey *seal.Key, fileSalt [seal.SaltSize]byte, header []byte, history []HistoryEntry) ([]byte, error) {
	plain := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(history)*kfHistoryEntry), uint16(len(history)))
	for _, e := range history {
		plain = append(plain, e.KeyID[:]...)
		plain = binary.BigEndian.AppendUint32(plain, e.KeyGen)
		plain = append(plain, e.Key[:]...)
	}
	defer clear(plain)
	key, err := seal.FileKey(vaultKey, fileSalt[:], seal.PurposeHistory)
	if err != nil {
		return nil, fmt.Errorf("history key: %w", err)
	}
	defer key.Wipe()
	sealed, err := seal.Seal(src, &key, plain, kfHeaderAD(kfADHistory, header))
	if err != nil {
		return nil, fmt.Errorf("history block: %w", err)
	}
	return sealed, nil
}

// kfCutoffBodies returns every cutoff block's body: copied bodies as they
// are, new ones sealed now, byte-equal bodies once, sorted by SHA-256
// (F-066, F-069, F-169).
func kfCutoffBodies(src *seal.Source, spec *KeyFileSpec, history []HistoryEntry, cutoffs []Cutoff) ([][]byte, error) {
	bodies := make([][]byte, 0, len(cutoffs))
	for i := range cutoffs {
		c := &cutoffs[i]
		if c.body != nil {
			bodies = append(bodies, c.body)
			continue
		}
		body, err := kfSealCutoff(src, spec, history, c)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, body)
	}
	slices.SortFunc(bodies, func(a, b []byte) int {
		ha, hb := sha256.Sum256(a), sha256.Sum256(b)
		return bytes.Compare(ha[:], hb[:])
	})
	return slices.CompactFunc(bodies, bytes.Equal), nil
}

// kfSpecKey returns the key the file being written names for id: its own
// vault key, or a history entry's.
func kfSpecKey(spec *KeyFileSpec, history []HistoryEntry, id [seal.IDSize]byte) (*seal.Key, bool) {
	if id == spec.KeyID {
		return spec.VaultKey, true
	}
	for i := range history {
		if history[i].KeyID == id {
			return &history[i].Key, true
		}
	}
	return nil, false
}

// kfReopenCutoff opens a copied cutoff body under the key the file being
// written names for its sealing key id, with that file's vault id in the
// associated data, and returns its reading, body attached (F-170).
func kfReopenCutoff(spec *KeyFileSpec, history []HistoryEntry, body []byte) (Cutoff, error) {
	var c Cutoff
	if len(body) < kfCutoffHead {
		return Cutoff{}, errKFBlockSize
	}
	copy(c.SealingKeyID[:], body)
	vk, ok := kfSpecKey(spec, history, c.SealingKeyID)
	if !ok {
		return Cutoff{}, fmt.Errorf("%w: sealing key id not in this file (F-067)", errKFCutoff)
	}
	var err error
	if c.Retired, c.Runs, err = openCutoffBody(vk, spec.VaultID, body); err != nil {
		return Cutoff{}, err
	}
	c.body = body
	return c, nil
}

// kfSealCutoff seals a new cutoff block under the key its sealing key id
// names (F-066). checkCutoff has already found that key.
func kfSealCutoff(src *seal.Source, spec *KeyFileSpec, history []HistoryEntry, c *Cutoff) ([]byte, error) {
	vk, ok := kfSpecKey(spec, history, c.SealingKeyID)
	if !ok {
		return nil, kfSpecErr("a new cutoff's sealing key id is not in this file (F-067)")
	}
	salt, err := src.Salt()
	if err != nil {
		return nil, fmt.Errorf("cutoff block salt: %w", err)
	}
	plain := binary.BigEndian.AppendUint16(nil, uint16(len(c.Retired)))
	for _, id := range c.Retired {
		plain = append(plain, id[:]...)
	}
	plain = binary.BigEndian.AppendUint32(plain, uint32(len(c.Runs)))
	for _, run := range c.Runs {
		plain = append(plain, run.DeviceTag[:]...)
		plain = binary.BigEndian.AppendUint32(plain, run.Count)
		plain = binary.BigEndian.AppendUint64(plain, run.NewestSeq)
		plain = append(plain, run.NewestHash[:]...)
	}
	key, err := seal.FileKey(vk, salt[:], seal.PurposeCutoff)
	if err != nil {
		return nil, fmt.Errorf("cutoff key: %w", err)
	}
	defer key.Wipe()
	sealed, err := seal.Seal(src, &key, plain, kfCutoffAD(spec.VaultID, c.SealingKeyID))
	if err != nil {
		return nil, fmt.Errorf("cutoff block: %w", err)
	}
	body := append(c.SealingKeyID[:], salt[:]...)
	return append(body, sealed...), nil
}

// kfSpecErr returns an ErrKeyFileSpec refusal naming what is wrong.
func kfSpecErr(what string) error { return fmt.Errorf("%w: %s", ErrKeyFileSpec, what) }
