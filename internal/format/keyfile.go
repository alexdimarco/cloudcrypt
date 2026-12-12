// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// KeyFileMaxSize is the most bytes a key file may hold (F-086).
const KeyFileMaxSize = 4 << 20

// Fixed values and caps of the key file (docs/format-spec.md section 4).
const (
	kfMagic         = "CCKY"
	kfFormatMajor   = 0
	kfFormatMinor   = buildLevel // F-026
	kfMinReader     = buildLevel
	kfMinWriter     = buildLevel
	kfArgonOffset   = 74 // offset of the Argon2id memory field
	kfSlotSize      = seal.SaltSize + seal.KeySize + seal.Overhead
	kfKeycheckPlain = 2 * seal.IDSize
	kfMaxFeatures   = 16
	kfMaxFeatureLen = 32
	kfMaxHistory    = 1024
	kfHistoryEntry  = seal.IDSize + 4 + seal.KeySize
	kfMaxRetired    = 1024
	kfMaxRuns       = 16384
	kfRunSize       = seal.IDSize + 4 + 8 + sha256.Size
	kfMaxCutoffs    = 256
	kfCutoffHead    = seal.IDSize + seal.SaltSize
	kfFeatureCutoff = "cutoff"
	kfMaxGen        = 1<<63 - 1
)

// Key-file block type bytes (F-056 table). Only an exact match is known
// (F-174).
const (
	kfBlockPassword byte = 0x01
	kfBlockRecovery byte = 0x02
	kfBlockHistory  byte = 0x03
	kfBlockCutoff   byte = 0x84
	kfBlockKeycheck byte = 0x05
)

// Reasons a key file is refused, inside a *wire.Error. Tests and callers
// compare them with errors.Is.
var (
	// ErrKeyFileOtherBuild means the key file's format minor differs from
	// this build's level; it is refused as unsupported and not decoded past
	// its common header (F-027). Such files do not count toward the unlock
	// caps (F-077), and F-164 and F-165 say what they mean for the vault.
	ErrKeyFileOtherBuild = errors.New("key file made by a different CloudCrypt build")
	// ErrUnlock is the one reason for every failed unlock: a wrong password,
	// a wrong recovery key, or a slot or keycheck block that did not
	// authenticate. It says nothing about which (F-009, F-078).
	ErrUnlock = errors.New("the password or recovery key does not open this vault")

	errKFMagic       = errors.New("not a key file (magic)")
	errKFMajor       = errors.New("unsupported format major")
	errKFMinReader   = errors.New("minReader out of range")
	errKFMinWriter   = errors.New("minWriter is 0")
	errKFZeroID      = errors.New("vault id or key id is all zero")
	errKFFileGen     = errors.New("fileGen is 2^63 or more")
	errKFProfile     = errors.New("names profile id is 0")
	errKFFeature     = errors.New("feature lists break F-033")
	errKFRequired    = errors.New("unknown required feature")
	errKFCutoffFlag  = errors.New("cutoff feature does not match the cutoff blocks")
	errKFBlockType   = errors.New("known block number with the wrong must-understand bit")
	errKFUnknown     = errors.New("unknown must-understand block")
	errKFBlockOrder  = errors.New("block missing, repeated or out of order")
	errKFBlockSize   = errors.New("block body has the wrong size")
	errKFCutoffOrder = errors.New("cutoff blocks not in ascending order of body hash")
	errKFHistory     = errors.New("history block breaks F-064 or F-065")
	errKFCutoff      = errors.New("cutoff block breaks F-066 to F-068 or F-168")
)

// KeyFileHeader is a key file's header (F-051). Feature lists are kept in
// their stored order.
type KeyFileHeader struct {
	// FormatMinor is the format minor, this build's level (F-026).
	FormatMinor uint16
	// MinReader is the lowest build level that may read the file (F-029).
	MinReader uint16
	// MinWriter is the lowest build level that may write to the vault
	// (F-031).
	MinWriter uint16
	// VaultID names the vault (F-053).
	VaultID [seal.IDSize]byte
	// FileSalt is this file's own salt for its history and keycheck keys.
	FileSalt [seal.SaltSize]byte
	// FileGen is the file's generation, below 2^63 (F-054, F-166).
	FileGen uint64
	// KeyID names the vault key the slots wrap (F-053).
	KeyID [seal.IDSize]byte
	// KeyGen is the key generation, for display order only.
	KeyGen uint32
	// NamesProfile is the names profile id, at least 1 (F-055).
	NamesProfile uint16
	// Argon holds the password slot's Argon2id numbers (F-075).
	Argon seal.ArgonParams
	// Required is the required feature list (F-032 to F-034).
	Required []string
	// Optional is the optional feature list (F-032, F-033).
	Optional []string
}

// HistoryEntry is one older vault key from a `history` block (F-064).
type HistoryEntry struct {
	// KeyID names the key.
	KeyID [seal.IDSize]byte
	// KeyGen is its key generation.
	KeyGen uint32
	// Key is the vault key itself.
	Key seal.Key
}

// CutoffRun is one run of segments a `cutoff` block accepts (F-066).
type CutoffRun struct {
	// DeviceTag is the tag of the device that sealed the run.
	DeviceTag [seal.IDSize]byte
	// Count is the number of segments in the run, at least 1.
	Count uint32
	// NewestSeq is the newest segment's sequence number, at least Count.
	NewestSeq uint64
	// NewestHash is the SHA-256 of the newest segment's exact bytes.
	NewestHash [sha256.Size]byte
}

// Cutoff is a `cutoff` block's reading: the key that sealed it, the keys it
// retires and the runs it accepts (F-066, F-068). A Cutoff from an opened
// key file also carries its exact stored body, which a later key file
// copies byte for byte (F-069); a Cutoff a caller builds has none and is
// sealed afresh.
type Cutoff struct {
	// SealingKeyID names the vault key the block is sealed under (F-067).
	SealingKeyID [seal.IDSize]byte
	// Retired lists the retired key ids, ascending (F-068).
	Retired [][seal.IDSize]byte
	// Runs lists the accepted runs, ascending by (DeviceTag, NewestSeq).
	Runs []CutoffRun

	body []byte
}

// BodyHash returns the SHA-256 of the block's exact stored body, by which a
// device records the block in its anchors and compares blocks across key
// files (M2 design 6.2 and 7.2), and true. A key file stores its blocks in
// ascending order of this hash (F-169). A Cutoff a caller builds has no
// stored body, so it returns a zero hash and false.
func (c Cutoff) BodyHash() (sum [sha256.Size]byte, ok bool) {
	if c.body == nil {
		return sum, false
	}
	return sha256.Sum256(c.body), true
}

// KeyFile is a key file that has been parsed and range-checked but not
// authenticated (F-074 steps 1 to 3). No key has been derived from it.
type KeyFile struct {
	// Unverified is the header exactly as read. Nothing in it is
	// authenticated: it may be used to choose which files to try (F-077,
	// F-146), but a device never records a number from it (F-081). Record
	// only from OpenedKeyFile.Header.
	Unverified KeyFileHeader

	raw          []byte // the whole file, owned
	headerEnd    int
	passwordSlot []byte
	recoverySlot []byte
	history      []byte
	cutoffBodies [][]byte
	keycheckAt   int // offset of the keycheck block's type byte
	keycheck     []byte
	floor        seal.Floor
	passwordErr  error
}

// PasswordRefused returns nil when the password slot may be tried, or the
// refusal of F-076 when the Argon2id numbers are out of range or below the
// floor the file was parsed with. The refusal's class is
// wire.PasswordCostRefused and it wraps seal.ErrParamsOutOfRange or
// seal.ErrBelowFloor, whose text is the reason doctor lists.
func (kf *KeyFile) PasswordRefused() error { return kf.passwordErr }

// ReadKeyFile reads a key file from src, at most KeyFileMaxSize + 1 bytes
// (F-007), and parses it with ParseKeyFile. A read error is returned
// wrapped, with no class: the caller decides what it means (F-161).
func ReadKeyFile(src io.Reader, floor seal.Floor) (*KeyFile, error) {
	b, err := wire.ReadCapped(src, KeyFileMaxSize)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	return ParseKeyFile(b, floor)
}

// ParseKeyFile parses and range-checks a key file without deriving any key
// (F-074 steps 1 to 3): the size cap (F-086), the header and feature lists
// (F-024 to F-034, F-053, F-055, F-166), and the block framing and order
// (F-056 to F-059, F-169, F-174). Argon2id numbers that fail F-075 refuse
// only the password slot, reported by PasswordRefused (F-076); floor is
// this build's floor, seal.ProductionFloor outside tests (design D2).
// A refusal is a *wire.Error of one class (F-008). The KeyFile keeps its own
// copy of b.
func ParseKeyFile(b []byte, floor seal.Floor) (*KeyFile, error) {
	if len(b) > KeyFileMaxSize {
		return nil, kfErr(wire.TooLarge, -1, wire.ErrOverCap)
	}
	b = bytes.Clone(b)
	kf := &KeyFile{raw: b, floor: floor}
	r := wire.NewReader(b)
	if err := kf.parseHeader(r); err != nil {
		return nil, err
	}
	kf.headerEnd = r.Offset()
	if err := kf.parseBlocks(r); err != nil {
		return nil, err
	}
	if err := floor.Check(kf.Unverified.Argon); err != nil {
		kf.passwordErr = kfErr(wire.PasswordCostRefused, kfArgonOffset, err)
	}
	return kf, nil
}

// parseHeader reads the header and feature lists (F-051, F-074 step 2).
func (kf *KeyFile) parseHeader(r *wire.Reader) error {
	h := &kf.Unverified
	magic, err := r.Bytes(len(kfMagic))
	if err != nil {
		return err
	}
	if string(magic) != kfMagic {
		return kfErr(wire.Malformed, 0, errKFMagic)
	}
	major, err := r.U16()
	if err != nil {
		return err
	}
	if major != kfFormatMajor {
		return kfErr(wire.Unsupported, 4, errKFMajor)
	}
	if h.FormatMinor, err = r.U16(); err != nil {
		return err
	}
	if h.MinReader, err = r.U16(); err != nil {
		return err
	}
	// The common header's order of F-161: minReader (F-029, F-030), then
	// the minor (F-027). Nothing after the common header is decoded for a
	// file of another minor.
	switch {
	case h.MinReader < 1 || h.MinReader > h.FormatMinor:
		return kfErr(wire.Malformed, 8, errKFMinReader)
	case h.MinReader > buildLevel:
		return kfErr(wire.Unsupported, 8, ErrNewerReader)
	case h.FormatMinor != kfFormatMinor:
		return kfErr(wire.Unsupported, 6, ErrKeyFileOtherBuild)
	}
	if h.MinWriter, err = r.U16(); err != nil {
		return err
	}
	if h.MinWriter < 1 {
		return kfErr(wire.Malformed, 10, errKFMinWriter)
	}
	if err := r.Copy(h.VaultID[:]); err != nil {
		return err
	}
	if err := r.Copy(h.FileSalt[:]); err != nil {
		return err
	}
	if h.FileGen, err = r.U64(); err != nil {
		return err
	}
	if h.FileGen > kfMaxGen {
		return kfErr(wire.Malformed, 44, errKFFileGen)
	}
	if err := r.Copy(h.KeyID[:]); err != nil {
		return err
	}
	if kfZero(h.VaultID) || kfZero(h.KeyID) {
		return kfErr(wire.Malformed, 12, errKFZeroID)
	}
	if h.KeyGen, err = r.U32(); err != nil {
		return err
	}
	if h.NamesProfile, err = r.U16(); err != nil {
		return err
	}
	if h.NamesProfile < 1 {
		return kfErr(wire.Malformed, 72, errKFProfile)
	}
	if h.Argon.MemoryKiB, err = r.U32(); err != nil {
		return err
	}
	if h.Argon.Passes, err = r.U32(); err != nil {
		return err
	}
	if h.Argon.Lanes, err = r.U8(); err != nil {
		return err
	}
	at := r.Offset()
	if h.Required, err = kfReadFeatures(r); err != nil {
		return err
	}
	if h.Optional, err = kfReadFeatures(r); err != nil {
		return err
	}
	return kfCheckFeatures(h, at)
}

// kfReadFeatures reads one feature list: a u8 count, then each name as a u8
// length and its bytes (F-033).
func kfReadFeatures(r *wire.Reader) ([]string, error) {
	n8, err := r.U8()
	if err != nil {
		return nil, err
	}
	n, err := r.Count(uint64(n8), kfMaxFeatures, 2)
	if err != nil {
		return nil, err
	}
	list := make([]string, 0, n)
	for range n {
		at := r.Offset()
		name, err := r.Prefixed(wire.LenU8, kfMaxFeatureLen)
		if err != nil {
			return nil, err
		}
		if !kfFeatureName(name) {
			return nil, kfErr(wire.Malformed, at, errKFFeature)
		}
		list = append(list, string(name))
	}
	return list, nil
}

// kfFeatureName reports whether b is 1 to 32 bytes of lower-case ASCII
// letters, digits and "-" (F-033). The length cap is checked by the reader.
func kfFeatureName(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// kfCheckFeatures applies F-032 to F-034's list rules: each list ascending
// with no duplicates, no name in both lists, `cutoff` only as a required
// feature, and no unknown required feature. Whether `cutoff` matches the
// blocks is checked after the blocks are read.
func kfCheckFeatures(h *KeyFileHeader, at int) error {
	for _, list := range [][]string{h.Required, h.Optional} {
		for i := 1; i < len(list); i++ {
			if list[i-1] >= list[i] {
				return kfErr(wire.Malformed, at, errKFFeature)
			}
		}
	}
	for _, name := range h.Optional {
		if name == kfFeatureCutoff {
			return kfErr(wire.Malformed, at, errKFCutoffFlag)
		}
		for _, req := range h.Required {
			if name == req {
				return kfErr(wire.Malformed, at, errKFFeature)
			}
		}
	}
	for _, name := range h.Required {
		if name != kfFeatureCutoff {
			return kfErr(wire.Unsupported, at, errKFRequired)
		}
	}
	return nil
}

// parseBlocks reads the blocks after the header (F-056 to F-059, F-169,
// F-174) and checks F-034 against them.
func (kf *KeyFile) parseBlocks(r *wire.Reader) error {
	const (
		wantPassword = iota
		wantRecovery
		wantHistory
		wantRest
	)
	stage := wantPassword
	// Blocks have no cap of their own: the whole file is already within
	// F-086, so a body length past the end is malformed however large it is
	// (F-056), never too large.
	for it, err := range r.Items(wire.LenU32, math.MaxInt) {
		if err != nil {
			return err
		}
		switch {
		case it.Type == kfBlockPassword && stage == wantPassword:
			if len(it.Body) != kfSlotSize {
				return kfErr(wire.Malformed, it.Offset, errKFBlockSize)
			}
			kf.passwordSlot, stage = it.Body, wantRecovery
		case it.Type == kfBlockRecovery && stage == wantRecovery:
			if len(it.Body) != kfSlotSize {
				return kfErr(wire.Malformed, it.Offset, errKFBlockSize)
			}
			kf.recoverySlot, stage = it.Body, wantHistory
		case it.Type == kfBlockHistory && stage == wantHistory:
			if len(it.Body) < 2+seal.Overhead || len(it.Body) > 2+kfMaxHistory*kfHistoryEntry+seal.Overhead {
				return kfErr(wire.Malformed, it.Offset, errKFBlockSize)
			}
			kf.history, stage = it.Body, wantRest
		case it.Type == kfBlockCutoff && stage == wantRest:
			if err := kf.addCutoffBody(it); err != nil {
				return err
			}
		case it.Type == kfBlockKeycheck && stage == wantRest:
			if len(it.Body) != kfKeycheckPlain+seal.Overhead {
				return kfErr(wire.Malformed, it.Offset, errKFBlockSize)
			}
			kf.keycheck, kf.keycheckAt = it.Body, it.Offset
			if err := r.End(); err != nil {
				return err
			}
			return kf.checkCutoffFeature()
		case it.Number() >= 1 && it.Number() <= 5 && !kfKnownBlock(it.Type):
			return kfErr(wire.Malformed, it.Offset, errKFBlockType)
		case !kfKnownBlock(it.Type) && it.MustUnderstand():
			return kfErr(wire.Unsupported, it.Offset, errKFUnknown)
		case !kfKnownBlock(it.Type) && stage == wantRest:
			// An unknown optional block is skipped; the keycheck block
			// still covers its bytes (F-038, F-072).
		default:
			return kfErr(wire.Malformed, it.Offset, errKFBlockOrder)
		}
	}
	return kfErr(wire.Malformed, r.Offset(), errKFBlockOrder)
}

// addCutoffBody records one `cutoff` block's body after checking its size,
// the cap on the number of blocks (F-058) and their order (F-169).
func (kf *KeyFile) addCutoffBody(it wire.Item) error {
	if len(it.Body) < kfCutoffHead+2+seal.IDSize+4+seal.Overhead {
		return kfErr(wire.Malformed, it.Offset, errKFBlockSize)
	}
	if len(kf.cutoffBodies) == kfMaxCutoffs {
		return kfErr(wire.Malformed, it.Offset, errKFBlockOrder)
	}
	if n := len(kf.cutoffBodies); n > 0 {
		prev, cur := sha256.Sum256(kf.cutoffBodies[n-1]), sha256.Sum256(it.Body)
		if bytes.Compare(prev[:], cur[:]) >= 0 {
			return kfErr(wire.Malformed, it.Offset, errKFCutoffOrder)
		}
	}
	kf.cutoffBodies = append(kf.cutoffBodies, it.Body)
	return nil
}

// checkCutoffFeature applies F-034: `cutoff` is required if and only if the
// file holds a `cutoff` block.
func (kf *KeyFile) checkCutoffFeature() error {
	listed := len(kf.Unverified.Required) > 0 // only `cutoff` survives kfCheckFeatures
	if listed != (len(kf.cutoffBodies) > 0) {
		return kfErr(wire.Malformed, 83, errKFCutoffFlag)
	}
	return nil
}

// kfKnownBlock reports whether t is exactly a type byte of F-056's table.
func kfKnownBlock(t byte) bool {
	switch t {
	case kfBlockPassword, kfBlockRecovery, kfBlockHistory, kfBlockCutoff, kfBlockKeycheck:
		return true
	}
	return false
}

// kfErr returns a refusal of class c at offset off.
func kfErr(c wire.Class, off int, err error) error {
	return &wire.Error{Class: c, Offset: off, Err: err}
}

// kfZero reports whether id is all zero.
func kfZero(id [seal.IDSize]byte) bool { return id == [seal.IDSize]byte{} }
