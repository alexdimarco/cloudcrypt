// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"errors"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// The read-back (RecoveryKeyMatches, RecoveryGroupMatches) and its
// constant-time comparison are adapted from the predecessor's recovery-phrase
// code (docs/provenance.md). The encoding is docs/format-spec.md section 8's.

// RecoveryKeyLen is the number of characters in a recovery key, not
// counting separators (F-137).
const RecoveryKeyLen = 58

// Layout of the displayed form (F-137 to F-142).
const (
	rkAlphabet    = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	rkVersion     = 1
	rkFingerprint = 4
	rkKeyChars    = 52
	rkGroupSize   = 4
	rkKeyStart    = 1 + rkFingerprint
	rkCheckAt     = rkKeyStart + rkKeyChars
)

// The refusals of a typed recovery key (F-143 to F-146). Their text is the
// message the person sees, exactly as the specification gives it.
var (
	// ErrRecoveryKeyCharacters refuses a character F-143 does not allow.
	ErrRecoveryKeyCharacters = errors.New("This is not a CloudCrypt recovery key.")
	// ErrRecoveryKeyNewer refuses a version character other than 1 (F-145).
	ErrRecoveryKeyNewer = errors.New("This recovery key was made by a newer CloudCrypt.")
	// ErrRecoveryKeyTypo refuses a wrong length, a failed check character or
	// non-zero padding bits (F-144).
	ErrRecoveryKeyTypo = errors.New("This recovery key has a typing mistake; check it and try again.")
	// ErrRecoveryKeyOtherVault refuses a key whose fingerprint matches no key
	// file that would be tried (F-146).
	ErrRecoveryKeyOtherVault = errors.New("This recovery key belongs to a different vault.")
)

// RecoveryKey is a recovery key read from its typed form (F-138, F-139).
type RecoveryKey struct {
	// Key is the 32-byte recovery key.
	Key seal.Key
	// Fingerprint is the first 20 bits of the vault id it was made for.
	Fingerprint uint32
}

// BelongsTo reports whether the key's fingerprint matches the first 20 bits
// of vaultID (F-146). A nil key belongs to no vault.
func (rk *RecoveryKey) BelongsTo(vaultID [seal.IDSize]byte) bool {
	return rk != nil && rk.Fingerprint == rkFingerprintOf(vaultID)
}

// Wipe overwrites the key. It is best effort (design 5.3).
func (rk *RecoveryKey) Wipe() { rk.Key.Wipe() }

// FormatRecoveryKey returns the displayed form of key for the vault vaultID
// (F-137 to F-142): the version character and four fingerprint characters,
// the 52 key characters in 13 groups of four, and the check character,
// separated by "-". A nil key gives the empty string.
func FormatRecoveryKey(key *seal.Key, vaultID [seal.IDSize]byte) string {
	if key == nil {
		return ""
	}
	var v [RecoveryKeyLen]byte
	v[0] = rkVersion
	fp := rkFingerprintOf(vaultID)
	for i := range rkFingerprint {
		v[1+i] = byte(fp>>(5*(rkFingerprint-1-i))) & 31
	}
	for i := range rkKeyChars {
		v[rkKeyStart+i] = rkBits5(key, i)
	}
	v[rkCheckAt] = byte((32 - rkLuhnSum(v[:rkCheckAt], 2)%32) % 32)

	var b strings.Builder
	b.Grow(RecoveryKeyLen + 14)
	for i, val := range v {
		if i == rkKeyStart || (i > rkKeyStart && (i-rkKeyStart)%rkGroupSize == 0) {
			b.WriteByte('-')
		}
		b.WriteByte(rkAlphabet[val])
	}
	return b.String()
}

// ParseRecoveryKey reads a typed recovery key, checking it in the order of
// F-181: its characters (F-143), its version character (F-145), then its
// length, check character and padding bits (F-144). The fingerprint is
// checked against a key file by BelongsTo (F-146). Each refusal is one of
// the ErrRecoveryKey errors.
func ParseRecoveryKey(text string) (*RecoveryKey, error) {
	var v [RecoveryKeyLen]byte
	n, ok := rkValues(text, v[:])
	switch {
	case !ok:
		return nil, ErrRecoveryKeyCharacters
	case n > 0 && v[0] != rkVersion:
		return nil, ErrRecoveryKeyNewer
	case n != RecoveryKeyLen || rkLuhnSum(v[:], 1)%32 != 0 || v[rkCheckAt-1]&0x0f != 0:
		return nil, ErrRecoveryKeyTypo
	}
	rk := &RecoveryKey{}
	for i := range rkFingerprint {
		rk.Fingerprint = rk.Fingerprint<<5 | uint32(v[1+i])
	}
	var acc uint32
	bits, out := 0, 0
	for _, val := range v[rkKeyStart:rkCheckAt] {
		acc = acc<<5 | uint32(val)
		bits += 5
		if bits >= 8 && out < seal.KeySize {
			bits -= 8
			rk.Key[out] = byte(acc >> bits)
			out++
		}
	}
	clear(v[:])
	return rk, nil
}

// RecoveryKeyMatches reports whether typed reads, under the typing rules of
// F-143, as the same recovery key as shown, compared in constant time. It is
// the read-back of design 8.1. Typed text that reads as nothing, or holds a
// character F-143 refuses, never matches.
func RecoveryKeyMatches(shown, typed string) bool {
	var want, got [RecoveryKeyLen]byte
	nw, okw := rkValues(shown, want[:])
	ng, okg := rkValues(typed, got[:])
	if !okw || !okg || nw != RecoveryKeyLen || ng != RecoveryKeyLen {
		return false
	}
	return seal.Equal(want[:], got[:])
}

// RecoveryGroupMatches reports whether typed reads, under the typing rules of
// F-143, as group number group (from 0) of the 15 groups of shown (F-142),
// compared in constant time. Setup asks for two key groups this way before
// anything is written (design 8.1).
func RecoveryGroupMatches(shown string, group int, typed string) bool {
	var want [RecoveryKeyLen]byte
	if n, ok := rkValues(shown, want[:]); !ok || n != RecoveryKeyLen {
		return false
	}
	var start, end int
	switch {
	case group == 0:
		start, end = 0, rkKeyStart
	case group >= 1 && group <= rkKeyChars/rkGroupSize:
		start = rkKeyStart + (group-1)*rkGroupSize
		end = start + rkGroupSize
	case group == rkKeyChars/rkGroupSize+1:
		start, end = rkCheckAt, RecoveryKeyLen
	default:
		return false
	}
	var got [RecoveryKeyLen]byte
	n, ok := rkValues(typed, got[:])
	if !ok || n != end-start {
		return false
	}
	return seal.Equal(want[start:end], got[:n])
}

// rkValues reads text under the typing rules of F-143: "-", spaces and tabs
// are ignored, letters are read in either case, O reads as 0, and I and L
// read as 1. It stores the first len(dst) values in dst and returns how many
// values text holds; ok is false when text holds any other character.
//
// Each character is looked up in a fixed table, so the time taken does not
// depend on where a key character sits in the alphabet.
func rkValues(text string, dst []byte) (n int, ok bool) {
	for i := 0; i < len(text); i++ {
		val := rkTable[text[i]]
		switch val {
		case rkSkip:
			continue
		case rkRefuse:
			return n, false
		}
		if n < len(dst) {
			dst[n] = byte(val)
		}
		n++
	}
	return n, true
}

// Entries of rkTable that are not character values.
const (
	rkSkip   = -1
	rkRefuse = -2
)

// rkTable maps every byte to its value under F-143, or to rkSkip or
// rkRefuse.
var rkTable = rkBuildTable()

// rkBuildTable builds rkTable from the alphabet and F-143's aliases.
func rkBuildTable() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = rkRefuse
	}
	for v, c := range []byte(rkAlphabet) {
		t[c] = int8(v)
		if c >= 'A' && c <= 'Z' {
			t[c+'a'-'A'] = int8(v)
		}
	}
	t['O'], t['o'] = 0, 0
	t['I'], t['i'], t['L'], t['l'] = 1, 1, 1, 1
	t['-'], t[' '], t['\t'] = rkSkip, rkSkip, rkSkip
	return t
}

// rkLuhnSum returns the Luhn mod 32 sum of F-140 and F-141: from the
// rightmost value leftwards, each value times a factor that starts at first
// and alternates between 2 and 1, each product reduced to
// (product div 32) + (product mod 32).
func rkLuhnSum(vals []byte, first int) int {
	sum, factor := 0, first
	for i := len(vals) - 1; i >= 0; i-- {
		p := int(vals[i]) * factor
		sum += p/32 + p%32
		factor = 3 - factor
	}
	return sum
}

// rkFingerprintOf returns the first 20 bits of a vault id (F-139).
func rkFingerprintOf(id [seal.IDSize]byte) uint32 {
	return uint32(id[0])<<12 | uint32(id[1])<<4 | uint32(id[2])>>4
}

// rkBits5 returns the i-th 5-bit group of the key followed by four zero bits,
// most significant bit of byte 0 first (F-138).
func rkBits5(key *seal.Key, i int) byte {
	var v byte
	for j := range 5 {
		bit := 5*i + j
		v <<= 1
		if bit < 8*seal.KeySize {
			v |= key[bit/8] >> (7 - bit%8) & 1
		}
	}
	return v
}
