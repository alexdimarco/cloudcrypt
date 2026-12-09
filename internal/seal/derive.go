// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// Purpose names what a per-file key is for. It is a closed set: FileKey
// refuses any value other than the constants below.
type Purpose string

// The purposes of the key table of docs/format-spec.md (F-041). Each gives
// the HKDF info string "cc0/" + purpose.
const (
	// PurposePack is the key for a pack's frames.
	PurposePack Purpose = "pack"
	// PurposeLog is the key for a log segment.
	PurposeLog Purpose = "log"
	// PurposeFooter is the key for a pack footer.
	PurposeFooter Purpose = "footer"
	// PurposeSnap is the key for a snapshot.
	PurposeSnap Purpose = "snap"
	// PurposeHistory is the key for a key file's older-keys history block.
	PurposeHistory Purpose = "history"
	// PurposeKeycheck is the key for a key file's keycheck block.
	PurposeKeycheck Purpose = "keycheck"
	// PurposeCutoff is the key for a key file's cutoff block. Its salt is
	// the block's own salt, not the key file's, because the block is copied
	// byte for byte into later key files (F-066, F-069).
	PurposeCutoff Purpose = "cutoff"
)

// labelPrefix starts every HKDF info string of format version 0.
const labelPrefix = "cc0/"

// known reports whether p is one of the Purpose constants.
func (p Purpose) known() bool {
	switch p {
	case PurposePack, PurposeLog, PurposeFooter, PurposeSnap, PurposeHistory, PurposeKeycheck, PurposeCutoff:
		return true
	}
	return false
}

// FileKey derives a file's own key for one purpose with HKDF-SHA256: the
// secret is the vault key, the salt is the file's 16-byte random salt (for
// PurposeCutoff, the cutoff block's own salt), and the info string is
// "cc0/" + purpose (F-040, F-041). It refuses every other label, including
// "recovery", whose secret is never a vault key.
func FileKey(vaultKey *Key, salt []byte, p Purpose) (Key, error) {
	if vaultKey == nil {
		return Key{}, ErrNilKey
	}
	if len(salt) != SaltSize {
		return Key{}, fmt.Errorf("%w: salt is %d bytes", ErrSaltSize, len(salt))
	}
	if !p.known() {
		return Key{}, fmt.Errorf("%w: %q", ErrUnknownPurpose, string(p))
	}
	return derive(vaultKey, salt, labelPrefix+string(p))
}

// RecoveryWrappingKey derives the key that seals a recovery slot, with
// HKDF-SHA256: the secret is the 32-byte recovery key, the salt is the
// recovery slot's own 16-byte salt, and the info string is "cc0/recovery",
// with no Argon2id (F-041, F-147, design D5 and D8). It takes no purpose, so
// it never derives a vault-key purpose.
func RecoveryWrappingKey(recoveryKey *Key, slotSalt []byte) (Key, error) {
	if recoveryKey == nil {
		return Key{}, ErrNilKey
	}
	if len(slotSalt) != SaltSize {
		return Key{}, fmt.Errorf("%w: recovery slot salt is %d bytes", ErrSaltSize, len(slotSalt))
	}
	return derive(recoveryKey, slotSalt, labelPrefix+"recovery")
}

// ChunkIDKey derives the key for chunk ids with HKDF-SHA256 from the vault
// key, with no salt and the info string "cc0/chunkid" (design 6.2).
func ChunkIDKey(vaultKey *Key) (Key, error) {
	if vaultKey == nil {
		return Key{}, ErrNilKey
	}
	return derive(vaultKey, nil, labelPrefix+"chunkid")
}

// derive runs HKDF-SHA256 to a 32-byte key.
func derive(secret *Key, salt []byte, info string) (Key, error) {
	out, err := hkdf.Key(sha256.New, secret[:], salt, info, KeySize)
	if err != nil {
		return Key{}, fmt.Errorf("seal: deriving %q: %w", info, err)
	}
	var k Key
	copy(k[:], out)
	clear(out)
	return k, nil
}

// ChunkID returns HMAC-SHA256 of the plaintext chunk under idKey, the key
// from ChunkIDKey. Equal chunks have equal ids only inside one vault. A nil
// idKey gives a zero id and ErrNilKey.
func ChunkID(idKey *Key, chunk []byte) ([32]byte, error) {
	var id [32]byte
	if idKey == nil {
		return id, ErrNilKey
	}
	m := hmac.New(sha256.New, idKey[:])
	m.Write(chunk)
	m.Sum(id[:0])
	return id, nil
}
