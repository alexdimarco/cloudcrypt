// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Sizes of the values seal works with, in bytes.
const (
	// KeySize is the size of every symmetric key.
	KeySize = 32
	// SaltSize is the size of a file salt and of a password salt.
	SaltSize = 16
	// NonceSize is the size of the random XChaCha20-Poly1305 nonce stored in
	// front of every sealed output.
	NonceSize = chacha20poly1305.NonceSizeX
	// TagSize is the size of the Poly1305 tag at the end of every sealed
	// output.
	TagSize = chacha20poly1305.Overhead
	// Overhead is how many bytes Seal adds to a plaintext.
	Overhead = NonceSize + TagSize
)

// maxPlaintext is the largest plaintext the vendored cipher accepts; a
// larger one would make it panic.
const maxPlaintext = 1<<38 - 64

// Errors returned by this package. Callers compare with errors.Is.
var (
	// ErrAuth means a sealed value did not authenticate: it was changed, or
	// the key or the associated data is wrong. It is the one error for all of
	// these, so a failure says nothing about which.
	ErrAuth = errors.New("seal: message authentication failed")
	// ErrSealedTooShort means a sealed value is shorter than Overhead.
	ErrSealedTooShort = errors.New("seal: sealed value is shorter than nonce and tag")
	// ErrSaltSize means a salt is not SaltSize bytes.
	ErrSaltSize = errors.New("seal: salt is not 16 bytes")
	// ErrUnknownPurpose means a purpose is not one of the Purpose constants.
	ErrUnknownPurpose = errors.New("seal: unknown key purpose")
	// ErrBelowFloor means password-hashing numbers are below this version's
	// minimum password-hashing cost (design 6.2, condition D8).
	ErrBelowFloor = errors.New("seal: below this version's minimum password-hashing cost")
	// ErrParamsOutOfRange means password-hashing numbers are outside the
	// ranges any version accepts.
	ErrParamsOutOfRange = errors.New("seal: password-hashing numbers out of range")
	// ErrNilKey means a nil key was passed.
	ErrNilKey = errors.New("seal: nil key")
)

// Key is a 32-byte symmetric key.
type Key [KeySize]byte

// Wipe overwrites the key with zeros. It is best effort: Go cannot guarantee
// that no other copy of the key remains in memory (design 5.3). Wipe on a
// nil key does nothing.
func (k *Key) Wipe() {
	if k != nil {
		clear(k[:])
	}
}

// Seal encrypts and authenticates plaintext and binds ad (associated data,
// which may be nil) with XChaCha20-Poly1305. Every call draws a fresh 24-byte
// nonce from crypto/rand. The output is nonce || ciphertext || tag, which is
// len(plaintext)+Overhead bytes. key must be a per-file key from FileKey,
// never the vault key itself (design 6.2); the type does not enforce this.
func Seal(key *Key, plaintext, ad []byte) ([]byte, error) {
	var nonce [NonceSize]byte
	// crypto/rand.Read never returns an error in Go 1.24 and later; the check
	// stays in case that changes.
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("seal: reading a random nonce: %w", err)
	}
	return sealWithNonce(key, nonce[:], plaintext, ad)
}

// sealWithNonce is Seal with the nonce given. Only Seal and this package's
// tests call it; nothing outside the package can choose a nonce.
func sealWithNonce(key *Key, nonce, plaintext, ad []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNilKey
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("seal: nonce is %d bytes, want %d", len(nonce), NonceSize)
	}
	if uint64(len(plaintext)) > maxPlaintext {
		return nil, fmt.Errorf("seal: plaintext of %d bytes is above the cipher's limit", len(plaintext))
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	out := make([]byte, NonceSize, len(plaintext)+Overhead)
	copy(out, nonce)
	return aead.Seal(out, nonce, plaintext, ad), nil
}

// Open reverses Seal: it checks the tag over the nonce, ciphertext and ad and
// returns the plaintext. It returns ErrSealedTooShort if sealed is shorter
// than Overhead, ErrNilKey for a nil key, and ErrAuth for every other
// failure.
func Open(key *Key, sealed, ad []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNilKey
	}
	if len(sealed) < Overhead {
		return nil, fmt.Errorf("%w: %d bytes", ErrSealedTooShort, len(sealed))
	}
	if uint64(len(sealed)-NonceSize) > maxPlaintext+TagSize {
		return nil, ErrAuth // Seal never makes one this long.
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	plaintext, err := aead.Open(nil, sealed[:NonceSize], sealed[NonceSize:], ad)
	if err != nil {
		return nil, ErrAuth
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, nil
}

// Equal reports whether a and b are equal, in time that depends on their
// length but not on their contents. Lengths are not treated as secret.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
