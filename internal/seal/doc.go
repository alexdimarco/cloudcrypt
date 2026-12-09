// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package seal holds the cryptographic calls and nothing else: authenticated
// encryption, key derivation, password hashing, random draws and
// constant-time comparison (design 6.2). No other package calls
// cryptography. docs/format-spec.md, section 3, fixes every label and size
// used here.
//
// Sealing is XChaCha20-Poly1305 from golang.org/x/crypto/chacha20poly1305.
// Every Seal draws a fresh 24-byte nonce from the Source it is given and
// stores it in front of the ciphertext; no nonce ever comes from a counter,
// an offset or the content, and there is no way to give Seal a nonce.
//
// Every random draw of the format (nonces, salts, ids, device tags, vault
// keys and recovery keys) goes through a Source. Production code obtains
// only SystemSource, the operating system's secure random source.
// TestOnlySource gives the deterministic stream of the published test
// vectors (docs/format-spec.md F-151, design 6.9), and the internal/archtest
// rule that fails any non-test file using a TestOnly name keeps it out of
// production (F-152).
//
// Sub-keys come from HKDF-SHA256 with the info string "cc0/" + purpose, so a
// key for one purpose is never a key for another: FileKey takes a vault key
// and a closed set of purposes, ChunkIDKey takes a vault key, and
// RecoveryWrappingKey takes the recovery key and no purpose. Password keys
// come from Argon2id, and Floor.Check refuses numbers out of range or below
// this version's floor before any work is done.
//
// Go cannot guarantee that a key is gone from memory: Key.Wipe is best effort,
// and copies made by the runtime or by callers may remain (design 5.3).
package seal
