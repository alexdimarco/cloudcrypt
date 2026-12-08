// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package seal holds the cryptographic calls and nothing else: authenticated
// encryption, key derivation, password hashing and constant-time comparison
// (design 6.2). No other package calls cryptography.
//
// Sealing is XChaCha20-Poly1305 from golang.org/x/crypto/chacha20poly1305.
// Every Seal draws a fresh 24-byte nonce from crypto/rand and stores it in
// front of the ciphertext; no nonce ever comes from a counter, an offset or
// the content, and there is no way to choose a nonce or the random source from
// outside this package. The source of randomness for the published test
// vectors of design 6.9 is decided later, together with docs/format-spec.md.
//
// Sub-keys come from HKDF-SHA256 with the info string "cc0/" + purpose, so a
// key for one purpose is never a key for another. Password keys come from
// Argon2id, and Floor.Check refuses numbers out of range or below this
// version's floor before any work is done.
//
// Go cannot guarantee that a key is gone from memory: Key.Wipe is best effort,
// and copies made by the runtime or by callers may remain (design 5.3).
package seal
