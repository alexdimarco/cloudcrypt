// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package wire is the one decoder of untrusted bytes from the vault folder:
// fixed size caps, typed errors, never a panic (design T1). It holds the
// primitives of section 1 of docs/format-spec.md that every codec in
// internal/format builds on, and imports only the standard library:
//
//   - ReadCapped reads a file up to its type's cap (F-007).
//   - Reader reads big-endian integers (F-001), minimal varints (F-002 to
//     F-004), fixed-length and length-prefixed byte fields, and list counts,
//     checking every length against its cap and the bytes that remain before
//     it is trusted (F-006), and refuses trailing bytes (F-010). It never
//     copies or allocates on success.
//   - Reader.Item and Reader.Items read the type-length-value framing of
//     records, record fields and key-file blocks (F-056, F-118, F-120).
//   - ObjectID names files by the SHA-256 of their bytes (F-012 to F-014).
//
// A refusal is an *Error carrying one Class of F-008. A refused read returns
// the zero value and leaves the Reader where it was.
package wire
