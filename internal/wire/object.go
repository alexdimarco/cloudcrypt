// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"crypto/sha256"
	"encoding/hex"
)

// ObjectIDSize is the size of an object id in bytes (F-012).
const ObjectIDSize = 16

// hash32Len is the length of an object id's written form (F-012).
const hash32Len = 2 * ObjectIDSize

// ObjectID is a file's object id: the first 16 bytes of the SHA-256 of the
// file's exact bytes (F-012). Packs and segments are named by it (F-013,
// F-014), and so are pack and segment references in records (F-126).
type ObjectID [ObjectIDSize]byte

// ObjectIDOf returns the object id of a file's exact bytes (F-012).
func ObjectIDOf(b []byte) ObjectID {
	sum := sha256.Sum256(b)
	return ObjectID(sum[:ObjectIDSize])
}

// String returns the id's written form, "hash32": 32 lower-case
// hexadecimal characters (F-012).
func (id ObjectID) String() string { return hex.EncodeToString(id[:]) }

// Shard returns the shard folder of a pack or segment with this id: the
// first two characters of its hash32 (F-013, F-014).
func (id ObjectID) Shard() string { return hex.EncodeToString(id[:1]) }

// ParseHash32 parses an id's written form. It accepts exactly 32 lower-case
// hexadecimal characters and nothing else, so a name with upper-case hex
// does not fit its pattern (F-018, F-019). On failure it returns the zero
// id and false.
func ParseHash32(s string) (ObjectID, bool) {
	var id ObjectID
	if len(s) != hash32Len {
		return ObjectID{}, false
	}
	for i := range ObjectIDSize {
		hi, ok1 := lowerHex(s[2*i])
		lo, ok2 := lowerHex(s[2*i+1])
		if !ok1 || !ok2 {
			return ObjectID{}, false
		}
		id[i] = hi<<4 | lo
	}
	return id, true
}

// lowerHex returns the value of a lower-case hexadecimal digit.
func lowerHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}
