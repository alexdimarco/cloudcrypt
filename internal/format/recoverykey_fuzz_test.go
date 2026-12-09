// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// FuzzParseRecoveryKey reads any text as a typed recovery key (F-143): it
// never panics, refuses with one of the four messages, and a key it accepts
// displays again as text that reads back as the same key.
// Rules: F-143, F-144, F-145, F-159, F-178, F-181.
// Break it by: in ParseRecoveryKey, drop the padding-bit check, so text
// with padding bits set is accepted and does not display as itself.
func FuzzParseRecoveryKey(f *testing.F) {
	var key seal.Key
	var id [seal.IDSize]byte
	id[0] = 0xab
	f.Add(FormatRecoveryKey(&key, id))
	f.Add("1ZZZZ-0000")
	f.Add("2" + FormatRecoveryKey(&key, id)[1:])
	f.Add("uU\x00\xff")
	// A key with its padding bits set and a valid check character.
	padded := []byte(rkTestUngrouped(FormatRecoveryKey(&key, id)))
	padded[rkCheckAt-1] = '1'
	var v [RecoveryKeyLen]byte
	rkValues(string(padded), v[:])
	padded[rkCheckAt] = rkAlphabet[(32-rkLuhnSum(v[:rkCheckAt], 2)%32)%32]
	f.Add(string(padded))
	f.Fuzz(func(t *testing.T, text string) {
		rk, err := ParseRecoveryKey(text)
		switch err {
		case nil:
		case ErrRecoveryKeyCharacters, ErrRecoveryKeyNewer, ErrRecoveryKeyTypo:
			return
		default:
			t.Fatalf("unexpected refusal %v", err)
		}
		var vid [seal.IDSize]byte
		vid[0], vid[1], vid[2] = byte(rk.Fingerprint>>12), byte(rk.Fingerprint>>4), byte(rk.Fingerprint<<4)
		shown := FormatRecoveryKey(&rk.Key, vid)
		if !RecoveryKeyMatches(shown, text) {
			t.Fatalf("%q was accepted but displays as %q", text, shown)
		}
	})
}
