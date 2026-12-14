// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"bytes"
	"testing"
)

// FuzzOpen checks that Open never panics, only ever fails with ErrAuth or
// ErrSealedTooShort, and never returns plaintext for bytes that this target
// did not seal. The valid seeds are sealed with fixed nonces through
// sealWithNonce, so the set of genuine inputs is the same on every run and a
// saved corpus entry is judged the same way later.
// Rules: F-009, F-159.
// Break it by: in Open, return sealed[NonceSize:len(sealed)-TagSize] instead of calling the cipher's Open.
func FuzzOpen(f *testing.F) {
	key := testKey(0x40)
	type input struct{ sealed, ad string }
	genuine := map[input][]byte{}
	for i, s := range []struct{ pt, ad string }{
		{"", ""},
		{"hello", ""},
		{"hello", "ad"},
		{string(bytes.Repeat([]byte("chunk"), 40)), "pack"},
	} {
		nonce := bytes.Repeat([]byte{byte(i + 1)}, NonceSize)
		sealed, err := sealWithNonce(key, nonce, []byte(s.pt), []byte(s.ad))
		if err != nil {
			f.Fatalf("seed %d: %v", i, err)
		}
		if len(sealed) != len(s.pt)+Overhead {
			f.Fatalf("seed %d: sealed %d bytes, want %d", i, len(sealed), len(s.pt)+Overhead)
		}
		genuine[input{string(sealed), s.ad}] = []byte(s.pt)
		f.Add(sealed, []byte(s.ad))
		flipped := bytes.Clone(sealed)
		flipped[len(flipped)-1] ^= 1
		f.Add(flipped, []byte(s.ad))
	}
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, Overhead-1), []byte{})
	f.Add(make([]byte, Overhead), []byte{})

	f.Fuzz(func(t *testing.T, sealed, ad []byte) {
		got, err := Open(key, sealed, ad)
		if err != nil {
			if err != ErrAuth && !isTooShort(err) {
				t.Fatalf("unexpected error %v", err)
			}
			if got != nil {
				t.Fatalf("plaintext %q returned with error %v", got, err)
			}
			return
		}
		want, ok := genuine[input{string(sealed), string(ad)}]
		if !ok {
			t.Fatalf("Open accepted bytes this target never sealed: %x", sealed)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("Open returned %q, want %q", got, want)
		}
	})
}
