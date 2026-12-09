// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// mustHex decodes hex split over several lines, as test vectors are printed.
func mustHex(t testing.TB, lines ...string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(lines, ""))
	if err != nil {
		t.Fatalf("bad hex in test: %v", err)
	}
	return b
}

// testKey returns a key whose bytes are start, start+1, ..., start+31.
func testKey(start byte) *Key {
	var k Key
	for i := range k {
		k[i] = start + byte(i)
	}
	return &k
}

// sealT seals with the operating system's source and fails the test on
// error.
func sealT(t testing.TB, key *Key, plaintext, ad []byte) []byte {
	t.Helper()
	sealed, err := Seal(SystemSource(), key, plaintext, ad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(sealed) != len(plaintext)+Overhead {
		t.Fatalf("Seal gave %d bytes, want %d", len(sealed), len(plaintext)+Overhead)
	}
	return sealed
}

// TestSealTwiceDiffers checks that every seal with the operating system's
// source draws a fresh, fully random 24-byte nonce (delta-check conditions D2
// and D8, design 6.2 revision 6). It seals the same bytes 64 times under one
// key and associated data and checks that all 64 nonces and outputs differ
// and that each of the 24 nonce byte positions takes at least 2 values. With
// a uniform random nonce, one position keeps the same value in all 64 seals
// with probability 256^-63, so the test does not fail by chance.
// Rules: F-046, F-047.
// Break it by: in Seal, read only nonce[:4] from src, or use a zero nonce.
func TestSealTwiceDiffers(t *testing.T) {
	const seals = 64
	key := testKey(1)
	pt, ad := []byte("same bytes"), []byte("same ad")
	nonces := map[string]bool{}
	outputs := map[string]bool{}
	var values [NonceSize]map[byte]bool
	for i := range values {
		values[i] = map[byte]bool{}
	}
	for range seals {
		sealed := sealT(t, key, pt, ad)
		nonce := sealed[:NonceSize]
		if nonces[string(nonce)] {
			t.Fatalf("two seals used the same nonce %x", nonce)
		}
		if outputs[string(sealed)] {
			t.Fatal("two seals of the same bytes are identical")
		}
		nonces[string(nonce)], outputs[string(sealed)] = true, true
		for i, b := range nonce {
			values[i][b] = true
		}
	}
	for i, v := range values {
		if len(v) < 2 {
			t.Errorf("nonce byte %d took one value in %d seals: not drawn from the system source", i, seals)
		}
	}
}

// TestSealOpenRoundTrip checks that Open returns what Seal sealed, for an
// empty plaintext, nil associated data and 1 MiB, and that the sealed length
// is the plaintext length plus Overhead.
// Rules: F-046.
// Break it by: in Open, start the ciphertext at sealed[NonceSize-1:] instead of sealed[NonceSize:].
func TestSealOpenRoundTrip(t *testing.T) {
	big := make([]byte, 1<<20)
	for i := range big {
		big[i] = byte(i * 7)
	}
	cases := []struct {
		name   string
		pt, ad []byte
	}{
		{"empty plaintext", []byte{}, []byte("ad")},
		{"nil plaintext", nil, []byte("ad")},
		{"nil associated data", []byte("hello"), nil},
		{"both nil", nil, nil},
		{"1 MiB", big, []byte("chunk")},
	}
	key := testKey(2)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sealed := sealT(t, key, c.pt, c.ad)
			if len(sealed) != len(c.pt)+Overhead {
				t.Fatalf("sealed length %d, want %d", len(sealed), len(c.pt)+Overhead)
			}
			got, err := Open(key, sealed, c.ad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, c.pt) {
				t.Fatal("Open returned different bytes")
			}
		})
	}
}

// TestSealKnownAnswer pins the cipher and the layout nonce || ciphertext ||
// tag with the AEAD_XCHACHA20_POLY1305 vector of Appendix A.3.1 of the IETF
// draft draft-irtf-cfrg-xchacha-03 ("XChaCha: eXtended-nonce ChaCha and
// AEAD_XChaCha20_Poly1305", January 2020), copied from
// https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt as fetched
// on 2026-12-08, not typed from memory.
// Rules: F-046.
// Break it by: in sealWithNonce, append the nonce after the ciphertext instead of before it.
func TestSealKnownAnswer(t *testing.T) {
	plaintext := mustHex(t,
		"4c616469657320616e642047656e746c656d656e206f662074686520636c6173",
		"73206f66202739393a204966204920636f756c64206f6666657220796f75206f",
		"6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73",
		"637265656e20776f756c642062652069742e")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	keyBytes := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	iv := mustHex(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	ciphertext := mustHex(t,
		"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
		"731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
		"2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
		"21f9664c97637da9768812f615c68b13b52e")
	tag := mustHex(t, "c0875924c1c7987947deafd8780acf49")

	var key Key
	copy(key[:], keyBytes)
	want := append(append(append([]byte{}, iv...), ciphertext...), tag...)

	got, err := sealWithNonce(&key, iv, plaintext, aad)
	if err != nil {
		t.Fatalf("sealWithNonce: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("sealed\n got %x\nwant %x", got, want)
	}
	opened, err := Open(&key, want, aad)
	if err != nil {
		t.Fatalf("Open of the vector: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("Open of the vector returned different bytes")
	}
}

// TestSealWithNonceRefusesBadNonce checks that a nonce of the wrong length is
// an error, not a panic inside the cipher.
// Rules: F-046.
// Break it by: remove the nonce length check from sealWithNonce.
func TestSealWithNonceRefusesBadNonce(t *testing.T) {
	for _, n := range []int{0, 12, NonceSize - 1, NonceSize + 1} {
		if _, err := sealWithNonce(testKey(3), make([]byte, n), []byte("x"), nil); err == nil {
			t.Errorf("nonce of %d bytes accepted", n)
		}
	}
}

// TestOpenRejectsEveryFlippedByte flips each byte of a sealed output in
// turn (nonce, ciphertext and tag) and checks that Open refuses every one
// with exactly ErrAuth and returns no plaintext.
// Rules: F-009, F-046.
// Break it by: in Open, return sealed[NonceSize:len(sealed)-TagSize] instead of calling the cipher's Open.
func TestOpenRejectsEveryFlippedByte(t *testing.T) {
	key, ad := testKey(4), []byte("ad")
	sealed := sealT(t, key, []byte("thirty-seven bytes of plain text here"), ad)
	for i := range sealed {
		for _, mask := range []byte{0x01, 0x80, 0xff} {
			bad := bytes.Clone(sealed)
			bad[i] ^= mask
			got, err := Open(key, bad, ad)
			if err != ErrAuth || got != nil {
				t.Fatalf("byte %d xor %#x: got (%q, %v), want (nil, ErrAuth)", i, mask, got, err)
			}
		}
	}
}

// TestOpenWrongKey checks that a wrong key gives the same ErrAuth as any
// tamper, so the error says nothing about why it failed.
// Scenario: SC-26 (partial).
// Rules: F-009.
// Break it by: in Open, return the cipher's own error wrapped instead of ErrAuth.
func TestOpenWrongKey(t *testing.T) {
	sealed := sealT(t, testKey(5), []byte("secret"), nil)
	got, err := Open(testKey(6), sealed, nil)
	if err != ErrAuth || got != nil {
		t.Fatalf("got (%q, %v), want (nil, ErrAuth)", got, err)
	}
}

// TestOpenWrongAssociatedData checks that the associated data is bound:
// different, missing or added associated data is refused with ErrAuth.
// Rules: F-009, F-048.
// Break it by: in Open, pass nil associated data to the cipher instead of ad.
func TestOpenWrongAssociatedData(t *testing.T) {
	key := testKey(7)
	withAD := sealT(t, key, []byte("secret"), []byte("file A"))
	withoutAD := sealT(t, key, []byte("secret"), nil)
	cases := []struct {
		name   string
		sealed []byte
		ad     []byte
	}{
		{"different", withAD, []byte("file B")},
		{"missing", withAD, nil},
		{"added", withoutAD, []byte("file A")},
	}
	for _, c := range cases {
		got, err := Open(key, c.sealed, c.ad)
		if err != ErrAuth || got != nil {
			t.Errorf("%s: got (%q, %v), want (nil, ErrAuth)", c.name, got, err)
		}
	}
}

// TestOpenRejectsChangedLength checks that extra bytes appended to a sealed
// output, or a byte removed from its end, are refused with ErrAuth.
// Rules: F-009, F-046.
// Break it by: in Open, when the full value fails, retry without its last byte.
func TestOpenRejectsChangedLength(t *testing.T) {
	key := testKey(8)
	sealed := sealT(t, key, []byte("secret"), nil)
	for _, extra := range [][]byte{{0}, {1, 2, 3}, make([]byte, 64)} {
		got, err := Open(key, append(bytes.Clone(sealed), extra...), nil)
		if err != ErrAuth || got != nil {
			t.Errorf("%d bytes appended: got (%q, %v), want (nil, ErrAuth)", len(extra), got, err)
		}
	}
	got, err := Open(key, sealed[:len(sealed)-1], nil)
	if err != ErrAuth || got != nil {
		t.Errorf("last byte removed: got (%q, %v), want (nil, ErrAuth)", got, err)
	}
}

// TestOpenTooShort checks that every length below Overhead, including nil,
// is refused with ErrSealedTooShort and does not panic.
// Rules: F-046.
// Break it by: remove the length check at the top of Open.
func TestOpenTooShort(t *testing.T) {
	key := testKey(9)
	if _, err := Open(key, nil, nil); !errors.Is(err, ErrSealedTooShort) {
		t.Fatalf("nil: got %v, want ErrSealedTooShort", err)
	}
	for n := 0; n < Overhead; n++ {
		got, err := Open(key, make([]byte, n), nil)
		if !errors.Is(err, ErrSealedTooShort) || got != nil {
			t.Fatalf("%d bytes: got (%q, %v), want (nil, ErrSealedTooShort)", n, got, err)
		}
	}
}

// TestNilKeyRefused checks that a nil key is an error, not a panic, in every
// function that takes a *Key, and that ChunkID gives a zero id with it.
// Rules: F-193, F-194.
// Break it by: remove the nil check from Open, ChunkID or RecoveryWrappingKey.
func TestNilKeyRefused(t *testing.T) {
	salt := make([]byte, SaltSize)
	if _, err := Seal(SystemSource(), nil, []byte("x"), nil); !errors.Is(err, ErrNilKey) {
		t.Errorf("Seal: got %v, want ErrNilKey", err)
	}
	if _, err := Open(nil, make([]byte, Overhead), nil); !errors.Is(err, ErrNilKey) {
		t.Errorf("Open: got %v, want ErrNilKey", err)
	}
	if _, err := FileKey(nil, salt, PurposePack); !errors.Is(err, ErrNilKey) {
		t.Errorf("FileKey: got %v, want ErrNilKey", err)
	}
	if _, err := ChunkIDKey(nil); !errors.Is(err, ErrNilKey) {
		t.Errorf("ChunkIDKey: got %v, want ErrNilKey", err)
	}
	if _, err := RecoveryWrappingKey(nil, salt); !errors.Is(err, ErrNilKey) {
		t.Errorf("RecoveryWrappingKey: got %v, want ErrNilKey", err)
	}
	if id, err := ChunkID(nil, []byte("x")); !errors.Is(err, ErrNilKey) || id != ([32]byte{}) {
		t.Errorf("ChunkID: got (%x, %v), want (zero id, ErrNilKey)", id, err)
	}
	var k *Key
	k.Wipe() // must not panic
}

// TestKeyWipe checks that Wipe zeroes every byte of the key.
// Rules: F-193.
// Break it by: make Wipe return without clearing the array.
func TestKeyWipe(t *testing.T) {
	k := testKey(10)
	k.Wipe()
	if *k != (Key{}) {
		t.Fatalf("key after Wipe: %x", k[:])
	}
}

// TestEqual checks Equal on equal, different and different-length inputs.
// It cannot show that Equal runs in constant time: that Equal calls
// subtle.ConstantTimeCompare is checked by review only.
// Rules: F-192.
// Break it by: make Equal return true when the lengths match.
func TestEqual(t *testing.T) {
	cases := []struct {
		a, b []byte
		want bool
	}{
		{[]byte("abc"), []byte("abc"), true},
		{nil, []byte{}, true},
		{[]byte("abc"), []byte("abd"), false},
		{[]byte("abc"), []byte("ab"), false},
		{[]byte{}, []byte{0}, false},
	}
	for _, c := range cases {
		if got := Equal(c.a, c.b); got != c.want {
			t.Errorf("Equal(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// isTooShort reports whether err is ErrSealedTooShort, possibly wrapped.
func isTooShort(err error) bool { return errors.Is(err, ErrSealedTooShort) }
