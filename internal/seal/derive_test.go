// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

// The helpers below are an HKDF-SHA256 written from RFC 5869 section 2 with
// crypto/hmac only, so the known answers for FileKey and ChunkIDKey do not
// come from the crypto/hkdf package that seal calls.

// refExtract is RFC 5869 HKDF-Extract: PRK = HMAC-Hash(salt, IKM). A missing
// salt is HashLen zero bytes, as the RFC says.
func refExtract(salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// refExpand is RFC 5869 HKDF-Expand: T(i) = HMAC-Hash(PRK, T(i-1) | info | i).
func refExpand(prk, info []byte, length int) []byte {
	var out, prev []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// refKey is the reference HKDF-SHA256 with a 32-byte output.
func refKey(salt, secret []byte, info string) Key {
	var k Key
	copy(k[:], refExpand(refExtract(salt, secret), []byte(info), KeySize))
	return k
}

// allPurposes is the closed set of purposes of the format specification's
// key table (F-041).
var allPurposes = []Purpose{PurposePack, PurposeLog, PurposeFooter, PurposeSnap, PurposeHistory, PurposeKeycheck, PurposeCutoff}

// testSalt returns a 16-byte salt whose bytes are start, start+1, ....
func testSalt(start byte) []byte {
	s := make([]byte, SaltSize)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

// TestRefHKDFMatchesRFC5869Case1 validates the reference HKDF against RFC
// 5869 Appendix A.1 (Test Case 1, SHA-256), copied from
// https://www.rfc-editor.org/rfc/rfc5869.txt as fetched on 2026-12-08, not
// typed from memory.
// Rules: F-040.
// Break it by: in refExpand, leave the counter byte out of the HMAC input.
func TestRefHKDFMatchesRFC5869Case1(t *testing.T) {
	ikm := mustHex(t, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	wantPRK := mustHex(t,
		"077709362c2e32df0ddc3f0dc47bba63",
		"90b6c73bb50f9c3122ec844ad7c2b3e5")
	wantOKM := mustHex(t,
		"3cb25f25faacd57a90434f64d0362f2a",
		"2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
		"34007208d5b887185865")

	prk := refExtract(salt, ikm)
	if !bytes.Equal(prk, wantPRK) {
		t.Fatalf("PRK\n got %x\nwant %x", prk, wantPRK)
	}
	if okm := refExpand(prk, info, 42); !bytes.Equal(okm, wantOKM) {
		t.Fatalf("OKM\n got %x\nwant %x", okm, wantOKM)
	}
}

// TestFileKeyKnownAnswer checks FileKey against the reference HKDF for every
// purpose: secret = vault key, salt = the file's or block's salt, info = the
// literal label of the specification's key table. The labels are written out
// here rather than built from the Purpose constants, so renaming or swapping
// a purpose, which would change the on-disk format, fails this test.
// Rules: F-040, F-041, F-066.
// Break it by: in derive.go, change PurposeCutoff to "cutoffs", or swap the strings of PurposePack and PurposeLog.
func TestFileKeyKnownAnswer(t *testing.T) {
	vk, salt := testKey(0x20), testSalt(0xa0)
	cases := []struct {
		p    Purpose
		info string
	}{
		{PurposePack, "cc0/pack"},
		{PurposeLog, "cc0/log"},
		{PurposeFooter, "cc0/footer"},
		{PurposeSnap, "cc0/snap"},
		{PurposeHistory, "cc0/history"},
		{PurposeKeycheck, "cc0/keycheck"},
		{PurposeCutoff, "cc0/cutoff"},
	}
	if len(cases) != len(allPurposes) {
		t.Fatalf("%d literal info strings for %d purposes", len(cases), len(allPurposes))
	}
	for _, c := range cases {
		got, err := FileKey(vk, salt, c.p)
		if err != nil {
			t.Fatalf("%s: %v", c.info, err)
		}
		if want := refKey(salt, vk[:], c.info); got != want {
			t.Errorf("%s:\n got %x\nwant %x", c.info, got[:], want[:])
		}
	}
}

// TestFileKeyDistinct checks that distinct purposes, distinct salts and
// distinct vault keys all give distinct file keys, and that none equals the
// chunk-id key or the recovery wrapping key made from the same 32 bytes and
// salt.
// Rules: F-041, F-049.
// Break it by: in FileKey, pass the info string "cc0/" without the purpose.
func TestFileKeyDistinct(t *testing.T) {
	seen := map[Key]string{}
	add := func(name string, k Key, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if prev, dup := seen[k]; dup {
			t.Fatalf("%s gives the same key as %s", name, prev)
		}
		seen[k] = name
	}
	for _, vkStart := range []byte{0x20, 0x21} {
		vk := testKey(vkStart)
		k, err := ChunkIDKey(vk)
		add(fmt.Sprintf("chunkid, vault key %#x", vkStart), k, err)
		for _, saltStart := range []byte{0xa0, 0xa1} {
			k, err := RecoveryWrappingKey(vk, testSalt(saltStart))
			add(fmt.Sprintf("recovery, salt %#x, secret %#x", saltStart, vkStart), k, err)
			for _, p := range allPurposes {
				k, err := FileKey(vk, testSalt(saltStart), p)
				add(fmt.Sprintf("%s, salt %#x, vault key %#x", p, saltStart, vkStart), k, err)
			}
		}
	}
}

// TestFileKeyRefusesBadSaltAndPurpose checks that a salt that is not 16
// bytes and a purpose outside the closed set are refused, including
// "chunkid", whose label belongs to ChunkIDKey, and "recovery", whose label
// belongs to RecoveryWrappingKey: FileKey's secret is a vault key, and the
// recovery label must never be derived from one.
// Rules: F-041.
// Break it by: make the purpose check in FileKey accept any non-empty string.
func TestFileKeyRefusesBadSaltAndPurpose(t *testing.T) {
	vk := testKey(0x20)
	for _, n := range []int{0, 15, 17, 32} {
		k, err := FileKey(vk, make([]byte, n), PurposePack)
		if !errors.Is(err, ErrSaltSize) || k != (Key{}) {
			t.Errorf("salt of %d bytes: got (%x, %v), want ErrSaltSize", n, k[:], err)
		}
	}
	if _, err := FileKey(vk, nil, PurposePack); !errors.Is(err, ErrSaltSize) {
		t.Errorf("nil salt: got %v, want ErrSaltSize", err)
	}
	for _, p := range []Purpose{"", "chunkid", "recovery", "PACK", "pack ", "cc0/pack", "packs", "cutoff/"} {
		k, err := FileKey(vk, testSalt(0xa0), p)
		if !errors.Is(err, ErrUnknownPurpose) || k != (Key{}) {
			t.Errorf("purpose %q: got (%x, %v), want ErrUnknownPurpose", p, k[:], err)
		}
	}
}

// TestChunkIDKeyKnownAnswer checks ChunkIDKey against the reference HKDF
// with no salt (HashLen zero bytes, RFC 5869) and info "cc0/chunkid".
// Rules: F-040, F-041, F-045.
// Break it by: in ChunkIDKey, pass the info string "cc0/chunk".
func TestChunkIDKeyKnownAnswer(t *testing.T) {
	vk := testKey(0x20)
	got, err := ChunkIDKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	if want := refKey(nil, vk[:], "cc0/chunkid"); got != want {
		t.Fatalf("\n got %x\nwant %x", got[:], want[:])
	}
}

// TestChunkID checks that a chunk id is HMAC-SHA256 of the plaintext chunk
// under the chunk-id key, is the same for the same chunk, and differs
// between two vault keys.
// Rules: F-045.
// Break it by: in ChunkID, use a nil HMAC key instead of idKey.
func TestChunkID(t *testing.T) {
	chunk := []byte("some chunk of a file")
	idKeyA, err := ChunkIDKey(testKey(0x20))
	if err != nil {
		t.Fatal(err)
	}
	idKeyB, err := ChunkIDKey(testKey(0x21))
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, idKeyA[:])
	m.Write(chunk)
	var want [32]byte
	copy(want[:], m.Sum(nil))

	id := func(k *Key, c []byte) [32]byte {
		t.Helper()
		got, err := ChunkID(k, c)
		if err != nil {
			t.Fatalf("ChunkID: %v", err)
		}
		return got
	}
	if got := id(&idKeyA, chunk); got != want {
		t.Fatalf("\n got %x\nwant %x", got, want)
	}
	if id(&idKeyA, chunk) != id(&idKeyA, bytes.Clone(chunk)) {
		t.Fatal("same chunk, same key, different ids")
	}
	if id(&idKeyA, chunk) == id(&idKeyB, chunk) {
		t.Fatal("same chunk under two vault keys has the same id")
	}
}

// TestRecoveryWrappingKeyKnownAnswer checks RecoveryWrappingKey against the
// reference HKDF: secret = the 32-byte recovery key, salt = the recovery
// slot's own salt, info = the literal label "cc0/recovery", with no Argon2id.
// It also checks that a different salt or recovery key gives a different key.
// Rules: F-041, F-147.
// Break it by: in RecoveryWrappingKey, pass the info string "cc0/recover".
func TestRecoveryWrappingKeyKnownAnswer(t *testing.T) {
	rk, salt := testKey(0x60), testSalt(0xb0)
	got, err := RecoveryWrappingKey(rk, salt)
	if err != nil {
		t.Fatal(err)
	}
	if want := refKey(salt, rk[:], "cc0/recovery"); got != want {
		t.Fatalf("\n got %x\nwant %x", got[:], want[:])
	}
	other, err := RecoveryWrappingKey(rk, testSalt(0xb1))
	if err != nil || other == got {
		t.Fatalf("another salt: (%x, %v), want a different key", other[:], err)
	}
	other, err = RecoveryWrappingKey(testKey(0x61), salt)
	if err != nil || other == got {
		t.Fatalf("another recovery key: (%x, %v), want a different key", other[:], err)
	}
}

// TestRecoveryWrappingKeyRefusesBadSalt checks that a recovery slot salt
// that is not 16 bytes is refused with ErrSaltSize and a zero key.
// Rules: F-061, F-147.
// Break it by: remove the salt length check from RecoveryWrappingKey.
func TestRecoveryWrappingKeyRefusesBadSalt(t *testing.T) {
	for _, salt := range [][]byte{nil, {}, make([]byte, 15), make([]byte, 17), make([]byte, 32)} {
		k, err := RecoveryWrappingKey(testKey(0x60), salt)
		if !errors.Is(err, ErrSaltSize) || k != (Key{}) {
			t.Errorf("salt of %d bytes: got (%x, %v), want ErrSaltSize", len(salt), k[:], err)
		}
	}
}
