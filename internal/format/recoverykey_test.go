// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"errors"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// rkTestKey draws a recovery key and a vault id.
func rkTestKey(t *testing.T) (seal.Key, [seal.IDSize]byte) {
	t.Helper()
	src := seal.SystemSource()
	key, err := src.Key()
	if err != nil {
		t.Fatal(err)
	}
	id, err := src.ID()
	if err != nil {
		t.Fatal(err)
	}
	return key, id
}

// rkTestUngrouped returns s without its "-" separators.
func rkTestUngrouped(s string) string { return strings.ReplaceAll(s, "-", "") }

// TestRecoveryKeyKnownForm checks displayed keys computed outside Go. The
// first was worked out by hand from section 8: an all-zero key for a vault
// id whose first 20 bits are all one gives the fingerprint ZZZZ, 52 zero
// characters and the check character 2 (Luhn sum 4 x 31 + 2 = 126, and
// (32 - 126 mod 32) mod 32 = 2). That key is symmetric, so it cannot catch a
// wrong bit order. The second, key bytes 00 01 02 ... 1f for a vault id
// beginning 12 34 56, was computed by three separate implementations of
// section 8 written from its text (one by a reviewer in Python, and one each
// in Python and Ruby during the M1 fix-up, 2026-12-08), which agree; it pins
// the bit order of the key (F-138) and of the fingerprint (F-139) in both
// directions.
// Rules: F-137, F-138, F-139, F-140, F-142.
// Break it by: in FormatRecoveryKey and ParseRecoveryKey, write and read the
// fingerprint characters least significant first.
func TestRecoveryKeyKnownForm(t *testing.T) {
	var key seal.Key
	var id [seal.IDSize]byte
	id[0], id[1], id[2] = 0xff, 0xff, 0xf0
	want := "1ZZZZ-" + strings.Repeat("0000-", 13) + "2"
	if got := FormatRecoveryKey(&key, id); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	for i := range key {
		key[i] = byte(i)
	}
	id = [seal.IDSize]byte{0x12, 0x34, 0x56}
	want = "128T5-000G-40R4-0M30-E209-185G-R38E-1W81-24GK-2GAH-C5RR-34D1-P70X-3RFG-9"
	if got := FormatRecoveryKey(&key, id); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	rk, err := ParseRecoveryKey(want)
	if err != nil {
		t.Fatal(err)
	}
	if rk.Key != key || rk.Fingerprint != 0x12345 {
		t.Errorf("read back key %x and fingerprint %#x, want %x and 0x12345", rk.Key, rk.Fingerprint, key)
	}
}

// TestRecoveryKeyRoundTrip checks that a displayed key has the length and
// grouping of the specification and reads back as the same key and
// fingerprint.
// Rules: F-137, F-138, F-139, F-142, F-146.
// Break it by: in ParseRecoveryKey, read the fingerprint from the key
// characters instead of characters 1 to 4.
func TestRecoveryKeyRoundTrip(t *testing.T) {
	for range 50 {
		key, id := rkTestKey(t)
		shown := FormatRecoveryKey(&key, id)
		groups := strings.Split(shown, "-")
		if len(groups) != 15 || len(groups[0]) != 5 || len(groups[14]) != 1 || len(rkTestUngrouped(shown)) != RecoveryKeyLen {
			t.Fatalf("bad grouping: %s", shown)
		}
		for _, g := range groups[1:14] {
			if len(g) != 4 {
				t.Fatalf("bad key group %q in %s", g, shown)
			}
		}
		rk, err := ParseRecoveryKey(shown)
		if err != nil {
			t.Fatalf("%s: %v", shown, err)
		}
		if rk.Key != key || !rk.BelongsTo(id) {
			t.Fatalf("%s does not read back as its key and vault", shown)
		}
	}
}

// TestRecoveryKeyTypingRules checks that dashes, spaces and tabs are
// ignored, letters read in either case, O reads as 0 and I and L read as 1,
// and that any other character refuses the input.
// Rules: F-143.
// Break it by: in rkValues, drop the mapping of L to 1.
func TestRecoveryKeyTypingRules(t *testing.T) {
	var key seal.Key
	for i := range key {
		key[i] = byte(i * 37)
	}
	_, id := rkTestKey(t)
	shown := FormatRecoveryKey(&key, id)
	typed := strings.NewReplacer("0", "o", "1", "l").Replace(strings.ToLower(rkTestUngrouped(shown)))
	typed = typed[:10] + " \t-" + typed[10:]
	rk, err := ParseRecoveryKey(typed)
	if err != nil || rk.Key != key {
		t.Fatalf("%q: %v", typed, err)
	}
	if _, err := ParseRecoveryKey(strings.ReplaceAll(rkTestUngrouped(shown), "1", "I")); err != nil {
		t.Errorf("I is not read as 1: %v", err)
	}
	for _, bad := range []string{"U", "u", "!", "\n", "é", "_"} {
		if _, err := ParseRecoveryKey(shown + bad); !errors.Is(err, ErrRecoveryKeyCharacters) {
			t.Errorf("%q: got %v, want ErrRecoveryKeyCharacters", bad, err)
		}
	}
	if ErrRecoveryKeyCharacters.Error() != "This is not a CloudCrypt recovery key." {
		t.Errorf("message %q differs from F-143", ErrRecoveryKeyCharacters)
	}
}

// TestRecoveryKeyCheckOrder checks each refusal and the order in which they
// are given: characters, version, then length, check character and padding.
// Rules: F-144, F-145, F-181.
// Break it by: in ParseRecoveryKey, check the length before the version
// character.
func TestRecoveryKeyCheckOrder(t *testing.T) {
	key, id := rkTestKey(t)
	shown := rkTestUngrouped(FormatRecoveryKey(&key, id))
	padded := []byte(shown)
	padded[rkCheckAt-1] = '1' // a non-zero padding bit
	var v [RecoveryKeyLen]byte
	rkValues(string(padded), v[:])
	padded[rkCheckAt] = rkAlphabet[(32-rkLuhnSum(v[:rkCheckAt], 2)%32)%32]
	cases := []struct {
		name, text string
		want       error
	}{
		{"bad character and newer version", "2" + shown[1:] + "U", ErrRecoveryKeyCharacters},
		{"newer version and short", "2" + shown[1:20], ErrRecoveryKeyNewer},
		{"newer version", "2" + shown[1:], ErrRecoveryKeyNewer},
		{"short", shown[:57], ErrRecoveryKeyTypo},
		{"long", shown + "0", ErrRecoveryKeyTypo},
		{"empty", " - ", ErrRecoveryKeyTypo},
		{"wrong check character", shown[:57] + string(rkAlphabet[(strings.IndexByte(rkAlphabet, shown[57])+1)%32]), ErrRecoveryKeyTypo},
		{"padding bits set", string(padded), ErrRecoveryKeyTypo},
	}
	for _, c := range cases {
		if _, err := ParseRecoveryKey(c.text); err != c.want {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	msgs := map[error]string{
		ErrRecoveryKeyNewer:      "This recovery key was made by a newer CloudCrypt.",
		ErrRecoveryKeyTypo:       "This recovery key has a typing mistake; check it and try again.",
		ErrRecoveryKeyOtherVault: "This recovery key belongs to a different vault.",
	}
	for err, msg := range msgs {
		if err.Error() != msg {
			t.Errorf("message %q differs from the specification's %q", err, msg)
		}
	}
}

// TestRecoveryKeyCatchesSingleTypos checks that changing any one character
// of a displayed key to any other character of the alphabet is refused.
// Rules: F-140, F-141, F-144.
// Break it by: in ParseRecoveryKey, drop the Luhn test.
func TestRecoveryKeyCatchesSingleTypos(t *testing.T) {
	for range 20 {
		key, id := rkTestKey(t)
		shown := []byte(rkTestUngrouped(FormatRecoveryKey(&key, id)))
		for pos := 1; pos < RecoveryKeyLen; pos++ { // position 0 is the version
			orig := shown[pos]
			for _, c := range []byte(rkAlphabet) {
				if c == orig {
					continue
				}
				shown[pos] = c
				if rk, err := ParseRecoveryKey(string(shown)); err == nil {
					t.Fatalf("typo at %d (%c for %c) accepted as %x", pos, c, orig, rk.Key)
				}
			}
			shown[pos] = orig
		}
	}
}

// TestRecoveryKeyAdjacentSwaps checks that swapping two adjacent different
// characters is refused, for every pair of values at every position, except
// a swap of 0 with Z: Luhn mod 32 reduces 2 x 31 to 1 + 30 = 31, so the pair
// (0, Z) sums to 31 in either order. The test fails if any other swap is
// accepted, and also if a 0-Z swap is ever refused, so the residual stays
// exactly as stated.
// Rules: F-140, F-141, F-144.
// Break it by: in rkLuhnSum, multiply every value by 1.
func TestRecoveryKeyAdjacentSwaps(t *testing.T) {
	var key seal.Key
	_, id := rkTestKey(t)
	shown := []byte(rkTestUngrouped(FormatRecoveryKey(&key, id)))
	var base [RecoveryKeyLen]byte
	rkValues(string(shown), base[:])
	// Every pair of values (a, b) at every pair of adjacent positions in
	// positions 1 to 56, with the check character recomputed so the
	// original is valid; then the swap is checked against F-141.
	for pos := 1; pos+1 < rkCheckAt; pos++ {
		for a := range 32 {
			for b := range 32 {
				if a == b {
					continue
				}
				v := base
				v[pos], v[pos+1] = byte(a), byte(b)
				v[rkCheckAt] = byte((32 - rkLuhnSum(v[:rkCheckAt], 2)%32) % 32)
				v[pos], v[pos+1] = byte(b), byte(a)
				caught := rkLuhnSum(v[:], 1)%32 != 0
				residual := (a == 0 && b == 31) || (a == 31 && b == 0)
				if caught == residual {
					t.Fatalf("swap of %c and %c at %d: caught = %v", rkAlphabet[a], rkAlphabet[b], pos, caught)
				}
			}
		}
	}
	// A swap with the check character itself, on real keys.
	for range 200 {
		key, id := rkTestKey(t)
		s := []byte(rkTestUngrouped(FormatRecoveryKey(&key, id)))
		a, b := s[rkCheckAt-1], s[rkCheckAt]
		if a == b || (a == '0' && b == 'Z') || (a == 'Z' && b == '0') {
			continue
		}
		s[rkCheckAt-1], s[rkCheckAt] = b, a
		if _, err := ParseRecoveryKey(string(s)); err == nil {
			t.Fatalf("swap of the last two characters of %s accepted", s)
		}
	}
}

// TestRecoveryKeyFingerprint checks that the fingerprint is the first 20
// bits of the vault id: a change in them makes the key belong to another
// vault, and a change after them does not.
// Rules: F-139, F-146.
// Break it by: in rkFingerprintOf, take id[2] whole instead of its high
// four bits.
func TestRecoveryKeyFingerprint(t *testing.T) {
	key, id := rkTestKey(t)
	rk, err := ParseRecoveryKey(FormatRecoveryKey(&key, id))
	if err != nil {
		t.Fatal(err)
	}
	for bit := range 128 {
		other := id
		other[bit/8] ^= 0x80 >> (bit % 8)
		if got, want := rk.BelongsTo(other), bit >= 20; got != want {
			t.Errorf("bit %d of the vault id changed: BelongsTo = %v, want %v", bit, got, want)
		}
	}
	var none *RecoveryKey
	if none.BelongsTo(id) {
		t.Error("a nil key belongs to a vault")
	}
}

// TestRecoveryKeyReadBack checks the read-back of design 8.1: the typed key
// matches the shown key under any grouping, case or spacing F-143 allows, a
// different key or empty or invalid input never matches, and each group can
// be checked on its own. It is adapted from the predecessor's recovery-phrase
// test (docs/provenance.md).
// Rules: F-142, F-143.
// Break it by: in RecoveryKeyMatches, return true when both inputs read as
// zero values.
func TestRecoveryKeyReadBack(t *testing.T) {
	key, id := rkTestKey(t)
	shown := FormatRecoveryKey(&key, id)
	variants := []struct{ name, input string }{
		{"exact", shown},
		{"lower-cased", strings.ToLower(shown)},
		{"dashes to spaces", strings.ReplaceAll(shown, "-", " ")},
		{"ungrouped", rkTestUngrouped(shown)},
		{"surrounding spaces and tabs", "   " + shown + "\t"},
	}
	for _, v := range variants {
		if !RecoveryKeyMatches(shown, v.input) {
			t.Errorf("read-back %s (%q) does not match", v.name, v.input)
		}
	}
	otherKey, _ := rkTestKey(t)
	other := FormatRecoveryKey(&otherKey, id)
	if RecoveryKeyMatches(shown, other) {
		t.Error("a different key matches")
	}
	for _, bad := range []string{"", "    ", "----", "!!!", shown + "\n", rkTestUngrouped(shown)[:57]} {
		if RecoveryKeyMatches(shown, bad) {
			t.Errorf("read-back %q matches", bad)
		}
	}
	groups := strings.Split(shown, "-")
	for i, g := range groups {
		if !RecoveryGroupMatches(shown, i, " "+strings.ToLower(g)+" ") {
			t.Errorf("group %d (%s) does not match itself", i, g)
		}
		if RecoveryGroupMatches(shown, i, "") {
			t.Errorf("an empty read-back of group %d matches", i)
		}
	}
	otherGroups := strings.Split(other, "-")
	for i := 1; i < 14; i++ {
		if groups[i] != otherGroups[i] && RecoveryGroupMatches(shown, i, otherGroups[i]) {
			t.Errorf("group %d of another key matches", i)
		}
	}
	for _, i := range []int{-1, 15} {
		if RecoveryGroupMatches(shown, i, groups[0]) {
			t.Errorf("group %d, which does not exist, matches", i)
		}
	}
}
