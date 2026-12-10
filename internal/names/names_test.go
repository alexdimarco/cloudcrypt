// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package names

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// TestNFC checks that NFC composes a decomposed name and leaves a name that
// is already composed unchanged (design 6.5: stored names are NFC).
// Break it by: make NFC return its argument unchanged.
func TestNFC(t *testing.T) {
	cases := []struct{ in, want string }{
		{"cafe\u0301", "caf\u00e9"},          // e + combining acute becomes U+00E9
		{"caf\u00e9", "caf\u00e9"},           // already NFC
		{"plain.txt", "plain.txt"},           // ASCII is NFC
		{"\u212a", "K"},                      // the Kelvin sign is a singleton: NFC is K
		{"A\u030a", "\u00c5"},                // A + ring above becomes U+00C5
		{"\u1100\u1161", "\uac00"},           // Hangul jamo compose
		{"", ""},                             // empty stays empty
		{"1\u0323\u0307", "1\u0323\u0307"},   // marks in canonical order, no precomposed form
		{"1\u0307\u0323", "1\u0323\u0307"},   // marks reordered by combining class
		{"e\u0301\u0301", "\u00e9\u0301"},    // only the first acute composes
		{"\u00e9\u0301", "\u00e9\u0301"},     // already NFC
		{"A\u0301", "\u00c1"},                // A + acute becomes U+00C1
		{"\u1e9b\u0323", "\u1e9b\u0323"},     // long s with dot above, then dot below: NFC keeps it
		{"\u0344", "\u0308\u0301"},           // a composition exclusion decomposes
		{"\u2126", "\u03a9"},                 // the Ohm sign becomes Omega
		{"\u212b", "\u00c5"},                 // the Angstrom sign becomes U+00C5
		{"\ufb01", "\ufb01"},                 // a compatibility ligature is left alone (not NFKC)
		{"\u00bd", "\u00bd"},                 // so is a vulgar fraction
		{"\u00e9t\u00e9", "\u00e9t\u00e9"},   // two composed letters
		{"e\u0301te\u0301", "\u00e9t\u00e9"}, // two decomposed letters
		{"a\xffb", "a\xffb"},                 // invalid bytes are kept
		{"\xf3\u212b", "\xf3\u00c5"},         // a stray lead byte does not stop the next rune normalising
	}
	for _, tc := range cases {
		if got := NFC(tc.in); got != tc.want {
			t.Errorf("NFC(%+q) = %+q, want %+q", tc.in, got, tc.want)
		}
	}
}

// TestCollisionKey checks that names a case-insensitive or
// normalisation-insensitive file system would treat as the same file share a
// collision key, that different names do not, and that the key is idempotent
// (design 6.5).
// Break it by: in foldRunes, write each rune unchanged instead of
// foldRune's result, or let foldRune pick a combining mark (U+0345 for
// Iota).
func TestCollisionKey(t *testing.T) {
	same := [][2]string{
		{"Readme.TXT", "readme.txt"},
		{"README.txt", "readme.TXT"},
		{"K", "\u212a"},                              // Latin K and the Kelvin sign
		{"k", "\u212a"},                              // lower-case k and the Kelvin sign
		{"cafe\u0301", "caf\u00e9"},                  // NFD and NFC forms
		{"CAFE\u0301", "caf\u00e9"},                  // case and normalisation at once
		{"\u00c5ngstr\u00f6m", "\u212bNGSTR\u00d6M"}, // U+00C5 and the Angstrom sign
		{"\u03a3\u03b1\u03c2", "\u03c3\u0391\u03a3"}, // Greek final sigma, sigma, capital sigma
		{"stra\u00dfe", "STRA\u1e9eE"},               // sharp s and capital sharp S (simple fold)
		{"\u017fun", "SUN"},                          // long s folds with s and S
		{"i\u0307", "\u0130"},                        // i + dot above, and I with dot above
		{"W\u030a", "\u1e98"},                        // W + ring above, and w with ring above
		{"\xf3\u212b", "\xf3\u00c5"},                 // found by FuzzCollisionKey: a stray lead byte, then the Angstrom sign
		{"\u0345", "\u0399"},                         // the combining iota subscript folds with capital Iota
		{"\u1fbe", "\u03b9"},                         // so do the Greek prosgegrammeni and small iota
		{"\u03b1\u03b9", "\u1fb3"},                   // alpha iota and alpha with ypogegrammeni, as full case folding has it
	}
	for _, p := range same {
		a, b := CollisionKey(p[0]), CollisionKey(p[1])
		if a != b {
			t.Errorf("CollisionKey(%+q) = %+q, CollisionKey(%+q) = %+q, want equal", p[0], a, p[1], b)
		}
	}

	different := [][2]string{
		{"a.txt", "b.txt"},
		{"file", "file "},
		{"cafe", "caf\u00e9"},
		{"strasse", "stra\u00dfe"}, // full folding would equate these; simple folding does not
		{"\ufb01le", "file"},       // a ligature is not its letters (NFC, not NFKC)
		{"a\xffb", "a\xfeb"},       // invalid bytes are kept as they are
		{"", " "},
		{"\u038a", "\u0301\u0399"}, // Iota with tonos, and an acute before Iota: Iota is no combining mark in the key
	}
	for _, p := range different {
		a, b := CollisionKey(p[0]), CollisionKey(p[1])
		if a == b {
			t.Errorf("CollisionKey(%+q) = CollisionKey(%+q) = %+q, want different", p[0], p[1], a)
		}
	}

	for _, name := range []string{
		"Readme.TXT", "\u212a", "cafe\u0301", "\u03b1\u03b9", "I\u0307", "i\u0307",
		"\u1fbc", "\u0345", "x\u0345\u0301", "a\xffb", "", "\u03af",
	} {
		k := CollisionKey(name)
		if k2 := CollisionKey(k); k2 != k {
			t.Errorf("CollisionKey(%+q) = %+q, but CollisionKey of that = %+q, want idempotent", name, k, k2)
		}
	}
}

// TestCollisionKeyFoldKeepsNFD checks, over every code point that NFD
// leaves unchanged, that the rune foldRune picks for it (the smallest rune of
// its simple fold orbit) is also unchanged by NFD, and that foldRune gives
// the same rune again for its own result. Together these make CollisionKey
// idempotent: folding a decomposed name never brings in a rune that NFD
// would split, so normalising again only reorders combining marks.
// Break it by: in foldRune, return the largest rune of the orbit instead of
// the smallest (the orbit of K then gives the Kelvin sign, which NFD
// changes to K).
func TestCollisionKeyFoldKeepsNFD(t *testing.T) {
	checked := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || norm.NFD.String(string(r)) != string(r) {
			continue
		}
		checked++
		f := foldRune(r)
		if s := string(f); norm.NFD.String(s) != s {
			t.Errorf("foldRune(%U) = %U, which NFD changes to %+q", r, f, norm.NFD.String(s))
		}
		if ff := foldRune(f); ff != f {
			t.Errorf("foldRune(%U) = %U, but foldRune(%U) = %U", r, f, f, ff)
		}
	}
	if checked < 1_000_000 {
		t.Errorf("checked %d code points, want over 1,000,000", checked)
	}
}

// TestValidSegment checks the stored-name rule: "", ".", "..", any '/' and
// NUL are refused, and nothing else, so a valid Linux name is never refused
// at write time (design 6.5).
// Break it by: in ValidSegment, drop the check for "..".
func TestValidSegment(t *testing.T) {
	refused := []struct{ name, want string }{
		{"", "empty"},
		{".", `"."`},
		{"..", `".."`},
		{"a/b", "/"},
		{"/", "/"},
		{"a/", "/"},
		{"a\x00b", "NUL"},
		{"\x00", "NUL"},
	}
	for _, tc := range refused {
		err := ValidSegment(tc.name)
		if err == nil {
			t.Errorf("ValidSegment(%q) = nil, want refusal", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ValidSegment(%q) error %q does not mention %q", tc.name, err.Error(), tc.want)
		}
	}

	accepted := []string{
		"a:b", "trailing.", "trailing ", "CON", "con.txt", `a\b`, `\`, "...", ". ",
		"a<b>c", "a|b?c*", "a\x01b", "\x7f", " ", ".hidden", "caf\u00e9", "cafe\u0301",
		"a\xffb", strings.Repeat("x", 1000),
	}
	for _, name := range accepted {
		if err := ValidSegment(name); err != nil {
			t.Errorf("ValidSegment(%q) = %v, want nil", name, err)
		}
	}
}

// TestProfileID pins the names-profile id a key file records (design 6.3,
// 6.5). Changing what the profile means must change the id, never reuse it.
// Break it by: set ProfileID to 0.
func TestProfileID(t *testing.T) {
	if ProfileID != 1 {
		t.Errorf("ProfileID = %d, want 1", ProfileID)
	}
}

// TestUnicodeTables checks that UnicodeTables names the Unicode version of
// each table set CollisionKey uses, each beside its own label: the norm
// package's, which the Go toolchain picks by build tag, and the standard
// library's, which unicode.SimpleFold and the Mn category follow. So a
// change of either changes the string a cache of collision keys records
// (design M2 6.2), and the two cannot be mistaken for each other.
// Break it by: leave unicode.Version out of UnicodeTables.
func TestUnicodeTables(t *testing.T) {
	got := UnicodeTables()
	for _, want := range []string{"norm " + norm.Version, "unicode " + unicode.Version} {
		if !strings.Contains(got, want) {
			t.Errorf("UnicodeTables() = %q, which does not name %q", got, want)
		}
	}
	if again := UnicodeTables(); again != got {
		t.Fatalf("UnicodeTables() gave %q, then %q", got, again)
	}
}
