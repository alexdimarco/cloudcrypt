// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"cmp"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// marks is n combining acute accents, U+0301.
func marks(n int) string { return strings.Repeat("́", n) }

// TestCollisionKey checks the collision key of F-209 on the rule's own
// examples, and on what its three steps say: a byte that does not begin a
// well-formed UTF-8 character (a surrogate's or an overlong encoding, one
// above U+10FFFF, a cut sequence) stays in place on its own, while U+FFFD
// is a character; each stretch is decomposed before it is folded, so U+01F0
// becomes J and U+030C; each character becomes its fold class's smallest
// member that is not a nonspacing mark; and U+034F goes where the rule's
// two examples put it, before the 31st U+0301 after "a" and before the 30th
// after U+AC00, whose L V decomposition ends in a non-starter.
// Rules: F-209.
// Break it by: in tree_test.go, make foldRep count no character as a
// nonspacing mark (set mn and bestMn to false), so U+0345, the smallest
// member of its fold class, keeps itself.
func TestCollisionKey(t *testing.T) {
	for _, c := range []struct{ name, key string }{
		{"Readme.TXT", "README.TXT"},
		{"README.txt", "README.TXT"},
		{"é", "É"},
		{"é", "É"},
		{"k", "K"}, {"K", "K"}, {"K", "K"},
		{"ͅ", "Ι"},
		{"ß", "ß"}, {"ẞ", "ß"}, {"ss", "SS"},
		{"ς", "Σ"}, {"ϑ", "Θ"},
		{"ǰ", "J̌"}, // decomposed first: its own fold class holds only itself
		{"a\xffb", "A\xffB"},
		{"\xed\xa0\x80", "\xed\xa0\x80"},
		{"\xc0\xaf", "\xc0\xaf"},
		{"\xf4\x90\x80\x80", "\xf4\x90\x80\x80"},
		{"x\xe2\x82y", "X\xe2\x82Y"},
		{"\xef\xbf\xbd", "\xef\xbf\xbd"},
		{"a\xff́", "A\xff́"},
		{"a" + marks(30), "A" + marks(30)},
		{"a" + marks(31), "A" + marks(30) + "͏́"},
		{"가" + marks(29), "가" + marks(29)},
		{"가" + marks(30), "가" + marks(29) + "͏́"},
	} {
		if got := string(collisionKey([]byte(c.name))); got != c.key {
			t.Errorf("collisionKey(%+q) = %+q, want %+q", c.name, got, c.key)
		}
	}
}

// TestCollisionKeyFromWords checks the words of F-209 that say where NFD
// inserts U+034F against norm.NFD, which the rule names as what computes
// it: nfdWords inserts it by the rule's count of non-starters, decided on
// the characters as they stand, with lead and trail from each character's
// NFKD, then decomposes and orders the marks. Both must give the same
// characters, alone and inside the collision key, on every code point that
// decomposes or is a non-starter, on a sample of the others, each before
// and after runs of U+0301, and on random strings of such characters, long
// runs of marks and stray bytes. Under Unicode 15.0.0, the characters of
// class 0 that are non-starters must be the 72 the rule lists.
// Rules: F-209.
// Break it by: in collision_test.go, make nfdWords insert U+034F only when
// the count plus the lead is more than 31.
func TestCollisionKeyFromWords(t *testing.T) {
	if norm.Version == "15.0.0" {
		want := specClassZeroNonStarters(t)
		var got []rune
		for r := rune(0); r <= utf8.MaxRune; r++ {
			if p := norm.NFC.PropertiesString(string(r)); utf8.ValidRune(r) && p.CCC() == 0 && p.LeadCCC() == 0 && !p.BoundaryBefore() {
				got = append(got, r)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("the class-0 non-starters of the norm tables, %U, are not the %d the rule lists, %U", got, len(want), want)
		}
	}

	same := func(s string) {
		t.Helper()
		if got, want := nfdWords(s), norm.NFD.String(s); utf8.ValidString(s) && got != want { // stray bytes never reach NFD
			t.Fatalf("NFD of %+q: the rule's words give %+q, norm.NFD gives %+q", s, got, want)
		}
		if got, want := collisionKeyWith([]byte(s), nfdWords), collisionKey([]byte(s)); string(got) != string(want) {
			t.Fatalf("collision key of %+q: the rule's words give %+q, collisionKey gives %+q", s, got, want)
		}
	}
	var pool []rune // the characters the random strings draw from
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		c := string(r)
		lead, trail := leadTrail(r)
		if norm.NFKD.String(c) == c && lead == 0 && trail == 0 && r%61 != 0 {
			continue
		}
		if lead+trail > 0 || r < 0x80 || r%7 == 0 {
			pool = append(pool, r)
		}
		for _, s := range []string{c, c + marks(29), c + marks(30), c + marks(31), "a" + marks(29) + c, "a" + marks(30) + c, marks(31) + c + marks(1)} {
			same(s)
		}
	}
	rnd := rand.New(rand.NewPCG(209, 15))
	for range 20000 {
		var b strings.Builder
		for range 1 + rnd.IntN(12) {
			switch rnd.IntN(4) {
			case 0:
				b.WriteString(marks(rnd.IntN(40)))
			case 1:
				b.WriteByte(byte(0x80 + rnd.IntN(0x80))) // a stray byte, or the start of a character the next bytes may end
			default:
				b.WriteRune(pool[rnd.IntN(len(pool))])
			}
		}
		same(b.String())
	}
}

// specClassZeroNonStarters reads from F-209 the characters of class 0 that
// are non-starters under Unicode 15.0.0, the 72 it lists.
func specClassZeroNonStarters(t *testing.T) []rune {
	t.Helper()
	spec, err := os.ReadFile(filepath.Join("..", "..", "docs", "format-spec.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(spec), "are non-starters by the second test are these 72: ")
	list, _, _ = strings.Cut(list, "; every other character is a starter")
	if !ok {
		t.Fatal("F-209 no longer lists the 72 characters of class 0 that are non-starters")
	}
	var out []rune
	for _, m := range regexp.MustCompile(`U\+([0-9A-F]{4,6})(?: to U\+([0-9A-F]{4,6}))?`).FindAllStringSubmatch(list, -1) {
		from, err := strconv.ParseInt(m[1], 16, 32)
		to := from
		if err == nil && m[2] != "" {
			to, err = strconv.ParseInt(m[2], 16, 32)
		}
		if err != nil {
			t.Fatal(err)
		}
		for r := from; r <= to; r++ {
			out = append(out, rune(r))
		}
	}
	slices.Sort(out)
	if len(out) != 72 {
		t.Fatalf("read %d characters from F-209's list, want 72", len(out))
	}
	return out
}

// nfdWords is NFD as F-209's words describe it. U+034F is inserted among
// the characters by a count of non-starters, decided on the characters as
// they stand, in order; then each character is fully decomposed, and each
// run of characters whose canonical combining class is not 0 is put in
// order of class, keeping the order of equal classes. The build's tables
// give each character's decompositions, class and NFC_Quick_Check.
func nfdWords(s string) string {
	var out []rune
	count := 0
	for _, c := range s {
		lead, trail := leadTrail(c)
		switch {
		case lead == 0:
			count = trail
		case count+lead > 30:
			out = append(out, 0x034f)
			count = lead
		default:
			count += lead
		}
		out = append(out, decomposed(c)...)
	}
	for i := 0; i < len(out); {
		j := i
		for j < len(out) && classOf(out[j]) != 0 {
			j++
		}
		slices.SortStableFunc(out[i:j], func(a, b rune) int { return cmp.Compare(classOf(a), classOf(b)) })
		i = max(j, i+1)
	}
	return string(out)
}

// wordsCache keeps what nfdWords looks up for each character.
var wordsCache = map[rune]struct {
	lead, trail int
	nfd         []rune
}{}

// leadTrail returns the lead and trail of F-209: the numbers of
// non-starters before the first starter and after the last starter of the
// character's NFKD, both its whole length when it holds no starter. A
// non-starter here is a character, which has no decomposition, whose
// class is not 0 or whose NFC_Quick_Check is Maybe; the norm package says
// so by its NFC boundary.
func leadTrail(c rune) (lead, trail int) {
	e, ok := wordsCache[c]
	if !ok {
		d := []rune(norm.NFKD.String(string(c)))
		nonStarter := func(r rune) bool { return !norm.NFC.PropertiesString(string(r)).BoundaryBefore() }
		first := slices.IndexFunc(d, func(r rune) bool { return !nonStarter(r) })
		e.lead, e.trail = len(d), len(d)
		if first >= 0 {
			last := len(d) - 1
			for nonStarter(d[last]) {
				last--
			}
			e.lead, e.trail = first, len(d)-1-last
		}
		e.nfd = []rune(norm.NFD.String(string(c)))
		wordsCache[c] = e
	}
	return e.lead, e.trail
}

// decomposed is a character's full canonical decomposition.
func decomposed(c rune) []rune {
	leadTrail(c)
	return wordsCache[c].nfd
}

// classOf is a character's canonical combining class.
func classOf(r rune) uint8 { return norm.NFD.PropertiesString(string(r)).CCC() }
