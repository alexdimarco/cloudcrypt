// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package names

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ProfileID is the names-profile id a key file records (design 6.3, 6.5). It
// pins the rules this package applies: NFC from golang.org/x/text/unicode/norm,
// simple case folding from the standard library's unicode.SimpleFold applied
// to the NFD form (CollisionKey), and the Windows rules of Portable and
// PortableForm. It does not pin a Unicode version. The vendored norm package
// carries two table sets and the Go toolchain picks one by build tag
// (Unicode 15.0.0 below Go 1.27, Unicode 17.0.0 from Go 1.27), and
// unicode.SimpleFold follows the toolchain's own tables. So two builds with
// different Go versions can give different keys under the same id. This is
// the residual design 6.5 states: a collision decision, and so a rendered
// name, can differ, but never data. A change to any of the rules takes a new
// id; an id is never reused.
const ProfileID = 1

// UnicodeTables names the Unicode versions of the tables CollisionKey uses,
// as "norm <version>, unicode <version>": the norm package's, for the NFD
// form, which the Go toolchain picks by build tag (norm.Version), and the
// standard library's, which unicode.SimpleFold and the Mn category follow
// (unicode.Version). ProfileID does not pin them, so two builds can give
// different keys under one id. A cache of collision keys, such as the
// tree's (design M2 6.2), records this string beside ProfileID and is
// rebuilt when either differs.
func UnicodeTables() string {
	return "norm " + norm.Version + ", unicode " + unicode.Version
}

// NFC returns name in Unicode Normalization Form C, the composed form in
// which names are stored (design 6.5). Bytes that are not valid UTF-8 are
// kept as they are.
func NFC(name string) string {
	return normalize(norm.NFC, name)
}

// normalize returns s in form f. A byte that is not valid UTF-8 is kept as
// it is and treated as a boundary: the valid stretches between such bytes
// are normalised one by one. The norm package alone does not do this; after
// a stray lead byte it can leave the next rune unnormalised, so that
// "\xf3" followed by the Angstrom sign kept its sign under NFD.
func normalize(f norm.Form, s string) string {
	if utf8.ValidString(s) {
		return f.String(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		n := 0
		for n < len(s) {
			r, size := utf8.DecodeRuneInString(s[n:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			n += size
		}
		b.WriteString(f.String(s[:n]))
		if n < len(s) {
			b.WriteByte(s[n])
			n++
		}
		s = s[n:]
	}
	return b.String()
}

// CollisionKey returns the key under which name collides with other names in
// one folder: two names with equal keys would be the same file on a
// case-insensitive or normalisation-insensitive file system. Both nodes are
// still kept; how the second one is rendered is decided elsewhere (design
// 6.5).
//
// The key is the canonical decomposition (NFD) of the name, with each rune
// replaced by the smallest rune of its unicode.SimpleFold orbit that is not
// a combining mark (foldRune), then put back into canonical order. The
// folding is simple, one rune to one rune, so the sharp s U+00DF does not
// match "ss". A name and its NFC form decompose alike, so they share a key.
//
// The decomposed form is used rather than NFC because folding a composed
// name can create a pair that NFC composes: folding "i" + combining dot above
// gives "I" + combining dot above, which NFC turns into U+0130, so the key of
// a key would differ from the key. In the decomposed form nothing recomposes,
// so the key is idempotent; TestCollisionKeyFoldKeepsNFD checks the per-rune
// fact this rests on over every code point. The second decomposition puts
// combining marks back in canonical order in case folding changes a mark's
// combining class. With the current tables none does, since U+0345 folds to
// the letter Iota, so that step is a guard. Bytes that are not valid UTF-8
// are kept as they are and split the name as normalize describes.
//
// Known gap, not yet checked on a machine: a case-insensitive file system
// may treat as one file a pair whose keys differ, which is the dangerous
// direction, since one node would then be written over the other. Candidates
// are the dotless i U+0131 against "I" (unicode.ToUpper maps it to 'I' while
// its simple fold orbit holds only itself) and "ß" against "SS", if APFS
// compares with full case folding. Both wait for a check on Windows and on a
// case-insensitive APFS volume.
func CollisionKey(name string) string {
	return normalize(norm.NFD, foldRunes(normalize(norm.NFD, name)))
}

// foldRunes replaces each rune of s by foldRune's result, keeping bytes that
// are not valid UTF-8 as they are.
func foldRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			b.WriteString(s[:size])
		} else {
			b.WriteRune(foldRune(r))
		}
		s = s[size:]
	}
	return b.String()
}

// foldRune returns the smallest rune in r's unicode.SimpleFold orbit that
// is not a combining mark, so all the case variants of a letter map to one
// rune: 'k', 'K' and the Kelvin sign U+212A all give 'K'. Combining marks
// are passed over because the orbit of Iota holds the combining iota
// subscript U+0345, its smallest rune; picking it would turn every Iota into
// a combining mark that canonical reordering then moves among the other
// marks, so that Iota with tonos U+038A and an acute before an Iota shared a
// key. An orbit made only of combining marks would give its smallest rune.
func foldRune(r rune) rune {
	best := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if foldsBefore(f, best) {
			best = f
		}
	}
	return best
}

// foldsBefore reports whether foldRune prefers a to b: a rune that is not a
// combining mark (category Mn) comes before one that is, and otherwise the
// smaller rune comes first.
func foldsBefore(a, b rune) bool {
	if am, bm := unicode.Is(unicode.Mn, a), unicode.Is(unicode.Mn, b); am != bm {
		return bm
	}
	return a < b
}

// The reasons ValidSegment gives.
var (
	errEmpty = errors.New("an empty name cannot be stored")
	errDot   = errors.New(`the name "." cannot be stored`)
	errDots  = errors.New(`the name ".." cannot be stored`)
	errSlash = errors.New(`a name cannot hold "/", the path separator`)
	errNUL   = errors.New("a name cannot hold a NUL byte")
)

// ValidSegment reports whether name can be stored as one name in a folder.
// It refuses only what no Linux file system accepts as a single name: the
// empty name, "." and "..", any '/', and NUL. Everything else is accepted,
// so a valid Linux name is never refused at write time; names that Windows
// or macOS cannot hold are renamed only when materialized (Portable,
// PortableForm; design 6.5).
func ValidSegment(name string) error {
	switch {
	case name == "":
		return errEmpty
	case name == ".":
		return errDot
	case name == "..":
		return errDots
	case strings.IndexByte(name, '/') >= 0:
		return errSlash
	case strings.IndexByte(name, 0) >= 0:
		return errNUL
	}
	return nil
}
