// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package names

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// portableIllegalChars are the printable characters Windows forbids in a file
// name. A name carrying any of them cannot be created as is on Windows even
// though Linux and macOS accept it (design 6.5). ':' is the most dangerous: a
// colon that reaches a Windows path opens an alternate data stream of an
// otherwise-empty file, so a name is never materialized on Windows with one.
// '\' is a path separator on Windows, so a name holding one would land in
// another folder.
const portableIllegalChars = `<>:"|?*\`

// reservedStems are the Windows reserved device names. A name whose stem
// (the part before the first '.') equals one of these, with or without an
// extension, e.g. both "CON" and "CON.txt", cannot be created on Windows. The
// check is case-insensitive. COM0 to COM9 and LPT0 to LPT9 are reserved, as
// are COM and LPT followed by a superscript digit one, two or three. COM0 and
// LPT0 are included because Microsoft's file-naming guidance lists them
// [recall]; reserving a name only costs a rename when it is materialized.
var reservedStems = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
	for i := 0; i <= 9; i++ {
		m[fmt.Sprintf("COM%d", i)] = true
		m[fmt.Sprintf("LPT%d", i)] = true
	}
	for _, d := range []string{"\u00b9", "\u00b2", "\u00b3"} {
		m["COM"+d] = true
		m["LPT"+d] = true
	}
	return m
}()

// isReservedStem reports whether a name's stem is a Windows reserved device
// name. The stem is the portion before the first '.', without trailing
// spaces, so "CON.txt" and "CON .txt" are reserved but "console.txt" is not.
func isReservedStem(segment string) bool {
	stem := segment
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	return reservedStems[strings.ToUpper(strings.TrimRight(stem, " "))]
}

// Portable reports why a single name cannot be created as is on Windows, or
// nil if it can. It rejects the Windows-illegal characters <>:"|?* and the
// separator '\', control characters 0x00-0x1F and 0x7F, bytes that are not
// valid UTF-8 (Windows would turn each into U+FFFD, so different names would
// become one file), a trailing '.' or ' ', the reserved device stems (CON PRN
// AUX NUL COM0-COM9 LPT0-LPT9, and COM and LPT with a superscript 1, 2 or 3,
// with or without an extension and with or without spaces before it), and the
// empty name. The returned error names the offending character or rule and,
// as the fix, the name PortableForm gives.
//
// Portable is a check for materializing a name on Windows, not a rule for
// storing one: a valid Linux name is never refused at write time, and a name
// that fails here is renamed only where it is materialized, with the original
// name kept in the record (design 6.5). Bidirectional-override characters and
// length limits, which design 7.6 also gives the one name sanitiser, are not
// handled here; they belong to that sanitiser, which is not written yet and
// will build on Portable and PortableForm.
func Portable(name string) error {
	if name == "" {
		return fmt.Errorf("an empty name cannot be created on Windows; use %q", PortableForm(name))
	}
	for i := 0; i < len(name); {
		r, size := utf8.DecodeRuneInString(name[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("the byte %#x in %q is not valid UTF-8 and cannot be created as is on Windows; use %q", name[i], name, PortableForm(name))
		}
		i += size
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("the control character %#U in %q cannot be created on Windows; use %q", r, name, PortableForm(name))
		}
		if strings.ContainsRune(portableIllegalChars, r) {
			return fmt.Errorf("the character %q in %q cannot be created on Windows; use %q", string(r), name, PortableForm(name))
		}
	}
	if last := name[len(name)-1]; last == '.' || last == ' ' {
		return fmt.Errorf("a trailing %q in %q cannot be created on Windows; use %q", string(rune(last)), name, PortableForm(name))
	}
	if isReservedStem(name) {
		return fmt.Errorf("%q is a reserved device name on Windows; use %q", name, PortableForm(name))
	}
	return nil
}

// PortableForm maps a name that fails Portable to the nearest name Windows
// accepts: every illegal or control character, '\' included, and each byte
// that is not valid UTF-8 becomes '_', trailing dots and spaces are trimmed,
// and a reserved stem gains a leading '_'. The result is always a non-empty name that passes Portable; a name made
// up entirely of illegal or trimmed characters collapses to "_". A name that
// already passes is returned unchanged. It never appends a disambiguating
// suffix: when two names map to the same form in one folder, telling them
// apart is the caller's job.
func PortableForm(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); {
		r, size := utf8.DecodeRuneInString(name[i:])
		i += size
		if r == utf8.RuneError && size == 1 || r < 0x20 || r == 0x7f || strings.ContainsRune(portableIllegalChars, r) {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimRight(b.String(), ". ")
	if out == "" {
		out = "_"
	}
	if isReservedStem(out) {
		out = "_" + out
	}
	return out
}
