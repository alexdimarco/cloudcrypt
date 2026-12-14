// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package names

import (
	"strconv"
	"strings"
	"testing"
)

// TestPortable exercises every Windows rule of Portable (design 6.5): each
// illegal row must be rejected and each legal row accepted. A table that
// asserted nothing on some rows would pass vacuously, so every row is
// checked, and the error of an illegal row must name the PortableForm
// suggestion (the fix).
// Break it by: in Portable, return nil before the reserved-stem check.
func TestPortable(t *testing.T) {
	illegal := []struct {
		name string
		want string // fragment the error must contain
	}{
		{"a<b", "<"},
		{"a>b", ">"},
		{"a:b.txt", ":"},
		{`a"b`, `"`},
		{"a|b", "|"},
		{"a?b", "?"},
		{"a*b", "*"},
		{`a\b`, `\`},
		{"a\x00b", "control character"},
		{"a\x1fb", "control character"},
		{"a\x7fb", "control character"},
		{"name.", "trailing"},
		{"name ", "trailing"},
		{"CON", "reserved device name"},
		{"con", "reserved device name"},
		{"CON.txt", "reserved device name"},
		{"nul", "reserved device name"},
		{"PRN", "reserved device name"},
		{"AUX", "reserved device name"},
		{"COM1", "reserved device name"},
		{"lpt9.log", "reserved device name"},
		{"COM0", "reserved device name"}, // Microsoft's naming page lists COM0 and LPT0; reserving them is the safe direction
		{"lpt0.txt", "reserved device name"},
		{"COM\u00b9", "reserved device name"},
		{"lpt\u00b3.txt", "reserved device name"},
		{"CON .txt", "reserved device name"},
		{"nul  .log", "reserved device name"},
		{"a\xff", "UTF-8"},
		{"\xfe.txt", "UTF-8"},
		{"", "empty"},
	}
	for _, tc := range illegal {
		err := Portable(tc.name)
		if err == nil {
			t.Errorf("Portable(%q) = nil, want rejection", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Portable(%q) error %q does not mention %q", tc.name, err.Error(), tc.want)
		}
		// The fix names a form that itself passes, so the suggestion is actionable.
		s := PortableForm(tc.name)
		if Portable(s) != nil {
			t.Errorf("portable form %q of %q is itself not portable", s, tc.name)
		}
		if !strings.Contains(err.Error(), "use "+strconv.Quote(s)) {
			t.Errorf("Portable(%q) error %q does not suggest %q", tc.name, err.Error(), s)
		}
	}

	legal := []string{
		"file.txt",
		"12-30 standup.txt",
		"console.txt", // stem "console" is not the reserved "CON"
		"a.CON",       // stem is "a", extension is not checked
		"CONsole",
		"a b c.txt",
		"_CON",
		"caf\u00e9",
		"a\ufffd",    // U+FFFD itself is valid UTF-8 and Windows creates it
		"COM4\u00b9", // the stem is not COM followed by one digit
	}
	for _, name := range legal {
		if err := Portable(name); err != nil {
			t.Errorf("Portable(%q) = %v, want nil", name, err)
		}
	}
}

// TestPortableMessages checks that Portable's errors describe creating a
// name on Windows, and do not speak of restoring or exporting it: Portable
// is used when a name is materialized.
// Break it by: in Portable, word the reserved-name error "cannot be restored
// on Windows".
func TestPortableMessages(t *testing.T) {
	for _, name := range []string{"", "a:b", `a\b`, "a\x01", "x.", "CON"} {
		err := Portable(name)
		if err == nil {
			t.Errorf("Portable(%q) = nil, want rejection", name)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "Windows") {
			t.Errorf("Portable(%q) error %q does not name Windows", name, msg)
		}
		for _, old := range []string{"restore", "export"} {
			if strings.Contains(msg, old) {
				t.Errorf("Portable(%q) error %q uses the word %q", name, msg, old)
			}
		}
	}
}

// TestPortableForm pins the exact mapping to the nearest Windows-accepted
// name (design 6.5): illegal and control characters, backslash included,
// become '_', trailing dots and spaces are trimmed, reserved stems gain a
// leading '_', each byte that is not valid UTF-8 becomes '_', and an
// all-illegal name collapses to "_".
// Break it by: in PortableForm, drop the reserved-stem prefix.
func TestPortableForm(t *testing.T) {
	cases := map[string]string{
		"a:b.txt":   "a_b.txt",
		"a<b>c":     "a_b_c",
		"a|b?c*":    "a_b_c_",
		"a\x00b":    "a_b",
		`a\b`:       "a_b",
		`\`:         "_",
		`a\.`:       "a_",
		"name.":     "name",
		"name ":     "name",
		"name. .":   "name",
		"CON":       "_CON",
		"con":       "_con",
		"CON.txt":   "_CON.txt",
		"COM1.":     "_COM1",
		"CON .txt":  "_CON .txt",
		"COM\u00b2": "_COM\u00b2",
		"a\xff":     "a_",
		"a\xfe":     "a_",
		"\xff\xfe":  "__",
		"a\ufffd":   "a\ufffd",
		"...":       "_",
		"":          "_",
		"ok.txt":    "ok.txt",
	}
	for in, want := range cases {
		if got := PortableForm(in); got != want {
			t.Errorf("PortableForm(%q) = %q, want %q", in, got, want)
		}
	}
}
