// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import "testing"

// TestObjectID checks the object id against published SHA-256 values: the
// first 16 bytes of the SHA-256 of the exact bytes, written as 32
// lower-case hex characters, with the first two as the shard folder.
// Rules: F-012, F-013, F-014.
// Break it by: in ObjectIDOf, take the last 16 bytes of the hash, or write
// String with upper-case hex.
func TestObjectID(t *testing.T) {
	cases := []struct{ in, hash32, shard string }{
		// SHA-256("") = e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 ...
		{"", "e3b0c44298fc1c149afbf4c8996fb924", "e3"},
		// SHA-256("abc") = ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 ...
		{"abc", "ba7816bf8f01cfea414140de5dae2223", "ba"},
	}
	for _, c := range cases {
		id := ObjectIDOf([]byte(c.in))
		if id.String() != c.hash32 || id.Shard() != c.shard {
			t.Errorf("ObjectIDOf(%q) = %s, shard %q; want %s, %q", c.in, id, id.Shard(), c.hash32, c.shard)
		}
		back, ok := ParseHash32(c.hash32)
		if !ok || back != id {
			t.Errorf("ParseHash32(%q) = %s, %v; want %s", c.hash32, back, ok, id)
		}
	}
}

// TestParseHash32Strict checks that only exactly 32 lower-case hex
// characters parse, so a name with upper-case hex, another length or any
// other character does not fit its pattern and is read by content instead.
// Rules: F-012, F-018, F-019.
// Break it by: in ParseHash32, use encoding/hex.DecodeString, which also
// accepts upper-case hex.
func TestParseHash32Strict(t *testing.T) {
	const good = "0123456789abcdef0123456789abcdef"
	if id, ok := ParseHash32(good); !ok || id.String() != good {
		t.Fatalf("ParseHash32(%q) = %s, %v", good, id, ok)
	}
	for _, s := range []string{
		"",
		good[:31],
		good + "0",
		"0123456789ABCDEF0123456789abcdef",
		"0123456789abcdeg0123456789abcdef",
		"0123456789abcdef0123456789abcde ",
		"0123456789abcdef0123456789abcdé",
		"+123456789abcdef0123456789abcdef",
	} {
		if id, ok := ParseHash32(s); ok || id != (ObjectID{}) {
			t.Errorf("ParseHash32(%q) = %s, %v; want refused with the zero id", s, id, ok)
		}
	}
}
