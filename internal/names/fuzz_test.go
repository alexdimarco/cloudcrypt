// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package names

import "testing"

// FuzzCollisionKey checks that CollisionKey never panics, is idempotent, and
// gives the same key for a name and for its NFC form (design 6.5, 11.2).
// Break it by: in CollisionKey, fold the name before decomposing it (drop
// the inner normalize call; the seed "\u1fbc" then gives U+03B1 U+0345,
// whose own key is U+0391 U+0399).
func FuzzCollisionKey(f *testing.F) {
	for _, s := range []string{
		"", "Readme.TXT", "\u212a", "cafe\u0301", "\u03b1\u03b9", "i\u0307",
		"\u1fbc", "\u0345", "x\u0345\u0301", "a\xffb", "\u0344", "\ufb01", "\u03af",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		k := CollisionKey(name)
		if k2 := CollisionKey(k); k2 != k {
			t.Errorf("CollisionKey(%+q) = %+q, but CollisionKey of that = %+q", name, k, k2)
		}
		if kn := CollisionKey(NFC(name)); kn != k {
			t.Errorf("CollisionKey(%+q) = %+q, but CollisionKey of its NFC form = %+q", name, k, kn)
		}
	})
}

// FuzzPortableForm checks that PortableForm never panics, that its result is
// non-empty, passes Portable and is unchanged by a second PortableForm, and
// that a name Portable accepts is returned unchanged (design 6.5, 11.2).
// Break it by: in PortableForm, skip the leading '_' for a reserved stem
// (the seed "CON" then gives "CON", which Portable refuses), or in Portable,
// accept bytes that are not valid UTF-8 (the seed "a\xffb" then passes
// Portable but PortableForm changes it).
func FuzzPortableForm(f *testing.F) {
	for _, s := range []string{
		"", "ok.txt", "a:b", `a\b`, "CON", "con.txt", "COM1.", "...", "a. .", "\x00", "a\xffb",
		"a\ufffd", "CON .txt", "COM\u00b9",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		p := PortableForm(name)
		if p == "" {
			t.Fatalf("PortableForm(%+q) is empty", name)
		}
		if err := Portable(p); err != nil {
			t.Errorf("PortableForm(%+q) = %+q, which Portable refuses: %v", name, p, err)
		}
		if p2 := PortableForm(p); p2 != p {
			t.Errorf("PortableForm(%+q) = %+q, but PortableForm of that = %+q", name, p, p2)
		}
		if Portable(name) == nil && p != name {
			t.Errorf("Portable accepts %+q, but PortableForm changes it to %+q", name, p)
		}
	})
}
