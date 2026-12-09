// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// TestVectorsSaltsFresh reads every salt in the golden vectors: each
// pack's and segment's header salt (F-087, F-099), each key file's file
// salt (F-053), each password and recovery slot's salt (F-060, F-061), each
// cutoff block's salt (F-066) and the slot vector's salt. Every salt is
// drawn fresh for its one structure (F-049), so the test fails when two
// different structures share a salt, or when a salt equals a 16-byte id or
// tag that an inputs.txt states, as a salt taken from a key id, a vault id
// or a device tag would. A slot or block copied byte for byte into a later
// key file (F-062, F-069) is one structure, not two.
// Rules: F-049, F-053, F-060, F-087, F-099.
// Break it by: in EncodeSegment, leave h.Salt all zero instead of drawing
// it from src, then run make vectors.
func TestVectorsSaltsFresh(t *testing.T) {
	files, err := vecReadTree(vecRoot)
	if err != nil {
		t.Fatal(err)
	}
	paths := slices.Sorted(maps.Keys(files))
	stated := map[string]string{} // 16 bytes -> the input that states them
	for _, p := range paths {
		if !strings.HasSuffix(p, "/inputs.txt") {
			continue
		}
		for name, v := range vecParseLines(t, p, files[p]) {
			if b, err := hex.DecodeString(v); err == nil && len(b) == 16 && !strings.HasPrefix(name, "salt") {
				stated[string(b)] = p + " " + name
			}
		}
	}
	type use struct {
		where string
		body  []byte
	}
	seen := map[string]use{}
	salts := 0
	add := func(where string, salt, body []byte) {
		salts++
		if id, ok := stated[string(salt)]; ok {
			t.Errorf("%s: the salt %x is %s", where, salt, id)
		}
		if u, ok := seen[string(salt)]; ok && !bytes.Equal(u.body, body) {
			t.Errorf("%s and %s share the salt %x", u.where, where, salt)
		}
		seen[string(salt)] = use{where, body}
	}
	for _, p := range paths {
		b := files[p]
		switch {
		case strings.HasSuffix(p, ".ccj"), strings.HasSuffix(p, ".ccp"):
			add(p, b[26:42], b)
		case strings.HasSuffix(p, ".bin"):
			add(p, b[:16], b)
		case strings.HasSuffix(p, ".cck"):
			header, blocks := vecKeyFileParts(t, b)
			add(p+" file salt", header[28:44], b)
			for i, bl := range blocks {
				where := fmt.Sprintf("%s block %d (type 0x%02x)", p, i, bl.typ)
				switch bl.typ {
				case 0x01, 0x02:
					add(where, bl.body[:16], bl.body)
				case 0x84:
					add(where, bl.body[16:32], bl.body)
				}
			}
		}
	}
	if salts == 0 {
		t.Fatal("the vectors hold no salt to check (run make vectors)")
	}
}
