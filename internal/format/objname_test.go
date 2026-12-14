// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestObjectPaths checks the names of packs and segments: the shard folder
// is the first two characters of the hash32, and the extensions are .ccp
// and .ccj.
// Rules: F-012, F-013, F-014.
// Break it by: in PackPath, use the last two characters of the hash32 as
// the shard folder.
func TestObjectPaths(t *testing.T) {
	file := packTestSmall(t)
	id := wire.ObjectIDOf(file)
	h := id.String()
	if got, want := PackPath(id), "packs/"+h[:2]+"/"+h+".ccp"; got != want {
		t.Fatalf("PackPath = %q, want %q", got, want)
	}
	if got, want := SegmentPath(id), "log/"+h[:2]+"/"+h+".ccj"; got != want {
		t.Fatalf("SegmentPath = %q, want %q", got, want)
	}
}

// TestIdentifyRenamedAndMisnamed checks that a pack or segment whose name
// fits its pattern is used under that name, that a file whose name fits but
// whose bytes do not hash to it is "not delivered" (even when it is cut
// short or empty), and that a renamed copy or any other misnamed file is
// read by content: its id is the hash of its bytes and it is flagged as
// misnamed, and it still opens.
// Rules: F-012, F-018, F-019, F-021, F-161.
// Break it by: in identifyObject, return the id from the name without
// comparing it with the hash of the bytes.
func TestIdentifyRenamedAndMisnamed(t *testing.T) {
	vk := objTestVaultKey()
	file := packTestSmall(t)
	id := wire.ObjectIDOf(file)
	h := id.String()
	good := PackPath(id)

	got, misnamed, err := IdentifyPack(good, file)
	if err != nil || misnamed || got != id {
		t.Fatalf("IdentifyPack(%q) = %v, %v, %v", good, got, misnamed, err)
	}

	for _, short := range [][]byte{nil, file[:3], file[:len(file)-1]} {
		_, _, err := IdentifyPack(good, short)
		wantClass(t, err, wire.NotDelivered)
	}
	changed := slices.Clone(file)
	changed[len(changed)/2] ^= 1
	_, _, err = IdentifyPack(good, changed)
	wantClass(t, err, wire.NotDelivered)

	other := strings.Replace(h, h[:2], "00", 1)
	if other == h {
		other = strings.Replace(h, h[:2], "11", 1)
	}
	misnamedPaths := []string{
		"packs/" + h[:2] + "/" + h + " (conflicted copy).ccp",
		"packs/" + h[:2] + "/" + h + ".ccp.tmp",
		"packs/" + other[:2] + "/" + h + ".ccp",
		"packs/" + h[:2] + "/" + strings.ToUpper(h) + ".ccp",
		"packs/" + h[:2] + "/" + h + ".ccj",
		"packs/" + h[:2] + "/" + other + ".ccp",
		"packs/" + h + ".ccp",
		"packs/" + h[:2] + "/" + h,
		"log/" + h[:2] + "/" + h + ".ccp",
		"renamed.ccp",
	}
	for _, p := range misnamedPaths {
		got, misnamed, err := IdentifyPack(p, file)
		if err != nil || !misnamed || got != id {
			t.Fatalf("IdentifyPack(%q) = %v, %v, %v; want the content's id, misnamed", p, got, misnamed, err)
		}
		if _, err := OpenPack(file, vk); err != nil {
			t.Fatalf("misnamed copy does not open: %v", err)
		}
	}

	seg := segTestEncode(t, segTestSegment(t), segTestRecords(t))
	sid := wire.ObjectIDOf(seg)
	if got, misnamed, err := IdentifySegment(SegmentPath(sid), seg); err != nil || misnamed || got != sid {
		t.Fatalf("IdentifySegment = %v, %v, %v", got, misnamed, err)
	}
	if _, _, err := IdentifySegment(SegmentPath(sid), seg[:len(seg)-1]); !errors.Is(err, wire.NotDelivered) {
		t.Fatalf("short segment: %v, want not delivered", err)
	}
	if got, misnamed, err := IdentifySegment(PackPath(sid), seg); err != nil || !misnamed || got != sid {
		t.Fatalf("segment under a pack's name = %v, %v, %v; want misnamed", got, misnamed, err)
	}
}

// TestIdentifySizeCapFirst checks that the size cap is the first check: a
// file over its type's cap is "too large" whatever its name, even when the
// name fits and the bytes do not hash to it.
// Rules: F-007, F-161.
// Break it by: in identifyObject, compare the hash with the name before
// checking the size (the oversized file under a fitting name is then "not
// delivered").
func TestIdentifySizeCapFirst(t *testing.T) {
	big := make([]byte, SegmentMaxSize+1)
	for _, p := range []string{SegmentPath(wire.ObjectID{}), SegmentPath(wire.ObjectIDOf(big)), "log/xx/other.ccj"} {
		_, _, err := IdentifySegment(p, big)
		wantClass(t, err, wire.TooLarge)
	}
	bigPack := make([]byte, PackMaxSize+1)
	_, _, err := IdentifyPack(PackPath(wire.ObjectID{}), bigPack)
	wantClass(t, err, wire.TooLarge)
}

// TestKeyFilePath checks the name of a key file. KeyFilePath writes
// keys/<fileGen>-<hash32>.cck with the fileGen in decimal and no leading
// zeros. ParseKeyFilePath reads back the fileGen and object id of exactly
// the names KeyFilePath writes for a fileGen below 2^63: every name one
// byte away from a valid name, by change, insertion or deletion, either
// does not fit or is the name KeyFilePath writes for what it reads. Every
// other name does not fit, so its file is read by content: a leading zero,
// a fileGen of 2^63 or more, a sign, upper-case hex, a conflict suffix,
// another folder or extension, and a name below keys/.
// Rules: F-012, F-015, F-019, F-166.
// Break it by: in ParseKeyFilePath, accept a fileGen with leading zeros.
func TestKeyFilePath(t *testing.T) {
	id := wire.ObjectIDOf([]byte("a key file"))
	h := id.String()
	if got, want := KeyFilePath(0, id), "keys/0-"+h+".cck"; got != want {
		t.Fatalf("KeyFilePath(0) = %q, want %q", got, want)
	}
	if got, want := KeyFilePath(1<<63-1, id), "keys/9223372036854775807-"+h+".cck"; got != want {
		t.Fatalf("KeyFilePath(2^63-1) = %q, want %q", got, want)
	}
	for _, gen := range []uint64{0, 1, 9, 10, 100, 1234567890, 1<<63 - 1} {
		rel := KeyFilePath(gen, id)
		g, got, ok := ParseKeyFilePath(rel)
		if !ok || g != gen || got != id {
			t.Fatalf("ParseKeyFilePath(%q) = %d, %v, %v", rel, g, got, ok)
		}
	}

	misfits := []string{
		"keys/00-" + h + ".cck",
		"keys/01-" + h + ".cck",
		"keys/0010-" + h + ".cck",
		KeyFilePath(1<<63, id),
		"keys/18446744073709551615-" + h + ".cck",
		"keys/18446744073709551616-" + h + ".cck",
		"keys/99999999999999999999999-" + h + ".cck",
		"keys/+1-" + h + ".cck",
		"keys/-1-" + h + ".cck",
		"keys/1_0-" + h + ".cck",
		"keys/0x1-" + h + ".cck",
		"keys/ 1-" + h + ".cck",
		"keys/1 -" + h + ".cck",
		"keys/٣-" + h + ".cck",
		"keys/１-" + h + ".cck",
		"keys/-" + h + ".cck",
		"keys/" + h + ".cck",
		"keys/0" + h + ".cck",
		"keys/0--" + h + ".cck",
		"keys/0-" + strings.ToUpper(h) + ".cck",
		"keys/0-" + h[:31] + ".cck",
		"keys/0-" + h + "0.cck",
		"keys/0-" + h + ".ccp",
		"keys/0-" + h + ".CCK",
		"keys/0-" + h,
		"keys/0-" + h + ".cck.tmp",
		"keys/0-" + h + " (1).cck",
		"keys/0-" + h + ".cck/",
		"keys/sub/0-" + h + ".cck",
		"keys//0-" + h + ".cck",
		"Keys/0-" + h + ".cck",
		"0-" + h + ".cck",
		"/keys/0-" + h + ".cck",
		"packs/0-" + h + ".cck",
		"keys/.0-" + h + ".cck",
		"",
	}
	for _, rel := range misfits {
		if g, got, ok := ParseKeyFilePath(rel); ok || g != 0 || got != (wire.ObjectID{}) {
			t.Fatalf("ParseKeyFilePath(%q) = %d, %v, %v; want no fit", rel, g, got, ok)
		}
	}

	valid := KeyFilePath(10, id)
	try := func(rel string) {
		g, got, ok := ParseKeyFilePath(rel)
		if !ok {
			if g != 0 || got != (wire.ObjectID{}) {
				t.Fatalf("ParseKeyFilePath(%q) refused with %d, %v", rel, g, got)
			}
			return
		}
		if canon := KeyFilePath(g, got); canon != rel {
			t.Fatalf("ParseKeyFilePath accepted %q, a name KeyFilePath writes as %q", rel, canon)
		}
	}
	for i := 0; i <= len(valid); i++ {
		for c := range 256 {
			if i < len(valid) {
				b := []byte(valid)
				b[i] = byte(c)
				try(string(b))
			}
			try(valid[:i] + string([]byte{byte(c)}) + valid[i:])
		}
		if i < len(valid) {
			try(valid[:i] + valid[i+1:])
		}
	}
}
