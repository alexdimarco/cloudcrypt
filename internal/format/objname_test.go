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
