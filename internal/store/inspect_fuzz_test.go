// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"path"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// inspNamedID returns the object id that rel names if rel fits the name
// pattern of its kind exactly (F-013 to F-015), written here apart from the
// code under test: the right folder and shard folder, a fileGen in decimal
// with no leading zero and below 2^63, 32 lower-case hex characters and the
// right extension.
func inspNamedID(kind Kind, rel string) (wire.ObjectID, bool) {
	parts := strings.Split(rel, "/")
	switch kind {
	case KindKey:
		if len(parts) != 2 || parts[0] != "keys" {
			return wire.ObjectID{}, false
		}
		name, ok := strings.CutSuffix(parts[1], ".cck")
		gen, hash, cut := strings.Cut(name, "-")
		if !ok || !cut || gen == "" || (len(gen) > 1 && gen[0] == '0') || strings.Trim(gen, "0123456789") != "" {
			return wire.ObjectID{}, false
		}
		if n, err := strconv.ParseUint(gen, 10, 64); err != nil || n >= 1<<63 {
			return wire.ObjectID{}, false
		}
		return wire.ParseHash32(hash)
	case KindPack, KindSegment:
		folder, ext := "packs", ".ccp"
		if kind == KindSegment {
			folder, ext = "log", ".ccj"
		}
		if len(parts) != 3 || parts[0] != folder {
			return wire.ObjectID{}, false
		}
		hash, ok := strings.CutSuffix(parts[2], ext)
		id, hex := wire.ParseHash32(hash)
		if !ok || !hex || parts[1] != hash[:2] {
			return wire.ObjectID{}, false
		}
		return id, true
	}
	return wire.ObjectID{}, false
}

// inspCapOf is each kind's size cap (F-086, F-098, F-117), written here
// apart from the code under test.
var inspCapOf = map[Kind]int{KindKey: format.KeyFileMaxSize, KindPack: format.PackMaxSize, KindSegment: format.SegmentMaxSize}

// FuzzInspectFile classifies arbitrary bytes found under an arbitrary name
// in each type's folder, as Inspect does with every regular file there,
// and renders the file's report line. It checks that this never panics
// (F-159); that a file whose name fits its pattern but whose bytes do not
// hash to it is "not delivered yet" (F-018, F-161), and that a file whose
// name does not fit, such as a key file's with a leading zero or a fileGen
// of 2^63 (F-015, F-166), never is, since it is read by content (F-019);
// that a file listed without fault sits at the name its bytes give, and a
// misnamed one does not (F-019); and that the line holds only printable
// characters, whatever the name and the bytes.
// Rules: F-008, F-015, F-018, F-019, F-159, F-161, F-166.
// Break it by: in quotePath, return the path unchanged.
func FuzzInspectFile(f *testing.F) {
	v := newInspVault(f)
	for _, seed := range []struct {
		kind  Kind
		rel   string
		bytes []byte
	}{
		{KindKey, v.keyFile, v.keyFileBytes},
		{KindPack, v.pack, v.packBytes},
		{KindSegment, v.segment, v.segmentBytes},
		{KindKey, "keys/7-" + path.Base(v.keyFile)[2:], v.keyFileBytes},
		{KindPack, v.pack + " (conflicted copy)", v.packBytes},
		{KindSegment, v.segment, v.segmentBytes[:50]},
		{KindKey, v.keyFile, nil},
		{KindPack, "packs/ab/\x1b[2J‮.ccp", []byte("CCPK")},
		{KindSegment, "log/zz/\xff\xfe.ccj", []byte("not a segment")},
		{KindKey, "keys/00-" + path.Base(v.keyFile)[2:], []byte("leading zero")},
		{KindKey, "keys/9223372036854775808-" + path.Base(v.keyFile)[2:], []byte("fileGen of 2^63")},
	} {
		f.Add(uint8(seed.kind-1), strings.TrimPrefix(seed.rel, seed.kind.String()+"/"), seed.bytes)
	}
	f.Fuzz(func(t *testing.T, kind uint8, name string, b []byte) {
		k := Kind(kind%3 + 1)
		rel := k.String() + "/" + name
		file := classify(k, rel, b, inspFloor)
		it := file.item()
		line := it.line()
		if !utf8.ValidString(line) {
			t.Fatalf("line %q is not UTF-8", line)
		}
		for i, r := range line {
			if !strconv.IsPrint(r) {
				t.Fatalf("line %q holds %U at byte %d", line, r, i)
			}
		}
		id := wire.ObjectIDOf(b)
		named, fits := inspNamedID(k, rel)
		if fits && named != id && len(b) <= inspCapOf[k] && it.verdict != vNotDelivered {
			t.Fatalf("%q does not hash to its name, but its line is %q", rel, line)
		}
		if !fits && it.verdict == vNotDelivered {
			t.Fatalf("%q does not fit its name pattern, so it is read by content, but its line is %q", rel, line)
		}
		canon, ok := file.objectName()
		switch it.verdict {
		case vOK, vPasswordRefused:
			if !ok || canon != rel {
				t.Fatalf("%q is listed without fault, but its content names it %q: %q", rel, canon, line)
			}
		case vMisnamed:
			if !ok || canon == rel {
				t.Fatalf("%q is listed as misnamed, but its content names it %q: %q", rel, canon, line)
			}
		}
		if ok && !strings.HasSuffix(canon, id.String()+path.Ext(canon)) {
			t.Fatalf("%q's content names it %q, which is not its object id %s", rel, canon, id)
		}
	})
}
