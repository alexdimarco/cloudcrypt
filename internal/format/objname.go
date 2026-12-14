// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"errors"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// errObjNotDelivered is the reason a correctly named file whose bytes do
// not hash to its name is "not delivered" (F-018).
var errObjNotDelivered = errors.New("bytes do not hash to the file's name")

// PackPath returns the name of the pack whose object id is id, relative to
// the vault folder with "/" separators: packs/<xx>/<hash32>.ccp (F-013).
func PackPath(id wire.ObjectID) string { return objectPath("packs", id, ".ccp") }

// SegmentPath returns the name of the segment whose object id is id,
// relative to the vault folder with "/" separators: log/<xx>/<hash32>.ccj
// (F-014).
func SegmentPath(id wire.ObjectID) string { return objectPath("log", id, ".ccj") }

// IdentifyPack checks a file found in the packs folder at rel (relative to
// the vault folder, "/" separators) against its name: steps 1 and 2 of
// F-161. A file over the pack cap is too large. If rel fits the pattern of
// PackPath, the bytes must hash to it, or the file is "not delivered"
// (F-018). If rel does not fit, as with a sync client's conflict copy, the
// file is misnamed and is read by content: the id returned is the hash of
// its bytes either way (F-019). The caller then decodes it with OpenPack.
func IdentifyPack(rel string, file []byte) (id wire.ObjectID, misnamed bool, err error) {
	return identifyObject(rel, file, "packs", ".ccp", PackMaxSize)
}

// IdentifySegment is IdentifyPack for a file in the log folder, with the
// segment cap and the pattern of SegmentPath (F-014, F-117).
func IdentifySegment(rel string, file []byte) (id wire.ObjectID, misnamed bool, err error) {
	return identifyObject(rel, file, "log", ".ccj", SegmentMaxSize)
}

// objectPath returns folder/<xx>/<hash32>ext.
func objectPath(folder string, id wire.ObjectID, ext string) string {
	return folder + "/" + id.Shard() + "/" + id.String() + ext
}

// identifyObject applies the size cap, then, for a name that fits the
// pattern, compares the hash of the bytes with the name (F-161).
func identifyObject(rel string, file []byte, folder, ext string, max int) (wire.ObjectID, bool, error) {
	if len(file) > max {
		return wire.ObjectID{}, false, refusal(wire.TooLarge, max, wire.ErrOverCap)
	}
	id := wire.ObjectIDOf(file)
	named, fits := parseObjectPath(rel, folder, ext)
	if !fits {
		return id, true, nil
	}
	if named != id {
		return wire.ObjectID{}, false, refusal(wire.NotDelivered, -1, errObjNotDelivered)
	}
	return id, false, nil
}

// parseObjectPath returns the id that rel names if rel is exactly
// folder/<xx>/<hash32>ext, with lower-case hex and the right shard folder.
func parseObjectPath(rel, folder, ext string) (wire.ObjectID, bool) {
	parts := strings.Split(rel, "/")
	if len(parts) != 3 || parts[0] != folder {
		return wire.ObjectID{}, false
	}
	name, ok := strings.CutSuffix(parts[2], ext)
	if !ok {
		return wire.ObjectID{}, false
	}
	id, ok := wire.ParseHash32(name)
	if !ok || parts[1] != id.Shard() {
		return wire.ObjectID{}, false
	}
	return id, true
}
