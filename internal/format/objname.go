// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"errors"
	"strconv"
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

// KeyFilePath returns the name of the key file of fileGen whose object id
// is id, relative to the vault folder with "/" separators:
// keys/<fileGen>-<hash32>.cck, with fileGen in decimal with no leading
// zeros (F-015). Every key file's fileGen is below 2^63 (F-166); the name
// written for a larger one does not fit the pattern, and ParseKeyFilePath
// refuses it.
func KeyFilePath(fileGen uint64, id wire.ObjectID) string {
	return "keys/" + strconv.FormatUint(fileGen, 10) + "-" + id.String() + ".cck"
}

// ParseKeyFilePath returns the fileGen and object id that rel, relative to
// the vault folder with "/" separators, names when rel fits a key file's
// pattern exactly (F-015): directly in keys/, a fileGen in decimal with no
// leading zeros ("0" for zero) and below 2^63 (F-166), "-", a hash32 of 32
// lower-case hexadecimal characters (F-012), and ".cck". It accepts exactly
// the names KeyFilePath writes for a fileGen below 2^63, and returns ok
// false and zero values for any other name.
//
// A file whose name does not fit is misnamed and read by content (F-019).
// For a name that fits, the caller compares the object id with the hash of
// the file's bytes, which differ for a file not delivered yet (F-018), and
// the fileGen with the header's, which differ for a misnamed file (F-015).
func ParseKeyFilePath(rel string) (fileGen uint64, id wire.ObjectID, ok bool) {
	name, ok := strings.CutPrefix(rel, "keys/")
	if ok {
		name, ok = strings.CutSuffix(name, ".cck")
	}
	gen, hash, cut := strings.Cut(name, "-")
	if !ok || !cut || gen == "" || (gen[0] == '0' && len(gen) > 1) {
		return 0, wire.ObjectID{}, false
	}
	fileGen, err := strconv.ParseUint(gen, 10, 63)
	if err != nil {
		return 0, wire.ObjectID{}, false
	}
	if id, ok = wire.ParseHash32(hash); !ok {
		return 0, wire.ObjectID{}, false
	}
	return fileGen, id, true
}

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
