// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// ObjectHeaderSize is the size of a pack's or a segment's header: the
// common 10 bytes, the key id and the salt (F-087, F-099).
const ObjectHeaderSize = 42

// Values of the common header that packs and segments write (F-024 to
// F-026). buildLevel is this build's level: the format minor it reads and
// writes in every vault file, and its minReader.
const (
	packMagic    = "CCPK"
	segmentMagic = "CCLG"
	buildLevel   = 1
)

// ErrWouldBeRefused means an encoder was asked for a structure that a
// reader would refuse, or that breaks a cap. It refuses before it seals
// anything (F-177).
var ErrWouldBeRefused = errors.New("format: a reader would refuse this structure")

// Reasons for refusing a vault file's common header that callers tell
// apart with errors.Is: both are of class wire.Unsupported.
var (
	// ErrNewerReader refuses any vault file whose minReader is above this
	// build's level; its text is F-030's message.
	ErrNewerReader = errors.New("Update CloudCrypt to read this vault.")
	// ErrObjectOtherBuild refuses a pack or segment whose format minor
	// differs from this build's level (F-028); doctor lists it. A key file
	// gives ErrKeyFileOtherBuild instead (F-027).
	ErrObjectOtherBuild = errors.New("made by a different CloudCrypt build (format minor)")
)

// Other reasons for refusing a pack's or a segment's header.
var (
	errObjMagic     = errors.New("not a file of this type (magic)")
	errObjMajor     = errors.New("unsupported format major")
	errObjMinReader = errors.New("minReader out of range")
)

// ObjectHeader is the header of a pack or a segment (F-087, F-099). Its
// magic and format major are fixed by its type and not kept.
type ObjectHeader struct {
	// Minor is the format minor, equal to the build level (F-026, F-028).
	Minor uint16
	// MinReader is the lowest build level that may read the file (F-029).
	MinReader uint16
	// KeyID names the vault key that seals the file (F-042).
	KeyID [16]byte
	// Salt is the file's random salt for its derived keys (F-041).
	Salt [16]byte
}

// decodeObjectHeader reads the 42-byte header at the start of file, whose
// type has the given magic. It refuses a wrong magic or a short file as
// malformed (F-020), a format major other than 0 as unsupported (F-025), a
// minReader below 1 or above the minor as malformed (F-029), a minReader
// above the build level as unsupported (F-030), and then a minor other
// than the build level as unsupported (F-028).
func decodeObjectHeader(file []byte, magic string) (ObjectHeader, error) {
	r := wire.NewReader(file)
	m, err := r.Bytes(len(magic))
	if err != nil || string(m) != magic {
		return ObjectHeader{}, refusal(wire.Malformed, 0, errObjMagic)
	}
	major, err := r.U16()
	if err != nil {
		return ObjectHeader{}, err
	}
	if major != 0 {
		return ObjectHeader{}, refusal(wire.Unsupported, 4, errObjMajor)
	}
	var h ObjectHeader
	if h.Minor, err = r.U16(); err != nil {
		return ObjectHeader{}, err
	}
	if h.MinReader, err = r.U16(); err != nil {
		return ObjectHeader{}, err
	}
	switch {
	case h.MinReader < 1 || h.MinReader > h.Minor:
		return ObjectHeader{}, refusal(wire.Malformed, 8, errObjMinReader)
	case h.MinReader > buildLevel:
		return ObjectHeader{}, refusal(wire.Unsupported, 8, ErrNewerReader)
	case h.Minor != buildLevel:
		return ObjectHeader{}, refusal(wire.Unsupported, 6, ErrObjectOtherBuild)
	}
	if err := r.Copy(h.KeyID[:]); err != nil {
		return ObjectHeader{}, err
	}
	if err := r.Copy(h.Salt[:]); err != nil {
		return ObjectHeader{}, err
	}
	return h, nil
}

// appendObjectHeader appends the 42 bytes of h with the given magic and
// format major 0.
func appendObjectHeader(b []byte, magic string, h ObjectHeader) []byte {
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, h.Minor)
	b = binary.BigEndian.AppendUint16(b, h.MinReader)
	b = append(b, h.KeyID[:]...)
	return append(b, h.Salt[:]...)
}

// newObjectHeader returns the header this build writes for a file sealed
// under keyID with salt.
func newObjectHeader(keyID, salt [16]byte) ObjectHeader {
	return ObjectHeader{Minor: buildLevel, MinReader: buildLevel, KeyID: keyID, Salt: salt}
}

// headerAD returns the associated data label || SHA-256(header) that a
// pack footer and a segment block bind (F-048).
func headerAD(label string, header []byte) []byte {
	sum := sha256.Sum256(header)
	return append([]byte(label), sum[:]...)
}

// refusal returns a refusal of class c at offset off with reason err
// (F-008).
func refusal(c wire.Class, off int, err error) error {
	return &wire.Error{Class: c, Offset: off, Err: err}
}
