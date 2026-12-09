// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"errors"
	"fmt"
)

// Class is one of the error classes of docs/format-spec.md (F-008). A
// decoder that refuses its input returns an error of exactly one class.
// Class implements error, so callers test a class with errors.Is, as in
// errors.Is(err, wire.Malformed).
type Class uint8

// The error classes of F-008. The zero Class is no class.
const (
	// Malformed means the bytes break a rule of the specification.
	Malformed Class = iota + 1
	// TooLarge means a size or count is above its cap.
	TooLarge
	// Unsupported means a version, required feature or must-understand item
	// this build does not know.
	Unsupported
	// NotAuthentic means a sealed value did not authenticate (F-009).
	NotAuthentic
	// NotDelivered means a file is empty, truncated, short, or does not hash
	// to its name; it is retried later (F-018).
	NotDelivered
	// PasswordCostRefused means a key file's password-hashing numbers are out
	// of range or below this build's floor (F-076).
	PasswordCostRefused
	// Waiting means a referent has not arrived yet (F-023).
	Waiting
)

var classNames = [...]string{
	Malformed:           "malformed",
	TooLarge:            "too large",
	Unsupported:         "unsupported",
	NotAuthentic:        "not authentic",
	NotDelivered:        "not delivered",
	PasswordCostRefused: "password cost refused",
	Waiting:             "waiting",
}

// String returns the class's name as F-008 writes it, such as "too large".
func (c Class) String() string {
	if c == 0 || int(c) >= len(classNames) {
		return fmt.Sprintf("class(%d)", uint8(c))
	}
	return classNames[c]
}

// Error returns the class's name, so a Class can be the target of errors.Is.
func (c Class) Error() string { return c.String() }

// Error is a refusal: a class, where in the input it was found, and why.
// Codecs built on this package return it too, with the classes this package
// never produces itself (Unsupported, NotAuthentic and the rest).
type Error struct {
	// Class is the refusal's class (F-008).
	Class Class
	// Offset is the byte offset in the decoded structure at which the
	// refusal was found, or -1 when no position applies.
	Offset int
	// Err is the reason, often one of this package's Err values.
	Err error
}

// Error describes the refusal, as in "malformed at byte 12: non-minimal
// varint". It names no package, because codecs share this type and add
// their own context when they wrap it.
func (e *Error) Error() string {
	if e.Offset < 0 {
		return fmt.Sprintf("%v: %v", e.Class, e.Err)
	}
	return fmt.Sprintf("%v at byte %d: %v", e.Class, e.Offset, e.Err)
}

// Unwrap returns the reason.
func (e *Error) Unwrap() error { return e.Err }

// Is reports whether target is e's Class, so errors.Is(err, wire.TooLarge)
// matches. Reasons are matched through Unwrap.
func (e *Error) Is(target error) bool {
	c, ok := target.(Class)
	return ok && c == e.Class
}

// ClassOf returns the class of the first *Error in err's chain, or 0 when
// err is nil or carries no class.
func ClassOf(err error) Class {
	var e *Error
	if errors.As(err, &e) {
		return e.Class
	}
	return 0
}

// Reasons this package gives inside an *Error. Callers compare them with
// errors.Is. Their text names no package because they appear inside an
// *Error, whose text gives the class and offset.
var (
	// ErrEndOfInput means a value runs past the end of the bytes that hold
	// it. Its class is Malformed (F-004, F-056); a caller that reads a file
	// it has not yet checked against its name may class it NotDelivered
	// instead (F-161, F-163).
	ErrEndOfInput = errors.New("end of input")
	// ErrNonMinimal means a varint is not in its shortest form (F-003).
	ErrNonMinimal = errors.New("non-minimal varint")
	// ErrVarintTooLong means a varint is longer than 9 bytes (F-004).
	ErrVarintTooLong = errors.New("varint longer than 9 bytes")
	// ErrOverCap means a length or count is above its cap; its class is
	// TooLarge (F-006, F-007).
	ErrOverCap = errors.New("length or count above its cap")
	// ErrTrailing means bytes follow the last field of a structure (F-010).
	ErrTrailing = errors.New("bytes after the end of the structure")
	// ErrInvalidType means a type, kind or tag byte is 0x00 or 0x80, which
	// every framed item refuses (F-059, F-121, F-122).
	ErrInvalidType = errors.New("type byte 0x00 or 0x80")
)

// ErrInvalidArgument means the caller passed a negative length, cap or
// entry size, or an unknown LenForm. It is a programming error, not a
// refusal of the input, so it carries no class.
var ErrInvalidArgument = errors.New("wire: invalid argument")

// refuse returns an *Error of class c at offset off with reason err.
func refuse(c Class, off int, err error) error {
	return &Error{Class: c, Offset: off, Err: err}
}
