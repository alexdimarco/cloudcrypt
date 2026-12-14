// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

// TestErrorClasses checks that every class of F-008 has its name, that an
// *Error matches its own class and no other through errors.Is, also when
// wrapped, that its reason is reachable, and that ClassOf finds the class.
// Rules: F-008.
// Break it by: make (*Error).Is return true for every Class target.
func TestErrorClasses(t *testing.T) {
	names := map[Class]string{
		Malformed:           "malformed",
		TooLarge:            "too large",
		Unsupported:         "unsupported",
		NotAuthentic:        "not authentic",
		NotDelivered:        "not delivered",
		PasswordCostRefused: "password cost refused",
		Waiting:             "waiting",
	}
	for c, name := range names {
		if c.String() != name || c.Error() != name {
			t.Errorf("class %d is named %q, want %q", c, c.String(), name)
		}
		reason := errors.New("why")
		err := fmt.Errorf("codec: %w", &Error{Class: c, Offset: 4, Err: reason})
		if ClassOf(err) != c || !errors.Is(err, c) || !errors.Is(err, reason) {
			t.Errorf("class %v: ClassOf = %v, Is(class) = %v, Is(reason) = %v", c, ClassOf(err), errors.Is(err, c), errors.Is(err, reason))
		}
		for other := range names {
			if other != c && errors.Is(err, other) {
				t.Errorf("a %v error matches %v", c, other)
			}
		}
	}
	if got := (&Error{Class: TooLarge, Offset: 12, Err: ErrOverCap}).Error(); got != "too large at byte 12: length or count above its cap" {
		t.Errorf("Error() = %q", got)
	}
	if got := (&Error{Class: Waiting, Offset: -1, Err: errors.New("pack not here")}).Error(); got != "waiting: pack not here" {
		t.Errorf("Error() without an offset = %q", got)
	}
	if Class(0).String() == "" || Class(99).String() == "" {
		t.Error("an unknown class has an empty name")
	}
	for _, err := range []error{nil, io.EOF, ErrInvalidArgument} {
		if c := ClassOf(err); c != 0 {
			t.Errorf("ClassOf(%v) = %v, want 0", err, c)
		}
	}
}
