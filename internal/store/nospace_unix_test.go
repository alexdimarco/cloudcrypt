// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"bytes"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// The codes TestPutNewNoSpace gives the steps of PutNew on Unix: those of
// lack of space, which PutNew wraps with ErrNoSpace, and another, which it
// does not.
var (
	noSpaceTestCodes = []noSpaceCode{{"ENOSPC", unix.ENOSPC}, {"EDQUOT", unix.EDQUOT}}
	otherTestCodes   = []noSpaceCode{{"EIO", unix.EIO}}
)

// noSpaceSystemSteps are the steps of PutNew that only Unix has: the hard
// link that stands in for a missing exclusive rename (F-157).
var noSpaceSystemSteps = []noSpaceStep{
	{name: "the hard link for a missing exclusive rename", fail: func(_ string, data []byte, err error) io.Reader {
		renameExclusive = func(string, string) error { return errNoExclusiveRename }
		linkFile = func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: err} }
		return bytes.NewReader(data)
	}},
}
