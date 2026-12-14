// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"os"
	"testing"
)

// linkPhrase is how doctor describes the link plantLink makes, in place of
// a folder it does not follow.
const linkPhrase = "a symbolic link, which doctor does not follow"

// plantLink makes link a symbolic link to the folder target.
func plantLink(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}
