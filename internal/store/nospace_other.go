// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !unix && !windows

package store

// noSpace names no error as lack of space on a system that is neither Unix
// nor Windows, whose codes this package does not list, so PutNew never
// gives ErrNoSpace there. The package builds there, as before.
func noSpace(error) bool { return false }
