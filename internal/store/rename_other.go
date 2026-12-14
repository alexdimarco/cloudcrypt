// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !linux && !darwin && !windows

package store

// sysRenameExclusive has no exclusive rename to call on this system, so every
// create-only write uses the hard-link fallback, or is refused where that
// fails too (F-157).
func sysRenameExclusive(oldpath, newpath string) error { return errNoExclusiveRename }
