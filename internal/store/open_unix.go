// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import "syscall"

// openFlags makes openRegular refuse a symbolic link (O_NOFOLLOW) and never
// block on a pipe swapped in after its check (O_NONBLOCK, which a regular
// file ignores).
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
