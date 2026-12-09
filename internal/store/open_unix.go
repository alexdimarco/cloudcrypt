// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import "syscall"

// openFlags keeps every open of an entry of the vault folder from waiting:
// O_NONBLOCK, which a regular file and a folder ignore, makes the open of a
// named pipe swapped in after its check return at once (F-195). O_NOFOLLOW
// makes os.OpenFile refuse a symbolic link; os.Root follows a link that
// stays inside its folder even with it, so there the identity check after
// each open is what refuses a link.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// dirFlags makes the open of a folder fail at once, with ENOTDIR, on
// anything that is not a folder, such as a named pipe swapped in for it.
const dirFlags = syscall.O_DIRECTORY
