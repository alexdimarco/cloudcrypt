// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !unix

package store

// openFlags adds nothing outside Unix: the check of a file's identity
// before and after its open does the work there. Windows keeps named pipes
// out of the file system's folders, so none can be swapped in.
const openFlags = 0

// dirFlags adds nothing outside Unix, for the same reason.
const dirFlags = 0
