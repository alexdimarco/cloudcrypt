// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !unix

package store

// openFlags adds nothing outside Unix: openRegular's check of the file's
// identity before and after the open does the work there.
const openFlags = 0
