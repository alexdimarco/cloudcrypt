// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package spawn is the only code allowed to start another process: argument
// lists, no shell, a scrubbed environment and secrets on standard input
// (design T4). Milestone M4.
package spawn
