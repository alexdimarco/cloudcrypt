// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build !cloudcrypt_plant_state_bug

package state

// plantedStateBug is false in every build but one made with the tag
// cloudcrypt_plant_state_bug (plant_on.go). That tag drops the check of a
// list's count against the bytes left (reader.count), the planted bug that
// FuzzDecode must find within one 30-second run (design 11.5, Condition
// 14). No normal build, test run or CI job sets the tag.
const plantedStateBug = false
