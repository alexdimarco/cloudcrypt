// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build cloudcrypt_plant_state_bug

package state

// plantedStateBug plants the bug of plant_off.go's comment, for the one
// run that checks FuzzDecode can find it (design 11.5):
//
//	go test -tags cloudcrypt_plant_state_bug ./internal/state/ -run '^$' -fuzz '^FuzzDecode$' -fuzztime 30s
const plantedStateBug = true
