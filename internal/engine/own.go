// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// This device's own record of the segments it seals (the slice 5 plan's
// 2.1): here, the draw of a fresh device tag, which accepting the folder
// makes when it rebuilds own (rebuildOwn) and which the fork rule shares
// once it is built (the plan's S5-3).

// freshTag draws a device tag from src that is not all zero (F-102) and is
// none of inUse, the tags this device sealed under before, for a fresh tag
// (F-228): one draw of 16 bytes from src each try, at most 8 tries, since
// a source that gives zero or a tag in use eight times running is broken
// [judgement: 128 random bits]. An error of src is returned as it is.
func freshTag(src *seal.Source, inUse [][16]byte) ([16]byte, error) {
	var fresh [16]byte
	for try := 0; fresh == ([16]byte{}) || slices.Contains(inUse, fresh); try++ {
		if try == 8 {
			return [16]byte{}, errors.New("engine: drawing a fresh device tag: the random source gives only tags in use")
		}
		id, err := src.ID()
		if err != nil {
			return [16]byte{}, err
		}
		fresh = id
	}
	return fresh, nil
}
