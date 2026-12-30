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
	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// This device's own record of the segments it seals (the slice 5 plan's
// 2.1): what the session keeps of it (ownSession), and the draw of a fresh
// device tag, which accepting the folder makes when it rebuilds own
// (rebuildOwn) and which the fork rule shares once it is built (the plan's
// S5-3).

// ownSession is this device's own record as the session keeps it (the
// slice 5 plan's 2.3 and S5-32), read and changed under the gate, or by
// Open before the Vault is given out: own/chain as Open loaded it, nil
// when it loaded damaged or of a newer schema (S4-7), and the own shards of
// its current tag that the session holds, by number. Open loads own/chain
// and the shard of its latest line, as slice 4's Open did so that damage
// stops the vault (loadState), and keeps what loads whole; an acceptance
// that rebuilds own replaces the record with what it saved (rebuildOwn).
// The later sub-steps of slice 5 add the rest of the plan's 2.3 as they
// build what reads and changes it; until then nothing reads it.
type ownSession struct {
	chain  *state.OwnChain
	shards map[uint32]*state.OwnShard
}

// savedShard records that the own shard k of tag was saved holding s, when
// o holds that shard, so that o stays what this device's state holds.
func (o *ownSession) savedShard(tag [16]byte, k uint32, s *state.OwnShard) {
	if o == nil || o.chain == nil || o.chain.Tag != tag || o.shards[k] == nil {
		return
	}
	o.shards[k] = s
}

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
