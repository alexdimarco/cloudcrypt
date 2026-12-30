// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"fmt"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// This device's own record of the segments it seals (the slice 5 plan's
// 2.1): what the session keeps of it (ownSession), the tag a commit seals
// under and the own shard its line goes into, and the draw of a fresh
// device tag, which a commit makes when this device has no tag, accepting
// the folder when it rebuilds own (rebuildOwn), and the fork rule once it
// is built (the plan's S5-3).

// ownSession is this device's own record as the session keeps it (the
// slice 5 plan's 2.3 and S5-32), read and changed under the gate, or by
// Open before the Vault is given out: own/chain as Open loaded it, nil
// when it loaded damaged or of a newer schema (S4-7), and the own shards of
// its current tag that the session holds, by number. Open loads own/chain
// and the shard of its latest line, as slice 4's Open did so that damage
// stops the vault (loadState), and keeps what loads whole; an acceptance
// that rebuilds own replaces the record with what it saved (rebuildOwn).
// Commit reads it and keeps it as it saves own/chain and the lines of its
// segments (commitTag, nextShard), the record holding what was saved, and
// a shard the record does not hold is one not loaded, as at sequence 1 or
// past a multiple of 256, which a commit then loads. The later sub-steps of
// slice 5 add the rest of the plan's 2.3 as they build what reads and
// changes it.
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

// keep records that this device's state holds the own shard k of the
// current tag as s, saved or loaded whole.
func (o *ownSession) keep(k uint32, s *state.OwnShard) {
	if o.shards == nil {
		o.shards = map[uint32]*state.OwnShard{}
	}
	o.shards[k] = s
}

// commitTag is step 9 of the slice 5 plan's 3.1 (F-228; design 4.8, "Lost
// local state"; the plan's 4.7): it returns own/chain as a commit seals
// under it. When own/chain holds no tag, the zero tag with NextSeq 0 that a
// never-written own/chain loads as, because this device never sealed or
// its record of own segments was lost, or own/chain did not load whole, it
// draws a fresh tag through freshTag, the draw rebuildOwn makes, never zero
// nor a tag that own/chain or an own shard of this device's state names,
// at sequence 1 with an all-zero previous hash (F-102 to F-104), keeping
// own/chain's old tags, and saves it with SaveOwnChain, before the facts
// file; the session's record then holds it, with an empty own shard 0, a
// fresh tag having none. A fork is not looked for here: the plan's sub-step
// 9 adopts a fresh tag at the admission of a foreign segment (S5-3).
func (v *Vault) commitTag() (*state.OwnChain, error) {
	own := v.ss.own
	if c := own.chain; c != nil && c.Tag != ([16]byte{}) {
		return c, nil
	}
	var old [][16]byte
	if own.chain != nil {
		old = slices.Clone(own.chain.OldTags)
	}
	inUse := slices.Clone(old)
	names, err := v.ownNames()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if tag, _, ok := parseOwnShardName(n); ok {
			inUse = append(inUse, tag)
		}
	}
	fresh, err := freshTag(v.o.Source, inUse)
	if err != nil {
		return nil, err
	}
	chain := &state.OwnChain{Tag: fresh, NextSeq: 1, OldTags: old}
	if err := v.ss.dir.SaveOwnChain(chain); err != nil {
		return nil, failed(fmt.Errorf("engine: saving own/chain: %w", err), false)
	}
	own.chain, own.shards = chain, map[uint32]*state.OwnShard{0: {}}
	return chain, nil
}

// nextShard returns the number and the lines of the own shard of chain's
// tag that holds its next sequence number, where a commit's pending line
// goes (the plan's 3.1 step 11.4): the one the session's record holds, or
// else the file as this device's state loads it, which the record then
// keeps. Open keeps the shard of own/chain's latest line, which is another
// file than this one at sequence 1 or just past a multiple of 256, as 257
// [judgement: loaded here until Open loads that shard by the main Claude
// session's decision J93, so that no line a crash left in it is lost when
// the pending line is saved].
func (v *Vault) nextShard(chain *state.OwnChain) (uint32, *state.OwnShard, error) {
	k, ok := state.OwnShardOf(chain.NextSeq)
	if !ok {
		return 0, nil, fmt.Errorf("engine: own/chain's next sequence number %d has no own shard", chain.NextSeq)
	}
	if s := v.ss.own.shards[k]; s != nil {
		return k, s, nil
	}
	name := ownShardName(chain.Tag, k)
	s, err := v.ss.dir.LoadOwnTag(chain.Tag, k)
	if err != nil {
		return 0, nil, failed(fmt.Errorf("engine: loading %s: %w", name, err), true)
	}
	v.ss.own.keep(k, s)
	return k, s, nil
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
