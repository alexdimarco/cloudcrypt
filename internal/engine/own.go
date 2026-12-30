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
// its current tag that the session holds, by number.
//
// Open loads own/chain and the shard of its latest line, as slice 4's Open
// did so that damage stops the vault, and the shard of its next number
// when that is another file, as at sequence 1 or just past a multiple of
// 256, such as 257, only while the manifest loaded whole (loadState; the
// main Claude session's decision J93), and keeps what loads whole. An
// acceptance that rebuilds own replaces the record with what it saved
// (rebuildOwn). Commit reads it and keeps it as it saves own/chain and the
// lines of its segments (commitTag, nextShard), the record holding what
// was saved.
//
// A shard the record holds is loaded, empty or not (shard); one it does
// not hold is not loaded, never taken for empty (decision J94 of the main
// Claude session, point 2 (b)): it did not load whole, Open did not load
// it under a damaged or newer manifest, or own/chain moved into it in the
// session. A step that needs it loads it then, under the manifest's check
// (loadOwnShard), or fails, writing nothing. The fresh tag's shard 0 is
// held as loaded empty from the draw on, since no file can exist under a
// tag just drawn (decision J94, point 3). The later sub-steps of slice 5
// add the rest of the plan's 2.3 as they build what reads and changes it.
type ownSession struct {
	chain  *state.OwnChain
	shards map[uint32]*state.OwnShard
}

// drawn records that own/chain was saved as chain, with a tag just drawn:
// its shard 0 is held as loaded empty, since no file can exist under that
// tag, and no other shard (decision J94 of the main Claude session, point
// 3).
func (o *ownSession) drawn(chain *state.OwnChain) {
	o.chain, o.shards = chain, map[uint32]*state.OwnShard{0: {}}
}

// shard returns the own shard k of the current tag as the record holds it,
// and whether the record holds it, loaded whole, empty or not: a shard it
// does not hold is not loaded, never empty (ownSession).
func (o *ownSession) shard(k uint32) (*state.OwnShard, bool) {
	s, ok := o.shards[k]
	return s, ok && s != nil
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
// file; the session's record then holds it, with its own shard 0 loaded
// empty, since no file can exist under a tag just drawn (ownSession.drawn;
// decision J94 of the main Claude session, point 3). A fork is not looked
// for here: the plan's sub-step 9 adopts a fresh tag at the admission of a
// foreign segment (S5-3).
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
	own.drawn(chain)
	return chain, nil
}

// nextShard returns the number and the lines of the own shard of chain's
// tag that holds its next sequence number, where a commit's pending line
// goes (the plan's 3.1 step 11.4): the one the session's record holds, or
// else the file loaded now, under the manifest's check (loadOwnShard),
// which the record then keeps, never a shard not loaded taken for empty,
// so that no line a crash left in it is lost when the pending line is
// saved (decision J94 of the main Claude session, points 2 (b), 3 and 4).
// The record holds that shard from Open on, but where Open did not load it
// under a damaged or newer manifest, when S4-7 holds and Commit has
// refused already (stateHeld), and where own/chain moved into it in the
// session, past a multiple of 256: the commit after that move loads it.
// A load that fails, or that finds the file damaged or newer, fails the
// commit before any write, as a read that failed (the plan's S5-26 being
// its sub-step 4's).
func (v *Vault) nextShard(chain *state.OwnChain) (uint32, *state.OwnShard, error) {
	k, ok := state.OwnShardOf(chain.NextSeq)
	if !ok {
		return 0, nil, fmt.Errorf("engine: own/chain's next sequence number %d has no own shard", chain.NextSeq)
	}
	if s, ok := v.ss.own.shard(k); ok {
		return k, s, nil
	}
	s, err := v.loadOwnShard(chain.Tag, k)
	if err != nil {
		return 0, nil, err
	}
	v.ss.own.keep(k, s)
	return k, s, nil
}

// loadOwnShard loads, in the session, the own shard k of tag, a file that
// may never have been written, as the shard of own/chain's next number
// once own/chain moved into it, or one that S5-12's repair reads forward
// (decision J94 of the main Claude session, point 4). It loads the
// manifest first: one damaged in both copies or of a newer schema, as
// state reads it back after a failed write of it (state.Dir's
// writeManifest), cannot say whether the shard was ever written, and a
// shard missing in both copies would then load damaged or newer whatever
// the truth. So the manifest is noted, as Open's loadState notes it, which
// starts S4-7 and makes the view report-only (noteLoad), no shard is
// loaded, and the error, which wraps the manifest's state.ErrDamaged or
// state.ErrNewer and is not a *WriteStop, fails the step before it writes
// anything. With the manifest whole the load is exact: a shard never
// written loads empty, and one the manifest names written but that is
// missing in both copies, or damaged, gives its error, a read that
// failed, as nextShard returns it.
func (v *Vault) loadOwnShard(tag [16]byte, k uint32) (*state.OwnShard, error) {
	name := ownShardName(tag, k)
	if _, err := v.ss.dir.LoadManifest(); err != nil {
		if !errors.Is(err, state.ErrDamaged) && !errors.Is(err, state.ErrNewer) {
			return nil, failed(fmt.Errorf("engine: loading the manifest of this device's state: %w", err), true)
		}
		if nerr := v.noteLoad("the manifest", err); nerr != nil {
			return nil, nerr
		}
		return nil, fmt.Errorf("engine: %s, which may never have been written, is not loaded, since the manifest that says whether it was cannot be read (S4-7): %w", name, err)
	}
	s, err := v.ss.dir.LoadOwnTag(tag, k)
	if err != nil {
		return nil, failed(fmt.Errorf("engine: loading %s: %w", name, err), true)
	}
	return s, nil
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
