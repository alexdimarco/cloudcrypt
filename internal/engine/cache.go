// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The tree's cache (the slice 4 plan's 3.4 and 3.5, built in its sub-step
// 9; layout section 7; the M2 design's 6.2 with M2R-53): the snapshot of
// the tree, encoded with its key, which lists the segments it holds in
// full and names the inputs it was merged under and the generation and
// length of the history file its blocks are in.

// cachePolicy is the write policy of the cache (layout L-11 and LR-10;
// M2R-39; the plan's 3.4, "The write policy"): after a refresh, once
// afterRefresh segments were merged or a spill happened since the last
// write, and not within `within` of it; at Close, once atClose were merged
// or a spill happened since. A rebuild, or a change to the key's inputs,
// forces the next write, at the next refresh or Close (LR-10).
type cachePolicy struct {
	afterRefresh, atClose int
	within                time.Duration
}

// defaultCachePolicy returns the plan's write policy: 2,000 segments after
// a refresh, not within an hour of the last write, and 200 at Close
// [judgement, the layout's numbers].
func defaultCachePolicy() cachePolicy {
	return cachePolicy{afterRefresh: 2000, atClose: 200, within: time.Hour}
}

// cacheState is what a session keeps for the write policy of the cache
// (the plan's 2.3). It is read and changed only under the gate.
type cacheState struct {
	// merged counts the segments merged since the last write, and spilled
	// is set by a spill since it.
	merged  int
	spilled bool
	// forced: a rebuild since the last write, which forces the next one
	// (LR-10), so that the next Open does not rebuild again from the old
	// cache.
	forced bool
	// last is the time of this session's last write, zero before it
	// [judgement: the hour of the policy is counted from this session's
	// write, since the cache file's own time is not read]; failedAt is the
	// time of the last failed try, zero once a write succeeds.
	last, failedAt time.Time
	// newer: the cache file is of a newer schema, so the session never
	// writes it (design 6.1; the plan's 2.5).
	newer bool
	// keyed are the inputs of the cache key under which the tree was
	// built, loaded or last written; any change of them forces the next
	// write (LR-10).
	keyed keyInputs
}

// keyInputs are the inputs of the cache key whose change makes an Open
// rebuild the tree (the M2 design's 6.2 with M2R-53; the plan's 3.4, "The
// key"): every field but the segments, the release set, the history file's
// generation and length, and the code version, which Snapshot.Encode sets
// and tree.Decode checks.
type keyInputs struct {
	retirements, countingRuns, refused [32]byte
	profile                            uint16
	unicode                            string
}

// inputs returns the key inputs of the session now: the SHA-256 of the
// engine's encoding (hashIDs) of the key ids anchors records as retired,
// and of the empty set for the counting runs and the refused-version map,
// which slice 6 fills, so that its first build rebuilds once [judgement];
// names.ProfileID; and the Unicode tables (names.UnicodeTables, or the
// tests' seam Options.unicode; question Q11).
func (v *Vault) inputs() keyInputs {
	var retired [][16]byte
	if v.anchors != nil {
		retired = v.anchors.Retired
	}
	return keyInputs{
		retirements:  hashIDs("retirements", retired),
		countingRuns: hashIDs("counting runs", nil),
		refused:      hashIDs("refused versions", nil),
		profile:      names.ProfileID,
		unicode:      v.o.unicodeTables(),
	}
}

// hashIDs returns the SHA-256 of the engine's encoding of a set of 16-byte
// ids, one input of the cache key (the plan's 3.4, "The key"): the text
// "cloudcrypt engine cache key: " and a label that names the input, a zero
// byte, the count of distinct ids in 8 bytes, big-endian, and the ids in
// ascending byte order, each once [judgement: the encoding].
func hashIDs(label string, ids [][16]byte) [32]byte {
	sorted := slices.Clone(ids)
	slices.SortFunc(sorted, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	sorted = slices.Compact(sorted)
	h := sha256.New()
	h.Write([]byte("cloudcrypt engine cache key: " + label + "\x00"))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(sorted))))
	for _, id := range sorted {
		h.Write(id[:])
	}
	return [32]byte(h.Sum(nil))
}

// hashRelease returns the SHA-256 of the engine's encoding of the release
// set the tree holds (listSession.release; orphans.go), the cache key's
// Release: as hashIDs encodes a set, with the label "release set" and each
// root as its node and the parent id that holds it back, 32 bytes, in
// ascending byte order. A different release set forces neither a rebuild
// nor a write: an Open merges the current set into the cache's tree (the
// M2 design's 6.2; the plan's 3.4).
func hashRelease(rel map[tree.Root]bool) [32]byte {
	roots := make([][32]byte, 0, len(rel))
	for rt, on := range rel {
		if on {
			var b [32]byte
			copy(b[:16], rt.Node[:])
			copy(b[16:], rt.Missing[:])
			roots = append(roots, b)
		}
	}
	slices.SortFunc(roots, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	h.Write([]byte("cloudcrypt engine cache key: release set\x00"))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(roots))))
	for _, rt := range roots {
		h.Write(rt[:])
	}
	return [32]byte(h.Sum(nil))
}

// heldSegments returns the segments the tree holds in full, in ascending
// byte order, which the cache key lists (layout LR-2): the rows of the seen
// set that are merged and not gone. A step of a merge ends at a segment
// boundary and clears the rows of its segments only once the tree holds
// them (Vault.merge), so the list never names a segment the tree holds in
// part. It is built for each write, about 16 bytes a segment [arithmetic].
func (v *Vault) heldSegments() []wire.ObjectID {
	var ids []wire.ObjectID
	v.seen.each(func(r *seenRow) {
		if r.flags&(rowUnmerged|rowGone) == 0 {
			ids = append(ids, r.id)
		}
	})
	slices.SortFunc(ids, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// cacheDue reports whether the write policy writes the cache now (the
// plan's 3.4, "The write policy"; layout L-11 and LR-10): after a refresh,
// or at Close (atClose). Never while the cache file is of a newer schema
// or there is no tree. A rebuild since the last write, or a change of the
// key's inputs, forces a write, whatever was merged and whenever the last
// write was (LR-10) [judgement: the policy's hour and counts are for
// merges]; otherwise after a refresh once afterRefresh segments were merged
// or a spill happened since the last write, and not within the policy's
// hour of this session's last write, and at Close once atClose were merged
// or a spill happened. After a failed write, which stays due, no refresh
// tries again before the policy's hour has passed since it failed, but
// Close does (the main Claude session's decision C2 of 2026-12-14, finding
// failed-cache-write-retried-every-refresh): each try flushes the history
// file and encodes the whole snapshot, about 64 to 69 MB at the year scale,
// which a full disk would refuse at every refresh. A time of the policy
// ahead of now, after the clock went back, is set to now first (design
// 6.4).
func (v *Vault) cacheDue(now time.Time, atClose bool) bool {
	c := &v.cache
	if c.newer || v.tree == nil || v.hist == nil {
		return false
	}
	if c.last.After(now) {
		c.last = now
	}
	if c.failedAt.After(now) {
		c.failedAt = now
	}
	pol := v.o.cachePolicy()
	if !atClose && !c.failedAt.IsZero() && now.Sub(c.failedAt) < pol.within {
		return false
	}
	if c.forced || c.keyed != v.inputs() {
		return true
	}
	if atClose {
		return c.merged >= pol.atClose || c.spilled
	}
	if !c.last.IsZero() && now.Sub(c.last) < pol.within {
		return false
	}
	return c.merged >= pol.afterRefresh || c.spilled
}

// writeCache writes the cache of the session's tree (the plan's 3.4 and
// 3.5, "the cache last, after Log.Sync"): the history file is flushed
// first (L-11), then SaveCache writes the snapshot with its key, which lists
// the segments it holds in full (heldSegments; LR-2), its inputs, the
// release set it holds, and the generation and length of the history
// file, or the zero generation and 0 when the session has none, which the
// next Open then needs none of [judgement]. A cache file of a newer schema
// is never written (state.ErrNewer; design 6.1): the session then writes no
// cache. Any other failure leaves the older cache, from which the next Open
// starts, or rebuilds when it cannot use it (design 6.2): it is returned as
// a failed state write, which the session records in
// Status.LastStateWriteFailure, the write staying due, but stops nothing
// (the main Claude session's decision C2 of 2026-12-14). A snapshot over
// one of Decode's caps is refused by Encode, so no cache every Open would
// refuse is written (the plan's note of 2026-12-11 beside 3.4).
func (v *Vault) writeCache(now time.Time) error {
	c := &v.cache
	err := v.hist.sync()
	if err != nil {
		err = fmt.Errorf("engine: flushing the history file before writing the tree's cache: %w", err)
	} else {
		in := v.inputs()
		key := tree.CacheKey{
			Segments: v.heldSegments(), Retirements: in.retirements, CountingRuns: in.countingRuns,
			Refused: in.refused, Release: hashRelease(v.list.release), Profile: in.profile, Unicode: in.unicode,
		}
		key.StoreGen, key.StoreLen = v.hist.extent()
		t := v.tree
		err = v.ss.dir.SaveCache(func(w io.Writer) error { return t.Encode(w, key) })
		switch {
		case err == nil:
			c.merged, c.spilled, c.forced, c.keyed = 0, false, false, in
			c.last, c.failedAt = now, time.Time{}
			return nil
		case errors.Is(err, state.ErrNewer):
			c.newer = true
			return nil
		}
		err = fmt.Errorf("engine: writing the tree's cache: %w", err)
	}
	c.failedAt = now
	return failed(err, false)
}

// rebuild builds the tree of the seen set's segments at Open (the slice 4
// plan's 3.1 step 7 and 3.4, "Rebuild"; layout section 5 and L-9), as Open
// does with no cache; loading the cache, and the cut of the history file
// back to its length, come with sub-step 9 of the plan. A tree.Builder over
// a new generation of the history file (sessionStore) is given the records
// of every row of the seen set, each segment read again at its correct
// name, which its row records (F-014; the slice 4 plan's question Q29,
// (b)), at most its length, which the row records, and one byte
// (loadSegment), and opened under its key, whatever that key is now (S4-2):
// one that cannot be read or opened now, as a segment that left the folder
// or whose file sits only under another name, is recorded as not merged,
// stays out of the tree and is merged once it is delivered again (layout
// LR-10): Open's listing, which follows and is full, reads its file under
// any name it lists, a copy under another name included, merges it if it is
// delivered, and otherwise gives it its first-seen time and back-off, so
// Open reads such a segment at most twice at its correct name, here and in
// the listing, and a copy of it under another name once, in the listing.
// Rows that accepting the folder dropped (M2R-8) are not merged. Then
// Finish derives every node once, with the
// refused-version map, empty until slice 6, and the release set of the
// orphan clock (orphans.go), the roots that the last whole full listing
// released (listSession.startOrphans). While S4-7 holds the tree is built
// so too, from the seen set as loaded (the plan's 2.5). The rebuild forces
// the next write of the cache (cacheDue; LR-10).
//
// The old generations of the history file are then removed (layout 4,
// "Generations"); one that cannot be removed now, as one another process
// holds open on Windows, is left for the next Open and counted in
// Status.StaleStoreFiles. Only the context's end and a failure of the
// history file stop the rebuild.
func (v *Vault) rebuild(ctx context.Context) error {
	b := tree.NewBuilder(v.hist)
	var err error
	v.seen.each(func(r *seenRow) {
		if err != nil || r.flags&rowGone != 0 {
			return
		}
		if err = ctx.Err(); err != nil {
			return
		}
		p := &pendingSeg{id: r.id, rel: format.SegmentPath(r.id), key: v.seen.keyID(r), size: r.size}
		ents, ok, lerr := v.loadEntries(ctx, p)
		switch {
		case lerr != nil:
			err = lerr
			return
		case !ok:
			return
		}
		if aerr := b.Add(ents); aerr != nil {
			err = fmt.Errorf("engine: rebuilding the tree: %w", aerr)
			return
		}
		r.flags &^= rowUnmerged
	})
	if err != nil {
		return err
	}
	t, err := b.Finish(nil, v.list.release)
	if err != nil {
		return fmt.Errorf("engine: rebuilding the tree: %w", err)
	}
	v.tree = t
	// The rebuild forces the next write of the cache, so that the next Open
	// does not rebuild again from the old cache (LR-10).
	v.cache.forced, v.cache.keyed = true, v.inputs()
	gen, _ := v.hist.made()
	if err := v.ss.dir.RemoveLogs(historyFile, gen); err != nil {
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			v.staleLogs = len(joined.Unwrap())
		}
	}
	return nil
}
