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
	"io/fs"
	"slices"
	"time"
	"weak"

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

// cacheMax is the most of the cache that Open decodes: 256 MiB, against
// about 64 to 69 MB at the year scale (the plan's 3.4, "At Open"; the
// layout review's note on sizes) [judgement].
const cacheMax = 256 << 20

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
	// only holds, while S4-7 holds, the segments that the loaded cache's
	// key lists and the seen set as loaded lacks, their shard file damaged
	// or newer, which the tree holds all the same (the plan's 2.5), so that
	// every later key lists them; it is empty otherwise, and a rebuild
	// empties it.
	only []wire.ObjectID
	// onDisk is the store of the generation of the history file that the
	// cache on disk names: the one the cache Open loaded names (loadCache),
	// or the one the session's last successful write of the cache named
	// (writeCache); nil when that cache names none, or the session took no
	// cache and wrote none, or the cache file is of a newer schema. Close
	// removes the generations only after a failed read of it (the main
	// Claude session's decision J52 of 2026-12-15).
	onDisk *sessionStore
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
// state the tree holds (listSession.release; orphans.go), the cache key's
// Release: as hashIDs encodes a set, with the label "release set", or
// "release set, every orphan root but these" in that mode (the main Claude
// session's decision G1 of 2026-12-15), and each root of the set as its
// node and the parent id that holds it back, 32 bytes, in ascending byte
// order. A different release state forces neither a rebuild nor a write:
// an Open merges the current state into the cache's tree (the M2 design's
// 6.2; the plan's 3.4).
func hashRelease(rel releaseState) [32]byte {
	roots := make([][32]byte, 0, len(rel.roots))
	for rt, on := range rel.roots {
		if on {
			var b [32]byte
			copy(b[:16], rt.Node[:])
			copy(b[16:], rt.Missing[:])
			roots = append(roots, b)
		}
	}
	slices.SortFunc(roots, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	label := "release set"
	if rel.allBut {
		label = "release set, every orphan root but these"
	}
	h := sha256.New()
	h.Write([]byte("cloudcrypt engine cache key: " + label + "\x00"))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(roots))))
	for _, rt := range roots {
		h.Write(rt[:])
	}
	return [32]byte(h.Sum(nil))
}

// inputsOf returns the inputs that the cache key k names.
func inputsOf(k *tree.CacheKey) keyInputs {
	return keyInputs{retirements: k.Retirements, countingRuns: k.CountingRuns, refused: k.Refused, profile: k.Profile, unicode: k.Unicode}
}

// heldSegments returns the segments the tree holds in full, in ascending
// byte order, which the cache key lists (layout LR-2): the rows of the seen
// set that are merged, and, while S4-7 holds, the segments the loaded cache
// held that the seen set as loaded lacks (cacheState.only). A step of a
// merge ends at a segment boundary and clears the rows of its segments only
// once the tree holds them (Vault.merge), so the list never names a segment
// the tree holds in part. A gone row (M2R-8) is merged only while a tree
// from before the seen reset of an acceptance stands, which holds its
// records: no rebuild merges one (Vault.rebuild), and accepting the folder
// lets go of the tree before it marks a row gone (AcceptFolder), so no cache
// is written then (cacheDue). Should one be, its key names that gone row,
// and Open refuses it (loadCache) [judgement: defence in depth, the main
// Claude session's decision J34 of 2026-12-15]. It is built for each write,
// about 16 bytes a segment [arithmetic].
func (v *Vault) heldSegments() []wire.ObjectID {
	var ids []wire.ObjectID
	v.seen.each(func(r *seenRow) {
		if r.flags&rowUnmerged == 0 {
			ids = append(ids, r.id)
		}
	})
	ids = append(ids, v.cache.only...)
	slices.SortFunc(ids, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// cacheDue reports whether the write policy writes the cache now (the
// plan's 3.4, "The write policy"; layout L-11 and LR-10): after a refresh,
// or at Close (atClose). Never while the cache file is of a newer schema,
// there is no tree, as after a rebuild that failed, or the current
// generation of the history file failed, the rebuild it asks for being due
// [judgement: a cache over a generation that failed would only make the
// next Open meet the failure; the rebuild forces the next write]. A rebuild
// since the last write, or a change of the key's inputs, forces a write,
// whatever was merged and whenever the last write was (LR-10) [judgement:
// the policy's hour and counts are for merges]; otherwise after a refresh
// once afterRefresh segments were merged or a spill happened since the last
// write, and not within the policy's hour of this session's last write, and
// at Close once atClose were merged or a spill happened. After a failed
// write, which stays due, no refresh tries again before the policy's hour
// has passed since it failed, but Close does (the main Claude session's
// decision C2 of 2026-12-14, finding
// failed-cache-write-retried-every-refresh): each try flushes the history
// file and encodes the whole snapshot, about 64 to 69 MB at the year scale,
// which a full disk would refuse at every refresh. A time of the policy
// ahead of now, after the clock went back, is set to now first (design
// 6.4).
func (v *Vault) cacheDue(now time.Time, atClose bool) bool {
	c := &v.cache
	if c.newer || v.tree == nil || v.hist == nil || v.hist.failed.Load() {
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
// release state it holds, and the generation and length of the history
// file, or the zero generation and 0 when the session has none, which the
// next Open then needs none of [judgement]. A cache file of a newer schema
// is never written (state.ErrNewer; design 6.1): the session then writes no
// cache, and the file sets StopStateNewer, the view turning report-only, as
// at Open (the plan's 2.5; decision G9). Any other failure leaves the older cache, from which the next Open
// starts, or rebuilds when it cannot use it (design 6.2): it is returned as
// a failed state write, which the session records in
// Status.LastStateWriteFailure, the write staying due, but stops nothing
// (the main Claude session's decision C2 of 2026-12-14). A snapshot over
// one of Decode's caps is refused by Encode, so no cache every Open would
// refuse is written (the plan's note of 2026-12-11 beside 3.4). The whole
// write, the flush of the history file and the encoding included, holds
// the bound of history queries (holdBound; the main Claude session's
// decision J26 of 2026-12-15).
func (v *Vault) writeCache(now time.Time) error {
	defer v.holdBound()()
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
			// The cache on disk now names the session's generation, or none
			// (decision J52).
			c.onDisk = nil
			if key.StoreLen > 0 {
				c.onDisk = v.hist
			}
			return nil
		case errors.Is(err, state.ErrNewer):
			// Another process wrote a cache of a newer schema into this
			// state folder during the session: it sets StopStateNewer, as
			// a state file of a newer schema does at Open, the view turning
			// report-only (the plan's 2.5; the main Claude session's
			// decision G9 of 2026-12-15). No cache this build takes is on
			// disk then (decision J52).
			c.newer, c.onDisk = true, nil
			v.ss.newer = append(v.ss.newer, cacheFile)
			v.noteStateBad(false)
			return nil
		}
		err = fmt.Errorf("engine: writing the tree's cache: %w", err)
	}
	c.failedAt = now
	return failed(err, false)
}

// loadCache takes the tree from the cache at Open (the plan's 3.1 step 7
// and 3.4, "At Open"; layout section 7; the M2 design's 6.2), and reports
// whether it did, with the cache key's Release, the SHA-256 of the release
// state its tree holds: the cache decodes within cacheMax over the session's
// history store, bound to no file yet, since tree.Decode reads no block
// (the plan's 2.4, "Late binding"); its key's inputs are the session's
// (inputs), the code version having been checked by Decode; every segment
// its key lists is a row of the seen set that accepting the folder did not
// drop (M2R-8; the revision of the plan's sub-steps 11 and 12); and the
// generation of the history file it names opens, cut back to the length
// it names (openHistory). The rows its key lists are then the rows the tree
// holds, and the store reads and appends that generation. Any other outcome
// means a rebuild (design 6.2), a cache file that cannot be read now
// included [judgement: the cache is rebuildable]. A cache of a newer schema
// sets StopStateNewer, as every state file of a newer schema does, and the
// session never writes the cache (the plan's 2.5). While S4-7 holds, a
// segment the key lists that the seen set as loaded lacks, its shard file
// damaged or newer, is kept in the tree and in later keys (cacheState.only),
// with no catch-up and no rebuild for it (the plan's 2.5). A different
// release state forces no rebuild: catchUp merges the session's into the
// tree. The tree taken is bound to the bound of history queries
// (Vault.bound). Only the context's end is an error. The key is checked as
// soon as it is read, before any table is decoded, so a cache refused for
// its key costs no decoded tree (tree.DecodeChecked; the main Claude
// session's decision G8 of 2026-12-15), and state's check of the file's
// SHA-256, which follows the whole body, is not made for it.
func (v *Vault) loadCache(ctx context.Context) (loaded bool, release [32]byte, err error) {
	var t *tree.Snapshot
	var key tree.CacheKey
	var only []wire.ObjectID
	usable := func(k *tree.CacheKey) error {
		if inputsOf(k) != v.inputs() {
			return errCacheRefused
		}
		for _, id := range k.Segments {
			switch r := v.seen.row(id); {
			case r == nil && v.ss.durableBad:
				only = append(only, id)
			case r == nil, r.flags&rowGone != 0:
				return errCacheRefused
			}
		}
		return nil
	}
	lerr := v.ss.dir.LoadCache(func(r io.Reader) error {
		var derr error
		t, key, derr = tree.DecodeChecked(r, cacheMax, v.hist, usable)
		return derr
	})
	switch {
	case errors.Is(lerr, state.ErrNewer):
		v.cache.newer = true
		v.ss.newer = append(v.ss.newer, cacheFile)
		return false, release, nil
	case lerr != nil:
		return false, release, nil
	}
	log, ok, err := v.openHistory(ctx, &key)
	if err != nil || !ok {
		return false, release, err
	}
	v.hist.bind(log, key.StoreGen)
	if log != nil {
		// The generation the cache on disk names (decision J52).
		v.cache.onDisk = v.hist
	}
	for _, id := range key.Segments {
		if r := v.seen.row(id); r != nil {
			r.flags &^= rowUnmerged
		}
	}
	v.tree = v.bound.Bind(t)
	v.cache.only, v.cache.keyed = only, inputsOf(&key)
	return true, key.Release, nil
}

// errCacheRefused: the cache's key does not fit the session, so Open
// rebuilds the tree (loadCache).
var errCacheRefused = errors.New("engine: the tree's cache does not fit this session")

// cacheFile is the name of the cache in this device's state of a vault, as
// Status's reasons and the plan's 2.5 name it.
const cacheFile = "tree.cache"

// The tries of opening the history file at Open: the numbers of
// platform.RenameWithRetry, 10 tries in all, waiting 25 ms and doubling up
// to 400 ms between them (the plan's 3.4, "At Open"), through
// Options.Clock, since design 2.1 gives the engine no edge to
// internal/platform.
const (
	historyTries     = 10
	historyFirstWait = 25 * time.Millisecond
	historyMaxWait   = 400 * time.Millisecond
)

// openHistory opens the generation of the history file that the cache key
// names, cut back to the length it names (state.Dir.OpenLog; layout L-6 and
// section 7: what follows was appended after the cache was written, and
// nothing refers to it), and reports whether the cache can use it. A key
// that names no history file, a length of 0, needs none [judgement]. A
// missing or shorter file, or a damaged one, means a rebuild (layout 7);
// one of a newer schema too, setting StopStateNewer, the newer file being
// left as it is (the plan's 2.5). Any other error, such as another process
// holding the file without sharing its writing on Windows, is tried again
// up to historyTries times in all, through Options.Clock, and then means a
// rebuild into a new generation (layout 4, Windows) [judgement: the engine
// cannot tell a sharing violation apart, so it tries every such error
// again]. Only the context's end, while it waits, is an error.
func (v *Vault) openHistory(ctx context.Context, key *tree.CacheKey) (*state.Log, bool, error) {
	if key.StoreLen == 0 {
		return nil, true, nil
	}
	wait := historyFirstWait
	for try := 1; ; try++ {
		log, err := v.ss.dir.OpenLog(historyFile, key.StoreGen, key.StoreLen)
		switch {
		case err == nil:
			return log, true, nil
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, state.ErrLogDamaged):
			return nil, false, nil
		case errors.Is(err, state.ErrNewer):
			v.ss.newer = append(v.ss.newer, historyFile)
			return nil, false, nil
		case try == historyTries:
			return nil, false, nil
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-v.o.Clock.After(wait):
		}
		wait = min(2*wait, historyMaxWait)
	}
}

// catchUp merges, at Open, the rows of the seen set that the cache's tree
// does not hold (the plan's 3.4, "At Open"; layout section 7, "After a
// crash"): those merged since the cache was written, and those that a
// rebuild or a merge could not read then, each read at its correct name,
// in steps of at most stepRecords records, publishing none (Vault.merge).
// A row that cannot be read now stays unmerged, and Open's listing, which
// is full, reads its file under any name and merges it once it is delivered
// (LR-10). When nothing merged and the release state of the orphan clock
// (listSession.release, which startOrphans set) differs from the one the
// cache's tree holds, whose SHA-256 is release, that state is merged alone,
// a merge's release state being whole (the M2 design's 6.2 and 3.2).
// A failure of the history file that the merge meets is recorded, and
// holds back only the segments whose merge meets it, marked stopped for
// Open's listing to merge once it ends (Vault.merge; the main Claude
// session's decision G4 of 2026-12-15), so merge gives no error for it;
// one that the spill after the merge of the release state alone meets is
// returned, wrapping tree.ErrStore, and treeAtOpen records it, keeping the
// tree as far as it is caught up (decision G7); one that the merge of the
// release state alone meets is returned wrapping errReleaseUnmerged too,
// the tree then holding the cache's release state, and treeAtOpen rebuilds
// (decision G27). The bound of history queries (Vault.bound) is held
// throughout, its reads of the rows' segments included, though no view is
// published yet, so that no query can wait on it (the porter's judgement
// (a), which the main Claude session's round after sub-step 11's build
// confirms; merge's own holds for each step nest in this one).
func (v *Vault) catchUp(ctx context.Context, release [32]byte) error {
	defer v.holdBound()()
	pend := map[wire.ObjectID]*pendingSeg{}
	v.seen.each(func(r *seenRow) {
		if r.unmerged() {
			pend[r.id] = &pendingSeg{id: r.id, rel: format.SegmentPath(r.id), key: v.seen.keyID(r), size: r.size}
		}
	})
	before := v.cache.merged
	if _, err := v.merge(ctx, pend, v.o.Clock.Now(), true); err != nil {
		return err
	}
	if v.cache.merged != before || hashRelease(v.list.release) == release {
		return nil
	}
	next, _, err := tree.Merge(v.tree, v.list.release.input(nil))
	if err != nil {
		return fmt.Errorf("%w: %w", errReleaseUnmerged, historyFailure(fmt.Errorf("engine: merging the release set into the cache's tree: %w", err), true))
	}
	v.tree = next
	if next.OverlayBytes() >= tree.OverlayCap {
		sp, err := next.Spill()
		if err != nil {
			return historyFailure(fmt.Errorf("engine: spilling the tree to the history file: %w", err), false)
		}
		v.tree = sp
		v.cache.spilled = true
	}
	return nil
}

// treeAtOpen is Open's step 7 (the plan's 3.1 step 7 and 3.4, "At Open"):
// the tree from the cache, caught up (loadCache, catchUp), or else rebuilt
// (rebuild). A catch-up that meets a failure of the history file
// (tree.ErrStore), as a damaged block before the length the cache names
// gives, keeps the cache's tree as far as it caught it up, the segments
// whose merge met the failure staying unmerged, marked stopped (Vault.merge),
// and the failure is recorded as Status.LastStateWriteFailure: Open
// publishes that tree, and the rebuild the failure asks for comes at the
// first refresh, where LR-10's wait applies, while a segment the tree holds
// is missing or not delivered (rebuildInSession; the main Claude session's
// decision G7 of 2026-12-15, finding open-rebuild-skips-lr10-wait of the
// review of sub-step 9). Its generation is the session's, kept open. But
// when the catch-up's merge of the session's release state alone fails,
// the tree holds the cache's release state, which may release a root the
// orphan clock now holds back, as after the clock went back, and no view
// Open publishes may (decision G1): the failure is recorded and Open
// rebuilds the tree now, into a new generation (rebuildAtOpen; the main
// Claude session's decision G27 of 2026-12-15, finding
// g7-catchup-release-failure-publishes-cache-release of the review of
// sub-step 9's round 2). Then every generation of the history file but
// the session's is removed (removeOldHistory). With no cache it can use,
// step 7's Builder is kept open through Open's listing (buildAtOpen;
// firstsync.go; the main Claude session's decision J82 of 2026-12-27),
// but while timers holds a spell of roots past the share and the seen set
// holds a row, when the rebuild is finished first, as before.
func (v *Vault) treeAtOpen(ctx context.Context) error {
	loaded, release, err := v.loadCache(ctx)
	switch {
	case err != nil:
		return err
	case !loaded && (v.list.orphanSpell == 0 || v.seen.empty()):
		err = v.buildAtOpen(ctx)
	case !loaded:
		err = v.rebuild(ctx)
	default:
		err = v.catchUp(ctx, release)
		switch {
		case errors.Is(err, errReleaseUnmerged):
			v.noteFailure(err)
			err = v.rebuildAtOpen(ctx)
		case errors.Is(err, tree.ErrStore):
			v.noteFailure(err)
			err = nil
		}
	}
	if err != nil {
		return err
	}
	v.removeOldHistory()
	return nil
}

// rebuildAtOpen rebuilds the tree into a new generation of the history file
// at Open, when the settling of the release state of the one view Open
// publishes fails to read the history file, a failure the catch-up or Open's
// listing may have met before it (Open; the main Claude session's decision
// G7 of 2026-12-15), or when the catch-up's merge of the session's release
// state alone fails (treeAtOpen; decision G27): no view may show a root
// released that the orphan clock holds back (decision G1), so Open rebuilds
// rather than publish that tree [judgement]. The generation that failed is closed first, nothing having
// been published from it, Open publishing once at its end, so that the next
// Open's removal of the old generations removes it, which on Windows it
// could not while it was open (finding windows-removes-held-generation-at-open
// of the check of the design of sub-steps 9 and 10).
func (v *Vault) rebuildAtOpen(ctx context.Context) error {
	v.hist.close()
	v.hist = v.newSessionStore()
	v.tree = nil
	return v.rebuild(ctx)
}

// rebuildDue reports whether the tree must be rebuilt (layout L-5; the
// plan's 3.3 and 3.4, "When"): a read or write of the current generation of
// the history file failed (sessionStore.failed), by a merge, a spill or a
// query of any view over it, at Open or in the session, or a rebuild during
// the session did not finish, leaving no tree. A refresh then rebuilds
// (rebuildInSession).
func (v *Vault) rebuildDue() bool { return v.tree == nil || v.hist.failed.Load() }

// heldMissing reports whether a row of the seen set whose records the tree
// holds, merged and not gone, has a first-missing time: the sentinel found
// its segment missing or not delivered at the last listing of log/ it
// judged, and has not found it present since (sentinel.go). A rebuild then
// could not read it and would drop its versions until it returns, so a
// rebuild that a failure of the history file asks for waits (layout LR-10),
// for rows the tree holds only (the main Claude session's decision C5 of
// 2026-12-14): a row the tree does not hold loses nothing by a rebuild, and
// one missing for long would otherwise hold every rebuild back for good. A
// row past the sentinel's cap of first-missing times of its shard keeps no
// time, and holds no rebuild back [judgement: its shard then holds that many
// missing rows].
func (v *Vault) heldMissing() bool {
	for b := range v.seen.shards {
		sh := &v.seen.shards[b]
		for i := range sh.rows {
			if sh.rows[i].flags&(rowUnmerged|rowGone) == 0 && v.sent.timeOf(byte(b), i) != 0 {
				return true
			}
		}
	}
	return false
}

// rebuildInSession rebuilds the tree during a session, at a refresh, after
// its key-file pass and before its listing, when a failure of the history
// file asked for it (rebuildDue; the plan's 3.4, "When" and "Unpublish
// first"). With wait set, as a refresh asks, it waits while a row the tree
// holds counts as missing or not delivered (heldMissing; LR-10, narrowed by
// the decision C5): the session keeps the views it has, its merges going on
// into the current history file, only the segments whose merge meets the
// failure stopping (Vault.merge; decision G4), until a listing finds the
// segment present. Otherwise it
// first publishes a placeholder, an empty tree, Rebuilding and report-only,
// whose Entry waits (LR-13), so that only the Builder is alive once M3 lets
// go of the old views, the session holding nothing of the old tree while
// the Builder runs (Vault.rebuild; the main Claude session's decision G19
// of 2026-12-15); then rebuilds into a new generation, the old one
// staying open until Close for the views still held (the plan's 2.4); and
// publishes the rebuilt view, which forces the next write of the cache
// (LR-10). The rows it could not read stay unmerged, and the same
// refresh's listing is full (Vault.rebuild; decision G5), which merges a
// row found delivered under any name, in any shard folder it lists; their
// shard folders are also marked to be listed, for a refresh whose listing
// leaves a folder stood in for out and is not full. A row whose records the
// tree from before an acceptance held (rowHeld) that it could not read is
// listed in accepted as a segment of unknown versions, accepted saved again
// before the rebuilt view is published (listUnread; the main Claude
// session's decision J59 of 2026-12-19), and hidden, holding the views of
// the session report-only until it is read again, a second guard, and a
// row it read is hidden no more (rowHidden; decision J35 of 2026-12-15);
// what it listed is returned in listed, for AcceptFolder's result. While
// S4-7 holds, as when accepted itself loads damaged or newer now, nothing
// is listed or saved, as question Q17 has it, and the rebuilt view is
// published all the same, report-only through S4-7, so the session never
// locks on the placeholder; each such row is hidden, and the acceptance
// that ends S4-7 drops it and lists its versions (dropsRow; decisions J65
// and J66 of 2026-12-19). The
// rebuilt tree's release state is settled
// at now, the refresh's time, before it is published (Vault.settled; the
// main Claude session's decision G1 of 2026-12-15); the bound of history
// queries (Vault.bound) is held while it rebuilds and while it settles,
// not while the placeholder is published. A rebuild that fails,
// or whose settling fails, leaves the placeholder and no tree, and gives
// its error; its generation, over which no view was published, is closed
// at once and its file removed, or left for the next Open's removal when
// it cannot be removed now (dropRebuild), so that oldHists holds only the
// generations views were published over. After a failure of the history
// file, as a full disk gives, the next try comes at the first refresh once
// Limits.FullListing has passed since the failure, with no wait
// [judgement: each try reads every seen segment again until it fails], the
// placeholder staying the view meanwhile, and the refreshes before it make
// no try (the main Claude session's decision G6 of 2026-12-15, finding
// failed-rebuild-generations-held-open of the review of sub-step 9); after
// the end of the refresh's context, or any other error, the next refresh
// tries again at once (decision G26 of 2026-12-15, finding
// g6-cancelled-rebuild-waits-full-listing of the review of sub-step 9's
// round 2). A listing of the rows it could not read whose load of accepted
// fails, but by damage or a newer schema, or whose save of it fails, drops
// the rebuild in the same way, the rows keeping their mark, and the next
// refresh tries again at once, as after an error of an acceptance's step 6
// (decisions J59 and J34) [judgement: a save that keeps failing, as on a
// full disk, has each refresh rebuild again, the cost decision G6 avoids
// for the history file]. The listing's save also clears accepted's
// HeldUnlisted mark, which an acceptance's step 5 saved, and the listing
// makes a save for that alone when the mark is set and no row is to be
// listed; a failed save that only clears the mark keeps the rebuilt view,
// which leaves out no row the acceptance held unlisted, and is given after
// it is published, wrapped in errHeldMarkKept, the mark staying set for
// the next Open (listUnread; the main Claude session's decision J78 of
// 2026-12-26). A time of the failure ahead of
// now, after the clock went back, is set to now first (design 6.4). It
// reports whether it published a view.
func (v *Vault) rebuildInSession(ctx context.Context, now time.Time, wait bool) (published bool, listed AcceptResult, err error) {
	switch {
	case v.tree == nil:
		if v.rebuildFailed.After(now) {
			v.rebuildFailed = now
		}
		if now.Sub(v.rebuildFailed) < v.o.Limits.FullListing {
			return false, AcceptResult{}, nil
		}
	case wait && v.heldMissing():
		return false, AcceptResult{}, nil
	default:
		v.unpublishTree()
		published = true
	}
	if err := v.rebuild(ctx); err != nil {
		v.dropRebuild(now, err)
		return published, AcceptResult{}, err
	}
	// The settling merges into the rebuilt tree, under the bound of history
	// queries as the rebuild was (Vault.bound).
	release := v.holdBound()
	t, err := v.settled(v.tree, now)
	release()
	if err != nil {
		v.dropRebuild(now, err)
		return published, AcceptResult{}, err
	}
	// The rows the tree from before an acceptance held that the rebuild
	// could not read are listed, and the list saved, before the rebuilt view
	// is published (decision J59), but not while S4-7 holds, which lists
	// nothing and publishes (decisions J65 and J66). A failure leaves the
	// placeholder, each row keeping its mark, and the rebuild due at the
	// next refresh, with no wait (decision J34).
	listed, err = v.listUnread()
	// A failed save that would only have cleared accepted's HeldUnlisted
	// mark keeps the rebuilt view, and is given after it is published
	// (errHeldMarkKept; the main Claude session's decision J78 of
	// 2026-12-26).
	var kept error
	if errors.Is(err, errHeldMarkKept) {
		kept, err = err, nil
	}
	if err != nil {
		v.dropRebuild(now, err)
		v.rebuildFailed = time.Time{}
		return published, AcceptResult{}, err
	}
	v.tree, v.rebuildFailed = t, time.Time{}
	// A row the tree from before an acceptance held (rowHeld) that the
	// rebuild could not read, listed now, is hidden, and a row it read is no
	// longer (rowHidden; the main Claude session's decisions J35 of
	// 2026-12-15 and J59 of 2026-12-19).
	v.seen.each(func(r *seenRow) {
		held := r.flags&rowHeld != 0
		r.flags &^= rowHeld
		switch {
		case r.unmerged():
			v.list.recheck[shardNames[r.id[0]]] = true
			if held {
				r.flags |= rowHidden
			}
		case r.flags&rowUnmerged == 0:
			r.flags &^= rowHidden
		}
	})
	v.publishView(v.tree)
	return true, listed, kept
}

// unpublishTree lets go of the session's tree before it is rebuilt (the
// plan's 3.4, "Unpublish first"; layout LR-13): it publishes the
// placeholder; keeps the current generation of the history file open for
// the views published over it that are still held (oldHists), giving the
// session a store over no file yet; and holds no tree, nor does the listing
// session (listSession.forgetTree; decision G19). So no cache is written
// until a rebuild makes a tree (cacheDue), and a refresh rebuilds at once
// (rebuildDue; rebuildInSession, with no time of a failed rebuild to wait
// from). A rebuild during the session calls it as it begins, and accepting
// the folder as its step 6 begins, so that an error of step 6 or 7 leaves
// no tree from before the acceptance (AcceptFolder; the main Claude
// session's decision J34 of 2026-12-15). Status.Merged is false from then
// until a listing ends with nothing waiting (Vault.merged).
func (v *Vault) unpublishTree() {
	v.merged.Store(false)
	v.publishPlaceholder()
	v.oldHists = append(v.oldHists, v.hist)
	v.hist = v.newSessionStore()
	v.tree, v.rebuildFailed = nil, time.Time{}
	v.list.forgetTree()
}

// dropRebuild lets go of a rebuild during the session that failed at now
// with err (rebuildInSession): no view was published over the generation
// of the history file it made, if it made one, so its store is closed at
// once and its file removed; a file that cannot be removed now, as one
// another process holds open on Windows, is left for the next Open, whose
// removal of the old generations takes it (removeOldHistory). The session
// then has no tree and a store over no file yet, and the listing session
// holds nothing of the tree the rebuild made, which a settling that failed
// had the orphan clock read (listSession.forgetTree; decision G19). The
// next try waits Limits.FullListing from now only when err is a failure of
// the history file (tree.ErrStore, a stateFailure), which may last, as a
// full disk does (decision G6); after the end of the refresh's context, or
// any other error, it comes at the next refresh (decision G26).
func (v *Vault) dropRebuild(now time.Time, err error) {
	failed := v.hist
	failed.close()
	if gen, ok := failed.made(); ok {
		// An error leaves the file for the next Open.
		_ = v.ss.dir.RemoveLog(historyFile, gen)
	}
	v.hist = v.newSessionStore()
	v.tree, v.rebuildFailed = nil, time.Time{}
	var sf *stateFailure
	if errors.Is(err, tree.ErrStore) || errors.As(err, &sf) {
		v.rebuildFailed = now
	}
	v.list.forgetTree()
}

// forgetTree lets go of what the listing session holds of the session's
// tree, as a rebuild begins (Vault.rebuild) and once one failed
// (Vault.dropRebuild): what the walk of the presence checks found
// (lister.objectsOf) and the tree it was of, and the tree the orphan clock
// last read or was to start from (lister.tickOrphansOn), so that nothing
// of the session holds the tree a rebuild replaces while its Builder runs
// (layout LR-13; the main Claude session's decision G19 of 2026-12-15).
// The session names those trees by identity alone (decision J74 of
// 2026-12-19), and keeps of the clock's, while a spell of roots past the
// share lasts, the record of its roots, which holds no tree (rootRecord;
// decision J80 of 2026-12-26) and goes too, so that the Builder runs
// beside none of it. The next listing walks the tree it is given again,
// and the orphan clock's next run reads its tree whatever it last read,
// with the record of the rebuilt tree (Vault.rebuild's startFrom).
func (ls *listSession) forgetTree() {
	ls.objsTree, ls.objPacks, ls.objSegs = weak.Pointer[tree.Snapshot]{}, nil, nil
	ls.orphanTree, ls.orphanRec = weak.Pointer[tree.Snapshot]{}, nil
}

// placeholderStore is the tree.Store of the placeholder that a rebuild
// publishes (publishPlaceholder): it holds no block, so a read of it fails,
// which no query of its empty tree makes.
type placeholderStore struct{}

func (placeholderStore) Read(tree.Ref) ([]byte, error)                   { return nil, errRebuilding }
func (placeholderStore) Append([][]byte) ([]tree.Ref, error)             { return nil, errRebuilding }
func (placeholderStore) Scan(func(r tree.Ref, block []byte) error) error { return nil }

// errRebuilding: the view is the placeholder of a rebuild, which holds
// nothing; the rebuilt view comes next (LR-13).
var errRebuilding = errors.New("engine: the tree is being rebuilt; take the next view")

// errReleaseUnmerged: Open's catch-up could not merge the session's release
// state into the cache's tree, which then holds the cache's (catchUp;
// decision G27).
var errReleaseUnmerged = errors.New("engine: the orphan clock's release state could not be merged into the cache's tree")

// removeOldHistory removes, at Open only, every generation of the history
// file but the session's, the one the cache named or the rebuild made, or
// every one when the session has none (layout 4, "Generations"; the plan's
// 2.4), no log of them being open in this process then: one that cannot be
// removed now, as one another process holds open on Windows, is left for
// the next Open and counted in Status.StaleStoreFiles. A rebuild during a
// session removes none, since a view held may still read it.
func (v *Vault) removeOldHistory() {
	gen, _ := v.hist.made()
	if err := v.ss.dir.RemoveLogs(historyFile, gen); err != nil {
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			v.staleLogs = len(joined.Unwrap())
		}
	}
}

// rebuild builds the tree of the seen set's segments (the slice 4 plan's
// 3.1 step 7 and 3.4, "Rebuild"; layout section 5 and L-9): at Open, with no
// usable cache while timers holds a spell of roots past the share over a
// seen set that holds a row (treeAtOpen; otherwise step 7's Builder is kept
// open through Open's listing, buildAtOpen, the main Claude session's
// decision J82 of 2026-12-27), after a catch-up that met a failure of the
// history file, or after Open's listing met one (rebuildAtOpen); and during
// a session, at a refresh, before its listing (rebuildInSession). A
// tree.Builder over the
// session's history store, which makes a new generation of the history
// file at its first append (sessionStore), is given the records of every
// row of the seen set, each segment read again at its correct name, which
// its row records (F-014; the slice 4 plan's question Q29, (b)), at most
// its length, which the row records, and one byte (loadSegment), and opened
// under its key, whatever that key is now (S4-2): one that cannot be read
// or opened now, as a segment that left the folder or whose file sits only
// under another name or in a shard folder of another name, is recorded as
// not merged, stays out of the tree and the cache key, and is merged once
// it is delivered again (layout LR-10). The next listing is full, whenever
// the rebuild comes (listSession.fullNext; the main Claude session's
// decision G5 of 2026-12-15, finding rebuild-drops-copies-until-full-listing
// of the review of sub-step 9): Open's own when the rebuild comes before
// it, otherwise the next refresh's, or the same refresh's for a rebuild
// during a session. It reads the segment's file under any name in any
// shard folder it lists, a copy under another name or in a renamed shard
// folder included, merges it if it is delivered, and otherwise gives it
// its first-seen time and back-off, so Open reads such a segment at most
// twice at its correct name, here and in the listing, and a copy of it
// under another name once, in the listing. Rows that accepting the folder
// dropped (M2R-8) are not merged. Then Finish derives every node once, with
// the refused-version map, empty until slice 6, and the release state of
// the orphan clock (orphans.go), the one the last whole full listing gave
// (listSession.startOrphans). While S4-7 holds the tree is built
// so too, from the seen set as loaded (the plan's 2.5), and holds no
// segment the seen set lacks. The rebuild forces the next write of the
// cache (cacheDue; LR-10). Only the context's end and a failure of the
// history file stop it.
//
// Before the Builder runs, the listing session lets go of what it keeps of
// the tree it replaces (listSession.forgetTree): the record of the roots
// the orphan clock last read, kept while a spell of roots past the share
// lasts, and the walk of the presence checks, the session naming both
// trees by identity alone (decisions J74 of 2026-12-19 and J80 of
// 2026-12-26; before J74, the session held both trees at all times, and
// before J80 the clock's while a spell lasted). A
// tree held so would keep the whole old tree alive beside the Builder, which
// LR-13's unpublishing exists to stop (the main Claude session's decision
// G19 of 2026-12-15, findings rebuild-in-session-keeps-old-tree and
// clock-holds-old-tree-through-rebuild of the reviews of the slice 4 plan's
// sub-steps 8 to 10). The orphan clock's first run after the rebuild then
// takes the rebuilt tree as the one it last read (listSession.startFrom;
// decision G2). That tree holds the old tree's seen segments' records, but
// those it could not read, and also those of the rows the old tree held
// back, whose merge a failure of the history file stopped (decision G4) or
// that were held at overlayHold (decision G25), which it reads: so a new
// orphan root in such a row counts as reported, and if it takes room in the
// share while the spell is due it keeps the spell's time and shows under
// Recovered at once, with no hour of its own; this is display only, F-210
// bringing it home with no record (the main Claude session's decision G30 of
// 2026-12-15, finding g19-rebuilt-tree-releases-held-new-root of the review
// of sub-steps 8 to 10, round 3, which this sentence answers: it said the
// rebuilt tree held the old tree's records alone).
//
// The bound of history queries (Vault.bound) is held throughout, the reads
// of the seen segments included, and the tree built is bound to it: the
// Builder's memory grows with each segment it reads, and a set kept beside
// it would stand beside its peak, so the rebuild is not a merge whose
// reads the hold leaves out (the main Claude session's decision J26 of
// 2026-12-15, "where the merge allows") [judgement]. At Open no view is
// published yet; during a session the view is the placeholder, whose
// Entry and Content derive nothing, and only queries of older views wait.
func (v *Vault) rebuild(ctx context.Context) error {
	defer v.holdBound()()
	v.list.forgetTree()
	b := tree.NewBuilder(v.hist)
	var err error
	v.seen.each(func(r *seenRow) {
		if err != nil {
			return
		}
		// The tree it builds holds no row's records until it has read them,
		// and never a gone row's (heldSegments).
		r.flags |= rowUnmerged
		if r.flags&rowGone != 0 {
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
			err = historyFailure(fmt.Errorf("engine: rebuilding the tree: %w", aerr), false)
			return
		}
		r.flags &^= rowUnmerged
	})
	if err != nil {
		return err
	}
	t, err := v.list.release.finish(b)
	if err != nil {
		return historyFailure(fmt.Errorf("engine: rebuilding the tree: %w", err), false)
	}
	v.tree = v.bound.Bind(t)
	v.list.startFrom(v.tree)
	// The rebuild forces the next write of the cache, so that the next Open
	// does not rebuild again from the old cache (LR-10), and makes the next
	// listing full, which finds the segments it could not read at their
	// correct names (decision G5). The tree is the seen set's again, so the
	// orphan clock reads it (Vault.unbuilt; decision J82).
	v.cache.forced, v.cache.keyed, v.cache.only = true, v.inputs(), nil
	v.list.fullNext = true
	v.unbuilt = false
	return nil
}
