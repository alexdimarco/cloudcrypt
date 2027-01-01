// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"maps"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The seen set in memory (design 5.6 and 6.2; the slice 4 plan's 2.3, as
// the main Claude session's decision D2 of 2026-12-10 cuts it): one row per
// segment this device merged, of 40 bytes and no Go pointer, in 256 shards
// by the first byte of the object id, as the seen/xx files are, each shard
// with an index of open addressing that costs 8 to 16 bytes a row, and whose
// rows and index Open sizes from its seen/xx file (finding
// seen-set-bytes-above-d2 of the review of slice 4's part B1). A row
// keeps the object id, the first 16 bytes of the SHA-256 (F-012), and not
// the rest of the SHA-256 or the previous-segment hash, which stay in the
// seen/xx files: what reads them (the acceptance walk of slice 6, the fork
// rule of slice 5) reads the shard file. A row records its segment's correct
// name (F-014) and no other, whatever name a listing found its file under
// (the slice 4 plan's question Q29, (b), the owner's decision of
// 2026-12-13); the tags and key ids are kept apart, each once (LR-16).

// seenRow is one segment of the seen set: 16 + 8 + 4 + 4 + 2 + 2 + 4 = 40
// bytes.
type seenRow struct {
	id  wire.ObjectID
	seq uint64
	// size is the file's size; a segment is at most 16 MiB and 42 bytes
	// (F-117).
	size uint32
	// tag is the row's device tag, as an index into seenSet.tags.
	tag uint32
	// key is the row's key id, as an index into seenSet.keys, or keyFar
	// for a key id past them, which seenSet.far holds.
	key   uint16
	flags uint16
	// mtime is a 32-bit hash of the file's modification time
	// (mtimeCheck), so two different times match with a chance of about
	// 2^-32 whatever the file system's resolution (S4-6, decision Q5).
	mtime uint32
}

// The flags of a seenRow.
const (
	// rowGone: accepting the folder dropped the segment; its row keeps its
	// chain fields for walks and never counts for the sentinel (M2R-8),
	// until its segment comes back delivered and opens, when a listing
	// clears the mark, in its seen/xx file and then here, and merges it
	// (lister.returns; the main Claude session's decision J2 of
	// 2026-12-15).
	rowGone uint16 = 1 << iota
	// rowUnmerged: the segment is in the seen set but its records are not
	// in the tree: a rebuild could not read it, or a refresh saved its row
	// and stopped before its step (layout LR-2 and LR-10; the plan's 3.3).
	// A refresh merges it once its listing finds the segment, under any
	// name, delivered and opens it, or, when a merge stopped before its
	// step, at the next refresh (Vault.stopped).
	rowUnmerged
)

// unmerged reports whether r's records belong in the tree and are not
// there: unmerged, and not gone, since a gone row is not merged while it
// is gone (M2R-8; decision J2).
func (r *seenRow) unmerged() bool { return r.flags&(rowUnmerged|rowGone) == rowUnmerged }

// keyFar is the key number of a row whose key id is past the 65,535 that
// seenSet.keys numbers; seenSet.far holds it, so a full table never fails
// the merge (LR-12's rule, applied to the engine's own tables, the plan's
// 2.3) [judgement: no real vault has that many keys].
const keyFar = 1<<16 - 1

// mtimeCheck returns the 32-bit check of a modification time in
// nanoseconds since the Unix epoch: the low half of a 64-bit mix of all its
// bits (the finalizer of MurmurHash3), so times that differ in any bit
// differ in the check but for a chance of about 2^-32 (S4-6) [judgement: no
// seed is needed, since a writer of the folder can keep a file's size and
// time while changing its bytes anyway, design 5.6's residual].
func mtimeCheck(ns int64) uint32 {
	x := uint64(ns)
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	return uint32(x)
}

// matches reports whether a file listed with sig is the one the row
// recorded, by its size and modification time (design 5.4's change
// signal).
func (r *seenRow) matches(sig fileSig) bool {
	return int64(r.size) == sig.size && r.mtime == mtimeCheck(sig.mtime)
}

// seenShard is the rows of one first byte of the object id, with their
// index: slots of open addressing, each 0 or a row's index plus 1, at most
// half of them used and, from 8 rows up, at least a quarter, so the index
// costs 8 to 16 bytes a row (finding seen-set-bytes-above-d2 of the review
// of slice 4's part B1, against decision D2's 8 bytes a row).
type seenShard struct {
	rows []seenRow
	idx  []uint32
}

// minSlots is the size of the smallest index, which a shard of up to 8
// rows holds.
const minSlots = 16

// seenSeed seeds the index's hash, so that object ids chosen to share a
// probe sequence in one process do not in another.
var seenSeed = maphash.MakeSeed()

// slot returns the first slot that id probes in an index of n slots, n a
// power of two.
func slot(id wire.ObjectID, n int) int { return int(maphash.Bytes(seenSeed, id[:]) & uint64(n-1)) }

// find returns the index of the row of id, or -1.
func (sh *seenShard) find(id wire.ObjectID) int {
	n := len(sh.idx)
	if n == 0 {
		return -1
	}
	for i := slot(id, n); ; i = (i + 1) & (n - 1) {
		s := sh.idx[i]
		if s == 0 {
			return -1
		}
		if sh.rows[s-1].id == id {
			return int(s - 1)
		}
	}
}

// insert adds r, whose id the shard does not hold, and returns its index.
// Full rows grow by an eighth and 16 rows, not by append's quarter or
// double, so that the first rows a refresh adds after Open, which sized them
// exactly, leave little room unused [judgement: each row is copied about
// eight times as a shard grows, against the decryption of its segment].
// An index that would be more than half used is built again at the
// smallest power of two of slots that is at least twice the rows, so from
// 8 rows up it holds 2 to 4 slots a row.
func (sh *seenShard) insert(r seenRow) int {
	if len(sh.rows) == cap(sh.rows) {
		grown := make([]seenRow, len(sh.rows), len(sh.rows)+len(sh.rows)/8+16)
		copy(grown, sh.rows)
		sh.rows = grown
	}
	sh.rows = append(sh.rows, r)
	if 2*len(sh.rows) > len(sh.idx) {
		sh.reindex(2 * len(sh.rows))
		return len(sh.rows) - 1
	}
	sh.place(len(sh.rows) - 1)
	return len(sh.rows) - 1
}

// reserve makes room for n rows in an empty shard, as Open does from the
// number of entries its seen/xx file holds: the rows with no spare
// capacity, and an index of the smallest power of two of slots that is at
// least twice them.
func (sh *seenShard) reserve(n int) {
	sh.rows = make([]seenRow, 0, n)
	sh.idx = make([]uint32, slotsFor(2*n))
}

// reindex builds the index again with at least n slots.
func (sh *seenShard) reindex(n int) {
	sh.idx = make([]uint32, slotsFor(n))
	for i := range sh.rows {
		sh.place(i)
	}
}

// slotsFor returns the size of an index of at least n slots: the smallest
// power of two at or above n, and at least minSlots.
func slotsFor(n int) int {
	size := minSlots
	for size < n {
		size *= 2
	}
	return size
}

// place puts row i in the index.
func (sh *seenShard) place(i int) {
	n := len(sh.idx)
	for j := slot(sh.rows[i].id, n); ; j = (j + 1) & (n - 1) {
		if sh.idx[j] == 0 {
			sh.idx[j] = uint32(i + 1)
			return
		}
	}
}

// seenSet is the seen set of a session in memory. It is read and changed
// only under the gate.
type seenSet struct {
	shards [256]seenShard
	// tags and keys hold each device tag and key id the rows name, once,
	// numbered by their place; far holds the key ids of the rows past
	// keyFar.
	tags  [][16]byte
	tagAt map[[16]byte]uint32
	keys  [][16]byte
	keyAt map[[16]byte]uint16
	far   map[wire.ObjectID][16]byte
}

func newSeenSet() *seenSet {
	return &seenSet{
		tagAt: map[[16]byte]uint32{},
		keyAt: map[[16]byte]uint16{},
		far:   map[wire.ObjectID][16]byte{},
	}
}

// row returns the row of id, or nil. The pointer is valid until the next
// add to the set.
func (s *seenSet) row(id wire.ObjectID) *seenRow {
	if i := s.shards[id[0]].find(id); i >= 0 {
		return &s.shards[id[0]].rows[i]
	}
	return nil
}

// index returns the place of the row of id among the rows of its shard,
// id[0], or -1. A place holds until the next add to the set.
func (s *seenSet) index(id wire.ObjectID) int { return s.shards[id[0]].find(id) }

// reserve makes room in the empty shard b for the n rows of its seen/xx
// file, which Open then adds (seenShard.reserve).
func (s *seenSet) reserve(b byte, n int) { s.shards[b].reserve(n) }

// add adds the row of the seen entry e, with flags, and returns it, valid
// until the next add; a row the set holds for e's object id is kept as it
// is and returned. A size past 32 bits, which no segment has (F-117), is
// kept as the largest. The row records the segment's correct name (F-014)
// whatever name e holds, as an entry that an earlier build saved under the
// name of a copy may (the slice 4 plan's question Q29, (b)).
func (s *seenSet) add(e *state.SeenEntry, flags uint16) *seenRow {
	id := wire.ObjectID(e.ObjectID())
	if r := s.row(id); r != nil {
		return r
	}
	r := seenRow{id: id, seq: e.Seq, size: uint32(min(e.Size, 1<<32-1)), mtime: mtimeCheck(e.ModTime), flags: flags}
	if e.Gone {
		r.flags |= rowGone
	}
	t, ok := s.tagAt[e.Tag]
	if !ok {
		t = uint32(len(s.tags))
		s.tags = append(s.tags, e.Tag)
		s.tagAt[e.Tag] = t
	}
	r.tag = t
	k, ok := s.keyAt[e.KeyID]
	switch {
	case ok:
	case len(s.keys) < keyFar:
		k = uint16(len(s.keys))
		s.keys = append(s.keys, e.KeyID)
		s.keyAt[e.KeyID] = k
	default:
		k = keyFar
		s.far[id] = e.KeyID
	}
	r.key = k
	sh := &s.shards[id[0]]
	return &sh.rows[sh.insert(r)]
}

// keyID returns the key id of r.
func (s *seenSet) keyID(r *seenRow) [16]byte {
	if r.key == keyFar {
		return s.far[r.id]
	}
	return s.keys[r.key]
}

// tag returns the device tag of r.
func (s *seenSet) tag(r *seenRow) [16]byte { return s.tags[r.tag] }

// rowUpdate is what a listing found of a seen row's segment that the row
// does not record: its file read again at its correct name, which the row
// records, at a new size or time, the size being the length of the bytes
// the listing read and identified as the segment (F-012), so that a row's
// size is always its segment's length. A copy of the segment under another
// name updates no row (the slice 4 plan's question Q29, (b)). saveSeen
// saves it in the row's seen/xx file before anything that shows it is
// published, and only then gives it to the row in memory (update).
type rowUpdate struct {
	sig fileSig
}

// update gives r the size and time of u.
func (s *seenSet) update(r *seenRow, u rowUpdate) {
	r.size, r.mtime = uint32(min(u.sig.size, 1<<32-1)), mtimeCheck(u.sig.mtime)
}

// each calls fn with each row, shard by shard.
func (s *seenSet) each(fn func(r *seenRow)) {
	for b := range s.shards {
		for i := range s.shards[b].rows {
			fn(&s.shards[b].rows[i])
		}
	}
}

// empty reports whether the set holds no row, as at a first sync
// (Vault.startFirst).
func (s *seenSet) empty() bool {
	for b := range s.shards {
		if len(s.shards[b].rows) > 0 {
			return false
		}
	}
	return true
}

// anyUnmerged reports whether a row of the set holds records that belong in
// the tree and are not there (seenRow.unmerged), so that the tree may not
// hold every version that names a pack.
func (s *seenSet) anyUnmerged() bool {
	for b := range s.shards {
		for i := range s.shards[b].rows {
			if s.shards[b].rows[i].unmerged() {
				return true
			}
		}
	}
	return false
}

// pendingSeg is a segment a refresh merges: one admitted now, whose row the
// refresh adds to the seen set before the first published step that shows
// it (fresh), or a row of the seen set whose records are not in the tree
// yet. ents holds its records copied out for the tree, or is nil when the
// merge reads the segment again (the plan's 3.3). A batch of the listing
// holds it from its classification until it is merged (lister.flush).
type pendingSeg struct {
	id  wire.ObjectID
	rel string
	key [16]byte
	// fresh: the segment is not in the seen set yet; entry is its row as
	// seen/xx keeps it. What its seen list names (F-108) is folded into the
	// batch's tagFold as it is admitted, and not kept here (the main Claude
	// session's decision on finding pending-holds-whole-arrival of the review
	// of slice 4's part B1, which the owner will confirm).
	fresh bool
	// size is the segment's length: that of the bytes a listing read and
	// identified as the segment, or the size its row of the seen set
	// records, which is that length, since every place that sets a row's
	// size sets the length of the bytes read (F-012). loadSegment reads at
	// most that and one byte, so a file past it at the segment's name, as
	// junk a writer with no key puts there, is not read whole (the main
	// Claude session's decision on finding rebuild-reads-junk-at-row-name of
	// the third fix round of the review of slice 4's part B1, built with the
	// owner's decision on the slice 4 plan's question Q29, (b), which met
	// its condition). It sits in the padding after fresh, so a pendingSeg
	// is no larger for it (pendingCost) [measured once with unsafe.Sizeof
	// on darwin/arm64, Go 1.26.0, in a scratch test not kept: 224 bytes with
	// it and without it].
	size  uint32
	entry state.SeenEntry
	ents  []tree.Entry
	// back: the segment is a gone row's, which accepting the folder dropped,
	// come back delivered and opened under the row's key (lister.returns;
	// the main Claude session's decision J2 of 2026-12-15); entry is its
	// row as its bytes give it, which saveSeen writes back in its seen/xx
	// file with the gone mark cleared, before the merge shows it, and folds
	// into seen/tags as a fresh segment's is.
	back bool
}

// saveSeen saves the rows of the fresh segments of add, the rows of the
// gone segments of back, which came back, with their gone marks cleared
// (decision J2), and the updates ups of rows of the seen set (rowUpdate), in
// their seen/xx files, one shard file at a time, each loaded, changed and
// saved, then, when add or back holds a segment, seen/tags (the plan's 3.3
// and 3.5; design 6.3) with fold, which holds what those segments give it,
// within its budget, the tags dropped past it counted (tagFold.apply), and
// only then adds the fresh rows to the seen set in memory, unmerged until
// the merge holds them, clears the gone marks of back's rows there, which
// are unmerged until the merge holds them, and gives the rows their
// updates. A shard whose load gives
// state.ErrDamaged or state.ErrNewer starts S4-7: no more is saved, and
// stopped reports it, so that nothing new is merged; the shards saved
// before it hold rows the tree does not, which the next Open merges, by its
// rebuild, which reads a row's segment at its correct name only, or, for a
// segment whose file sits only under another name, by its listing, which is
// full (the slice 4 plan's question Q29, (b)), and the updates go to the
// rows in memory only, as while S4-7 holds (saveFresh). A failed load or save stops the refresh before it
// publishes a view that shows what it saves, the views of a listing's
// earlier batches staying published (design 6.3; Refresh), and the rows in
// memory keep what they recorded, so a later listing finds the update
// again, a row of back staying gone in memory, which a later listing finds
// back again, its gone mark cleared or not in the seen/xx files saved. A
// crash between two saves leaves the same, or shards that name
// segments seen/tags does not count yet, which the repair at Open of the
// plan's 3.5 puts right (repairSeenTags); the facts files of the segments
// whose rows were not saved are removed at Open (cleanFacts).
func (v *Vault) saveSeen(add, back []*pendingSeg, ups map[wire.ObjectID]rowUpdate, fold *tagFold) (stopped bool, err error) {
	byShard := map[byte][]*pendingSeg{}
	for _, p := range add {
		byShard[p.id[0]] = append(byShard[p.id[0]], p)
	}
	backBy := map[byte][]*pendingSeg{}
	upShards := map[byte]bool{}
	for _, p := range back {
		backBy[p.id[0]] = append(backBy[p.id[0]], p)
		upShards[p.id[0]] = true
	}
	for id := range ups {
		upShards[id[0]] = true
	}
	shards := slices.Collect(maps.Keys(byShard))
	for b := range upShards {
		if byShard[b] == nil {
			shards = append(shards, b)
		}
	}
	slices.Sort(shards)
	for _, b := range shards {
		name := fmt.Sprintf("seen/%02x", b)
		sh, err := v.ss.dir.LoadSeenShard(b)
		if err := v.ss.note(name, true, err); err != nil {
			return false, err
		}
		if v.ss.durableBad {
			v.updateRows(ups)
			return true, nil
		}
		if sh == nil {
			sh = &state.SeenShard{}
		}
		out := &state.SeenShard{Entries: slices.Clone(sh.Entries)}
		backs := map[[16]byte]bool{}
		for _, p := range backBy[b] {
			backs[p.id] = true
		}
		have := map[[16]byte]bool{}
		for i := range out.Entries {
			e := &out.Entries[i]
			have[e.ObjectID()] = true
			if u, ok := ups[wire.ObjectID(e.ObjectID())]; ok {
				e.Name, e.Size, e.ModTime = format.SegmentPath(wire.ObjectID(e.ObjectID())), uint64(u.sig.size), u.sig.mtime
			}
			if backs[e.ObjectID()] {
				e.Gone = false
			}
		}
		for _, p := range append(byShard[b], backBy[b]...) {
			if !have[p.id] {
				have[p.id] = true
				out.Entries = append(out.Entries, p.entry)
			}
		}
		if err := v.ss.dir.SaveSeenShard(b, out); err != nil {
			return false, failed(fmt.Errorf("engine: saving %s: %w", name, err), false)
		}
	}
	if len(add) > 0 || len(back) > 0 {
		tags, dropped := fold.apply(v.ss.seenTags, v.o.seenTagsBudget())
		if err := v.ss.dir.SaveSeenTags(tags); err != nil {
			return false, failed(fmt.Errorf("engine: saving seen/tags: %w", err), false)
		}
		v.ss.seenTags = tags
		v.tagsDropped.Add(int64(dropped))
	}
	for _, p := range add {
		v.seen.add(&p.entry, rowUnmerged)
	}
	for _, p := range back {
		if r := v.seen.row(p.id); r != nil {
			r.flags = r.flags&^rowGone | rowUnmerged
		}
	}
	v.updateRows(ups)
	return false, nil
}

// updateRows gives each row of the seen set its update of ups.
func (v *Vault) updateRows(ups map[wire.ObjectID]rowUpdate) {
	for id, u := range ups {
		if r := v.seen.row(id); r != nil {
			v.seen.update(r, u)
		}
	}
}

// seenEntries returns the entries of the seen/xx files for the rows of the
// object ids ids, by object id, each shard file loaded once: the one
// accessor through which the rows' full SHA-256 and previous-segment hash,
// which a row in memory does not keep, are read (the main Claude session's
// decision D2; the plan's 2.3), as the acceptance walk of slice 6 and the
// fork rule of slice 5 will read them. A shard file that loads damaged or
// newer gives none, and starts S4-7 (sessionState.note); a load that fails
// otherwise is returned, a read that failed for now (design 6.3).
func (ss *sessionState) seenEntries(ids []wire.ObjectID) (map[wire.ObjectID]state.SeenEntry, error) {
	byShard := map[byte]map[wire.ObjectID]bool{}
	for _, id := range ids {
		if byShard[id[0]] == nil {
			byShard[id[0]] = map[wire.ObjectID]bool{}
		}
		byShard[id[0]][id] = true
	}
	out := map[wire.ObjectID]state.SeenEntry{}
	for _, b := range slices.Sorted(maps.Keys(byShard)) {
		sh, err := ss.dir.LoadSeenShard(b)
		if err := ss.note(fmt.Sprintf("seen/%02x", b), true, err); err != nil {
			return nil, err
		}
		if sh == nil {
			continue
		}
		for _, e := range sh.Entries {
			if id := wire.ObjectID(e.ObjectID()); byShard[b][id] {
				out[id] = e
			}
		}
	}
	return out, nil
}

// repairSeenTags is the second repair of the plan's 3.5 at Open (its 3.1
// step 6): seen/tags is saved after the seen/xx files it goes with, so a
// crash between them leaves rows of the seen set whose sequence number is
// above the highest one seen/tags records for their tag, never the other
// way; so may an earlier build's crash, or damage. A row at that highest
// number whose object id is smaller than the first 16 bytes of the SHA-256
// seen/tags records with it, its segment's object id (F-012), counts as
// above it too: a fork's two segments of one tag at one sequence number,
// the larger object id's admitted by an earlier batch of a listing, and a
// crash after the later batch's seen/xx files and before its seen/tags,
// leave seen/tags the larger's SHA-256, where every batch, and the repair
// of rows above it, keeps the smaller's (tagTouch; the main Claude
// session's decision on the second fix round's open item on that crash, a
// residual of finding fork-tie-across-batches of the review of slice 4's
// part B1, which the owner will confirm). For each such row, its
// SHA-256 is read from its seen/xx file (seenEntries) and its segment read
// again at its correct name, which its row records (loadSegment), for its
// seen list (F-108), and seen/tags is saved with them, as the refresh that merged them
// would have saved it (tagFold), the rows folded in ascending order of
// object id and their seen lists not kept: each tag's highest merged sequence
// number and its SHA-256, and the highest sequence number of each tag its
// seen list names, so withholding (F-233) and slice 5's seen list (F-197)
// read current numbers. The row alone gives its tag's highest merged
// number and its SHA-256, so seen/tags goes with the seen/xx files whether
// or not the segment can be read; a segment that cannot be read or opened
// now at its correct name, as one that left the folder or whose file sits
// only under another name (the slice 4 plan's question Q29, (b); finding
// repair-loses-named-numbers-copy-rows of the adversarial check of its
// design, a residual the main Claude session recorded rather than fixed),
// gives no seen list, and the numbers it names are not counted [judgement:
// a row counts as above only past its tag's highest number, or at it with
// a smaller object id than seen/tags
// records there, so once seen/tags is saved with it no later Open reads it
// again; a later segment of the same tag names, as F-197 builds it, at
// least as much, and only withholding reads them, warn-only].
//
// seen/tags keeps its budget here as a refresh does (tagFold.apply): past it,
// tags are dropped and counted (Status.Overflow.SeenTags), so no save
// fails with state.ErrOverCap, and a seen/tags over the budget, as an
// earlier build or a larger budget saved it, is saved within it. The rows of
// a merged tag that the budget dropped are above seen/tags too, so once it
// holds the budget's worth of merged tags, which it does from the first
// merged tag it drops, only a row of a tag it holds as merged counts as
// above: Open neither reads again the segments of a tag the budget dropped
// nor adds the tag back, pushing out one merged more recently, at every
// Open (the main Claude session's decision on finding
// seen-tags-over-cap-bricks-open, which the owner will confirm) [judgement:
// a crash that leaves the first row of a new tag out of seen/tags while it
// is that full loses the tag, as the budget would, until a later segment of
// the tag merges]. Nothing is repaired while S4-7 holds, when no durable
// file is saved (the plan's 2.5). A failed save of seen/tags, or a load of a
// seen/xx file that fails for now, stops Open before it acts (design 6.3).
func (v *Vault) repairSeenTags(ctx context.Context) error {
	if v.ss.durableBad {
		return nil
	}
	// A crash between an acceptance's seen/xx files and its seen/tags leaves
	// a tag whose highest merged row is gone; the tag comes down to the rows
	// kept, as the acceptance would have saved it (lowerTags; the revision
	// of sub-step 11, finding seen-tags-lowering-not-crash-safe).
	lowered, err := v.lowerGoneTops()
	if err != nil {
		return err
	}
	budget := v.o.seenTagsBudget()
	// top holds, by the seen set's number of each tag its rows name, the
	// highest merged sequence number seen/tags records for the tag, 0 when
	// it does not hold the tag as merged, and topID the first 16 bytes of
	// the SHA-256 it records with that number, its segment's object id
	// (F-012); merged counts its merged tags.
	top := make([]uint64, len(v.seen.tags))
	topID := make([]wire.ObjectID, len(v.seen.tags))
	merged := 0
	for _, t := range v.ss.seenTags.Tags {
		if t.HighestSeq == 0 {
			continue
		}
		merged++
		if i, ok := v.seen.tagAt[t.Tag]; ok {
			top[i], topID[i] = t.HighestSeq, wire.ObjectID(t.HighestHash[:wire.ObjectIDSize])
		}
	}
	full := merged >= budget
	var above []wire.ObjectID
	v.seen.each(func(r *seenRow) {
		switch {
		case r.flags&rowGone != 0, full && top[r.tag] == 0:
		case r.seq > top[r.tag],
			r.seq == top[r.tag] && bytes.Compare(r.id[:], topID[r.tag][:]) < 0:
			above = append(above, r.id)
		}
	})
	var fold tagFold
	if len(above) > 0 {
		slices.SortFunc(above, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
		entries, err := v.ss.seenEntries(above)
		if err != nil || v.ss.durableBad {
			return err
		}
		for _, id := range above {
			e, ok := entries[id]
			if !ok {
				continue
			}
			p := &pendingSeg{id: id, rel: format.SegmentPath(id), key: e.KeyID, fresh: true, size: uint32(min(e.Size, 1<<32-1)), entry: e}
			seg, ok, err := v.loadSegment(ctx, p)
			if err != nil {
				return err
			}
			var seen []format.SeenEntry
			if ok {
				seen = seg.Seen
			}
			fold.add(id, &p.entry, seen)
		}
	}
	if fold.n == 0 && len(v.ss.seenTags.Tags) <= budget && !lowered {
		return nil
	}
	tags, dropped := fold.apply(v.ss.seenTags, budget)
	if err := v.ss.dir.SaveSeenTags(tags); err != nil {
		return failed(fmt.Errorf("engine: saving seen/tags: %w", err), false)
	}
	v.ss.seenTags = tags
	v.tagsDropped.Add(int64(dropped))
	return nil
}

// cleanFacts removes the facts files of the segments that no entry of the
// seen set names, gone ones included, and that are not own (the plan's 3.1
// step 8; M2R-9, M2R-12): a refresh writes a segment's facts file before its
// row joins the seen set, so a refresh stopped between the two, as by a
// failed save or a crash, leaves a facts file that no row names, which the
// segment's next admission writes again if it is still in the folder. Own
// facts files wait for slice 5's rule of a fresh tag [judgement, the plan's
// 2.5]: one whose second copy is present is own by state.Dir.FactsIDs, and
// one whose second copy a crash cut, or that was lost, is read and kept
// when its first copy says Own, LoadFacts writing its second copy again
// (the slice 5 plan's S5-19), so that an own segment's facts file, written
// before its segment and named by its own line, is never removed before
// the listing admits the segment; otherwise step 9's listing would write
// another device's facts file, with no record's bytes, in its place.
// Nothing is removed while S4-7 holds, when the seen set as loaded
// lacks the rows of a shard file that loaded damaged or newer, whose
// segments' facts accepting the folder reads (the plan's 4.8 step 5). A
// listing of the facts files, a load of one with no second copy or a
// removal that fails now leaves the files for the next Open, and stops
// nothing [judgement: a facts file no row names changes no decision]; only
// the context's end is an error.
func (v *Vault) cleanFacts(ctx context.Context) error {
	if v.ss.durableBad {
		return nil
	}
	var drop []wire.ObjectID
	err := v.ss.dir.FactsIDs(func(id [16]byte, own bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !own && v.seen.row(wire.ObjectID(id)) == nil {
			drop = append(drop, wire.ObjectID(id))
		}
		return nil
	})
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if err != nil {
		return nil
	}
	for _, id := range drop {
		if err := ctx.Err(); err != nil {
			return err
		}
		// A file with no second copy may be own, its second write cut by a
		// crash (S5-19). One that cannot be read now, or whose second copy
		// cannot be written again now, is kept for the next Open: only a
		// file read whole that says it is another device's, or one that is
		// damaged in every copy, missing or of a newer schema, as slice 4
		// removed them, is removed.
		f, err := v.ss.dir.LoadFacts(id)
		switch {
		case err == nil && f.Own:
			continue
		case err != nil && !errors.Is(err, state.ErrFactsDamaged) && !errors.Is(err, state.ErrFactsMissing) && !errors.Is(err, state.ErrNewer):
			continue
		}
		_ = v.ss.dir.RemoveFacts(id)
	}
	return nil
}

// defaultSeenTagsBudget is the most tags seen/tags keeps (the slice 4 plan's
// 5.7): 2^16 tags, as the owner decided on the plan's question Q27 on
// 2026-12-13, an eighth of state's cap (state.MaxSeenTags), so that no save
// of seen/tags fails with state.ErrOverCap however many tags the seen lists
// of merged segments name, up to 1,024 a segment (F-108). A session holds
// seen/tags whole, 64 bytes a tag, so 4 MiB at the budget, and a save of it
// at the budget raised the process's peak resident size by about 20 MiB
// (the note of 2026-12-12 beside the plan's 5.7) [judgement: a vault's real
// device tags number in the tens or hundreds].
const defaultSeenTagsBudget = 1 << 16

// tagFold is what segments merged now give seen/tags (design 6.2, seen/tags;
// the slice 4 plan's 5.7), folded in one segment at a time (add): for each
// tag a segment carries, or that its seen list names (F-108), once, the
// highest sequence number merged, with that segment's SHA-256, the highest
// sequence number named, and the places, in the order the segments were
// folded, of the last segment of the tag and of the last segment whose seen
// list names it. A listing folds each segment it admits as it classifies
// it, so no seen list is kept until the batch that holds the segment is
// saved, and the fold holds each tag once however many seen lists name it
// (the main Claude session's decision on finding pending-holds-whole-arrival
// of the review of slice 4's part B1, which the owner will confirm); the
// repair at Open folds the rows it reads again in ascending order of object
// id. apply then gives seen/tags with them, within its budget.
type tagFold struct {
	touched []tagTouch
	at      map[[16]byte]int
	// n counts the segments folded.
	n int
}

// tagTouch is what a fold gives one tag: st, its numbers; hashID, the object
// id of the segment whose SHA-256 st.HighestHash is, so that of two segments
// of one tag at one sequence number, as a fork makes, the one of the
// smaller object id gives it whatever order they are folded in, as when
// they were merged in ascending order of object id [judgement], and
// whatever batches of a listing fold them, apply comparing hashID with the
// first 16 bytes of the SHA-256 that seen/tags holds, its segment's object
// id (F-012; finding fork-tie-across-batches of the second fix round of the
// review of slice 4's part B1); and merged and named, the places of the
// last segment of the tag and of the last segment whose seen list names it,
// -1 for none. A crash between a later batch's seen/xx files and its
// seen/tags leaves seen/tags the SHA-256 it held at such a tie only until
// the next Open, whose repair reads again, besides the rows above a tag's
// highest sequence number, a row at that number whose object id is smaller
// than the one seen/tags holds there, so the smaller object id's is kept
// then too (repairSeenTags; the main Claude session's decision on that
// residual, which the owner will confirm).
type tagTouch struct {
	st            state.SeenTag
	hashID        wire.ObjectID
	merged, named int
}

// foldTagCost is about what a tag held in a fold costs in memory, its
// tagTouch and its place in the map, counted toward a batch's bound
// (batchBudget) [judgement: tagTouch is 96 bytes, measured with
// unsafe.Sizeof on darwin/arm64, Go 1.26.0, in a scratch test not kept].
const foldTagCost = 160

// get returns the place of tag in f, adding it.
func (f *tagFold) get(tag [16]byte) int {
	if f.at == nil {
		f.at = map[[16]byte]int{}
	}
	i, ok := f.at[tag]
	if !ok {
		i = len(f.touched)
		f.touched = append(f.touched, tagTouch{st: state.SeenTag{Tag: tag}, merged: -1, named: -1})
		f.at[tag] = i
	}
	return i
}

// add folds in the segment of object id id whose seen row is e and whose
// seen list is seen, nil when it cannot be read, and returns how many tags
// it adds to the fold.
func (f *tagFold) add(id wire.ObjectID, e *state.SeenEntry, seen []format.SeenEntry) int {
	before := len(f.touched)
	place := f.n
	f.n++
	tc := &f.touched[f.get(e.Tag)]
	if e.Seq > tc.st.HighestSeq || tc.merged >= 0 && e.Seq == tc.st.HighestSeq && bytes.Compare(id[:], tc.hashID[:]) < 0 {
		tc.st.HighestSeq, tc.st.HighestHash, tc.hashID = e.Seq, e.SHA256, id
	}
	tc.merged = place
	for _, s := range seen {
		i := f.get(s.Tag)
		f.touched[i].st.HighestNamed = max(f.touched[i].st.HighestNamed, s.Seq)
		f.touched[i].named = place
	}
	return len(f.touched) - before
}

// apply returns t with the segments f holds merged (design 6.2, seen/tags),
// within budget tags (the plan's 5.7), and how many tags it dropped past the
// budget. For each segment's tag it keeps the highest sequence number merged
// and that segment's SHA-256, of the segment of the smaller object id when
// two carry that number, whether t or f holds it (tagTouch), and for each
// tag its seen list names, the highest sequence number named (F-108; for
// withholding, F-233). It changes f, so a fold is applied once.
//
// The tags are kept in the order seen/tags keeps them, the least recent
// first (the slice 3 review's fitness/seen-tags-has-no-recency): the tags
// that seen lists only name, which no merged segment carries, in the order
// they were last named, then the tags of merged segments, in the order of
// their last merge. A tag merged now moves to the end, in the order f
// folded the segments: the order a listing admitted them, or the repair's
// ascending order of object id [judgement: a refresh merges a batch in
// ascending order of object id, and seen/tags' order is this device's
// recency, which decides only what the budget drops]. A tag only named that
// a seen list of f names moves to the end of those only named; a merged tag
// that a seen list names keeps its place. Past the budget the least recent
// are dropped, so every tag only named goes before any tag of a merged
// segment, and a flood of named tags never pushes out a merged one; within
// each kind the most recent are kept (the main Claude session's decision on
// finding seen-tags-over-cap-bricks-open of the review of slice 4's part
// B1, which the owner will confirm) [judgement: a tag only named is as
// recent as the last seen list that names it, where the first half of
// sub-step 7 left it where it was first named]. Only the tags f holds are
// held apart, so a save costs the tags it returns and those of f, not a
// second copy of t.
func (f *tagFold) apply(t *state.SeenTags, budget int) (*state.SeenTags, int) {
	touched := f.touched
	// The stored order: the tags only named that f does not name, in t's
	// order; those it names, by their last naming; the merged tags it does
	// not merge, in t's order; those it merges, by their last merge. Tags
	// that one seen list names keep the order they had: t's, then the order
	// in which f first gives them.
	var namedNow, mergedNow []int
	pick := func(i int) {
		switch tc := &touched[i]; {
		case tc.merged >= 0:
			mergedNow = append(mergedNow, i)
		case tc.st.HighestSeq == 0:
			namedNow = append(namedNow, i)
		}
	}
	// What t holds of a tag of f gives its highest merged sequence number
	// and SHA-256 unless f merged a segment of the tag at a higher number,
	// or at the same one with a smaller object id: the first 16 bytes of
	// the SHA-256 that t holds are its segment's object id (F-012), so a
	// tie keeps the smaller object id's whatever batches merged the two
	// (tagTouch).
	old := make([]bool, len(touched))
	fresh := len(touched)
	for _, e := range t.Tags {
		i, ok := f.at[e.Tag]
		if !ok {
			continue
		}
		tc := &touched[i]
		if e.HighestSeq > tc.st.HighestSeq || e.HighestSeq == tc.st.HighestSeq &&
			(tc.merged < 0 || bytes.Compare(e.HighestHash[:wire.ObjectIDSize], tc.hashID[:]) <= 0) {
			tc.st.HighestSeq, tc.st.HighestHash = e.HighestSeq, e.HighestHash
		}
		tc.st.HighestNamed = max(tc.st.HighestNamed, e.HighestNamed)
		if !old[i] {
			old[i] = true
			fresh--
			pick(i)
		}
	}
	for i := range touched {
		if !old[i] {
			pick(i)
		}
	}
	slices.SortStableFunc(namedNow, func(a, b int) int { return cmp.Compare(touched[a].named, touched[b].named) })
	slices.SortStableFunc(mergedNow, func(a, b int) int { return cmp.Compare(touched[a].merged, touched[b].merged) })
	n := len(t.Tags) + fresh
	keep := min(n, budget)
	out := make([]state.SeenTag, 0, keep)
	skip := n - keep
	emit := func(st state.SeenTag) {
		if skip > 0 {
			skip--
			return
		}
		out = append(out, st)
	}
	for _, e := range t.Tags {
		if _, ok := f.at[e.Tag]; !ok && e.HighestSeq == 0 {
			emit(e)
		}
	}
	for _, i := range namedNow {
		emit(touched[i].st)
	}
	for _, e := range t.Tags {
		switch i, ok := f.at[e.Tag]; {
		case !ok && e.HighestSeq > 0:
			emit(e)
		case ok && touched[i].merged < 0 && touched[i].st.HighestSeq > 0:
			emit(touched[i].st)
		}
	}
	for _, i := range mergedNow {
		emit(touched[i].st)
	}
	return &state.SeenTags{Tags: out}, n - keep
}

// lowerGoneTops brings down, in memory, each tag of seen/tags whose highest
// merged row, by the object id its SHA-256 begins with (F-012), is a gone
// row, or a row the seen set no longer holds (lowerTags), and each tag of
// it none of whose rows the seen set holds (unmergeTags), and reports
// whether it changed seen/tags. Step 7 of accepting the folder drops the
// rows of a damaged seen/xx file that it does not restore, so a crash
// before its seen/tags leaves a top row the seen set no longer holds, or a
// tag whose every row it dropped, which no later acceptance brings down
// (finding step7-seen-tags-crash-window of the step 7 check; the main
// Claude session's decision J23 of 2026-12-15). It runs only while every
// durable file loaded whole (repairSeenTags), so a tag of no row is not
// one whose rows sit in a damaged seen/xx file.
func (v *Vault) lowerGoneTops() (bool, error) {
	lower := map[uint32]bool{}
	none := map[[16]byte]bool{}
	for _, t := range v.ss.seenTags.Tags {
		if t.HighestSeq == 0 {
			continue
		}
		i, ok := v.seen.tagAt[t.Tag]
		if !ok {
			none[t.Tag] = true
			continue
		}
		if r := v.seen.row(wire.ObjectID(t.HighestHash[:wire.ObjectIDSize])); r == nil || r.flags&rowGone != 0 {
			lower[i] = true
		}
	}
	if len(lower) == 0 && len(none) == 0 {
		return false, nil
	}
	tags := v.ss.seenTags
	if len(lower) > 0 {
		var err error
		if tags, err = v.lowerTags(tags, lower); err != nil {
			return false, err
		}
	}
	v.ss.seenTags = unmergeTags(tags, none)
	return true, nil
}

// unmergeTags returns t with no merged number for each tag of none, as
// lowerTags leaves a tag none of whose rows is kept: an entry left with no
// named number leaves the file, HighestNamed is kept, and the order of t is
// kept.
func unmergeTags(t *state.SeenTags, none map[[16]byte]bool) *state.SeenTags {
	if len(none) == 0 {
		return t
	}
	out := &state.SeenTags{Tags: make([]state.SeenTag, 0, len(t.Tags))}
	for _, e := range t.Tags {
		if none[e.Tag] {
			e.HighestSeq, e.HighestHash = 0, [32]byte{}
			if e.HighestNamed == 0 {
				continue
			}
		}
		out.Tags = append(out.Tags, e)
	}
	return out
}

// withheldTag is what the session keeps of a device tag withholding found
// withheld (F-233): the highest sequence number that merged segments' seen
// lists name, which no delivered segment of the tag reaches, and when this
// device first found the tag withheld, in nanoseconds since the Unix epoch
// (timers.Withheld).
type withheldTag struct {
	seq   uint64
	first int64
	// epoch is the run of withhold that last found the tag withheld
	// (listSession.withheldEpoch).
	epoch uint64
}

// withhold is withholding (F-233; design 5.6; the slice 4 plan's 3.2 step
// 8, built in its sub-step 8), once a listing of log/ ends: a tag of
// seen/tags whose highest sequence number that merged segments' seen lists
// name (HighestNamed) no delivered segment of the tag reaches is withheld.
// Delivered here is merged (HighestSeq), held for a newer format (F-036) or
// waiting under a retired key (S4-2), as the chain fields that the
// listing's rows keep of those give their tags and sequence numbers
// (segChain); a segment waiting for its key keeps its tag sealed, so it
// cannot count, nor can any other segment of log/ the device cannot read
// [the plan's judgement]; one past the budget of S4-11 keeps no row, and so
// counts for no tag, its tag being warned withheld meanwhile [judgement:
// warn-only]. The seen lists of segments that are not merged never count
// (F-185), a held segment's included, whose use is slice 6's (F-234). The
// refused and hold-held cases of F-233 are slice 6's (M2R-45).
//
// A tag withheld keeps the time this device first found it so, within
// S4-10's share of the kind (timerShares.withheld), while it stays
// withheld, whatever higher sequence number the seen lists name meanwhile,
// across restarts (timers.Withheld); one past the share keeps no time and is
// counted in Status.Overflow.Timers, the least tags by their bytes taking
// the room that frees. A tag no longer withheld, or no longer in seen/tags,
// whose budget dropped it (the plan's 5.7), loses its time. Status counts
// the tags withheld and reports them after Limits.Grace
// (Status.Waiting.Withheld). It never makes a view report-only: this device
// never saw those segments (design 6.6, C7; M2-D33).
//
// It holds no map or list of every tag withheld: each run marks the tags
// the session keeps with its epoch, counts the others, and gathers only the
// least of them that the share has room for, so a run that finds nothing
// new allocates nothing for the tags, and the facts' list of their times is
// built again only once they changed (listSession.withheldTimes; finding
// withheld-share-allocs-every-refresh of the reviews of the plan's sub-step
// 8, parts 6 and 7).
func (l *lister) withhold() {
	ls := l.ls
	reach := map[[16]byte]uint64{}
	note := func(c *segChain) {
		if c != nil && c.seq > reach[c.tag] {
			reach[c.tag] = c.seq
		}
	}
	for b := range ls.named {
		for _, n := range ls.named[b] {
			note(n.chain)
		}
	}
	for _, m := range ls.misnamed {
		note(m.chain)
	}
	now := max(l.now.UnixNano(), 1)
	withheld := func(e *state.SeenTag) bool {
		return e.HighestNamed > e.HighestSeq && reach[e.Tag] < e.HighestNamed
	}
	var tags []state.SeenTag
	if t := l.ss.seenTags; t != nil {
		tags = t.Tags
	}
	ls.withheldEpoch++
	fresh := 0
	for i := range tags {
		e := &tags[i]
		if !withheld(e) {
			continue
		}
		w := ls.withheld[e.Tag]
		if w == nil {
			fresh++
			continue
		}
		w.epoch = ls.withheldEpoch
		if w.seq != e.HighestNamed || w.first > now {
			// A time ahead of now, after the clock went back, is set to now
			// (design 6.4).
			w.seq, w.first = e.HighestNamed, min(w.first, now)
			ls.withheldChanged()
		}
	}
	for tag, w := range ls.withheld {
		if w.epoch != ls.withheldEpoch {
			delete(ls.withheld, tag)
			ls.withheldChanged()
		}
	}
	share := l.v.o.timerShares().withheld
	room := min(fresh, max(share-len(ls.withheld), 0))
	ls.withheldOver = fresh - room
	if room == 0 {
		return
	}
	// The least room tags by their bytes among those new to the session,
	// in a heap whose greatest is on top.
	h := make([]state.SeenTag, 0, room)
	less := func(a, b *state.SeenTag) bool { return bytes.Compare(a.Tag[:], b.Tag[:]) < 0 }
	for i := range tags {
		e := &tags[i]
		if !withheld(e) || ls.withheld[e.Tag] != nil {
			continue
		}
		switch {
		case len(h) < room:
			h = append(h, *e)
			for j := len(h) - 1; j > 0 && less(&h[(j-1)/2], &h[j]); j = (j - 1) / 2 {
				h[(j-1)/2], h[j] = h[j], h[(j-1)/2]
			}
		case less(e, &h[0]):
			h[0] = *e
			for j := 0; ; {
				c := 2*j + 1
				if c >= len(h) {
					break
				}
				if c+1 < len(h) && less(&h[c], &h[c+1]) {
					c++
				}
				if !less(&h[j], &h[c]) {
					break
				}
				h[j], h[c] = h[c], h[j]
				j = c
			}
		}
	}
	for i := range h {
		ls.withheld[h[i].Tag] = &withheldTag{seq: h[i].HighestNamed, first: now, epoch: ls.withheldEpoch}
	}
	ls.withheldChanged()
}

// withheldChanged notes that the tags withholding found withheld, or their
// times, changed: timers takes them at its next save (listsDirty), and the
// facts build their list of first-seen times again (withheldTimes).
func (ls *listSession) withheldChanged() {
	ls.listsDirty = true
	ls.withheldTimes = nil
}
