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
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The listing of log/ and packs/, and the identification of the files of
// log/ (design 5.4; the slice 4 plan's 3.2 steps 2 and 3). Open lists every
// shard folder of both, and a refresh lists the shards whose time changed,
// those that hold a file whose next try has come, and every shard again
// each Limits.FullListing. Each shard is listed and handled before the
// next, so a listing holds about one shard's files, and through a
// store.BatchLister at most one batch of them (layout condition LR-18; the
// plan's R8).
//
// A file of log/ that is new, or whose size or time changed, is read whole
// and identified (format.IdentifySegment): under a name that fits F-014 its
// bytes must hash to that name, or it is not delivered (F-018); under any
// other name it is read by content (F-019). A delivered file is then
// classified (classify; design 5.5): refused by its header or its body,
// of another build, waiting for its key, not authentic, held for a newer
// format, under a retired key, or admitted, when the refresh merges it
// (merge). The listing keeps what a later listing needs to tell a file it
// read before from one that changed: the seen set's row of each segment
// merged, with the name it records and its size and time, which a listing
// that reads the file again at a new size or time, or finds it only under
// another name, records in the row's seen/xx file too (rowUpdate); by
// object id, the size, time and class of each other file read under its
// own name; by name, the identifications
// of misnamed files (timers.Misnamed) with their classes, the misnamed
// files refused since the last full listing, and the files not delivered
// or not ready, with their first-seen times (timers.NotDelivered) and their
// next tries. A refusal of a misnamed file is remembered only by its object
// id past a full listing (F-162): each such file is read again at each full
// listing, whatever its size and time. A file whose class rests on the keys
// held is read again once they change (M2-D52). A file of a row of the seen
// set whose records the tree does not hold is read whenever a listing lists
// it, under any name, and merged once delivered, but while no key held
// opens it (segSeenWaiting) and the keys held do not change (LR-10). What
// the listing keeps of
// files that cannot merge, and of misnamed files, is kept within the budget
// of the plan's S4-11 (caps.go): a file past it keeps no row, is counted in
// Status.Overflow, and is read again at each listing of its shard folder,
// so at each full listing, and once the keys held change when its class
// rests on them. packs/ is listed by name and size only (design 5.4.1), for
// the presence check of the plan's 3.2 step 8, which comes with sub-step 8.

// listedKinds are the kinds a listing walks, in its order.
var listedKinds = [...]store.Kind{store.KindSegment, store.KindPack}

// fileSig is a file's change signal as a listing gives it (design 5.4): its
// size and its modification time in nanoseconds since the Unix epoch.
type fileSig struct {
	size, mtime int64
}

// sigOf returns the change signal of the listed file it.
func sigOf(it store.Item) fileSig { return fileSig{size: it.Size, mtime: it.ModTime.UnixNano()} }

// listSession is what a vault session keeps about log/ and packs/ from one
// listing to the next (the slice 4 plan's 2.3 and 3.2 steps 2 and 3). It is
// read and changed only under the gate. Each entry carries the epoch of the
// last listing that listed its file, so a listing drops the entries of the
// files that the shards it listed no longer hold.
//
// The segments merged are the seen set's (seenSet), not named's, so named
// holds the files of log/ that cannot merge: refused, of another build,
// waiting for a key, not authentic, held or under a retired key. A writer
// of the folder with no key decides how many those are, so named, misnamed
// and misRefused are kept within the budget of the plan's S4-11 (capBytes;
// caps.go): a file past it keeps no row and is counted, by shard folder, in
// over.
type listSession struct {
	// shardTimes holds, for each kind, the time the store gave each shard
	// folder when it was last listed (store.ShardTimer).
	shardTimes map[store.Kind]map[string]time.Time
	// lastFull is when every shard of both kinds was last listed: at Open,
	// then each Limits.FullListing.
	lastFull time.Time
	// epoch counts the listings.
	epoch uint64
	// named holds, by object id and in a map for each first byte, so for
	// each shard folder of a correct name, each file of log/ read under its
	// own name (F-014) whose bytes hash to it and that is not the seen set's
	// row read under that name, or is, while no key held opens it and the
	// tree does not hold its records (segSeenWaiting): its size and time as
	// listed, and its class.
	named [256]map[wire.ObjectID]*namedFile
	// arriving holds, by name relative to the vault folder, each file of
	// log/ that was not delivered (F-018) or not ready (design 5.4, "Read
	// errors") when last read, and when it is read again.
	arriving map[string]*arrival
	// misnamed holds the identifications of misnamed files of log/, by
	// name relative to the vault folder: what timers.Misnamed keeps across
	// restarts (design 5.4).
	misnamed map[string]*misnamedFile
	// misRefused holds, by name relative to the vault folder, each
	// misnamed file of log/ refused since the last full listing: its size
	// and time, so it is not read again before the next full listing while
	// they stay the same (design 5.4; M2-D45).
	misRefused map[string]*misRefusal
	// refused holds the object ids of the misnamed files refused, with the
	// epoch of the listing that last found one: a file whose bytes hash to
	// one is not decoded again, unless its refusal rests on the keys held
	// and they changed since (F-162). It is cut at each full listing to the
	// ids that listing found.
	refused map[wire.ObjectID]*idRefusal
	// keys is the keys epoch: it counts the changes of the keys the
	// session holds and of which of them are current, as keyDigest
	// fingerprints them, so a file whose class rests on them is read again
	// once they change (the plan's 2.3, segClass; M2-D52).
	keys      uint64
	keyDigest [sha256.Size]byte
	// bytes is what the rows of named, misnamed and misRefused cost, as
	// namedRowCost and nameRowCost count them, kept within capBytes
	// (S4-11); over holds, by shard folder of log/, what the last listing
	// of each counted past it.
	bytes, capBytes int
	over            map[string]*shardOver
	// recheck holds the shard folders of log/ that hold the file of a seen
	// row a merge could not read or open, listed at the next refresh so its
	// file is classed again (Vault.merge).
	recheck map[string]bool
}

// namedFile is a file of log/ read under its own name that is not in the
// seen set, or whose seen row was read under another name, or is not
// merged and opens under no key held (segSeenWaiting): its class
// (design 5.5), the key id that class rests on, and the keys epoch it was
// classified at (listSession.keys), since a class that rests on the keys
// held is read again once they change (segClass.keyBound).
type namedFile struct {
	sig   fileSig
	class segClass
	key   [16]byte
	keys  uint64
	epoch uint64
}

// arrival is a file of log/ not delivered or not ready.
type arrival struct {
	sig fileSig
	// firstSeen is when this device first saw it not delivered, in
	// nanoseconds since the Unix epoch (F-188).
	firstSeen int64
	// next is when it is read again at an unchanged size and time, and
	// wait the wait that gave next (design 5.4's back-off).
	next  time.Time
	wait  time.Duration
	epoch uint64
}

// misnamedFile is the identification of a misnamed file of log/: its size
// and time as listed when it was read, its object id, and, once this
// session classified it, its class, the key id that rests on and the keys
// epoch it was classified at; an identification timers gave back after a
// restart has no class yet (segUnclassified).
type misnamedFile struct {
	sig   fileSig
	id    wire.ObjectID
	class segClass
	key   [16]byte
	keys  uint64
	epoch uint64
}

// misRefusal is a misnamed file of log/ refused since the last full
// listing, with the class of its refusal and the keys epoch it was refused
// at.
type misRefusal struct {
	sig   fileSig
	class segClass
	keys  uint64
	epoch uint64
}

// idRefusal is what a listing keeps of a refused object id (F-162): the
// epoch of the listing that last found a file of it, the class of the
// refusal and the keys epoch it was refused at.
type idRefusal struct {
	epoch uint64
	class segClass
	keys  uint64
}

// newListSession returns the listing state of a session whose timers, as
// loaded, hold t, with capBytes the budget of its rows of files that cannot
// merge (S4-11): the identifications of misnamed files survive a restart,
// within the budget, so an unchanged copy is not read again (design 5.4).
func newListSession(t *state.Timers, capBytes int) *listSession {
	ls := &listSession{
		shardTimes: map[store.Kind]map[string]time.Time{},
		arriving:   map[string]*arrival{},
		misnamed:   map[string]*misnamedFile{},
		misRefused: map[string]*misRefusal{},
		refused:    map[wire.ObjectID]*idRefusal{},
		capBytes:   capBytes,
		over:       map[string]*shardOver{},
		recheck:    map[string]bool{},
	}
	for _, m := range t.Misnamed {
		if strings.HasPrefix(m.Name, "log/") {
			ls.putMisnamed(m.Name, &misnamedFile{sig: fileSig{size: int64(m.Size), mtime: m.ModTime}, id: m.ObjectID})
		}
	}
	return ls
}

// namedOf returns the entry of the file of log/ read under the name of the
// object id id, or nil.
func (ls *listSession) namedOf(id wire.ObjectID) *namedFile { return ls.named[id[0]][id] }

// setNamed sets the entry of the file of log/ read under the name of id.
func (ls *listSession) setNamed(id wire.ObjectID, n *namedFile) {
	if ls.named[id[0]] == nil {
		ls.named[id[0]] = map[wire.ObjectID]*namedFile{}
	}
	ls.named[id[0]][id] = n
}

// shardNames holds the name of the shard folder of each first byte of an
// object id (F-013, F-014).
var shardNames = func() (names [256]string) {
	for b := range names {
		names[b] = wire.ObjectID{byte(b)}.Shard()
	}
	return names
}()

// listFacts is what the last listing found that Status reports (design
// 5.8); it is published whole and never changed.
type listFacts struct {
	// notDelivered holds the first-seen times of the files of log/ listed
	// but not delivered or not ready (F-018, F-188).
	notDelivered []time.Time
	// newerFiles counts the files of log/ refused by F-028 or F-030, a
	// warn-only line (design 5.5 step 1, M2-D51), and held the segments
	// held for an unknown must-understand item (F-036) under a key current
	// now, which are admitted and so stop writes (StopNewerFormat).
	newerFiles, held int
	// overSegments counts the files of log/ past the budget of S4-11, kept
	// in no row: segments that cannot merge, and misnamed copies of others
	// (Status.Overflow.Segments).
	overSegments int
}

// listFolder lists log/ and packs/ and identifies the files of log/ that
// are new, changed, or due to be read again (the slice 4 plan's 3.2 steps 2
// and 3): every shard at Open (atOpen) and at each full listing, otherwise
// the shards whose time changed and those that hold a file whose next try
// has come or whose class rests on keys that changed. A store error stops
// it (design 6.3); what it read is kept, and the next listing saves it.
//
// A listing is full at Open, once Limits.FullListing has passed since the
// last full one, and when the clock has gone back behind it, so a clock
// that went back does not put off the next full listing (design 6.4).
//
// Each delivered file of log/ it reads is classified (classify; design 5.5;
// the plan's 3.2 step 4), and the segments to merge are returned: those
// admitted under a current key, each with its facts file written (M2R-9),
// and the rows of the seen set whose records the tree does not hold whose
// segment it found, under any name, delivered and opened. A failed write of
// a facts file stops it as a store error does. So are returned the updates
// of rows of the seen set (rowUpdate; copies): the new size and time of a
// row's file read again under the row's name, and, for a row at whose name
// no file is listed, the name, size and time of a delivered copy, which
// the refresh saves with the seen set (saveFresh). What the listing keeps in
// timers is saved, and what Status reports published, once the seen set is
// saved and before the merge publishes its first step (saveListing; design
// 5.3 step 9; the plan's 3.2 step 9 and 3.5).
func (v *Vault) listFolder(ctx context.Context, now time.Time, atOpen bool) (map[wire.ObjectID]*pendingSeg, map[wire.ObjectID]rowUpdate, error) {
	ls := v.list
	full := atOpen || now.Before(ls.lastFull) || !now.Before(ls.lastFull.Add(v.o.Limits.FullListing))
	ls.epoch++
	current := v.currentKeys()
	ls.noteKeys(v.ring, current)
	l := &lister{
		ctx: ctx, s: v.s, ls: ls, now: now, full: full, fullEvery: v.o.Limits.FullListing, seen: v.ss.firstSeenOf("log/"),
		ring: v.ring, current: current, set: v.seen, ss: v.ss, pending: map[wire.ObjectID]*pendingSeg{},
		copies: map[wire.ObjectID]*rowCopy{}, ups: map[wire.ObjectID]rowUpdate{}, foundOther: map[wire.ObjectID]bool{},
	}
	l.due = ls.dueShards(now)
	for _, kind := range listedKinds {
		if err := l.list(kind); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, ctxErr
			}
			return nil, nil, fmt.Errorf("engine: listing %v/: %w", kind, err)
		}
	}
	if full {
		ls.lastFull = now
		maps.DeleteFunc(ls.refused, func(_ wire.ObjectID, r *idRefusal) bool { return r.epoch != ls.epoch })
	}
	l.recordCopies()
	return l.pending, l.ups, nil
}

// saveListing saves timers, when what the listing holds of log/ changed
// and timers is not of a newer schema (design 6.1; S4-7 leaves timers
// written), and then publishes what Status reports of the listing, so that
// the facts Status reports change only once state holds what they rest on
// (design 6.3). It runs before the merge publishes anything (design 5.3
// step 9), so a failed save of timers stops the refresh before it publishes
// a view; the next listing saves them.
func (v *Vault) saveListing() error {
	t, changed := v.list.timers(v.ss.timers)
	if changed && !v.ss.timersNewer {
		if err := v.ss.dir.SaveTimers(t); err != nil {
			return failed(fmt.Errorf("engine: saving timers: %w", err), false)
		}
	}
	v.ss.timers = t
	v.lfacts.Store(v.list.facts(v.currentKeys()))
	return nil
}

// currentKeys returns the session's current keys: the key ids of the key
// files its anchors records whose key is not superseded (F-213; design
// 7.2).
func (v *Vault) currentKeys() map[[16]byte]bool {
	sup := setOf(v.anchors.Superseded)
	cur := map[[16]byte]bool{}
	for _, e := range v.anchors.Entries {
		if !sup[e.KeyID] {
			cur[e.KeyID] = true
		}
	}
	return cur
}

// noteKeys moves the keys epoch on when the keys ring holds, or which of
// them are current, changed since the last listing: each key's place in the
// order it was first recorded, whether it is proven, and the current key
// ids, which is what a segment's class rests on (design 5.5 steps 2 to 5).
func (ls *listSession) noteKeys(ring *keyRing, current map[[16]byte]bool) {
	h := sha256.New()
	var buf [8]byte
	for _, id := range slices.SortedFunc(maps.Keys(ring.keys), func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }) {
		h.Write(id[:])
		for _, k := range ring.keys[id] {
			binary.BigEndian.PutUint64(buf[:], k.seq)
			h.Write(buf[:])
			if k.proven {
				h.Write([]byte{1})
			} else {
				h.Write([]byte{0})
			}
		}
	}
	h.Write([]byte("current"))
	for _, id := range slices.SortedFunc(maps.Keys(current), func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }) {
		h.Write(id[:])
	}
	var d [sha256.Size]byte
	h.Sum(d[:0])
	if ls.keys == 0 || d != ls.keyDigest {
		ls.keys++
		ls.keyDigest = d
	}
}

// dueShards returns, by name, the shards of log/ that hold a file not
// delivered or not ready whose next try has come at now, those that hold a
// file whose class rests on the keys held, classified before they last
// changed (the plan's 2.3, segClass: read again "when the keys held
// change"), and those that hold the file of a seen row that a merge could
// not read (recheck). A first-seen time ahead of now, and a next try more
// than its wait ahead of now, are first set back to now: the clock went
// back (design 6.4).
func (ls *listSession) dueShards(now time.Time) map[string]bool {
	due := map[string]bool{}
	for rel, a := range ls.arriving {
		if a.firstSeen > now.UnixNano() {
			a.firstSeen = now.UnixNano()
		}
		if a.next.Sub(now) > a.wait {
			a.next = now
		}
		if !now.Before(a.next) {
			due[shardOf(rel)] = true
		}
	}
	stale := func(c segClass, keys uint64) bool { return c.keyBound() && keys != ls.keys }
	for b := range ls.named {
		for _, n := range ls.named[b] {
			if stale(n.class, n.keys) {
				due[shardNames[b]] = true
				break
			}
		}
	}
	for rel, m := range ls.misnamed {
		if stale(m.class, m.keys) {
			due[shardOf(rel)] = true
		}
	}
	for rel, r := range ls.misRefused {
		if stale(r.class, r.keys) {
			due[shardOf(rel)] = true
		}
	}
	// A shard folder that holds files past the budget of S4-11 whose class
	// rests on the keys held is listed again, and those files read, once the
	// keys change, as a row's would be (caps.go).
	for shard, o := range ls.over {
		if o.keyBound && o.keys != ls.keys {
			due[shard] = true
		}
	}
	for shard := range ls.recheck {
		due[shard] = true
	}
	return due
}

// timers returns t with what the listing keeps of log/: a first-seen time
// for each file not delivered or not ready, and the identification of each
// misnamed file, each in name order after the entries of other folders,
// which are kept as t holds them. It returns t itself, and false, when the
// entries of log/ are those t holds.
func (ls *listSession) timers(t *state.Timers) (*state.Timers, bool) {
	inLog := func(name string) bool { return strings.HasPrefix(name, "log/") }
	var nd []state.NotDeliveredFile
	for _, rel := range slices.Sorted(maps.Keys(ls.arriving)) {
		nd = append(nd, state.NotDeliveredFile{Name: rel, FirstSeen: ls.arriving[rel].firstSeen})
	}
	var mis []state.MisnamedFile
	for _, rel := range slices.Sorted(maps.Keys(ls.misnamed)) {
		m := ls.misnamed[rel]
		mis = append(mis, state.MisnamedFile{Name: rel, Size: uint64(m.sig.size), ModTime: m.sig.mtime, ObjectID: m.id})
	}
	if slices.Equal(nd, slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return !inLog(f.Name) })) &&
		slices.Equal(mis, slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return !inLog(m.Name) })) {
		return t, false
	}
	out := *t
	out.NotDelivered = append(slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return inLog(f.Name) }), nd...)
	out.Misnamed = append(slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return inLog(m.Name) }), mis...)
	return &out, true
}

// facts returns what Status reports of the listing, with current the keys
// current now: the files refused by F-028 or F-030, one count per file, and
// the segments held under F-036 under a current key, one count per object
// id however many copies hold it (F-021), but past the budget of S4-11,
// where each file counts, its object id being kept nowhere [judgement]; and
// the files counted past that budget.
func (ls *listSession) facts(current map[[16]byte]bool) *listFacts {
	f := &listFacts{}
	for _, a := range ls.arriving {
		f.notDelivered = append(f.notDelivered, time.Unix(0, a.firstSeen))
	}
	held := map[wire.ObjectID]bool{}
	for b := range ls.named {
		for id, n := range ls.named[b] {
			switch {
			case n.class == segNewer:
				f.newerFiles++
			case n.class == segHeld && current[n.key]:
				held[id] = true
			}
		}
	}
	for _, m := range ls.misnamed {
		if m.class == segHeld && current[m.key] {
			held[m.id] = true
		}
	}
	for _, r := range ls.misRefused {
		if r.class == segNewer {
			f.newerFiles++
		}
	}
	f.held = len(held)
	for _, o := range ls.over {
		f.overSegments += o.files
		f.newerFiles += o.newer
		f.held += o.held
	}
	return f
}

// firstSeenOf returns the first-seen times that timers holds for the files
// whose names begin with prefix, by name relative to the vault folder.
func (ss *sessionState) firstSeenOf(prefix string) map[string]int64 {
	m := map[string]int64{}
	for _, nd := range ss.timers.NotDelivered {
		if strings.HasPrefix(nd.Name, prefix) {
			m[nd.Name] = nd.FirstSeen
		}
	}
	return m
}

// lister is one listing of log/ and packs/.
type lister struct {
	ctx       context.Context
	s         store.Store
	ls        *listSession
	now       time.Time
	full      bool
	fullEvery time.Duration
	// due holds the shards of log/ that hold a file whose next try has
	// come, and seen the first-seen times timers holds for files of log/.
	due  map[string]bool
	seen map[string]int64
	// ring and current are the keys the session holds and the current
	// ones, set the seen set, and ss this device's state of the vault, for
	// classification (design 5.5). pending holds the segments to merge,
	// and kept about the bytes of the records they keep.
	ring    *keyRing
	current map[[16]byte]bool
	set     *seenSet
	ss      *sessionState
	pending map[wire.ObjectID]*pendingSeg
	kept    int
	// shard is the shard folder of log/ being listed, "" for every shard at
	// once, whose files past the budget of S4-11 count in ls.over[shard].
	shard string

	// What the listing finds of the seen set's files, for the updates of
	// its rows (rowUpdate). ups holds the updates. copies holds, for a row,
	// the delivered copy found under a name other than the row's that
	// F-021's order puts first (noteCopy). found marks, by the seen set's
	// shard and the row's place in it, each row whose correct name, the one
	// it records, the listing listed, one bit a row of a listed shard, and
	// foundOther each row whose recorded other name it listed (F-019).
	// segShards holds the shard folders of log/ there are now, and
	// segListed those the listing listed; allListed is set when it listed
	// every one, as a full listing and a store without store.ShardTimer do.
	ups        map[wire.ObjectID]rowUpdate
	copies     map[wire.ObjectID]*rowCopy
	found      [256][]uint64
	foundOther map[wire.ObjectID]bool
	segShards  map[string]time.Time
	segListed  map[string]bool
	allListed  bool
}

// rowCopy is a delivered file of a seen row's segment under a name other
// than the row's: its name relative to the vault folder and its change
// signal.
type rowCopy struct {
	rel string
	sig fileSig
}

// list lists the shard folders of kind that this listing lists, one at a
// time (layout condition LR-18): their names are the store's shard times'
// keys, taken now, so every folder F-017 makes a shard folder is listed. A
// store without store.ShardTimer cannot name its shards, so it gets one
// listing of every shard at once, as design 5.4 gives it a full listing
// each refresh, a listing held whole unless the store lists in batches. The
// entries of the files that the shards listed no longer hold are then
// dropped, and so are those of shard folders that have gone.
func (l *lister) list(kind store.Kind) error {
	st, ok := l.s.(store.ShardTimer)
	if !ok {
		if err := l.listShard(kind, ""); err != nil {
			return err
		}
		if kind == store.KindSegment {
			l.allListed = true
		}
		l.sweep(kind, nil)
		return nil
	}
	times, err := st.ShardTimes(l.ctx, kind)
	if err != nil {
		return err
	}
	last := l.ls.shardTimes[kind]
	listed := map[string]bool{}
	for _, shard := range slices.Sorted(maps.Keys(times)) {
		if old, ok := last[shard]; ok && old.Equal(times[shard]) && !l.full && !(kind == store.KindSegment && l.due[shard]) {
			continue
		}
		if err := l.ctx.Err(); err != nil {
			return err
		}
		if err := l.listShard(kind, shard); err != nil {
			return err
		}
		listed[shard] = true
	}
	l.ls.shardTimes[kind] = times
	if kind == store.KindSegment {
		for shard := range l.ls.over {
			if _, ok := times[shard]; !ok {
				delete(l.ls.over, shard)
			}
		}
		for shard := range l.ls.recheck {
			if _, ok := times[shard]; !ok {
				delete(l.ls.recheck, shard)
			}
		}
		l.segShards, l.segListed, l.allListed = times, listed, l.full
	}
	if l.full {
		// Every shard folder there is was listed, so an entry the listing
		// did not list is of a file gone, also in a shard folder that went
		// while the device was off.
		l.sweep(kind, nil)
		return nil
	}
	for shard := range last {
		if _, ok := times[shard]; !ok {
			listed[shard] = true
		}
	}
	l.sweep(kind, listed)
	return nil
}

// listShard lists the shard folder shard of kind, "" for every shard at
// once, and handles each file it holds as it comes: through a
// store.BatchLister a batch at a time, so a shard folder that someone filled
// with very many files costs time, not memory (the plan's R8), and
// otherwise with List.
func (l *lister) listShard(kind store.Kind, shard string) error {
	handle := l.segment
	if kind == store.KindPack {
		handle = l.pack
	} else {
		// What the last listing of this shard folder counted past the
		// budget of S4-11 is counted again from its files.
		l.shard = shard
		delete(l.ls.over, shard)
	}
	each := func(items []store.Item) error {
		for _, it := range items {
			if err := handle(it); err != nil {
				return err
			}
		}
		return nil
	}
	var err error
	if bl, ok := l.s.(store.BatchLister); ok {
		err = bl.ListEach(l.ctx, kind, shard, each)
	} else {
		var items []store.Item
		if items, err = l.s.List(l.ctx, kind, shard); err == nil {
			err = each(items)
		}
	}
	// The files of seen rows that a merge could not read are classed again
	// once their shard folder is listed whole.
	switch {
	case err != nil || kind != store.KindSegment:
	case shard == "":
		clear(l.ls.recheck)
	default:
		delete(l.ls.recheck, shard)
	}
	return err
}

// pack handles a file of packs/ as a listing finds it. Packs are listed by
// name and size only (design 5.4.1), for the presence check of the slice 4
// plan's 3.2 step 8, which sub-step 8 adds here; until then a listing reads
// nothing of them.
func (l *lister) pack(store.Item) error { return nil }

// segment handles a file of log/ as a listing finds it: one it read before
// at the same size and time is not read again, but for a file not
// delivered or not ready whose next try has come, a misnamed file refused
// before the listing is full (F-162), a file whose class rests on the
// keys held when they changed since, and a file of a seen row whose records
// the tree does not hold, which is read again however it was found before
// but while its opening rests on keys that have not changed (settled). A
// file of a merged row of the seen set, at the name and the size and time
// the row recorded, is not read again either. Any other is read, identified
// and classified. A file not read again that a row's identification gives
// as a copy of the row's segment under another name is noted as one
// (noteCopy), and each file listed at the name a row records marks the
// row's file listed (markFound).
func (l *lister) segment(it store.Item) error {
	rel := "log/" + it.Name
	sig := sigOf(it)
	id, fits := segmentNamed(rel)
	cur := l.ls.epoch
	l.markFound(rel, id, fits)
	if a := l.ls.arriving[rel]; a != nil {
		a.epoch = cur
		if a.sig == sig && l.now.Before(a.next) {
			return nil
		}
		return l.read(it, rel, sig, id, fits)
	}
	if fits {
		if r := l.set.row(id); r != nil && r.flags&rowMisnamed == 0 && !r.unmerged() && r.matches(sig) {
			return nil
		}
		if n := l.ls.namedOf(id); n != nil {
			n.epoch = cur
			if n.sig == sig && l.settled(id, n.class, n.keys) {
				l.noteCopy(id, rel, sig)
				return nil
			}
		}
		return l.read(it, rel, sig, id, fits)
	}
	if m := l.ls.misnamed[rel]; m != nil {
		m.epoch = cur
		if m.sig == sig && l.settled(m.id, m.class, m.keys) {
			l.noteCopy(m.id, rel, sig)
			return nil
		}
	}
	if r := l.ls.misRefused[rel]; r != nil {
		r.epoch = cur
		if r.sig == sig && !l.full && !(r.class.keyBound() && r.keys != l.ls.keys) {
			return nil
		}
	}
	return l.read(it, rel, sig, id, fits)
}

// settled reports whether a file read before as the object id id and
// classed c, at the keys epoch keys, need not be read again while its size
// and time stay the same: its object id is a row of the seen set that is
// merged, or gone (M2R-8); or its class holds whatever the keys are; or it
// rests on the keys held, which have not changed since (the plan's 2.3). A
// file of a row of the seen set that is not merged is read again, under any
// name, so that classify merges it once it is delivered (F-019, F-021;
// LR-10), unless no key held opened it and the keys have not changed since
// (segSeenWaiting) [the main Claude session's decision on findings
// renamed-seen-segment-dropped-after-restart and renamed-merged-segment-
// never-merged-after-restart, which the owner will confirm]. A file
// admitted but not yet in the seen set, as while a durable state file is
// damaged (S4-7), and an identification timers gave back after a restart
// with no class, are read again too.
func (l *lister) settled(id wire.ObjectID, c segClass, keys uint64) bool {
	switch r := l.set.row(id); {
	case r != nil && !r.unmerged():
		return true
	case c == segUnclassified || c == segAdmitted || c == segMerged:
		return false
	case c.keyBound():
		return keys == l.ls.keys
	}
	return true
}

// markFound notes that the listing lists rel, of log/, whose name fits
// F-014 for the object id id when fits is set: when it is a row's recorded
// name, the row's file is listed, whatever its bytes are now.
func (l *lister) markFound(rel string, id wire.ObjectID, fits bool) {
	if !fits {
		if other, ok := l.set.byName[rel]; ok {
			l.foundOther[other] = true
		}
		return
	}
	i := l.set.index(id)
	if i < 0 || l.set.shards[id[0]].rows[i].flags&rowMisnamed != 0 {
		return
	}
	bits := l.found[id[0]]
	if bits == nil {
		bits = make([]uint64, (len(l.set.shards[id[0]].rows)+63)/64)
		l.found[id[0]] = bits
	}
	bits[i/64] |= 1 << (i % 64)
}

// listedAt reports whether the listing listed a file at the name r records.
func (l *lister) listedAt(r *seenRow) bool {
	if r.flags&rowMisnamed != 0 {
		return l.foundOther[r.id]
	}
	i, bits := l.set.index(r.id), l.found[r.id[0]]
	return i >= 0 && bits != nil && bits[i/64]&(1<<(i%64)) != 0
}

// noteCopy notes rel, of log/ with the change signal sig, as a delivered
// copy of the segment of the seen set's row of id when the row records
// another name, keeping per row the copy that F-021's order puts first: the
// file named as its content says, else the first in byte order of name. A
// name longer than state's cap is never recorded (state.MaxName).
func (l *lister) noteCopy(id wire.ObjectID, rel string, sig fileSig) {
	r := l.set.row(id)
	if r == nil || r.flags&rowGone != 0 || l.set.name(r) == rel || len(rel) > state.MaxName {
		return
	}
	fits := func(rel string) bool { return rel == format.SegmentPath(id) }
	if c := l.copies[id]; c != nil && (fits(c.rel) || (!fits(rel) && c.rel < rel)) {
		return
	}
	l.copies[id] = &rowCopy{rel: rel, sig: sig}
}

// recordCopies runs once the listing is done: a row of the seen set at
// whose recorded name the listing listed no file, when it listed that name's
// shard folder, or that folder is gone, and for which it found a delivered
// copy under another name, takes the copy's name, size and time (rowUpdate),
// which the refresh saves in the row's seen/xx file before it publishes
// anything (saveFresh), so the next rebuild reads the copy (the main Claude
// session's decision on findings renamed-seen-segment-dropped-after-restart
// and renamed-merged-segment-never-merged-after-restart, which the owner will
// confirm; F-019, F-021). A file still listed at the recorded name, though
// not delivered, keeps the name it is [judgement: the decision's "no longer
// listed"; the next Open then reads the copy in the listing, as for any row
// its rebuild cannot read].
func (l *lister) recordCopies() {
	for id, c := range l.copies {
		r := l.set.row(id)
		if r == nil || l.listedAt(r) {
			continue
		}
		if shard := shardOf(l.set.name(r)); !l.allListed && !l.segListed[shard] {
			if _, there := l.segShards[shard]; there {
				continue
			}
		}
		l.ups[id] = rowUpdate{name: c.rel, sig: c.sig}
	}
}

// read reads the file of log/ it, of name rel and change signal sig, and
// identifies it (the slice 4 plan's 3.2 step 3; F-161 steps 1 to 3): claimed
// is the object id its name claims when the name fits F-014 (fits). A file
// gone since the listing is forgotten; one the store cannot read now is not
// ready, as one not delivered is (design 5.4, "Read errors"), never
// refused; one past the segment cap is refused. A misnamed file is read by
// content, its object id the hash of its bytes (F-019). A delivered file is
// then classified (classify): a refusal is remembered as refuse says, and
// any other class with the file's size and time, by object id for a file
// under its own name and by name for a misnamed one (design 5.4), but for a
// segment admitted now, which its row in the seen set records once the
// refresh saved it, and a file of the seen set's row read under the row's
// name, whose new size and time the row takes, in its seen/xx file too
// (rowUpdate), unless no key held opens it while the row is not merged
// (segSeenWaiting), which is remembered by object id. A file of a row read
// under another name is noted as a copy (noteCopy).
func (l *lister) read(it store.Item, rel string, sig fileSig, claimed wire.ObjectID, fits bool) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	b, err := readSegment(l.ctx, l.s, it.Name)
	switch {
	case err == nil:
	case l.ctx.Err() != nil:
		return l.ctx.Err()
	case errors.Is(err, fs.ErrNotExist):
		l.ls.forget(rel, claimed, fits)
		return nil
	case wire.ClassOf(err) == wire.TooLarge:
		l.refuse(rel, sig, claimed, fits, nil, segRefused)
		return nil
	default:
		l.arrive(rel, sig, claimed, fits)
		return nil
	}
	id, _, err := format.IdentifySegment(rel, b)
	switch {
	case wire.ClassOf(err) == wire.NotDelivered:
		l.arrive(rel, sig, claimed, fits)
		return nil
	case err != nil:
		l.refuse(rel, sig, claimed, fits, nil, segRefused)
		return nil
	}
	delete(l.ls.arriving, rel)
	c, key, err := l.classify(id, rel, sig, b)
	if err != nil {
		return err
	}
	if c.refusal() {
		l.refuse(rel, sig, id, fits, &id, c)
		return nil
	}
	cur := l.ls.epoch
	r := l.set.row(id)
	atRow := r != nil && l.set.name(r) == rel
	switch {
	case atRow && !r.matches(sig) && r.flags&rowGone == 0:
		l.ups[id] = rowUpdate{name: rel, sig: sig}
	case !atRow:
		l.noteCopy(id, rel, sig)
	}
	if fits {
		switch {
		case atRow && c != segSeenWaiting, c == segAdmitted:
			l.ls.dropNamed(id)
		case !l.ls.putNamed(id, &namedFile{sig: sig, class: c, key: key, keys: l.ls.keys, epoch: cur}):
			l.overflow(c, key)
		}
		return nil
	}
	l.ls.dropMisRefused(rel)
	if !l.ls.putMisnamed(rel, &misnamedFile{sig: sig, id: id, class: c, key: key, keys: l.ls.keys, epoch: cur}) {
		l.overflow(c, key)
	}
	return nil
}

// keepBudget bounds the bytes of records that the segments a listing
// admits keep for the merge, which then reads the others again (the plan's
// 3.3) [judgement: a refresh of a few segments reads each once, and a large
// arrival holds about one step's records at a time].
const keepBudget = 1 << 20

// classify classes the delivered segment b, read under rel with the change
// signal sig, whose bytes have the object id id (design 5.5; the plan's 3.2
// step 4), and returns its class with the key id it rests on:
//   - a segment of the seen set is merged already, or is merged now if the
//     tree does not hold its records, whatever its key is now (S4-2), under
//     any name, a misnamed file being used exactly as if it were correctly
//     named (F-019, F-021); one whose records the tree does not hold that no
//     key held opens now is segSeenWaiting, read again once the keys held
//     change; a copy of a segment admitted in this listing, or classified
//     before under its own name, answers as it did, and so does one of an
//     object id refused before, but for a class that rests on the keys held
//     when they changed since, so a segment is decrypted once however many
//     copies hold it (F-021, F-162); a refusal under its own name is not
//     taken, since a file there past the cap was refused before its bytes
//     were hashed, and a header is read again at little cost;
//   - its header refused: of another minor or for a newer reader, segNewer
//     (F-028, F-030; warn-only, M2-D51), otherwise segRefused (F-161);
//   - under a key id the device does not hold, segNoKey (F-187); under one
//     whose keys do not authenticate it, segNotAuthentic (M2-D52); refused
//     past its seal, segRefused (F-116); holding an unknown must-understand
//     item, segHeld (F-036);
//   - opened under a key that is not current, a retired one, segRetired
//     (S4-2);
//   - opened under a current key, segAdmitted: its facts file is written
//     (M2R-9), and it joins the segments to merge, with its seen row and
//     its records while they fit keepBudget; while a durable state file is
//     damaged or newer (S4-7), nothing new is merged and no facts file is
//     written.
//
// A failed write of a facts file is its only error.
func (l *lister) classify(id wire.ObjectID, rel string, sig fileSig, b []byte) (segClass, [16]byte, error) {
	if r := l.set.row(id); r != nil {
		key := l.set.keyID(r)
		if r.unmerged() && l.pending[id] == nil {
			if h, _, err := format.ParseSegment(b); err == nil && h.KeyID == key {
				seg, c := openSegment(l.ring, key, b)
				if c != segAdmitted {
					return segSeenWaiting, key, nil
				}
				p := &pendingSeg{id: id, rel: rel, key: key}
				l.keep(p, seg, len(b))
				l.pending[id] = p
			}
		}
		return segMerged, key, nil
	}
	if p := l.pending[id]; p != nil {
		return segAdmitted, p.key, nil
	}
	if n := l.ls.namedOf(id); n != nil && n.class != segRefused && n.class != segAdmitted && n.class != segMerged && !(n.class.keyBound() && n.keys != l.ls.keys) {
		return n.class, n.key, nil
	}
	if r := l.ls.refused[id]; r != nil && !(r.class.keyBound() && r.keys != l.ls.keys) {
		r.epoch = l.ls.epoch
		return r.class, [16]byte{}, nil
	}
	h, _, err := format.ParseSegment(b)
	if err != nil {
		return headerClass(err), [16]byte{}, nil
	}
	seg, c := openSegment(l.ring, h.KeyID, b)
	switch {
	case c != segAdmitted:
		return c, h.KeyID, nil
	case !l.current[h.KeyID]:
		return segRetired, h.KeyID, nil
	case l.ss.durableBad:
		return segAdmitted, h.KeyID, nil
	}
	if err := l.ss.saveFacts(id, factsOf(seg)); err != nil {
		return 0, h.KeyID, err
	}
	p := &pendingSeg{id: id, rel: rel, key: h.KeyID, fresh: true, entry: seenEntryOf(b, seg, rel, sig.mtime), named: slices.Clone(seg.Seen)}
	l.keep(p, seg, len(b))
	l.pending[id] = p
	return segAdmitted, h.KeyID, nil
}

// keep gives p the records of its segment seg, of size bytes, for the
// merge, while what the pending segments keep stays within keepBudget, a
// segment's records being taken at about twice its size until they are
// copied [judgement]; past it, the merge reads the segment again.
func (l *lister) keep(p *pendingSeg, seg *format.Segment, size int) {
	if l.kept+2*size > keepBudget {
		return
	}
	p.ents = entriesOf(p.id, seg)
	l.kept += entriesSize(p.ents)
}

// arrive records that the file rel is not delivered or not ready (design
// 5.4): its first-seen time is the one timers holds, or now, and it is read
// again once its size or time changes, or else after its wait, which is
// 1 minute after a read that found it changed or new, and twice the last
// one after a read at the same size and time, up to Limits.FullListing.
func (l *lister) arrive(rel string, sig fileSig, claimed wire.ObjectID, fits bool) {
	a := l.ls.arriving[rel]
	if a == nil {
		first := l.now.UnixNano()
		if t, ok := l.seen[rel]; ok && t <= first {
			first = t
		}
		a = &arrival{firstSeen: first}
		l.ls.arriving[rel] = a
	}
	w := retryFirst
	if a.wait > 0 && a.sig == sig {
		w = 2 * a.wait
	}
	w = min(w, l.fullEvery)
	a.sig, a.wait, a.next, a.epoch = sig, w, l.now.Add(w), l.ls.epoch
	l.ls.dropMisnamed(rel)
	l.ls.dropMisRefused(rel)
	if fits {
		l.ls.dropNamed(claimed)
	}
}

// refuse records that the file rel is refused, of class c: under its own
// name by its object id with its size and time, misnamed by its name only
// until the next full listing, and by the object id of its bytes, when
// known (id), past it (F-162). A refusal that rests on the keys held
// (segNotAuthentic) is read again once they change (M2-D52). Past the
// budget of S4-11 it is kept nowhere, and counted (overflow).
func (l *lister) refuse(rel string, sig fileSig, claimed wire.ObjectID, fits bool, id *wire.ObjectID, c segClass) {
	cur, keys := l.ls.epoch, l.ls.keys
	delete(l.ls.arriving, rel)
	if fits {
		if !l.ls.putNamed(claimed, &namedFile{sig: sig, class: c, keys: keys, epoch: cur}) {
			l.overflow(c, [16]byte{})
		}
		return
	}
	l.ls.dropMisnamed(rel)
	if !l.ls.putMisRefused(rel, &misRefusal{sig: sig, class: c, keys: keys, epoch: cur}) {
		l.overflow(c, [16]byte{})
		return
	}
	if id != nil {
		l.ls.refused[*id] = &idRefusal{epoch: cur, class: c, keys: keys}
	}
}

// forget drops what the listing keeps of the file rel, gone from log/.
func (ls *listSession) forget(rel string, claimed wire.ObjectID, fits bool) {
	delete(ls.arriving, rel)
	ls.dropMisnamed(rel)
	ls.dropMisRefused(rel)
	if fits {
		ls.dropNamed(claimed)
	}
}

// sweep drops the entries of the files of log/ in the shards listed, nil
// for every shard, that the listing did not list.
func (l *lister) sweep(kind store.Kind, listed map[string]bool) {
	if kind != store.KindSegment {
		return
	}
	cur := l.ls.epoch
	gone := func(rel string, epoch uint64) bool {
		return epoch != cur && (listed == nil || listed[shardOf(rel)])
	}
	maps.DeleteFunc(l.ls.arriving, func(rel string, a *arrival) bool { return gone(rel, a.epoch) })
	for rel, m := range l.ls.misnamed {
		if gone(rel, m.epoch) {
			l.ls.dropMisnamed(rel)
		}
	}
	for rel, r := range l.ls.misRefused {
		if gone(rel, r.epoch) {
			l.ls.dropMisRefused(rel)
		}
	}
	for b, named := range l.ls.named {
		if listed == nil || listed[shardNames[b]] {
			for id, n := range named {
				if n.epoch != cur {
					l.ls.dropNamed(id)
				}
			}
		}
	}
}

// shardOf returns the shard folder of rel, a name of log/ or packs/
// relative to the vault folder: its second part.
func shardOf(rel string) string {
	_, rest, _ := strings.Cut(rel, "/")
	shard, _, _ := strings.Cut(rest, "/")
	return shard
}

// segmentNamed returns the object id that rel, a name of log/ relative to
// the vault folder, names when rel fits a segment's pattern exactly (F-014,
// F-018): log/<xx>/<hash32>.ccj, the hash32 in lower-case hexadecimal and
// <xx> its first two characters. Any other name is misnamed (F-019).
func segmentNamed(rel string) (wire.ObjectID, bool) {
	hash, ok := strings.CutSuffix(rel[strings.LastIndexByte(rel, '/')+1:], ".ccj")
	if !ok {
		return wire.ObjectID{}, false
	}
	id, ok := wire.ParseHash32(hash)
	if !ok || format.SegmentPath(id) != rel {
		return wire.ObjectID{}, false
	}
	return id, true
}

// readSegment reads the segment file name of s whole, at most its cap and
// one byte (F-007, F-117).
func readSegment(ctx context.Context, s store.Store, name string) ([]byte, error) {
	rc, err := s.Get(ctx, store.KindSegment, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, format.SegmentMaxSize)
}
