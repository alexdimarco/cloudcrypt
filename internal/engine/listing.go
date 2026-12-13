// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/bits"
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
// plan's R8). The segments it admits are handled the same way: saved and
// merged in batches as the listing goes, a batch ending at the end of each
// shard folder or once what it holds reaches batchBudget, and then dropped,
// so what a refresh or Open holds of them does not grow with their number;
// a shard folder's time is kept only once the saves of its batch succeed,
// so a shard folder whose batch was not saved is listed at the next
// refresh (lister.flush; the main Claude session's decisions on findings
// pending-holds-whole-arrival and failed-save-delays-merge-until-full-
// listing of the review of slice 4's part B1, which the owner will
// confirm). A shard folder of log/ or packs/ that the store cannot list now
// is not ready, as a file that cannot be read now is (design 5.4, "Read
// errors"): what the listing knew of its files is kept, none counts as
// gone, it is listed again after design 5.4's back-off or once its time
// changes, and its first-seen time is kept in timers and counted in
// Status.Waiting.NotDelivered (lister.notReady; the main Claude session's
// decision on finding unlistable-shard-folder-stops-open, which the owner
// will confirm); once it can be listed, each of its files that the listing
// then finds not delivered or not ready keeps no later first-seen time than
// the folder's (lister.arrive; finding
// not-ready-folder-clock-restarts-at-its-files of the third fix round of the
// review of slice 4's part B1). A listing stops between two files once the
// refresh's context or the session has ended (Close), as the merge does
// between two steps (finding close-waits-for-listing).
//
// A file of log/ that is new, or whose size or time changed, is read whole
// and identified (format.IdentifySegment), but for one listed at a size past
// the segment cap, refused unread (F-007): under a name that fits F-014 its
// bytes must hash to that name, or it is not delivered (F-018); under any
// other name it is read by content (F-019). A delivered file is then
// classified (classify; design 5.5): refused by its header or its body,
// of another build, waiting for its key, not authentic, held for a newer
// format, under a retired key, or admitted, when the refresh merges it
// (merge). The listing keeps what a later listing needs to tell a file it
// read before from one that changed: the seen set's row of each segment
// merged, with the name it records, its correct name or another, and its
// size and time, so that the file there is found unread and keeps no other
// row (rowFile), which a listing that reads the file again at a new size or
// time, finds the segment's correctly named file delivered, or finds the
// segment only under another name, records in the row's seen/xx file too
// (rowUpdate; takeCorrectName; recordCopies, within the budget of the table
// of copies a listing holds); by object id, the size, time and class of
// each other file read under its own name; by name, the identifications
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
// the listing keeps of files that cannot merge, and of misnamed files, with
// the object ids of the refusals, is kept within the budget of the plan's
// S4-11 (caps.go): a file past it keeps no row, is counted in
// Status.Overflow, and is read again at each full listing, once the keys
// held change when its class rests on them, and between full listings only
// once the files that no row keeps in its shard folder have changed, which
// their count and fingerprint tell (survey). No name longer than state keeps
// (state.MaxName) goes into timers or a seen/xx file: a misnamed file of such
// a name is counted past the budget, and a seen row first read from it
// records the segment's correct name (finding
// long-misnamed-path-over-state-name-cap of the review of slice 4's part
// B1). Of the shard folders whose names are not shard names, the session
// keeps what it learns only within a budget of folders, but of those of
// log/ in which a seen row records a name, whatever the budget, and lists
// those past it only at full listings; the store hands the folders' times
// over one at a time, so a listing holds the times of the folders it keeps
// only (list). packs/ is listed by name and size only (design 5.4.1), for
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
	// folder when it was last listed (store.ShardTimer), in nanoseconds
	// since the Unix epoch, kept once the listing of the folder ended and
	// the saves of the batch that holds its admitted files succeeded; a
	// folder whose listing is under way, or failed, has none, so the next
	// listing lists it. Of the folders whose names are not shard names
	// (F-013, F-014), only those within the budget of folders are kept
	// (tableCaps.folderBytes), and those of log/ in which a row of the seen
	// set records a name, whatever the budget (seenSet.folders); farFolders
	// counts, for each kind, the others that the last listing found, listed
	// only at full listings (the main Claude session's decisions on finding
	// shard-folder-flood-unbounded of the review of slice 4's part B1 and on
	// finding far-unlistable-folder-hides-seen-rows of its second fix round,
	// which the owner will confirm).
	shardTimes map[store.Kind]map[string]int64
	farFolders map[store.Kind]int
	// lastFull is when every shard of both kinds was last listed: at Open,
	// then each Limits.FullListing. fullNext is set once a listing left out
	// a folder that an entry stood in the place of (Refresh's step 0), until
	// a full listing that leaves out none.
	lastFull time.Time
	fullNext bool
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
	// refused holds the object ids of the misnamed files refused: a file
	// whose bytes hash to one is not decoded again, unless its refusal rests
	// on the keys held and they changed since (F-162). An id is kept for as
	// long as a row of misRefused names it, so within the budget of S4-11
	// (listSession.refer; findings refused-ids-past-s4-11-budget and
	// refused-ids-outside-budget of the review of slice 4's part B1).
	refused map[wire.ObjectID]*idRefusal
	// keys is the keys epoch: it counts the changes of the keys the
	// session holds and of which of them are current, as keyDigest
	// fingerprints them, so a file whose class rests on them is read again
	// once they change (the plan's 2.3, segClass; M2-D52).
	keys      uint64
	keyDigest [sha256.Size]byte
	// bytes is what the rows of named, misnamed and misRefused cost, as
	// namedRowCost and nameRowCost count them, kept within capBytes
	// (S4-11), and rowsIn how many of them each shard folder of log/ holds;
	// over holds, by shard folder of log/ that the session keeps, what the
	// last listing of each counted past it, and overFar what the last full
	// listing counted past it in the shard folders past the budget of
	// folders, which keep nothing each.
	bytes, capBytes int
	rowsIn          map[string]int
	over            map[string]*shardOver
	overFar         shardOver
	// overCopies counts the rows of the seen set that the last full listing
	// found a copy of, which they would have taken the name of, but whose
	// copy the budget of the table of copies left out (lister.copies).
	overCopies int
	// recheck holds the shard folders of log/ that hold the file of a seen
	// row a merge could not read or open, listed at the next refresh so its
	// file is classed again (Vault.merge).
	recheck map[string]bool
	// unlisted holds, by name relative to the vault folder ending in "/",
	// each shard folder of log/ or packs/ that the store could not list when
	// last tried, not ready (design 5.4, "Read errors"): its time as the
	// store last gave it, its first-seen time and its next try (notReady).
	unlisted map[string]*arrival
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

// arrival is a file of log/ not delivered or not ready, or a shard folder
// of log/ or packs/ that cannot be listed now, whose change signal is then
// its time alone (listSession.unlisted).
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
// at, and the object id of its bytes when known (byID), which the table of
// refused ids keeps while this row names it (listSession.refer).
type misRefusal struct {
	sig   fileSig
	class segClass
	keys  uint64
	epoch uint64
	id    wire.ObjectID
	byID  bool
}

// idRefusal is what a listing keeps of a refused object id (F-162): the
// class of the refusal and the keys epoch it was refused at, and how many
// rows of misRefused name it.
type idRefusal struct {
	class segClass
	keys  uint64
	rows  int
}

// newListSession returns the listing state of a session whose timers, as
// loaded, hold t, with capBytes the budget of its rows of files that cannot
// merge (S4-11): the identifications of misnamed files survive a restart,
// within the budget, so an unchanged copy is not read again (design 5.4).
func newListSession(t *state.Timers, capBytes int) *listSession {
	ls := &listSession{
		shardTimes: map[store.Kind]map[string]int64{},
		farFolders: map[store.Kind]int{},
		arriving:   map[string]*arrival{},
		misnamed:   map[string]*misnamedFile{},
		misRefused: map[string]*misRefusal{},
		refused:    map[wire.ObjectID]*idRefusal{},
		capBytes:   capBytes,
		rowsIn:     map[string]int{},
		over:       map[string]*shardOver{},
		recheck:    map[string]bool{},
		unlisted:   map[string]*arrival{},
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
	// but not delivered or not ready (F-018, F-188), and of the shard
	// folders of log/ and packs/ that cannot be listed now, one for each
	// folder, which Status counts beside them (Waiting.NotDelivered).
	notDelivered []time.Time
	// newerFiles counts the files of log/ refused by F-028 or F-030, a
	// warn-only line (design 5.5 step 1, M2-D51), and held the segments
	// held for an unknown must-understand item (F-036) under a key current
	// now, which are admitted and so stop writes (StopNewerFormat).
	newerFiles, held int
	// overSegments counts the files of log/ past the budget of S4-11, kept
	// in no row: segments that cannot merge, misnamed copies of others, and
	// files whose names are too long for timers (Status.Overflow.Segments).
	// overFolders counts the shard folders of log/ and packs/ past the
	// budget of folders (Status.Overflow.ShardFolders). overCopies counts
	// the rows whose copy the last full listing left out of its table of
	// copies (Status.Overflow.Copies).
	overSegments, overFolders, overCopies int
}

// listFolder lists log/ and packs/ and identifies the files of log/ that
// are new, changed, or due to be read again (the slice 4 plan's 3.2 steps 2
// and 3): every shard at Open (atOpen) and at each full listing, otherwise
// the shards whose time changed and those that hold a file whose next try
// has come or whose class rests on keys that changed. A shard folder that
// the store cannot list now is not ready (notReady), and is tried again as
// design 5.4's back-off has it. Any other store error stops it (design
// 6.3): a failure to list keys/, log/ or packs/ themselves, or of
// store.ShardTimer.ShardTimes, or of the one listing of every shard at once
// that a store without ShardTimer gets. What it read is kept, and the next
// listing saves it. It stops, with the error, between two files once ctx
// or the session has ended (Vault.ended), as the merge does between two
// steps.
//
// A listing is full at Open, once Limits.FullListing has passed since the
// last full one, and when the clock has gone back behind it, so a clock
// that went back does not put off the next full listing (design 6.4). A
// shard folder that is not ready is not listed in full by it: what the
// listing knew of its files stays, none counting as gone.
//
// The folders of the kinds aside, which an entry stands in the place of
// (Refresh's step 0, layoutStoodIn; the slice 4 plan's 3.2 step 0), are not
// listed: what the session knows of their files stays, none counting as
// gone. With keys/ aside, a segment not yet in the seen set is held back,
// not merged (classify), since F-212 puts keys/ before any segment. The
// first listing that has no kind aside after one that had is full, so it
// reads what a folder stood in for held and the segments held back at once
// [judgement: a listing during which a folder was stood in for is not a
// full listing, the plan's 3.2 step 0 says].
//
// Each delivered file of log/ it reads is classified (classify; design 5.5;
// the plan's 3.2 step 4). The segments admitted under a current key, each
// with its facts file written (M2R-9), and the rows of the seen set whose
// records the tree does not hold whose segment it found, under any name,
// delivered and opened, are handled in batches as it goes (flush): each
// batch is saved, the rows of its fresh segments in the seen set, with the
// updates of rows the listing found with them (rowUpdate), then seen/tags,
// then timers, then merged in published steps, and dropped, a batch ending
// at the end of each shard folder or once it holds batchBudget. A failed
// save stops it as a store error does. It returns the updates of the rows
// at whose name no file is listed that take the name, size and time of a
// delivered copy (copies), which the refresh saves once it ends, and
// whether it published a view.
func (v *Vault) listFolder(ctx context.Context, now time.Time, atOpen bool, aside map[store.Kind]bool) (map[wire.ObjectID]rowUpdate, bool, error) {
	ls := v.list
	full := atOpen || ls.fullNext && len(aside) == 0 || now.Before(ls.lastFull) || !now.Before(ls.lastFull.Add(v.o.Limits.FullListing))
	ls.epoch++
	current := v.currentKeys()
	ls.noteKeys(v.ring, current)
	l := &lister{
		ctx: ctx, v: v, s: v.s, ls: ls, now: now, full: full, atOpen: atOpen, fullEvery: v.o.Limits.FullListing,
		seen: v.ss.firstSeenOf("log/", "packs/"), ring: v.ring, current: current, set: v.seen, ss: v.ss,
		keysAside: aside[store.KindKey],
		budget:    v.o.batchBound(), pending: map[wire.ObjectID]*pendingSeg{}, ups: map[wire.ObjectID]rowUpdate{},
		copies: map[wire.ObjectID]rowCopy{}, copyBound: v.o.copyBound(), foundOther: map[wire.ObjectID]bool{},
		goneFirst: 2*ls.bytes > ls.capBytes, folderBytes: v.o.tableCaps().folderBytes,
	}
	l.due = ls.dueShards(now)
	for _, kind := range listedKinds {
		if aside[kind] {
			continue
		}
		if err := l.list(kind); err != nil {
			return nil, l.published, err
		}
	}
	if full {
		ls.lastFull = now
	}
	ls.fullNext = len(aside) > 0 || ls.fullNext && !full
	return l.recordCopies(), l.published, nil
}

// saveTimers saves timers, when what the listing holds of log/ and packs/
// changed and timers is not of a newer schema (design 6.1; S4-7 leaves
// timers written). A listing saves them with each batch, before the batch's
// first published step (design 5.3 step 9), so a failed save of timers
// stops the refresh before it publishes a view showing the batch; and once
// it ends (saveListing). The next listing saves what a failed save left.
func (v *Vault) saveTimers() error {
	t, changed := v.list.timers(v.ss.timers)
	if changed && !v.ss.timersNewer {
		if err := v.ss.dir.SaveTimers(t); err != nil {
			return failed(fmt.Errorf("engine: saving timers: %w", err), false)
		}
	}
	v.ss.timers = t
	return nil
}

// saveListing saves timers once a listing ends (saveTimers), and then
// publishes what Status reports of the listing, so that the facts Status
// reports change only once state holds what they rest on (design 6.3).
func (v *Vault) saveListing() error {
	if err := v.saveTimers(); err != nil {
		return err
	}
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
// back (design 6.4); so are those of the shard folders that are not ready,
// whose next tries listNow reads.
func (ls *listSession) dueShards(now time.Time) map[string]bool {
	due := map[string]bool{}
	back := func(a *arrival) {
		if a.firstSeen > now.UnixNano() {
			a.firstSeen = now.UnixNano()
		}
		if a.next.Sub(now) > a.wait {
			a.next = now
		}
	}
	for _, a := range ls.unlisted {
		back(a)
	}
	for rel, a := range ls.arriving {
		back(a)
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

// timers returns t with what the listing keeps of log/ and packs/: a
// first-seen time for each file of log/ that this session's listings found
// not delivered or not ready (ls.arriving), and for each shard folder of
// either that cannot be listed now, named relative to the vault folder with
// a final "/", so no file's name is the same [judgement: timers.NotDelivered
// names files, and F-188's clock is the same for a folder]; and the
// identification of each misnamed file of log/; each in name order after
// the entries of other folders, which are kept as t holds them. An entry
// that t holds for a file of log/ that no listing of this session has
// reached yet is dropped: a listing that began while timers held it gives
// it back when it reaches the file (lister.seen), but one that begins
// later gives the file a first-seen time of its own, or its folder's
// (lister.arrive), as after a restart while the file's shard folder cannot
// be listed (finding clock-restarts-at-restart-while-folder-unlisted, which
// question Q31 of the slice 4 plan's section 8 puts to the owner). It
// returns t itself, and false, when the entries of log/ and packs/ are
// those t holds.
func (ls *listSession) timers(t *state.Timers) (*state.Timers, bool) {
	inLog := func(name string) bool { return strings.HasPrefix(name, "log/") }
	listed := func(name string) bool { return inLog(name) || strings.HasPrefix(name, "packs/") }
	firsts := map[string]int64{}
	for rel, a := range ls.arriving {
		firsts[rel] = a.firstSeen
	}
	for rel, a := range ls.unlisted {
		firsts[rel] = a.firstSeen
	}
	var nd []state.NotDeliveredFile
	for _, rel := range slices.Sorted(maps.Keys(firsts)) {
		nd = append(nd, state.NotDeliveredFile{Name: rel, FirstSeen: firsts[rel]})
	}
	var mis []state.MisnamedFile
	for _, rel := range slices.Sorted(maps.Keys(ls.misnamed)) {
		m := ls.misnamed[rel]
		mis = append(mis, state.MisnamedFile{Name: rel, Size: uint64(m.sig.size), ModTime: m.sig.mtime, ObjectID: m.id})
	}
	if slices.Equal(nd, slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return !listed(f.Name) })) &&
		slices.Equal(mis, slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return !inLog(m.Name) })) {
		return t, false
	}
	out := *t
	out.NotDelivered = append(slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return listed(f.Name) }), nd...)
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
	for _, a := range ls.unlisted {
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
	f.overSegments += ls.overFar.files
	f.newerFiles += ls.overFar.newer
	f.held += ls.overFar.held
	for _, n := range ls.farFolders {
		f.overFolders += n
	}
	f.overCopies = ls.overCopies
	return f
}

// firstSeenOf returns the first-seen times that timers holds for the files,
// and the shard folders, whose names begin with one of prefixes, by name
// relative to the vault folder.
func (ss *sessionState) firstSeenOf(prefixes ...string) map[string]int64 {
	m := map[string]int64{}
	for _, nd := range ss.timers.NotDelivered {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(nd.Name, p) }) {
			m[nd.Name] = nd.FirstSeen
		}
	}
	return m
}

// lister is one listing of log/ and packs/.
type lister struct {
	ctx       context.Context
	v         *Vault
	s         store.Store
	ls        *listSession
	now       time.Time
	full      bool
	atOpen    bool
	fullEvery time.Duration
	// due holds the shards of log/ that hold a file whose next try has
	// come, and seen the first-seen times timers holds for files of log/
	// and shard folders of log/ and packs/.
	due  map[string]bool
	seen map[string]int64
	// ring and current are the keys the session holds and the current
	// ones, set the seen set, and ss this device's state of the vault, for
	// classification (design 5.5).
	ring    *keyRing
	current map[[16]byte]bool
	set     *seenSet
	ss      *sessionState
	// keysAside is set while an entry stands in the place of keys/
	// (Refresh's step 0), when no segment not yet in the seen set is
	// admitted into a batch (classify).
	keysAside bool
	// The batch (flush): pending holds the segments to merge since the last
	// batch, ups the updates of rows found with them (rowUpdate), tags what
	// the fresh ones give seen/tags, and held about what the batch holds in
	// memory, which ends it once it reaches budget. published is set once a
	// batch, or a save that started S4-7, published a view.
	pending   map[wire.ObjectID]*pendingSeg
	ups       map[wire.ObjectID]rowUpdate
	tags      tagFold
	held      int
	budget    int
	published bool
	// over counts the files past the budget of S4-11 of the shard folder of
	// log/ being listed (overflow): ls.over's record of the folder, "" for
	// every shard at once, or ls.overFar for a folder past the budget of
	// folders. stick is set while the files that no row keeps in that
	// folder are the ones its last listing counted past the budget, so they
	// are not read again (survey). goneFirst is set when the budget was more
	// than half used as the listing began, so that a shard folder holding
	// rows of it is surveyed first, and the rows of the files gone from it
	// dropped before its new files are read (dropGone). folderBytes is the
	// budget of folders (tableCaps.folderBytes).
	over        *shardOver
	stick       bool
	goneFirst   bool
	folderBytes int

	// What the listing finds of the seen set's files, for the updates of
	// its rows that copies give (recordCopies). copies holds, for a row
	// whose recorded file the listing has not found, the delivered copy
	// found under another name that F-021's order puts first (noteCopy),
	// within the budget copyBound, of which its entries take copyBytes
	// (copyCost); a row's entry goes once the listing finds its recorded
	// file (markFound). copyOver marks each row whose copy the budget left
	// out, and copyPeak and copyPeakBytes are the most the table held at
	// once (Options.countCopies). found marks each row whose correct name
	// the listing listed, the one it records or not, and foundOther each row
	// whose recorded other name it listed (F-019); a row that a batch adds
	// is marked as its file is (flush). segFolders holds what the listing
	// decided of the shard folders of log/ (folderListing): which it keeps,
	// which it listed whole, and whether a folder of a row's recorded name
	// is there now, every such folder being kept (seenSet.folders);
	// allListed is set when it listed every one, as a full listing with no
	// shard folder that cannot be listed, and a store without
	// store.ShardTimer, do.
	copies                  map[wire.ObjectID]rowCopy
	copyBytes, copyBound    int
	copyPeak, copyPeakBytes int
	copyOver                rowBits
	found                   rowBits
	foundOther              map[wire.ObjectID]bool
	segFolders              *folderListing
	allListed               bool
}

// rowBits holds one bit for each row of the seen set, by the first byte of
// its object id and its place among the rows of that shard, which holds
// until the set is changed but by adding rows (seenSet.index): about one
// bit a row of the shards it marks rows of, so bounded by the seen set.
type rowBits [256][]uint64

// mark sets the bit of the row at place i of the shard b, which holds rows
// rows.
func (bs *rowBits) mark(b byte, i, rows int) {
	words := bs[b]
	if need := (rows + 63) / 64; len(words) < need {
		words = append(words, make([]uint64, need-len(words))...)
		bs[b] = words
	}
	words[i/64] |= 1 << (i % 64)
}

// unmark clears the bit of the row at place i of the shard b.
func (bs *rowBits) unmark(b byte, i int) {
	if words := bs[b]; i >= 0 && i/64 < len(words) {
		words[i/64] &^= 1 << (i % 64)
	}
}

// has reports whether the bit of the row at place i of the shard b is set.
func (bs *rowBits) has(b byte, i int) bool {
	words := bs[b]
	return i >= 0 && i/64 < len(words) && words[i/64]&(1<<(i%64)) != 0
}

// each calls fn with the shard and place of each row whose bit is set.
func (bs *rowBits) each(fn func(b byte, i int)) {
	for b := range bs {
		for w, word := range bs[b] {
			for ; word != 0; word &= word - 1 {
				fn(byte(b), w*64+bits.TrailingZeros64(word))
			}
		}
	}
}

// folderCounts is what a listing of the shard folders of one kind held of
// their times (Options.countFolders): the most folder times it held at once,
// and how many folders it kept and how many were past the budget of
// folders, with their fingerprint.
type folderCounts struct {
	kind            store.Kind
	peak, kept, far int
	// print is the fingerprint of the folders past the budget (sigPrint of
	// each one's name and time).
	print uint64
}

// copyCounts is what a listing held in its table of copies
// (Options.countCopies): the most entries and the most bytes it held at
// once, the entries left as the listing ended, before recordCopies, and the
// rows whose copy its budget left out that the listing would otherwise have
// given the copy's name.
type copyCounts struct {
	peak, peakBytes, left, over int
}

// batchCounts is what a batch of a listing held as it was saved
// (Options.countBatch): the segments to merge, fresh and rows of the seen
// set, the tags of their seen lists folded, and the bytes it counted toward
// its bound.
type batchCounts struct {
	segments, tags, bytes int
}

// batchBudget bounds what a listing holds of the segments it admits
// between their classification and their merge: their rows to save, the
// records kept for the merge, the tags their seen lists give seen/tags, and
// the updates of rows found with them. Once it is reached, and at the end
// of each shard folder, the batch is saved, merged and dropped (flush), so
// what a refresh or Open holds of them does not grow with their number
// (layout condition LR-18; the plan's 3.2 step 2: each shard "processed and
// dropped before the next") [judgement: the 1 MiB that sub-step 7 kept of
// records for the merge; the main Claude session's decision on finding
// pending-holds-whole-arrival, which the owner will confirm]. A batch may
// pass it by what one segment brings, which keeps its records only while
// they fit (keep).
const batchBudget = 1 << 20

// pendingCost is about what a segment to merge costs in a batch besides its
// records and its tags: its pendingSeg, its place in the batch's map and its
// name [judgement: pendingSeg is 224 bytes, measured with unsafe.Sizeof on
// darwin/arm64, Go 1.26.0, in a scratch test not kept]; upCost is what an
// update of a row costs.
func pendingCost(rel string) int { return 320 + len(rel) }

func upCost(rel string) int { return 96 + len(rel) }

// rowCopy is a delivered file of a seen row's segment under a name other
// than the row's: its name relative to the vault folder and its change
// signal, and how the listing counted it past the budget of S4-11, if it
// did, which no longer counts it once the row takes its name.
type rowCopy struct {
	rel  string
	sig  fileSig
	over overCount
}

// list lists the shard folders of kind that this listing lists, one at a
// time (layout condition LR-18). The store hands their names and times over
// one folder at a time, taken now (store.ShardTimer.ShardTimesEach), so
// every folder F-017 makes a shard folder is considered, and the listing
// holds the times of the folders it keeps only, with a count and a
// fingerprint of the others (folderListing.note; the main Claude session's
// decision on the open item listing-bounds/open-18 of the first fix round of
// the review of slice 4's part B1, which the owner will confirm). A store
// without store.ShardTimer cannot name its shards, so it gets one listing of
// every shard at once, as design 5.4 gives it a full listing each refresh, a
// listing held whole unless the store lists in batches (listWhole).
//
// The session keeps the time of each shard folder whose name is a shard
// name (F-013, F-014); of each shard folder of log/ in which a row of the
// seen set records a name (seenSet.folders), whatever the budget of folders,
// as the key files this device records are kept whatever the cap of keys/,
// so that one that cannot be listed is not ready as any folder kept is (the
// main Claude session's decision on finding
// far-unlistable-folder-hides-seen-rows of the second fix round of that
// review, which the owner will confirm); and of the others within the budget
// of folders, tableCaps.folderBytes as folderCost counts them: first those
// it kept before, which keep their place, then new ones, each in name order,
// until the first that does not fit, which and every folder after it are
// past the budget [judgement: the choice that the listing makes while it
// holds the budget's worth of folders, where it took before every folder
// that fits, in name order, which needs every name at once; the two differ
// only where names of other lengths follow the first that does not fit]. A
// folder kept before keeps its place until it goes, until a listing of it
// stops with an error, which leaves it no time, after which the next listing
// takes it again in name order as it does a new folder, or until the folders
// kept before it in name order leave it no room, as when folders that seen
// rows kept whatever the budget no longer hold a name a row records
// [judgement]. The folders past the budget keep nothing, are counted
// (Status.Overflow.ShardFolders), and are listed only at full listings, as
// the store hands them over again, after the folders kept, where their files
// are read as any shard folder's are (F-017, F-019); what such a listing
// counts past the budget of S4-11 in them is counted together
// (listSession.overFar), so a folder past the budget that a later listing
// takes within it, once room frees, counts its files past that budget twice
// until the next full listing [judgement] (the main Claude session's
// decision on finding shard-folder-flood-unbounded of the review of slice
// 4's part B1, which the owner will confirm).
//
// Of log/, a shard folder whose last listing counted files past the budget
// of S4-11 is listed twice between full listings: first to survey its files
// (survey), and the files that no row keeps are not read again while they
// are the ones counted then, as their count and fingerprint tell; and when
// the budget was more than half used as the listing began, a shard folder
// that holds rows of it is surveyed too, and the rows of the files gone from
// it are dropped before any shard folder's files are read (dropGone), so
// files that replace them are not counted past the budget (findings
// pastcap-log-files-reread-per-shard-listing,
// past-cap-files-reread-every-shard-listing and refused-ids-outside-budget
// of the review of slice 4's part B1) [judgement: under half used, the
// budget holds room for every row again, so a shard's files replaced one
// for one fit with its old rows still kept, and a listing is not doubled].
//
// Each shard folder's batch is saved at its end, and only then is the time
// the store gave the folder kept, so a folder whose listing or saves did
// not end is listed at the next listing (the plan's 3.5: "Every step can be
// repeated, so the next refresh repairs a crash between two writes"); the
// batch is then merged (endShard). A shard folder that the store cannot
// list now is not ready (notReady): it keeps no time, and is listed again
// once its time changes or its next try comes (listNow); one past the
// budget of folders keeps nothing, and is tried again at the next full
// listing. The entries of the files that the shards listed no longer hold
// are then dropped, and so are those of shard folders that have gone, but
// not those of a folder that could not be listed: nothing in it counts as
// gone. The listing stops once its context or the session has ended, also
// before it asks the store for the shard times (finding
// close-waits-for-keys-step of the second fix round of that review).
func (l *lister) list(kind store.Kind) error {
	st, ok := l.s.(store.ShardTimer)
	if !ok {
		return l.listWhole(kind)
	}
	ls := l.ls
	last := ls.shardTimes[kind]
	if last == nil {
		last = map[string]int64{}
		ls.shardTimes[kind] = last
	}
	if err := l.v.ended(l.ctx); err != nil {
		return err
	}
	fl := l.newFolderListing(kind, last)
	if err := st.ShardTimesEach(l.ctx, kind, fl.note); err != nil {
		if e := l.v.ended(l.ctx); e != nil {
			return e
		}
		return fmt.Errorf("engine: listing %v/: %w", kind, err)
	}
	fl.settle()
	// What the session kept of the shard folders that have gone, as while
	// the device was off, goes.
	maps.DeleteFunc(last, func(shard string, _ int64) bool { return !fl.there(shard) })
	maps.DeleteFunc(ls.unlisted, func(name string, _ *arrival) bool {
		return strings.HasPrefix(name, kindFolder(kind)) && !fl.there(shardOf(name))
	})
	if kind == store.KindSegment {
		maps.DeleteFunc(ls.over, func(shard string, _ *shardOver) bool { return !fl.there(shard) })
		maps.DeleteFunc(ls.recheck, func(shard string, _ bool) bool { return !fl.there(shard) })
		if l.full {
			ls.overFar = shardOver{}
		}
	}
	shards := slices.Sorted(maps.Keys(fl.times))
	// The shard folders of log/ to survey are surveyed before any is
	// listed: those kept, and, at a full listing, those past the budget of
	// folders that hold rows of the budget of S4-11.
	if kind == store.KindSegment {
		for _, shard := range shards {
			if !l.listNow(kind, shard, fl.times[shard], last, false) {
				continue
			}
			if err := l.surveyShard(fl, shard, false); err != nil {
				return err
			}
		}
		if l.full {
			for _, shard := range slices.Sorted(maps.Keys(ls.rowsIn)) {
				if fl.kept(shard) || !fl.there(shard) {
					continue
				}
				if err := l.surveyShard(fl, shard, true); err != nil {
					return err
				}
			}
		}
	}
	if len(fl.surveys) > 0 {
		l.dropGone(func(shard string) bool { return fl.surveys[shard] != nil })
	}
	for _, shard := range shards {
		if !l.listNow(kind, shard, fl.times[shard], last, false) {
			continue
		}
		if err := l.listOne(fl, shard, false); err != nil {
			return err
		}
	}
	// A full listing lists the folders past the budget too, as the store
	// hands them over again.
	if l.full && fl.far > 0 {
		if err := l.v.ended(l.ctx); err != nil {
			return err
		}
		err := st.ShardTimesEach(l.ctx, kind, func(shard string, _ time.Time) error {
			if fl.kept(shard) {
				return nil
			}
			if err := l.listOne(fl, shard, true); err != nil {
				return &listFailure{err}
			}
			return nil
		})
		var lf *listFailure
		switch {
		case errors.As(err, &lf):
			return lf.err
		case err != nil:
			if e := l.v.ended(l.ctx); e != nil {
				return e
			}
			return fmt.Errorf("engine: listing %v/: %w", kind, err)
		}
	}
	ls.farFolders[kind] = fl.far
	if l.v.o.countFolders != nil {
		l.v.o.countFolders(folderCounts{kind: kind, peak: fl.peak, kept: len(fl.times), far: fl.far, print: fl.farPrint})
	}
	if kind == store.KindSegment {
		all := l.full && !fl.farFailedAny
		for _, shard := range shards {
			all = all && fl.listed[shard]
		}
		l.segFolders, l.allListed = fl, all
	}
	// A shard folder listed, or gone, has lost the files the listing did
	// not list, also one that went while the device was off; one not listed,
	// as one that could not be listed, keeps them.
	l.sweep(kind, func(shard string) bool { return fl.listedWhole(shard) || !fl.there(shard) })
	return nil
}

// listOne lists the shard folder shard that the folder listing fl lists,
// past the budget of folders when far, and ends it (endShard): a folder
// kept keeps the time the store gave it once its batch is saved; one the
// store cannot list now is not ready (notReady), or, past the budget, is
// marked so in fl.
func (l *lister) listOne(fl *folderListing, shard string, far bool) error {
	if err := l.v.ended(l.ctx); err != nil {
		return err
	}
	// The folder's time is kept again only once its batch is saved.
	delete(fl.last, shard)
	failed := fl.failed[shard]
	if failed == nil {
		var err error
		failed, err = l.listShard(fl.kind, shard, far, fl.stick(shard))
		if err != nil {
			return err
		}
	}
	switch {
	case failed != nil && far:
		fl.farFailedAny = true
		if fl.refs[shard] {
			fl.farFailed[shard] = true
		}
	case failed != nil:
		l.notReady(fl.kind, shard, fl.times[shard])
	}
	return l.endShard(func() {
		if failed == nil && !far {
			fl.last[shard] = fl.times[shard].UnixNano()
			// A folder that was not ready leaves the unlisted folders only
			// now, its files not delivered or not ready having taken its
			// first-seen time as the listing went (arrive).
			delete(l.ls.unlisted, folderName(fl.kind, shard))
			fl.listed[shard] = true
		}
	})
}

// listWhole lists every shard folder of kind at once, for a store without
// store.ShardTimer (list): of log/, surveyed first when its last listing
// counted files past the budget of S4-11, or the budget is more than half
// used and holds rows, as a shard folder is.
func (l *lister) listWhole(kind store.Kind) error {
	var stick *shardOver
	if kind == store.KindSegment {
		fl := &folderListing{l: l, kind: kind, surveys: map[string]*survey{}, failed: map[string]error{}}
		if err := l.surveyShard(fl, "", false); err != nil {
			return err
		}
		if failed := fl.failed[""]; failed != nil {
			return fmt.Errorf("engine: listing %v/: %w", kind, failed)
		}
		if fl.surveys[""] != nil {
			l.dropGone(func(string) bool { return true })
		}
		stick = fl.stick("")
	}
	failed, err := l.listShard(kind, "", false, stick)
	switch {
	case err != nil:
		return err
	case failed != nil:
		return fmt.Errorf("engine: listing %v/: %w", kind, failed)
	}
	if err := l.endShard(nil); err != nil {
		return err
	}
	if kind == store.KindSegment {
		l.allListed = true
	}
	l.sweep(kind, func(string) bool { return true })
	return nil
}

// folderListing is what one listing decides of the shard folders of one
// kind (list). It holds the time of each folder it keeps (times), as the
// store gave it now, and of the new folders that the budget's choice weighs
// (offered), within the budget's worth of folders, and only a count and a
// fingerprint (sigPrint) of the folders past the budget of folders (far,
// farPrint), the most folder times it held at once (peak) being counted for
// tests (Options.countFolders); of the folders past it, it keeps only
// whether those the session keeps anything of (refs: a time, a first-seen
// time, a row of the budget of S4-11 or a count past it, a file not
// delivered, a merge's recheck) are there now (present), and whether one
// that it could not list is (farFailed), or any (farFailedAny). last are the
// times the session keeps; and, of log/, it holds the surveys of the shard
// folders surveyed, the store's failures to list a folder that a survey met,
// and the folders kept that it listed whole (listed).
type folderListing struct {
	l      *lister
	kind   store.Kind
	last   map[string]int64
	budget int
	times  map[string]time.Time
	// offered holds the new folders that the budget's choice weighs, with
	// the bytes they count (offerBytes); room is the budget less the
	// folders kept before that the store has handed over so far, and cut,
	// once cutting, the first name in order that the choice left out, at
	// or after which no new folder is taken.
	offered           folderHeap
	offerBytes, room  int
	cut               string
	cutting           bool
	far               int
	farPrint          uint64
	peak              int
	refs, present     map[string]bool
	surveys           map[string]*survey
	failed            map[string]error
	listed, farFailed map[string]bool
	farFailedAny      bool
}

// newFolderListing returns the folder listing of kind, the times the
// session keeps being last, with the names of the shard folders of kind the
// session keeps anything of (refs).
func (l *lister) newFolderListing(kind store.Kind, last map[string]int64) *folderListing {
	fl := &folderListing{
		l: l, kind: kind, last: last, budget: l.folderBytes, room: l.folderBytes, times: map[string]time.Time{},
		refs: map[string]bool{}, present: map[string]bool{},
		surveys: map[string]*survey{}, failed: map[string]error{}, listed: map[string]bool{}, farFailed: map[string]bool{},
	}
	ls := l.ls
	for shard := range last {
		fl.refs[shard] = true
	}
	for name := range ls.unlisted {
		if strings.HasPrefix(name, kindFolder(kind)) {
			fl.refs[shardOf(name)] = true
		}
	}
	if kind == store.KindSegment {
		for shard := range ls.recheck {
			fl.refs[shard] = true
		}
		for shard := range ls.over {
			fl.refs[shard] = true
		}
		for shard := range ls.rowsIn {
			fl.refs[shard] = true
		}
		for rel := range ls.arriving {
			fl.refs[shardOf(rel)] = true
		}
	}
	return fl
}

// recorded reports whether a row of the seen set records a name in the
// shard folder shard, which is then kept whatever the budget of folders
// (seenSet.folders).
func (fl *folderListing) recorded(shard string) bool {
	return fl.kind == store.KindSegment && fl.l.set.folders[shard] > 0
}

// note takes the shard folder shard, whose time the store gives as t now:
// a folder of a shard name, or in which a row of the seen set records a
// name, is kept; one kept before is kept for now (settle decides), and
// leaves the new folders the less room; a new one is offered to the
// budget's choice (offer), but for one whose name, as timers would keep it
// while it is not ready, is longer than state's cap on a name
// (state.MaxName), which is past the budget whatever its room.
func (fl *folderListing) note(shard string, t time.Time) error {
	_, before := fl.last[shard]
	if !before {
		_, before = fl.l.ls.unlisted[folderName(fl.kind, shard)]
	}
	switch {
	case isShardName(shard) || fl.recorded(shard):
		fl.times[shard] = t
	case before:
		fl.times[shard] = t
		fl.room -= folderCost(shard)
		fl.trim(fl.room)
	case len(folderName(fl.kind, shard)) > state.MaxName:
		fl.past(shard, t)
	default:
		fl.offer(shard, t)
	}
	fl.peak = max(fl.peak, len(fl.times)+fl.offered.Len())
	return nil
}

// offer offers the new folder shard, of time t, to the budget's choice:
// one at or after the cut in name order is past the budget; any other is
// weighed with the others (offered), the last in name order going past the
// budget while they pass the room left (trim).
func (fl *folderListing) offer(shard string, t time.Time) {
	if fl.cutting && shard >= fl.cut {
		fl.past(shard, t)
		return
	}
	heap.Push(&fl.offered, offeredFolder{shard: shard, t: t})
	fl.offerBytes += folderCost(shard)
	fl.peak = max(fl.peak, len(fl.times)+fl.offered.Len())
	fl.trim(fl.room)
}

// trim puts past the budget the new folders offered last in name order
// while they count more than room, each moving the cut to its name.
func (fl *folderListing) trim(room int) {
	for fl.offerBytes > room && fl.offered.Len() > 0 {
		o := heap.Pop(&fl.offered).(offeredFolder)
		fl.offerBytes -= folderCost(o.shard)
		fl.cut, fl.cutting = o.shard, true
		fl.past(o.shard, o.t)
	}
}

// past counts the shard folder shard, of time t, past the budget of
// folders, in far and farPrint, and notes that it is there when the session
// keeps anything of it (refs).
func (fl *folderListing) past(shard string, t time.Time) {
	fl.far++
	fl.farPrint ^= sigPrint(shard, 0, t.UnixNano())
	if fl.refs[shard] {
		fl.present[shard] = true
	}
}

// settle ends the choice once the store has handed every folder over. The
// folders kept before keep their place in name order while they fit in the
// budget of folders, and the first that does not, with every one after it,
// go past it: their times, and their first-seen times while they could not
// be listed, are kept no more, nor, of log/, what their last listing
// counted past the budget of S4-11, which the folders past the budget
// count together. The new folders offered are then taken in name order
// within the room left, if no folder kept before went, and the others go
// past the budget.
func (fl *folderListing) settle() {
	var before []string
	for shard := range fl.times {
		if !isShardName(shard) && !fl.recorded(shard) {
			before = append(before, shard)
		}
	}
	slices.Sort(before)
	used, full := 0, false
	for _, shard := range before {
		if cost := folderCost(shard); !full && used+cost <= fl.budget {
			used += cost
			continue
		}
		full = true
		t := fl.times[shard]
		delete(fl.times, shard)
		delete(fl.last, shard)
		delete(fl.l.ls.unlisted, folderName(fl.kind, shard))
		if fl.kind == store.KindSegment {
			delete(fl.l.ls.over, shard)
		}
		fl.past(shard, t)
	}
	room := fl.budget - used
	if full {
		room = 0
	}
	fl.trim(room)
	for _, o := range fl.offered.folders {
		fl.times[o.shard] = o.t
	}
	fl.offered = folderHeap{}
}

// kept reports whether the listing keeps the shard folder shard, there
// now: a shard name, a folder in which a row of the seen set records a
// name, or one within the budget of folders.
func (fl *folderListing) kept(shard string) bool {
	_, ok := fl.times[shard]
	return ok
}

// there reports whether the shard folder shard, kept or one the session
// keeps anything of (refs), is there now.
func (fl *folderListing) there(shard string) bool { return fl.kept(shard) || fl.present[shard] }

// listedWhole reports whether the listing listed the shard folder shard
// whole: one kept that it listed, or one past the budget of folders at a
// full listing that could be listed.
func (fl *folderListing) listedWhole(shard string) bool {
	if fl.listed[shard] {
		return true
	}
	return fl.l.full && !fl.kept(shard) && !fl.farFailed[shard]
}

// offeredFolder is a new shard folder that the budget's choice weighs, with
// the time the store gave it.
type offeredFolder struct {
	shard string
	t     time.Time
}

// folderHeap holds the new shard folders the budget's choice weighs, the
// last in name order on top (container/heap), so that it is the first to go
// past the budget.
type folderHeap struct{ folders []offeredFolder }

func (h *folderHeap) Len() int           { return len(h.folders) }
func (h *folderHeap) Less(i, j int) bool { return h.folders[i].shard > h.folders[j].shard }
func (h *folderHeap) Swap(i, j int)      { h.folders[i], h.folders[j] = h.folders[j], h.folders[i] }
func (h *folderHeap) Push(x any)         { h.folders = append(h.folders, x.(offeredFolder)) }
func (h *folderHeap) Pop() any {
	x := h.folders[len(h.folders)-1]
	h.folders = h.folders[:len(h.folders)-1]
	return x
}

// stick returns what the last listing of the shard folder shard of log/
// counted past the budget of S4-11 when its survey found the files that no
// row keeps to be those, by their count and fingerprint, so that the
// listing reads none of them again and counts them as before; nil
// otherwise.
func (fl *folderListing) stick(shard string) *shardOver {
	sv := fl.surveys[shard]
	if sv == nil || !sv.stickable {
		return nil
	}
	if o := fl.l.ls.over[shard]; o != nil && o.files == sv.files && o.print == sv.print {
		return o
	}
	return nil
}

// survey is what a survey of a shard folder of log/ found of the files that
// no row of the listing keeps: their count and fingerprint (sigPrint), and
// whether the listing may then leave them unread (folderListing.stick).
type survey struct {
	files     int
	print     uint64
	stickable bool
}

// surveyShard surveys the shard folder shard of log/, past the budget of
// folders when far, when the listing lists it and it is to be surveyed:
// when, at a listing that is not full, its last listing counted files past
// the budget of S4-11, none of whose classes rests on keys held that have
// changed since, and no merge since asked for its files to be classed again
// (recheck), so that its files that no row keeps are read again only once
// they are no longer the ones counted then (stickable); or when the budget
// was more than half used as the listing began and the folder holds rows of
// it, so that the rows of its files that have gone are dropped first
// (dropGone). A store's failure to list the folder is kept, so that the
// listing counts the folder as one it could not list.
func (l *lister) surveyShard(fl *folderListing, shard string, far bool) error {
	o := l.ls.over[shard]
	recheck, rows := l.ls.recheck[shard], l.ls.rowsIn[shard] > 0
	if shard == "" {
		recheck, rows = len(l.ls.recheck) > 0, l.ls.rows() > 0
	}
	stickable := !far && !l.full && !recheck && o != nil && o.files > 0 && !(o.keyBound && o.keys != l.ls.keys)
	if !stickable && !(l.goneFirst && rows) {
		return nil
	}
	sv, failed, err := l.survey(shard)
	switch {
	case err != nil:
		return err
	case failed != nil:
		fl.failed[shard] = failed
	default:
		sv.stickable = stickable
		fl.surveys[shard] = &sv
	}
	return nil
}

// listNow reports whether the listing lists the shard folder shard of kind,
// whose time the store gives as t now, last holding the times kept: one
// past the budget of folders (far) at full listings only; one that is not
// ready once its time changed or its next try has come, whatever the
// listing (design 5.4's back-off); any other at a full listing, when it has
// no time kept or its time changed, and, of log/, when it holds a file due
// to be read again (due).
func (l *lister) listNow(kind store.Kind, shard string, t time.Time, last map[string]int64, far bool) bool {
	if far {
		return l.full
	}
	if a := l.ls.unlisted[folderName(kind, shard)]; a != nil {
		return a.sig.mtime != t.UnixNano() || !l.now.Before(a.next)
	}
	old, ok := last[shard]
	return l.full || !ok || old != t.UnixNano() || kind == store.KindSegment && l.due[shard]
}

// isShardName reports whether name is a shard folder's name that F-013 and
// F-014 give: two lower-case hexadecimal digits.
func isShardName(name string) bool {
	hex := func(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' }
	return len(name) == 2 && hex(name[0]) && hex(name[1])
}

// kindFolder returns the name of the folder of kind relative to the vault
// folder, with its final "/": "log/" or "packs/".
func kindFolder(kind store.Kind) string {
	if kind == store.KindPack {
		return "packs/"
	}
	return "log/"
}

// folderName returns the name of the shard folder shard of kind relative to
// the vault folder, with a final "/", as timers keeps a folder that is not
// ready (listSession.unlisted).
func folderName(kind store.Kind, shard string) string { return kindFolder(kind) + shard + "/" }

// listFailure wraps an error of a listing's handler of a file, or of its
// batch, so that listShard tells it from the store's own errors.
type listFailure struct{ err error }

func (e *listFailure) Error() string { return e.err.Error() }
func (e *listFailure) Unwrap() error { return e.err }

// listEach lists the shard folder shard of kind, "" for every shard at
// once, and gives fn its files as they come: through a store.BatchLister a
// batch at a time, so a shard folder that someone filled with very many
// files costs time, not memory (the plan's R8), and otherwise with List.
// An error of fn comes back wrapped in a listFailure.
func (l *lister) listEach(kind store.Kind, shard string, fn func(store.Item) error) error {
	each := func(items []store.Item) error {
		for _, it := range items {
			if err := fn(it); err != nil {
				return &listFailure{err}
			}
		}
		return nil
	}
	if bl, ok := l.s.(store.BatchLister); ok {
		return bl.ListEach(l.ctx, kind, shard, each)
	}
	items, err := l.s.List(l.ctx, kind, shard)
	if err != nil {
		return err
	}
	return each(items)
}

// survey lists the shard folder shard of log/, "" for every shard at once,
// before listShard handles its files: it reads no file, marks with the
// listing's epoch each entry the listing keeps of a file it lists (kept),
// so that dropGone can tell the files gone from the folder, and returns the
// count and the fingerprint (sigPrint) of the files that no entry keeps. It
// stops between two files once the listing's context or the session has
// ended, as listShard does. The store's own failure to list the folder is
// returned as failed.
func (l *lister) survey(shard string) (sv survey, failed, err error) {
	failed = l.listEach(store.KindSegment, shard, func(it store.Item) error {
		if err := l.v.ended(l.ctx); err != nil {
			return err
		}
		rel := "log/" + it.Name
		sig := sigOf(it)
		if id, fits := segmentNamed(rel); !l.kept(rel, sig, id, fits) {
			sv.files++
			sv.print ^= sigPrint(rel, sig.size, sig.mtime)
		}
		return nil
	})
	var lf *listFailure
	switch {
	case failed == nil:
		return sv, nil, nil
	case errors.As(failed, &lf):
		return sv, nil, lf.err
	}
	if err := l.v.ended(l.ctx); err != nil {
		return sv, nil, err
	}
	return sv, failed, nil
}

// kept reports whether the listing keeps an entry of the file rel of log/
// listed with the change signal sig, whose name fits F-014 for the object
// id id when fits is set, and marks it with the listing's epoch: a file not
// delivered or not ready; one at the name and the size and time that a row
// of the seen set records, merged, its correct name or another (rowFile);
// or one that a row of the budget of S4-11 keeps, by object id under its
// own name, or by name. A file kept by none is new, past that budget, or of
// a row of the seen set that a listing reads again (handle).
func (l *lister) kept(rel string, sig fileSig, id wire.ObjectID, fits bool) bool {
	cur := l.ls.epoch
	if a := l.ls.arriving[rel]; a != nil {
		a.epoch = cur
		return true
	}
	if fits {
		if r := l.set.row(id); r != nil && r.flags&rowMisnamed == 0 && !r.unmerged() && r.matches(sig) {
			return true
		}
		if n := l.ls.namedOf(id); n != nil {
			n.epoch = cur
			return true
		}
		return false
	}
	if l.rowFile(rel, sig) {
		return true
	}
	if m := l.ls.misnamed[rel]; m != nil {
		m.epoch = cur
		return true
	}
	if r := l.ls.misRefused[rel]; r != nil {
		r.epoch = cur
		return true
	}
	return false
}

// dropGone drops the rows of the budget of S4-11 of the files of log/ in
// the shard folders that surveyed says a survey listed whole, and that it
// did not find there: the files gone from those folders free their room
// before the listing reads any new file of them (findings
// refused-ids-past-s4-11-budget and refused-ids-outside-budget of the review
// of slice 4's part B1). The other entries of those files go once the
// listing ends (sweep).
func (l *lister) dropGone(surveyed func(shard string) bool) {
	cur := l.ls.epoch
	for rel, m := range l.ls.misnamed {
		if m.epoch != cur && surveyed(shardOf(rel)) {
			l.ls.dropMisnamed(rel)
		}
	}
	for rel, r := range l.ls.misRefused {
		if r.epoch != cur && surveyed(shardOf(rel)) {
			l.ls.dropMisRefused(rel)
		}
	}
	for b, named := range l.ls.named {
		if surveyed(shardNames[b]) {
			for id, n := range named {
				if n.epoch != cur {
					l.ls.dropNamed(id)
				}
			}
		}
	}
}

// listShard lists the shard folder shard of kind, "" for every shard at
// once, past the budget of folders when far, and handles each file it holds
// as it comes (listEach). An error of a file's handler, of a batch's saves
// or merge (flush) or the end of the listing's context or of the session is
// returned as err. The store's own failure to list the folder is returned
// as failed: what the listing counted past the budget of S4-11 in the
// folder is then as its last listing counted it, the files it handled
// before the failure staying handled. When stick is set, what the folder's
// last listing counted past that budget, which its survey found as it was,
// the files that no row keeps are left unread, and counted as stick counted
// them (survey).
func (l *lister) listShard(kind store.Kind, shard string, far bool, stick *shardOver) (failed, err error) {
	handle := l.segment
	var before *shardOver
	if kind == store.KindPack {
		handle = l.pack
	} else {
		// What the last listing of this shard folder counted past the
		// budget of S4-11 is counted again from its files, but for those
		// left unread (stick); and its files are classed again, those of
		// seen rows a merge could not read among them, which a merge of this
		// listing marks again. A folder past the budget of folders counts
		// its files with the others past it, which the full listing counts
		// afresh.
		if far {
			l.over = &l.ls.overFar
		} else {
			before = l.ls.over[shard]
			l.over = &shardOver{}
			l.ls.over[shard] = l.over
		}
		l.stick = stick != nil
		if shard == "" {
			clear(l.ls.recheck)
		} else {
			delete(l.ls.recheck, shard)
		}
	}
	failed = l.listEach(kind, shard, handle)
	l.stick = false
	var lf *listFailure
	switch {
	case failed == nil:
		if kind == store.KindSegment && !far {
			if stick != nil {
				l.over.add(stick)
			}
			if l.over.files == 0 {
				delete(l.ls.over, shard)
			}
		}
		return nil, nil
	case errors.As(failed, &lf):
		return nil, lf.err
	}
	if err := l.v.ended(l.ctx); err != nil {
		return nil, err
	}
	if kind == store.KindSegment && !far {
		delete(l.ls.over, shard)
		if before != nil {
			l.ls.over[shard] = before
		}
	}
	return failed, nil
}

// notReady records that the store could not list the shard folder shard of
// kind, whose time it gave as t, now: the folder is not ready, as a file
// that cannot be read now is, never damage (design 5.4, "Read errors"; the
// main Claude session's decision on finding
// unlistable-shard-folder-stops-open of the review of slice 4's part B1,
// which the owner will confirm). Its first-seen time is the one timers holds
// for it, or now, so F-188's report covers it across restarts, and
// Status.Waiting.NotDelivered counts it; it is listed again once its time
// changes, or else after its wait, which is 1 minute after a try that found
// its time changed or new, and twice the last one after a try at the same
// time, up to Limits.FullListing (listNow), as a file not delivered is
// (arrive).
func (l *lister) notReady(kind store.Kind, shard string, t time.Time) {
	name := folderName(kind, shard)
	a := l.ls.unlisted[name]
	if a == nil {
		first := l.now.UnixNano()
		if seen, ok := l.seen[name]; ok && seen <= first {
			first = seen
		}
		a = &arrival{firstSeen: first}
		l.ls.unlisted[name] = a
	}
	l.backOff(a, fileSig{mtime: t.UnixNano()})
}

// backOff sets the next try of a, a file not delivered or not ready or a
// shard folder that cannot be listed, tried now with the change signal sig
// (design 5.4): 1 minute after a try that found it changed or new, twice
// the last wait after a try at the same signal, up to Limits.FullListing.
func (l *lister) backOff(a *arrival, sig fileSig) {
	w := retryFirst
	if a.wait > 0 && a.sig == sig {
		w = 2 * a.wait
	}
	w = min(w, l.fullEvery)
	a.sig, a.wait, a.next, a.epoch = sig, w, l.now.Add(w), l.ls.epoch
}

// endShard ends the listing of a shard folder: its batch is saved, then
// commit, when set, keeps what the listing learnt of the folder, its time,
// and the batch is merged (flush).
func (l *lister) endShard(commit func()) error {
	if err := l.saveBatch(); err != nil {
		return err
	}
	if commit != nil {
		commit()
	}
	return l.mergeBatch()
}

// flush saves the batch, merges it and drops it, in the middle of a shard
// folder once the batch holds its budget.
func (l *lister) flush() error {
	if err := l.saveBatch(); err != nil {
		return err
	}
	return l.mergeBatch()
}

// saveBatch saves the batch in the plan's 3.5 order (design 5.3 step 9;
// 6.3): the facts files of its fresh segments were written as each was
// admitted; then their rows and the updates of rows in their seen/xx files,
// then seen/tags (saveFresh); then timers (saveTimers). Only then may a
// view that shows them be published (mergeBatch). The rows the batch added
// to the seen set are marked listed at the names they record, as their
// files were, so the copies of their segments that the listing finds do not
// take their place (recordCopies); and a misnamed file that such a row
// records, which the listing counted past the budget of S4-11 as it read
// it, is counted no more, since the row keeps it (finding
// renamed-rows-past-budget-reread-and-overflow of the second fix round of
// the review of slice 4's part B1).
func (l *lister) saveBatch() error {
	if len(l.pending) == 0 && len(l.ups) == 0 {
		return nil
	}
	if l.v.o.countBatch != nil {
		l.v.o.countBatch(batchCounts{segments: len(l.pending), tags: len(l.tags.touched), bytes: l.held})
	}
	published, err := l.v.saveFresh(l.pending, l.ups, &l.tags, l.atOpen)
	l.published = l.published || published
	if err != nil {
		return err
	}
	if err := l.v.saveTimers(); err != nil {
		return err
	}
	for _, p := range l.pending {
		if p.fresh {
			id, fits := segmentNamed(p.rel)
			l.markFound(p.rel, id, fits)
			p.over.uncount()
		}
	}
	l.ups, l.tags = map[wire.ObjectID]rowUpdate{}, tagFold{}
	return nil
}

// mergeBatch merges the segments of the batch in published steps (merge),
// and drops the batch.
func (l *lister) mergeBatch() error {
	pend := l.pending
	l.pending, l.held = map[wire.ObjectID]*pendingSeg{}, 0
	if len(pend) == 0 {
		return nil
	}
	published, err := l.v.merge(l.ctx, pend, l.atOpen)
	l.published = l.published || published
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
// the row recorded, its correct name or another (rowFile), is the row's
// file: it is not read again, noted as no copy, and kept in no row of the
// budget of S4-11 (finding renamed-rows-past-budget-reread-and-overflow of
// the second fix round of the review of slice 4's part B1). Any other is
// read, identified and classified. A file not read again that a row's
// identification gives as a delivered file of the row's segment under
// another name is handled as one (foundCopy), but for a refused one, which
// is no copy of any row whatever its name (finding
// junk-at-correct-name-taken-as-copy of that round); and each file listed at
// the name a row records marks the row's file listed (markFound).
//
// It first stops the listing once its context or the session has ended
// (Close), so that Close waits for one file that the store hands over, not
// for the rest of the listing (finding close-waits-for-listing of the
// review of slice 4's part B1). It runs only for such a file: until the
// listing's context ends, a moment after Close begins, Close also waits
// while the store's listing of the shard folder reads the entries it does
// not hand over, which store.Folder reads 1,024 at a time, checking that
// context before each read, up to the next file it hands over or to the end
// of the folder (finding narrowing-left-in-living-and-segment-docs of the
// review of the fifth fix round of that review). And once the batch holds
// its budget, it saves and merges the batch before the next file (flush).
func (l *lister) segment(it store.Item) error {
	if err := l.v.ended(l.ctx); err != nil {
		return err
	}
	if err := l.handle(it); err != nil {
		return err
	}
	if l.held >= l.budget {
		return l.flush()
	}
	return nil
}

// handle handles the file of log/ it as segment says. While the files that
// no row keeps in the shard folder are the ones its last listing counted
// past the budget of S4-11 (stick), such a file is not read again.
func (l *lister) handle(it store.Item) error {
	rel := "log/" + it.Name
	sig := sigOf(it)
	id, fits := segmentNamed(rel)
	cur := l.ls.epoch
	l.markFound(rel, id, fits)
	if l.stick && !l.kept(rel, sig, id, fits) {
		return nil
	}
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
				// A file refused, as one past the segment cap that was refused
				// before its bytes were hashed, was not identified as the
				// row's object, so it is no copy of the row (F-021).
				if !n.class.refusal() {
					l.foundCopy(id, rel, sig, n.class, overCount{})
				}
				return nil
			}
		}
		return l.read(it, rel, sig, id, fits)
	}
	if l.rowFile(rel, sig) {
		return nil
	}
	if m := l.ls.misnamed[rel]; m != nil {
		m.epoch = cur
		if m.sig == sig && l.settled(m.id, m.class, m.keys) {
			l.foundCopy(m.id, rel, sig, m.class, overCount{})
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
// name, the row's file is listed, whatever its bytes are now, and the row
// needs no copy, so its entry in the table of copies goes (dropCopy). A
// correctly named file marks its row's place in found whatever name the row
// records, so a row that takes that name in the listing (takeCorrectName)
// counts as listed at it.
func (l *lister) markFound(rel string, id wire.ObjectID, fits bool) {
	if !fits {
		if other, ok := l.set.byName[rel]; ok {
			l.foundOther[other] = true
			l.dropCopy(other)
		}
		return
	}
	i := l.set.index(id)
	if i < 0 {
		return
	}
	// A batch adds rows to the seen set as the listing goes, after the
	// rows' places it marked.
	l.found.mark(id[0], i, len(l.set.shards[id[0]].rows))
	if l.set.shards[id[0]].rows[i].flags&rowMisnamed == 0 {
		l.dropCopy(id)
	}
}

// listedAt reports whether the listing listed a file at the name r records.
func (l *lister) listedAt(r *seenRow) bool {
	if r.flags&rowMisnamed != 0 {
		return l.foundOther[r.id]
	}
	return l.found.has(r.id[0], l.set.index(r.id))
}

// rowFile reports whether rel, a misnamed file of log/ listed with the
// change signal sig, is the file of a merged row of the seen set: the name
// the row records, which the seen set's own index of names gives
// (seenSet.byName), at the size and time the row records. Such a file is
// found as a correctly named one is, whatever room the budget of S4-11 has:
// not read, noted as no copy, and kept in no row of that budget (the main
// Claude session's decision on finding
// renamed-rows-past-budget-reread-and-overflow of the second fix round of
// the review of slice 4's part B1, which the owner will confirm; design
// 5.4, "an unchanged copy is not read again"; the plan's 3.2 step 2, "check
// the exceptions table's names in that shard"). A row gone (M2R-8) is never
// read again either, as at its correct name.
func (l *lister) rowFile(rel string, sig fileSig) bool {
	id, ok := l.set.byName[rel]
	if !ok {
		return false
	}
	r := l.set.row(id)
	return r != nil && !r.unmerged() && r.matches(sig)
}

// foundCopy handles rel, of log/ with the change signal sig and classed c,
// a file that the listing identified as the segment of the seen set's row
// of id, its bytes having hashed to id (F-019, F-021), under a name other
// than the one the row records: the correctly named file of a row that
// records another name gives the row its name (takeCorrectName), and any
// other is a copy (noteCopy), over being how the listing counted it past the
// budget of S4-11, if it did. A file the listing refused or could not
// identify (past the segment cap, not a segment, of another object id, not
// delivered, not ready) is never given here, so it is a copy of no row,
// whatever its name, the row's correct name included (the main Claude
// session's decision on finding junk-at-correct-name-taken-as-copy of the
// second fix round of the review of slice 4's part B1, which the owner will
// confirm).
func (l *lister) foundCopy(id wire.ObjectID, rel string, sig fileSig, c segClass, over overCount) {
	r := l.set.row(id)
	if r == nil || r.flags&rowGone != 0 || l.set.name(r) == rel {
		return
	}
	if r.flags&rowMisnamed != 0 && rel == format.SegmentPath(id) {
		l.takeCorrectName(id, rel, sig, c)
		return
	}
	l.noteCopy(r, id, rel, sig, over)
}

// takeCorrectName gives the row of id, which records a name other than its
// segment's correct one, the correctly named file rel that the listing
// identified as delivered, with the change signal sig and classed c: the
// row records rel, its size and time, saved with the listing's batch in the
// row's seen/xx file before the batch's view, as a new size or time of the
// row's file is (rowUpdate), since F-021's order puts the file named as its
// content says first whatever other copies the listing finds; and the row's
// entry in the table of copies goes. The row keeps the file from then on,
// so the budget of S4-11 keeps no row of it, but for a row whose segment no
// key held opens (segSeenWaiting), whose class it keeps so as not to read
// the file again before the keys change (the main Claude session's decision
// on finding joining-device-records-copy-names of the second fix round of
// the review of slice 4's part B1, which the owner will confirm).
func (l *lister) takeCorrectName(id wire.ObjectID, rel string, sig fileSig, c segClass) {
	if _, ok := l.ups[id]; !ok {
		l.held += upCost(rel)
	}
	l.ups[id] = rowUpdate{name: rel, sig: sig}
	l.dropCopy(id)
	if c != segSeenWaiting {
		l.ls.dropNamed(id)
	}
}

// noteCopy notes rel, a misnamed file of log/ with the change signal sig,
// as a delivered copy of the segment of the seen set's row r of id, which
// records another name, over being how the listing counted it past the
// budget of S4-11, if it did. The table of copies keeps an entry only for a
// row whose recorded file the listing has not found (markFound drops it once
// it does), and not for one that takes its correct name in the listing
// (takeCorrectName); per row, the copy that F-021's order puts first among
// misnamed files, the first in byte order of name, the correctly named file
// being taken apart. Its entries stay within its budget (copyBound, as
// copyCost counts them): a row's copy past it is left out and the row marked
// (copyOver), a row's better copy past it leaves the entry it has. A name
// longer than state's cap is never recorded (state.MaxName).
func (l *lister) noteCopy(r *seenRow, id wire.ObjectID, rel string, sig fileSig, over overCount) {
	if len(rel) > state.MaxName || l.listedAt(r) {
		return
	}
	if u, ok := l.ups[id]; ok && u.name == format.SegmentPath(id) {
		return
	}
	cost := copyCost(rel)
	if c, ok := l.copies[id]; ok {
		if c.rel <= rel || l.copyBytes-copyCost(c.rel)+cost > l.copyBound {
			return
		}
		l.copyBytes += cost - copyCost(c.rel)
	} else {
		if l.copyBytes+cost > l.copyBound {
			l.copyOver.mark(id[0], l.set.index(id), len(l.set.shards[id[0]].rows))
			return
		}
		l.copyBytes += cost
		l.copyOver.unmark(id[0], l.set.index(id))
	}
	l.copies[id] = rowCopy{rel: rel, sig: sig, over: over}
	l.copyPeak = max(l.copyPeak, len(l.copies))
	l.copyPeakBytes = max(l.copyPeakBytes, l.copyBytes)
}

// dropCopy drops the entry of the row of id from the table of copies, and
// its mark of a copy the table's budget left out: the row needs no copy.
func (l *lister) dropCopy(id wire.ObjectID) {
	if c, ok := l.copies[id]; ok {
		l.copyBytes -= copyCost(c.rel)
		delete(l.copies, id)
	}
	l.copyOver.unmark(id[0], l.set.index(id))
}

// recordCopies runs once the listing is done, and returns the updates of
// rows that copies give: a row of the seen set at whose recorded name the
// listing listed no file, when it listed that name's shard folder, or that
// folder is gone, and for which it found a delivered copy under another
// name, takes the copy's name, size and time (rowUpdate), which the refresh
// saves in the row's seen/xx file once the listing ends (refreshFolder), so
// the next rebuild reads the copy (the main Claude session's decision on
// findings renamed-seen-segment-dropped-after-restart and
// renamed-merged-segment-never-merged-after-restart, which the owner will
// confirm; F-019, F-021). A row merged from such a copy in a batch of the
// listing is shown before its seen/xx file records the copy's name: a crash
// between the two leaves the row its old name, which the next Open's
// rebuild cannot read and whose copy its listing then reads and merges, as
// for any row its rebuild cannot read [judgement: F-021's order needs every
// copy the listing finds, so the name is known only once it ends]. A file
// still listed at the recorded name, though not delivered, keeps the name it
// is [judgement: the decision's "no longer listed"; the next Open then reads
// the copy in the listing, as for any row its rebuild cannot read], but for
// the correctly named file, which a row takes as the listing finds it
// delivered (takeCorrectName). A copy that the listing counted past the
// budget of S4-11 is counted no more once its row takes its name.
//
// A full listing also counts the rows that would take a copy's name but
// whose copy the table's budget left out (Status.Overflow.Copies): each
// keeps its recorded name until a later listing finds its copy with room
// for it, a full listing finding every copy.
func (l *lister) recordCopies() map[wire.ObjectID]rowUpdate {
	// gone reports whether the file at the name r records is gone: not
	// listed, in a shard folder the listing listed whole or that is gone.
	gone := func(r *seenRow) bool {
		if l.listedAt(r) {
			return false
		}
		shard := shardOf(l.set.name(r))
		if l.allListed || l.segFolders != nil && l.segFolders.listedWhole(shard) {
			return true
		}
		return l.segFolders != nil && !l.segFolders.there(shard)
	}
	left := len(l.copies)
	ups := map[wire.ObjectID]rowUpdate{}
	for id, c := range l.copies {
		if r := l.set.row(id); r == nil || !gone(r) {
			continue
		}
		ups[id] = rowUpdate{name: c.rel, sig: c.sig}
		c.over.uncount()
	}
	over := 0
	l.copyOver.each(func(b byte, i int) {
		r := &l.set.shards[b].rows[i]
		if _, ok := l.copies[r.id]; !ok && r.flags&rowGone == 0 && gone(r) {
			over++
		}
	})
	if l.full {
		l.ls.overCopies = over
	}
	if l.v.o.countCopies != nil {
		l.v.o.countCopies(copyCounts{peak: l.copyPeak, peakBytes: l.copyPeakBytes, left: left, over: over})
	}
	return ups
}

// read reads the file of log/ it, of name rel and change signal sig, and
// identifies it (the slice 4 plan's 3.2 step 3; F-161 steps 1 to 3): claimed
// is the object id its name claims when the name fits F-014 (fits). A file
// listed at a size past the segment cap is refused before it is read, as
// F-007 has a decoder check a file's size before reading it, so no listing
// reads it, at Open or in a refresh [the main Claude session's decision on
// finding junk-at-correct-name-taken-as-copy of the second fix round of the
// review of slice 4's part B1, that the next Open does not read such a
// file, which the owner will confirm]. A file gone since the listing is
// forgotten; one the store cannot read now is not ready, as one not
// delivered is (design 5.4, "Read errors"), never refused; one that grew
// past the segment cap as it was read is refused. A misnamed file is read by
// content, its object id the hash of its bytes (F-019). A delivered file is
// then classified (classify): a refusal is remembered as refuse says, and
// any other class with the file's size and time, by object id for a file
// under its own name and by name for a misnamed one (design 5.4), but for a
// segment admitted now under its own name, which its row in the seen set
// records once the refresh saved it, and a file of the seen set's row read
// under the row's name, its correct name or another, whose new size and
// time the row takes, in its seen/xx file too (rowUpdate), unless no key
// held opens it while the row is not merged (segSeenWaiting), which is
// remembered as the file is. A misnamed segment admitted now is remembered
// by name until a listing finds it at the name its row records (rowFile),
// and, counted past the budget of S4-11, it is counted no more once its row
// is saved (saveBatch). A file of a row read under another name is a
// delivered file of the row's segment (foundCopy).
func (l *lister) read(it store.Item, rel string, sig fileSig, claimed wire.ObjectID, fits bool) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	if it.Size > format.SegmentMaxSize {
		l.refuse(rel, sig, claimed, fits, nil, segRefused)
		return nil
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
	if atRow && !r.matches(sig) && r.flags&rowGone == 0 {
		if _, ok := l.ups[id]; !ok {
			l.held += upCost(rel)
		}
		l.ups[id] = rowUpdate{name: rel, sig: sig}
	}
	// own: the row keeps the file, at the name it records, or at its correct
	// name, which a row that records another name takes (takeCorrectName).
	own := atRow || fits && r != nil && r.flags&(rowMisnamed|rowGone) == rowMisnamed
	var over overCount
	if fits {
		switch {
		case own && c != segSeenWaiting, c == segAdmitted:
			l.ls.dropNamed(id)
		case !l.ls.putNamed(id, &namedFile{sig: sig, class: c, key: key, keys: l.ls.keys, epoch: cur}):
			over = counted(l.overflow(c, key, rel, sig), rel, sig)
		}
	} else {
		l.ls.dropMisRefused(rel)
		switch {
		case own && c != segSeenWaiting:
			l.ls.dropMisnamed(rel)
		case !l.ls.putMisnamed(rel, &misnamedFile{sig: sig, id: id, class: c, key: key, keys: l.ls.keys, epoch: cur}):
			over = counted(l.overflow(c, key, rel, sig), rel, sig)
			if p := l.pending[id]; p != nil && p.fresh && p.entry.Name == rel {
				p.over = over
			}
		}
	}
	if !atRow {
		l.foundCopy(id, rel, sig, c, over)
	}
	return nil
}

// classify classes the delivered segment b, read under rel with the change
// signal sig, whose bytes have the object id id (design 5.5; the plan's 3.2
// step 4), and returns its class with the key id it rests on:
//   - a segment of the seen set is merged already, or is merged now if the
//     tree does not hold its records, whatever its key is now (S4-2), under
//     any name, a misnamed file being used exactly as if it were correctly
//     named (F-019, F-021); one whose records the tree does not hold that no
//     key held opens now is segSeenWaiting, read again once the keys held
//     change; a copy of a segment admitted in this listing's batch, or
//     classified before under its own name, answers as it did, the
//     correctly named file of a segment admitted in the batch under another
//     name giving the segment's row its name (correctPending), one of a
//     segment that an earlier batch saved being of the seen set now, and so
//     does one of an object id refused before, but for a class that rests
//     on the keys held when they changed since, so a segment is decrypted
//     once however many copies hold it (F-021, F-162); a refusal under its
//     own name is not taken, since a file there past the cap was refused
//     before its bytes were hashed, and a header is read again at little
//     cost;
//   - its header refused: of another minor or for a newer reader, segNewer
//     (F-028, F-030; warn-only, M2-D51), otherwise segRefused (F-161);
//   - under a key id the device does not hold, segNoKey (F-187); under one
//     whose keys do not authenticate it, segNotAuthentic (M2-D52); refused
//     past its seal, segRefused (F-116); holding an unknown must-understand
//     item, segHeld (F-036);
//   - opened under a key that is not current, a retired one, segRetired
//     (S4-2);
//   - opened under a current key, segAdmitted: its facts file is written
//     (M2R-9), and it joins the batch of segments to merge, with its seen
//     row, which records rel, or the segment's correct name when rel is too
//     long a name for its seen/xx file (seenName), and its records while
//     they fit the batch's budget, its seen list
//     folded into the batch's tags for seen/tags (tagFold) and not kept;
//     while a durable state file is damaged or newer (S4-7), nothing new is
//     merged and no facts file is written, and so while an entry stands in
//     the place of keys/ (keysAside; the plan's 3.2 step 0, since F-212
//     puts keys/ before any segment), the segment being read again at the
//     first listing after the layout is put right, which is full.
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
				l.held += pendingCost(rel)
				l.keep(p, seg, len(b))
				l.pending[id] = p
			}
		}
		return segMerged, key, nil
	}
	if p := l.pending[id]; p != nil {
		if p.fresh && p.rel != rel && rel == format.SegmentPath(id) {
			l.correctPending(p, rel, sig, len(b))
		}
		return segAdmitted, p.key, nil
	}
	if n := l.ls.namedOf(id); n != nil && n.class != segRefused && n.class != segAdmitted && n.class != segMerged && !(n.class.keyBound() && n.keys != l.ls.keys) {
		return n.class, n.key, nil
	}
	if r := l.ls.refused[id]; r != nil && !(r.class.keyBound() && r.keys != l.ls.keys) {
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
	case l.ss.durableBad, l.keysAside:
		return segAdmitted, h.KeyID, nil
	}
	if err := l.ss.saveFacts(id, factsOf(seg)); err != nil {
		return 0, h.KeyID, err
	}
	p := &pendingSeg{id: id, rel: rel, key: h.KeyID, fresh: true, entry: seenEntryOf(b, seg, seenName(id, rel), sig.mtime)}
	l.held += pendingCost(rel) + foldTagCost*l.tags.add(id, &p.entry, seg.Seen)
	l.keep(p, seg, len(b))
	l.pending[id] = p
	return segAdmitted, h.KeyID, nil
}

// correctPending gives p, a segment admitted in this batch whose row is not
// saved yet and records a name other than its correct one, its correctly
// named file rel, which the listing identified as delivered with the change
// signal sig and size bytes: the row is saved recording rel, its size and
// time, as F-021's order puts the file named as its content says first, and
// the merge reads rel when it kept no records. The file read first is then a
// copy, which the budget of S4-11 keeps or counts as read() left it (the
// main Claude session's decision on finding joining-device-records-copy-names
// of the second fix round of the review of slice 4's part B1, which the
// owner will confirm).
func (l *lister) correctPending(p *pendingSeg, rel string, sig fileSig, size int) {
	l.held += len(rel) - len(p.rel)
	p.rel = rel
	p.entry.Name, p.entry.Size, p.entry.ModTime = rel, uint64(size), sig.mtime
	p.over = overCount{}
}

// keep gives p the records of its segment seg, of size bytes, for the
// merge, while what the batch holds stays within its budget (batchBudget), a
// segment's records being taken at about twice its size until they are
// copied [judgement]; past it, the merge reads the segment again.
func (l *lister) keep(p *pendingSeg, seg *format.Segment, size int) {
	if l.held+2*size > l.budget {
		return
	}
	p.ents = entriesOf(p.id, seg)
	l.held += entriesSize(p.ents)
}

// arrive records that the file rel is not delivered or not ready (design
// 5.4): its first-seen time is the one timers holds, or now, and it is read
// again once its size or time changes, or else after its wait, which is
// 1 minute after a read that found it changed or new, and twice the last
// one after a read at the same size and time, up to Limits.FullListing. A
// file of a shard folder that was not ready, which the listing lists now
// and whose entry stays among the session's unlisted folders until the
// folder's batch is saved (lister.listOne), keeps no first-seen time later
// than the folder's, the earlier of the two being kept, so within one
// session the clock of a seen segment whose folder can be listed again
// while its file cannot be read does not start again (F-188; the main
// Claude session's decision on finding
// not-ready-folder-clock-restarts-at-its-files of the third fix round of
// the review of slice 4's part B1, which the owner will confirm). This
// holds whether or not a seen row records the file, since the folder's
// time stood for all it held [the main Claude session's judgement]: a file
// that lands in the folder just before that listing takes the folder's
// earlier time too, so one this device never saw is counted past F-188's
// 24 hours at once when the folder was not ready for 24 hours or more
// (finding handoff-reports-new-file-at-once); and a file renamed after it
// starts a time of its own, F-188's clock being per name. Across a restart
// the clock does start again, which question Q31 of the slice 4 plan's
// section 8 puts to the owner: a restart while the folder cannot be listed
// drops its files' first-seen times at the new session's first save of
// timers, which keeps for log/ only the session's own arrivals and
// unlisted folders (listSession.timers), so once the folder can be listed
// its files take its time, that of its latest spell unlisted (finding
// clock-restarts-at-restart-while-folder-unlisted); and a folder that the
// Open after a restart lists at once is not among the new session's
// unlisted folders, timers alone holding its time, so its files' times
// start at that Open (finding handoff-lost-across-restart). A misnamed file
// whose name is too long for timers (state.MaxName), which only a misnamed
// file's can be, is kept nowhere and counted past the budget of S4-11
// (overflow), as a file that no row can keep is (finding
// long-misnamed-path-over-state-name-cap of the review of slice 4's part
// B1).
func (l *lister) arrive(rel string, sig fileSig, claimed wire.ObjectID, fits bool) {
	if len(rel) > state.MaxName {
		l.ls.forget(rel, claimed, fits)
		l.overflow(segUnclassified, [16]byte{}, rel, sig)
		return
	}
	a := l.ls.arriving[rel]
	if a == nil {
		first := l.now.UnixNano()
		if t, ok := l.seen[rel]; ok && t <= first {
			first = t
		}
		a = &arrival{firstSeen: first}
		l.ls.arriving[rel] = a
	}
	if f := l.ls.unlisted[folderName(store.KindSegment, shardOf(rel))]; f != nil && f.firstSeen < a.firstSeen {
		a.firstSeen = f.firstSeen
	}
	l.backOff(a, sig)
	l.ls.dropMisnamed(rel)
	l.ls.dropMisRefused(rel)
	if fits {
		l.ls.dropNamed(claimed)
	}
}

// refuse records that the file rel is refused, of class c: under its own
// name by its object id with its size and time, misnamed by its name only
// until the next full listing, and by the object id of its bytes, when
// known (id), past it (F-162), for as long as the row by name is kept
// (listSession.refer). A refusal that rests on the keys held
// (segNotAuthentic) is read again once they change (M2-D52). Past the
// budget of S4-11 it is kept nowhere, and counted (overflow).
func (l *lister) refuse(rel string, sig fileSig, claimed wire.ObjectID, fits bool, id *wire.ObjectID, c segClass) {
	cur, keys := l.ls.epoch, l.ls.keys
	delete(l.ls.arriving, rel)
	if fits {
		if !l.ls.putNamed(claimed, &namedFile{sig: sig, class: c, keys: keys, epoch: cur}) {
			l.overflow(c, [16]byte{}, rel, sig)
		}
		return
	}
	l.ls.dropMisnamed(rel)
	r := &misRefusal{sig: sig, class: c, keys: keys, epoch: cur}
	if id != nil {
		r.id, r.byID = *id, true
	}
	if !l.ls.putMisRefused(rel, r) {
		l.overflow(c, [16]byte{}, rel, sig)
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

// sweep drops the entries of the files of log/ that the listing did not
// list in the shard folders that swept says it lists whole or that have
// gone.
func (l *lister) sweep(kind store.Kind, swept func(shard string) bool) {
	if kind != store.KindSegment {
		return
	}
	cur := l.ls.epoch
	gone := func(rel string, epoch uint64) bool {
		return epoch != cur && swept(shardOf(rel))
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
		if swept(shardNames[b]) {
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
