// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"container/heap"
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
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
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
// will confirm); once it can be listed, each file in it that the listing
// then finds not delivered or not ready keeps the first-seen time of the
// listing that first found it so, as F-188 says, never the folder's
// (lister.arrive; the main Claude session's decision D2 of 2026-12-14 under
// the owner's choice (a) on question Q31 of the slice 4 plan's section 8),
// a seen segment's 24 hours running from its row's first-missing time
// (sentinel.go). The
// first-seen time of a file of log/ not delivered or not ready is kept in
// timers across a restart, also while its shard folder cannot be listed
// (newListSession; F-188). A listing stops between two files once the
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
// merged, which records the segment's correct name (F-014) and the size and
// time of the file there, so that file is found unread, a listing that
// reads it again at a new size or time recording them in the row's seen/xx
// file too (rowUpdate); by object id, the size, time and class of each other
// file read under its own name; by name, the identifications of misnamed
// files (timers.Misnamed) with their classes, copies of seen segments under
// other names among them, the misnamed files refused since the last full
// listing, and the files not delivered or not ready, with their first-seen
// times (timers.NotDelivered) and their next tries. A row records no name
// but its correct one, so a seen segment whose file sits only under another
// name is read again at each Open to merge it, since the rebuild finds no
// file at its correct name, and is identified at listings as any misnamed
// file is (the slice 4 plan's question Q29, (b), as the owner decided on
// 2026-12-13). A refusal of a misnamed file is remembered only by its
// object id past a full listing (F-162): each such file is read again at
// each full listing, whatever its size and time. A file whose class rests on
// the keys held is read again once they change (M2-D52). A file of a row of
// the seen set whose records the tree does not hold is read whenever a
// listing lists it, under any name, and merged once delivered, but while no
// key held opens it (segSeenWaiting) and the keys held do not change
// (LR-10). What the listing keeps of files that cannot merge, and of
// misnamed files, with the object ids of the refusals, is kept within the
// budget of the plan's S4-11 (caps.go): a file past it keeps no row, is
// counted in Status.Overflow, and is read again only at each full listing,
// once the keys held change when its class rests on them, and once a merge
// could not read the file of a seen row in its shard folder (recheck);
// between full listings, the files that no row keeps in a shard folder whose
// last listing counted files past that budget are not read, a new one among
// them, which waits for the next full listing (S4-11's rule as written: the
// plan's question Q28, (b), as the owner decided on 2026-12-13). No name
// longer than state keeps (state.MaxName) goes into timers or a seen/xx
// file: a misnamed file of such a name is counted past the budget (finding
// long-misnamed-path-over-state-name-cap of the review of slice 4's part
// B1). Of the shard folders whose names are not shard names, the session
// keeps what it learns only within a budget of folders, and lists those
// past it only at full listings; the store hands the folders' times over
// one at a time, so a listing holds the times of the folders it keeps only
// (list). packs/ is listed by name and size only (design 5.4.1), for the
// presence check of the plan's 3.2 step 8 (presence.go).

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
	// (tableCaps.folderBytes); farFolders counts, for each kind, the others
	// that the last listing found, listed only at full listings (the main
	// Claude session's decision on finding shard-folder-flood-unbounded of the
	// review of slice 4's part B1, which the owner will confirm). No folder is
	// kept for the seen set's rows, which record their correct names only (the
	// plan's question Q29, (b)).
	shardTimes map[store.Kind]map[string]int64
	farFolders map[store.Kind]int
	// lastFull is when every shard of both kinds was last listed: at Open,
	// then each Limits.FullListing. fullNext is set once a listing left out
	// a folder that an entry stood in the place of (Refresh's step 0), and
	// by a rebuild of the tree (Vault.rebuild; the main Claude session's
	// decision G5 of 2026-12-15), until a full listing that leaves out none.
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
	// errors") when last read, and when it is read again; from the session's
	// start, it holds each such file whose first-seen time timers held
	// (newListSession).
	arriving map[string]*arrival
	// misnamed holds the identifications of misnamed files of log/, by
	// name relative to the vault folder: what timers.Misnamed keeps across
	// restarts (design 5.4), within S4-10's share of that kind, those of
	// the least names (timers.go). copiesChanged is set once a name or
	// its object id came or went since the index of copies that Read uses
	// was last published (Vault.publishCopies).
	misnamed      map[string]*misnamedFile
	copiesChanged bool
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
	// recheck holds the shard folders of log/ that hold the file of a seen
	// row a merge could not read or open, listed at the next refresh so its
	// file is classed again (Vault.merge).
	recheck map[string]bool
	// unlisted holds, by name relative to the vault folder ending in "/",
	// each shard folder of log/ or packs/ that the store could not list when
	// last tried, not ready (design 5.4, "Read errors"): its time as the
	// store last gave it, its first-seen time and its next try (notReady).
	unlisted map[string]*arrival
	// farFailed names the shard folders of log/ past the budget of folders
	// that the session keeps anything of and that the last full listing could
	// not list, and farFailedPrefix marks each first byte of an object id
	// whose shard name begins the name of a shard folder of log/ past that
	// budget that the last full listing could not list: places that could
	// hold a seen segment, for the sentinel (lister.folderOut,
	// lister.foldersOut).
	farFailed       map[string]bool
	farFailedPrefix [256]bool
	// farPrefixAtFull holds, for each first byte of an object id, the
	// fingerprint (sigPrint of each name and time) of the shard folders of
	// log/ past the budget of folders whose names begin with that byte's
	// shard name and are not it, as the last full listing found them; and
	// farDoubt marks each first byte whose fingerprint a listing since, not
	// full, found changed, so that such a folder, which only full listings
	// list, may hold a file that no listing has named: a place that could
	// hold each of this device's own segments of that byte, until the next
	// full listing that lists every such folder of the byte whole
	// (Vault.linePlace; the owner's answer to the slice 5 plan's question
	// P-37, as the main Claude session's decision J99 of 2026-12-31, point
	// 1, takes finding P37-1 of its adversarial check).
	farPrefixAtFull [256]uint64
	farDoubt        [256]bool
	// farUnlisted: the last full listing could not list a shard folder of
	// log/ past the budget of folders, whatever the session keeps of it
	// (Status.Merged; listSession.merged).
	farUnlisted bool
	// keptOut: a listing kept out of the merge a segment delivered to log/,
	// admitted, whose row S4-7 kept from the seen set, as classify takes it
	// while S4-7 holds or saveFresh once a save finds S4-7, since S4-7
	// began; it holds until a listing begins with S4-7 ended, the first
	// being full, which merges the segment (Status.Merged;
	// listSession.merged; the main Claude session's decision J62 of
	// 2026-12-19, finding merged-true-while-held-or-s47).
	keptOut bool
	// use is what the entries of arriving, and of unlisted that have a
	// first-seen time for a shard folder whose name is not a shard name,
	// take of S4-10's share of unknown names (timers.go): every file of
	// log/ not delivered or not ready is an unknown name, and a shard folder
	// of a shard name is a protected clock. A shard folder of another name
	// past the share keeps its entry in unlisted, for its tries and for the
	// sentinel, with no first-seen time (firstSeen 0).
	use shareUse
	// withheld holds, by device tag, each tag withholding found withheld
	// (lister.withhold; F-233), what timers.Withheld keeps across restarts,
	// within S4-10's share of that kind; withheldOver counts the tags the
	// last check found withheld past the share, which keep no time. missing
	// holds, by object id, the first-seen time of each pack that kept heads
	// name found missing or short (lister.checkPacks; design 5.7), what
	// timers.DataMissing keeps across restarts, within S4-10's share of that
	// kind, and missingOver counts, by the first byte of their object ids,
	// those the last check of their shard found so past the share, which keep
	// no time. listsDirty is set once withheld or missing changed since
	// timers took them (Vault.saveTimers).
	withheld     map[[16]byte]*withheldTag
	withheldOver int
	// withheldEpoch counts the runs of withholding, and withheldTimes holds
	// the first-seen times of the tags of withheld for the facts, built
	// again once they changed (nil), and shared by the facts of the
	// listings in between, which never change it.
	withheldEpoch uint64
	withheldTimes []time.Time
	missing       map[wire.ObjectID]int64
	missingOver   [256]int
	listsDirty    bool
	// waitKey holds, by object id, each segment waiting for a key: of class
	// segNoKey or segRetired in a row of named or misnamed, with the key id
	// its header names and the first-seen time of its waiting, what
	// timers.WaitingForKey keeps across restarts, within S4-10's share of
	// that kind (lister.waitForKeys; the slice 4 plan's sub-step 10); a
	// change of it sets listsDirty. waitOver counts the segments the last
	// listing found waiting past the share, which keep no time. logListed
	// marks each shard of log/ whose shard folder a listing of this session
	// listed whole or found gone, after which an entry of waitKey that no
	// row of this session gave, as timers held it, goes once no row of the
	// shard gives it.
	waitKey   map[wire.ObjectID]*keyWait
	waitOver  int
	logListed [256]bool
	// waitRows is set once a row of named or misnamed that a wait for a
	// key rests on (keyWaitRow) came, went or changed since waitForKeys
	// last ran, and at a session's start; waitRan is the listing time of
	// that run, waitHeld whether waitKey holds a time that timers gave and
	// no row of this session gave yet, and waitTimes the first-seen times
	// of waitKey that the facts give, built again once they changed (nil)
	// and shared by the facts of the listings in between, which never
	// change them: so a listing that changes none of these allocates
	// nothing for them (the main Claude session's decision G13 of
	// 2026-12-15, "as Withheld does").
	waitRows  bool
	waitRan   int64
	waitHeld  bool
	waitTimes *keyWaitTimes
	// readNeeds holds the packs and segments that Read found missing, or
	// short, and handed to a refresh (lister.takeFound), at most
	// maxReadFound, each checked as those kept heads name until a listing
	// finds it present (presence.go). segNeeds holds, in ascending order,
	// the segments that location-0x03 entries of kept heads named at the
	// last full listing of log/, with those of readNeeds; segMissing the
	// first-seen time of each of them found missing (lister.checkSegs),
	// beside missing, which holds the packs', timers.DataMissing keeping
	// both within one share; and segOver counts, by the first byte of their
	// object ids, those the last check of their shard found missing past
	// that share, which keep no time.
	readNeeds  map[wire.ObjectID]readNeed
	segNeeds   []wire.ObjectID
	segMissing map[wire.ObjectID]int64
	segOver    [256]int
	// objsTree names the tree whose kept heads the presence checks last
	// walked (tree.Snapshot.Objects), by identity alone: a weak pointer,
	// which holds nothing of the tree, since between full listings the
	// merges copy the tree away from the one walked (the main Claude
	// session's decision J74 of 2026-12-19, cause C1 of the memory profile
	// of that date). objPacks and objSegs are what that walk found: the
	// packs they name, with the end each must reach, and the segments
	// their location-0x03 entries name, each in ascending order of object
	// id, kept until the tree changes, shared and never changed
	// (lister.objectsOf; decision G17 of 2026-12-15), and let go as a
	// rebuild begins (forgetTree; decision G19). segNeeds is objSegs itself
	// while Read handed over no segment.
	objsTree weak.Pointer[tree.Snapshot]
	objPacks []packNeed
	objSegs  []wire.ObjectID
	// The orphan clock (orphans.go): orphans holds the first-seen time of
	// each orphan root the tree reported, by its node and the parent id
	// that holds it back, within S4-10's share of the kind, what
	// timers.OrphanRoots keeps across restarts, and orphanOver counts the
	// roots the clock's last run found past the share, which keep no time
	// of their own and share orphanSpell, when the spell of roots past the
	// share began, 0 while none is, what timers.OrphanOverflowSince keeps.
	// lastWhole is the time of the last whole full listing, what
	// timers.LastFullListing keeps, and lastTried that of the last full
	// listing that tried every shard folder, which the session alone keeps
	// (countListing). release is the release state the tree holds, its set
	// and its mode (releaseState; the main Claude session's decision G1 of
	// 2026-12-15), which every tree.Input and the rebuild's tree.Builder are
	// given, its map shared with the tree, and releaseNext, when not nil,
	// the one the clock's last run decided, until the tree takes it
	// (Vault.releaseRoots, Vault.settled). orphanTree names the tree the
	// clock last read, by identity alone: a weak pointer, which holds
	// nothing of the tree, by which the clock skips a run on that very
	// tree that the listing does not count (lister.tickOrphansOn).
	// orphanRec is the record of the roots reported by the tree the clock's
	// next run takes as the one it last read (decision G2): the one it last
	// read (lastRead), or, until that run, the tree Open's listing started
	// from or the one a rebuild made (startFrom); it is kept only while
	// timers holds a spell, the one case in which that run reads it, and
	// holds no tree (rootRecord; decision G20, the main Claude session's
	// decision J74 of 2026-12-19, cause C2 of the memory profile of that
	// date, and its decision J80 of 2026-12-26, which put the record in
	// place of the tree). A rebuild lets go of both before its Builder runs
	// (forgetTree; decision G19). orphansDue and
	// orphansWhole are how many roots its last run found due for release,
	// and released by a whole full listing.
	// A change of orphans, of lastWhole after the clock went back, or of
	// those two counts sets listsDirty too.
	orphans                  map[tree.Root]int64
	orphanOver               int
	orphanSpell              int64
	lastWhole, lastTried     int64
	release                  releaseState
	releaseNext              *releaseState
	orphanTree               weak.Pointer[tree.Snapshot]
	orphanRec                *rootRecord
	orphansDue, orphansWhole int
}

// namedFile is a file of log/ read under its own name that is not in the
// seen set, or whose seen row was read under another name, or is not
// merged and opens under no key held (segSeenWaiting): its class
// (design 5.5), the key id that class rests on, and the keys epoch it was
// classified at (listSession.keys), since a class that rests on the keys
// held is read again once they change (segClass.keyBound); and, for a
// segment held for a newer format (F-036) or under a retired key (S4-2),
// its chain fields (segChain).
type namedFile struct {
	sig   fileSig
	class segClass
	key   [16]byte
	keys  uint64
	epoch uint64
	chain *segChain
}

// segChain is what a row of the listing keeps of a delivered segment held
// for a newer format (F-036) or waiting under a retired key (S4-2), beside
// its key id, which the row's key is: its chain fields, the device tag,
// sequence number and previous-segment hash of its authenticated body,
// which withholding reads (F-233; lister.withhold) and slice 6's walks will
// (the slice 4 plan's 2.3 and 4.9; the note of 2026-12-12 beside its
// sub-step 8). A row that keeps them counts chainCost more toward S4-11's
// budget (caps.go). Rows of no other class keep any: a segment waiting for
// its key keeps its body sealed, one refused or not authentic gives no
// field to trust, and one merged is the seen set's.
type segChain struct {
	tag  [16]byte
	seq  uint64
	prev [32]byte
}

// chainOf returns the chain fields of the opened segment seg, nil for nil.
func chainOf(seg *format.Segment) *segChain {
	if seg == nil {
		return nil
	}
	return &segChain{tag: seg.DeviceTag, seq: seg.Seq, prev: seg.Prev}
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
// epoch it was classified at, with the chain fields of a segment held for a
// newer format or under a retired key (segChain); an identification timers
// gave back after a restart has no class yet (segUnclassified).
type misnamedFile struct {
	sig   fileSig
	id    wire.ObjectID
	class segClass
	key   [16]byte
	keys  uint64
	epoch uint64
	chain *segChain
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
// within the budget, so an unchanged copy is not read again (design 5.4);
// and so does the first-seen time of each file of log/ not delivered or not
// ready, which F-188 has this device keep in its local state: each is one
// of the session's arrivals from the start, read at the first listing that
// lists its shard folder, and dropped only as any arrival is, by a listing
// that lists that folder whole without it or finds the folder gone (sweep),
// or that reads the file delivered, refuses it or finds it gone, so a
// restart while that folder cannot be listed keeps it (the owner's decision
// on question Q31 of the slice 4 plan's section 8, its choice (a); finding
// clock-restarts-at-restart-while-folder-unlisted). The first-seen times of
// shard folders that cannot be listed stay in timers alone, which a listing
// reads as it begins (lister.seen; notReady). The files it keeps so are
// kept within S4-10's share sh of unknown names beside keyUse, what the
// key files take of it (timers.go), the oldest first: what a session saved
// fits, unless the share is smaller now, when the newest go.
func newListSession(t *state.Timers, capBytes int, sh timerShares, keyUse shareUse) *listSession {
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
		farFailed:  map[string]bool{},
		withheld:   map[[16]byte]*withheldTag{},
		missing:    map[wire.ObjectID]int64{},
		waitKey:    map[wire.ObjectID]*keyWait{},
		waitRows:   true,
		readNeeds:  map[wire.ObjectID]readNeed{},
		segMissing: map[wire.ObjectID]int64{},
	}
	// The tags found withheld, and the packs found missing or short, keep
	// their first-seen times across a restart, as timers loaded them within
	// S4-10's shares of their kinds (sessionState.fitTimers).
	for _, w := range t.Withheld {
		ls.withheld[w.Tag] = &withheldTag{seq: w.Seq, first: w.FirstSeen}
	}
	for _, m := range t.DataMissing {
		ls.missing[m.ObjectID] = m.FirstSeen
	}
	// So do the segments waiting for a key (lister.waitForKeys).
	for _, w := range t.WaitingForKey {
		ls.waitKey[w.ObjectID] = &keyWait{key: w.KeyID, first: w.FirstSeen}
	}
	// So do the orphan roots, and the last whole full listing (orphans.go).
	ls.loadOrphans(t)
	for _, m := range t.Misnamed {
		if strings.HasPrefix(m.Name, "log/") {
			ls.putMisnamed(m.Name, &misnamedFile{sig: fileSig{size: int64(m.Size), mtime: m.ModTime}, id: m.ObjectID})
		}
	}
	// A kept arrival has no change signal and no next try, so the first
	// listing that lists its shard folder reads it (dueShards; handle).
	var kept []state.NotDeliveredFile
	for _, nd := range t.NotDelivered {
		if strings.HasPrefix(nd.Name, "log/") && !strings.HasSuffix(nd.Name, "/") {
			kept = append(kept, nd)
		}
	}
	slices.SortStableFunc(kept, func(a, b state.NotDeliveredFile) int { return cmp.Compare(a.FirstSeen, b.FirstSeen) })
	for _, nd := range kept {
		if sh.fits(nd.Name, ls.use, keyUse) {
			ls.putArriving(nd.Name, &arrival{firstSeen: nd.FirstSeen})
		}
	}
	return ls
}

// putArriving keeps a, a new arrival, for the file rel of log/, which takes
// its room in S4-10's share (use).
func (ls *listSession) putArriving(rel string, a *arrival) {
	ls.arriving[rel] = a
	ls.use.add(rel)
}

// dropArriving lets go of the arrival of the file rel of log/, if any, and
// of its room in the share.
func (ls *listSession) dropArriving(rel string) {
	if _, ok := ls.arriving[rel]; ok {
		delete(ls.arriving, rel)
		ls.use.sub(rel)
	}
}

// dropUnlisted lets go of the entry of the shard folder name, relative to
// the vault folder with a final "/", that could not be listed, and of its
// room in the share when it had a first-seen time of an unknown name.
func (ls *listSession) dropUnlisted(name string) {
	if a := ls.unlisted[name]; a != nil {
		delete(ls.unlisted, name)
		if a.firstSeen != 0 && !shardFolderEntry(name) {
			ls.use.sub(name)
		}
	}
}

// namedOf returns the entry of the file of log/ read under the name of the
// object id id, or nil.
func (ls *listSession) namedOf(id wire.ObjectID) *namedFile { return ls.named[id[0]][id] }

// setNamed sets the entry of the file of log/ read under the name of id,
// noting a change of what a wait for a key rests on (noteWaitRow).
func (ls *listSession) setNamed(id wire.ObjectID, n *namedFile) {
	if ls.named[id[0]] == nil {
		ls.named[id[0]] = map[wire.ObjectID]*namedFile{}
	}
	var old keyWaitRow
	if o := ls.named[id[0]][id]; o != nil {
		old = waitRowOf(id, o.class, o.key)
	}
	ls.named[id[0]][id] = n
	ls.noteWaitRow(old, waitRowOf(id, n.class, n.key))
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
	// budget of folders (Status.Overflow.ShardFolders).
	overSegments, overFolders int
	// overTimers counts the files of log/ that S4-10's share of unknown
	// names passed over, as the last listing of each shard folder counted
	// them, the shard folders of log/ and packs/ that cannot be listed and
	// keep no first-seen time past it, and the tags found withheld, the
	// packs found missing or short and the orphan roots past S4-10's shares
	// of their kinds (Status.Overflow.Timers).
	overTimers int
	// releasedUnread counts the orphan roots that the tree's release state
	// releases and that no whole full listing released (orphans.go;
	// Status.OrphansReleasedUnread).
	releasedUnread int
	// withheld holds the first-seen times of the tags withholding found
	// withheld (F-233; Status.Waiting.Withheld), and dataMissing those of
	// the packs found missing or short (design 5.7;
	// Status.Waiting.DataMissing), with missingData, those of them missing or
	// short for Limits.Grace that Status lists (Status.MissingData).
	withheld, dataMissing []time.Time
	missingData           []MissingDataFact
	// forKey and retiredKey hold the first-seen times of the segments
	// waiting for a key the device does not hold (F-187;
	// Status.Waiting.ForKey) and of those waiting under a retired key (S4-2;
	// Status.Waiting.RetiredKey), as the last listing found them
	// (lister.waitForKeys), shared with the facts of other listings while
	// they do not change (listSession.waitTimes), as withheld is.
	forKey, retiredKey []time.Time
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
// last full one, when the clock has gone back behind it, so a clock that
// went back does not put off the next full listing (design 6.4), and after
// a rebuild of the tree, which reads each seen segment at its correct name
// only, so that the listing finds the segments it could not read there,
// under another name or in a shard folder of another name (Vault.rebuild;
// decision G5). A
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
// At Open, when the seen set was empty as the listing began, a first sync's
// segments go to its Builder as each batch is saved (Vault.merge,
// buildFirst), which is finished once log/ is listed, before the sentinel
// judges, so that the presence checks of packs/ and the orphan clock read
// the tree it builds (finishFirst; the main Claude session's decision J80
// of 2026-12-26), as do an Open's whose step 7 took no cache and kept its
// rebuild's Builder open (buildAtOpen; decision J82 of 2026-12-27); a
// listing of log/ that stops leaves every row unmerged (dropFirst).
//
// Once log/ is listed, before packs/ is, the sentinel judges the seen set
// (lister.judge; the plan's 3.2 step 3, built in its sub-step 8), and its
// verdict is saved and shown at once (Vault.showVerdict): each shard folder
// of a seen row having been folded as its listing ended whole, or as the
// listing began when it was gone (foldShard), a row found missing as the
// listing went made the views it published after it report-only.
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
// save stops it as a store error does.
//
// Once both folders are listed, the orphan clock reads the tree (orphans.go;
// the plan's 3.2 step 8): a full listing during which no folder was stood in
// for counts as one that tried every shard folder, and as whole when it left
// none not ready and none past the budget of folders unlisted. Its release
// is merged once timers is saved (saveListing). It reports whether it
// published a view.
func (v *Vault) listFolder(ctx context.Context, now time.Time, atOpen bool, aside map[store.Kind]bool) (bool, error) {
	ls := v.list
	full := atOpen || ls.fullNext && len(aside) == 0 || now.Before(ls.lastFull) || !now.Before(ls.lastFull.Add(v.o.Limits.FullListing))
	ls.epoch++
	// A segment S4-7 kept out of the merge counts until S4-7 has ended
	// (keptOut), a listing meanwhile perhaps not listing its folder.
	if !v.ss.durableBad {
		ls.keptOut = false
	}
	current := v.currentKeys()
	ls.noteKeys(v.ring, current)
	l := &lister{
		ctx: ctx, v: v, s: v.s, ls: ls, now: now, full: full, atOpen: atOpen, fullEvery: v.o.Limits.FullListing,
		seen: v.ss.firstSeenOf("log/", "packs/"), ring: v.ring, current: current, set: v.seen, ss: v.ss,
		keysAside: aside[store.KindKey],
		budget:    v.o.batchBound(), pending: map[wire.ObjectID]*pendingSeg{}, ups: map[wire.ObjectID]rowUpdate{},
		goneFirst: 2*ls.bytes > ls.capBytes, folderBytes: v.o.tableCaps().folderBytes,
		whole: map[string]bool{},
	}
	l.due = ls.dueShards(now)
	// What Read found missing since the last refresh is checked from now
	// (presence.go).
	l.takeFound()
	// What a listing that stopped or failed part way marked found counts no
	// more: rowHere is folded only at the end of a folder listed whole, and
	// rowCopyNow and rowOverNow only at the end of a full listing
	// (foldShard, endCopies).
	marks := rowHere
	if full {
		marks |= rowCopyNow | rowOverNow
		// So for the marks of this device's own segments (markOver): what
		// each records is the last full listing's from now.
		v.ss.own.startFull()
	}
	v.seen.each(func(r *seenRow) { r.flags &^= marks })
	// No first sync's Builder outlives Open's listing, whichever way it
	// ends (dropFirst; firstsync.go).
	defer v.dropFirst()
	for _, kind := range listedKinds {
		if aside[kind] {
			continue
		}
		err := l.list(kind)
		if kind == store.KindSegment {
			// What the listing of log/ identified under other names is
			// Read's from now, also when the listing stopped part way
			// (publishCopies).
			l.v.publishCopies()
			// A first sync's tree is built once the listing of log/ ends,
			// before the sentinel, the presence checks and the orphan
			// clock read the tree (finishFirst; the main Claude session's
			// decision J80 of 2026-12-26), and so is the tree of an Open
			// that took no cache (decision J82 of 2026-12-27); the
			// segments of location-0x03 entries that its kept heads name
			// are then the ones to check, their times kept (needSegs).
			if err == nil {
				start := l.v.tree
				if err = l.v.finishFirst(); err == nil && l.v.tree != start {
					l.needSegs(l.v.tree)
				}
			}
		}
		if err != nil {
			return l.published, err
		}
		if kind == store.KindSegment {
			// The sentinel's verdict, once log/ is listed (the plan's 3.2
			// step 3), before packs/ is, saved and shown at once
			// (showVerdict): a refresh whose listing of packs/ fails still
			// judges the seen set, keeps the first-missing times and shows
			// the verdict.
			if full {
				l.endCopies()
			}
			l.judge()
			l.withhold()
			l.waitForKeys()
			shown, err := l.v.showVerdict(l.atOpen)
			l.published = l.published || shown
			if err != nil {
				return l.published, err
			}
		}
	}
	if full {
		ls.lastFull = now
	}
	ls.fullNext = len(aside) > 0 || ls.fullNext && !full
	// The orphan clock (orphans.go): a full listing during which no folder
	// was stood in for tried every shard folder, and it may be whole; the
	// clock then reads the tree the listing merged into.
	counted := full && len(aside) == 0
	l.countListing(counted)
	l.tickOrphans(counted)
	return l.published, nil
}

// saveTimers saves timers, when what the listing holds of log/ and packs/
// changed and timers is not of a newer schema (design 6.1; S4-7 leaves
// timers written), and then the sentinel/xx file of each shard of the seen
// set whose first-missing times changed (sentinel.save), each written only
// then, so a save that changes one row's time writes one shard's file (the
// note of 2026-12-14 beside the plan's question Q31). A listing saves them
// with each batch, before the batch's first published step (design 5.3
// step 9), so a failed save stops the refresh before it publishes a view
// showing the batch; and once it ends (saveListing), after the sentinel's
// verdict. The next listing saves what a failed save left. Each kind of
// timers keeps to S4-10's shares (timers.go): the files and folders of log/
// and packs/ as the listing takes them, the identifications of misnamed
// files as listSession.timers does, the key files as noteKeyFiles does,
// and every other kind as fitTimers cuts it, so no save passes state's caps
// (state.ErrOverCap). Timers and the sentinel's files are saved under one
// hold of the bound of history queries (holdBound; the main Claude
// session's decision J26 of 2026-12-15).
func (v *Vault) saveTimers() error {
	defer v.holdBound()()
	sh := v.o.timerShares()
	t, changed := v.list.timers(v.ss.timers, sh)
	t, cut := v.ss.fitTimers(t, sh)
	if (changed || cut || v.ss.timersCutUnsaved) && !v.ss.timersNewer {
		if err := v.ss.dir.SaveTimers(t); err != nil {
			return failed(fmt.Errorf("engine: saving timers: %w", err), false)
		}
		v.ss.timersCutUnsaved = false
	}
	v.ss.timers = t
	v.list.listsDirty = false
	return v.sent.save(v.ss.dir, v.seen)
}

// noteKeyFiles gives the key files of rows listed but not delivered, or
// not ready, their first-seen times in a session (sessionState.noteKeyFiles),
// with the key files the session's anchors records and what the listing
// session's files and folders take of S4-10's share of unknown names.
func (v *Vault) noteKeyFiles(rows []keyRow, now time.Time) error {
	return v.ss.noteKeyFiles(rows, now, recordedOf(v.anchors), v.o.timerShares(), v.list.use)
}

// saveListing saves timers once a listing ends (saveTimers); then merges the
// release state the orphan clock decided, publishing the view but at Open
// (Vault.releaseRoots; orphans.go); and then publishes what Status reports
// of the listing, with the packs missing or short for Limits.Grace at now,
// the listing's time (missingData), and the roots that the release state
// releases and that no whole full listing released, so that the facts
// Status reports change only once state holds what they rest on (design
// 6.3), and the view shows what Status counts. A failed merge of the release
// state still publishes those facts, of the release state the tree keeps,
// before it returns its error. It reports whether it published a view.
func (v *Vault) saveListing(now time.Time, atOpen bool) (published bool, err error) {
	if err := v.saveTimers(); err != nil {
		return false, err
	}
	published, err = v.releaseRoots(atOpen)
	f := v.list.facts(v.currentKeys())
	f.missingData = v.missingData(now)
	f.releasedUnread = v.list.releasedUnread(v.o.Limits)
	v.lfacts.Store(f)
	return published, err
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
// first-seen time for each file of log/ not delivered or not ready
// (ls.arriving), those that timers held as the session began among them
// until a listing drops them as it drops any arrival (newListSession), and
// for each shard folder of either that cannot be listed now, named relative
// to the vault folder with a final "/", so no file's name is the same
// [judgement: timers.NotDelivered names files, and F-188's clock is the
// same for a folder]; and the identifications of the misnamed files of log/
// that fit sh's share of timers.Misnamed, those of the least names, until
// the next does not fit (timers.go), the session keeping the others;
// each in name order after the entries of other folders, which are kept as
// t holds them; and, once they changed (listsDirty), the tags withholding
// found withheld, in byte order of tag, the packs found missing or short,
// and the segments waiting for a key, in byte order of object id, and the
// orphan clock's times, the orphan roots in byte order of node and parent
// id, the last whole full listing and the start of the spell of roots past
// the share (orphans.go). It returns t itself, and false, when the entries
// of log/ and packs/, and those lists, are those t holds.
func (ls *listSession) timers(t *state.Timers, sh timerShares) (*state.Timers, bool) {
	inLog := func(name string) bool { return strings.HasPrefix(name, "log/") }
	listed := func(name string) bool { return inLog(name) || strings.HasPrefix(name, "packs/") }
	firsts := map[string]int64{}
	for rel, a := range ls.arriving {
		firsts[rel] = a.firstSeen
	}
	for rel, a := range ls.unlisted {
		if a.firstSeen != 0 {
			firsts[rel] = a.firstSeen
		}
	}
	var nd []state.NotDeliveredFile
	for _, rel := range slices.Sorted(maps.Keys(firsts)) {
		nd = append(nd, state.NotDeliveredFile{Name: rel, FirstSeen: firsts[rel]})
	}
	var mis []state.MisnamedFile
	var misUse shareUse
	for _, rel := range slices.Sorted(maps.Keys(ls.misnamed)) {
		if !sh.fitsMisnamed(rel, misUse) {
			break
		}
		misUse.add(rel)
		m := ls.misnamed[rel]
		mis = append(mis, state.MisnamedFile{Name: rel, Size: uint64(m.sig.size), ModTime: m.sig.mtime, ObjectID: m.id})
	}
	if !ls.listsDirty && slices.Equal(nd, slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return !listed(f.Name) })) &&
		slices.Equal(mis, slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return !inLog(m.Name) })) {
		return t, false
	}
	out := *t
	out.NotDelivered = append(slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return listed(f.Name) }), nd...)
	out.Misnamed = append(slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return inLog(m.Name) }), mis...)
	if ls.listsDirty {
		out.Withheld = make([]state.WithheldTag, 0, len(ls.withheld))
		for _, tag := range slices.SortedFunc(maps.Keys(ls.withheld), func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }) {
			w := ls.withheld[tag]
			out.Withheld = append(out.Withheld, state.WithheldTag{Tag: tag, Seq: w.seq, FirstSeen: w.first})
		}
		out.DataMissing = ls.missingTimers()
		out.WaitingForKey = ls.waitTimers()
		out.OrphanRoots = ls.orphanTimers()
		out.LastFullListing, out.OrphanOverflowSince = ls.lastWhole, ls.orphanSpell
	}
	return &out, true
}

// merged reports whether the last listing left nothing of log/ waiting
// (Status.Merged): no file of log/ not delivered or not ready (arriving),
// no segment waiting for its key or under a retired key (waitKey, and
// waitOver past S4-10's share of their kind), no file past the caps of
// S4-11 (over, overFar), which keeps no row, so that the listing cannot tell
// what it waits for, a file not delivered past S4-10's share of unknown
// names among them, no shard folder of log/ that could not be listed,
// within the budget of folders (unlisted) or past it, as the last full
// listing found them (farUnlisted), and no delivered segment that S4-7
// kept out of the merge (keptOut; the main Claude session's decision J62
// of 2026-12-19). A segment held for a newer format (F-036) is the facts'
// to count, under a current key (listSession.facts), which
// Vault.refreshFolder reads.
func (ls *listSession) merged() bool {
	if len(ls.arriving) > 0 || len(ls.waitKey) > 0 || ls.waitOver > 0 || ls.farUnlisted || ls.overFar.files > 0 || ls.keptOut {
		return false
	}
	for _, o := range ls.over {
		if o.files > 0 {
			return false
		}
	}
	for name := range ls.unlisted {
		if strings.HasPrefix(name, kindFolder(store.KindSegment)) {
			return false
		}
	}
	return true
}

// facts returns what Status reports of the listing, with current the keys
// current now: the files refused by F-028 or F-030, one count per file, and
// the segments held under F-036 under a current key, one count per object
// id however many copies hold it (F-021), but past the budget of S4-11,
// where each file counts, its object id being kept nowhere [judgement]; the
// files counted past that budget; and what is past S4-10's share of unknown
// names, and of the kinds the listing fills, which keeps no first-seen time
// (timers.go).
func (ls *listSession) facts(current map[[16]byte]bool) *listFacts {
	f := &listFacts{}
	for _, a := range ls.arriving {
		f.notDelivered = append(f.notDelivered, time.Unix(0, a.firstSeen))
	}
	for _, a := range ls.unlisted {
		if a.firstSeen == 0 {
			f.overTimers++
			continue
		}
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
		f.overTimers += o.timers
	}
	f.overSegments += ls.overFar.files
	f.newerFiles += ls.overFar.newer
	f.held += ls.overFar.held
	f.overTimers += ls.overFar.timers + ls.withheldOver + ls.orphanOver
	if ls.withheldTimes == nil && len(ls.withheld) > 0 {
		ls.withheldTimes = make([]time.Time, 0, len(ls.withheld))
		for _, w := range ls.withheld {
			ls.withheldTimes = append(ls.withheldTimes, time.Unix(0, w.first))
		}
	}
	f.withheld = ls.withheldTimes
	f.dataMissing = ls.missingFirsts()
	for b := range ls.missingOver {
		f.overTimers += ls.missingOver[b] + ls.segOver[b]
	}
	if ls.waitTimes == nil {
		wt := &keyWaitTimes{}
		for _, w := range ls.waitKey {
			if w.retired {
				wt.retiredKey = append(wt.retiredKey, time.Unix(0, w.first))
			} else {
				wt.forKey = append(wt.forKey, time.Unix(0, w.first))
			}
		}
		ls.waitTimes = wt
	}
	f.forKey, f.retiredKey = ls.waitTimes.forKey, ls.waitTimes.retiredKey
	f.overTimers += ls.waitOver
	for _, n := range ls.farFolders {
		f.overFolders += n
	}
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
	// folders. stick is set while the listing leaves the files that no row
	// keeps in that folder unread, between full listings, as its last
	// listing counted files past the budget (folderListing.stick; S4-11's
	// rule as written); exempt is set while handle reads, under stick, the
	// file at a seen row's correct name whose size or time differs from the
	// row's, which overflow then does not count, stick's record counting the
	// folder's files as its last listing did. goneFirst is set when the
	// budget was more than half used as the listing began, so that a shard
	// folder holding rows of it is surveyed first, and the rows of the files
	// gone from it dropped before its new files are read (dropGone).
	// folderBytes is the budget of folders (tableCaps.folderBytes).
	over        *shardOver
	stick       bool
	exempt      bool
	goneFirst   bool
	folderBytes int
	// whole names the shard folders of log/ that this listing listed whole
	// so far, and allWhole is set once it listed every shard at once
	// (listWhole), so the sentinel counts gone the entries of the files they
	// no longer hold before the listing sweeps them (stale). idx is what the
	// listing knows of the places it could not read (places), built once it
	// is needed and added to as the listing goes, and nameBuf a buffer in
	// which the sentinel builds the names it looks up.
	whole    map[string]bool
	allWhole bool
	idx      *places
	nameBuf  []byte
	// farUnread is set once the listing could not list a shard folder past
	// the budget of folders, so it is not whole for the orphan clock
	// (countListing).
	farUnread bool
	// markWhole says, once a full listing of log/ through store.ShardTimer
	// has listed every shard folder, whether it listed a shard folder of
	// log/ whole or found it gone, for the own marks (ownWhole): the test by
	// which the listing sweeps a folder's entries (list).
	markWhole func(shard string) bool
	// needs is what the listing of packs/ checks of the packs kept heads
	// name (packNeeds), taken once it is first needed; segFound marks each
	// segment of listSession.segNeeds that the listing of log/ found at its
	// correct name, nil while it checks none (lister.startSegs); and
	// segChecked what the check of each shard's segments found
	// (lister.checkSegs).
	needs      *packNeeds
	segFound   []bool
	segChecked [256]uint8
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
// update of a row costs [judgement: its change signal and its place in the
// batch's map].
func pendingCost(rel string) int { return 320 + len(rel) }

const upCost = 96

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
// name (F-013, F-014), and of the others within the budget of folders,
// tableCaps.folderBytes as folderCost counts them, none being kept for the
// seen set's rows, which record their correct names only (the slice 4
// plan's question Q29, (b), as the owner decided on 2026-12-13): first those
// it kept before, which keep their place, then new ones, each in name order,
// until the first that does not fit, which and every folder after it are
// past the budget [judgement: the choice that the listing makes while it
// holds the budget's worth of folders, where it took before every folder
// that fits, in name order, which needs every name at once; the two differ
// only where names of other lengths follow the first that does not fit]. A
// folder kept before keeps its place until it goes, until a listing of it
// stops with an error, which leaves it no time, after which the next listing
// takes it again in name order as it does a new folder, or until the folders
// kept before it in name order leave it no room [judgement]. The folders
// past the budget keep nothing, are counted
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
// of S4-11 has, between full listings, its files that no row keeps left
// unread, a new one among them, and counted as that listing counted them
// (folderListing.stick): S4-11's rule as written, "read again only at each
// full listing and when the keys held change", which the owner chose on the
// slice 4 plan's question Q28 on 2026-12-13, its option (b), so a new
// segment that lands in such a folder waits until the next full listing.
// When the budget was more than half used as the listing began, a shard
// folder that holds rows of it is listed twice: first to survey its files
// (survey), and the rows of the files gone from it are dropped before any
// shard folder's files are read (dropGone), so files that replace them are
// not counted past the budget (findings refused-ids-past-s4-11-budget and
// refused-ids-outside-budget of the review of slice 4's part B1)
// [judgement: under half used, the budget holds room for every row again,
// so a shard's files replaced one for one fit with its old rows still kept,
// and a listing is not doubled].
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
	if kind == store.KindSegment {
		l.startSegs()
	}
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
	// A listing that is not full lists no folder past the budget of folders,
	// so one of log/ whose name begins with a shard name that changed since
	// the last full listing may hold a file no listing has named: each own
	// segment of that byte counts such a folder as a place until the next
	// full listing (farDoubt; decision J99 of 2026-12-31, point 1). Set
	// before any folder is listed, so a listing that stops part way sets it
	// too.
	if kind == store.KindSegment && !l.full {
		for b, p := range fl.farPrefixPrint {
			if p != ls.farPrefixAtFull[b] {
				ls.farDoubt[b] = true
			}
		}
	}
	// What the session kept of the shard folders that have gone, as while
	// the device was off, goes; the packs of those of packs/ are checked as
	// missing (endPacks).
	gone := map[string]bool{}
	maps.DeleteFunc(last, func(shard string, _ int64) bool {
		if fl.there(shard) {
			return false
		}
		if kind == store.KindPack && isShardName(shard) {
			gone[shard] = true
		}
		return true
	})
	for name := range ls.unlisted {
		if strings.HasPrefix(name, kindFolder(kind)) && !fl.there(shardOf(name)) {
			ls.dropUnlisted(name)
		}
	}
	if kind == store.KindSegment {
		maps.DeleteFunc(ls.over, func(shard string, _ *shardOver) bool { return !fl.there(shard) })
		maps.DeleteFunc(ls.recheck, func(shard string, _ bool) bool { return !fl.there(shard) })
		if l.full {
			ls.overFar = shardOver{}
		}
		// The shard folders of seen rows that have gone, as the folder list
		// shows before any folder is listed, lose their files' entries now,
		// and are folded now, so the provisional verdict covers their rows
		// before the first batch is published; but one beside which another
		// folder's name begins with its shard name, as a sync client's
		// "<xx> (1)" does, which could hold its files, is folded once every
		// folder is listed, below (the main Claude session's decision D4).
		l.sweep(kind, func(shard string) bool { return !fl.there(shard) })
		for b := range l.set.shards {
			if len(l.set.shards[b].rows) > 0 && !fl.there(shardNames[b]) && !fl.prefixed[b] {
				l.foldShard(byte(b), false, true)
			}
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
			if err := l.surveyShard(fl, shard); err != nil {
				return err
			}
		}
		if l.full {
			for _, shard := range slices.Sorted(maps.Keys(ls.rowsIn)) {
				if fl.kept(shard) || !fl.there(shard) {
					continue
				}
				if err := l.surveyShard(fl, shard); err != nil {
					return err
				}
			}
		}
	}
	if len(fl.surveys) > 0 {
		l.dropGone(func(shard string) bool { return fl.surveys[shard] })
	}
	for _, shard := range shards {
		if !l.listNow(kind, shard, fl.times[shard], last, false) {
			if kind == store.KindSegment && isShardName(shard) {
				// The sentinel marks the rows of a shard folder this
				// listing passes without listing it, as of one it lists
				// (markShard).
				l.markShard(shardByte(shard))
			}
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
	if kind == store.KindSegment {
		// What a full listing found of the folders past the budget of
		// folders is the sentinel's from now, the late folds below included;
		// and which folders it listed whole, or found gone, is the own marks'
		// (endCopies).
		if l.full {
			ls.farFailed, ls.farFailedPrefix, ls.farUnlisted = fl.farFailed, fl.farFailedPrefix, fl.farAny
			l.markWhole = func(shard string) bool { return fl.listedWhole(shard) || !fl.there(shard) }
			// This full listing listed the folders past the budget of
			// folders: their fingerprints are the ones later listings compare
			// with, and a byte's doubt ends where it listed each of that
			// byte's folders whole (farDoubt; decision J99, points 1 and 2).
			ls.farPrefixAtFull = fl.farPrefixPrint
			for b := range ls.farDoubt {
				if !fl.farFailedPrefix[b] {
					ls.farDoubt[b] = false
				}
			}
		}
		// A shard folder of log/ that has gone holds no segment waiting for
		// a key (lister.waitForKeys), nor any segment of a location-0x03
		// entry (endSegs).
		for b, shard := range shardNames {
			if !fl.there(shard) {
				ls.logListed[b] = true
			}
		}
		l.endSegs(fl.there)
		for b := range l.set.shards {
			if fl.prefixed[b] && len(l.set.shards[b].rows) > 0 && !fl.there(shardNames[b]) {
				l.foldShard(byte(b), false, true)
			}
		}
	}
	if kind == store.KindPack {
		l.endPacks(fl.there, gone)
	}
	ls.farFolders[kind] = fl.far
	if l.v.o.countFolders != nil {
		l.v.o.countFolders(folderCounts{kind: kind, peak: fl.peak, kept: len(fl.times), far: fl.far, print: fl.farPrint})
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
		failed, err = l.listShard(fl.kind, shard, far, fl.stick(shard, far))
		if err != nil {
			return err
		}
	}
	switch {
	case failed != nil && far:
		l.farUnread, fl.farAny = true, true
		if fl.refs[shard] {
			fl.farFailed[shard] = true
		}
		if b, ok := shardPrefix(shard); ok {
			fl.farFailedPrefix[b] = true
		}
	case failed != nil:
		l.notReady(fl.kind, shard, fl.times[shard])
	}
	return l.endShard(func() {
		if failed == nil && !far {
			fl.last[shard] = fl.times[shard].UnixNano()
			// A folder that was not ready leaves the unlisted folders only
			// now, once its listing ended whole and its batch is saved, as
			// its time is kept; the files in it that the listing found not
			// delivered or not ready each keep a first-seen time of their
			// own (arrive).
			l.ls.dropUnlisted(folderName(fl.kind, shard))
			fl.listed[shard] = true
		}
		if fl.kind == store.KindPack && isShardName(shard) {
			// The packs of the folder's shard are checked once it is listed,
			// whole or not (presence.go).
			l.checkPacks(shardByte(shard), failed == nil)
		}
		if fl.kind == store.KindSegment {
			// The sentinel looks at the rows of the folder's shard once its
			// batch is saved, so a segment the batch admitted at its correct
			// name counts as found there when the folder is listed whole;
			// when its listing failed part way, nothing it found at a seen
			// row's correct name counts, the batch's admitted rows included,
			// and the rows keep what the folder's last whole listing found
			// (foldShard).
			if failed == nil {
				l.whole[shard] = true
			}
			if isShardName(shard) {
				l.foldShard(shardByte(shard), failed == nil, false)
				l.ls.logListed[shardByte(shard)] = l.ls.logListed[shardByte(shard)] || failed == nil && !far
				// The segments of location-0x03 entries of the folder's shard
				// are checked once it is listed, whole or not (presence.go).
				l.checkSegs(shardByte(shard), failed == nil)
			}
		}
	})
}

// listWhole lists every shard folder of kind at once, for a store without
// store.ShardTimer (list): of log/, surveyed first when the budget of S4-11
// is more than half used and holds rows, and with the files that no row
// keeps left unread between full listings when its last listing counted
// files past that budget, as a shard folder is.
func (l *lister) listWhole(kind store.Kind) error {
	var stick *shardOver
	if kind == store.KindSegment {
		fl := &folderListing{l: l, kind: kind, surveys: map[string]bool{}, failed: map[string]error{}}
		if err := l.surveyShard(fl, ""); err != nil {
			return err
		}
		if failed := fl.failed[""]; failed != nil {
			return fmt.Errorf("engine: listing %v/: %w", kind, failed)
		}
		if fl.surveys[""] {
			l.dropGone(func(string) bool { return true })
		}
		stick = fl.stick("", false)
	}
	failed, err := l.listShard(kind, "", false, stick)
	switch {
	case err != nil:
		return err
	case failed != nil:
		return fmt.Errorf("engine: listing %v/: %w", kind, failed)
	}
	if err := l.endShard(func() {
		if kind == store.KindSegment {
			l.allWhole = true
			for b := range l.set.shards {
				l.foldShard(byte(b), true, false)
			}
			for b := range l.ls.logListed {
				l.ls.logListed[b] = true
				l.checkSegs(byte(b), true)
			}
		}
	}); err != nil {
		return err
	}
	if kind == store.KindPack {
		// Every shard folder of packs/ was listed whole at once.
		for b := range 256 {
			l.checkPacks(byte(b), true)
		}
		l.endPacks(func(string) bool { return true }, nil)
	} else {
		l.endSegs(func(string) bool { return true })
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
// that it could not list is (farFailed). last are the times the session
// keeps; and, of log/, it holds the shard folders surveyed, the store's
// failures to list a folder that a survey met, and the folders kept that it
// listed whole (listed).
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
	surveys           map[string]bool
	failed            map[string]error
	listed, farFailed map[string]bool
	// prefixed marks, of log/, each first byte of an object id whose shard
	// name begins the name of a folder of the list that is not a shard name,
	// within the budget of folders or past it; and farFailedPrefix each one
	// whose shard name begins the name of a folder past that budget that this
	// listing could not list (the sentinel's renamed folders).
	prefixed, farFailedPrefix [256]bool
	// farAny: this listing could not list a folder past the budget of
	// folders, whatever the session keeps of it.
	farAny bool
	// farPrefixPrint holds, of log/, for each first byte, the fingerprint
	// of the folders past the budget of folders whose names begin with its
	// shard name (past; listSession.farPrefixAtFull).
	farPrefixPrint [256]uint64
}

// newFolderListing returns the folder listing of kind, the times the
// session keeps being last, with the names of the shard folders of kind the
// session keeps anything of (refs).
func (l *lister) newFolderListing(kind store.Kind, last map[string]int64) *folderListing {
	fl := &folderListing{
		l: l, kind: kind, last: last, budget: l.folderBytes, room: l.folderBytes, times: map[string]time.Time{},
		refs: map[string]bool{}, present: map[string]bool{},
		surveys: map[string]bool{}, failed: map[string]error{}, listed: map[string]bool{}, farFailed: map[string]bool{},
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
		// The folders the own marks record, so that a full listing can tell
		// one it could not list, past the budget of folders too, from one
		// listed whole or gone (lister.markWhole).
		l.v.ss.own.markFolders(func(f string) { fl.refs[f] = true })
	}
	return fl
}

// note takes the shard folder shard, whose time the store gives as t now:
// a folder of a shard name is kept; one kept before is kept for now (settle
// decides), and leaves the new folders the less room; a new one is offered to the
// budget's choice (offer), but for one whose name, as timers would keep it
// while it is not ready, is longer than state's cap on a name
// (state.MaxName), which is past the budget whatever its room.
func (fl *folderListing) note(shard string, t time.Time) error {
	if b, ok := shardPrefix(shard); ok && !isShardName(shard) {
		fl.prefixed[b] = true
	}
	_, before := fl.last[shard]
	if !before {
		_, before = fl.l.ls.unlisted[folderName(fl.kind, shard)]
	}
	switch {
	case isShardName(shard):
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
// folders, in far and farPrint, and of log/, when its name begins with a
// shard name, which it is not, a folder past the budget never being one, in
// that byte's farPrefixPrint; and notes that it is there when the session
// keeps anything of it (refs).
func (fl *folderListing) past(shard string, t time.Time) {
	fl.far++
	p := sigPrint(shard, 0, t.UnixNano())
	fl.farPrint ^= p
	if b, ok := shardPrefix(shard); ok && fl.kind == store.KindSegment {
		fl.farPrefixPrint[b] ^= p
	}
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
		if !isShardName(shard) {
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
		fl.l.ls.dropUnlisted(folderName(fl.kind, shard))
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
// now: a shard name, or one within the budget of folders.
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

// stick returns what the last listing of the shard folder shard of log/, ""
// for every shard at once, counted past the budget of S4-11 when this
// listing leaves the files that no row keeps in it unread and counts them as
// that listing did: at a listing that is not full, of a folder within the
// budget of folders (not far), none of whose files past the budget rests on
// keys held that have changed since, and in which no merge since could not
// read the file of a seen row (recheck). Those files are then not read
// again whatever changed among them, a file that a writer added and a new
// segment of another device included, which wait for the next full listing:
// S4-11's rule as written (the slice 4 plan's 5.7 and R8), "read again only
// at each full listing and when the keys held change", as the owner decided
// on the plan's question Q28 on 2026-12-13, its option (b), in place of the
// count and fingerprint that read them all again once a file that no row
// keeps arrived (finding pastcap-reread-when-new-file-arrives-residual of
// the third fix round of the review of slice 4's part B1). nil otherwise,
// when the listing reads them.
func (fl *folderListing) stick(shard string, far bool) *shardOver {
	l := fl.l
	o := l.ls.over[shard]
	recheck := l.ls.recheck[shard]
	if shard == "" {
		recheck = len(l.ls.recheck) > 0
	}
	if far || l.full || recheck || o == nil || o.files == 0 || o.keyBound && o.keys != l.ls.keys {
		return nil
	}
	return o
}

// surveyShard surveys the shard folder shard of log/, "" for every shard at
// once, that the listing lists, when the budget of S4-11 was more than half
// used as the listing began and the folder holds rows of it, so that the
// rows of its files that have gone are dropped first (dropGone). A store's
// failure to list the folder is kept, so that the listing counts the folder
// as one it could not list.
func (l *lister) surveyShard(fl *folderListing, shard string) error {
	rows := l.ls.rowsIn[shard] > 0
	if shard == "" {
		rows = l.ls.rows() > 0
	}
	if !l.goneFirst || !rows {
		return nil
	}
	failed, err := l.survey(shard)
	switch {
	case err != nil:
		return err
	case failed != nil:
		fl.failed[shard] = failed
	default:
		fl.surveys[shard] = true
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
	return l.listEachWith(kind, shard, fn, nil)
}

// listEachWith is listEach that also gives hidden, when it is set and the
// store names hidden files (store.HiddenLister), the name, relative to the
// kind's folder as an Item is named, of each regular file whose name begins
// with "." that the listing meets, which no reader considers as a vault
// object (F-016, F-017) and which the store neither opens nor sizes; a
// store without it names none. The listings of log/'s segments and a
// commit's own listing of a shard folder of log/ give it (hiddenOwn,
// Vault.listLine), so that a hidden placeholder of one of this device's own
// segments counts as a place that could hold it (the owner's answer to the
// slice 5 plan's question P-35, its addition, decision J98; decision J99 of
// 2026-12-31, point 3).
func (l *lister) listEachWith(kind store.Kind, shard string, fn func(store.Item) error, hidden func(name string)) error {
	each := func(items []store.Item) error {
		for _, it := range items {
			if err := fn(it); err != nil {
				return &listFailure{err}
			}
		}
		return nil
	}
	if hl, ok := l.s.(store.HiddenLister); ok && hidden != nil {
		return hl.ListEachHidden(l.ctx, kind, shard, each, func(name string) error {
			hidden(name)
			return nil
		})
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
// before listShard handles its files: it reads no file, and marks with the
// listing's epoch each entry the listing keeps of a file it lists (kept),
// so that dropGone can tell the files gone from the folder. It stops between
// two files once the listing's context or the session has ended, as
// listShard does. The store's own failure to list the folder is returned as
// failed.
func (l *lister) survey(shard string) (failed, err error) {
	failed = l.listEach(store.KindSegment, shard, func(it store.Item) error {
		if err := l.v.ended(l.ctx); err != nil {
			return err
		}
		rel := "log/" + it.Name
		id, fits := segmentNamed(rel)
		l.kept(rel, sigOf(it), id, fits)
		return nil
	})
	var lf *listFailure
	switch {
	case failed == nil:
		return nil, nil
	case errors.As(failed, &lf):
		return nil, lf.err
	}
	if err := l.v.ended(l.ctx); err != nil {
		return nil, err
	}
	return failed, nil
}

// kept reports whether the listing keeps an entry of the file rel of log/
// listed with the change signal sig, whose name fits F-014 for the object
// id id when fits is set, and marks it with the listing's epoch: a file not
// delivered or not ready; one at the correct name of a merged row of the
// seen set, at the size and time the row records; or one that a row of the
// budget of S4-11 keeps, by object id under its own name, or by name. A file
// kept by none is new, past that budget, or of a row of the seen set that a
// listing reads again (handle).
func (l *lister) kept(rel string, sig fileSig, id wire.ObjectID, fits bool) bool {
	cur := l.ls.epoch
	if a := l.ls.arriving[rel]; a != nil {
		a.epoch = cur
		return true
	}
	if fits {
		if r := l.set.row(id); r != nil && !r.unmerged() && r.matches(sig) {
			return true
		}
		if n := l.ls.namedOf(id); n != nil {
			n.epoch = cur
			return true
		}
		return false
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
// last listing counted past that budget, the files that no row keeps are
// left unread, a new one among them, and counted as stick counted them
// (folderListing.stick; S4-11's rule as written). Of log/, the names of its
// hidden files go to hiddenOwn as the store gives them (listEachWith),
// never through handle, so that S4-10's share, S4-11's budget and stick do
// not apply to them.
func (l *lister) listShard(kind store.Kind, shard string, far bool, stick *shardOver) (failed, err error) {
	handle := l.segment
	var hidden func(string)
	var before *shardOver
	if kind == store.KindPack {
		handle = l.pack
	} else {
		hidden = l.hiddenOwn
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
	failed = l.listEachWith(kind, shard, handle, hidden)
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
// (arrive). A folder of a shard name always keeps its time, a protected
// clock of S4-10 (timers.go), for F-188's count; one of another name, an
// unknown name, takes a time only while it fits the share, and keeps its
// entry without one otherwise, Status counting it in Overflow.Timers, until
// a try finds room. The sentinel reads the entry, with a time or without
// (foldersOut), never the time.
func (l *lister) notReady(kind store.Kind, shard string, t time.Time) {
	name := folderName(kind, shard)
	a := l.ls.unlisted[name]
	if a == nil {
		a = &arrival{}
		l.ls.unlisted[name] = a
	}
	if a.firstSeen == 0 {
		protected := isShardName(shard)
		if protected || l.v.o.timerShares().fits(name, l.ls.use, l.ss.keyUse) {
			first := l.now.UnixNano()
			if seen, ok := l.seen[name]; ok && seen <= first {
				first = seen
			}
			a.firstSeen = max(first, 1)
			if !protected {
				l.ls.use.add(name)
			}
		}
	}
	l.backOff(a, fileSig{mtime: t.UnixNano()})
	l.addFolder(name)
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
	if err := l.saveHeld(); err != nil {
		return err
	}
	if commit != nil {
		commit()
	}
	return l.mergeBatch()
}

// holdBound holds the bound of history queries (Vault.bound) while the
// batch is saved, when it holds anything to save, and returns what ends the
// hold: under decision Q3 no derived set of a query stands beside a batch's
// saves (the slice 4 plan's note of 2026-12-12 beside 2.2). One hold covers
// the batch's saves (heldDir would hold each); its merge holds the bound
// for each step, not while it reads the step's segments (Vault.merge; the
// main Claude session's decision J26 of 2026-12-15).
func (l *lister) holdBound() (release func()) {
	if len(l.pending) == 0 && len(l.ups) == 0 {
		return func() {}
	}
	return l.v.holdBound()
}

// saveHeld saves the batch (saveBatch) under the bound's hold (holdBound).
func (l *lister) saveHeld() error {
	defer l.holdBound()()
	return l.saveBatch()
}

// flush saves the batch, merges it and drops it, in the middle of a shard
// folder once the batch holds its budget.
func (l *lister) flush() error {
	if err := l.saveHeld(); err != nil {
		return err
	}
	return l.mergeBatch()
}

// saveBatch saves the batch in the plan's 3.5 order (design 5.3 step 9;
// 6.3): the facts files of its fresh segments were written as each was
// admitted; then their rows and the updates of rows in their seen/xx files,
// then seen/tags (saveFresh); then timers (saveTimers). Only then may a
// view that shows them be published (mergeBatch).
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
	for id, p := range l.pending {
		if r := l.set.row(id); (p.fresh || p.back) && r != nil {
			r.flags |= l.admitted(p)
		}
	}
	if err := l.v.saveTimers(); err != nil {
		return err
	}
	l.ups, l.tags = map[wire.ObjectID]rowUpdate{}, tagFold{}
	return nil
}

// mergeBatch merges the segments of the batch in published steps (merge),
// and drops the batch. The index of copies that Read uses is published
// first, when it changed, so a step that shows a version whose content
// home or 0x03 segment is in the vault folder only under another name
// comes with an index that names it (publishCopies).
func (l *lister) mergeBatch() error {
	pend := l.pending
	l.pending, l.held = map[wire.ObjectID]*pendingSeg{}, 0
	if len(pend) == 0 {
		return nil
	}
	l.v.publishCopies()
	published, err := l.v.merge(l.ctx, pend, l.now, l.atOpen)
	l.published = l.published || published
	return err
}

// segment handles a file of log/ as a listing finds it: one it read before
// at the same size and time is not read again, but for a file not
// delivered or not ready whose next try has come, a misnamed file refused
// before the listing is full (F-162), a file whose class rests on the
// keys held when they changed since, and a file of a seen row whose records
// the tree does not hold, which is read again however it was found before
// but while its opening rests on keys that have not changed (settled). The
// file at the correct name of a merged row of the seen set, at the size and
// time the row records, is the row's file: it is not read again, and kept in
// no row of the budget of S4-11. Any other is read, identified and
// classified, a copy of a seen segment under another name being a misnamed
// file like any other (the slice 4 plan's question Q29, (b)).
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

// handle handles the file of log/ it as segment says. While the listing
// leaves the files that no row keeps in the shard folder unread (stick),
// such a file is not read, but for the file at the correct name of a row
// of the seen set whose size or time differs from what the row records, so
// that a new size or time of it is recorded, and a row whose records the
// tree does not hold is merged once its file is delivered (LR-10), between
// full listings too. That file is counted past the budget of S4-11 no more
// than the folder's last listing counted it (exempt), and one as its row
// records it, as the file of a row whose key the session does not hold, is
// left unread with the others (the main Claude session's decision on
// finding seen-row-exception-recounts-and-rereads of the adversarial check
// of the design of the slice 4 plan's questions Q28 and Q29).
func (l *lister) handle(it store.Item) error {
	rel := "log/" + it.Name
	sig := sigOf(it)
	id, fits := segmentNamed(rel)
	if fits && it.Size <= format.SegmentMaxSize {
		// A file listed past the segment cap is never the segment (F-007),
		// so it finds no segment of a location-0x03 entry (segAt; the main
		// Claude session's decision G23 of 2026-12-15).
		l.segAt(id)
	}
	cur := l.ls.epoch
	if l.stick && !l.kept(rel, sig, id, fits) {
		if r := l.set.row(id); !fits || r == nil || r.matches(sig) {
			if fits && r != nil {
				r.here()
			}
			// A name left unread that could hold one of this device's own
			// segments marks it until the next full listing that reads the
			// folder whole (markUnread; the owner's answer to the slice 5
			// plan's question P-37).
			l.markUnread(rel, id, fits)
			return nil
		}
		l.exempt = true
		defer func() { l.exempt = false }()
	}
	if a := l.ls.arriving[rel]; a != nil {
		a.epoch = cur
		if a.sig == sig && l.now.Before(a.next) {
			return nil
		}
		return l.read(it, rel, sig, id, fits)
	}
	if fits {
		// The file at a seen row's correct name, at the size and time the
		// row records, is the row's (F-222), for the sentinel whatever the
		// row's merge state or key (here).
		r := l.set.row(id)
		if r != nil && !r.unmerged() && !l.returns(r) && r.matches(sig) {
			r.here()
			return nil
		}
		if n := l.ls.namedOf(id); n != nil {
			n.epoch = cur
			if n.sig == sig && l.settled(id, n.class, n.keys) {
				if r != nil && r.matches(sig) {
					r.here()
				}
				return nil
			}
		}
		return l.read(it, rel, sig, id, fits)
	}
	if m := l.ls.misnamed[rel]; m != nil {
		m.epoch = cur
		if m.sig == sig && l.settled(m.id, m.class, m.keys) {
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
// merged, or gone (M2R-8) while its return cannot be taken (returns); or
// its class holds whatever the keys are; or it rests on the keys held,
// which have not changed since (the plan's 2.3). A file of a row of the
// seen set that is not merged, or gone while its return can be taken, is
// read again, under any name, so that classify merges it once it is
// delivered (F-019, F-021; LR-10), unless no key held opened it and the
// keys have not changed since (segSeenWaiting) [the main Claude session's
// decision on findings
// renamed-seen-segment-dropped-after-restart and renamed-merged-segment-
// never-merged-after-restart, which the owner will confirm]. A file
// admitted but not yet in the seen set, as while a durable state file is
// damaged (S4-7), and an identification timers gave back after a restart
// with no class, are read again too.
func (l *lister) settled(id wire.ObjectID, c segClass, keys uint64) bool {
	switch r := l.set.row(id); {
	case r != nil && !r.unmerged() && !l.returns(r):
		return true
	case c == segUnclassified || c == segAdmitted || c == segMerged:
		return false
	case c.keyBound():
		return keys == l.ls.keys
	}
	return true
}

// returns reports whether a listing takes the return of the gone row r's
// segment now (the main Claude session's decision J2 of 2026-12-15, part
// 11.7 of the revision of sub-steps 11 and 12): a row that accepting the
// folder dropped (M2R-8) is not settled, so its file, at its correct name
// or a copy under another name, is read again as an unmerged row's is, and
// a segment delivered whose bytes have the row's object id and that opens
// under the row's key, whatever that key is now (S4-2), merges again
// (classify), its gone mark cleared in its seen/xx file before the merge
// shows it (saveSeen), after which the row counts for the sentinel again;
// the accepted entries listing its versions stay until the caller confirms
// them. Not while S4-7 holds, when no durable file is saved, nor while an
// entry stands in the place of keys/ (keysAside), when nothing new is
// merged: the first listing after either ends is full.
func (l *lister) returns(r *seenRow) bool {
	return r.flags&rowGone != 0 && !l.ss.durableBad && !l.keysAside
}

// back reports whether the batch holds the segment of object id id as a
// gone row's that came back (pendingSeg.back).
func (l *lister) back(id wire.ObjectID) bool {
	p := l.pending[id]
	return p != nil && p.back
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
// records once the refresh saved it, and the file of a row of the seen set
// read at its correct name, whose new size, the length of the bytes read,
// and time the row takes, in its seen/xx file too (rowUpdate), unless no
// key held opens it while the row is not merged (segSeenWaiting), which is
// remembered as the file is. A misnamed file of a segment of the seen set,
// one admitted now included, whose row records its correct name, keeps its
// identification by name within the budget of S4-11, as any misnamed file
// does (the slice 4 plan's question Q29, (b)).
func (l *lister) read(it store.Item, rel string, sig fileSig, claimed wire.ObjectID, fits bool) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	if it.Size > format.SegmentMaxSize {
		l.refuse(rel, sig, claimed, fits, nil, segRefused)
		return nil
	}
	b, err := readSegment(l.ctx, l.s, it.Name, format.SegmentMaxSize)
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
	l.ls.dropArriving(rel)
	c, key, chain, err := l.classify(id, rel, sig, b)
	if err != nil {
		return err
	}
	if c.refusal() {
		l.refuse(rel, sig, id, fits, &id, c)
		return nil
	}
	cur := l.ls.epoch
	if !fits {
		l.ls.dropMisRefused(rel)
		if l.ls.putMisnamed(rel, &misnamedFile{sig: sig, id: id, class: c, key: key, keys: l.ls.keys, epoch: cur, chain: chain}) {
			l.addCopy(rel, id)
			return nil
		}
		l.overflow(c, key)
		// A copy of a seen segment past the budget of S4-11 keeps no
		// identification, so its row counts it present until the next full
		// listing, which finds it again (rowCopy; the plan's question Q29,
		// (b): "a record per row that holds no name").
		if r := l.set.row(id); r != nil && r.flags&rowGone == 0 {
			r.flags |= rowCopy
			if l.full {
				r.flags |= rowCopyNow
			}
		}
		return nil
	}
	// The file is at its correct name, which the segment's row records, when
	// the seen set holds one (F-014), and is the row's for the sentinel
	// whatever the row's merge state or key (here).
	r := l.set.row(id)
	if r != nil {
		r.here()
	}
	if r != nil && (r.flags&rowGone == 0 || l.back(id)) && !r.matches(fileSig{size: int64(len(b)), mtime: sig.mtime}) {
		if _, ok := l.ups[id]; !ok {
			l.held += upCost
		}
		l.ups[id] = rowUpdate{sig: fileSig{size: int64(len(b)), mtime: sig.mtime}}
	}
	switch {
	case r != nil && c != segSeenWaiting, c == segAdmitted:
		l.ls.dropNamed(id)
	case !l.ls.putNamed(id, &namedFile{sig: sig, class: c, key: key, keys: l.ls.keys, epoch: cur, chain: chain}):
		l.overflow(c, key)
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
//     correctly named file of a segment admitted in the batch from a file
//     under another name giving the segment's row its size and time
//     (correctPending), one of a segment that an earlier batch saved being
//     of the seen set now, and so does one of an object id refused before,
//     but for a class that rests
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
//     row, which records the segment's correct name whatever rel is
//     (seenEntryOf; the slice 4 plan's question Q29, (b)), and its records
//     while they fit the batch's budget, its seen list
//     folded into the batch's tags for seen/tags (tagFold) and not kept;
//     while a durable state file is damaged or newer (S4-7), nothing new is
//     merged and no facts file is written, the segment kept out leaving
//     Status.Merged false until S4-7 ends (listSession.keptOut; the main
//     Claude session's decision J62 of 2026-12-19), and so while an entry
//     stands in the place of keys/ (keysAside; the plan's 3.2 step 0, since
//     F-212 puts keys/ before any segment), the segment being read again at
//     the first listing after the layout is put right, which is full.
//
// With a class that rests on a segment held for a newer format or under a
// retired key, it returns that segment's chain fields (segChain), and nil
// with any other. A failed write of a facts file is its only error.
func (l *lister) classify(id wire.ObjectID, rel string, sig fileSig, b []byte) (segClass, [16]byte, *segChain, error) {
	if r := l.set.row(id); r != nil {
		key := l.set.keyID(r)
		if (r.unmerged() || l.returns(r)) && l.pending[id] == nil {
			if h, _, err := format.ParseSegment(b); err == nil && h.KeyID == key {
				seg, c := openSegment(l.ring, key, b)
				if c != segAdmitted {
					return segSeenWaiting, key, nil, nil
				}
				p := &pendingSeg{id: id, rel: rel, key: key, size: uint32(len(b))}
				l.held += pendingCost(rel)
				if r.flags&rowGone != 0 {
					// A gone row's segment came back (decision J2): its row,
					// as its bytes give it, goes back in its seen/xx file with
					// the gone mark cleared, and into seen/tags, before the
					// merge shows it (saveSeen).
					p.back, p.entry = true, seenEntryOf(b, id, seg, sig.mtime)
					l.held += foldTagCost * l.tags.add(id, &p.entry, seg.Seen)
				}
				l.keep(p, seg, len(b))
				l.pending[id] = p
			}
		}
		return segMerged, key, nil, nil
	}
	if p := l.pending[id]; p != nil {
		if p.fresh && p.rel != rel && rel == format.SegmentPath(id) {
			l.correctPending(p, rel, sig, len(b))
		}
		return segAdmitted, p.key, nil, nil
	}
	if n := l.ls.namedOf(id); n != nil && n.class != segRefused && n.class != segAdmitted && n.class != segMerged && !(n.class.keyBound() && n.keys != l.ls.keys) {
		return n.class, n.key, n.chain, nil
	}
	if r := l.ls.refused[id]; r != nil && !(r.class.keyBound() && r.keys != l.ls.keys) {
		return r.class, [16]byte{}, nil, nil
	}
	h, _, err := format.ParseSegment(b)
	if err != nil {
		return headerClass(err), [16]byte{}, nil, nil
	}
	seg, c := openSegment(l.ring, h.KeyID, b)
	switch {
	case c == segHeld:
		return c, h.KeyID, chainOf(seg), nil
	case c != segAdmitted:
		return c, h.KeyID, nil, nil
	case !l.current[h.KeyID]:
		return segRetired, h.KeyID, chainOf(seg), nil
	case l.ss.durableBad:
		// S4-7 keeps it out of the merge, as saveFresh does once a save
		// finds it, until an acceptance ends S4-7 (keptOut; Status.Merged;
		// the main Claude session's decision J62 of 2026-12-19).
		l.ls.keptOut = true
		return segAdmitted, h.KeyID, nil, nil
	case l.keysAside:
		return segAdmitted, h.KeyID, nil, nil
	}
	if err := l.ss.saveFacts(id, factsOf(seg)); err != nil {
		return 0, h.KeyID, nil, err
	}
	p := &pendingSeg{id: id, rel: rel, key: h.KeyID, fresh: true, size: uint32(len(b)), entry: seenEntryOf(b, id, seg, sig.mtime)}
	l.held += pendingCost(rel) + foldTagCost*l.tags.add(id, &p.entry, seg.Seen)
	l.keep(p, seg, len(b))
	l.pending[id] = p
	return segAdmitted, h.KeyID, nil, nil
}

// correctPending gives p, a segment admitted in this batch from a file
// under another name, whose row is not saved yet and records the segment's
// correct name, its correctly named file rel, which the listing identified
// as delivered with the change signal sig and size bytes: the row is saved
// with rel's size and time, so that a later listing finds rel unread, and
// the merge reads rel when it kept no records. The file read first keeps
// its identification by name within the budget of S4-11, as any misnamed
// file does (the slice 4 plan's question Q29, (b); a joining device whose
// folder holds a copy beside each segment's file reads neither again).
func (l *lister) correctPending(p *pendingSeg, rel string, sig fileSig, size int) {
	l.held += len(rel) - len(p.rel)
	p.rel = rel
	p.size, p.entry.Size, p.entry.ModTime = uint32(size), uint64(size), sig.mtime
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
// 5.4), and it is read again once its size or time changes, or else after
// its wait, which is 1 minute after a read that found it changed or new,
// and twice the last one after a read at the same size and time, up to
// Limits.FullListing. A file found so for the first time takes the time
// timers holds for it, or now. A file that has a first-seen time keeps it,
// one that the session's listings found before or one that timers held as
// the session began (newListSession), so F-188's time, "since it first saw
// the file", is kept in local state across a restart, also while the
// file's shard folder cannot be listed (the owner's decision on question
// Q31 of the slice 4 plan's section 8, its choice (a); finding
// clock-restarts-at-restart-while-folder-unlisted). A file found in a shard
// folder that was not ready keeps its own time too, whatever segment it
// holds: no file takes its folder's first-seen time (the main Claude
// session's decision D2 of 2026-12-14 under Q31's choice (a), which removed
// the hand-off that gave a seen segment's file its folder's earlier time).
// So for one seen segment Status's count of its file and the sentinel's
// verdict can start at different times: the sentinel's 24 hours run from
// the first-missing time it keeps for the segment's row (sentinel.go; the
// plan's sub-step 8), which no rename, shard folder that cannot be listed,
// or restart starts again. A file new to the listing takes an entry only
// while it fits S4-10's share of unknown names (timers.go), and is passed
// over otherwise (passOver). A misnamed file whose name is too long for
// timers (state.MaxName), which only a misnamed file's can be, is kept
// nowhere and counted past the budget of S4-11 (overflow), as a file that
// no row can keep is (finding long-misnamed-path-over-state-name-cap of the
// review of slice 4's part B1); recorded nowhere, it marks this device's
// own segment it could hold, by idPrefix or placeholderOf, as a name a stuck
// folder leaves unread does (markUnread; finding P37-4 of the adversarial
// check of the owner's answer to the slice 5 plan's question P-37).
func (l *lister) arrive(rel string, sig fileSig, claimed wire.ObjectID, fits bool) {
	if len(rel) > state.MaxName {
		l.ls.forget(rel, claimed, fits)
		l.overflow(segUnclassified, [16]byte{})
		l.markUnread(rel, claimed, fits)
		return
	}
	a := l.ls.arriving[rel]
	if a == nil {
		if !l.v.o.timerShares().fits(rel, l.ls.use, l.ss.keyUse) {
			l.passOver(rel, claimed, fits)
			return
		}
		first := l.now.UnixNano()
		if t, ok := l.seen[rel]; ok && t <= first {
			first = t
		}
		a = &arrival{firstSeen: first}
		l.ls.putArriving(rel, a)
		// The index of the places the listing could not read, once built,
		// holds every arrival the session held then (lister.places), so
		// only a new one is added (finding places-index-built-early-duplicates
		// of the review of the fixes of the plan's sub-step 8, parts 1 to 4).
		l.addArriving(rel)
	}
	l.backOff(a, sig)
	l.ls.dropMisnamed(rel)
	l.ls.dropMisRefused(rel)
	if fits {
		l.ls.dropNamed(claimed)
	}
}

// passOver handles the file rel of log/, not delivered or not ready and new
// to the listing, once S4-10's share of unknown names is full (timers.go;
// the slice 4 plan's 5.7): it keeps no entry and no first-seen time, and it
// is counted past the share (Status.Overflow.Timers) and past the budget of
// S4-11 (overflow, which Status.Overflow.Segments counts too), so its shard
// folder leaves its files that no row keeps unread between full listings,
// which read it again (S4-11's rule as written). For the sentinel it marks
// the one seen row it could hold, by the narrow rule (the main Claude
// session's decision D1): the row of the object id its name claims when
// the name fits F-014, a correctly named file being no other segment's
// (F-018); otherwise the row whose object id its file name begins with, or
// whose file name its own wraps as a sync client's placeholder
// (placeholderOf). That row waits its 24 hours rather than counting missing
// (rowOver) until the next full listing, which marks it again if it passes
// the file over again, so a file passed over that then goes is reported
// missing up to Limits.FullListing late, as a copy past S4-11's budget is
// (rowCopy); no other row is held back by it, so junk elsewhere never
// delays a deletion's report (finding timers-overflow-global-unknown-place
// of the check of the design of the plan's sub-step 8). It marks the same
// way this device's own segment of that object id, a pending line of the
// current tag or a segment of ownSession.written, which has no seen row,
// so that no whole listing gives the line's number up, and no wait for the
// written segment ends, while that file stands (ownSession.markOver; the
// slice 5 plan's S5-5, finding C5-1 of the check of its draft 5), the mark
// lasting until the next full listing that reads this folder whole (the
// owner's answer to the plan's question P-37; the main Claude session's
// decision J99 of 2026-12-31, point 2).
func (l *lister) passOver(rel string, claimed wire.ObjectID, fits bool) {
	l.ls.forget(rel, claimed, fits)
	l.overflowTimers()
	id, ok := claimed, fits
	if !ok {
		id, ok = idPrefix(rel)
	}
	if !ok {
		id, ok = placeholderOf(rel)
	}
	if !ok {
		return
	}
	// This device's own segment of that object id, a pending line of the
	// current tag or a segment of written, which has no seen row, is marked
	// the same way (the slice 5 plan's S5-5; finding C5-1 of the check of
	// its draft 5; P-37).
	l.v.ss.own.markOver(id, l.full, shardOf(rel))
	if r := l.set.row(id); r != nil && r.flags&rowGone == 0 {
		r.flags |= rowOver
		if l.full {
			r.flags |= rowOverNow
		}
	}
}

// refuse records that the file rel is refused, of class c: under its own
// name by its object id with its size and time, misnamed by its name only
// until the next full listing, and by the object id of its bytes, when
// known (id), past it (F-162), for as long as the row by name is kept
// (listSession.refer). A refusal that rests on the keys held
// (segNotAuthentic) is read again once they change (M2-D52). Past the
// budget of S4-11 it is kept nowhere, and counted (overflow); a misnamed
// file that is then a placeholder of the segment name of one of this
// device's own segments, a pending line of the current tag or a segment of
// ownSession.written (placeholderOf), marks that segment, as passOver marks
// one (markOver).
func (l *lister) refuse(rel string, sig fileSig, claimed wire.ObjectID, fits bool, id *wire.ObjectID, c segClass) {
	cur, keys := l.ls.epoch, l.ls.keys
	l.ls.dropArriving(rel)
	if fits {
		if !l.ls.putNamed(claimed, &namedFile{sig: sig, class: c, keys: keys, epoch: cur}) {
			l.overflow(c, [16]byte{})
		}
		return
	}
	l.ls.dropMisnamed(rel)
	r := &misRefusal{sig: sig, class: c, keys: keys, epoch: cur}
	if id != nil {
		r.id, r.byID = *id, true
	}
	if !l.ls.putMisRefused(rel, r) {
		l.overflow(c, [16]byte{})
		// Within the budget, the sentinel's rule D1 counts a refused file
		// under another name as a place only when it is a placeholder of a
		// segment's name (addRefused, namedOut). Past it, such a placeholder
		// of one of this device's own segments, a pending line of the
		// current tag or a segment of written, marks that segment until the
		// next full listing that reads this folder whole, as passOver marks
		// one for a file passed over past S4-10's share, so that no whole
		// listing gives the line's number up, and no wait for the written
		// segment ends, while the placeholder stands (the slice 5 plan's
		// S5-5, rule D1 as the main Claude session's decision J90 reads it;
		// P-37, decision J98). Never
		// by the object id that begins the name (idPrefix), since a file that
		// reads whole with other bytes is no place by that rule, and never a
		// seen row's mark (rowOver), since a seen row's placeholder past the
		// budget counts as missing (decision E2 of 2026-12-14) (decision J96
		// of 2026-12-30, point 3, on finding B1-10 (1) of pass (B) of the
		// plan's sub-step 3 and findings J95-2 and J95-9).
		if held, ok := placeholderOf(rel); ok {
			l.v.ss.own.markOver(held, l.full, shardOf(rel))
		}
		return
	}
	l.addRefused(rel)
}

// hiddenOwn handles the name, relative to log/, of a regular file of log/
// whose name begins with ".", which no reader considers (F-016, F-017) and
// which the store names without reading it (store.HiddenLister): a hidden
// placeholder of the segment name of one of this device's own segments, a
// pending line of the current tag or a segment of ownSession.written,
// ".<hash32>.ccj.icloud" as iCloud leaves a file it keeps only online
// [recall, as docs/sync-root-markers.md marks it], marks that segment until
// the next full listing that reads the folder whole (ownSession.markOver),
// as a visible placeholder past S4-11's budget marks it (the owner's answer
// to the slice 5 plan's question P-35, its addition, decision J98; the main
// Claude session's decision J99 of 2026-12-31, point 3). It never marks by
// the object id a hidden name begins with (idPrefix), never marks a seen
// row, whose hidden stub counts as missing by decision E2 of 2026-12-14,
// and keeps nothing of any other name, so a folder flooded with hidden
// names costs a parse each and no memory.
func (l *lister) hiddenOwn(name string) {
	rel := "log/" + name
	if id, ok := hiddenPlaceholderOf(rel); ok {
		l.v.ss.own.markOver(id, l.full, shardOf(rel))
	}
}

// markUnread marks, for the name rel of log/ that the listing leaves
// unread or unrecorded, this device's own segment, a pending line of the
// current tag or a segment of ownSession.written, that the name could hold
// (ownSession.markOver): the one of the object id its name claims when the
// name fits F-014, a correctly named file being no other segment's
// (F-018); otherwise the one whose object id its file name begins with, or
// whose file name it wraps as a sync client's placeholder (idPrefix,
// placeholderOf), as passOver finds one. Nothing is read, and no seen row is
// marked, so decision E2 of 2026-12-14 stands for seen rows. It is the rule
// that the owner answered yes to on the slice 5 plan's question P-37
// (decision J98), for a name that a stuck folder leaves unread between full
// listings (handle; folderListing.stick) and one too long for this
// device's state to record (arrive), as the main Claude session's decision
// J99 of 2026-12-31 builds it; passOver and refuse mark through markOver
// directly. Its cost is the owner's answer's: a file that a writer who knows
// the segment's object id plants in a stuck folder under such a name holds
// the segment until the next full listing that reads it, a readable file of
// other bytes included, which rule D1 counts as no place (finding P37-6 of
// the rule's adversarial check).
func (l *lister) markUnread(rel string, claimed wire.ObjectID, fits bool) {
	id, ok := claimed, fits
	if !ok {
		id, ok = idPrefix(rel)
	}
	if !ok {
		id, ok = placeholderOf(rel)
	}
	if ok {
		l.v.ss.own.markOver(id, l.full, shardOf(rel))
	}
}

// forget drops what the listing keeps of the file rel, gone from log/.
func (ls *listSession) forget(rel string, claimed wire.ObjectID, fits bool) {
	ls.dropArriving(rel)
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
	for rel, a := range l.ls.arriving {
		if gone(rel, a.epoch) {
			l.ls.dropArriving(rel)
		}
	}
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

// readSegment reads the segment file name of s whole, at most max bytes and
// one, max being the segment cap (F-007, F-117) or, for a segment whose
// length is known, that length (pendingSeg.size): a file past max is refused
// with an error of class wire.TooLarge once max and one bytes are read.
func readSegment(ctx context.Context, s store.Store, name string, max int) ([]byte, error) {
	rc, err := s.Get(ctx, store.KindSegment, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, max)
}

// keyWait is a segment waiting for a key (listSession.waitKey): the key id
// its header names, the first-seen time of its waiting, in nanoseconds
// since the Unix epoch, whether it waits under a retired key (segRetired)
// rather than for a key the device does not hold (segNoKey), and whether a
// row of this session gave it, rather than timers alone.
type keyWait struct {
	key     [16]byte
	first   int64
	retired bool
	row     bool
}

// waitForKeys keeps the first-seen times of the segments waiting for a key
// as the listing of log/ leaves its rows (the slice 4 plan's sub-step 10,
// its part 10.5; design 5.5 steps 2 and 5, S4-2): each object id that a row
// of named or misnamed classes segNoKey, under a key id the device does not
// hold (F-187), or segRetired, opened under a key held that is not current
// (S4-2), keeps the time it has, or takes the listing's time now while
// S4-10's share of timers.WaitingForKey has room, ascending object ids
// first, those past it counted (waitOver) and keeping no time; a segment
// that merged, as after an Unlock brought its key, or whose rows have gone,
// as its file left the folder, or that waits no more, loses its time. A
// time that timers held as the session began, which no row of this session
// gave yet, is kept until a listing has listed the shard folder of its
// object id whole or found it gone, so a restart while that folder cannot
// be listed keeps it; it waits under a retired key while the device holds a
// key of its key id. A time ahead of now, after the clock went back, is set
// to now (design 6.4). Status.Waiting.ForKey and RetiredKey count them
// (listSession.facts).
//
// It runs only when what it reads may have changed: a row that a wait rests
// on came, went or changed since its last run (waitRows, which the
// functions that set and drop rows mark; noteWaitRow), waitKey holds a
// time that timers gave and no row of this session gave yet (waitHeld),
// whose fate rests on the listing's folders, the seen set and the keys
// held, or the clock went back behind its last run; otherwise a listing
// that finds nothing new allocates nothing for it, and the facts keep
// their lists of first-seen times (listSession.waitTimes; finding
// waitkey-allocs-every-refresh of the review of the plan's sub-step 10 and
// the main Claude session's decision G13 of 2026-12-15, "as Withheld
// does").
func (l *lister) waitForKeys() {
	ls := l.ls
	now := max(l.now.UnixNano(), 1)
	if !ls.waitRows && !ls.waitHeld && now >= ls.waitRan {
		return
	}
	type waits struct {
		key     [16]byte
		retired bool
	}
	rows := map[wire.ObjectID]waits{}
	note := func(id wire.ObjectID, c segClass, key [16]byte) {
		if c == segNoKey || c == segRetired {
			rows[id] = waits{key: key, retired: c == segRetired}
		}
	}
	for b := range ls.named {
		for id, n := range ls.named[b] {
			note(id, n.class, n.key)
		}
	}
	for _, m := range ls.misnamed {
		note(m.id, m.class, m.key)
	}
	for id, w := range ls.waitKey {
		r, ok := rows[id]
		switch {
		case ok:
			if w.key != r.key || w.retired != r.retired || !w.row {
				w.key, w.retired, w.row = r.key, r.retired, true
				ls.waitChanged()
			}
		case w.row || ls.logListed[id[0]] || l.set.row(id) != nil:
			delete(ls.waitKey, id)
			ls.waitChanged()
			continue
		default:
			if retired := len(l.ring.keys[w.key]) > 0; retired != w.retired {
				w.retired = retired
				ls.waitTimes = nil
			}
		}
		if w.first > now {
			w.first = now
			ls.waitChanged()
		}
	}
	share := l.v.o.timerShares().waitingForKey
	over := 0
	for _, id := range slices.SortedFunc(maps.Keys(rows), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }) {
		if _, ok := ls.waitKey[id]; ok {
			continue
		}
		if len(ls.waitKey) >= share {
			over++
			continue
		}
		r := rows[id]
		ls.waitKey[id] = &keyWait{key: r.key, first: now, retired: r.retired, row: true}
		ls.waitChanged()
	}
	ls.waitOver = over
	ls.waitRows, ls.waitRan, ls.waitHeld = false, now, false
	for _, w := range ls.waitKey {
		if !w.row {
			ls.waitHeld = true
			break
		}
	}
}

// waitChanged notes that waitKey changed in what timers keeps of it or in
// what the facts give of it: timers takes it at its next save
// (listsDirty), and the facts build their lists of first-seen times again
// (waitTimes).
func (ls *listSession) waitChanged() {
	ls.listsDirty = true
	ls.waitTimes = nil
}

// keyWaitRow is what a row of named or misnamed gives waitForKeys: its
// object id, class and key id when a wait for a key rests on its class
// (segNoKey, segRetired), and the zero value otherwise (waitRowOf).
type keyWaitRow struct {
	id  wire.ObjectID
	key [16]byte
	c   segClass
}

// waitRowOf returns what a row of the object id id, of class c under the
// key id key, gives waitForKeys.
func waitRowOf(id wire.ObjectID, c segClass, key [16]byte) keyWaitRow {
	if c != segNoKey && c != segRetired {
		return keyWaitRow{}
	}
	return keyWaitRow{id: id, key: key, c: c}
}

// noteWaitRow notes that a row of named or misnamed that gave waitForKeys
// old gives it now, so that its next run takes the change when they differ
// (waitRows).
func (ls *listSession) noteWaitRow(old, now keyWaitRow) {
	if old != now {
		ls.waitRows = true
	}
}

// keyWaitTimes holds the first-seen times of the segments waiting for a
// key as the facts give them (listSession.waitTimes): those waiting for a
// key the device does not hold, and those waiting under a retired key.
type keyWaitTimes struct {
	forKey, retiredKey []time.Time
}

// waitTimers returns the segments waiting for a key as timers keeps them,
// in ascending order of object id.
func (ls *listSession) waitTimers() []state.WaitingSegment {
	out := make([]state.WaitingSegment, 0, len(ls.waitKey))
	for _, id := range slices.SortedFunc(maps.Keys(ls.waitKey), func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) }) {
		w := ls.waitKey[id]
		out = append(out, state.WaitingSegment{ObjectID: id, KeyID: w.key, FirstSeen: w.first})
	}
	return out
}
