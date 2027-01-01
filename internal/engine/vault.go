// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Options configure a vault session (design 5.1).
type Options struct {
	// StateRoot is the folder that holds this device's state, required:
	// M4 passes one that plainout's placement guard approved, and tests a
	// temporary folder, so no test reaches real app data (6.1, M2-D49).
	StateRoot string
	// Floor is the lowest password-hashing cost accepted:
	// seal.ProductionFloor() outside tests (design D2).
	Floor seal.Floor
	// Source draws every random value: seal.SystemSource() outside tests.
	Source *seal.Source
	// Clock is the engine's only source of time (design 9).
	Clock Clock
	// Label is this device's label (F-107), which Commit writes.
	Label string
	// Chunking are the chunker's sizes, which Commit uses:
	// DefaultChunkParams() outside tests.
	Chunking ChunkParams
	// Limits are the engine's times: DefaultLimits() outside tests.
	Limits Limits

	// budget, openDir, countPass, published, caps, tagBudget, batchBytes,
	// countBatch, countFolders, lateLiving, sentCaps, shares, unicode,
	// cachePol, histFault and startTree are seams for the engine's own tests,
	// unexported so that no
	// caller sets them (the slice 4 plan's 2.1 and 2.2). budget lowers the budgets of key files of
	// the plan's section 5, so a test reaches them with a few files; nil gives
	// defaultKeyBudget, the plan's numbers. openDir opens this device's
	// state folder of a vault in place of state.Open, so a test can wrap it
	// (faultDir, the plan's 2.5); nil gives state.Open. countPass, when set,
	// is given what each key-file pass counted as it ends, so a test can
	// bound what a pass does and holds with counts rather than with times or
	// heap figures. published, when set, is given each view the session
	// publishes, under the gate, as it publishes it, so a test sees every
	// step of a merge (the plan's 3.3) [judgement: the seam].
	budget    *keyBudget
	openDir   func(root string, vault [16]byte) (stateDir, error)
	countPass func(passCounts)
	published func(*Snapshot)
	// caps lowers the caps of the plan's S4-11 on the engine's tables of
	// files of keys/ and of segments that cannot merge (its 5.7), so a test
	// reaches them with a few files; nil gives defaultTableCaps.
	caps *tableCaps
	// tagBudget lowers the budget of seen/tags of the plan's 5.7, so a test
	// reaches it with a few tags; 0 gives defaultSeenTagsBudget, the plan's
	// number.
	tagBudget int
	// batchBytes lowers the bound of what a listing holds of the segments
	// it admits before it saves and merges them (batchBudget), so a test
	// reaches it with a few segments; 0 gives batchBudget. countBatch, when
	// set, is given what each batch held as the listing saves it, so a test
	// bounds what a refresh or Open holds with counts rather than with heap
	// figures (the main Claude session's decision on finding
	// pending-holds-whole-arrival of the review of slice 4's part B1, which
	// the owner will confirm).
	batchBytes int
	countBatch func(batchCounts)
	// countFolders, when set, is given what each listing of the shard
	// folders of log/ or packs/ held of their times as it ends, so a test
	// bounds it with counts rather than with heap figures (the main Claude
	// session's decision on the open item listing-bounds/open-18 of the
	// first fix round of the review of slice 4's part B1, which the owner
	// will confirm).
	countFolders func(folderCounts)
	// lateLiving, when set, keeps the context that a refresh or an Unlock
	// runs on (Vault.living) from ending with the session: Close's cancel of
	// it, which context.AfterFunc runs a moment after Close begins, then
	// comes only once the call is over, so a test sees that the checks that
	// read the session directly stop the call, whatever the scheduler does
	// (the main Claude session's decision on finding
	// keys-reading-sees-close-late of the third fix round of the review of
	// slice 4's part B1, which the owner will confirm).
	lateLiving bool
	// sentCaps lowers the sentinel's bounds, so a test reaches them with a
	// few rows: the length of Status.ReportOnly.Segments, and the
	// first-missing times kept for one shard of the seen set (sentinelCaps);
	// nil gives the defaults.
	sentCaps *sentinelCaps
	// shares lowers S4-10's shares of timers (timerShares; the plan's 5.7),
	// so a test reaches them with a few files; nil gives
	// defaultTimerShares.
	shares *timerShares
	// unicode, when set, is the string the session puts in the cache key's
	// Unicode field in place of names.UnicodeTables() (the plan's 2.1,
	// "a test-only variable", made a field of Options so that tests run in
	// parallel), so that a test makes an Open whose cache was written under
	// another string rebuild the tree, as a build of other Unicode tables
	// does (the plan's 3.4). cachePol lowers the write policy of the cache
	// (cachePolicy), so a test reaches it with a few segments; nil gives
	// defaultCachePolicy, the plan's numbers.
	unicode  string
	cachePol *cachePolicy
	// histFault, when set, is asked before each read and append of the
	// history file, with its generation (sessionStore), and an error it
	// gives fails the call, so a test makes a failure of the history file
	// that asks for a rebuild (the plan's 2.4 and 3.3).
	histFault func(gen [16]byte, write bool) error
	// startTree, when set, is given at Open, by identity alone, the tree
	// Open's listing starts from, which the orphan clock's first run takes
	// as the one it last read (listSession.startFrom), so that a test sees
	// whether anything holds that tree while the listing merges (the main
	// Claude session's decision J80 of 2026-12-26); a weak pointer, so
	// that the seam itself holds nothing.
	startTree func(weak.Pointer[tree.Snapshot])
	// acceptCaps lowers the budget of the accepted list (acceptedBudget), so
	// a test reaches it with a few versions; nil gives the default (the
	// revision of sub-step 11).
	acceptCaps *acceptedBudget
	// packTarget, splitTarget, splitRecords, splitEntries, verifiedBytes,
	// retryChunks, inlineSourceMax, seenListMax and baseIDsMax lower the
	// bounds of a commit of the same names (commitBounds; the slice 5 plan's
	// 2.1), so that a test reaches each with a few files; 0 gives the
	// default, the specification's or the plan's number
	// (defaultCommitBounds).
	packTarget, splitTarget, splitRecords, splitEntries int
	verifiedBytes, retryChunks, inlineSourceMax         int
	seenListMax, baseIDsMax                             int
}

// unicodeTables returns what the cache key records of the Unicode tables
// that the tree's collision keys use (names.UnicodeTables; the plan's 3.4
// and question Q11).
func (o *Options) unicodeTables() string {
	if o.unicode != "" {
		return o.unicode
	}
	return names.UnicodeTables()
}

// cachePolicy returns the write policy of the cache this session keeps to.
func (o *Options) cachePolicy() cachePolicy {
	if o.cachePol != nil {
		return *o.cachePol
	}
	return defaultCachePolicy()
}

// seenTagsBudget returns the most tags seen/tags keeps in this session.
func (o *Options) seenTagsBudget() int {
	if o.tagBudget > 0 {
		return o.tagBudget
	}
	return defaultSeenTagsBudget
}

// batchBound returns the bound of what a listing of this session holds of
// the segments it admits before it saves and merges them.
func (o *Options) batchBound() int {
	if o.batchBytes > 0 {
		return o.batchBytes
	}
	return batchBudget
}

// keyBudget returns the budgets of key files this session keeps to.
func (o *Options) keyBudget() keyBudget {
	if o.budget != nil {
		return *o.budget
	}
	return defaultKeyBudget()
}

// check refuses Options that no session can use, before anything is drawn
// or written: a StateRoot that is not an absolute path, which internal/state
// refuses (6.1, M2-D49), and no Clock, the engine's only source of time.
func (o *Options) check() error {
	if !filepath.IsAbs(o.StateRoot) {
		return fmt.Errorf("engine: Options.StateRoot %q is not an absolute path", o.StateRoot)
	}
	if o.Clock == nil {
		return errors.New("engine: Options.Clock is nil")
	}
	return nil
}

// Limits holds the engine's times (design 5.1).
type Limits struct {
	// Floor is the batching floor: one segment sealed at most every Floor
	// (F-231; 4.6).
	Floor time.Duration
	// FullListing is how often every shard of log/ and packs/ is listed
	// again, as at Open (5.4).
	FullListing time.Duration
	// Grace is how long the engine waits before Status reports a file not
	// delivered, a segment waiting for its key, a withheld tag or missing
	// data, before a seen segment present but not delivered makes planning
	// report-only, and before a key file listed but not delivered counts as
	// missing (F-188, F-222, F-223, F-233; 5.4, 5.6, 5.7, 7.1).
	Grace time.Duration
	// OrphanHold is the least time an orphan root waits, from its first
	// sight, before it is released; its release also waits for a full
	// listing (5.3.1).
	OrphanHold time.Duration
}

// DefaultLimits returns the design's times: a floor of 5 seconds, a full
// listing every 10 minutes, a grace of 24 hours and an orphan hold of
// 1 hour (5.1).
func DefaultLimits() Limits {
	return Limits{
		Floor:       5 * time.Second,
		FullListing: 10 * time.Minute,
		Grace:       24 * time.Hour,
		OrphanHold:  time.Hour,
	}
}

// Clock gives the engine the time and its timers, so tests and the
// simulator can drive both with a fake clock (5.1, 4.6).
type Clock interface {
	// Now returns the wall time, with a monotonic reading outside tests.
	Now() time.Time
	// After returns a channel that receives once d has passed on this
	// clock.
	After(d time.Duration) <-chan time.Time
}

// The errors of a vault session (design 5.1, 7.7; the slice 4 plan's 2.2).
var (
	// ErrStaleKey: the unlocker opens only key files of keys this device
	// records as superseded, or as retired with no key file of the key
	// recorded, or records nothing of while it records a current key, and
	// none of them is a key replacement it verified, or a saved key opens
	// none (5.2 step 4, F-213, M2-D68; the binding of a key id to its key,
	// the owner's decision on question Q24 of the slice 4 plan). A branch of
	// a key fork that arrives once the other branch has superseded the old
	// key is such a key on this device, until M7's fork handling.
	ErrStaleKey = errors.New("engine: this saved key or old password does not open the vault's current key; unlock with the newest password")
	// ErrNotEmpty: Create found a file in keys/ that a reader would
	// consider (F-084).
	ErrNotEmpty = errors.New("engine: keys/ already holds key files; join this vault instead")
	// ErrReadBack: Create was called before two different key groups of the
	// recovery key, of groups 1 to 13, were confirmed (M2-D59).
	ErrReadBack = errors.New("engine: confirm two key groups (1 to 13) of the recovery key before the vault is made")
	// ErrLayout: an entry stands in the place of keys/, packs/ or log/
	// (F-198, M2R-31).
	ErrLayout = errors.New("engine: the vault folder's keys/, packs/ or log/ is not an exact, real folder")
	// ErrOtherBuild: every key file is of another build, and the device
	// authenticated none of the vault before; its text is F-164's message.
	ErrOtherBuild = errors.New("This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.")
	// ErrFreshUnlock: AcceptFolder was given a saved key; it needs the
	// password or the recovery key (7.7).
	ErrFreshUnlock = errors.New("engine: accepting the folder needs the password or the recovery key, not a saved key")
	// ErrPlanChanged: AcceptFolder found the folder no longer as its plan
	// showed it (7.7).
	ErrPlanChanged = errors.New("engine: the vault folder changed since the plan to accept it was made; plan again")
	// ErrOtherVault: the folder holds a different vault, so it cannot be
	// accepted (M2R-26).
	ErrOtherVault = errors.New("engine: the vault folder holds a different vault")
	// ErrWriteBack: AcceptFolder could not write a current key's key file
	// back to keys/; nothing else changed (7.7 step 2, M2R-6).
	ErrWriteBack = errors.New("engine: a current key's key file could not be written back to keys/")
	// ErrSetAsideFull: AcceptFolder would pass the budget of set-aside key
	// files; nothing changed (the slice 4 plan's Rule E).
	ErrSetAsideFull = errors.New("engine: more unreadable key files than the set-aside list can hold")
	// ErrClosed: a call after Close.
	ErrClosed = errors.New("engine: the vault session is closed")
	// ErrNoVersion: Content was asked for a version that the newest view
	// does not hold as a version of that node, so M3 can tell "no such
	// version" from "waiting" (an error of class wire.Waiting), and an
	// empty mirror file never matches a version that is not there (the
	// main Claude session's decision C3 of 2026-12-14).
	ErrNoVersion = errors.New("engine: the view holds no such version of this node")
)

// Vault is one open session of a vault folder (design 5.1). Every method
// but Snapshot, Read, Content, MatchContent, Status and KeyForKeychain takes
// its gate, so they run one at a time; those never do (design 4.2, 5.1),
// and read only what the gate's holder published.
type Vault struct {
	o Options
	s store.Store

	// gate is the session's lock (design 4.2). What follows it is read and
	// changed only under it.
	gate   sync.Mutex
	closed bool
	// shut is set as Close begins, before it takes the gate, and read
	// without it by Read, Content and MatchContent, which give ErrClosed
	// once it is set (design 4.2, 5.1).
	shut atomic.Bool
	// ss is this device's state of the vault; keys is what the session
	// keeps about the vault's key files between passes, and anchors the
	// anchors it keeps, as the last key-file pass left it.
	ss      *sessionState
	vaultID [16]byte
	ring    *keyRing
	keys    *keySession
	anchors *state.Anchors
	// list is what the session keeps about log/ and packs/ from one
	// listing to the next.
	list *listSession
	// seen is the seen set (design 5.6; the plan's 2.3), tree the newest
	// tree merged, which the view published last holds, and hist the
	// history file the session's trees read (the plan's 2.4). stopped holds
	// the rows of the seen set whose merge a refresh stopped, or a tree's
	// error ended, before their step, which the next refresh's merge reads
	// again (the plan's 3.3), each with the name, relative to the vault
	// folder, that the stopped merge read its segment from: a copy under
	// another name, for a segment admitted from one, since its row records
	// only its correct name (the main Claude session's decision on finding
	// stopped-merge-copy-waits-full-listing of the adversarial check of the
	// design of the slice 4 plan's question Q29, (b)). It is held in memory
	// only, until the next refresh's merge.
	seen    *seenSet
	stopped map[wire.ObjectID]string
	tree    *tree.Snapshot
	hist    *sessionStore
	// first is the first sync's Builder while Open's listing of log/ runs
	// over a seen set that was empty as it began, nil otherwise
	// (firstsync.go; the main Claude session's decision J80 of 2026-12-26),
	// and, since its decision J82 of 2026-12-27, the Builder of step 7 kept
	// open through that listing when no cache could be used (buildAtOpen).
	first *firstBuild
	// unbuilt is set once a first sync's build met a failure of the history
	// file (buildFirst, finishFirst): the tree is the one Open's listing
	// started from, which holds none of the seen set's rows, so the orphan
	// clock does not read it (lister.tickOrphans, Vault.settled), keeping
	// the times timers gave, until a rebuild makes the tree of the seen set
	// (Vault.rebuild; decision J82, on finding failed-build-resets-orphan-times
	// of the review of J80's build). Only a rebuild clears it, so it rests on
	// a precondition: the session's first refresh rebuilds only while
	// rebuildDue holds, the current generation of the history file marked
	// failed (sessionStore.failed). The store marks it at every failed read
	// or append it gives the Builder (sessionStore.note); the failures that
	// it would not mark, which only a Builder's own checks of what the store
	// gave back or a block that passed state.Log's CRC-32C and does not
	// decode could give, a bug or damage the check missed, are marked where
	// unbuilt is set, so that the precondition holds by construction, a line
	// that changes nothing where the store marked the failure (finding
	// unbuilt-cleared-only-by-rebuild of the adversarial check of J82's
	// design, its optional line).
	unbuilt bool
	// bound bounds the chain derivations of the history queries of every
	// view of the session, older ones included, and the batches of views
	// History makes from them (tree.DeriveBound; the slice 4 plan's note of
	// 2026-12-11 beside 2.2): every tree the session builds is bound to it,
	// the rebuilt one and the one decoded from the cache at Open, and the
	// trees Merge and Spill make from them carry it. Its own lock, not the
	// gate, guards it: the engine holds it (holdBound) around each step of
	// a merge, the tree.Merge of its records, the settling of its release
	// state and its spill, and not while it reads the step's segments from
	// the vault folder (Vault.merge); around every save made during a
	// session, each call that can change a file of the state folder
	// (heldDir), the saves of a listing's batch, of timers with the
	// sentinel's files and of the keys each under one hold, the cache's
	// write with its flush of the history file under one, and each other
	// save under a hold of its own, as each save of an acceptance's seen
	// reset is (the main Claude session's decision J58 of 2026-12-15,
	// finding seen-reset-one-hold-claim-false of the review of 12.3);
	// around the catch-up of the cache's tree at Open; around the merge
	// and spill of the release state of the orphan clock once a listing
	// ends (releaseRoots); and while it rebuilds, the reads of the
	// seen segments included, which the Builder's memory grows with, and
	// while it settles the rebuilt tree: beside none of these may a derived
	// set stand under decision Q3 (the main Claude session's decision J26
	// of 2026-12-15). holds counts the engine's holds in force, so that one
	// taken inside another nests in it; it is read and changed under the
	// gate, or by Open before the Vault is given out. Queries take the
	// bound outside the gate, a wait for it ending with the query's context
	// where it has one (EntryContext, Content). No history query may be
	// asked while the engine holds it.
	bound *tree.DeriveBound
	holds int
	// cache is what the session keeps for the write policy of the tree's
	// cache (cache.go; the plan's 2.3 and 3.4). oldHists are the
	// generations of the history file that a rebuild in the session left,
	// each with views published over it, open until Close for the views
	// held over them (the plan's 2.4). rebuildFailed is when a rebuild
	// during the session last failed, zero once one succeeds: the next is
	// not tried before Limits.FullListing has passed since (rebuildInSession).
	cache         cacheState
	oldHists      []*sessionStore
	rebuildFailed time.Time
	// staleLogs counts the old generations of the history file that Open
	// could not remove (layout 4); it is set before Open returns.
	staleLogs int
	// tagsDropped counts the tags the session dropped from seen/tags past
	// its budget (Status.Overflow.SeenTags): changed under the gate, and
	// read by Status without it.
	tagsDropped atomic.Int64
	// life ends when Close begins, so that a refresh stops between two
	// published steps of a merge, or between two files of a listing, rather
	// than make Close wait for the rest (the plan's 2.3 and 3.3; finding
	// close-waits-for-listing of the review of slice 4's part B1).
	life context.Context
	end  context.CancelFunc

	// snap is the newest view, facts what the last key-file pass found
	// that Status reports, lfacts what the last listing of log/ and packs/
	// found that it reports, and keychain the key KeyForKeychain gives;
	// each is replaced whole, never changed.
	snap     atomic.Pointer[Snapshot]
	facts    atomic.Pointer[keyFacts]
	lfacts   atomic.Pointer[listFacts]
	keychain atomic.Pointer[KeychainItem]
	// layout is set while the last refresh found an entry standing in the
	// place of keys/, packs/ or log/ (StopLayout; F-198), or a write of the
	// vault folder gave store.ErrLayout since (noteWriteStop). wstops holds
	// the stops that only a failed write sets, replaced whole under the
	// gate (writeStops; the slice 5 plan's S5-13 and S5-18).
	layout atomic.Bool
	wstops atomic.Pointer[writeStops]
	// ownWaits is what the session waits for of its own segments, which
	// Status gives as Waiting.Own, published whole under the gate
	// (publishOwnWaits; the slice 5 plan's S5-33).
	ownWaits atomic.Pointer[ownWaitFacts]
	// merged is Status.Merged: set as each listing ends, with the merges
	// that end it (refreshFolder), from what it left; cleared when it fails,
	// when a refresh or an acceptance's plan fails before its listing ends
	// (Refresh, planNow; the main Claude session's decision J62 of
	// 2026-12-19), and when a rebuild unpublishes the tree (unpublishTree).
	merged atomic.Bool
	// failure is the session's last failed access to its state that
	// stopped a refresh or an unlock (Status.LastStateWriteFailure, M2R-55).
	failure atomic.Pointer[StateWriteFailure]
	// blind: a key-file pass of this session ran blind (keyPass.blind), so
	// KeyForKeychain gives no key for the rest of the session. It is read
	// and changed only under the gate.
	blind bool
	// sent is the sentinel of the seen set (sentinel.go), read and changed
	// only under the gate, and sfacts what its last verdict gives Status,
	// replaced whole as each verdict is shown, once the view is published
	// with it (showVerdict). provisional is a copy of sent.provisional for
	// Status, set as a listing marks a row (lister.markShard) and cleared
	// once the verdict it leads to is shown, so that Status lists
	// StopReportOnly from the moment the views a refresh publishes turn
	// report-only, also when the refresh stops before its verdict (finding
	// e5-stop-lags-provisional-verdict of the review of the fixes of the
	// plan's sub-step 8, parts 1 to 4).
	sent        *sentinel
	sfacts      atomic.Pointer[sentFacts]
	provisional atomic.Bool
	// otherVault is the other-vault fact of the last key-file pass whose
	// results the session took (keyPass.otherVault; M2R-26), read and
	// changed only under the gate, so that a view is report-only before
	// Status says why (publishKeys).
	otherVault bool
	// rkeys is the copy of the ring's keys that Read and MatchContent use
	// without the gate (readRing; design 5.1), published by publishKeys
	// whenever the ring changed since the copy before, which rorder
	// fingerprints (keyRing.order), read and changed only under the gate;
	// copies is the index of the copies of segments under other names that
	// the listing identified, by object id, which Read reads a segment's
	// inline table from when its correct name holds no file or not its
	// bytes (copyIndex; Vault.segmentBytes; Vault.publishCopies), published
	// under the gate; packs and inline are the session's caches of
	// pack headers and of inline tables (design 5.7), and found what Read
	// found missing, which the next refresh hands to the presence check
	// (readFound).
	rkeys  atomic.Pointer[readRing]
	rorder []byte
	copies atomic.Pointer[copyIndex]
	packs  packHeaders
	inline inlineTables
	found  readFound
}

// KeychainItem is the key M4 stores in the keychain after an unlock
// (design 5.1): the vault id, the key id and the vault key.
type KeychainItem struct {
	VaultID, KeyID [16]byte
	Key            seal.Key
}

// KeyForKeychain returns the key for M4 to store in the keychain after an
// unlock (design 5.1): the current key's, and during an unresolved key fork
// the key of F-085's winner among the current keys' key files this device
// recorded, the file of the highest fileGen, ties broken by the larger
// SHA-256 of its bytes, so the key to seal with is the same on every device
// that holds both files. The key is the one under which the winner's
// recorded key file, or another recorded key file of the winner's key,
// authenticated in this session, never another key the session may hold
// for that key id (Vault.boundKeyOf; B3 of the binding of a key id to its
// key, the owner's decision on question Q24 of the slice 4 plan). The item
// is zero when the session does not hold the winner's key, as when the
// fork's other key was recorded in an earlier session and this one was
// opened with the losing key's password or keychain key [judgement], and
// after Close.
// It is zero too while this device's anchors must be rebuilt, both its
// copies damaged or both missing while the manifest names it (S4-7;
// M2R-25): the device cannot then check a key against the supersessions it
// recorded, so an old password or an old keychain key opens the vault on
// the old key, and M4 stores no key until accepting the folder rebuilds
// anchors (M2R-5; the main Claude session's decision on finding
// damaged-anchors-old-key-keychain of the third fix round of the review of
// slice 4's part A). And it is zero for the rest of a session one of whose
// key-file passes ran blind, S4-7 holding while it could read no recorded
// key file of any current key, so that it could check no key against one
// (keyPass.blind; the main Claude session's decision (3) of 2026-12-14):
// such a session saves nothing and merges no new segment, and M4 stores no
// key from it. It never takes the gate (design 4.2).
func (v *Vault) KeyForKeychain() KeychainItem {
	if it := v.keychain.Load(); it != nil {
		return *it
	}
	return KeychainItem{}
}

// Snapshot returns the newest view of the vault (design 5.1). It never
// blocks and never takes the gate. A view held past Close still answers
// what it holds in memory.
func (v *Vault) Snapshot() *Snapshot { return v.snap.Load() }

// NewNodeID draws a node id for a node a batch creates (F-125), from
// Options.Source, under the gate, so that ops of one batch, and of the
// parts SplitBatch makes, can name it as their parent (M2R-29; the slice 5
// plan's S5-2): a Source from seal.TestOnlySource is not safe for
// concurrent use, so no draw may run beside a Commit's. It waits while a
// Commit holds the gate: draw a batch's ids before committing it. Never
// call it from an Op's Stable or Content, nor while holding a lock that
// either needs: Commit calls both under the gate, a sync.Mutex, which the
// same caller cannot take twice, so such a call never returns (the plan's
// question P-2, as the main Claude session's decision J89 of 2026-12-30
// answered it).
//
// Not built yet: it draws nothing, takes no lock and gives an error that
// says so (the plan's sub-step 2).
func (v *Vault) NewNodeID() (format.NodeID, error) {
	return format.NodeID{}, notBuilt("NewNodeID")
}

// Close ends the session: later calls of the methods that take the gate
// return ErrClosed. It closes this device's state of the vault and wipes
// the keys the session held (design 5.3, best effort). It ends the session
// before it takes the gate, so a refresh or an Unlock that holds the gate
// stops at its next check of the session, its key-file pass included,
// before its next read of a key file (keyPass.stop; the third choice beside
// the slice 4 plan's 4.7, the owner's decision of 2026-12-13), and Close
// then waits for that one read. Before the history file closes, Close
// writes the tree's cache when its write policy says so (cacheDue; the
// plan's 3.4): a failed write is recorded as Status.LastStateWriteFailure
// and joined into Close's error, so that the caller can log it, and the
// session closes all the same, the next Open starting from the older cache
// or rebuilding (the main Claude session's decisions C2 and C8 of
// 2026-12-14). A session in which a read failed on the generation of the
// history file that the cache on disk names (cacheState.onDisk: the one the
// cache Open loaded names, or the one the session's last successful write
// of the cache named; sessionStore.readFailed) leaves no cache the next
// Open would take: once closed, every generation of the history file it
// held is removed, so the next Open finds the generation the cache names
// missing and rebuilds (layout 7), where it would otherwise take the cache
// and meet the same failure, a record the failure held back staying out of
// every view of a session that closes before its first refresh (the main
// Claude session's decision G24 of 2026-12-15, finding
// g7-no-rebuild-without-refresh of the review of sub-step 9's round 2).
// Such a session writes no cache over that generation (cacheDue), so this
// holds whether the rebuild the failure asks for is still due, failed, or
// made a new generation over which every write of the cache failed. After
// failed appends alone, as on a full disk, the session keeps the
// generations, whose reads work, so the next Open takes the cache and
// catches up as far as the failure lets it (decision G7), where a rebuild
// would fail while appends still fail (decision G31 of 2026-12-15, finding
// g24-drop-after-append-failure-fails-next-open of the review of sub-step
// 9's round 3); and so it does after a failed read of a generation the
// cache on disk does not name, as an old one read through a view still
// held, or the one a rebuild during the session replaced, once a cache of
// the rebuilt tree was written, so the next Open takes that cache (decision
// J52 of 2026-12-15, findings g31-drops-recovered-sessions-cache and
// g31-old-generation-read-drops-fresh-cache of the reviews of decision
// G31's build). A generation that cannot be removed now, as one another
// process holds open on Windows, stays, and the next Open may take the
// cache [judgement]. Read, Content and MatchContent, which never take the
// gate, give ErrClosed from the moment Close begins. A second Close does
// nothing.
//
// Before the cache, Close saves the own lines and own/chain that the
// session holds as resolved and has not saved, own state only, not while
// S4-7 holds, a failed save recorded as Status.LastStateWriteFailure and
// Close going on (saveOwn; the slice 5 plan's S5-11 and S5-28; the main
// Claude session's decision J96 of 2026-12-30, point 1).
func (v *Vault) Close() error {
	v.shut.Store(true)
	if v.end != nil {
		v.end()
	}
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	if v.ring != nil {
		v.ring.wipe()
	}
	// The copy Read uses is wiped once no reader is opening a file with it.
	if r := v.rkeys.Swap(nil); r != nil {
		r.wipe()
	}
	// The item a reader may still be copying is not wiped, only dropped.
	v.keychain.Store(nil)
	if v.ss == nil {
		return nil
	}
	// A refusal before a commit's first point, as a refresh that keeps
	// failing, may have kept every commit of the session from saving what
	// it holds unsaved, and a later Open would then give up the number of
	// a segment that reached the folder, if the segment left the folder
	// before that Open (decision J96, point 1, on finding J95-3 of the
	// adversarial check of decision J95). A failed save is recorded, Close
	// goes on, and its error holds the failure, as it holds a failed cache
	// write's (decisions C8 and J97).
	var oerr error
	if v.stateHeld() == nil {
		oerr = v.saveOwn(false)
		v.noteFailure(oerr)
	}
	var cerr error
	if now := v.o.Clock.Now(); v.cacheDue(now, true) {
		cerr = v.writeCache(now)
		v.noteFailure(cerr)
	}
	// A view held past Close answers what it holds in memory, and its
	// history reads fail (layout 4), over every generation the session
	// opened.
	stores := append([]*sessionStore{v.hist}, v.oldHists...)
	// Only a failed read of the generation the cache on disk names asks for
	// the removal (decisions G24, G31 and J52).
	drop := v.cache.onDisk != nil && v.cache.onDisk.readFailed.Load()
	errs := []error{oerr, cerr}
	for _, h := range stores {
		errs = append(errs, h.close())
	}
	if drop {
		// The cache names one of these generations, or one gone already
		// (decisions G24, G31 and J52). An error leaves the file for the
		// next Open.
		for _, h := range stores {
			if gen, ok := h.made(); ok {
				_ = v.ss.dir.RemoveLog(historyFile, gen)
			}
		}
	}
	errs = append(errs, v.ss.dir.Close())
	return errors.Join(errs...)
}

// runKeys runs a key-file pass over the rows of keys/ the session last read
// (the slice 4 plan's 3.1 step 6 and 3.2 step 1): copies are the keyfiles
// copies when the caller loaded them, at Open, pinned the bytes of the key
// file the person's unlocker opened in this call, by SHA-256, which the
// pass takes rather than read that file again (keyPass.pinned), rk the
// recovery key the person typed for this call, if any (F-083), and given
// the ids of the keys the person's unlocker gave in this call, at Open or
// Unlock. A pass given such keys refuses the unlocker with ErrStaleKey when
// each is stale, or one this device records nothing of, and no key file of
// them is a key replacement it records, and takes back what it proved,
// authenticated and gave the unlocker (keyPass.refused). Once the session
// exists, at Unlock and at a refresh, the pass stops before each read of a
// key file once ctx or the session has ended (Vault.ended), so that Close
// waits for one read, not for the rest of the pass (the third choice beside
// the plan's 4.7, the owner's decision of 2026-12-13); at Open there is no
// session yet.
func (v *Vault) runKeys(ctx context.Context, now time.Time, copies [][]byte, pinned map[[sha256.Size]byte][]byte, rk *format.RecoveryKey, given ...[16]byte) (*passResult, error) {
	p := &keyPass{
		ctx: ctx, s: v.s, floor: v.o.Floor, now: now, grace: v.o.Limits.Grace,
		ks: v.keys, ring: v.ring, anchors: v.anchors, copies: copies, pinned: pinned,
		firstSeen: v.ss.firstSeen(), rk: rk, given: setOf(given), noCopies: v.ss.durableBad,
		budget: v.o.keyBudget(), countPass: v.o.countPass,
	}
	if v.life != nil {
		p.stop = func() error { return v.ended(ctx) }
	}
	res, err := p.run()
	if err == nil {
		forgetRecordedAside(res)
	}
	return res, err
}

// publishKeys makes what a saved key-file pass decided the session's: the
// anchors it keeps, the facts Status reports, with the stops of local
// state, and the key KeyForKeychain gives (boundKeyOf), none while anchors
// must be rebuilt (sessionState.anchorsLost), and none for the rest of the
// session once a pass ran blind (keyPass.blind). The save may have loaded
// keyfiles and found it damaged or newer (S4-7): the view is then
// published again, report-only, before Status lists the stop, as at Open
// (design 6.1, "Versions"; finding fit/in-session-damage-not-report-only of
// the review of slice 4's part A). So is a view whose report-only the
// pass's other-vault fact changes (M2R-26), before Status lists the fact.
// It publishes the copy of the ring's keys that Read and MatchContent use
// (publishReadRing). It reports whether it published a view.
func (v *Vault) publishKeys(res *passResult) (published bool) {
	v.otherVault = res.facts.otherVault
	v.publishReadRing()
	published = v.republish()
	v.anchors = res.anchors
	f := res.facts
	f.stateDamaged, f.stateNewer = len(v.ss.damaged) > 0, len(v.ss.newer) > 0
	// Status counts the candidate keys past Rule E's cap (the main Claude
	// session's decision J24 of 2026-12-15).
	f.candidates = v.ring.dropped
	// Status lists the set-aside key files (sub-step 11).
	for _, s := range res.anchors.SetAside {
		f.setAside = append(f.setAside, SetAsideFact{KeyFile: wire.ObjectID(s.ObjectID), Date: time.Unix(0, s.Date).UTC()})
	}
	v.facts.Store(&f)
	v.blind = v.blind || res.blind
	var item *KeychainItem
	if res.hasWinner && !v.ss.anchorsLost && !v.blind {
		if k := v.boundKeyOf(res); k != nil {
			item = &KeychainItem{VaultID: v.vaultID, KeyID: res.winner, Key: k.key}
		}
	}
	v.keychain.Store(item)
	return published
}

// boundKeyOf returns the key under which the winner's recorded key file
// authenticated in this session, or else another recorded key file of the
// winner's key, or nil: the key this device binds to that key id (B3 of the
// binding of a key id to its key, the owner's decision on question Q24 of
// the slice 4 plan), never another key the ring may hold for it, such as a
// root that an unlocker gave for a key file the binding refused.
func (v *Vault) boundKeyOf(res *passResult) *ringKey {
	via := func(sum [sha256.Size]byte) *ringKey {
		if st := v.keys.files[sum]; st != nil && st.auth != nil && st.auth.via != nil && !st.auth.via.dropped {
			return st.auth.via
		}
		return nil
	}
	if k := via(res.winnerSHA); k != nil {
		return k
	}
	for _, e := range res.anchors.Entries {
		if e.KeyID == res.winner {
			if k := via(e.SHA256); k != nil {
				return k
			}
		}
	}
	return nil
}

// viewReportOnly reports whether a view the session publishes now is
// report-only (design 5.6): while a state file of this device loaded
// damaged in both copies, or of a newer schema, at Open or during the
// session (design 6.1, "Versions"; S4-7), which only accepting the folder
// or a newer build ends; while the sentinel's last verdict says so, a seen
// segment missing or not delivered for Limits.Grace (F-222), or the
// listing under way found one missing (sentinel.provisional; the slice 4
// plan's 3.2 step 3); and while keys/ holds another vault's key files and
// none of this vault's (otherVault; M2R-26). Every view takes its
// report-only from here when it is published.
func (v *Vault) viewReportOnly() bool {
	return v.ss.reportOnly() || v.otherVault || v.sent != nil && (v.sent.reportOnly || v.sent.provisional)
}

// publishView publishes the view of the tree t, report-only as
// viewReportOnly says now, with its reference to the session (the slice 5
// plan's S5-31).
func (v *Vault) publishView(t *tree.Snapshot) {
	v.publish(&Snapshot{Snapshot: t, session: v, reportOnly: v.viewReportOnly()})
}

// publishPlaceholder publishes the placeholder of a rebuild during the
// session (layout LR-13; the plan's 3.4, "Unpublish first"): an empty tree
// over a store that holds no block, Rebuilding and report-only, whose
// Entry waits, so that the views of the old tree go once M3 lets go of
// them, and only the Builder is alive. It too refers to the session (the
// slice 5 plan's S5-31).
func (v *Vault) publishPlaceholder() {
	v.publish(&Snapshot{Snapshot: tree.Empty(placeholderStore{}), session: v, reportOnly: true, rebuilding: true})
}

// publish makes s the session's view, given to the tests' seam when set.
func (v *Vault) publish(s *Snapshot) {
	v.snap.Store(s)
	if v.o.published != nil {
		v.o.published(s)
	}
}

// republish publishes the view again when its report-only differs from
// what viewReportOnly says now, and reports whether it did; the placeholder
// of a rebuild is not published again, since it stays report-only until
// the rebuilt view replaces it.
func (v *Vault) republish() bool {
	s := v.snap.Load()
	if s == nil || s.rebuilding || s.reportOnly == v.viewReportOnly() {
		return false
	}
	v.publishView(s.Snapshot)
	return true
}

// deriveBoundBytes is the limit of the session's tree.DeriveBound: what
// the derived sets of history queries hold at once, but for a single
// derivation larger than it, which runs alone [judgement: the 11.85 MiB
// that the highest steady point of the slice 2 benchmark on macOS at 1.2
// million versions left under 98 MiB, less the 3.00 MiB by which its two
// runs differed (design 9.5's note of 2026-12-11), rounded down; it holds
// the largest History set at the plan's scale, 7.83 MiB for the 90,001
// versions of the memory benchmark's autosaved file, measured by
// allocation; to be set again from BenchmarkMemoryAt200k's history-queries
// case]. The check of the history-limit design measured more for that
// file on the prototype: the bound counts its set at 7.82 MiB, a History
// of it holds 8.04 MiB of live heap at its first version, 8.25 MiB with
// chunk lists, and a derivation rises about 0.5 MiB above the set it ends
// with; so the queries can hold about 8.5 MiB at a steady point, not 8
// [measured by that check on darwin/arm64 with Go 1.26.0, finding
// q3-arithmetic-optimistic; the main Claude session's decision J26]. The
// batches of views History makes count in the bound too (decision J26),
// so beside a History of that file a batch takes the rest of the limit,
// about 0.2 MiB, and any other derivation drops the History's set, which
// its next batch derives again.
const deriveBoundBytes = 8 << 20

// holdBound holds the bound of history queries (Vault.bound) for the
// engine, unless a hold of the engine is in force already, in which this
// one nests, and returns what ends it. It is called under the gate, or by
// Open before the Vault is given out; no history query may be asked until
// what it returns is called.
func (v *Vault) holdBound() (release func()) {
	if v.holds++; v.holds == 1 {
		v.bound.Hold()
	}
	return func() {
		if v.holds--; v.holds == 0 {
			v.bound.Release()
		}
	}
}

// heldDir is the state folder of a session once its Vault is made
// (opener.start): each call that can change a file of it, every save, the
// removals, and the creation and cutting back of a log of the history
// file, holds the bound of history queries for the engine (holdBound), so
// that no derived set of a query stands beside a save made during the
// session, whatever save it is (the main Claude session's decision J26 of
// 2026-12-15). The reads pass through unheld.
type heldDir struct {
	stateDir
	v *Vault
}

func (d heldDir) SaveAnchors(a *state.Anchors) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveAnchors(a)
}

func (d heldDir) SaveKeyFiles(k *state.KeyFiles) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveKeyFiles(k)
}

func (d heldDir) SaveSeenShard(b byte, s *state.SeenShard) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveSeenShard(b, s)
}

func (d heldDir) SaveSeenTags(s *state.SeenTags) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveSeenTags(s)
}

func (d heldDir) SaveOwnChain(c *state.OwnChain) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveOwnChain(c)
}

func (d heldDir) SaveOwnTag(tag [16]byte, n uint32, s *state.OwnShard) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveOwnTag(tag, n, s)
}

func (d heldDir) SaveRefused(f *state.Refused) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveRefused(f)
}

func (d heldDir) SaveTimers(t *state.Timers) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveTimers(t)
}

func (d heldDir) SaveSentinelShard(b byte, s *state.SentinelShard) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveSentinelShard(b, s)
}

func (d heldDir) SaveAccepted(a *state.Accepted) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveAccepted(a)
}

func (d heldDir) SaveFacts(id [16]byte, f *state.Facts) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveFacts(id, f)
}

func (d heldDir) RemoveFacts(id [16]byte) error {
	defer d.v.holdBound()()
	return d.stateDir.RemoveFacts(id)
}

func (d heldDir) SaveCache(write func(io.Writer) error) error {
	defer d.v.holdBound()()
	return d.stateDir.SaveCache(write)
}

func (d heldDir) CreateLog(name string, gen [16]byte) (*state.Log, error) {
	defer d.v.holdBound()()
	return d.stateDir.CreateLog(name, gen)
}

func (d heldDir) OpenLog(name string, gen [16]byte, n int64) (*state.Log, error) {
	defer d.v.holdBound()()
	return d.stateDir.OpenLog(name, gen, n)
}

func (d heldDir) RemoveLogs(name string, keep [16]byte) error {
	defer d.v.holdBound()()
	return d.stateDir.RemoveLogs(name, keep)
}

func (d heldDir) RemoveLog(name string, gen [16]byte) error {
	defer d.v.holdBound()()
	return d.stateDir.RemoveLog(name, gen)
}

func (d heldDir) RebuildManifest() error {
	defer d.v.holdBound()()
	return d.stateDir.RebuildManifest()
}

// stateDir is what the engine calls of the state folder of one vault (the
// slice 4 plan's 2.5): a *state.Dir, or in tests a wrapper that fails the
// n-th write or a chosen call. The history file's logs that CreateLog and
// OpenLog give are reached only through treeStore.
type stateDir interface {
	LoadManifest() ([]string, error)
	LoadAnchors() (*state.Anchors, error)
	SaveAnchors(a *state.Anchors) error
	LoadKeyFiles() (*state.KeyFiles, error)
	SaveKeyFiles(k *state.KeyFiles) error
	LoadSeenShard(b byte) (*state.SeenShard, error)
	SaveSeenShard(b byte, s *state.SeenShard) error
	LoadSeenTags() (*state.SeenTags, error)
	SaveSeenTags(s *state.SeenTags) error
	LoadOwnChain() (*state.OwnChain, error)
	SaveOwnChain(c *state.OwnChain) error
	LoadOwnTag(tag [16]byte, n uint32) (*state.OwnShard, error)
	SaveOwnTag(tag [16]byte, n uint32, s *state.OwnShard) error
	LoadRefused() (*state.Refused, error)
	SaveRefused(f *state.Refused) error
	LoadTimers() (*state.Timers, error)
	SaveTimers(t *state.Timers) error
	LoadSentinelShard(b byte) (*state.SentinelShard, error)
	SaveSentinelShard(b byte, s *state.SentinelShard) error
	LoadAccepted() (*state.Accepted, error)
	SaveAccepted(a *state.Accepted) error
	LoadFacts(id [16]byte) (*state.Facts, error)
	SaveFacts(id [16]byte, f *state.Facts) error
	FactsIDs(fn func(id [16]byte, own bool) error) error
	RemoveFacts(id [16]byte) error
	LoadCache(read func(io.Reader) error) error
	SaveCache(write func(io.Writer) error) error
	CreateLog(name string, gen [16]byte) (*state.Log, error)
	OpenLog(name string, gen [16]byte, n int64) (*state.Log, error)
	RemoveLogs(name string, keep [16]byte) error
	RemoveLog(name string, gen [16]byte) error
	RebuildManifest() error
	DurablePresent() ([]string, error)
	Close() error
}

var _ stateDir = (*state.Dir)(nil)
