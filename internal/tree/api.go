// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"errors"
	"hash/maphash"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// CodeVersion is the tree's code version. The merged-tree cache's key
// records it, so a change to what the merge derives, or to the cache's
// bytes, forces a rebuild instead of trusting a cache an older build wrote
// (M2 design 6.2, condition M2R-53). Raise it with any such change.
//
// Version 2 (cut 1 of layout section 8): a chunk row keeps the chunk id's
// first 8 bytes, a head row its content block, and the order of a node's
// heads its groups; the trees are those of version 1.
//
// Version 3 (cut 3 of layout section 8): the deleted nodes that nothing in
// memory needs leave the node rows for the directory of deleted nodes out
// of memory, which the cache holds after them; the trees are those of
// version 2.
//
// Version 4 (cut 5 of layout section 8): a head row keeps no modified
// time, which the history holds, and every head with content names its
// content block, a folder's and an empty file's too; the trees are those
// of version 3.
//
// Version 5: the code is that of version 4, and the fixed set of
// TestCodeVersionPinned gains one case of each outcome of F-199 to F-210
// it lacked, so that a change to one of those rules fails that test until
// this is raised. The listing of version 5 holds every line of version
// 4's and adds the new nodes' lines.
//
// Version 6: the cache has no section of extra holders, which nothing read
// (finding equivalence/holders-never-read), and the Builder's Bloom filter
// is built for at least emptyBloomIDs ids, as Empty's is (finding
// concurrency/bloom-rebuild-after-empty-builder-sized-for-two); the trees
// are those of version 5.
//
// Version 7: the release set names orphan roots, each by its node and the
// parent id that holds it back, not nodes, and the cache keeps it so
// (finding rules/f207-release-keyed-by-node); and the versions of a loop
// of counted bases at one place share the placement-since F-209 gives
// them, where a walk over them had cut the loop where it met it (finding
// rules/f209-psince-loop-decoder-overflow). The fixed set of
// TestCodeVersionPinned gains a case of each: its listing holds every line
// of version 6's and adds the new nodes' lines.
//
// Version 8: Merge and the Builder refuse with ErrEntry every base list
// the record decoder refuses, a move of other than one base among them
// (finding merge/equivalence/move-of-two-bases-still-diverges), so the
// fixed set's move with no base becomes a move whose base is a refused
// version of its node that names none, which reaches no id as it did; the
// cache holds that refused version and the move's one base, and the
// listing is version 7's, line for line.
//
// Version 9: the folder index keeps, of each hash's entries, those whose
// nodes show with no collision suffix first (finding
// tests/hostile/recovered-name-per-stat-unsuffixed-member), so the cache
// holds its entries in that order; the trees are those of version 8.
//
// Version 10: Merge and the Builder refuse with ErrEntry every chunk-list
// entry and file size the record decoder refuses (F-127: a pack entry at
// an offset below 42 or whose frame ends past 33,554,336, an inline entry
// over 1 MiB, a size that is not the sum of the chunks' plain lengths), and
// a refused-version map whose base list is out of ascending order, names
// an id twice or names more than 256 (finding
// merge/checkentry-accepts-format-refused-fields). So the fixed set's two
// pack entries move from offsets 3 and 5 to 42: the cache differs from
// version 9's in those two bytes and the code version's, and the listing
// is version 9's, line for line.
//
// Version 11: the release set has a mode, "only these" or "every orphan
// root but these" (Input.ReleaseAllBut; the main Claude session's decision
// G1 of 2026-12-15), which the cache holds in one byte after the set, its
// last; the trees are those of version 10, and the fixed sets' caches,
// whose mode is "only these", differ from version 10's in that byte and the
// code version's.
const CodeVersion = 11

// Entry is one record of a merged segment, copied out of format.Record,
// whose Raw and Fields alias the segment body (M2 design 3.1, 3.2). The
// tree keeps none of its slices. Fields a record's kind does not carry are
// ignored.
type Entry struct {
	Version    format.VersionID
	Kind       format.RecordKind
	Node       format.NodeID
	Parent     format.NodeID
	Name       string // stored bytes, used as stored (F-133)
	NodeKind   format.NodeKind
	Size       uint64
	Modified   int64
	Executable bool
	Chunks     []format.ChunkRef
	Base       []format.VersionID
	Written    int64            // F-128
	Target     format.VersionID // discard only
	Level      uint16           // raise-min-writer only
	Home       Home
}

// Home says where a record was read, and the facts of its segment that are
// shown to a person. Label and Time may be false (design 8.5); they are for
// display only. Every record of one segment carries the same facts; if two
// entries disagree, the tree keeps the facts that sort first, by Time, then
// KeyID, Tag and Label, so the result never depends on arrival order.
type Home struct {
	Segment wire.ObjectID
	Index   int      // the record's index in its segment
	KeyID   [16]byte // the segment's key id
	Tag     [16]byte // the segment's device tag
	Label   string   // device label as stored (F-107)
	Time    int64    // segment time (F-106)
}

// Refused is what the merge needs about one version the device refused
// (R7-16, R7-22): its node and its base ids. Only refused versions of a
// version's own node replace its base ids (F-200; layout condition LR-6).
type Refused struct {
	Node format.NodeID
	Base []format.VersionID
}

// Input is one merge step. Refused and Release are whole sets, not changes
// to them: a merge recomputes what differs from its previous snapshot's.
// Release is the release set: the orphan roots whose hold has ended (M2
// design 3.1 and 5.3.1), each named as Orphans gives it. Merge keeps it by
// reference and never changes it; the caller must not change it either.
type Input struct {
	Add     []Entry
	Remove  []wire.ObjectID
	Refused map[format.VersionID]Refused
	Release map[Root]bool
	// ReleaseAllBut is the release set's mode. When false, "only these":
	// the roots Release names are released. When true, "every orphan root
	// but these": every orphan root is released but those Release names,
	// a root that a later merge makes included, so that the engine's orphan
	// clock, while the spell of roots past its share is due, names at most
	// that share, the roots it still holds back, however many roots the
	// tree holds (the main Claude session's decision G1 of 2026-12-15). The
	// result is a function of the records, the refused-version map and this
	// release state alone (M2 design 3.5).
	ReleaseAllBut bool
}

// Root names one orphan root (F-207) in the release set, as the engine's
// orphan clock records it (M2 design 5.3.1): its node and the parent id
// that holds it back, its Orphan's Node and Missing. A node's own
// placement and each of its conflict copies (condition M2R-2) are roots of
// their own, so the clock releases each at least an hour after it first
// saw that root, not when another root of the node is due (finding
// rules/f207-release-keyed-by-node). Two of them that one parent id holds
// back are one root, and a root stays released while a new version of its
// node keeps it waiting for the same parent.
type Root struct {
	Node    format.NodeID
	Missing format.NodeID
}

// Fingerprint returns rt's 8-byte fingerprint under seed: maphash of its
// node and the parent id that holds it back, so that a caller keeps a set
// of roots in 8 bytes a root (Snapshot.OrphanRootFingerprints), as the
// engine's orphan clock does (the main Claude session's decision J80 of
// 2026-12-26). Two roots give one fingerprint by chance alone, about once
// in 2^64 for a pair [judgement: maphash's spread, not a cryptographic
// bound]; under a seed of maphash.MakeSeed, which nothing outside the
// process reads, no writer of records can choose roots that do. It
// allocates nothing.
func (rt Root) Fingerprint(seed maphash.Seed) uint64 {
	var b [32]byte
	copy(b[:16], rt.Node[:])
	copy(b[16:], rt.Missing[:])
	return maphash.Bytes(seed, b[:])
}

// Changes says what a merge changed in the rendered tree: the nodes whose
// rendering changed, in ascending byte order of node id. A node's rendering
// is what Node shows of it and, for a file node, its conflict copies as
// Conflicts gives them; a node whose folder moved, but that stays in it
// under its own name, has not changed.
type Changes struct {
	Nodes []format.NodeID
}

// CacheKey is the key of the merged-tree cache (M2 design 6.2, with the
// layout's StoreGen and StoreLen). The engine fills it: the tree records it
// with an encoded snapshot and gives it back on decode, and the engine
// rebuilds when it differs from the current inputs in anything but the
// segments merged since and the release set.
type CacheKey struct {
	// Segments lists the merged segments the snapshot holds in full, in
	// ascending byte order (layout condition LR-2).
	Segments []wire.ObjectID
	// Retirements, CountingRuns, Refused and Release are the SHA-256 of the
	// engine's encoding of each input.
	Retirements  [32]byte
	CountingRuns [32]byte
	Refused      [32]byte
	Release      [32]byte
	// Profile is names.ProfileID and Unicode is names.UnicodeTables().
	Profile uint16
	Unicode string
	// Code is the CodeVersion of the build that wrote the cache.
	Code uint32
	// StoreGen names the store generation that holds the snapshot's
	// blocks, and StoreLen is that store's length when the snapshot was
	// encoded.
	StoreGen [16]byte
	StoreLen int64
}

// State is a node's state (M2 design 3.3 step 7, F-206).
type State uint8

// The node states.
const (
	// StateUnknown is a node with no version, only discards or ids that
	// name it as a parent, or one with versions but no head (F-206). It is
	// not rendered, the tree listing has no line for it, and Node does not
	// report it.
	StateUnknown State = iota
	// StateLive is a node with a kept head (F-203).
	StateLive
	// StateDeleted is a node whose heads are all deletes.
	StateDeleted
	// StateKept is a deleted folder kept for its children (step 7). The
	// placement steps set it.
	StateKept
)

// Slot says what a version is now (M2 design 3.2).
type Slot uint8

// The slots.
const (
	// SlotNotHead is a version that a counted base of another version of
	// its node names (F-201).
	SlotNotHead Slot = iota
	// SlotWinner is the winner group's representative (F-205).
	SlotWinner
	// SlotWinnerMember is any other member of the winner group.
	SlotWinnerMember
	// SlotConflict is the representative of a conflict group of a file
	// node (F-205), which the mirror shows as a conflict copy.
	SlotConflict
	// SlotConflictMember is any other member of a conflict group.
	SlotConflictMember
	// SlotLosingPlacement is a member of a losing group of a folder node,
	// which only keeps its place in the history (M2-D6).
	SlotLosingPlacement
	// SlotDiscarded is a head that is not a delete and that an applied
	// discard names (F-203).
	SlotDiscarded
	// SlotDeleteHead is a head that is a delete (F-201); it is never shown.
	SlotDeleteHead
)

// GroupView is one group of a node's kept heads (F-204).
type GroupView struct {
	// Representative is the group's latest member (F-205).
	Representative format.VersionID
	// Members lists every member, the representative included, in
	// ascending byte order of version id.
	Members []format.VersionID
}

// NodeView is what a snapshot shows of one node (M2 design 3.2). A deleted
// node carries no groups: Heads gives its heads.
type NodeView struct {
	ID format.NodeID
	// Kind is the winner's node kind; for a deleted node, that of its
	// latest version other than a delete (F-207). It is 0 while not known:
	// the winner is a move whose content is waiting.
	Kind  format.NodeKind
	State State
	// Parent and Name are the stored placement: the winner's
	// representative's parent id and name, or for a deleted folder the
	// version that would place it if it were kept for its children (F-206),
	// when there is one.
	Parent format.NodeID
	Name   string
	// Shown says the node shows in the tree: it is live or kept for its
	// children, and it does not wait for data (3.3 steps 7 and 8).
	Shown bool
	// RenderedParent and RenderedName are where a shown node shows: the
	// folder it is in, the root's zero id included, and its stored name
	// with any collision suffix (3.3 steps 8 and 9, F-209). InRecovered
	// says it shows directly under Recovered, which has no node id, and Why
	// says why. All four are unset for a node that is not shown.
	RenderedParent format.NodeID
	RenderedName   string
	InRecovered    bool
	Why            Why
	// OrphanRoot says the node is an orphan root (F-207): the parent id it
	// is placed by names a node with no version, or one whose kind is not
	// known yet, or it is a folder kept for its children with no version to
	// place it from (F-206). Waiting says it waits for data: it is an
	// orphan root that the release set does not name, or it is under one.
	// Missing is then that orphan root's missing parent id, or in the
	// second case the root's own id (F-211).
	OrphanRoot bool
	Waiting    bool
	Missing    format.NodeID
	// DiscardsVoid says the node's discards are void (F-203), so a new
	// version that names every live head resolves it, not another discard
	// (M2-D54).
	DiscardsVoid bool
	// ContentWaiting says the winner is a move whose content is waiting
	// (F-202, F-205).
	ContentWaiting bool
	// Winner is the winner group (F-205).
	Winner GroupView
	// Conflicts are a file node's conflict groups, in ascending byte order
	// of representative.
	Conflicts []GroupView
	// Losing are a folder node's losing groups, kept only in its history
	// (M2-D6), in ascending byte order of representative.
	Losing []GroupView
}

// VersionView is what a snapshot shows of one version (M2 design 3.2).
type VersionView struct {
	ID      format.VersionID
	Node    format.NodeID
	Kind    format.RecordKind // format.KindPut, KindMove or KindDelete
	Written int64
	Home    Home
	// Bases are the counted bases (F-200), in ascending byte order. Heads
	// leaves them nil: they are derived from the node's history, which
	// Version reads.
	Bases []format.VersionID
	Slot  Slot
	// Parent and Name place a put or a move; PlacementSince is 3.3 step
	// 9's, the written time for a delete.
	Parent         format.NodeID
	Name           string
	PlacementSince int64
	// The content, for a put and for a move whose content is known: a move
	// takes it from the put its chain reaches (F-202). NodeKind is 0 for a
	// delete and while the content waits.
	NodeKind       format.NodeKind
	ContentWaiting bool
	Size           uint64
	Modified       int64
	Executable     bool
	// ContentHome is the Home of the put whose chunk list the version uses,
	// itself for a put: its segment's inline table holds the list's
	// location-0x02 entries, and its key id is the one the chunk ids were
	// computed under.
	ContentHome Home
	// Chunks is a file's chunk list.
	Chunks []format.ChunkRef
}

// Head is one head of a node with its slot (F-201 to F-205), as Heads gives
// it.
type Head struct {
	VersionView
	// Representative is the latest member of the head's group, the head
	// itself when it is the representative. It is zero for a discarded
	// head and a delete head, which are in no group.
	Representative format.VersionID
}

// Why says why a node, or a conflict copy, shows directly under Recovered
// (M2 design 3.3 step 8).
type Why uint8

// The reasons.
const (
	// WhyNone: it does not show directly under Recovered.
	WhyNone Why = iota
	// WhyParent: the parent id it is placed by is its own node's id, or
	// names a file node, live or deleted (F-207).
	WhyParent
	// WhyReleased: it is an orphan root that the release set names
	// (F-207).
	WhyReleased
	// WhyCycle: it is the folder whose parent edge is the latest of a
	// cycle (F-208).
	WhyCycle
)

// Conflict is one file node with conflict heads (F-205).
type Conflict struct {
	Node format.NodeID
	// Winner is the winner group's representative.
	Winner format.VersionID
	// Copies lists the node's conflict heads, in ascending byte order of
	// representative.
	Copies []Copy
}

// Copy is one conflict head of a file node (F-205): the representative of
// a conflict group, which the mirror shows as a copy of the node under a
// name of its own (M3), and the folder it shows in, placed from its own
// parent id (3.3 step 8, condition M2R-2).
type Copy struct {
	Representative format.VersionID
	// Shown says the copy shows: it does not wait for data. Folder is then
	// the folder it shows in, the root's zero id included, and InRecovered
	// says it shows directly under Recovered, which has no node id, with
	// Why.
	Shown       bool
	Folder      format.NodeID
	InRecovered bool
	Why         Why
	// OrphanRoot says the copy is an orphan root of its own (F-207).
	// Waiting says it waits for data, as an orphan root the release set
	// does not name or in a folder that waits, and Missing is the parent id
	// that holds that orphan root back.
	OrphanRoot bool
	Waiting    bool
	Missing    format.NodeID
}

// Orphan is one orphan root (F-207): a node, or a conflict copy of one,
// placed by a parent id that names a node with no version or one whose
// kind is not known yet; or a folder kept for its children with no version
// to place it from (F-206). Orphans lists released roots too, so the
// engine's clock keeps them released. The release set names it by Root.
type Orphan struct {
	Node format.NodeID
	// Version is the version the orphan root is placed from: the winner's
	// representative, a conflict copy's representative, or a kept folder's
	// placement. It is zero for a kept folder with no such version.
	Version format.VersionID
	// Copy says the orphan root is a conflict copy of Node.
	Copy bool
	// Missing is the parent id that holds it back, or for a kept folder
	// with no version to place it from, its own id.
	Missing format.NodeID
	// Released says the release set names its Root, so it shows under
	// Recovered.
	Released bool
}

// Root returns the orphan root's name in the release set: its node and
// the parent id that holds it back.
func (o Orphan) Root() Root { return Root{Node: o.Node, Missing: o.Missing} }

// Location is where a chunk a head names lives, for dedup (M2 design 3.4).
type Location struct {
	Location format.ChunkLocation
	// Object is the pack (location 0x01), or the segment whose inline
	// table holds the chunk: the content home for 0x02, the named segment
	// for 0x03.
	Object wire.ObjectID
	// Offset and SealedLen locate the frame in its pack (0x01 only).
	Offset    uint64
	SealedLen uint32
	PlainLen  uint32
	// KeyID is the key id of the content home's segment, under whose key
	// the chunk id was computed (F-045).
	KeyID [16]byte
}

// ObjectUse is one object that the chunk lists of kept heads name (F-203,
// F-126), as Objects gives it: a pack, or a segment whose inline table a
// location-0x03 entry names (F-176). The engine checks each against the
// folder's listing, so that data the tree shows is found missing even when
// nothing reads it (M2 design 5.7, "Missing data over time").
type ObjectUse struct {
	// Location is format.InPack for a pack and format.InlineElsewhere for
	// a segment.
	Location format.ChunkLocation
	Object   wire.ObjectID
	// KeyID is the key id of the content home of the entries that name the
	// object (F-126), under whose key the writer computed their chunk ids. A
	// writer reuses a chunk of a pack, or of another segment's inline table,
	// only under that object's own key (F-096, F-114), so the entries that
	// name one object share its key id; should entries under several key
	// ids name one object, which only records written to do so give, KeyID
	// is the least of them.
	KeyID [16]byte
	// End is, for a pack, the end of the last frame its entries name: the
	// largest offset plus sealed length, which the pack's length must reach.
	// It is 0 for a segment, since no entry says where in it a chunk lies.
	End uint64
}

// VersionRef names one version by its node and version id, as Using gives
// it.
type VersionRef struct {
	Node    format.NodeID
	Version format.VersionID
}

// ErrEntry refuses an entry that no record the format decodes can be, and
// a refused-version map that decoded records cannot give. Of a put, move,
// delete or discard it refuses: a version or discard of the root node; a
// put of an unknown node kind; a name the format refuses; a base list the
// format refuses (more than 256 base ids, base ids out of ascending order
// or one id twice, a delete of no base id, or a move of other than exactly
// one: F-172's field table); a chunk-list entry the format refuses (an
// unknown location, a plain length of 0 or over 16 MiB, an inline entry
// over 1 MiB, a pack entry whose sealed length is not its plain length
// plus 40, whose offset is below 42 or whose frame ends past 33,554,336,
// or fields its location does not use: F-126, F-127); a file put whose
// size is not the sum of its chunks' plain lengths (F-127), or is 2^48 or
// more; a folder put with a size, a chunk or the executable bit; a record
// index below 0 or above 2^32-1; and a row too large for one block. Of a
// refused-version map it refuses a refused version recorded under the root
// node, which is no record's node (F-125), and a base list of more than 256
// ids, or with ids out of ascending order or one id twice. It does not
// refuse a record longer than the format's 1 MiB that fits a block; an
// entry of an inline chunk that its segment's inline table does not hold,
// which only the segment says; a raise-min-writer's level, which a reader
// refuses at 0 and above its segment's writer level; or a refused version's
// base count for its kind, a move's other than one or a delete's none,
// since the map holds no kind; and it ignores the fields an entry's kind
// does not carry. It is a caller's error, not a refusal of vault bytes:
// the engine passes only decoded records.
var ErrEntry = errors.New("tree: an entry that no decoded record can be")

// ErrCache refuses merged-tree cache bytes that Decode cannot use: more than
// its max bytes, malformed or inconsistent bytes, a cache another code
// version wrote, or one naming a block past its key's StoreLen (layout
// section 7). The engine then rebuilds the tree (M2 design 6.2).
var ErrCache = errors.New("tree: the merged-tree cache cannot be used")
