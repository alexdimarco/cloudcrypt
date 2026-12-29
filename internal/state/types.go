// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

// The value types of the state files (M2 design 6.2, as corrected by the
// notes beside it). They hold plain values only: 16-byte ids, 32-byte
// hashes, integers, flags, strings and bytes, since state imports none of
// format, wire, seal, names or tree.
//
// Times are int64 counts of nanoseconds since the Unix epoch, as
// time.Time.UnixNano gives and as a segment stores its own time (F-106).
// Every one is a value the engine passes from its injected clock; state
// reads no clock (6.1, "Times").
//
// An object id is the first 16 bytes of the SHA-256 of a file's exact bytes
// (F-012). Where a type keeps a file's SHA-256, its object id is not stored
// again: ObjectID derives it [judgement].
//
// A list that is empty loads as nil.

// Anchors is the durable file anchors (6.2): what the device learned from
// the key files of its vault that it authenticated, which the vault folder
// cannot give back (7.1, 7.2, 7.6, 7.7).
type Anchors struct {
	// VaultID is the vault id the device recorded from the first key file
	// it authenticated (F-171). It is the id the Dir was opened with: a
	// Save of another id is refused, and a copy holding another id is
	// damaged.
	VaultID [16]byte
	// MarkFileGen and MarkKeyGen are the recorded marks: the highest
	// fileGen and key generation over the entries whose key is not
	// superseded and whose file was not accepted as gone (7.1). The engine
	// computes them from Entries and stores them, since 6.2's table lists
	// them [judgement].
	MarkFileGen uint64
	MarkKeyGen  uint32
	// Entries holds one entry per authenticated key file (F-081, 7.1),
	// never a number from an unverified header. No two have the same
	// SHA-256.
	Entries []KeyFileEntry
	// Superseded lists the key ids found superseded (7.2, proposed F-213).
	// The device records them and never drops one.
	Superseded [][16]byte
	// Retired lists the key ids recorded as retired (7.2, R7-5, proposed
	// F-214). The device never drops one, not even when the person accepts
	// the folder (7.7 step 6).
	Retired [][16]byte
	// SetAside is the set-aside list (7.6 "End", 7.7 step 3).
	SetAside []SetAside
	// Hold is the merge hold's record (7.6), written before anything of
	// the refresh that starts it is merged (6.3); nil while no hold is on.
	Hold *Hold
}

// KeyFileEntry is the device's record of one key file of its vault that
// authenticated (6.2 "anchors", 7.1).
type KeyFileEntry struct {
	// SHA256 is the SHA-256 of the key file's exact bytes.
	SHA256 [32]byte
	// FileGen is the authenticated header's fileGen (F-054, F-081).
	FileGen uint64
	// KeyID is the key id the file's slots wrap (F-053).
	KeyID [16]byte
	// KeyGen is the file's key generation (7.1).
	KeyGen uint32
	// MinWriter is the file's minWriter (F-031), for the key-file half of
	// the effective minWriter (F-189, 4.10).
	MinWriter uint16
	// History lists the key ids in the file's history block (7.2). The
	// keys themselves are never stored (6.4).
	History [][16]byte
	// Cutoffs holds the readings of the file's cutoff blocks (F-066 to
	// F-069, 7.2).
	Cutoffs []Cutoff
	// FirstAuthenticated is when the file first authenticated on this
	// device (6.2).
	FirstAuthenticated int64
	// AcceptedGone says the person accepted the file as gone (7.7 step
	// 4); such an entry counts again once a file with its SHA-256 is back
	// in the folder (7.1).
	AcceptedGone bool
}

// ObjectID returns the key file's object id, the first 16 bytes of its
// SHA-256 (F-012).
func (e KeyFileEntry) ObjectID() [16]byte { return objectIDOf(e.SHA256) }

// Cutoff is the reading of one cutoff block (F-066, F-068) and its body
// hash (6.2 "anchors").
type Cutoff struct {
	// BodyHash is the SHA-256 of the block's exact stored body, by which
	// counting compares blocks across key files (7.2, M2-D25).
	BodyHash [32]byte
	// SealingKeyID names the key the block is sealed under (F-067).
	SealingKeyID [16]byte
	// Retired lists the key ids the block retires (F-068).
	Retired [][16]byte
	// Runs lists the runs the block accepts (F-066, 7.3).
	Runs []Run
	// RecordedDuringHold says the block was first recorded while the merge
	// hold was on; it does not count until the hold ends, when the engine
	// clears the flag (7.6, M2R-14).
	RecordedDuringHold bool
}

// Run is one run of a cutoff block (F-066, 7.3).
type Run struct {
	// Tag is the device tag of the run's segments.
	Tag [16]byte
	// Count is the number of segments in the run, at least 1.
	Count uint32
	// NewestSeq is the newest segment's sequence number.
	NewestSeq uint64
	// NewestHash is the SHA-256 of the newest segment's exact bytes.
	NewestHash [32]byte
}

// SetAside is one entry of the set-aside list (6.2 "anchors", 7.6 "End",
// 7.7 step 3).
type SetAside struct {
	// ObjectID is the file's object id or, for a file not delivered, the
	// object id its name claims (6.2).
	ObjectID [16]byte
	// SHA256 is the SHA-256 of the file's bytes, all zero when not known
	// (a file not delivered). When known, ObjectID is its first 16 bytes.
	SHA256 [32]byte
	// Reason says why the file was set aside, as a code the engine
	// defines; state does not read it [judgement: 6.2 names a reason and
	// gives it no form].
	Reason uint8
	// Date is when the file was set aside.
	Date int64
	// AbsentWhenSetAside says the file was not in the folder, or had not
	// finished arriving, when it was set aside; such an entry lapses when
	// a file with its object id (or its SHA-256, if known) is next
	// delivered whole (7.6 "End", 7.7 step 3, M2R-7).
	AbsentWhenSetAside bool
}

// Hold is the merge hold's record (6.2 "anchors", 7.6).
type Hold struct {
	// Since is when the hold started.
	Since int64
	// Triggers lists the key files that started or keep the hold.
	Triggers []HoldTrigger
}

// HoldTrigger is one trigger of the merge hold, by object id and SHA-256
// when known (6.2 "anchors", 7.6).
type HoldTrigger struct {
	// ObjectID is the trigger's object id, or the one its name claims.
	ObjectID [16]byte
	// SHA256 is its SHA-256, all zero when not known (a file not
	// delivered when recorded, M2R-36). When known, ObjectID is its first
	// 16 bytes.
	SHA256 [32]byte
}

// KeyFiles is the durable file keyfiles (6.2): the exact bytes of every key
// file of the vault that this device authenticated. They hold only the
// wrapped keys and sealed blocks the vault folder carried, so they are no
// secret in 6.4's sense.
type KeyFiles struct {
	// Files holds each key file's exact bytes, 1 byte to 4 MiB (F-086).
	// A file's object id is the first 16 bytes of the SHA-256 of its bytes
	// (F-012); no two files have the same object id.
	Files [][]byte
}

// SeenShard is one of the 256 durable files seen/xx (6.2, M2-D21): the
// entries of the seen set whose object id begins with the byte xx.
type SeenShard struct {
	// Entries holds the shard's entries; no two have the same object id.
	Entries []SeenEntry
}

// SeenEntry is one segment of the seen set (5.6, 6.2), or a "gone" entry
// that accepting the folder dropped (M2R-8).
type SeenEntry struct {
	// SHA256 is the full SHA-256 of the segment's bytes, for the
	// acceptance walk and the fork rule (5.6).
	SHA256 [32]byte
	// Size is the segment file's size in bytes.
	Size uint64
	// ModTime is the segment file's modification time as the listing gave
	// it, in nanoseconds since the Unix epoch, so 5.4's change signal (size
	// or modification time) survives a restart (the note of 2026-12-09
	// beside 6.2's seen row).
	ModTime int64
	// Name is the name the engine read the segment under, as the engine
	// gives it; a sync client may have renamed it (5.6, F-019).
	Name string
	// Tag, Seq and Prev are the segment's device tag, sequence number and
	// previous-segment hash (F-102 to F-104).
	Tag  [16]byte
	Seq  uint64
	Prev [32]byte
	// KeyID names the key the segment is sealed under.
	KeyID [16]byte
	// Gone marks the chain fields of a segment that accepting the folder
	// dropped: such an entry continues walks (7.3) and never counts for
	// the sentinel (7.7 step 5, M2R-8).
	Gone bool
}

// ObjectID returns the segment's object id (F-012).
func (e SeenEntry) ObjectID() [16]byte { return objectIDOf(e.SHA256) }

// SeenTags is the durable file seen/tags (6.2, 5.6).
type SeenTags struct {
	// Tags holds one entry per tag; no two have the same tag. They are in
	// the order of their last merge, most recent last, as the engine keeps
	// them; a Load gives that order back, so after a restart the engine can
	// still keep in a seen list the 1,024 tags merged most recently (4.7).
	Tags []SeenTag
}

// SeenTag is what seen/tags keeps about one device tag (6.2, 5.6).
type SeenTag struct {
	// Tag is the device tag.
	Tag [16]byte
	// HighestSeq is the highest merged sequence number of the tag, and
	// HighestHash that segment's SHA-256.
	HighestSeq  uint64
	HighestHash [32]byte
	// HighestNamed is the highest sequence number of the tag that merged
	// segments' seen lists name, for withholding (5.6, proposed F-233).
	HighestNamed uint64
}

// OwnChain is the durable file own/chain (6.2, 4.7, 4.8).
type OwnChain struct {
	// Tag is the device's current tag (F-100, F-102).
	Tag [16]byte
	// NextSeq is the next sequence number under Tag (F-103).
	NextSeq uint64
	// Prev is the SHA-256 of this device's previous segment of Tag, all
	// zero before sequence 1 (F-104).
	Prev [32]byte
	// OldTags lists the tags this device sealed under before Tag, oldest
	// first: the old tag and its own segments stay in the record (4.8,
	// R7-1). With Tag they say which own/<tag>-<n> files exist
	// [judgement: 6.2 names the files but not how to find them again].
	OldTags [][16]byte
}

// OwnShardSize is how many sequence numbers one own/<tag>-<n> file holds:
// file n holds sequence numbers 256n+1 to 256n+256 (M2R-12).
const OwnShardSize = 256

// OwnShardOf returns the number n of the own/<tag>-<n> file that holds
// sequence number seq, and false for sequence number 0, which no segment
// has (F-103), or for one past 2^40, which no device reaches.
func OwnShardOf(seq uint64) (uint32, bool) {
	if seq == 0 || (seq-1)/OwnShardSize > 1<<32-1 {
		return 0, false
	}
	return uint32((seq - 1) / OwnShardSize), true
}

// OwnShard is one durable file own/<tag>-<n> (6.2 as corrected by M2R-12):
// one line per segment this device sealed under the tag, for 256 sequence
// numbers. The per-record facts are in the segment's facts file.
type OwnShard struct {
	// Lines holds the file's lines. Each has a sequence number of the
	// file's range; no two have the same object id. A sequence number can
	// have several lines: an abandoned one and the one that reused it, or
	// a first seal and its re-seal after ErrNameTaken (4.9).
	Lines []OwnLine
}

// OwnLine is the per-segment line of one segment this device sealed (6.2,
// 4.9, M2R-12).
type OwnLine struct {
	// Seq is the segment's sequence number.
	Seq uint64
	// SHA256 is the sealed segment's SHA-256, recorded before the segment
	// can exist (4.9 step 2, R7-1).
	SHA256 [32]byte
	// KeyID names the key the segment is sealed under.
	KeyID [16]byte
	// State is pending, published or abandoned (4.9).
	State OwnState
}

// ObjectID returns the segment's object id (F-012).
func (l OwnLine) ObjectID() [16]byte { return objectIDOf(l.SHA256) }

// OwnState is the state of an own segment's line (4.9).
type OwnState uint8

// The states of 4.9 and its crash table.
const (
	// OwnPending: recorded before PutNew of the segment.
	OwnPending OwnState = 1
	// OwnPublished: the segment is in the vault folder.
	OwnPublished OwnState = 2
	// OwnAbandoned: no file has the pending object id; the hash stays
	// among the own segments.
	OwnAbandoned OwnState = 3
)

// Refused is the durable file refused (6.2, 7.5): facts about refused
// segments, recorded before a segment leaves the seen set and the tree
// (6.3).
type Refused struct {
	// Segments holds one entry per refused segment; no two have the same
	// object id.
	Segments []RefusedSegment
}

// RefusedSegment is what refused keeps about one refused segment and its
// versions (6.2, 7.5, R7-22).
type RefusedSegment struct {
	// SHA256 is the segment's SHA-256.
	SHA256 [32]byte
	// KeyID names the key that sealed it.
	KeyID [16]byte
	// Tag, Seq and Prev are its device tag, sequence number and
	// previous-segment hash; they continue walks through it (7.3, M2R-13)
	// and let a later segment of the tag clear its line (7.5, M2R-18).
	Tag  [16]byte
	Seq  uint64
	Prev [32]byte
	// Label and Time are the device label and time as written (F-106,
	// F-107); they may be false (5.8).
	Label string
	Time  int64
	// Own says this device sealed it, by the own-segment record (R7-1).
	Own bool
	// WhenRefused is when the device refused it.
	WhenRefused int64
	// Acknowledged says the person acknowledged its warn-only line (R7-15).
	Acknowledged bool
	// Waiting says it was recorded because it now waits rather than
	// being refused (5.3 step 5, 7.3, M2R-13).
	Waiting bool
	// MergedBefore says this device merged it before refusing it, which
	// lets it count as delivered for withholding (5.6, M2R-45)
	// [judgement: the note needs the fact kept; 6.2 does not list it].
	MergedBefore bool
	// VersionsKnown says Versions holds the facts of the segment's
	// versions. It is false for a segment the engine recorded past the
	// budget of refused (the note of 2026-12-09 beside 6.2) with its
	// segment-level facts only: its versions are unknown, and Versions is
	// empty.
	VersionsKnown bool
	// Versions holds the facts of each version in the segment. A version's
	// key id and whether it is own are the segment's [judgement: 6.2 lists
	// both per version; nested here, they would only repeat the segment's].
	Versions []RefusedVersion
}

// ObjectID returns the segment's object id (F-012).
func (s RefusedSegment) ObjectID() [16]byte { return objectIDOf(s.SHA256) }

// RefusedVersion is what refused keeps about one version of a refused
// segment (6.2, 7.5).
type RefusedVersion struct {
	// Version is the version id: the SHA-256 of the record's exact bytes
	// (F-129).
	Version [32]byte
	// Node is the node id the record names.
	Node [16]byte
	// Kind is the record's kind byte (F-118).
	Kind uint8
	// BaseKnown says Base holds the record's base ids, so an empty Base is
	// a first put. It is false when the bases are unknown: a segment that
	// had left the folder when it was refused, and whose rows a rebuild
	// dropped (layout LR-10), leaves only its facts file, which keeps no
	// bases (M2R-9). Base is then empty, and the engine leaves the version
	// out of the tree's refused-version map, so a base naming it stays a
	// pending name, an incomplete view (7.5 and its note of 2026-12-09).
	BaseKnown bool
	// Base lists the record's base ids, at most 256; for a discard, its
	// target (R7-12) [judgement: as the engine gives them].
	Base [][32]byte
	// ChunksKnown says Chunks holds the put's chunk list. It is false for
	// a version whose list the device no longer has (7.5, M2-D60), for an
	// own put and for a record that is not a put.
	ChunksKnown bool
	// Chunks is the chunk list of a put this device did not seal (7.5):
	// each chunk's id and plain length, enough for MatchContent (5.1,
	// M2R-17).
	Chunks []ChunkFact
	// Bytes holds the exact bytes of this device's own refused delete,
	// discard or raise-min-writer record (7.5); empty otherwise, and
	// always empty in a segment that is not own.
	Bytes []byte
}

// ChunkFact is one entry of a refused put's chunk list (7.5).
type ChunkFact struct {
	// ChunkID is the chunk id (F-045).
	ChunkID [32]byte
	// PlainLen is the chunk's plain length.
	PlainLen uint32
}

// Accepted is the durable file accepted (M2R-9, 7.7): the AcceptResult
// list, kept until the caller confirms each entry with AckAccepted.
type Accepted struct {
	// Versions lists the versions that left the view, own versions first
	// (7.7).
	Versions []AcceptedVersion
	// Unknown lists segments that left the view whose versions are
	// unknown, because their one-copy facts file was damaged while the
	// segment was gone; doctor names them by tag and sequence number
	// (M2R-9's residual) [judgement: the note names them and gives no
	// file for them]. The engine also lists here, by tag and sequence
	// number, a segment whose versions found no room within its budget of
	// versions, and one whose row an acceptance kept and a rebuild could
	// not read, which may merge again (the main Claude session's decision
	// J59 of 2026-12-19, for M2's slice 4).
	Unknown []AcceptedSegment
	// Incomplete marks a list that could not hold every acceptance whole:
	// since the caller last confirmed the whole list, an entry found no
	// room within the engine's budget, or the engine rebuilt the list after
	// it loaded damaged, its entries not yet confirmed lost, so a segment
	// that left the view may be named nowhere. The engine clears it only
	// once the caller confirms the whole list (the main Claude session's
	// decisions J17 and J43 of 2026-12-15, for M2's slice 4).
	Incomplete bool
	// HeldUnlisted marks that an acceptance has begun to reset the seen
	// set, and rows whose records the tree from before it held may have
	// left the view without being listed here yet: the engine sets it with
	// the acceptance's first save of this list, before the seen set
	// changes, and clears it only with a save that also lists each such
	// row it cannot read, made by a rebuild during the session or by the
	// next Open, so that the knowledge outlives a quit, a cancel or a
	// crash (the main Claude session's decisions J78 and J79 of
	// 2026-12-26, for M2's slice 4). A later schema of accepted keeps the
	// mark's meaning, or migrates it (design 6.1, "Versions").
	HeldUnlisted bool
}

// AcceptedVersion is one version that left the view when the person
// accepted the folder (7.7, M2R-9), from a facts file.
type AcceptedVersion struct {
	// Version, Node and Kind are the record's version id, node id and kind.
	Version [32]byte
	Node    [16]byte
	Kind    uint8
	// Own says this device sealed it.
	Own bool
}

// AcceptedSegment is a segment that left the view with its versions
// unknown (M2R-9's residual).
type AcceptedSegment struct {
	// ObjectID is the segment's object id.
	ObjectID [16]byte
	// Tag and Seq are its device tag and sequence number.
	Tag [16]byte
	Seq uint64
}

// Facts is one write-once facts file, facts/<xx>/<object id> (M2R-9,
// M2R-12): the per-record facts of one segment, written in two copies
// before the "pending" line of an own segment, or in one copy before
// another device's segment enters the seen set.
type Facts struct {
	// Own says the segment is this device's: its facts file has two copies
	// and keeps the exact bytes of its delete, discard and
	// raise-min-writer records.
	Own bool
	// Records holds one entry per record of the segment.
	Records []RecordFact
}

// RecordFact is the facts of one record (M2R-9, M2R-12).
type RecordFact struct {
	// Version, Node and Kind are the record's version id, node id and kind
	// byte.
	Version [32]byte
	Node    [16]byte
	Kind    uint8
	// Bytes holds the record's exact bytes for an own delete, discard or
	// raise-min-writer record (4.9 step 2); empty otherwise, and always
	// empty when the segment is not own.
	Bytes []byte
}

// Timers is the rebuildable file timers (6.2): first-seen times. If it is
// lost, every 24-hour clock starts again, so reports come later and nothing
// is lost.
type Timers struct {
	// LastFullListing is the time of the last full listing (5.3.1).
	LastFullListing int64
	// NotDelivered lists files not delivered yet, key files included
	// (5.4, 7.1).
	NotDelivered []NotDeliveredFile
	// WaitingForKey lists segments waiting for a key (5.5 step 2, F-187).
	WaitingForKey []WaitingSegment
	// WaitingRuns lists runs whose walk met a missing segment (7.4).
	WaitingRuns []WaitingRun
	// Withheld lists tags whose named sequence numbers no delivered
	// segment reaches (5.6, proposed F-233).
	Withheld []WithheldTag
	// DataMissing lists packs and segments that kept heads name and that
	// are missing or short (5.7).
	DataMissing []MissingObject
	// OrphanRoots lists orphan roots with their missing parent (5.3.1).
	OrphanRoots []OrphanRoot
	// OrphanOverflowSince is when the engine's current spell of orphan
	// roots past its share of OrphanRoots began, 0 while none is past it:
	// those roots share it as their first-seen time (the M2 slice 4 plan's
	// S4-10, and the main Claude session's decision of 2026-12-14 on
	// finding orphan-share-filled-by-writer-without-key).
	OrphanOverflowSince int64
	// UnreadableKeyFiles lists key files of the current key generation
	// that the device cannot authenticate, which keep segments under
	// retired keys waiting (7.3, R7-18, M2R-30).
	UnreadableKeyFiles []UnreadableKeyFile
	// Misnamed lists the identifications of misnamed files (5.4).
	Misnamed []MisnamedFile
}

// NotDeliveredFile is a file not delivered yet (5.4, F-018, F-188).
type NotDeliveredFile struct {
	// Name is its name relative to the vault folder, with "/"
	// separators, as the engine gives it.
	Name string
	// FirstSeen is when the engine first saw it not delivered.
	FirstSeen int64
}

// WaitingSegment is a segment waiting for its key (5.5 step 2).
type WaitingSegment struct {
	// ObjectID is the segment's object id; KeyID the key it waits for.
	ObjectID  [16]byte
	KeyID     [16]byte
	FirstSeen int64
}

// WaitingRun is a counting run whose walk met a missing segment (7.4).
type WaitingRun struct {
	// BlockHash, Tag, NewestSeq and Count name the run: its block's body
	// hash and the run's own fields.
	BlockHash [32]byte
	Tag       [16]byte
	NewestSeq uint64
	Count     uint32
	// StoppedAt is how far the walk got: the sequence number of the
	// segment it could not reach [judgement: 7.4 gives no form].
	StoppedAt uint64
	// Missing is that segment's SHA-256.
	Missing [32]byte
	// FirstSeen is when the run first waited.
	FirstSeen int64
}

// WithheldTag is a tag whose highest named sequence number no delivered
// segment reaches (5.6, proposed F-233).
type WithheldTag struct {
	Tag [16]byte
	// Seq is the highest sequence number the merged seen lists name.
	Seq       uint64
	FirstSeen int64
}

// MissingObject is a pack or segment that a kept head names and that is
// missing or short (5.7).
type MissingObject struct {
	ObjectID  [16]byte
	FirstSeen int64
}

// OrphanRoot is an orphan root and the parent it waits for (5.3.1).
type OrphanRoot struct {
	Node      [16]byte
	Parent    [16]byte
	FirstSeen int64
}

// UnreadableKeyFile is a key file of the current key generation that the
// device cannot authenticate (7.3, R7-18, M2R-30).
type UnreadableKeyFile struct {
	ObjectID  [16]byte
	FirstSeen int64
}

// SentinelShard is the rebuildable file sentinel/xx, one for each shard of
// the seen set (seen/xx): the first-missing time of each row of that shard
// that the engine's sentinel found missing or not delivered and has not
// found present and delivered since, one clock per seen segment, which no
// rename, folder that cannot be listed or restart starts again (F-222; the
// slice 4 plan's question Q31, choice (a), built in its sub-step 8). One
// file a shard, so a refresh that changes one row's time writes the times
// of that shard alone (the note of 2026-12-14 beside the plan's Q31 gives
// the measurement). If it is lost, those 24-hour clocks start again, as
// every timer's does (6.2).
type SentinelShard struct {
	// Rows holds the rows' times, in ascending order of object id, each
	// object id beginning with the shard's byte.
	Rows []MissingRow
}

// MissingRow is the first-missing time of one row of the seen set.
type MissingRow struct {
	ObjectID [16]byte
	// Since is when the sentinel first found the row's segment missing or
	// not delivered, in nanoseconds since the Unix epoch.
	Since int64
}

// MisnamedFile is the identification of a misnamed file by its name, size
// and modification time, so an unchanged copy is not read again (5.4).
type MisnamedFile struct {
	// Name is relative to the vault folder, with "/" separators.
	Name    string
	Size    uint64
	ModTime int64
	// ObjectID is the object id its content gave.
	ObjectID [16]byte
}

// objectIDOf returns the object id of a file whose SHA-256 is sum (F-012).
func objectIDOf(sum [32]byte) (id [16]byte) {
	copy(id[:], sum[:16])
	return id
}
