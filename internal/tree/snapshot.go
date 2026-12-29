// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"maps"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Snapshot is an immutable view of the merged tree that readers share
// without copying (design 5.2). It is safe for concurrent use: its tables
// never change once it is returned, and the queries that read its Store
// read only blocks, which never change.
//
// In memory it keeps only what describes the current tree (layout 2.2):
// node rows, but for the deleted nodes that are no folder and that no row
// in memory names, of which a directory keeps the id, the newest block and
// the kind (layout section 8, cut 3); the head rows of nodes that are not
// Deleted, with an entry of
// each chunk of their chunk lists that keeps the chunk id's first 8 bytes,
// and the block whose row holds the whole list (layout section 8, cut 1)
// and the modified time, which a head row does not keep (cut 5);
// segment and object rows; the names heads use; the folder index; hash
// indexes; a Bloom filter over the record ids in the Store; and small
// tables. The row of every version and discard, heads included, is in the
// Store, one chain of blocks per node.
type Snapshot struct {
	st Store

	nodes nodeTable
	hist  table[uint64] // each node's newest block, packed; 0 for none
	heads table[headRow]
	// crefs holds, for each head row, the block whose rows hold the row of
	// the put whose content the head takes (the head itself for a put), as
	// hist holds a block: a packed Store reference or an overlay tag; 0
	// for a head with no content, a delete head or a move whose content
	// waits. Heads reads a head's chunk list (layout section 8, cut 1) and
	// its modified time (cut 5) from there, and Chunk the whole chunk id. A
	// table of its own, as hist is (condition LR-4), so that Spill, which
	// gives each head whose content row was in the overlay its Store
	// block, copies its small pages and not the head rows'.
	crefs  table[uint64]
	chunks table[chunkRow]
	// cplace holds, for each chunk row in the chunk index, its place among
	// the rows of its prefix that its prefix's chain does not hold
	// (chunkChain), which with the prefix keys its slot: 0 for a row on the
	// chain; k for the row of place k, from 2; and for the row of place 1,
	// how many rows have places, with placeFirst set. A column of its own,
	// apart from the chunk rows, which stay 24 bytes (layout section 8, cut
	// 1), and sparse, so that it takes memory only where rows past a
	// chain's chunkChain are.
	cplace  sparseTable
	objects table[wire.ObjectID]
	segs    table[segRow]
	names   arena
	folders folderIndex
	// deleted is the directory of deleted nodes out of memory (layout
	// section 8, cut 3; deleted.go).
	deleted deletedIndex

	nodeIdx  hashIndex // node id -> node row
	headIdx  hashIndex // head version id -> head row
	chunkIdx hashIndex // (chunk id prefix, place) -> chunk row (indexChunk)
	segIdx   hashIndex // segment id -> segment row
	objIdx   hashIndex // pack or segment id -> object row

	// bloom holds the id of every row merged, in the Store or the
	// overlay, so "absent" is certain whichever holds the row.
	bloom    bloom
	maxRaise uint16
	// recShown says a node or a conflict copy shows directly in Recovered,
	// which then shows in the root (F-210); place sets it, and Decode
	// derives it again.
	recShown bool
	// recName is Recovered's name (F-210, recoveredName), which depends
	// only on the names shown in the root: place sets it, the incremental
	// placement when the root's names change, and Decode derives it again,
	// so a query reads it instead of looking for it (finding
	// hostile/recovered-name-per-stat). Not in the cache.
	recName string
	// waits holds, in ascending order, the node rows that wait for data,
	// and multi those with two or more heads, which alone can have
	// conflict copies. Neither is in the cache: the placement keeps them,
	// and the Builder and Decode derive them, so that a merge finds the
	// waiting children of a folder, and the conflict copies a change may
	// move, without reading every node row.
	waits, multi []uint32

	small *smallTables
	ov    overlay // rows merged since the last spill (layout 2.2)

	// bound, when not nil, bounds the chain derivations of the history
	// queries of this snapshot and of every snapshot made from it
	// (DeriveBound; DeriveBound.Bind).
	bound *DeriveBound
}

// fork returns a snapshot that shares every page and small table of s and
// owns none, for a call that makes a new snapshot from s: whatever the call
// changes it copies first, so s never changes (layout 4).
func (s *Snapshot) fork() *Snapshot {
	return &Snapshot{
		st:    s.st,
		nodes: s.nodes.fork(), hist: s.hist.fork(), heads: s.heads.fork(), crefs: s.crefs.fork(), chunks: s.chunks.fork(),
		cplace:  s.cplace.fork(),
		objects: s.objects.fork(), segs: s.segs.fork(), names: s.names.fork(), folders: s.folders.fork(),
		deleted: s.deleted.fork(),
		nodeIdx: s.nodeIdx.fork(), headIdx: s.headIdx.fork(), chunkIdx: s.chunkIdx.fork(),
		segIdx: s.segIdx.fork(), objIdx: s.objIdx.fork(),
		bloom: s.bloom.fork(), maxRaise: s.maxRaise, recShown: s.recShown, recName: s.recName,
		waits: s.waits, multi: s.multi,
		small: s.small.fork(), ov: s.ov.fork(),
		bound: s.bound,
	}
}

// derivePlaced sets what a placed snapshot keeps beside its tables and the
// cache does not hold: whether Recovered shows, its name (F-210), and waits
// and multi. place calls it, Decode calls it once its checks pass, and so
// does the Decode with FuzzCacheDecode's bug planted in it
// (fuzz_plant_test.go), so that the plant differs from Decode only in the
// check it leaves out.
func (s *Snapshot) derivePlaced() {
	s.recShown = s.recoveredShown()
	s.recName = s.recoveredName()
	s.deriveRowLists()
}

// deriveRowLists sets waits and multi from the node rows, as the Builder
// and Decode do once; a merge keeps them up to date.
func (s *Snapshot) deriveRowLists() {
	s.waits, s.multi = nil, nil
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		n := s.nodes.at(r)
		if n.flags&nfWaits != 0 {
			s.waits = append(s.waits, r)
		}
		if n.nheads >= 2 {
			s.multi = append(s.multi, r)
		}
	}
}

// The fixed node rows (layout 2.2): the root, whose id is 16 zero bytes,
// and Recovered, which has no id and is never in the node index.
const (
	rowRoot      = 0
	rowRecovered = 1
)

// nodeRow is one node (layout 2.2, with condition LR-4: hist is a table of
// its own). 32 bytes.
type nodeRow struct {
	id      format.NodeID
	head    uint32 // first head row, 0 for none
	winner  uint32 // head row of the winner's representative, 0 for none
	rparent uint32 // rendered parent's node row (steps 8 and 9)
	flags   uint16
	suffix  uint8 // collision suffix: 0, 8, 16 or 32 hex digits (step 9)
	nheads  uint8 // heads in memory, saturating at 255
}

// Node flags. Bits 0x0080 to 0x0400 are the placement steps'.
const (
	nfState         uint16 = 0x0003 // a State
	nfKindShift            = 2
	nfKind          uint16 = 0x000c // the node kind, 0 while not known
	nfVoid          uint16 = 0x0010 // its discards are void (F-203)
	nfWaiting       uint16 = 0x0020 // the winner's content waits (F-202)
	nfKeptPlacement uint16 = 0x0040 // a deleted folder with a kept placement
	// nfUnlisted marks a live node whose pending names and waiting
	// discards are not in memory, since they passed a bound of storeNames
	// (maxNodeNames, maxNames): every merge that touches it takes the slow
	// path, which derives them again from its chain.
	nfUnlisted uint16 = 0x0800
)

func (n *nodeRow) state() State { return State(n.flags & nfState) }

func (n *nodeRow) kind() format.NodeKind {
	return format.NodeKind((n.flags & nfKind) >> nfKindShift)
}

// nodeTable is the table of node rows. While a test sets nodeReads.on, at
// and mut log each row they hand out, which the counting hook's helper
// (visitsDuring) counts with the rows the code reports to placeVisit
// itself, so that the cost tests count every node row a merge or a query
// reads, wherever and however the code reads it (finding
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists). In production
// nothing sets it, and each call only tests it. Only the node index reads
// rows unlogged, through indexedID: its probes meet rows that merely share
// a probe chain, a few for each lookup, which are not reads of the tree.
// The cost tests' source check (wantListsReadThroughCounters) names the
// functions that may read raw, the table unlogged, or call indexedID.
type nodeTable struct{ raw table[nodeRow] }

// nodeReads is the node table's log of the rows its accessors hand out,
// kept only while a test sets on. A log, not a call of placeVisit, so that
// at stays as cheap to inline as table.at, which a call would make too
// costly to inline at all.
var nodeReads struct {
	on   bool
	rows []uint32
}

// fork returns a table that shares every page of t and owns none.
func (t *nodeTable) fork() nodeTable { return nodeTable{raw: t.raw.fork()} }

// len returns the number of rows.
func (t *nodeTable) len() uint32 { return t.raw.len() }

// at returns row i for reading, logging it while nodeReads is on. The
// caller must not write through it.
func (t *nodeTable) at(i uint32) *nodeRow {
	if nodeReads.on {
		nodeReads.rows = append(nodeReads.rows, i)
	}
	return &t.raw.pages[i/pageRows][i%pageRows]
}

// mut returns row i for writing, as table.mut does, logging it while
// nodeReads is on.
func (t *nodeTable) mut(i uint32) *nodeRow {
	if nodeReads.on {
		nodeReads.rows = append(nodeReads.rows, i)
	}
	return t.raw.mut(i)
}

// add appends r and returns its row number.
func (t *nodeTable) add(r nodeRow) uint32 { return t.raw.add(r) }

// shrink keeps the first n rows and lets go of the rest (table.shrink).
func (t *nodeTable) shrink(n uint32) { t.raw.shrink(n) }

// indexedID returns row i's node id without logging the row: only the
// node index's hashes and comparisons read it so (nodeRowOf, nodeHash).
func (t *nodeTable) indexedID(i uint32) *format.NodeID { return &t.raw.at(i).id }

// headRow is one head of a node that is not Deleted, delete and discarded
// heads included (layout 2.2). 88 bytes, so a page of them is eleven pages
// of 8 KiB; row 0 is never a head. It keeps no modified time: the row of
// the put whose content the head takes holds it, in the block crefs names
// (layout section 8, cut 5).
type headRow struct {
	id        format.VersionID
	written   int64
	psince    int64  // placement-since (step 9)
	sizeFlags uint64 // the size in the low 48 bits, the hf flags above
	home      uint64 // segment row << 32 | record index
	node      uint32
	parent    uint32 // the parent's node row (put, move)
	name      uint32 // arena offset (put, move)
	chunks    uint32 // first chunk row
	nchunks   uint32
	next      uint32 // the node's next head row, 0 for none
}

// Head-row flags, above the size.
const (
	hfSizeMask      = 1<<48 - 1
	hfKindShift     = 48 // the record kind's low 2 bits: put 1, move 2, delete 3
	hfNodeKindShift = 50 // the node kind, 0 while not known
	hfExec          = 1 << 52
	hfDiscarded     = 1 << 53
	hfWaiting       = 1 << 54
	// hfGroupStart marks a kept head that begins a group (F-204) in its
	// node's list of heads: a kept head without it is in the group of the
	// kept head before it in the list. The merge derives the groups and
	// links each group's heads one after another, so the queries read
	// step 6's groups from the list, never comparing chunk lists, of which
	// memory keeps only each id's prefix (layout section 8, cut 1).
	hfGroupStart = 1 << 55
)

func (h *headRow) kind() format.RecordKind {
	return format.RecordKind(h.sizeFlags >> hfKindShift & 3)
}

func (h *headRow) nodeKind() format.NodeKind {
	return format.NodeKind(h.sizeFlags >> hfNodeKindShift & 3)
}

// hasContent reports whether the head has content, a put or a move whose
// content is known, and so a content block (crefs): every head but a
// delete head and a move whose content waits (layout section 8, cut 5).
func (h *headRow) hasContent() bool {
	return h.kind() != format.KindDelete && h.sizeFlags&hfWaiting == 0
}

// chunkPrefix is how many bytes of a chunk id a chunk row keeps (layout
// section 8, cut 1).
const chunkPrefix = 8

// chunkRow is one entry of a head's chunk list in memory (layout 2.2, as
// cut 1 of layout section 8 shrinks it): what dedup (Chunk) and the
// presence check (Objects, Using) read, with the chunk id's first 8 bytes
// only. The whole id is in the row whose chunk list the head takes, in the
// block crefs names: Chunk confirms an entry whose prefix matches against
// it, so two ids that share the prefix never give a wrong dedup, and Heads
// reads the list from there. head is the head row whose list holds the
// entry, which gives its content home, its block and its content's row. 24
// bytes; row 0 is never used. Each head owns a copy of its entries, so
// freeing one head's range never changes another's (condition LR-5, its
// second option).
type chunkRow struct {
	prefix   [chunkPrefix]byte // the chunk id's first bytes
	object   uint32            // object row: the pack (0x01) or the segment (0x03)
	offset   uint32            // 0x01 only, at most 33,554,336 (F-127)
	plainLoc uint32            // the plain length in the low 25 bits, the location above
	head     uint32            // the head row whose list holds it
}

func (c *chunkRow) plain() uint32                                { return c.plainLoc & (1<<25 - 1) }
func (c *chunkRow) loc() format.ChunkLocation                    { return format.ChunkLocation(c.plainLoc >> 25) }
func packPlainLoc(plain uint32, loc format.ChunkLocation) uint32 { return plain | uint32(loc)<<25 }

// segRow is one merged segment (layout 2.2). Its tag, label and key id are
// numbers in tables that keep each distinct value once; they are 32 bits
// wide, so no table fills before the segment table's own cap (condition
// LR-12, its first option). 40 bytes.
type segRow struct {
	id    wire.ObjectID
	time  int64
	tag   uint32
	label uint32
	key   uint32
	level uint16 // the highest raise-min-writer level among its records
	flags uint8
}

// sfRemoved marks a segment whose records left the set.
const sfRemoved uint8 = 0x01

// smallTables are the snapshot's small tables (layout 2.2): Go maps and
// slices, copied whole when a merge first changes them.
type smallTables struct {
	tags    [][16]byte
	tagAt   map[[16]byte]uint32
	labels  []string
	labelAt map[string]uint32
	keys    [][16]byte
	keyAt   map[[16]byte]uint32

	// pending holds, per node row (condition LR-11), the ids that the
	// node's versions name, after step 2's replacement, and that no version
	// of the node has, each with the version that names it. waiting holds,
	// per node row, the targets of the node's discards that are no version
	// of the node, each with the discard. Only a live node that is not
	// marked nfUnlisted has them, within the bounds storeNames keeps, and
	// names counts them in all. A node's lists are replaced whole, never
	// appended to in place, since a fork shares them. No table keeps the
	// copies of a record other than its Home: the node's chain holds them,
	// and nothing else read them (finding equivalence/holders-never-read).
	pending map[uint32][]namedID
	waiting map[uint32][]namedID
	names   int

	// kept is the kept placement of each deleted folder (step 7; condition
	// LR-3), by node row; moveSrc is the put each move head inherits its
	// content from, by head row.
	kept    map[uint32]keptPlacement
	moveSrc map[uint32]contentSource

	// refused and release are the inputs of the last merge; refusedBy
	// is refused grouped by node, as deriving a node reads it, and
	// refusedNames, by node, the ids its refused versions' base lists name
	// (refusedByNode). A merge replaces them whole. release names orphan
	// roots, not nodes (Root; finding rules/f207-release-keyed-by-node), and
	// releaseAllBut is its mode (Input.ReleaseAllBut); release is the map
	// the merge or the Builder was given, which nothing changes, so it is
	// shared with the caller and with every fork.
	refused       map[format.VersionID]Refused
	release       map[Root]bool
	releaseAllBut bool
	refusedBy     map[format.NodeID]map[format.VersionID][]format.VersionID
	refusedNames  map[format.NodeID]map[format.VersionID]bool

	// freeHeads are head rows that no head uses, and freeChunks the chunk
	// ranges that no head uses, by length, each list in the order freed:
	// the incremental merge frees a node's rows when it derives the node
	// again and reuses them (layout 2.2), and Encode leaves them out.
	// freeLens holds the lengths freeChunks lists, in ascending order, so
	// that an allocation finds the shortest longer range by a binary
	// search; and freeTail is the free range that ends where the chunk
	// table ends, which no list holds, so that an allocation finds it at
	// once (finding hostile/free-chunk-range-scan).
	freeHeads  []uint32
	freeChunks map[uint32][]uint32
	freeLens   []uint32
	freeTail   chunkRange
	// freeMine holds the lengths whose free list in freeChunks this
	// snapshot made since it was forked, so it may change them in place:
	// a shared list is copied once per call, not at every change.
	freeMine map[uint32]bool

	// owned marks the fields this snapshot may change in place: those it
	// made or copied since it was forked.
	owned uint8
}

// The groups of small tables that owned marks.
const (
	ownValues uint8 = 1 << iota // tags, labels, keys and their maps
	ownPending
	ownWaiting
	ownKept
	ownMoveSrc
	ownFree
	ownAll = ownValues | ownPending | ownWaiting | ownKept | ownMoveSrc | ownFree
)

// fork returns small tables that share every map and slice of t and own
// none.
func (t *smallTables) fork() *smallTables {
	c := *t
	c.owned, c.freeMine = 0, nil
	return &c
}

// freeList returns the free list of chunk ranges of length l for changing
// in place, copying it first unless this snapshot made it.
func (t *smallTables) freeList(l uint32) []uint32 {
	t.own(ownFree)
	if !t.freeMine[l] {
		if t.freeMine == nil {
			t.freeMine = make(map[uint32]bool)
		}
		t.freeMine[l] = true
		t.freeChunks[l] = slices.Clone(t.freeChunks[l])
	}
	return t.freeChunks[l]
}

// own copies the group of tables bit names, unless t already owns it, so
// the caller may change it in place.
func (t *smallTables) own(bit uint8) {
	if t.owned&bit != 0 {
		return
	}
	t.owned |= bit
	switch bit {
	case ownValues:
		t.tags, t.labels, t.keys = slices.Clone(t.tags), slices.Clone(t.labels), slices.Clone(t.keys)
		t.tagAt, t.labelAt, t.keyAt = maps.Clone(t.tagAt), maps.Clone(t.labelAt), maps.Clone(t.keyAt)
	case ownPending:
		t.pending = maps.Clone(t.pending)
	case ownWaiting:
		t.waiting = maps.Clone(t.waiting)
	case ownKept:
		t.kept = maps.Clone(t.kept)
	case ownMoveSrc:
		t.moveSrc = maps.Clone(t.moveSrc)
	case ownFree:
		t.freeHeads = slices.Clone(t.freeHeads)
		t.freeChunks = maps.Clone(t.freeChunks)
		if t.freeChunks == nil {
			t.freeChunks = make(map[uint32][]uint32)
		}
		t.freeLens = slices.Clone(t.freeLens)
	}
}

// keptPlacement is the version that places a deleted folder kept for its
// children (F-206): the latest present version, other than a delete, that
// its delete heads' counted bases name.
type keptPlacement struct {
	id      format.VersionID
	written int64
	psince  int64
	parent  uint32 // node row
	name    uint32 // arena offset
}

// contentSource is the put a move head inherits its content from (F-202).
type contentSource struct {
	put        format.VersionID
	seg, index uint32 // the put's Home
}

func newSmallTables() *smallTables {
	return &smallTables{
		tagAt:      make(map[[16]byte]uint32),
		labelAt:    make(map[string]uint32),
		keyAt:      make(map[[16]byte]uint32),
		pending:    make(map[uint32][]namedID),
		waiting:    make(map[uint32][]namedID),
		kept:       make(map[uint32]keptPlacement),
		moveSrc:    make(map[uint32]contentSource),
		freeChunks: make(map[uint32][]uint32),
		owned:      ownAll,
	}
}

// emptyBloomIDs is the capacity of the Bloom filter of the snapshot of no
// records, which the first Spill past it builds again for twice the count
// [judgement], and the least capacity of the filter the Builder builds
// (finding concurrency/bloom-rebuild-after-empty-builder-sized-for-two).
const emptyBloomIDs = 1024

// Empty returns the snapshot of no records, whose history goes to st.
func Empty(st Store) *Snapshot {
	s := &Snapshot{st: st, small: newSmallTables(), bloom: newBloom(emptyBloomIDs)}
	s.nodes.add(nodeRow{}) // the root
	s.nodes.add(nodeRow{}) // Recovered
	s.hist.add(0)
	s.hist.add(0)
	s.heads.add(headRow{})
	s.crefs.add(0)
	s.chunks.add(chunkRow{})
	s.nodeIdx.insert(hashBytes(s.nodes.at(rowRoot).id[:]), rowRoot, s.nodeHash)
	s.recName = s.recoveredName()
	return s
}

// Index hash functions, by row.
func (s *Snapshot) nodeHash(r uint32) uint64 { return hashBytes(s.nodes.indexedID(r)[:]) }
func (s *Snapshot) headHash(r uint32) uint64 { return hashBytes(s.heads.at(r).id[:]) }
func (s *Snapshot) segHash(r uint32) uint64  { return hashBytes(s.segs.at(r).id[:]) }
func (s *Snapshot) objHash(r uint32) uint64  { return hashBytes(s.objects.at(r)[:]) }

// chunkHash returns the key of chunk row r in the chunk index: its
// prefix's hash for a row on the chain, else that of its prefix and place
// (chunkIdxKey).
func (s *Snapshot) chunkHash(r uint32) uint64 {
	ph := hashBytes(s.chunks.at(r).prefix[:])
	if k := s.placeOf(r); k != 0 {
		return chunkIdxKey(ph, k)
	}
	return ph
}

// chunkChain is how many rows of one prefix the chunk index keeps under
// the prefix's own key, on one probe chain, as it keeps a row alone with
// its prefix; each row past them takes a key of its own, its prefix and a
// place from 1 (chunkIdxKey). So rows that share one chunk id, which a
// zero-filled file's list or a record that repeats one inline chunk holds,
// put at most chunkChain rows on one chain, and each costs a bounded
// number of probes to insert, find and remove, however many share it,
// where they cost one probe per row of the id before (finding
// hostile/chunk-index-equal-ids). The memory benchmark's prefixes have at
// most 4 rows each [measured], and few prefixes have more than 8
// [judgement], so the column of places (cplace) has a page only where
// such rows are.
const chunkChain = 8

// placeFirst marks the place (Snapshot.cplace) of the row of place 1 of a
// prefix, which holds instead how many rows of the prefix have places.
const placeFirst = 1 << 31

// placeOf returns chunk row r's place, 0 for a row on its prefix's chain.
func (s *Snapshot) placeOf(r uint32) uint32 {
	if v := s.cplace.get(r); v&placeFirst == 0 {
		return v
	}
	return 1
}

// chunkIdxKey returns the key under which the chunk index keeps the row of
// place nth, from 1, among those whose prefix hashes to ph. mix64 is a
// fixed bijection, so the keys of one prefix spread as SplitMix64's
// outputs do, and ph carries the per-process seed (layout 2.2).
func chunkIdxKey(ph uint64, nth uint32) uint64 { return mix64(ph + uint64(nth)*0x9e3779b97f4a7c15) }

// chainRows calls fn with each row on the chain of prefix p, which hashes
// to ph.
func (s *Snapshot) chainRows(p *[chunkPrefix]byte, ph uint64, fn func(r uint32)) {
	s.chunkIdx.each(ph, func(r uint32) bool {
		if s.chunks.at(r).prefix == *p && s.cplace.get(r) == 0 {
			fn(r)
		}
		return true
	})
}

// chunkAt returns the chunk row of place nth, from 1, among those whose
// prefix is p, which hashes to ph.
func (s *Snapshot) chunkAt(p *[chunkPrefix]byte, ph uint64, nth uint32) (uint32, bool) {
	return s.chunkIdx.find(chunkIdxKey(ph, nth), func(r uint32) bool {
		return s.chunks.at(r).prefix == *p && s.placeOf(r) == nth
	})
}

// placed returns the row of place 1 of prefix p, which hashes to ph, and
// how many rows of p have places; 0 when none has.
func (s *Snapshot) placed(p *[chunkPrefix]byte, ph uint64) (first, m uint32) {
	first, ok := s.chunkAt(p, ph, 1)
	if !ok {
		return 0, 0
	}
	return first, s.cplace.get(first) &^ placeFirst
}

// hasChain reports whether the chain of prefix p, which hashes to ph,
// holds a row of p. A prefix has rows with places only while it does
// (indexChunk, unindexChunk), so a prefix with none on its chain has none
// at all, and finding that reads only the slots its own key's insert or
// look-up reads.
func (s *Snapshot) hasChain(p *[chunkPrefix]byte, ph uint64) bool {
	_, ok := s.chunkIdx.find(ph, func(r uint32) bool {
		return s.chunks.at(r).prefix == *p && s.cplace.get(r) == 0
	})
	return ok
}

// indexChunk adds chunk row c, which holds its prefix, to the chunk index:
// at its prefix's next place once some row of the prefix has one, the row
// of place 1 counting the places; else on its prefix's chain while the
// chain holds fewer than chunkChain rows of the prefix, and else at place
// 1. So a full chain is read only while the prefix has no places, the
// chain holds at most chunkChain rows of the prefix, and a row alone with
// its prefix costs what it cost before. A prefix stands for its chunk id,
// as Chunk confirms the whole id.
func (s *Snapshot) indexChunk(c uint32) {
	p := s.chunks.at(c).prefix
	ph := hashBytes(p[:])
	if s.hasChain(&p, ph) {
		if first, m := s.placed(&p, ph); m != 0 {
			s.cplace.set(c, m+1)
			s.chunkIdx.insert(chunkIdxKey(ph, m+1), c, s.chunkHash)
			s.cplace.set(first, placeFirst|(m+1))
			return
		}
		n := 0
		s.chainRows(&p, ph, func(uint32) { n++ })
		if n >= chunkChain {
			s.cplace.set(c, placeFirst|1)
			s.chunkIdx.insert(chunkIdxKey(ph, 1), c, s.chunkHash)
			return
		}
	}
	s.cplace.set(c, 0)
	s.chunkIdx.insert(ph, c, s.chunkHash)
}

// unindexChunk takes chunk row c out of the chunk index. When c was the
// last row of its prefix on the chain, the row of the prefix's last place,
// if any, moves to the chain, so that a prefix with places keeps a row on
// its chain (hasChain).
func (s *Snapshot) unindexChunk(c uint32) {
	p := s.chunks.at(c).prefix
	ph := hashBytes(p[:])
	if s.placeOf(c) != 0 {
		s.unplace(c, &p, ph)
		return
	}
	s.chunkIdx.remove(ph, c, s.chunkHash)
	if s.hasChain(&p, ph) {
		return
	}
	if _, m := s.placed(&p, ph); m != 0 {
		l, ok := s.chunkAt(&p, ph, m)
		if !ok {
			panic("tree: the chunk index lacks a place its count names")
		}
		s.unplace(l, &p, ph)
		s.chunkIdx.insert(ph, l, s.chunkHash)
	}
}

// unplace takes chunk row c, which has a place among the rows of prefix
// p, which hashes to ph, out of the chunk index and gives its place to the
// row of the prefix's last place, so the places stay 1 to their count;
// that row leaves its own slot before it takes c's key, since a slot's key
// is its row's prefix and place (chunkHash). c's place is then 0.
func (s *Snapshot) unplace(c uint32, p *[chunkPrefix]byte, ph uint64) {
	k := s.placeOf(c)
	first, m := c, s.cplace.get(c)&^placeFirst
	if k != 1 {
		first, m = s.placed(p, ph)
	}
	if m < k {
		panic("tree: a chunk row whose place its prefix does not count")
	}
	s.chunkIdx.remove(chunkIdxKey(ph, k), c, s.chunkHash)
	if k != m {
		l, ok := s.chunkAt(p, ph, m)
		if !ok {
			panic("tree: the chunk index lacks a place its count names")
		}
		s.chunkIdx.remove(chunkIdxKey(ph, m), l, s.chunkHash)
		if k == 1 {
			first = l
			s.cplace.set(l, placeFirst|(m-1))
		} else {
			s.cplace.set(l, k)
		}
		s.chunkIdx.insert(chunkIdxKey(ph, k), l, s.chunkHash)
	}
	if k != 1 {
		s.cplace.set(first, placeFirst|(m-1))
	}
	s.cplace.set(c, 0)
}

// nodeRowOf returns the row of node id.
func (s *Snapshot) nodeRowOf(id format.NodeID) (uint32, bool) {
	return s.nodeIdx.find(hashBytes(id[:]), func(r uint32) bool {
		return r != rowRecovered && *s.nodes.indexedID(r) == id
	})
}

// ensureNode returns the row of node id: the row it has, or the row a
// deleted node out of memory keeps, brought back from the directory
// (layout section 8, cut 3), so that a merge never takes it for a node it
// does not hold; else a new row.
func (s *Snapshot) ensureNode(id format.NodeID) uint32 {
	if r, ok := s.nodeRowOf(id); ok {
		return r
	}
	if r, ok := s.bringBack(id); ok {
		return r
	}
	r := s.nodes.add(nodeRow{id: id})
	s.hist.add(0)
	s.nodeIdx.insert(hashBytes(id[:]), r, s.nodeHash)
	return r
}

// segRowOf returns the row of segment id.
func (s *Snapshot) segRowOf(id wire.ObjectID) (uint32, bool) {
	return s.segIdx.find(hashBytes(id[:]), func(r uint32) bool { return s.segs.at(r).id == id })
}

// homeFacts compares two segments' facts in the order Home's comment
// states: Time, then KeyID, Tag and Label.
func homeFacts(a, b *Home) int {
	if c := cmp.Compare(a.Time, b.Time); c != 0 {
		return c
	}
	if c := bytes.Compare(a.KeyID[:], b.KeyID[:]); c != 0 {
		return c
	}
	if c := bytes.Compare(a.Tag[:], b.Tag[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.Label, b.Label)
}

// ensureSeg returns the row of h's segment, adding one if there is none,
// and keeps the facts that sort first when entries of one segment
// disagree.
func (s *Snapshot) ensureSeg(h *Home) uint32 {
	r, ok := s.segRowOf(h.Segment)
	if ok {
		old := s.homeOf(r, 0)
		if homeFacts(h, &old) >= 0 {
			return r
		}
	} else {
		r = s.segs.add(segRow{id: h.Segment})
		s.segIdx.insert(hashBytes(h.Segment[:]), r, s.segHash)
	}
	t := s.small
	tag, label, key := internValue(t, &t.tags, &t.tagAt, h.Tag), internValue(t, &t.labels, &t.labelAt, h.Label),
		internValue(t, &t.keys, &t.keyAt, h.KeyID)
	sr := s.segs.mut(r)
	sr.time, sr.tag, sr.label, sr.key = h.Time, tag, label, key
	return r
}

// internValue returns v's number in a value table of t, adding it if new.
// The numbers are 32 bits wide, so no table fills before the segment
// table's own cap and no merge fails for a full table (condition LR-12).
func internValue[V comparable](t *smallTables, list *[]V, at *map[V]uint32, v V) uint32 {
	if i, ok := (*at)[v]; ok {
		return i
	}
	t.own(ownValues)
	i := uint32(len(*list))
	*list = append(*list, v)
	(*at)[v] = i
	return i
}

// homeOf returns the Home of the record at index in segment row seg.
func (s *Snapshot) homeOf(seg, index uint32) Home {
	sr := s.segs.at(seg)
	t := s.small
	return Home{
		Segment: sr.id, Index: int(index), KeyID: t.keys[sr.key], Tag: t.tags[sr.tag],
		Label: t.labels[sr.label], Time: sr.time,
	}
}

// ensureObject returns the object row of id, adding one if there is none.
func (s *Snapshot) ensureObject(id wire.ObjectID) uint32 {
	if r, ok := s.objIdx.find(hashBytes(id[:]), func(r uint32) bool { return *s.objects.at(r) == id }); ok {
		return r
	}
	r := s.objects.add(id)
	s.objIdx.insert(hashBytes(id[:]), r, s.objHash)
	return r
}

// segID returns segment row seg's object id, which deriveNode orders a
// record's holders by.
func (s *Snapshot) segID(seg uint32) wire.ObjectID { return s.segs.at(seg).id }

// storeNode writes node row r's derived result d into the tables: its
// flags, its head rows with their chunk lists and names, its kept
// placement, and its entries in the small tables. The heads' rows and the
// rows their content comes from are in full in d's rowSet (deriveSeeded).
// The node must hold no head rows yet: the incremental merge releases a
// node's old rows first. names gives the arena offset of names the node
// already had, which its rows reuse (nil in the Builder). With
// appendSmall, d's pending names and waiting discards join the node's
// lists, which the fast path keeps, since it derives only from the new
// rows and the heads; otherwise they replace them. They are kept within
// the bounds of storeNames.
func (s *Snapshot) storeNode(r uint32, d *derived, names map[string]uint32, appendSmall bool) {
	ws := d.ws
	rs := ws.rs
	n := s.nodes.mut(r)
	n.flags = n.flags&^(nfState|nfKind|nfVoid|nfWaiting|nfKeptPlacement|nfUnlisted) |
		uint16(d.state) | uint16(d.kind)<<nfKindShift
	if d.void {
		n.flags |= nfVoid
	}
	if d.waiting {
		n.flags |= nfWaiting
	}
	t := s.small
	offs := make(map[uint32]uint32) // rowSet name -> arena offset
	nameOf := func(i uint32) uint32 {
		off, ok := offs[i]
		if !ok {
			if off, ok = names[rs.names[i]]; !ok {
				off = s.names.add(rs.names[i])
			}
			offs[i] = off
		}
		return off
	}

	if d.state == StateLive {
		var next uint32
		// Link the heads group by group (F-204), the first head of each
		// group marked hfGroupStart: the kept heads by their group's
		// representative, latest first, each group latest first, then the
		// delete and discarded heads, latest first. The queries read the
		// groups from this order; no other output depends on it. order
		// holds indexes into d.heads.
		order := make([]int, len(d.heads))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int {
			ra, rb := d.reps[a], d.reps[b]
			if c := cmpBool(ra < 0, rb < 0); c != 0 {
				return c
			}
			if ra != rb {
				return -d.later(ra, rb)
			}
			return -d.later(d.heads[a], d.heads[b])
		})
		for i := len(order) - 1; i >= 0; i-- {
			x := d.heads[order[i]]
			hr, list, src := s.headRowFor(r, d, order[i], nameOf)
			if rep := d.reps[order[i]]; rep >= 0 && (i == 0 || d.reps[order[i-1]] != rep) {
				hr.sizeFlags |= hfGroupStart
			}
			hr.next = next
			// Every head with content names the block of the row its
			// content comes from, whose chunk list and modified time
			// Heads reads (layout section 8, cuts 1 and 5).
			var cref uint64
			if src >= 0 {
				if cref = rs.blockOf(int(src)); cref == 0 {
					panic("tree: a head's content is in a row whose block is not known")
				}
			}
			h := s.allocHead(hr, cref)
			s.headIdx.insert(hashBytes(hr.id[:]), h, s.headHash)
			for j, c := range list {
				cr := chunkRow{offset: c.offset, plainLoc: packPlainLoc(c.plain, c.loc), head: h}
				copy(cr.prefix[:], c.id[:chunkPrefix])
				if c.loc == format.InPack || c.loc == format.InlineElsewhere {
					cr.object = s.ensureObject(rs.objects[c.object])
				}
				*s.chunks.mut(hr.chunks + uint32(j)) = cr
				s.indexChunk(hr.chunks + uint32(j))
			}
			if c := d.contentOf(x); d.kindOf(x) == format.KindMove && c >= 0 {
				src := ws.full(c)
				t.own(ownMoveSrc)
				t.moveSrc[h] = contentSource{put: src.id, seg: src.seg, index: src.index}
			}
			if x == d.winner {
				n = s.nodes.mut(r)
				n.winner = h
			}
			next = h
		}
		n = s.nodes.mut(r)
		n.head = next
		n.nheads = uint8(min(len(order), 255))
	}
	if d.state == StateDeleted && d.kind == format.NodeFolder && d.kept >= 0 {
		k := ws.row(d.kept)
		pk := ws.places[k.place]
		t.own(ownKept)
		t.kept[r] = keptPlacement{
			id: k.id, written: k.written, psince: d.psince(d.kept),
			parent: s.ensureNode(rs.parents[pk.parent]), name: nameOf(pk.name),
		}
		n = s.nodes.mut(r)
		n.flags |= nfKeptPlacement
	}
	if s.storeNames(r, d, appendSmall) {
		n = s.nodes.mut(r)
		n.flags |= nfUnlisted
	}
}

// The bounds on the pending names and waiting discards that memory keeps
// (layout 2.2, the note of 2026-12-11 beside its small tables; finding
// equivalence/pending-names-in-memory). A writer chooses how many ids its
// records name, up to 256 a record (F-172, decision 13), and a removal
// leaves a pending name for each version that named a removed one, so
// without them the lists grew with the records, and a fast path that added
// to a node's list copied all of it.
const (
	// maxNodeNames is the most a node keeps, pending names and waiting
	// discards together: a node with more keeps none and takes the slow
	// path [judgement: a writer's record names the heads it saw, and a
	// late arrival leaves a few].
	maxNodeNames = 64
	// maxNames is the most the snapshot keeps in all [judgement]: 512 KiB
	// of 64-byte entries, and about 1.1 MiB with their maps and slices when
	// each is a node's only one, the most they take [measured: 1.13 MiB of
	// live heap for 8,192 nodes with one pending name each].
	maxNames = 8192
)

// storeNames keeps node row r's pending names and waiting discards, those
// d gives: with join, they join the lists the node has, as the fast path
// keeps them, copying at most maxNodeNames entries; otherwise they take
// their place. Only a live node keeps them, since a merge sends any other
// down the slow path, and only while the node then holds at most
// maxNodeNames and the snapshot at most maxNames in all. It reports whether
// the node is live and keeps none for that reason, so that it is to be
// marked nfUnlisted: every merge that touches it then takes the slow path,
// which derives them again from its chain.
func (s *Snapshot) storeNames(r uint32, d *derived, join bool) (unlisted bool) {
	t := s.small
	old := len(t.pending[r]) + len(t.waiting[r])
	n := len(d.pending) + len(d.waitingDiscards)
	if join {
		n += old
	}
	live := d.state == StateLive
	if live && !d.namesOver && n <= maxNodeNames && t.names-old+n <= maxNames {
		t.setNames(r, d.pending, d.waitingDiscards, join)
		return false
	}
	t.setNames(r, nil, nil, false)
	return live
}

// setNames sets node row r's pending names and waiting discards (setList),
// keeping t.names, their count in all.
func (t *smallTables) setNames(r uint32, pending, waiting []namedID, join bool) {
	t.names -= len(t.pending[r]) + len(t.waiting[r])
	setList(t, ownPending, &t.pending, r, pending, join)
	setList(t, ownWaiting, &t.waiting, r, waiting, join)
	t.names += len(t.pending[r]) + len(t.waiting[r])
}

// freeRangesRead, when not nil, is called with how many entries of the
// free chunk ranges, lengths or starts, an allocation examined. Only tests
// set it (export_test.go), to count them (finding
// hostile/free-chunk-range-scan).
var freeRangesRead func(n int)

// namesRead, when not nil, is called with how many entries of a node's
// pending names and waiting discards the fast path's check reads. Only
// tests set it (export_test.go), to count them.
var namesRead func(n int)

// namesOf returns the ids that node row r's pending names and waiting
// discards name, in one set, or nil when it has none: the fast path reads
// a node's lists once per merge, not once per new id (finding
// hostile/fastpath-list-scans).
func (t *smallTables) namesOf(r uint32) map[format.VersionID]bool {
	p, w := t.pending[r], t.waiting[r]
	if namesRead != nil {
		namesRead(len(p) + len(w))
	}
	if len(p)+len(w) == 0 {
		return nil
	}
	set := make(map[format.VersionID]bool, len(p)+len(w))
	for _, e := range p {
		set[e.id] = true
	}
	for _, e := range w {
		set[e.id] = true
	}
	return set
}

// setList sets node row r's list in the small table *m, of the group bit:
// add joins the list it has, or takes its place, and an empty list leaves
// the table. It never appends to a list in place, since a fork shares it.
func setList[E any](t *smallTables, bit uint8, m *map[uint32][]E, r uint32, add []E, join bool) {
	old := (*m)[r]
	if len(add) == 0 && (join || len(old) == 0) {
		return
	}
	t.own(bit)
	var list []E
	if join {
		list = append(old[:len(old):len(old)], add...)
	} else {
		list = slices.Clone(add)
	}
	if len(list) == 0 {
		delete(*m, r)
		return
	}
	(*m)[r] = list
}

// allocHead stores head row hr, whose content row is in the block cref,
// in a free head row, or a new one, and returns its number.
func (s *Snapshot) allocHead(hr headRow, cref uint64) uint32 {
	t := s.small
	if k := len(t.freeHeads); k > 0 {
		t.own(ownFree)
		h := t.freeHeads[k-1]
		t.freeHeads = t.freeHeads[:k-1]
		*s.heads.mut(h) = hr
		*s.crefs.mut(h) = cref
		return h
	}
	s.crefs.add(cref)
	return s.heads.add(hr)
}

// chunkRange is a range of chunk rows: n rows from start, n 0 for none.
type chunkRange struct{ start, n uint32 }

// anyFreeChunks reports whether some chunk rows are free.
func (t *smallTables) anyFreeChunks() bool { return len(t.freeChunks) > 0 || t.freeTail.n > 0 }

// TestOnlyRows returns, for a test of a package above the tree, the rows of
// s's tables that a fresh merge of its record set would not hold: the head
// rows and the chunk rows that no head uses, which the incremental merge
// frees as it derives a node again and reuses, but never gives back, and
// Encode leaves out (freeHeads, freeChunks and freeTail); and the rows of
// the deleted nodes that may leave memory (evictable), which a merge keeps
// in the node table and Finish moves to the directory of deleted nodes
// (layout section 8, cut 3). The engine's test of a first sync, whose tree
// a Builder builds, reads it (the main Claude session's decision J80 of
// 2026-12-26). Only a test file may use a TestOnly name (design D2;
// TestArchTestOnlyIdentifiers).
func TestOnlyRows(s *Snapshot) (freeHeads, freeChunks, deletedKept int) {
	t := s.small
	freeHeads = len(t.freeHeads)
	for l, starts := range t.freeChunks {
		freeChunks += int(l) * len(starts)
	}
	freeChunks += int(t.freeTail.n)
	for _, out := range s.evictable() {
		if out {
			deletedKept++
		}
	}
	return freeHeads, freeChunks, deletedKept
}

// allocChunks returns the first of n chunk rows for a head's list: a free
// range of exactly n rows; else the start of the shortest longer one, whose
// rest stays free; else the free range that ends where the table ends,
// lengthened by new rows, so a file whose list grows at each edit reuses
// the range it freed; else n new rows. A list of none starts at the table's
// end, as the Builder has always given it. It reads a free list's last
// entry, and a binary search's worth of the free lengths, however many
// ranges are free (finding hostile/free-chunk-range-scan).
func (s *Snapshot) allocChunks(n uint32) uint32 {
	t := s.small
	end := s.chunks.len()
	if n > 0 && t.anyFreeChunks() {
		tail := t.freeTail
		if len(t.freeChunks[n]) > 0 {
			return t.popFree(n)
		}
		best := t.longerFree(n)
		switch {
		case tail.n == n:
			t.own(ownFree)
			t.freeTail = chunkRange{}
			return tail.start
		case tail.n > n && (best == 0 || tail.n < best):
			// The tail is the shortest longer range; its rest stays the
			// tail.
			t.own(ownFree)
			t.freeTail = chunkRange{start: tail.start + n, n: tail.n - n}
			return tail.start
		case best != 0:
			start := t.popFree(best)
			t.pushFree(start+n, best-n)
			return start
		case tail.n > 0:
			t.own(ownFree)
			t.freeTail = chunkRange{}
			s.addChunkRows(n - tail.n)
			return tail.start
		}
	}
	s.addChunkRows(n)
	return end
}

// addChunkRows adds n empty chunk rows.
func (s *Snapshot) addChunkRows(n uint32) {
	for range n {
		s.chunks.add(chunkRow{})
	}
}

// freeRange frees the n chunk rows from start, n > 0, of a table of end
// rows: a range that ends where the table ends is the tail, which no free
// range is then, since free ranges never overlap; any other joins the list
// of its length.
func (t *smallTables) freeRange(start, n, end uint32) {
	t.own(ownFree)
	if start+n == end {
		t.freeTail = chunkRange{start: start, n: n}
		return
	}
	t.pushFree(start, n)
}

// pushFree adds the free range of l rows from start to the list of its
// length.
func (t *smallTables) pushFree(start, l uint32) {
	free := t.freeList(l)
	if len(free) == 0 {
		i, _ := slices.BinarySearch(t.freeLens, l)
		t.freeLens = slices.Insert(t.freeLens, i, l)
	}
	t.freeChunks[l] = append(free, start)
}

// popFree takes the last listed free range of length l, which must have
// one, out of its list and returns its start.
func (t *smallTables) popFree(l uint32) uint32 {
	free := t.freeList(l)
	if freeRangesRead != nil {
		freeRangesRead(1)
	}
	start := free[len(free)-1]
	if len(free) == 1 {
		delete(t.freeChunks, l)
		i, _ := slices.BinarySearch(t.freeLens, l)
		t.freeLens = slices.Delete(t.freeLens, i, i+1)
	} else {
		t.freeChunks[l] = free[:len(free)-1]
	}
	return start
}

// longerFree returns the shortest listed free length above n, or 0 for
// none, by a binary search of freeLens.
func (t *smallTables) longerFree(n uint32) uint32 {
	lo, hi := 0, len(t.freeLens)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if t.freeLen(m) > n {
			hi = m
		} else {
			lo = m + 1
		}
	}
	if lo == len(t.freeLens) {
		return 0
	}
	return t.freeLens[lo]
}

// freeLen returns the i'th listed free length, counting the read for
// tests (freeRangesRead).
func (t *smallTables) freeLen(i int) uint32 {
	if freeRangesRead != nil {
		freeRangesRead(1)
	}
	return t.freeLens[i]
}

// release takes node row r's head rows, with their chunk rows, index
// entries and move content sources, and its kept placement out of the
// tables, freeing the rows for reuse, and returns the arena offsets of the
// names they used, by name, so storing the node again reuses them: nil
// when they used none, as for a new node. With keepSmall false it also
// drops the node's pending names and waiting discards, which deriving it
// from all its rows gives again.
func (s *Snapshot) release(r uint32, keepSmall bool) map[string]uint32 {
	t := s.small
	var names map[string]uint32 // made at its first name: a new node has none
	hint := int(s.nodes.at(r).nheads) + 1
	for h := s.nodes.at(r).head; h != 0; {
		hr := *s.heads.at(h)
		s.headIdx.remove(hashBytes(hr.id[:]), h, s.headHash)
		for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
			s.unindexChunk(c)
			*s.chunks.mut(c) = chunkRow{}
		}
		t.own(ownFree)
		if hr.nchunks > 0 {
			t.freeRange(hr.chunks, hr.nchunks, s.chunks.len())
		}
		t.freeHeads = append(t.freeHeads, h)
		if _, ok := t.moveSrc[h]; ok {
			t.own(ownMoveSrc)
			delete(t.moveSrc, h)
		}
		if hasPlacement(hr.kind()) {
			if names == nil {
				names = make(map[string]uint32, hint)
			}
			names[s.names.get(hr.name)] = hr.name
		}
		*s.heads.mut(h) = headRow{}
		*s.crefs.mut(h) = 0
		h = hr.next
	}
	if kp, ok := t.kept[r]; ok {
		if names == nil {
			names = make(map[string]uint32, hint)
		}
		names[s.names.get(kp.name)] = kp.name
		t.own(ownKept)
		delete(t.kept, r)
	}
	n := s.nodes.mut(r)
	n.head, n.winner, n.nheads = 0, 0, 0
	if !keepSmall {
		t.setNames(r, nil, nil, false)
	}
	return names
}

// headRowFor builds the head row of d.heads[i] of node row r with the
// range of its chunk rows, which the caller fills from list: the chunk
// list of src, the record its content comes from, or nil and -1 for a
// head with no content. The head row takes src's node kind, size and
// executable bit, not its modified time, which stays in src's row in the
// history (layout section 8, cut 5). nameOf gives the arena offset of a
// name of d's rowSet.
func (s *Snapshot) headRowFor(r uint32, d *derived, i int, nameOf func(uint32) uint32) (headRow, []chunkEntry, int32) {
	ws := d.ws
	rs := ws.rs
	x := d.heads[i]
	w := ws.full(x)
	hr := headRow{
		id: w.id, written: w.written, psince: d.psince(x), node: r,
		home:      uint64(w.seg)<<32 | uint64(w.index),
		sizeFlags: uint64(w.kind&3) << hfKindShift,
	}
	if ws.row(x).flags&wDiscarded != 0 {
		hr.sizeFlags |= hfDiscarded
	}
	if hasPlacement(w.kind) {
		hr.parent = s.ensureNode(rs.parents[w.parent])
		hr.name = nameOf(w.name)
	}
	switch c := d.contentOf(x); {
	case w.kind == format.KindDelete:
	case c < 0:
		hr.sizeFlags |= hfWaiting
	default:
		src := ws.full(c)
		hr.sizeFlags |= uint64(src.nodeKind) << hfNodeKindShift
		hr.sizeFlags |= src.size & hfSizeMask
		if src.exec {
			hr.sizeFlags |= hfExec
		}
		list := rs.chunkList(src)
		hr.chunks, hr.nchunks = s.allocChunks(uint32(len(list))), uint32(len(list))
		return hr, list, c
	}
	return hr, nil, -1
}
