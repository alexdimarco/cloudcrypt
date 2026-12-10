// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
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
// node rows; the head rows of nodes that are not Deleted, with their chunk
// lists; segment and object rows; the names heads use; the folder index;
// hash indexes; a Bloom filter over the record ids in the Store; and small
// tables. The row of every version and discard, heads included, is in the
// Store, one chain of blocks per node.
type Snapshot struct {
	st Store

	nodes   table[nodeRow]
	hist    table[uint64] // each node's newest block, packed; 0 for none
	heads   table[headRow]
	chunks  table[chunkRow]
	objects table[wire.ObjectID]
	segs    table[segRow]
	names   arena
	folders table[folderEntry]

	nodeIdx  hashIndex // node id -> node row
	headIdx  hashIndex // head version id -> head row
	chunkIdx hashIndex // chunk id -> chunk row
	segIdx   hashIndex // segment id -> segment row
	objIdx   hashIndex // pack or segment id -> object row

	bloom    bloom // record ids in the Store
	maxRaise uint16
	// recShown says a node or a conflict copy shows directly in Recovered,
	// which then shows in the root (F-210); place sets it, and Decode
	// derives it again.
	recShown bool

	small *smallTables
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

// Node flags. Bits 0x0080 and above are the placement steps'.
const (
	nfState         uint16 = 0x0003 // a State
	nfKindShift            = 2
	nfKind          uint16 = 0x000c // the node kind, 0 while not known
	nfVoid          uint16 = 0x0010 // its discards are void (F-203)
	nfWaiting       uint16 = 0x0020 // the winner's content waits (F-202)
	nfKeptPlacement uint16 = 0x0040 // a deleted folder with a kept placement
)

func (n *nodeRow) state() State { return State(n.flags & nfState) }

func (n *nodeRow) kind() format.NodeKind {
	return format.NodeKind((n.flags & nfKind) >> nfKindShift)
}

// headRow is one head of a node that is not Deleted, delete and discarded
// heads included (layout 2.2). 96 bytes; row 0 is never a head.
type headRow struct {
	id        format.VersionID
	written   int64
	psince    int64 // placement-since (step 9)
	modified  int64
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
)

func (h *headRow) kind() format.RecordKind {
	return format.RecordKind(h.sizeFlags >> hfKindShift & 3)
}

func (h *headRow) nodeKind() format.NodeKind {
	return format.NodeKind(h.sizeFlags >> hfNodeKindShift & 3)
}

// chunkRow is one entry of a head's chunk list (layout 2.2). 48 bytes; row
// 0 is never used. Each head owns a copy of its entries, so freeing one
// head's range never changes another's (condition LR-5, its second
// option).
type chunkRow struct {
	id       format.ChunkID
	object   uint32 // object row: the pack (0x01) or the segment (0x03)
	offset   uint32 // 0x01 only, at most 33,554,336 (F-127)
	plainLoc uint32 // the plain length in the low 25 bits, the location above
	home     uint32 // the content home's segment row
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
// slices, copied whole when a merge changes them.
type smallTables struct {
	tags    [][16]byte
	tagAt   map[[16]byte]uint32
	labels  []string
	labelAt map[string]uint32
	keys    [][16]byte
	keyAt   map[[16]byte]uint32

	// pending holds, per (node, id) (condition LR-11), the versions whose
	// bases, after step 2's replacement, name an id that no version of the
	// node has. waiting holds, per (node, target), the discards whose
	// target is no version of the node. holders holds, per (node, id), the
	// holders of a record other than its Home. The incremental merge
	// reads them.
	pending map[nodeKey][]format.VersionID
	waiting map[nodeKey][]format.VersionID
	holders map[nodeKey][]holder

	// kept is the kept placement of each deleted folder (step 7; condition
	// LR-3), by node row; moveSrc is the put each move head inherits its
	// content from, by head row.
	kept    map[uint32]keptPlacement
	moveSrc map[uint32]contentSource

	// refused and release are the inputs of the last merge; refusedBy
	// is refused grouped by node, as deriving a node reads it.
	refused   map[format.VersionID]Refused
	release   map[format.NodeID]bool
	refusedBy map[format.NodeID]map[format.VersionID][]format.VersionID
}

// nodeKey names an id within one node (condition LR-11).
type nodeKey struct {
	node uint32
	id   format.VersionID
}

// holder is one segment's copy of a record: the segment row and the
// record's index.
type holder struct{ seg, index uint32 }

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
		tagAt:   make(map[[16]byte]uint32),
		labelAt: make(map[string]uint32),
		keyAt:   make(map[[16]byte]uint32),
		pending: make(map[nodeKey][]format.VersionID),
		waiting: make(map[nodeKey][]format.VersionID),
		holders: make(map[nodeKey][]holder),
		kept:    make(map[uint32]keptPlacement),
		moveSrc: make(map[uint32]contentSource),
	}
}

// Empty returns the snapshot of no records, whose history goes to st.
func Empty(st Store) *Snapshot {
	s := &Snapshot{st: st, small: newSmallTables()}
	s.nodes.add(nodeRow{}) // the root
	s.nodes.add(nodeRow{}) // Recovered
	s.hist.add(0)
	s.hist.add(0)
	s.heads.add(headRow{})
	s.chunks.add(chunkRow{})
	s.nodeIdx.insert(hashBytes(s.nodes.at(rowRoot).id[:]), rowRoot, s.nodeHash)
	return s
}

// Index hash functions, by row.
func (s *Snapshot) nodeHash(r uint32) uint64  { return hashBytes(s.nodes.at(r).id[:]) }
func (s *Snapshot) headHash(r uint32) uint64  { return hashBytes(s.heads.at(r).id[:]) }
func (s *Snapshot) chunkHash(r uint32) uint64 { return hashBytes(s.chunks.at(r).id[:]) }
func (s *Snapshot) segHash(r uint32) uint64   { return hashBytes(s.segs.at(r).id[:]) }
func (s *Snapshot) objHash(r uint32) uint64   { return hashBytes(s.objects.at(r)[:]) }

// nodeRowOf returns the row of node id.
func (s *Snapshot) nodeRowOf(id format.NodeID) (uint32, bool) {
	return s.nodeIdx.find(hashBytes(id[:]), func(r uint32) bool {
		return r != rowRecovered && s.nodes.at(r).id == id
	})
}

// ensureNode returns the row of node id, adding one if there is none.
func (s *Snapshot) ensureNode(id format.NodeID) uint32 {
	if r, ok := s.nodeRowOf(id); ok {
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
	sr := s.segs.mut(r)
	sr.time = h.Time
	sr.tag = internValue(&t.tags, t.tagAt, h.Tag)
	sr.label = internValue(&t.labels, t.labelAt, h.Label)
	sr.key = internValue(&t.keys, t.keyAt, h.KeyID)
	return r
}

// internValue returns v's number in a value table, adding it if new.
func internValue[V comparable](list *[]V, at map[V]uint32, v V) uint32 {
	if i, ok := at[v]; ok {
		return i
	}
	i := uint32(len(*list))
	*list = append(*list, v)
	at[v] = i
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

// storeNode writes node row r's derived result d, derived from rs, into the
// tables: its flags, its head rows with their chunk lists and names, its
// kept placement, and its entries in the small tables. The node must hold
// no head rows yet, as in the Builder; the incremental merge releases a
// node's old rows first.
func (s *Snapshot) storeNode(r uint32, d *derived, rs *rowSet) {
	n := s.nodes.mut(r)
	n.flags = n.flags&^(nfState|nfKind|nfVoid|nfWaiting|nfKeptPlacement) |
		uint16(d.state) | uint16(d.kind)<<nfKindShift
	if d.void {
		n.flags |= nfVoid
	}
	if d.waiting {
		n.flags |= nfWaiting
	}
	t := s.small

	if d.state == StateLive {
		names := make(map[uint32]uint32) // rowSet name -> arena offset
		var next uint32
		// Link the heads latest first; no output depends on this order.
		order := slices.Clone(d.heads)
		slices.SortFunc(order, func(a, b int32) int { return -d.later(rs, a, b) })
		for i := len(order) - 1; i >= 0; i-- {
			x := order[i]
			hr := s.headRowFor(r, d, rs, x, names)
			hr.next = next
			h := s.heads.add(hr)
			s.headIdx.insert(hashBytes(hr.id[:]), h, s.headHash)
			for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
				s.chunkIdx.insert(hashBytes(s.chunks.at(c).id[:]), c, s.chunkHash)
			}
			if rec := &d.recs[x]; rs.rows[rec.row].kind == format.KindMove && rec.content >= 0 {
				src := &rs.rows[d.recs[rec.content].row]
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
		k := &rs.rows[d.recs[d.kept].row]
		t.kept[r] = keptPlacement{
			id: k.id, written: k.written, psince: d.recs[d.kept].psince,
			parent: s.ensureNode(rs.parents[k.parent]), name: s.names.add(rs.names[k.name]),
		}
		n = s.nodes.mut(r)
		n.flags |= nfKeptPlacement
	}
	for _, p := range d.pending {
		k := nodeKey{node: r, id: p.id}
		t.pending[k] = append(t.pending[k], p.by)
	}
	for _, w := range d.waitingDiscards {
		k := nodeKey{node: r, id: w.id}
		t.waiting[k] = append(t.waiting[k], w.by)
	}
	for _, h := range d.holders {
		k := nodeKey{node: r, id: h.id}
		t.holders[k] = append(t.holders[k], holder{seg: h.seg, index: h.index})
	}
}

// headRowFor builds the head row of rec x of node row r, adding its chunk
// rows and its name. names keeps each name of the node once in the arena.
func (s *Snapshot) headRowFor(r uint32, d *derived, rs *rowSet, x int32, names map[uint32]uint32) headRow {
	rec := &d.recs[x]
	w := &rs.rows[rec.row]
	hr := headRow{
		id: w.id, written: w.written, psince: rec.psince, node: r,
		home:      uint64(w.seg)<<32 | uint64(w.index),
		sizeFlags: uint64(w.kind&3) << hfKindShift,
	}
	if rec.discarded {
		hr.sizeFlags |= hfDiscarded
	}
	if hasPlacement(w.kind) {
		hr.parent = s.ensureNode(rs.parents[w.parent])
		off, ok := names[w.name]
		if !ok {
			off = s.names.add(rs.names[w.name])
			names[w.name] = off
		}
		hr.name = off
	}
	switch {
	case w.kind == format.KindDelete:
	case rec.content < 0:
		hr.sizeFlags |= hfWaiting
	default:
		src := &rs.rows[d.recs[rec.content].row]
		hr.sizeFlags |= uint64(src.nodeKind) << hfNodeKindShift
		hr.sizeFlags |= src.size & hfSizeMask
		if src.exec {
			hr.sizeFlags |= hfExec
		}
		hr.modified = src.modified
		hr.chunks = s.chunks.len()
		for _, c := range rs.chunkList(src) {
			cr := chunkRow{id: c.id, offset: c.offset, plainLoc: packPlainLoc(c.plain, c.loc), home: src.seg}
			if c.loc == format.InPack || c.loc == format.InlineElsewhere {
				cr.object = s.ensureObject(rs.objects[c.object])
			}
			s.chunks.add(cr)
		}
		hr.nchunks = s.chunks.len() - hr.chunks
	}
	return hr
}
