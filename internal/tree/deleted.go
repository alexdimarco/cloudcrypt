// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"slices"
	"sort"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// Deleted nodes out of memory (layout section 8, cut 3). A deleted node
// that is no folder, whose chain is all in the Store, and that no row in
// memory names leaves the node table: an entry of the directory below
// keeps its id, its newest block and its kind, which is all its node row
// held (deletedNode), in 24 bytes where the row and its hist value took 40.
//
// Finish takes such nodes out before it places the folders, and Encode
// writes them to the cache's directory, so that a node a merge deleted is
// out of memory once its rows are in the Store and the cache is read back;
// a merge takes none out, so the rows it numbers stay those of its previous
// snapshot. Node and Canonical answer for a node out of memory from its
// entry, reading nothing; the queries that read a node's history (Heads,
// HeadSetDigest, Present, Version, Descends, History) read its chain from
// the entry's block (chainOf), as they read a deleted node's in memory. A
// merge that touches such a node, by a record of its own, a record that
// names it as a parent, a removal of a segment that held one of its rows,
// or a change to its refused versions, first brings it back to the node
// table with the row its entry keeps (bringBack, rowsOf), and then derives
// it, or places the child, as it does for a deleted node in memory. The
// lookup by id is exact, the node table first and then the directory, so a
// merge never takes a deleted node for one it does not hold.
//
// A deleted folder stays in memory: step 7 keeps it for a child that comes
// to it, from its kept placement, which Node also shows (NodeView.Parent
// and Name), and which a merge could not give back without reading its
// chain.

// deletedNode is one deleted node out of memory: its id, and its newest
// block as hist holds it, a packed Store reference, with the node's kind
// (F-207: that of its latest version other than a delete, 0 while not
// known) in the two bits of the length field above the largest block's
// length. 24 bytes.
type deletedNode struct {
	id format.NodeID
	at uint64
}

// A deleted node's kind is in bits 22 and 23 of its block value: a block
// is at most MaxBlock, 2^21 bytes, so a length needs bits 0 to 21 only.
const (
	deletedKindShift = 22
	deletedKindMask  = uint64(3) << deletedKindShift
)

// The kind's bits lie above every length a block may have.
const _ uint64 = 1<<deletedKindShift - 1 - MaxBlock

// newDeletedNode returns the entry of node id, whose newest block is
// block, a packed Store reference, and whose kind is kind.
func newDeletedNode(id format.NodeID, block uint64, kind format.NodeKind) deletedNode {
	return deletedNode{id: id, at: block | uint64(kind)<<deletedKindShift&deletedKindMask}
}

// block returns the node's newest block, as hist holds it.
func (e *deletedNode) block() uint64 { return e.at &^ deletedKindMask }

// kind returns the node's kind.
func (e *deletedNode) kind() format.NodeKind {
	return format.NodeKind(e.at >> deletedKindShift & 3)
}

// deletedPageRows is the number of entries one page of the directory
// holds: 170 entries and the count make 4,088 bytes, which the allocator
// gives 4 KiB for [judgement, as for the folder index's pages].
const deletedPageRows = 170

// deletedPage is one page of the directory: n entries, in order. A page
// never changes once a directory holds it; a change replaces it.
type deletedPage struct {
	n int
	e [deletedPageRows]deletedNode
}

// deletedIndex is the directory of deleted nodes out of memory: their
// entries in ascending byte order of id, in pages that a change copies
// before it changes them, so a merge that brings a few nodes back copies a
// few pages and shares the others with the snapshot it came from. No page
// is empty. Finish and Decode fill every page.
type deletedIndex struct {
	pages []*deletedPage
	// starts[i] is the index of pages[i]'s first entry, and
	// starts[len(pages)] is the number of entries.
	starts []uint32
}

// fork returns a directory that shares every page of x. Its slices have
// no room past their ends, so a change to either directory copies them
// first.
func (x *deletedIndex) fork() deletedIndex {
	return deletedIndex{pages: slices.Clip(x.pages), starts: slices.Clip(x.starts)}
}

// len returns the number of entries.
func (x *deletedIndex) len() uint32 {
	if len(x.starts) == 0 {
		return 0
	}
	return x.starts[len(x.starts)-1]
}

// at returns entry i for reading. The caller must not write through it.
func (x *deletedIndex) at(i uint32) *deletedNode {
	p := sort.Search(len(x.pages), func(p int) bool { return x.starts[p+1] > i })
	return &x.pages[p].e[i-x.starts[p]]
}

// add appends e, which must sort after every entry, filling the last page
// first; Finish and Decode build a directory with it.
func (x *deletedIndex) add(e deletedNode) {
	if len(x.starts) == 0 {
		x.starts = append(x.starts, 0)
	}
	if k := len(x.pages); k == 0 || x.pages[k-1].n == deletedPageRows {
		x.pages = append(x.pages, new(deletedPage))
		x.starts = append(x.starts, x.len())
	}
	pg := x.pages[len(x.pages)-1]
	pg.e[pg.n] = e
	pg.n++
	x.starts[len(x.starts)-1]++
}

// find returns the entry of node id, by a binary search over the pages
// and then within one.
func (x *deletedIndex) find(id format.NodeID) (deletedNode, bool) {
	p := sort.Search(len(x.pages), func(p int) bool {
		pg := x.pages[p]
		return bytes.Compare(pg.e[pg.n-1].id[:], id[:]) >= 0
	})
	if p == len(x.pages) {
		return deletedNode{}, false
	}
	pg := x.pages[p]
	j := sort.Search(pg.n, func(j int) bool { return bytes.Compare(pg.e[j].id[:], id[:]) >= 0 })
	if j < pg.n && pg.e[j].id == id {
		return pg.e[j], true
	}
	return deletedNode{}, false
}

// each calls fn with every entry, in order, until fn returns false.
func (x *deletedIndex) each(fn func(e *deletedNode) bool) {
	for _, pg := range x.pages {
		for j := range pg.n {
			if !fn(&pg.e[j]) {
				return
			}
		}
	}
}

// remove takes the entries of ids, in ascending byte order and each in the
// directory, out of it: only the pages they are in change, each copied
// without them, or dropped when it empties.
func (x *deletedIndex) remove(ids []format.NodeID) {
	if len(ids) == 0 {
		return
	}
	pages := make([]*deletedPage, 0, len(x.pages))
	k := 0
	for _, pg := range x.pages {
		if k == len(ids) || bytes.Compare(ids[k][:], pg.e[pg.n-1].id[:]) > 0 {
			pages = append(pages, pg)
			continue
		}
		c := new(deletedPage)
		for j := range pg.n {
			if k < len(ids) && pg.e[j].id == ids[k] {
				k++
				continue
			}
			c.e[c.n] = pg.e[j]
			c.n++
		}
		if c.n > 0 {
			pages = append(pages, c)
		}
	}
	if k != len(ids) {
		panic(fmt.Sprintf("tree: %d of %d deleted nodes to bring back are in the directory", k, len(ids)))
	}
	starts := make([]uint32, len(pages)+1)
	for i, pg := range pages {
		starts[i+1] = starts[i] + uint32(pg.n)
	}
	x.pages, x.starts = pages, starts
}

// view returns what Node shows of the deleted node: what it shows of a
// deleted node in memory that is no folder, which is not placed, whose
// discards are not void and whose content does not wait (nodeView).
func (e *deletedNode) view() NodeView {
	return NodeView{ID: e.id, Kind: e.kind(), State: StateDeleted}
}

// evictable returns, by node row, the deleted nodes that may leave memory,
// or nil when there is none: a node whose heads are all deletes and that
// is not kept for its children; that is no folder, since step 7 keeps a
// deleted folder for a child that comes to it, from the kept placement
// that Node also shows; whose row holds only its id, its state, its kind
// and a newest block, which an entry of the directory keeps whole; and
// that no row in memory names by its number: no head row as its node or
// its parent, no kept placement, no rendered parent, no entry of the
// folder index, and no overlay block, so that its whole chain is in the
// Store and its newest block is a Store reference.
// Its lists in the small tables (pending names, waiting discards) are
// dropped with it, since deriving it again from its chain, which a merge
// that touches it does, gives them again; nothing reads them while it is
// deleted.
func (s *Snapshot) evictable() []bool {
	n := s.nodes.len()
	out := make([]bool, n) // first: whether a row in memory names the node
	mark := func(r uint32) {
		if r < n {
			out[r] = true
		}
	}
	for h := uint32(1); h < s.heads.len(); h++ {
		hr := s.heads.at(h)
		mark(hr.node)
		mark(hr.parent)
	}
	for r, kp := range s.small.kept {
		mark(r)
		mark(kp.parent)
	}
	for r := range n {
		mark(s.nodes.at(r).rparent)
	}
	for _, pg := range s.folders.pages {
		for _, e := range pg.e[:pg.n] {
			mark(e.folder)
			mark(e.node)
		}
	}
	for i := range s.ov.blocks.len() {
		mark(s.ov.blocks.at(i).node)
	}
	some := false
	for r := range n {
		named := out[r]
		out[r] = false
		if named || r <= rowRecovered {
			continue
		}
		nd, h := s.nodes.at(r), *s.hist.at(r)
		k := nd.kind()
		if h == 0 || k != 0 && k != format.NodeFile ||
			*nd != (nodeRow{id: nd.id, flags: uint16(StateDeleted) | uint16(k)<<nfKindShift}) {
			continue
		}
		out[r], some = true, true
	}
	if !some {
		return nil
	}
	return out
}

// evictBuilt takes the deleted nodes that may leave memory (evictable) out
// of the node table of the snapshot Finish builds, before the placement,
// which then never meets them: each goes to the directory, in ascending
// byte order of id, and the other rows are numbered down in place, with
// their hist values. The head rows' node and parent, the kept placements
// and the small tables' lists follow the new numbers, and the node index
// is built again. The Builder owns every page, so no page is copied.
func (s *Snapshot) evictBuilt() {
	out := s.evictable()
	if out == nil {
		return
	}
	n := s.nodes.len()
	var rows []uint32
	for r := range n {
		if out[r] {
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b uint32) int { return bytes.Compare(s.nodes.at(a).id[:], s.nodes.at(b).id[:]) })
	for _, r := range rows {
		nd := s.nodes.at(r)
		s.deleted.add(newDeletedNode(nd.id, *s.hist.at(r), nd.kind()))
	}
	number := make([]uint32, n)
	next := uint32(0)
	for r := range n {
		if out[r] {
			continue
		}
		number[r] = next
		if next != r {
			*s.nodes.mut(next) = *s.nodes.at(r)
			*s.hist.mut(next) = *s.hist.at(r)
		}
		next++
	}
	s.nodes.shrink(next)
	s.hist.shrink(next)
	for h := uint32(1); h < s.heads.len(); h++ {
		hr := s.heads.mut(h)
		hr.node, hr.parent = number[hr.node], number[hr.parent]
	}
	t := s.small
	kept := make(map[uint32]keptPlacement, len(t.kept))
	for r, kp := range t.kept {
		kp.parent = number[kp.parent]
		kept[number[r]] = kp
	}
	t.kept = kept
	t.pending = renumberLists(t.pending, out, number)
	t.waiting = renumberLists(t.waiting, out, number)
	s.nodeIdx = hashIndex{}
	s.nodeIdx.insert(hashBytes(s.nodes.at(rowRoot).id[:]), rowRoot, s.nodeHash)
	for r := uint32(rowRecovered + 1); r < next; r++ {
		s.nodeIdx.insert(hashBytes(s.nodes.at(r).id[:]), r, s.nodeHash)
	}
}

// renumberLists returns the lists of m keyed by their rows' new numbers,
// less those of the rows out marks.
func renumberLists[E any](m map[uint32][]E, out []bool, number []uint32) map[uint32][]E {
	c := make(map[uint32][]E, len(m))
	for r, l := range m {
		if !out[r] {
			c[number[r]] = l
		}
	}
	return c
}

// restore adds the node row that e keeps back to the node table: deleted,
// with e's kind, and e's newest block as its hist value; and returns it.
func (s *Snapshot) restore(e *deletedNode) uint32 {
	r := s.nodes.add(nodeRow{id: e.id, flags: uint16(StateDeleted) | uint16(e.kind())<<nfKindShift})
	s.hist.add(e.block())
	s.nodeIdx.insert(hashBytes(e.id[:]), r, s.nodeHash)
	return r
}

// bringBack returns node id from the directory to the node table
// (restore), and false when the directory does not hold it. A merge brings
// a node back before it touches it, so that it derives it, or places a
// child of it, as it does a deleted node in memory.
func (s *Snapshot) bringBack(id format.NodeID) (uint32, bool) {
	e, ok := s.deleted.find(id)
	if !ok {
		return 0, false
	}
	s.deleted.remove([]format.NodeID{id})
	return s.restore(&e), true
}

// rowsOf returns the node rows of ids, distinct, that the snapshot holds,
// in ascending byte order of id, bringing back to the node table each of
// them that the directory holds, the directory changed once.
func (s *Snapshot) rowsOf(ids []format.NodeID) []uint32 {
	slices.SortFunc(ids, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	var rows []uint32
	var back []format.NodeID
	for _, id := range ids {
		if r, ok := s.nodeRowOf(id); ok {
			rows = append(rows, r)
		} else if e, ok := s.deleted.find(id); ok {
			rows = append(rows, s.restore(&e))
			back = append(back, id)
		}
	}
	s.deleted.remove(back)
	return rows
}

// nodeChain is where a node's history begins: its node row r, when the
// node is in memory (mem), or else its entry in the directory; at is its
// newest block, as hist holds it.
type nodeChain struct {
	id  format.NodeID
	r   uint32
	at  uint64
	mem bool
}

// chainOf returns where the history of node id begins, and false for a
// node the snapshot does not hold. The queries that read a node's history
// read a deleted node out of memory from its entry, as they read a deleted
// node in memory from its row, and bring nothing back, since a snapshot
// never changes.
func (s *Snapshot) chainOf(id format.NodeID) (nodeChain, bool) {
	if r, ok := s.nodeRowOf(id); ok {
		return nodeChain{id: id, r: r, at: *s.hist.at(r), mem: true}, true
	}
	if e, ok := s.deleted.find(id); ok {
		return nodeChain{id: id, at: e.block()}, true
	}
	return nodeChain{}, false
}

// stateOf returns the state of the node c names: its row's, or deleted.
func (s *Snapshot) stateOf(c *nodeChain) State {
	if c.mem {
		return s.nodes.at(c.r).state()
	}
	return StateDeleted
}

// chainDerived, when not nil, is called with the node whose chain
// deriveChain derives, each time it derives one. Only tests set it
// (export_test.go), to count the chains that queries derive (finding
// investigate/fuzzmerge-hangs-inside-its-cap: FuzzMerge's oracle derived a
// node's chain again for each pair of versions it asked Descends of).
var chainDerived func(id format.NodeID)

// deriveChain reads the history of the node c names and derives it (steps
// 1 to 6), in the working form of the slow path (condition LR-17); with
// views, the set keeps every row's rowView too, for the views of all its
// versions (History). Under a bound (derive, historyRun.batch), whose lock
// the caller holds, the set is charged to it as its chain is read, block
// by block, and once it is derived. An error wraps ErrStore.
func (s *Snapshot) deriveChain(c *nodeChain, views bool) (*derived, error) {
	if chainDerived != nil {
		chainDerived(c.id)
	}
	ws := newWorkSet(new(rowSet))
	ws.bound = s.bound
	if views {
		ws.views = new(viewPages)
	}
	if err := s.readChainFrom(c.id, c.at, c.r, ws); err != nil {
		return nil, err
	}
	d, err := deriveNode(ws, s.small.refusedOf(c.id), s.segID)
	if err != nil {
		return nil, err
	}
	s.bound.charge(d.bytes())
	return d, nil
}
