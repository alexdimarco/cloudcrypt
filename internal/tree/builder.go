// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// bufferBytes is about how much the Builder's buffer holds, by the rowSet's
// estimate, before its rows go to the Store (layout 5) [judgement there].
const bufferBytes = 16 << 20

// appendBatchBytes bounds the blocks handed to one Append call, so the
// Store's one write never needs a large second buffer (condition LR-4).
const appendBatchBytes = 4 << 20

// errSpent refuses a Builder that Finish has spent or an Append failed.
var errSpent = errors.New("tree: the Builder is spent")

// Builder makes the fresh merge of a record set too large to hold at once
// (layout section 5, decision L-9). Add writes each entry's row to the
// Store, grouped by node, and derives nothing; Finish then derives each
// node once from all its rows, whatever order they came in, and places the
// folders. A Builder is not safe for concurrent use.
type Builder struct {
	s      *Snapshot
	buf    rowSet
	limit  int      // the buffer's size, bufferBytes outside tests
	counts []uint32 // rows appended or buffered, per node row
	total  uint64
	err    error // the first error; the Builder then refuses everything
	spent  bool
}

// NewBuilder returns a Builder whose history goes to st, which should hold
// nothing yet: a rebuild starts a new store generation (layout 5).
func NewBuilder(st Store) *Builder {
	return &Builder{s: Empty(st), limit: bufferBytes}
}

// Add appends the rows of entries to the Store, grouped by node, and
// derives nothing. Entries may come in any order, over any number of calls.
// A put, move, delete or discard becomes a row of its node; a
// raise-min-writer raises its segment's level (F-199); any other kind is
// ignored (F-037). An entry no decoded record can be is refused with
// ErrEntry, keeping nothing of it and the entries before it in the call;
// the Builder can go on. An error from the Store wraps ErrStore and spends
// the Builder.
func (b *Builder) Add(entries []Entry) error {
	if b.spent || b.err != nil {
		return cmp.Or(b.err, errSpent)
	}
	for i := range entries {
		e := &entries[i]
		switch {
		case e.Kind == format.KindRaiseMinWriter:
			seg := b.s.ensureSeg(&e.Home)
			if sr := b.s.segs.mut(seg); e.Level > sr.level {
				sr.level = e.Level
			}
		case isVersionKind(e.Kind) || e.Kind == format.KindDiscard:
			if err := checkEntry(e); err != nil {
				return err
			}
			seg := b.s.ensureSeg(&e.Home)
			node := b.s.ensureNode(e.Node)
			if hasPlacement(e.Kind) {
				b.s.ensureNode(e.Parent)
			}
			for int(node) >= len(b.counts) {
				b.counts = append(b.counts, 0)
			}
			b.counts[node]++
			b.total++
			b.buf.addEntry(e, seg, node)
			if b.buf.bytes >= b.limit {
				if err := b.flush(); err != nil {
					b.err = err
					return err
				}
			}
		}
	}
	return nil
}

// flush appends the buffered rows to the Store, one block per node, or
// more for a node whose rows pass a block's caps, each block naming the
// node's previous one.
func (b *Builder) flush() error {
	rs := &b.buf
	if len(rs.rows) == 0 {
		return nil
	}
	order := make([]int, len(rs.rows))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(x, y int) int { return cmp.Compare(rs.rows[x].node, rs.rows[y].node) })

	var batch [][]byte
	var batchNodes []uint32
	size := 0
	send := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := b.appendBlocks(batch, batchNodes)
		batch, batchNodes, size = batch[:0], batchNodes[:0], 0
		return err
	}
	for i := 0; i < len(order); {
		node := rs.rows[order[i]].node
		j := i
		for j < len(order) && rs.rows[order[j]].node == node {
			j++
		}
		blocks, err := encodeBlocks(b.s.nodes.at(node).id, rs, order[i:j])
		if err != nil {
			return err
		}
		if len(blocks) > 1 {
			// Each block of a node must name the one before it, whose place
			// only the Store knows: append them one at a time.
			if err := send(); err != nil {
				return err
			}
			for _, blk := range blocks {
				if err := b.appendBlocks([][]byte{blk}, []uint32{node}); err != nil {
					return err
				}
			}
		} else {
			if size+len(blocks[0]) > appendBatchBytes {
				if err := send(); err != nil {
					return err
				}
			}
			batch = append(batch, blocks[0])
			batchNodes = append(batchNodes, node)
			size += len(blocks[0])
		}
		i = j
	}
	if err := send(); err != nil {
		return err
	}
	b.buf = rowSet{}
	return nil
}

// appendBlocks appends blocks, the i-th of node row nodes[i] (no node
// twice), each naming its node's newest block as its previous one, and
// makes each the newest block of its node.
func (b *Builder) appendBlocks(blocks [][]byte, nodes []uint32) error {
	for i, blk := range blocks {
		setPrev(blk, *b.s.hist.at(nodes[i]))
	}
	refs, err := b.s.st.Append(blocks)
	if err != nil {
		return &StoreError{Err: err}
	}
	if len(refs) != len(blocks) {
		return &StoreError{Err: fmt.Errorf("Append returned %d references for %d blocks", len(refs), len(blocks))}
	}
	for i, ref := range refs {
		h, ok := packRef(ref)
		if !ok || ref.Len != uint32(len(blocks[i])) {
			return &StoreError{Ref: ref, Err: errors.New("Append returned a reference the tree cannot keep")}
		}
		*b.s.hist.mut(nodes[i]) = h
	}
	return nil
}

// Finish derives every node once from its rows, largest first, places the
// folders (3.3 steps 7 to 9) and returns the snapshot, whose overlay is
// empty. refused is the refused-version map and release the release set
// (M2 design 3.1); neither is kept by reference. b is then spent. An error
// from the Store wraps ErrStore.
func (b *Builder) Finish(refused map[format.VersionID]Refused, release map[format.NodeID]bool) (*Snapshot, error) {
	if b.spent || b.err != nil {
		return nil, cmp.Or(b.err, errSpent)
	}
	b.spent = true
	if err := b.flush(); err != nil {
		return nil, err
	}
	s := b.s
	s.small.refused = maps.Clone(refused)
	s.small.refusedBy = refusedByNode(refused)

	var order []uint32
	for r, n := range b.counts {
		if n > 0 {
			order = append(order, uint32(r))
		}
	}
	slices.SortFunc(order, func(x, y uint32) int {
		if c := cmp.Compare(b.counts[y], b.counts[x]); c != 0 {
			return c
		}
		return bytes.Compare(s.nodes.at(x).id[:], s.nodes.at(y).id[:])
	})

	s.bloom = newBloom(2 * b.total)
	var rs rowSet
	for _, r := range order {
		rs.reset()
		if err := s.readChain(r, &rs); err != nil {
			return nil, err
		}
		for i := range rs.rows {
			s.bloom.add(&rs.rows[i].id)
		}
		s.storeNode(r, deriveNode(&rs, s.small.refusedOf(s.nodes.at(r).id), s.segID), &rs)
	}
	s.maxRaise = 0
	for i := range s.segs.len() {
		if sr := s.segs.at(i); sr.flags&sfRemoved == 0 && sr.level > s.maxRaise {
			s.maxRaise = sr.level
		}
	}
	s.small.release = maps.Clone(release)
	if err := s.place(); err != nil {
		return nil, err
	}
	return s, nil
}

// refusedByNode groups the refused-version map by node: only a node's own
// refused versions replace its bases (F-200; condition LR-6).
func refusedByNode(refused map[format.VersionID]Refused) map[format.NodeID]map[format.VersionID][]format.VersionID {
	out := make(map[format.NodeID]map[format.VersionID][]format.VersionID)
	for id, r := range refused {
		m := out[r.Node]
		if m == nil {
			m = make(map[format.VersionID][]format.VersionID)
			out[r.Node] = m
		}
		m[id] = r.Base
	}
	return out
}

// refusedOf returns the refused versions of node id, the only ones that
// replace its bases (F-200; condition LR-6).
func (t *smallTables) refusedOf(id format.NodeID) map[format.VersionID][]format.VersionID {
	return t.refusedBy[id]
}

// reset empties rs and keeps its memory for the next node.
func (rs *rowSet) reset() {
	rs.rows, rs.ids, rs.chunks = rs.rows[:0], rs.ids[:0], rs.chunks[:0]
	rs.parents, rs.names, rs.objects = rs.parents[:0], rs.names[:0], rs.objects[:0]
	clear(rs.parentAt)
	clear(rs.nameAt)
	clear(rs.objectAt)
	rs.bytes = 0
}

// readChain reads node row r's chain, newest block first, into rs. An
// error wraps ErrStore.
func (s *Snapshot) readChain(r uint32, rs *rowSet) error {
	id := s.nodes.at(r).id
	segs := s.segs.len()
	for ref := unpackRef(*s.hist.at(r)); ref != (Ref{}); {
		b, err := s.st.Read(ref)
		if err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		prev, err := decodeBlock(b, id, ref, segs, rs)
		if err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		ref = prev
	}
	for i := range rs.rows {
		rs.rows[i].node = r
	}
	return nil
}
