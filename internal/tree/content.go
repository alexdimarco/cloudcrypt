// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The heads' chunk lists and modified times in the history (layout section
// 8, cuts 1 and 5). Memory keeps, of each entry of a head's chunk list,
// the chunk id's first 8 bytes and what dedup and the presence check read
// (chunkRow); of each head no modified time; and of each head with content
// the block whose rows hold the row of the put whose content the head
// takes (Snapshot.crefs). Whatever needs a whole chunk id or a head's
// modified time reads that one block: Chunk, to confirm an entry whose
// prefix matches; Heads, which gives the lists and the modified times;
// and the fast path, when a new head's list ties with a head's in memory
// on the prefixes (deriving.classes).

// errBlockContent: the block a head's content reference names holds no
// row whose content is the one memory keeps of the head.
var errBlockContent = errors.New("block does not hold the content memory keeps of a head")

// contentOf returns the row whose content head row h takes: the head's
// own for a put, and for a move the put its chain reaches (F-202), each by
// its version id and Home.
func (s *Snapshot) contentOf(h uint32) (id format.VersionID, seg, index uint32) {
	if src, ok := s.small.moveSrc[h]; ok {
		return src.put, src.seg, src.index
	}
	hr := s.heads.at(h)
	return hr.id, uint32(hr.home >> 32), uint32(hr.home)
}

// refOf returns the Store reference a block value names, or the zero Ref
// for an overlay tag, as a StoreError gives a block.
func refOf(at uint64) Ref {
	if isOvTag(at) {
		return Ref{}
	}
	return unpackRef(at)
}

// blockReads reads blocks for one call, each once, by the value that names
// it: a packed Store reference or an overlay tag.
type blockReads struct {
	s    *Snapshot
	sets map[uint64]*rowSet
}

// content returns the row of the put of node row r whose version id and
// Home are id, seg and index, read from the block at, with the set the
// block was decoded into, whose objects the row's chunk list names. Of
// the block's rows with that id and Home it takes the one step 1 keeps,
// which holderCompare orders first: two such rows are one record, which
// no decoded record set holds twice with other content, but checkEntry
// accepts two such entries (finding
// cuts-equivalence/equivalence/content-row-first-match-same-home). A
// block that cannot be read or decoded, or whose row so taken is no put,
// is an error, which wraps ErrStore.
func (b *blockReads) content(at uint64, r uint32, id format.VersionID, seg, index uint32) (*rowSet, *row, error) {
	s := b.s
	rs, ok := b.sets[at]
	if !ok {
		var data []byte
		ref := refOf(at)
		switch {
		case at == 0 || r <= rowRecovered || r >= s.nodes.len():
			return nil, nil, &StoreError{Ref: ref, Err: errBlockContent}
		case isOvTag(at):
			i := ovIndex(at)
			if i >= s.ov.blocks.len() || s.ov.blocks.at(i).node != r {
				return nil, nil, &StoreError{Err: errBlockContent}
			}
			data = s.ov.bytesOf(i)
			ref.Len = uint32(len(data))
		default:
			var err error
			if data, err = s.st.Read(ref); err != nil {
				return nil, nil, &StoreError{Ref: ref, Err: err}
			}
		}
		rs = new(rowSet)
		if _, err := decodeBlock(data, s.nodes.at(r).id, ref, s.segs.len(), rs); err != nil {
			return nil, nil, &StoreError{Ref: refOf(at), Err: err}
		}
		if b.sets == nil {
			b.sets = make(map[uint64]*rowSet)
		}
		b.sets[at] = rs
	}
	var kept *row
	for i := range rs.len() {
		if w := rs.row(i); w.id == id && w.seg == seg && w.index == index && (kept == nil || holderCompare(rs, w, kept, s.segID) < 0) {
			kept = w
		}
	}
	if kept == nil || kept.kind != format.KindPut {
		return nil, nil, &StoreError{Ref: refOf(at), Err: errBlockContent}
	}
	return rs, kept, nil
}

// list returns the chunk list of the file put of node row r whose version
// id and Home are id, seg and index, read from the block at as content
// reads it, with the set the block was decoded into, whose objects the
// list's entries name. A row that is not a file's is an error, which
// wraps ErrStore.
func (b *blockReads) list(at uint64, r uint32, id format.VersionID, seg, index uint32) (*rowSet, []chunkEntry, error) {
	rs, w, err := b.content(at, r, id, seg, index)
	if err != nil {
		return nil, nil, err
	}
	if w.nodeKind != format.NodeFile {
		return nil, nil, &StoreError{Ref: refOf(at), Err: errBlockContent}
	}
	return rs, rs.chunkList(w), nil
}

// sameEntries reports whether short, a chunk list as memory keeps it, each
// id's prefix only, with its objects, is whole, a list read from a block,
// with its: the same length, and at each place the same prefix, location,
// object, offset and plain length.
func sameEntries(short []chunkEntry, shortObjects []wire.ObjectID, whole []chunkEntry, wholeObjects []wire.ObjectID) bool {
	if len(short) != len(whole) {
		return false
	}
	for i := range short {
		a, b := &short[i], &whole[i]
		if !bytes.Equal(a.id[:chunkPrefix], b.id[:chunkPrefix]) || a.loc != b.loc || a.offset != b.offset || a.plain != b.plain {
			return false
		}
		if a.loc == format.InPack || a.loc == format.InlineElsewhere {
			if shortObjects[a.object] != wholeObjects[b.object] {
				return false
			}
		}
	}
	return true
}

// readContent returns the row of the put whose content head row h, a head
// with content, takes, read from the one block its content reference names
// (crefs), with the set the block was decoded into: for a file, its chunk
// list (layout section 8, cut 1), and for every put its modified time,
// which no head row keeps (cut 5). It checks first that the row holds the
// content memory keeps of the head: its node kind, size and executable bit,
// and its chunk list entry by entry. An error wraps ErrStore.
func (s *Snapshot) readContent(h uint32, reads *blockReads) (*rowSet, *row, error) {
	hr := s.heads.at(h)
	at := *s.crefs.at(h)
	id, seg, index := s.contentOf(h)
	rs, w, err := reads.content(at, hr.node, id, seg, index)
	if err != nil {
		return nil, nil, err
	}
	if w.nodeKind != hr.nodeKind() || w.size != hr.sizeFlags&hfSizeMask || w.exec != (hr.sizeFlags&hfExec != 0) ||
		!s.holdsList(h, rs.chunkList(w), rs.objects) {
		return nil, nil, &StoreError{Ref: refOf(at), Err: errBlockContent}
	}
	return rs, w, nil
}

// holdsList reports whether list, read from a block, with its objects, is
// the chunk list memory keeps of head row h.
func (s *Snapshot) holdsList(h uint32, list []chunkEntry, objects []wire.ObjectID) bool {
	hr := s.heads.at(h)
	if uint32(len(list)) != hr.nchunks {
		return false
	}
	for i, c := range list {
		cr := s.chunks.at(hr.chunks + uint32(i))
		if !bytes.Equal(c.id[:chunkPrefix], cr.prefix[:]) || c.loc != cr.loc() || c.plain != cr.plain() || c.offset != cr.offset {
			return false
		}
		if (c.loc == format.InPack || c.loc == format.InlineElsewhere) && objects[c.object] != *s.objects.at(cr.object) {
			return false
		}
	}
	return true
}
