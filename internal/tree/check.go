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

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// checker checks a decoded snapshot, keeping the first problem.
type checker struct {
	s   *Snapshot
	key *CacheKey
	err error
}

func (k *checker) fail(msg string, args ...any) {
	if k.err == nil {
		k.err = fmt.Errorf("%w: %s", ErrCache, fmt.Sprintf(msg, args...))
	}
}

// checkSnapshot checks that the tables of a snapshot Decode read agree,
// before any query reads them, and rebuilds the hash indexes (layout
// section 7, condition LR-9). It refuses, with an error wrapping ErrCache:
// a row number, name or chunk range out of range; undefined flags; a block
// reference that ends past the key's StoreLen or is longer than MaxBlock; a
// repeated node, object or (among the segments that did not leave the set,
// which are the ones indexed) segment id, a repeated tag, label or key id,
// or a head id twice in one node; a head whose Home, or a move head whose
// content source, is a segment that left the set, which no removal leaves
// (finding cache/decode-accepts-heads-in-removed-segment); a head outside
// its node's list, a head or chunk row nothing uses, or a winner that is
// not one of its kept heads; a head's content block (layout section 8,
// cuts 1 and 5) that is not a
// block a hist value may name, or an overlay block of another node, or
// that a head with content lacks or a head with none has; a kept head
// first in its list with no group mark, a group mark on a head that is
// not kept, a group whose heads differ in what memory holds of their group
// key (F-204), or a winner that is not the latest of the groups'
// representatives; an overlay block that does not decode as a block of
// its node, that holds a row whose id the Bloom filter does not hold, or
// that is not on its node's chain exactly once; a node row's state,
// placement flags or rendered parent that is not what steps 7 and 8 give
// from the rows they read (findings hostile/cache-rparent-unchecked and
// hostile/cache-folder-hash-unchecked), which also refuses a rendered
// parent that is not a folder that shows, the root or Recovered, or a
// cycle of them; folder entries out of order or disagreeing with their
// nodes, a hash that is not their node's stored name's included, and a
// suffix that step 9 does not give; small tables that name rows they may
// not; and a directory of deleted nodes out of
// memory (layout section 8, cut 3) out of order or holding a node twice,
// whose entry has the root's id or a node row's, is of a folder or of an
// undefined kind, or names no block of the Store that ends within the
// key's StoreLen and is at most MaxBlock long. Each stage relies on the
// ones before it, so it stops at the first problem.
func checkSnapshot(s *Snapshot, key *CacheKey) error {
	k := &checker{s: s, key: key}
	for _, stage := range []func(){k.nodes, k.deleted, k.heads, k.chunks, k.segments, k.overlay, k.lists, k.small, k.placement, k.folders} {
		if stage(); k.err != nil {
			return k.err
		}
	}
	s.derivePlaced()
	return nil
}

// plantCacheBug plants the bug of FuzzCacheDecode and FuzzMergeAfterDecode
// (M2 design 11.5): Decode then leaves out one check, of the folder index
// against the nodes (checker.folders), and takes every other step as in
// every other build. Only a test file built with the tag
// cloudcrypt_plant_cache_bug sets it, for the runs that show the fuzzers
// find such a bug. That tag built a copy of Decode without the check
// before, which drifted from Decode unnoticed for four commits (finding
// cache/planted-decode-copy-unguarded).
var plantCacheBug bool

// nodes checks each node row on its own and rebuilds the node index.
func (k *checker) nodes() {
	s := k.s
	n, m := s.nodes.len(), s.heads.len()
	if n < 2 || s.hist.len() != n || m < 1 || s.crefs.len() != m || s.chunks.len() < 1 {
		k.fail("tables too short for their fixed rows")
		return
	}
	s.nodeIdx.insert(hashBytes(s.nodes.at(rowRoot).id[:]), rowRoot, s.nodeHash)
	for r := range n {
		nd, hist := s.nodes.at(r), *s.hist.at(r)
		switch {
		case r <= rowRecovered:
			if *nd != (nodeRow{}) || hist != 0 {
				k.fail("node row %d is not empty", r)
			}
			continue
		case nd.id == format.NodeID{}:
			k.fail("node row %d has the root's id", r)
		case nd.flags&^nfDefined != 0 || nd.kind() == 3:
			k.fail("node row %d has undefined flags %#x", r, nd.flags)
		case nd.head >= m || nd.winner >= m || nd.rparent >= n:
			k.fail("node row %d names a row out of range", r)
		case nd.suffix != 0 && nd.suffix != 8 && nd.suffix != 16 && nd.suffix != 32:
			k.fail("node row %d has a suffix of %d", r, nd.suffix)
		case nd.state() == StateUnknown && (nd.flags != 0 || nd.head != 0 || nd.winner != 0 || nd.nheads != 0 || nd.rparent != 0 || nd.suffix != 0):
			k.fail("node row %d is unknown but has placement or heads", r)
		case nd.state() != StateUnknown && hist == 0:
			k.fail("node row %d has versions but no history", r)
		}
		if !k.blockRef(hist, s.ov.blocks.len()) {
			k.fail("node row %d names a block that is not in the overlay, ends past the store's length %d or is longer than MaxBlock", r, k.key.StoreLen)
		}
		if _, dup := s.nodeRowOf(nd.id); dup {
			k.fail("node id %x twice", nd.id[:4])
		}
		if k.err != nil {
			return
		}
		s.nodeIdx.insert(hashBytes(nd.id[:]), r, s.nodeHash)
	}
}

// deleted checks the directory of deleted nodes out of memory (layout
// section 8, cut 3) against the node rows, whose index nodes has built:
// its entries are in strictly ascending byte order of id, none has the
// root's id or a node row's, each is of a file or of a kind not known yet,
// never a folder, which stays in memory, and each names a Store block,
// neither 0 nor an overlay tag, that ends within the key's StoreLen and is
// at most MaxBlock long, since a query reads the node's chain from it.
func (k *checker) deleted() {
	s := k.s
	var prev format.NodeID
	i := 0
	s.deleted.each(func(e *deletedNode) bool {
		kind, h := e.kind(), e.block()
		_, row := s.nodeRowOf(e.id)
		switch {
		case e.id == (format.NodeID{}):
			k.fail("deleted node %d has the root's id", i)
		case i > 0 && bytes.Compare(prev[:], e.id[:]) >= 0:
			k.fail("deleted nodes %d and %d out of order, or one node twice", i-1, i)
		case row:
			k.fail("deleted node %x is also a node row", e.id[:4])
		case kind != 0 && kind != format.NodeFile:
			k.fail("deleted node %d is of kind %d", i, kind)
		case h == 0 || unpackRef(h).Len == 0 || !k.blockRef(h, 0):
			k.fail("deleted node %d names no Store block that ends within the store's length %d and is at most MaxBlock long", i, k.key.StoreLen)
		}
		prev = e.id
		i++
		return k.err == nil
	})
}

// blockRef reports whether hist value h is 0, an overlay tag naming one of
// the first n overlay blocks, or a Store reference of at most MaxBlock
// bytes that ends within the key's StoreLen.
func (k *checker) blockRef(h uint64, n uint32) bool {
	switch {
	case h == 0:
		return true
	case isOvTag(h):
		return h>>refLenBits <= uint64(n)
	}
	ref := unpackRef(h)
	return ref.Len <= MaxBlock && ref.Off+int64(ref.Len) <= k.key.StoreLen
}

// overlay checks each overlay block: its node row, the block before it,
// and its bytes, which must decode as a block of its node whose rows name
// segment rows in range and whose ids the Bloom filter holds, as every
// merge adds them, since a filter that answers "absent" for one makes
// Present answer false for a version in memory; and that each node's chain
// holds its own blocks alone, so every block is on one chain exactly once
// and a walk ends.
func (k *checker) overlay() {
	s := k.s
	n := s.nodes.len()
	var rs rowSet
	for i := range s.ov.blocks.len() {
		b := s.ov.blocks.at(i)
		if b.node <= rowRecovered || b.node >= n || !k.blockRef(b.prev, i) {
			k.fail("overlay block %d names a row or a block out of range", i)
			return
		}
		if isOvTag(b.prev) && s.ov.blocks.at(ovIndex(b.prev)).node != b.node {
			k.fail("overlay block %d follows a block of another node", i)
			return
		}
		data := s.ov.bytesOf(i)
		rs.reset()
		if _, err := decodeBlock(data, s.nodes.at(b.node).id, Ref{Len: uint32(len(data))}, s.segs.len(), &rs); err != nil {
			k.fail("overlay block %d: %v", i, err)
			return
		}
		for j := range rs.len() {
			if !s.bloom.mayContain(&rs.row(j).id) {
				k.fail("overlay block %d holds a row whose id the Bloom filter does not hold", i)
				return
			}
		}
	}
	on := make([]bool, s.ov.blocks.len())
	for r := range n {
		for h := *s.hist.at(r); isOvTag(h); h = s.ov.blocks.at(ovIndex(h)).prev {
			i := ovIndex(h)
			if on[i] || s.ov.blocks.at(i).node != r {
				k.fail("overlay block %d is not on node row %d's chain alone", i, r)
				return
			}
			on[i] = true
		}
	}
	for i, ok := range on {
		if !ok {
			k.fail("overlay block %d is on no node's chain", i)
			return
		}
	}
}

// hfDefined is every head-row bit.
const hfDefined = hfSizeMask | 3<<hfKindShift | 3<<hfNodeKindShift | hfExec | hfDiscarded | hfWaiting | hfGroupStart

// heads checks each head row on its own.
func (k *checker) heads() {
	s := k.s
	n, m, c, segs := s.nodes.len(), s.heads.len(), uint64(s.chunks.len()), s.segs.len()
	if *s.heads.at(0) != (headRow{}) {
		k.fail("head row 0 is not empty")
		return
	}
	if *s.crefs.at(0) != 0 {
		k.fail("head row 0 has a content block")
		return
	}
	for h := uint32(1); h < m && k.err == nil; h++ {
		hr := s.heads.at(h)
		kind, nk := hr.kind(), hr.nodeKind()
		waiting, exec := hr.sizeFlags&hfWaiting != 0, hr.sizeFlags&hfExec != 0
		size := hr.sizeFlags & hfSizeMask
		cref := *s.crefs.at(h)
		switch {
		case hr.sizeFlags&^hfDefined != 0 || kind == 0 || nk == 3:
			k.fail("head row %d has undefined flags", h)
		case hr.sizeFlags&hfGroupStart != 0 && (kind == format.KindDelete || hr.sizeFlags&hfDiscarded != 0):
			k.fail("head row %d begins a group but is not kept", h)
		case hr.hasContent() != (cref != 0) || !k.blockRef(cref, s.ov.blocks.len()):
			k.fail("head row %d's content block is missing, is on a head with no content, is not in the overlay, ends past the store's length %d or is longer than MaxBlock", h, k.key.StoreLen)
		case hr.node <= rowRecovered || hr.node >= n || hr.next >= m || uint64(hr.chunks)+uint64(hr.nchunks) > c ||
			uint32(hr.home>>32) >= segs:
			k.fail("head row %d names a row out of range", h)
		case s.segs.at(uint32(hr.home>>32)).flags&sfRemoved != 0:
			// A removal derives again every node that held a row of the
			// segment, from its other rows (layout section 6), so no head
			// keeps a Home there (finding
			// cache/decode-accepts-heads-in-removed-segment).
			k.fail("head row %d's Home is a segment that left the set", h)
		case kind == format.KindDelete:
			if hr.parent != 0 || hr.name != 0 || hr.chunks != 0 || hr.nchunks != 0 ||
				hr.sizeFlags != uint64(kind)<<hfKindShift {
				k.fail("delete head row %d holds placement or content", h)
			}
		case hr.parent >= n || hr.parent == rowRecovered:
			k.fail("head row %d's parent is out of range", h)
		case waiting && (kind != format.KindMove || nk != 0 || size != 0 || exec || hr.nchunks != 0):
			k.fail("waiting head row %d holds content", h)
		case !waiting && nk != format.NodeFile && nk != format.NodeFolder:
			k.fail("head row %d has no node kind", h)
		case !waiting && nk == format.NodeFolder && (size != 0 || exec || hr.nchunks != 0):
			k.fail("folder head row %d holds file content", h)
		}
	}
}

// chunks checks each chunk row on its own: its fields' ranges, and the
// bounds checkChunkRef keeps, which no entry Merge accepts passes (finding
// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461): a row of a
// pack at an offset of 42 or more whose frame ends at maxFrameEnd at most,
// and an inline row of 1 MiB at most.
func (k *checker) chunks() {
	s := k.s
	objects := s.objects.len()
	if *s.chunks.at(0) != (chunkRow{}) {
		k.fail("chunk row 0 is not empty")
		return
	}
	for i := uint32(1); i < s.chunks.len() && k.err == nil; i++ {
		cr := s.chunks.at(i)
		ok := cr.plainLoc>>27 == 0 && cr.plain() != 0 && cr.plain() <= format.MaxChunkSize
		switch cr.loc() {
		case format.InPack:
			ok = ok && cr.object < objects && cr.offset >= format.ObjectHeaderSize &&
				uint64(cr.offset)+uint64(cr.plain())+sealOverhead <= maxFrameEnd
		case format.InlineHere:
			ok = ok && cr.object == 0 && cr.offset == 0 && cr.plain() <= format.MaxInlineSize
		case format.InlineElsewhere:
			ok = ok && cr.object < objects && cr.offset == 0 && cr.plain() <= format.MaxInlineSize
		default:
			ok = false
		}
		if !ok {
			k.fail("chunk row %d is malformed or out of range", i)
		}
	}
}

// segments checks the object, segment and value tables, rebuilds their
// indexes and maps, and checks the highest level.
func (k *checker) segments() {
	s, t := k.s, k.s.small
	for i := range s.objects.len() {
		id := *s.objects.at(i)
		if _, dup := s.objIdx.find(hashBytes(id[:]), func(r uint32) bool { return *s.objects.at(r) == id }); dup {
			k.fail("object id %x twice", id[:4])
			return
		}
		s.objIdx.insert(hashBytes(id[:]), i, s.objHash)
	}
	for i, v := range t.tags {
		if _, dup := t.tagAt[v]; dup {
			k.fail("a tag twice")
			return
		}
		t.tagAt[v] = uint32(i)
	}
	for i, v := range t.labels {
		if _, dup := t.labelAt[v]; dup {
			k.fail("a label twice")
			return
		}
		t.labelAt[v] = uint32(i)
	}
	for i, v := range t.keys {
		if _, dup := t.keyAt[v]; dup {
			k.fail("a key id twice")
			return
		}
		t.keyAt[v] = uint32(i)
	}
	var level uint16
	for i := range s.segs.len() {
		sr := s.segs.at(i)
		if sr.tag >= uint32(len(t.tags)) || sr.label >= uint32(len(t.labels)) || sr.key >= uint32(len(t.keys)) || sr.flags&^sfRemoved != 0 {
			k.fail("segment row %d is malformed or out of range", i)
			return
		}
		// A removed segment keeps its row, which stored rows name by
		// number, out of the index; merged again it has a row of its own.
		if sr.flags&sfRemoved != 0 {
			continue
		}
		if _, dup := s.segRowOf(sr.id); dup {
			k.fail("segment id %x twice", sr.id[:4])
			return
		}
		s.segIdx.insert(hashBytes(sr.id[:]), i, s.segHash)
		level = max(level, sr.level)
	}
	if s.maxRaise != level {
		k.fail("highest level %d, but the segments give %d", s.maxRaise, level)
	}
}

// lists checks each live node's head list, its winner and the chunk
// ranges, and rebuilds the head and chunk indexes.
func (k *checker) lists() {
	s := k.s
	visited := make([]bool, s.heads.len())
	covered := make([]bool, s.chunks.len())
	var ids []format.VersionID
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		nd := s.nodes.at(r)
		if nd.state() != StateLive {
			if nd.head != 0 || nd.winner != 0 || nd.nheads != 0 || nd.flags&(nfVoid|nfWaiting) != 0 {
				k.fail("node row %d is not live but has heads", r)
				return
			}
			continue
		}
		count, winner := 0, false
		ids = ids[:0]
		for h := nd.head; h != 0; h = s.heads.at(h).next {
			hr := s.heads.at(h)
			if visited[h] || hr.node != r {
				k.fail("head row %d is not in node row %d's list alone", h, r)
				return
			}
			visited[h] = true
			winner = winner || h == nd.winner
			ids = append(ids, hr.id)
			for x := hr.chunks; x < hr.chunks+hr.nchunks; x++ {
				if covered[x] || x == 0 {
					k.fail("chunk row %d in two ranges", x)
					return
				}
				covered[x] = true
				s.chunks.mut(x).head = h
			}
			count++
		}
		w := s.heads.at(nd.winner)
		switch {
		case count == 0 || !winner || nd.nheads != uint8(min(count, 255)):
			k.fail("node row %d's winner is not one of its %d heads", r, count)
		case !hasPlacement(w.kind()) || w.sizeFlags&hfDiscarded != 0:
			k.fail("node row %d's winner is not a kept head", r)
		case nd.kind() != w.nodeKind() || (nd.flags&nfWaiting != 0) != (w.sizeFlags&hfWaiting != 0):
			k.fail("node row %d's kind is not its winner's", r)
		}
		slices.SortFunc(ids, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		if len(slices.Compact(ids)) != count {
			k.fail("node row %d has a head id twice", r)
		}
		if k.err == nil {
			k.groups(r)
		}
		if k.err != nil {
			return
		}
	}
	for h := uint32(1); h < s.heads.len(); h++ {
		if !visited[h] {
			k.fail("head row %d is in no node's list", h)
			return
		}
		// One id is a head of one node only (condition LR-9: no repeated
		// id in an indexed table), since a version id hashes its record's
		// node id (F-129); heads of many nodes that share one id would
		// share one probe chain (finding hostile/chunk-index-equal-ids).
		hr := s.heads.at(h)
		if _, dup := s.headIdx.find(hashBytes(hr.id[:]), func(x uint32) bool { return s.heads.at(x).id == hr.id }); dup {
			k.fail("version id %x is a head of two nodes", hr.id[:4])
			return
		}
		s.headIdx.insert(hashBytes(hr.id[:]), h, s.headHash)
	}
	for x := uint32(1); x < s.chunks.len(); x++ {
		if !covered[x] {
			k.fail("chunk row %d is in no head's range", x)
			return
		}
		s.indexChunk(x)
	}
}

// groups checks the groups that node row r's list of heads holds
// (hfGroupStart), which the queries read (headsOf): the first kept head
// begins a group; each other head of a group agrees with its first in all
// that memory holds of the group key (F-204), the chunk ids' prefixes
// included, and a head whose content waits is a group of its own; and the
// node's winner is the latest of the groups' representatives, each its
// group's latest member. It checks too that a head whose content block is
// in the overlay names a block of its own node.
func (k *checker) groups(r uint32) {
	s := k.s
	later := func(a, b uint32) bool {
		x, y := s.heads.at(a), s.heads.at(b)
		return versionOrder(x.written, &x.id, y.written, &y.id) > 0
	}
	var first, rep, winner uint32
	end := func() {
		if rep != 0 && (winner == 0 || later(rep, winner)) {
			winner = rep
		}
	}
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		hr := s.heads.at(h)
		if cref := *s.crefs.at(h); isOvTag(cref) && s.ov.blocks.at(ovIndex(cref)).node != r {
			k.fail("head row %d's content block is an overlay block of another node", h)
			return
		}
		switch {
		case hr.kind() == format.KindDelete || hr.sizeFlags&hfDiscarded != 0:
		case hr.sizeFlags&hfGroupStart != 0:
			end()
			first, rep = h, h
		case first == 0:
			k.fail("node row %d's first kept head begins no group", r)
			return
		case !k.sameGroupKey(first, h):
			k.fail("node row %d holds heads in one group whose group keys differ", r)
			return
		case later(h, rep):
			rep = h
		}
	}
	end()
	if winner != s.nodes.at(r).winner {
		k.fail("node row %d's winner is not the latest representative of its groups", r)
	}
}

// sameGroupKey reports whether kept head rows a and b agree in all that
// memory holds of their group key (F-204): neither's content waits, and
// their node kinds, parents and names, and for files their sizes,
// executable bits and chunk lists' prefixes and plain lengths are equal.
func (k *checker) sameGroupKey(a, b uint32) bool {
	s := k.s
	x, y := s.heads.at(a), s.heads.at(b)
	switch {
	case x.sizeFlags&hfWaiting != 0 || y.sizeFlags&hfWaiting != 0:
		return false
	case x.nodeKind() != y.nodeKind() || x.parent != y.parent || s.names.get(x.name) != s.names.get(y.name):
		return false
	case x.nodeKind() == format.NodeFolder:
		return true
	case x.sizeFlags&(hfSizeMask|hfExec) != y.sizeFlags&(hfSizeMask|hfExec) || x.nchunks != y.nchunks:
		return false
	}
	for i := range x.nchunks {
		cx, cy := s.chunks.at(x.chunks+i), s.chunks.at(y.chunks+i)
		if cx.prefix != cy.prefix || cx.plain() != cy.plain() {
			return false
		}
	}
	return true
}

// small checks that the small tables name only rows they may, and that
// only a live node that is not marked nfUnlisted keeps pending names and
// waiting discards, within the bounds of storeNames.
func (k *checker) small() {
	s, t := k.s, k.s.small
	n, m, segs := s.nodes.len(), s.heads.len(), s.segs.len()
	// listed reports whether node row r may keep the lists it has.
	listed := func(r uint32) bool {
		nd := s.nodes.at(r)
		return nd.state() == StateLive && nd.flags&nfUnlisted == 0 && len(t.pending[r])+len(t.waiting[r]) <= maxNodeNames
	}
	for r := range t.pending {
		if r <= rowRecovered || r >= n || !listed(r) {
			k.fail("a pending name of node row %d", r)
			return
		}
	}
	for r := range t.waiting {
		if r <= rowRecovered || r >= n || !listed(r) {
			k.fail("a waiting discard of node row %d", r)
			return
		}
	}
	if t.names > maxNames {
		k.fail("%d pending names and waiting discards, more than %d", t.names, maxNames)
		return
	}
	for r := uint32(rowRecovered + 1); r < n; r++ {
		if nd := s.nodes.at(r); nd.flags&nfUnlisted != 0 && nd.state() != StateLive {
			k.fail("node row %d, not live, is marked as keeping no pending names", r)
			return
		}
	}
	for r, kp := range t.kept {
		if r <= rowRecovered || r >= n || s.nodes.at(r).flags&nfKeptPlacement == 0 || kp.parent >= n || kp.parent == rowRecovered {
			k.fail("a kept placement of node row %d", r)
			return
		}
	}
	for r := uint32(rowRecovered + 1); r < n; r++ {
		nd := s.nodes.at(r)
		st := nd.state()
		if _, ok := t.kept[r]; nd.flags&nfKeptPlacement != 0 &&
			(!ok || st != StateDeleted && st != StateKept || nd.kind() != format.NodeFolder) {
			k.fail("node row %d is marked with a kept placement it cannot have", r)
			return
		}
	}
	for h, src := range t.moveSrc {
		if h == 0 || h >= m || s.heads.at(h).kind() != format.KindMove || s.heads.at(h).sizeFlags&hfWaiting != 0 || src.seg >= segs {
			k.fail("a move source of head row %d", h)
			return
		}
		// The put a move takes its content from is a row of the move's
		// node, which a removal of its segment derives again (finding
		// cache/decode-accepts-heads-in-removed-segment).
		if s.segs.at(src.seg).flags&sfRemoved != 0 {
			k.fail("move head row %d takes its content from a segment that left the set", h)
			return
		}
	}
	for h := uint32(1); h < m; h++ {
		if hr := s.heads.at(h); hr.kind() == format.KindMove && hr.sizeFlags&hfWaiting == 0 {
			if _, ok := t.moveSrc[h]; !ok {
				k.fail("move head row %d has no content source", h)
				return
			}
		}
	}
}

// placement checks each node row's state, placement flags and rendered
// parent against what steps 7 and 8 give from the rows they read, as the
// Builder's place does (placeSteps): the node states and kinds, the
// winners' and the conflict copies' parents, the kept placements and the
// release set. A merge places again only the nodes it reaches and reads
// what the snapshot stored for every other node, so a cache whose stored
// placement is not that one would make it panic, as a cycle of placements
// that the rendered parents hide does (finding
// hostile/cache-rparent-unchecked), or answer otherwise than the fresh
// merge, as a deleted folder marked kept with nothing to keep does. A node
// that does not show has no suffix; folders checks the others' suffixes.
// The earlier stages have checked every row and table that steps 7 and 8
// read, so they run on what decoded, and each ends: a walk up stops at a
// row it visited, and the cycles are cut before the statuses are found.
func (k *checker) placement() {
	s := k.s
	p := s.placeSteps()
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		nd := s.nodes.at(r)
		flags, rparent := p.placed(r)
		if nd.flags != flags || nd.rparent != rparent || nd.suffix != 0 && p.status[r] != statusShown {
			k.fail("node row %d's state, placement or rendered parent is not what steps 7 and 8 give", r)
			return
		}
	}
}

// folders checks the folder index against the nodes that show, whose
// placement checker.placement found to be what steps 7 and 8 give: one
// entry per shown node, in its rendered parent, with the hash of its
// stored name's collision key (finding hostile/cache-folder-hash-unchecked:
// an entry with another hash is one no lookup finds and no merge can
// remove), in order; and each shown node's suffix, which step 9 gives from
// the names shown in its folder (nameFolder). It takes one folder at a
// time and hands step 9 the keys the check of the hashes computed, so that
// it computes each shown node's key once and keeps one folder's keys at a
// time (finding cache/decode-step9-cost-same-name-group).
func (k *checker) folders() {
	if plantCacheBug {
		return // the planted bug: no check of the folder index
	}
	s := k.s
	n := s.nodes.len()
	shown := 0
	for r := uint32(rowRecovered + 1); r < n; r++ {
		if s.shown(r) {
			shown++
		}
	}
	if int(s.folders.len()) != shown {
		k.fail("%d folder entries for %d shown nodes", s.folders.len(), shown)
		return
	}
	seen := make([]bool, n)
	var es []folderEntry
	var keys []string
	named := make(map[uint32]uint8)
	for lo := uint32(0); lo < s.folders.len(); {
		f := s.folders.at(lo).folder
		keys = keys[:0]
		hi := lo
		for ; hi < s.folders.len() && s.folders.at(hi).folder == f; hi++ {
			e := s.folders.at(hi)
			if e.node <= rowRecovered || e.node >= n || seen[e.node] || !s.shown(e.node) || s.nodes.at(e.node).rparent != e.folder {
				k.fail("folder entry %d disagrees with its node", hi)
				return
			}
			key := collisionKey(s.storedName(e.node))
			if e.hash != keyHash(key) {
				k.fail("folder entry %d's hash is not its node's name's", hi)
				return
			}
			seen[e.node] = true
			if hi > 0 && s.folderEntryCompare(*s.folders.at(hi - 1), *e) >= 0 {
				k.fail("folder entries %d and %d out of order", hi-1, hi)
				return
			}
			keys = append(keys, key)
		}
		es = s.folders.appendRange(es[:0], lo, hi)
		clear(named)
		nameFolder(s, es, keys, func(r uint32, x uint8) { named[r] = x })
		for _, e := range es {
			if s.nodes.at(e.node).suffix != named[e.node] {
				k.fail("node row %d's suffix is not the one step 9 gives in its folder", e.node)
				return
			}
		}
		lo = hi
	}
}
