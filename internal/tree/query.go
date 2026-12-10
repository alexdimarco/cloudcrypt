// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// No query's output depends on row numbers, which differ between a fresh
// and an incremental merge of one record set: every list is ordered by
// version id, node id, (written, id) or name (layout 3.5).

// liveHeads is a live node's heads as its head rows hold them, with step
// 6's slots.
type liveHeads struct {
	rows    []uint32 // head rows, ascending by version id
	members []groupMember
	slots   []Slot
	reps    []int // index of each kept head's representative, else -1
	winner  int   // index of the winner's representative, or -1
}

// headsOf reads the head rows of node row r and runs step 6 over them.
func (s *Snapshot) headsOf(r uint32) liveHeads {
	var lh liveHeads
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		lh.rows = append(lh.rows, h)
	}
	slices.SortFunc(lh.rows, func(a, b uint32) int {
		return bytes.Compare(s.heads.at(a).id[:], s.heads.at(b).id[:])
	})
	lh.members = make([]groupMember, len(lh.rows))
	for i, h := range lh.rows {
		hr := s.heads.at(h)
		m := &lh.members[i]
		m.id, m.written, m.kind = hr.id, hr.written, hr.kind()
		m.discarded = hr.sizeFlags&hfDiscarded != 0
		m.waiting = hr.sizeFlags&hfWaiting != 0
		m.nodeKind = hr.nodeKind()
		if hasPlacement(m.kind) {
			m.parent = s.nodes.at(hr.parent).id
			m.name = s.names.get(hr.name)
		}
		m.size = hr.sizeFlags & hfSizeMask
		m.exec = hr.sizeFlags&hfExec != 0
		for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
			cr := s.chunks.at(c)
			m.chunks = append(m.chunks, chunkKey{id: cr.id, plain: cr.plain()})
		}
	}
	lh.slots = make([]Slot, len(lh.rows))
	lh.reps = make([]int, len(lh.rows))
	lh.winner = groupHeads(lh.members, lh.slots, lh.reps)
	return lh
}

// groups returns lh's kept groups: the winner's, and the others in
// ascending byte order of representative.
func (lh *liveHeads) groups() (winner GroupView, others []GroupView) {
	byRep := make(map[int]*GroupView)
	var reps []int
	for i, rep := range lh.reps {
		if rep < 0 {
			continue
		}
		g := byRep[rep]
		if g == nil {
			g = &GroupView{Representative: lh.members[rep].id}
			byRep[rep] = g
			reps = append(reps, rep)
		}
		g.Members = append(g.Members, lh.members[i].id)
	}
	slices.Sort(reps) // members are ascending by id, so reps are too
	for _, rep := range reps {
		if rep == lh.winner {
			winner = *byRep[rep]
		} else {
			others = append(others, *byRep[rep])
		}
	}
	return winner, others
}

// Node returns what the snapshot shows of node id, and false for a node
// that has no version.
func (s *Snapshot) Node(id format.NodeID) (NodeView, bool) {
	r, ok := s.nodeRowOf(id)
	if !ok {
		return NodeView{}, false
	}
	n := s.nodes.at(r)
	if n.state() == StateUnknown {
		return NodeView{}, false
	}
	v := NodeView{
		ID: id, Kind: n.kind(), State: n.state(),
		DiscardsVoid: n.flags&nfVoid != 0, ContentWaiting: n.flags&nfWaiting != 0,
	}
	switch {
	case n.state() == StateLive:
		lh := s.headsOf(r)
		if lh.winner >= 0 {
			w := &lh.members[lh.winner]
			v.Parent, v.Name = w.parent, w.name
		}
		var others []GroupView
		v.Winner, others = lh.groups()
		if v.Kind == format.NodeFolder {
			v.Losing = others
		} else {
			v.Conflicts = others
		}
	case n.flags&nfKeptPlacement != 0:
		kp := s.small.kept[r]
		v.Parent, v.Name = s.nodes.at(kp.parent).id, s.names.get(kp.name)
	}
	if v.Shown = s.shown(r); v.Shown {
		v.InRecovered = n.rparent == rowRecovered
		if !v.InRecovered {
			v.RenderedParent = s.nodes.at(n.rparent).id
		}
		v.RenderedName = s.renderedName(r)
		v.Why = Why(n.flags & nfWhy >> nfWhyShift)
	}
	v.OrphanRoot = n.flags&nfOrphan != 0
	if n.flags&nfWaits != 0 {
		v.Waiting, v.Missing = true, s.missingOf(r)
	}
	return v, true
}

// shown reports whether node row r shows: it is live or kept for its
// children and does not wait for data (3.3 steps 7 and 8).
func (s *Snapshot) shown(r uint32) bool {
	n := s.nodes.at(r)
	st := n.state()
	return r > rowRecovered && (st == StateLive || st == StateKept) && n.flags&nfWaits == 0
}

// renderedName returns the name node row r shows under: its stored name
// with its collision suffix, if any (F-209).
func (s *Snapshot) renderedName(r uint32) string {
	name := s.storedName(r)
	if k := s.nodes.at(r).suffix; k != 0 {
		id := s.nodes.at(r).id
		name = withSuffix(name, hex.EncodeToString(id[:])[:k])
	}
	return name
}

// missingOf returns, for node row r that waits for data, the parent id that
// holds back the orphan root it waits under, or that root's own id when it
// is a folder kept for its children with no version to place it from
// (F-211).
func (s *Snapshot) missingOf(r uint32) format.NodeID {
	for range s.nodes.len() {
		n := s.nodes.at(r)
		if n.flags&nfOrphan != 0 {
			if pv, ok := s.placementOf(r); ok {
				return s.nodes.at(pv.parent).id
			}
			return n.id
		}
		r = n.rparent
	}
	return format.NodeID{}
}

// Heads returns every head of node n with its slot, in ascending byte order
// of version id, delete heads included (F-201). It reads the Store only for
// a deleted node, whose heads are not in memory (layout L-7); an error
// wraps ErrStore.
func (s *Snapshot) Heads(n format.NodeID) ([]Head, error) {
	r, ok := s.nodeRowOf(n)
	if !ok {
		return nil, nil
	}
	switch s.nodes.at(r).state() {
	case StateLive:
		lh := s.headsOf(r)
		out := make([]Head, len(lh.rows))
		for i, h := range lh.rows {
			out[i].VersionView = s.headView(h, lh.slots[i])
			if rep := lh.reps[i]; rep >= 0 {
				out[i].Representative = lh.members[rep].id
			}
		}
		return out, nil
	case StateDeleted, StateKept:
		d, rs, err := s.deriveRow(r)
		if err != nil {
			return nil, err
		}
		out := make([]Head, len(d.heads))
		for i, x := range d.heads {
			out[i].VersionView = s.versionView(n, d, rs, x)
			out[i].Bases = nil
		}
		return out, nil
	}
	return nil, nil
}

// HeadSetDigest returns the SHA-256 of node n's heads in ascending byte
// order, each followed by one byte that is 1 when an applied discard names
// it, delete heads included (M2 design 3.4), for the stale check of a
// commit (F-229). It reads the Store as Heads does.
func (s *Snapshot) HeadSetDigest(n format.NodeID) ([32]byte, error) {
	heads, err := s.Heads(n)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	for _, hd := range heads {
		h.Write(hd.ID[:])
		if hd.Slot == SlotDiscarded {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

// Group returns the members of v's group, in ascending byte order, when v
// is a kept head (F-204), so a commit replaces all of them (M2-D12); else
// nil. Should v be a head of two nodes, which only records no writer can
// make give, the node with the smaller id answers.
func (s *Snapshot) Group(v format.VersionID) []format.VersionID {
	var node uint32
	found := false
	s.headIdx.each(hashBytes(v[:]), func(h uint32) bool {
		if hr := s.heads.at(h); hr.id == v {
			if !found || bytes.Compare(s.nodes.at(hr.node).id[:], s.nodes.at(node).id[:]) < 0 {
				node, found = hr.node, true
			}
		}
		return true
	})
	if !found {
		return nil
	}
	lh := s.headsOf(node)
	for i, m := range lh.members {
		if m.id != v || lh.reps[i] < 0 {
			continue
		}
		var out []format.VersionID
		for j, rep := range lh.reps {
			if rep == lh.reps[i] {
				out = append(out, lh.members[j].id)
			}
		}
		return out
	}
	return nil
}

// isHead reports whether v is a head of node row r held in memory.
func (s *Snapshot) isHead(r uint32, v format.VersionID) bool {
	_, ok := s.headIdx.find(hashBytes(v[:]), func(h uint32) bool {
		hr := s.heads.at(h)
		return hr.id == v && hr.node == r
	})
	return ok
}

// Present reports whether v is a version of node n (F-199). It reads the
// Store when v is not a head in memory and the Bloom filter does not rule
// it out; an error wraps ErrStore.
func (s *Snapshot) Present(n format.NodeID, v format.VersionID) (bool, error) {
	r, ok := s.nodeRowOf(n)
	if !ok {
		return false, nil
	}
	if s.isHead(r, v) {
		return true, nil
	}
	if !s.bloom.mayContain(&v) {
		return false, nil
	}
	d, rs, err := s.deriveRow(r)
	if err != nil {
		return false, err
	}
	x, ok := d.find(rs, v)
	return ok && d.recs[x].version, nil
}

// Version returns what the snapshot shows of version v of node n, and false
// when v is not a version of n. It reads n's history from the Store; an
// error wraps ErrStore.
func (s *Snapshot) Version(n format.NodeID, v format.VersionID) (VersionView, bool, error) {
	r, ok := s.nodeRowOf(n)
	if !ok || !s.bloom.mayContain(&v) && !s.isHead(r, v) {
		return VersionView{}, false, nil
	}
	d, rs, err := s.deriveRow(r)
	if err != nil {
		return VersionView{}, false, err
	}
	x, ok := d.find(rs, v)
	if !ok || !d.recs[x].version {
		return VersionView{}, false, nil
	}
	return s.versionView(n, d, rs, x), true, nil
}

// MaxRaiseLevel returns the highest level of the merged raise-min-writer
// records, 0 when there is none (F-189, F-199).
func (s *Snapshot) MaxRaiseLevel() uint16 { return s.maxRaise }

// Chunk returns where a chunk that some head of a node that is not deleted
// names lives (M2 design 3.4), for dedup. When several heads name it, it
// returns the least location, comparing location, object, offset, plain
// length and key id, so the answer never depends on row numbers.
func (s *Snapshot) Chunk(id format.ChunkID) (Location, bool) {
	var best Location
	found := false
	s.chunkIdx.each(hashBytes(id[:]), func(c uint32) bool {
		if cr := s.chunks.at(c); cr.id == id {
			l := s.location(cr)
			if !found || locationCompare(&l, &best) < 0 {
				best, found = l, true
			}
		}
		return true
	})
	return best, found
}

// location returns the Location of a chunk row.
func (s *Snapshot) location(cr *chunkRow) Location {
	home := s.segs.at(cr.home)
	l := Location{Location: cr.loc(), PlainLen: cr.plain(), KeyID: s.small.keys[home.key]}
	switch l.Location {
	case format.InPack:
		l.Object = *s.objects.at(cr.object)
		l.Offset, l.SealedLen = uint64(cr.offset), cr.plain()+sealOverhead
	case format.InlineHere:
		l.Object = home.id
	case format.InlineElsewhere:
		l.Object = *s.objects.at(cr.object)
	}
	return l
}

func locationCompare(a, b *Location) int {
	if c := cmp.Compare(a.Location, b.Location); c != 0 {
		return c
	}
	if c := bytes.Compare(a.Object[:], b.Object[:]); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Offset, b.Offset); c != 0 {
		return c
	}
	if c := cmp.Compare(a.PlainLen, b.PlainLen); c != 0 {
		return c
	}
	return bytes.Compare(a.KeyID[:], b.KeyID[:])
}

// headView returns the VersionView of head row h with its slot. Bases is
// nil: counted bases live in the history, not in a head row.
func (s *Snapshot) headView(h uint32, slot Slot) VersionView {
	hr := s.heads.at(h)
	v := VersionView{
		ID: hr.id, Node: s.nodes.at(hr.node).id, Kind: hr.kind(), Written: hr.written,
		Home: s.homeOf(uint32(hr.home>>32), uint32(hr.home)), Slot: slot, PlacementSince: hr.psince,
	}
	if hasPlacement(v.Kind) {
		v.Parent, v.Name = s.nodes.at(hr.parent).id, s.names.get(hr.name)
	}
	switch {
	case v.Kind == format.KindDelete:
	case hr.sizeFlags&hfWaiting != 0:
		v.ContentWaiting = true
	default:
		v.NodeKind = hr.nodeKind()
		v.Size = hr.sizeFlags & hfSizeMask
		v.Modified = hr.modified
		v.Executable = hr.sizeFlags&hfExec != 0
		v.ContentHome = v.Home
		if src, ok := s.small.moveSrc[h]; ok {
			v.ContentHome = s.homeOf(src.seg, src.index)
		}
		for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
			cr := s.chunks.at(c)
			l := s.location(cr)
			ref := format.ChunkRef{Location: l.Location, ChunkID: cr.id, PlainLen: l.PlainLen, Offset: l.Offset, SealedLen: l.SealedLen}
			if l.Location != format.InlineHere {
				ref.Object = l.Object
			}
			v.Chunks = append(v.Chunks, ref)
		}
	}
	return v
}

// deriveRow reads node row r's history and derives it (steps 1 to 6). An
// error wraps ErrStore.
func (s *Snapshot) deriveRow(r uint32) (*derived, *rowSet, error) {
	rs := new(rowSet)
	if err := s.readChain(r, rs); err != nil {
		return nil, nil, err
	}
	id := s.nodes.at(r).id
	return deriveNode(rs, s.small.refusedOf(id), s.segID), rs, nil
}

// find returns the rec of d whose id is v.
func (d *derived) find(rs *rowSet, v format.VersionID) (int32, bool) {
	i, ok := slices.BinarySearchFunc(d.recs, v, func(r drec, v format.VersionID) int {
		return bytes.Compare(rs.rows[r.row].id[:], v[:])
	})
	return int32(i), ok
}

// versionView returns the VersionView of rec x of d, a version of node.
func (s *Snapshot) versionView(node format.NodeID, d *derived, rs *rowSet, x int32) VersionView {
	rec := &d.recs[x]
	w := &rs.rows[rec.row]
	v := VersionView{
		ID: w.id, Node: node, Kind: w.kind, Written: w.written,
		Home: s.homeOf(w.seg, w.index), Slot: rec.slot, PlacementSince: rec.psince,
	}
	for _, c := range d.cbase[rec.cbase : rec.cbase+rec.ncbase] {
		v.Bases = append(v.Bases, rs.rows[d.recs[c].row].id)
	}
	if hasPlacement(w.kind) {
		v.Parent, v.Name = rs.parents[w.parent], rs.names[w.name]
	}
	switch {
	case w.kind == format.KindDelete:
	case rec.content < 0:
		v.ContentWaiting = true
	default:
		src := &rs.rows[d.recs[rec.content].row]
		v.NodeKind, v.Size, v.Modified, v.Executable = src.nodeKind, src.size, src.modified, src.exec
		v.ContentHome = s.homeOf(src.seg, src.index)
		v.Chunks = rs.chunkRefs(src)
	}
	return v
}
