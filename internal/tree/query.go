// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"context"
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

// headsOf reads the head rows of node row r and runs step 6's rules over
// them, with the groups the merge derived and the list of heads holds
// (hfGroupStart): a kept head that begins a group, and each kept head after
// it in the list up to the next, are one group. It compares no chunk list,
// since memory keeps only each chunk id's prefix (layout section 8, cut 1).
func (s *Snapshot) headsOf(r uint32) liveHeads {
	type listed struct {
		h     uint32
		group int32
	}
	list := make([]listed, 0, s.nodes.at(r).nheads)
	group := int32(-1)
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		hr := s.heads.at(h)
		g := int32(-1)
		if hr.kind() != format.KindDelete && hr.sizeFlags&hfDiscarded == 0 {
			if hr.sizeFlags&hfGroupStart != 0 || group < 0 {
				group++
			}
			g = group
		}
		list = append(list, listed{h: h, group: g})
	}
	slices.SortFunc(list, func(a, b listed) int {
		return bytes.Compare(s.heads.at(a.h).id[:], s.heads.at(b.h).id[:])
	})
	lh := liveHeads{rows: make([]uint32, len(list)), members: make([]groupMember, len(list))}
	cls := make([]int32, len(list))
	for i, e := range list {
		lh.rows[i], cls[i] = e.h, e.group
		hr := s.heads.at(e.h)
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
	}
	lh.slots = make([]Slot, len(lh.rows))
	lh.reps = make([]int, len(lh.rows))
	lh.winner = groupClasses(lh.members, cls, lh.slots, lh.reps)
	return lh
}

// groups returns lh's kept groups: the winner's, and the others in
// ascending byte order of representative.
func (lh *liveHeads) groups() (winner GroupView, others []GroupView) {
	// Members are ascending by id, so representatives, by index, are too.
	// Every group's members go in one array, each group's part of it with
	// no room past its end.
	count := make([]int32, 2*len(lh.members))
	end := count[len(lh.members):]
	count = count[:len(lh.members)]
	n, groups := 0, 0
	for _, rep := range lh.reps {
		if rep >= 0 {
			if count[rep] == 0 {
				groups++
			}
			count[rep]++
			n++
		}
	}
	off := int32(0)
	for i, c := range count {
		end[i] = off
		off += c
	}
	ids := make([]format.VersionID, n)
	for i, rep := range lh.reps {
		if rep >= 0 {
			ids[end[rep]] = lh.members[i].id
			end[rep]++
		}
	}
	if groups > 1 {
		others = make([]GroupView, 0, groups-1)
	}
	for i, c := range count {
		if c == 0 {
			continue
		}
		g := GroupView{Representative: lh.members[i].id, Members: ids[end[i]-c : end[i] : end[i]]}
		if i == lh.winner {
			winner = g
		} else {
			others = append(others, g)
		}
	}
	return winner, others
}

// Node returns what the snapshot shows of node id, and false for a node
// that is unknown (F-206): one with no version, or with versions but no
// head. It reads only memory: a deleted node out of memory is shown from
// its entry in the directory (layout section 8, cut 3).
func (s *Snapshot) Node(id format.NodeID) (NodeView, bool) {
	r, ok := s.nodeRowOf(id)
	if !ok {
		if e, ok := s.deleted.find(id); ok {
			return e.view(), true
		}
		return NodeView{}, false
	}
	if s.nodes.at(r).state() == StateUnknown {
		return NodeView{}, false
	}
	return s.nodeView(r, nil, nil), true
}

// nodeView returns what Node shows of node row r, which is live, deleted
// or kept, not unknown (F-206); lh, when not nil, is the node's heads as
// headsOf gives them, and roots, when not nil, a pass's memo of missing
// parent ids (missingOf).
func (s *Snapshot) nodeView(r uint32, lh *liveHeads, roots *rootMemo) NodeView {
	n := s.nodes.at(r)
	v := NodeView{
		ID: n.id, Kind: n.kind(), State: n.state(),
		DiscardsVoid: n.flags&nfVoid != 0, ContentWaiting: n.flags&nfWaiting != 0,
	}
	switch {
	case n.state() == StateLive:
		if lh == nil {
			h := s.headsOf(r)
			lh = &h
		}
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
		v.Waiting, v.Missing = true, s.missingOf(r, roots)
	}
	return v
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
// (F-211). It walks up the rendered parents to that root. With a memo, it
// stops at a row the memo holds and leaves in it every row it walked but
// the root, so that a pass over many rows that wait under one deep chain
// walks each row once (findings equivalence/deep-chain-quadratic and
// hostile/deep-chain-walks); roots may be nil. A walk that reaches the root
// ends there at once, so an entry for the root would save no walk, and a
// pass over many roots, as Changes makes over the 200,000 roots of the
// orphans case's release merge, kept one for each, 5.35 MiB (the orphans
// profile's finding D3; the main Claude session's decision J79 of
// 2026-12-26).
func (s *Snapshot) missingOf(r uint32, roots *rootMemo) format.NodeID {
	var id format.NodeID
	if roots != nil {
		roots.path = roots.path[:0]
	}
	for range s.nodes.len() {
		if roots != nil {
			if known, ok := roots.ids[r]; ok {
				id = known
				break
			}
		}
		visit(r)
		n := s.nodes.at(r)
		if n.flags&nfOrphan != 0 {
			id = n.id
			if pv, ok := s.placementOf(r); ok {
				id = s.nodes.at(pv.parent).id
			}
			break
		}
		if roots != nil {
			roots.path = append(roots.path, r)
		}
		r = n.rparent
	}
	if roots != nil && len(roots.path) > 0 {
		if roots.ids == nil {
			roots.ids = make(map[uint32]format.NodeID)
		}
		for _, y := range roots.path {
			roots.ids[y] = id
		}
	}
	return id
}

// rootMemo is a pass's memo of missingOf over one snapshot: the missing
// parent id of each row a walk went through, but the orphan roots the
// walks ended at. Changes, Canonical, Conflicts, Orphans and the
// placement's recShown each keep one for a pass; its zero value is empty,
// and it allocates only once a walk stores a row.
type rootMemo struct {
	ids  map[uint32]format.NodeID
	path []uint32
}

// Heads returns every head of node n with its slot, in ascending byte order
// of version id, delete heads included (F-201). For a live node it reads,
// for each head with content, the one block that holds the row of the put
// whose content the head takes, for its chunk list (layout section 8, cut
// 1) and its modified time (cut 5), each block once: so a folder's head or
// an empty file's reads a block too, and a delete head or a head whose
// content waits reads none. For a deleted node, whose heads are not in
// memory (layout L-7), it reads the node's whole history, from its node row
// or, for a deleted node out of memory, from its entry in the directory
// (layout section 8, cut 3). An error wraps ErrStore.
func (s *Snapshot) Heads(n format.NodeID) ([]Head, error) {
	return s.HeadsContext(context.Background(), n)
}

// HeadsContext is Heads, but its wait for the snapshot's bound
// (DeriveBound), which only a node that is not live makes, ends when ctx
// ends, with ctx's error, wrapped, never ErrStore (the main Claude
// session's decision H1).
func (s *Snapshot) HeadsContext(ctx context.Context, n format.NodeID) ([]Head, error) {
	c, ok := s.chainOf(n)
	if !ok {
		return nil, nil
	}
	switch s.stateOf(&c) {
	case StateLive:
		lh := s.headsOf(c.r)
		out := make([]Head, len(lh.rows))
		reads := blockReads{s: s}
		for i, h := range lh.rows {
			v, err := s.headView(h, lh.slots[i], &reads)
			if err != nil {
				return nil, err
			}
			out[i].VersionView = v
			if rep := lh.reps[i]; rep >= 0 {
				out[i].Representative = lh.members[rep].id
			}
		}
		return out, nil
	case StateDeleted, StateKept:
		var out []Head
		err := s.derive(ctx, &c, false, func(d *derived) error {
			out = make([]Head, len(d.heads))
			for i, x := range d.heads {
				var err error
				if out[i].VersionView, err = s.versionView(n, d, x, true); err != nil {
					return err
				}
				out[i].Bases = nil
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, nil
}

// HeadSetDigest returns the SHA-256 of node n's heads in ascending byte
// order, each followed by one byte that is 1 when an applied discard names
// it, delete heads included (M2 design 3.4), for the stale check of a
// commit (F-229). For a live node it reads only memory; for a deleted node
// it reads the Store as Heads does.
func (s *Snapshot) HeadSetDigest(n format.NodeID) ([32]byte, error) {
	return s.HeadSetDigestContext(context.Background(), n)
}

// HeadSetDigestContext is HeadSetDigest, but its wait for the snapshot's
// bound (DeriveBound), which only a node that is not live makes, ends when
// ctx ends, with ctx's error, wrapped, never ErrStore (the main Claude
// session's decision H1).
func (s *Snapshot) HeadSetDigestContext(ctx context.Context, n format.NodeID) ([32]byte, error) {
	var heads []Head
	if r, ok := s.nodeRowOf(n); ok && s.nodes.at(r).state() == StateLive {
		lh := s.headsOf(r)
		heads = make([]Head, len(lh.rows))
		for i, h := range lh.rows {
			heads[i].ID, heads[i].Slot = s.heads.at(h).id, lh.slots[i]
		}
	} else {
		var err error
		if heads, err = s.HeadsContext(ctx, n); err != nil {
			return [32]byte{}, err
		}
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
	return s.PresentContext(context.Background(), n, v)
}

// PresentContext is Present, but its wait for the snapshot's bound
// (DeriveBound) ends when ctx ends, with ctx's error, wrapped, never
// ErrStore (the main Claude session's decision H1).
func (s *Snapshot) PresentContext(ctx context.Context, n format.NodeID, v format.VersionID) (bool, error) {
	c, ok := s.chainOf(n)
	if !ok {
		return false, nil
	}
	if c.mem && s.isHead(c.r, v) {
		return true, nil
	}
	if !s.bloom.mayContain(&v) {
		return false, nil
	}
	var present bool
	err := s.derive(ctx, &c, false, func(d *derived) error {
		x, ok := d.find(&v)
		present = ok && d.version(x)
		return nil
	})
	return present, err
}

// Version returns what the snapshot shows of version v of node n, and false
// when v is not a version of n. It reads n's history from the Store; an
// error wraps ErrStore.
func (s *Snapshot) Version(n format.NodeID, v format.VersionID) (VersionView, bool, error) {
	return s.VersionContext(context.Background(), n, v)
}

// VersionContext is Version, but its wait for the snapshot's bound
// (DeriveBound) ends when ctx ends, with ctx's error, wrapped, never
// ErrStore (the main Claude session's decision H1).
func (s *Snapshot) VersionContext(ctx context.Context, n format.NodeID, v format.VersionID) (VersionView, bool, error) {
	c, ok := s.chainOf(n)
	if !ok || !s.bloom.mayContain(&v) && !(c.mem && s.isHead(c.r, v)) {
		return VersionView{}, false, nil
	}
	var view VersionView
	found := false
	err := s.derive(ctx, &c, false, func(d *derived) error {
		x, ok := d.find(&v)
		if !ok || !d.version(x) {
			return nil
		}
		var err error
		view, err = s.versionView(n, d, x, true)
		found = err == nil
		return err
	})
	if err != nil {
		return VersionView{}, false, err
	}
	return view, found, nil
}

// MaxRaiseLevel returns the highest level of the merged raise-min-writer
// records, 0 when there is none (F-189, F-199).
func (s *Snapshot) MaxRaiseLevel() uint16 { return s.maxRaise }

// Chunk returns where a chunk that some head of a node that is not deleted
// names lives (M2 design 3.4), for dedup. When several heads name it, it
// returns the least location, comparing location, object, offset, plain
// length and key id, so the answer never depends on row numbers. Memory
// keeps each chunk id's first 8 bytes (layout section 8, cut 1): Chunk
// takes the entries whose prefix matches, least location first, and
// confirms each against the whole id in the one block that holds its
// head's chunk list, so a hit reads one block, and an id that only shares
// another's prefix is never taken for it; an id no entry's prefix matches
// reads nothing. It finds the entries of a prefix on its chain and at
// their places in the chunk index (indexChunk), and sorts them only when
// the least is another id's. An error wraps ErrStore.
func (s *Snapshot) Chunk(id format.ChunkID) (Location, bool, error) {
	type candidate struct {
		loc Location
		c   uint32
	}
	p := [chunkPrefix]byte(id[:chunkPrefix])
	ph := hashBytes(p[:])
	var cands []candidate
	add := func(c uint32) {
		cands = append(cands, candidate{loc: s.location(s.chunks.at(c)), c: c})
		if k := len(cands) - 1; locationCompare(&cands[k].loc, &cands[0].loc) < 0 {
			cands[0], cands[k] = cands[k], cands[0]
		}
	}
	s.chainRows(&p, ph, add)
	var first, m uint32
	if len(cands) > 0 {
		// A prefix has places only beside a row on its chain (hasChain).
		first, m = s.placed(&p, ph)
	}
	for k := uint32(1); k <= m; k++ {
		c := first
		if k > 1 {
			var ok bool
			if c, ok = s.chunkAt(&p, ph, k); !ok {
				panic("tree: the chunk index lacks a place its count names")
			}
		}
		add(c)
	}
	reads := blockReads{s: s}
	for i, cd := range cands {
		if i == 1 {
			// The least was another id's: the rest in order.
			slices.SortFunc(cands[1:], func(a, b candidate) int { return locationCompare(&a.loc, &b.loc) })
			cd = cands[1]
		}
		h := s.chunks.at(cd.c).head
		hr := s.heads.at(h)
		v, seg, index := s.contentOf(h)
		at := *s.crefs.at(h)
		got, list, err := reads.list(at, hr.node, v, seg, index)
		if err != nil {
			return Location{}, false, err
		}
		if !s.holdsList(h, list, got.objects) {
			return Location{}, false, &StoreError{Ref: refOf(at), Err: errBlockContent}
		}
		if list[cd.c-hr.chunks].id == id {
			return cd.loc, true, nil
		}
	}
	return Location{}, false, nil
}

// location returns the Location of a chunk row, from its own fields and
// its head's content home.
func (s *Snapshot) location(cr *chunkRow) Location {
	_, seg, _ := s.contentOf(cr.head)
	home := s.segs.at(seg)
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

// headView returns the VersionView of head row h with its slot, its chunk
// list and modified time read from its content block (readContent). Bases
// is nil: counted bases live in the history, not in a head row. An error
// wraps ErrStore.
func (s *Snapshot) headView(h uint32, slot Slot, reads *blockReads) (VersionView, error) {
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
		v.Executable = hr.sizeFlags&hfExec != 0
		v.ContentHome = v.Home
		if src, ok := s.small.moveSrc[h]; ok {
			v.ContentHome = s.homeOf(src.seg, src.index)
		}
		rs, w, err := s.readContent(h, reads)
		if err != nil {
			return VersionView{}, err
		}
		v.Modified = w.modified
		v.Chunks = rs.chunkRefs(w)
	}
	return v, nil
}

// versionView returns the VersionView of record x of d, a version of node,
// with its chunk list when chunks is true. It takes x's Home and the size
// and modified time of the row its content comes from from their rowViews
// when d's set keeps them, and otherwise reads those rows in full, from
// their blocks when the working form does not hold them so, as it reads
// the content row for its chunk list (workSet.peek); an error wraps
// ErrStore.
func (s *Snapshot) versionView(node format.NodeID, d *derived, x int32, chunks bool) (VersionView, error) {
	ws := d.ws
	w := ws.row(x)
	var seg, index uint32
	if ws.views != nil {
		seg, index = ws.view(x).seg, ws.view(x).index
	} else {
		_, own, err := ws.peek(x)
		if err != nil {
			return VersionView{}, err
		}
		seg, index = own.seg, own.index
	}
	v := VersionView{
		ID: w.id, Node: node, Kind: w.kind(), Written: w.written,
		Home: s.homeOf(seg, index), Slot: d.slotOf(x), PlacementSince: d.psince(x),
	}
	var one [1]int32
	for _, c := range d.counted(x, &one) {
		v.Bases = append(v.Bases, *ws.id(c))
	}
	if w.place != noPlace {
		v.Parent, v.Name = ws.placeIDs(x)
	}
	switch c := d.contentOf(x); {
	case v.Kind == format.KindDelete:
	case c < 0:
		v.ContentWaiting = true
	case ws.views != nil && !chunks:
		cw, cv := ws.row(c), ws.view(c)
		v.NodeKind, v.Size, v.Modified, v.Executable = cw.nodeKind(), cv.size, cv.modified, cw.flags&wExec != 0
		v.ContentHome = s.homeOf(cv.seg, cv.index)
	default:
		set, src, err := ws.peek(c)
		if err != nil {
			return VersionView{}, err
		}
		v.NodeKind, v.Size, v.Modified, v.Executable = src.nodeKind, src.size, src.modified, src.exec
		v.ContentHome = s.homeOf(src.seg, src.index)
		if chunks {
			v.Chunks = set.chunkRefs(src)
		}
	}
	return v, nil
}
