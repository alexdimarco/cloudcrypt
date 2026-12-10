// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"
	"maps"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The incremental merge (M2 design 3.6; layout 3.1 to 3.3 and section 6).
// A merge forks its previous snapshot, so it shares every page it does not
// change, and derives again, with 3.3 steps 1 to 6, each node that the call
// touches: a node with new rows, a node that held a row of a removed
// segment, and a node whose refused versions changed. A node takes the
// fast path when its new rows need no row outside memory: they derive with
// its current heads alone, with deriveSeeded, the function the Builder
// uses. Otherwise it takes the slow path, which reads its chain and derives
// it from all its rows with deriveNode. Steps 7 to 9 then run over the
// whole snapshot. For any record set, the result answers every query as
// the fresh merge of that set does (design 3.5; layout 3.5).

// forceSlow sends every node down the slow path. Only tests set it, to
// compare the fast path with the slow path (layout 3.5).
var forceSlow bool

// plantTreeBug plants FuzzMerge's bug (M2 design 11.5): the fast path
// then drops the pending names, waiting discards and holders a node had,
// keeping only its new rows'. Only a test file built with the tag
// cloudcrypt_plant_tree_bug sets it, for the run that shows the fuzzer
// finds such a bug.
var plantTreeBug bool

// errNilSnapshot refuses Merge of no snapshot.
var errNilSnapshot = errors.New("tree: Merge needs a snapshot; Empty gives the one of no records")

// Merge returns the snapshot of prev's record set with in applied, and the
// nodes whose rendering changed (M2 design 3.1, 3.2, as layout 3.3 changes
// them). Removal applies first: every record that a segment of in.Remove
// holds leaves the set, and a version or discard another segment holds
// stays, with that segment as its Home (layout section 6, condition LR-1);
// then the records of in.Add join it, and a removed segment merged again
// holds only the records added again. in.Refused and in.Release replace
// prev's whole. Merge reads prev's Store and never writes it; the rows it
// merges go to the overlay, which Spill appends to the Store. It never
// changes prev, which stays valid for whoever holds it. On an error it
// returns only the error: one wrapping ErrStore for a failed read of the
// Store (layout L-5), or ErrEntry for an entry no decoded record can be,
// which keeps the whole call out. For any record set, the result answers
// every query as the fresh merge of that set does (design 3.5). The engine
// rebuilds instead of removing more than a quarter of the records, or
// accepting the folder (layout decision L-10).
func Merge(prev *Snapshot, in Input) (*Snapshot, Changes, error) {
	if prev == nil {
		return nil, Changes{}, errNilSnapshot
	}
	for i := range in.Add {
		if e := &in.Add[i]; isVersionKind(e.Kind) || e.Kind == format.KindDiscard {
			if err := checkEntry(e); err != nil {
				return nil, Changes{}, err
			}
		}
	}
	m := &merger{
		prev: prev, s: prev.fork(),
		removed: make(map[uint32]bool), affected: make(map[uint32]bool), derived: make(map[uint32]bool),
	}
	if err := m.run(&in); err != nil {
		return nil, Changes{}, err
	}
	return m.s, m.changes(), nil
}

// merger is the working state of one Merge call.
type merger struct {
	prev, s *Snapshot
	// removed holds the segment rows that left the set in this call, and
	// affected the node rows that held a row of one.
	removed  map[uint32]bool
	affected map[uint32]bool
	// refusedChanged holds the nodes whose refused versions changed.
	refusedChanged map[format.NodeID]bool
	// derived holds the node rows derived again in this call.
	derived map[uint32]bool
	// fast and slow count the nodes each path derived, for tests.
	fast, slow int
}

// added is one entry of a merge's Add, with its node and segment rows.
type added struct {
	e         *Entry
	node, seg uint32
}

// run applies in to m.s.
func (m *merger) run(in *Input) error {
	s := m.s
	for _, id := range in.Remove {
		r, ok := s.segRowOf(id)
		if !ok {
			continue
		}
		// A removed segment's row keeps its number, which stored rows name,
		// and leaves the index, so the segment merged again gets a row of
		// its own (layout section 6).
		s.segIdx.remove(hashBytes(id[:]), r, s.segHash)
		s.segs.mut(r).flags |= sfRemoved
		m.removed[r] = true
	}
	if len(m.removed) > 0 {
		if err := m.findAffected(); err != nil {
			return err
		}
	}

	var adds []added
	raised := false
	for i := range in.Add {
		e := &in.Add[i]
		switch {
		case e.Kind == format.KindRaiseMinWriter:
			seg := s.ensureSeg(&e.Home)
			if e.Level > s.segs.at(seg).level {
				s.segs.mut(seg).level = e.Level
				raised = true
			}
		case isVersionKind(e.Kind) || e.Kind == format.KindDiscard:
			adds = append(adds, added{e: e, seg: s.ensureSeg(&e.Home), node: s.ensureNode(e.Node)})
		}
	}

	refused := cloneRefused(in.Refused)
	refusedBy := refusedByNode(refused)
	m.refusedChanged = refusedDiff(s.small.refusedBy, refusedBy)
	s.small.refused, s.small.refusedBy = refused, refusedBy

	byNode := make(map[uint32][]added)
	for _, a := range adds {
		byNode[a.node] = append(byNode[a.node], a)
	}
	for r := range m.affected {
		byNode[r] = byNode[r]
	}
	for id := range m.refusedChanged {
		if r, ok := s.nodeRowOf(id); ok {
			byNode[r] = byNode[r]
		}
	}
	nodes := slices.Collect(maps.Keys(byNode))
	slices.SortFunc(nodes, func(a, b uint32) int { return bytes.Compare(s.nodes.at(a).id[:], s.nodes.at(b).id[:]) })
	for _, r := range nodes {
		if err := m.node(r, byNode[r]); err != nil {
			return err
		}
	}

	switch {
	case len(m.removed) > 0:
		s.maxRaise = 0
		for i := range s.segs.len() {
			if sr := s.segs.at(i); sr.flags&sfRemoved == 0 {
				s.maxRaise = max(s.maxRaise, sr.level)
			}
		}
	case raised:
		for i := range in.Add {
			if e := &in.Add[i]; e.Kind == format.KindRaiseMinWriter {
				s.maxRaise = max(s.maxRaise, e.Level)
			}
		}
	}
	s.small.release = maps.Clone(in.Release)
	dirty := make([]bool, s.nodes.len())
	for r := range dirty {
		dirty[r] = m.derived[uint32(r)] || uint32(r) >= m.prev.nodes.len()
	}
	return s.place(dirty)
}

// findAffected finds the nodes that held a row of a removed segment: a
// Scan of the Store in file order and a look at the overlay (layout section
// 6). The Scan also meets blocks that other snapshots of the Store
// appended, whose segment numbers may differ; such a block can only name a
// node this snapshot does not hold, or one derived again for nothing, never
// hide one (the review's NOTE on the scan's scope).
func (m *merger) findAffected() error {
	s := m.s
	ids := make(map[format.NodeID]bool)
	var rs rowSet
	look := func(ref Ref, b []byte) error {
		rs.reset()
		if err := decodeAnyBlock(b, ref, &rs); err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		for i := range rs.rows {
			if m.removed[rs.rows[i].seg] {
				ids[format.NodeID(b[blockPrevAt-16:blockPrevAt])] = true
				break
			}
		}
		return nil
	}
	if err := s.st.Scan(look); err != nil {
		return storeErr(err)
	}
	for i := range s.ov.blocks.len() {
		data := s.ov.bytesOf(i)
		if err := look(Ref{Len: uint32(len(data))}, data); err != nil {
			return err
		}
	}
	for id := range ids {
		if r, ok := s.nodeRowOf(id); ok {
			m.affected[r] = true
		}
	}
	return nil
}

// cloneRefused copies a refused-version map with its base lists, so a
// snapshot shares nothing with its caller.
func cloneRefused(m map[format.VersionID]Refused) map[format.VersionID]Refused {
	out := make(map[format.VersionID]Refused, len(m))
	for id, r := range m {
		out[id] = Refused{Node: r.Node, Base: slices.Clone(r.Base)}
	}
	return out
}

// storeErr wraps err in a *StoreError unless it already is one.
func storeErr(err error) error {
	var se *StoreError
	if errors.As(err, &se) {
		return err
	}
	return &StoreError{Err: err}
}

// refusedDiff returns the nodes whose refused versions differ between a and
// b, each grouped by node as refusedByNode groups them.
func refusedDiff(a, b map[format.NodeID]map[format.VersionID][]format.VersionID) map[format.NodeID]bool {
	out := make(map[format.NodeID]bool)
	same := func(x, y map[format.VersionID][]format.VersionID) bool {
		return maps.EqualFunc(x, y, func(p, q []format.VersionID) bool { return slices.Equal(p, q) })
	}
	for n, x := range a {
		if !same(x, b[n]) {
			out[n] = true
		}
	}
	for n, y := range b {
		if !same(a[n], y) {
			out[n] = true
		}
	}
	return out
}

// node derives node row r again, with adds, its new entries, by the fast
// path when it may and the slow path otherwise, and puts the new rows in
// the overlay.
func (m *merger) node(r uint32, adds []added) error {
	s := m.s
	refused := s.small.refusedOf(s.nodes.at(r).id)
	var rs rowSet
	for _, a := range adds {
		rs.addEntry(a.e, a.seg, r)
	}
	k := len(rs.rows)
	if m.fastOK(r, &rs, k) {
		seeds := s.seedHeads(r, &rs)
		if d := deriveSeeded(&rs, refused, s.segID, seeds); d.state == StateLive {
			s.storeNode(r, d, &rs, s.release(r, true), !plantTreeBug)
			m.fast++
			return m.finish(r, &rs, k)
		}
		// The node would stop being live: the slow path derives its kind
		// and kept placement from its chain (condition LR-3).
		rs.rows = rs.rows[:k]
	}
	if err := s.readChain(r, &rs); err != nil {
		return err
	}
	d := deriveNode(&rs, refused, s.segID)
	s.storeNode(r, d, &rs, s.release(r, false), false)
	m.slow++
	return m.finish(r, &rs, k)
}

// finish records node row r as derived again and puts its k new rows, the
// first of rs, in the overlay, and their ids in the Bloom filter.
func (m *merger) finish(r uint32, rs *rowSet, k int) error {
	s := m.s
	m.derived[r] = true
	if k == 0 {
		return nil
	}
	rows := make([]int, k)
	for i := range rows {
		rows[i] = i
	}
	blocks, err := encodeBlocks(s.nodes.at(r).id, rs, rows)
	if err != nil {
		return err
	}
	for _, b := range blocks {
		s.addOverlay(r, b)
	}
	for i := range k {
		s.bloom.add(&rs.rows[i].id)
	}
	return nil
}

// fastOK reports whether node row r's k new rows, the first of rs, may
// take the fast path (layout 3.1, with conditions LR-3, LR-7 and LR-11):
// the node is live and its discards are not void, so its heads in memory
// say which of them applied discards target; it lost no row to a removal
// and its refused versions did not change; and the new rows meet no row
// that is not in memory. That is: no new id is a head, an id the Bloom
// filter may hold, a pending name or waiting discard target of the node
// (so no version the node holds names a new one, and no move waits for
// one, LR-7), or a refused version of the node; and every base, after step
// 2's replacement, and every discard target names a head, a new record or
// an id the filter certainly does not hold. Ids of other nodes count as
// any other: an index hit counts only for a head of this node (LR-11). A
// node the fast path would make deleted takes the slow path (LR-3).
func (m *merger) fastOK(r uint32, rs *rowSet, k int) bool {
	s := m.s
	nd := s.nodes.at(r)
	if forceSlow || k == 0 || nd.state() != StateLive || nd.flags&nfVoid != 0 || m.affected[r] || m.refusedChanged[nd.id] {
		return false
	}
	t := s.small
	refused := t.refusedOf(nd.id)
	fresh := make(map[format.VersionID]bool, k)
	for i := range k {
		fresh[rs.rows[i].id] = true
	}
	for id := range fresh {
		if _, ok := refused[id]; ok || s.isHead(r, id) || s.bloom.mayContain(&id) || namesID(t.pending[r], id) || namesID(t.waiting[r], id) {
			return false
		}
	}
	known := func(id format.VersionID) bool { return fresh[id] || s.isHead(r, id) || !s.bloom.mayContain(&id) }
	for i := range k {
		w := &rs.rows[i]
		refs := rs.refs(w)
		if w.kind == format.KindDiscard {
			if refs[0] != (format.VersionID{}) && !known(refs[0]) {
				return false
			}
			continue
		}
		// Step 2's replacement as resolveBases runs it: an id is replaced
		// only when it names a refused version that is not present, which
		// the filter must then rule out.
		visited := make(map[format.VersionID]bool)
		stack := slices.Clone(refs)
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if b, ok := refused[id]; ok && !fresh[id] && !s.isHead(r, id) {
				if s.bloom.mayContain(&id) {
					return false
				}
				if !visited[id] {
					visited[id] = true
					stack = append(stack, b...)
				}
				continue
			}
			if !known(id) {
				return false
			}
		}
	}
	return true
}

// namesID reports whether list names id.
func namesID(list []namedID, id format.VersionID) bool {
	for _, n := range list {
		if n.id == id {
			return true
		}
	}
	return false
}

// seedHeads adds to rs a row for each head of node row r, as its head row
// holds it, and for each move head whose content is known a put holding
// that content, read from the put's Home, which the move's chain reaches;
// and returns each head's seed. A head's own bases are left out: they name
// no row in the set, which only seeds stand for.
func (s *Snapshot) seedHeads(r uint32, rs *rowSet) map[format.VersionID]seed {
	seeds := make(map[format.VersionID]seed)
	puts := make(map[format.VersionID]bool)
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		hr := s.heads.at(h)
		w := row{
			id: hr.id, written: hr.written, seg: uint32(hr.home >> 32), index: uint32(hr.home), node: r,
			kind: hr.kind(), ref: uint32(len(rs.ids)),
		}
		if hasPlacement(w.kind) {
			w.parent = rs.parentIndex(s.nodes.at(hr.parent).id)
			w.name = rs.nameIndex(s.names.get(hr.name))
		}
		switch {
		case w.kind == format.KindPut:
			s.headContent(hr, &w, rs)
		case w.kind == format.KindMove && hr.sizeFlags&hfWaiting == 0:
			src := s.small.moveSrc[h]
			rs.ids = append(rs.ids, src.put)
			w.nref = 1
			if !puts[src.put] {
				puts[src.put] = true
				p := row{
					id: src.put, written: hr.written, seg: src.seg, index: src.index, node: r,
					kind: format.KindPut, parent: w.parent, name: w.name, ref: uint32(len(rs.ids)),
				}
				s.headContent(hr, &p, rs)
				rs.rows = append(rs.rows, p)
			}
		}
		rs.rows = append(rs.rows, w)
		seeds[hr.id] = seed{psince: hr.psince, targeted: hr.sizeFlags&hfDiscarded != 0}
	}
	return seeds
}

// headContent gives w, a put, the content head row hr holds.
func (s *Snapshot) headContent(hr *headRow, w *row, rs *rowSet) {
	w.nodeKind = hr.nodeKind()
	w.size = hr.sizeFlags & hfSizeMask
	w.exec = hr.sizeFlags&hfExec != 0
	w.modified = hr.modified
	w.chunk, w.nchunk = uint32(len(rs.chunks)), hr.nchunks
	for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
		cr := s.chunks.at(c)
		ce := chunkEntry{id: cr.id, offset: cr.offset, plain: cr.plain(), loc: cr.loc()}
		if ce.loc == format.InPack || ce.loc == format.InlineElsewhere {
			ce.object = rs.objectIndex(*s.objects.at(cr.object))
		}
		rs.chunks = append(rs.chunks, ce)
	}
}

// rendering is what a snapshot shows of one node: its NodeView, whether
// Node reports it, and its conflict copies, as Conflicts gives them.
type rendering struct {
	view   NodeView
	ok     bool
	copies []Copy
}

// renderingOf returns what s shows of node id.
func (s *Snapshot) renderingOf(id format.NodeID) rendering {
	var g rendering
	g.view, g.ok = s.Node(id)
	if r, ok := s.nodeRowOf(id); ok {
		for _, h := range s.copiesOf(r) {
			g.copies = append(g.copies, s.copyView(r, h))
		}
	}
	return g
}

// equal reports whether two renderings are alike.
func (a *rendering) equal(b *rendering) bool {
	x, y := &a.view, &b.view
	group := func(p, q GroupView) bool {
		return p.Representative == q.Representative && slices.Equal(p.Members, q.Members)
	}
	return a.ok == b.ok && slices.Equal(a.copies, b.copies) &&
		x.ID == y.ID && x.Kind == y.Kind && x.State == y.State && x.Parent == y.Parent && x.Name == y.Name &&
		x.Shown == y.Shown && x.RenderedParent == y.RenderedParent && x.RenderedName == y.RenderedName &&
		x.InRecovered == y.InRecovered && x.Why == y.Why && x.OrphanRoot == y.OrphanRoot && x.Waiting == y.Waiting &&
		x.Missing == y.Missing && x.DiscardsVoid == y.DiscardsVoid && x.ContentWaiting == y.ContentWaiting &&
		group(x.Winner, y.Winner) && slices.EqualFunc(x.Conflicts, y.Conflicts, group) && slices.EqualFunc(x.Losing, y.Losing, group)
}

// changes returns the nodes whose rendering differs between m.prev and
// m.s: what Node shows of them, or their conflict copies. It compares only
// candidates, which hold every node that can differ: a node derived again,
// a node whose row the placement steps changed, a new row, a node whose
// release changed; a node waiting for data under a row on its way up that
// is one of those, since its missing parent id comes from there; and a
// node with a conflict copy in such a folder.
func (m *merger) changes() Changes {
	s, prev := m.s, m.prev
	n := s.nodes.len()
	dirty := make([]bool, n)
	for r := uint32(rowRecovered + 1); r < n; r++ {
		dirty[r] = r >= prev.nodes.len() || m.derived[r] || *s.nodes.at(r) != *prev.nodes.at(r)
	}
	for _, rel := range []map[format.NodeID]bool{prev.small.release, s.small.release} {
		for id := range rel {
			if prev.small.release[id] != s.small.release[id] {
				if r, ok := s.nodeRowOf(id); ok {
					dirty[r] = true
				}
			}
		}
	}
	// up says whether a row, or a row on the way up that its missing
	// parent id reads, is dirty: 1 no, 2 yes.
	up := make([]uint8, n)
	var path []uint32
	dirtyUp := func(r uint32) bool {
		path = path[:0]
		res := false
		for x := r; x > rowRecovered && len(path) <= int(n); {
			if up[x] != 0 {
				res = up[x] == 2
				break
			}
			path = append(path, x)
			nd := s.nodes.at(x)
			if dirty[x] || nd.flags&nfWaits == 0 || nd.flags&nfOrphan != 0 {
				res = dirty[x]
				break
			}
			x = nd.rparent
		}
		v := uint8(1)
		if res {
			v = 2
		}
		for _, y := range path {
			up[y] = v
		}
		return res
	}
	var out []format.NodeID
	for r := uint32(rowRecovered + 1); r < n; r++ {
		nd := s.nodes.at(r)
		c := dirty[r] || nd.flags&nfWaits != 0 && dirtyUp(r)
		if !c && nd.nheads >= 2 {
			for _, h := range s.copiesOf(r) {
				if dirtyUp(s.heads.at(h).parent) {
					c = true
					break
				}
			}
		}
		if !c {
			continue
		}
		a, b := prev.renderingOf(nd.id), s.renderingOf(nd.id)
		if !a.equal(&b) {
			out = append(out, nd.id)
		}
	}
	slices.SortFunc(out, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	return Changes{Nodes: out}
}
