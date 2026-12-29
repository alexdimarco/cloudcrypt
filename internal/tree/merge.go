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
// it from all its rows, as deriveNode does. Either derives into one
// derived that the merge reuses for each node (deriveSeededInto), as it
// reuses one working set. Steps 7 to 9 then run again only where those
// nodes can change them (placeIncremental: the folders the call touches,
// their ancestors and their collision groups, design 3.5), and Changes
// compares only the nodes that can differ. For any record set, the result
// answers every query as the fresh merge of that set does (design 3.5;
// layout 3.5).

// forceSlow sends every node down the slow path. Only tests set it, to
// compare the fast path with the slow path (layout 3.5).
var forceSlow bool

// skipRefusedNames leaves out fastOK's check that a new id is one that the
// base list of a refused version of the node names. Only tests set it, to
// show that their steps reach the case that check guards, by answering
// otherwise without it (finding
// merge/tests/large-sets-break-it-by-false-since-c9f1db7).
var skipRefusedNames bool

// pathsTaken, when not nil, is called by each Merge that succeeds with how
// many nodes the fast path and the slow path derived. Only tests set it, to
// count the paths a fuzz target's seeds reach (finding
// cache/fuzzmergeafterdecode-slow-path-only).
var pathsTaken func(fast, slow int)

// beforePlacement, when not nil, is called by each Merge just before its
// incremental placement, with the snapshot the merge came from, the new
// snapshot as steps 1 to 6 left it, and the node rows they derived again,
// none of which it may change. Only tests set it, to run the placement on
// forks of that snapshot and check what it gives
// (TestPlaceIncrementalWritesWhatChanged).
var beforePlacement func(prev, s *Snapshot, derived map[uint32]bool)

// plantTreeBug plants FuzzMerge's bug (M2 design 11.5): the fast path
// then drops the pending names and waiting discards a node had,
// keeping only its new rows'. Only a test file built with the tag
// cloudcrypt_plant_tree_bug sets it, for the run that shows the fuzzer
// finds such a bug.
var plantTreeBug bool

// peakHook, when not nil, is called at the places layout condition LR-15
// names, each while a transient of the tree's own is alive: in the slow
// path once a node's chain is decoded and derived from; in Finish once the
// largest node is derived; in Merge before it returns; and in Spill
// whenever blocks it built are about to go to the Store, a batch of them or
// the blocks of a node that go one at a time. Only tests set it, to sample
// memory where no sample taken between calls can; it is nil in production,
// where each place only tests it.
var peakHook func(peakPoint)

// peakRows is, while peakHook runs at the slow path's place, how many rows
// the slow path's working set holds, and -1 once that call returns: the
// node's new rows and its chain, which the call must come before the set
// lets go of. The slow path sets it only when peakHook is set, which only
// tests do, so that a test's hook can see the chain alive
// (TestPeakHookPlaces; finding
// cuts-memory-tests/tests/peakhook-places-slow-path-before-gone).
var peakRows int

// peakPoint names a place where the tree calls peakHook.
type peakPoint int

const (
	peakSlowPath peakPoint = iota // the slow path, a node's chain decoded and derived from
	peakFinish                    // Finish, the largest node derived
	peakMerge                     // Merge, before it returns
	peakSpill                     // Spill, blocks built for the Store
	peakPoints                    // how many places there are
)

// peakPlaces names each place where the tree calls peakHook, as
// TestOnlyPeakHook gives it.
var peakPlaces = [peakPoints]string{
	peakSlowPath: "the slow path, a chain decoded and derived from",
	peakFinish:   "Finish, the largest node derived",
	peakMerge:    "Merge, before it returns",
	peakSpill:    "Spill, blocks built for the Store",
}

// TestOnlyPeakHook sets peakHook, which only the tree's own tests can set,
// for a test of a package above the tree: f is called with the name of
// each place layout condition LR-15 names, on the goroutine that called
// the tree, which waits for it while the transient of that place is
// alive. The function it returns sets peakHook back to nil. As peakHook
// is, it is set and restored while no call of the tree runs. The memory
// benchmark of internal/engine samples there, as the slice 4 plan's 6.11
// asks (finding lr15-tree-hook-not-sampled of the review of its parts 12.4
// and 12.5; the main Claude session's decision J67 of 2026-12-19). Only a
// test file may use a TestOnly name (design D2;
// TestArchTestOnlyIdentifiers).
func TestOnlyPeakHook(f func(place string)) (restore func()) {
	peakHook = func(at peakPoint) { f(peakPlaces[at]) }
	return func() { peakHook = nil }
}

// errNilSnapshot refuses Merge of no snapshot.
var errNilSnapshot = errors.New("tree: Merge needs a snapshot; Empty gives the one of no records")

// Merge returns the snapshot of prev's record set with in applied, and the
// nodes whose rendering changed (M2 design 3.1, 3.2, as layout 3.3 changes
// them). Removal applies first: every record that a segment of in.Remove
// holds leaves the set, and a version or discard another segment holds
// stays, with that segment as its Home (layout section 6, condition LR-1);
// then the records of in.Add join it, and a removed segment merged again
// holds only the records added again. in.Refused and in.Release, with its
// mode in.ReleaseAllBut, replace prev's whole; in.Release is kept by
// reference, never changed, as Builder.Finish keeps it, so a merge whose
// release state is unchanged copies nothing of it (the main Claude
// session's decision G1 of 2026-12-15). Merge reads prev's Store and never
// writes it; the rows it
// merges go to the overlay, which Spill appends to the Store. It never
// changes prev, which stays valid for whoever holds it. On an error it
// returns only the error: one wrapping ErrStore for a failed read of the
// Store (layout L-5), or ErrEntry for an entry no decoded record can be,
// or a refused-version map holding a refused version recorded under the
// root node, which is no record's node (F-125), or a base list no decoded
// record holds (checkRefused), which keeps the whole call out. For any
// record set, the result answers every query as the fresh merge of that
// set does (design 3.5). The engine rebuilds instead of removing more than
// a quarter of the records, or accepting the folder (layout decision
// L-10).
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
	if err := checkRefused(in.Refused); err != nil {
		return nil, Changes{}, err
	}
	m := &merger{
		prev: prev, s: prev.fork(),
		removed: make(map[uint32]bool), affected: make(map[uint32]bool),
	}
	if err := m.run(&in); err != nil {
		return nil, Changes{}, err
	}
	if pathsTaken != nil {
		pathsTaken(m.fast, m.slow)
	}
	ch := m.changes()
	if peakHook != nil {
		// The merger is alive, with its tables and its encoder, beside prev
		// and the new snapshot (condition LR-15).
		peakHook(peakMerge)
	}
	return m.s, ch, nil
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
	// derived holds the node rows derived again in this call, and written
	// the rows whose placement the incremental placement changed, in
	// ascending order (finding D2 of the orphans profile; the main Claude
	// session's decision J79 of 2026-12-26).
	derived map[uint32]bool
	written []uint32
	// fast and slow count the nodes each path derived, for tests.
	fast, slow int
	// enc encodes the new rows of each node in turn, keeping its memory.
	enc blockEncoder
	// ws holds each node's rows in turn, keeping its memory for the next
	// but for a large node's, which it lets go once the node is stored
	// (workSet.reset).
	ws workSet
	// d holds each node's derivation in turn, keeping its memory for the
	// next but for a large node's, which it lets go once the node is
	// stored (derived.reset).
	d derived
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

	adds := make([]added, 0, len(in.Add))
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

	// The refused-version map is replaced whole; one equal to prev's keeps
	// prev's tables, which no snapshot changes, instead of copying them.
	if !sameRefused(in.Refused, s.small.refused) {
		refused := cloneRefused(in.Refused)
		refusedBy, refusedNames := refusedByNode(refused)
		m.refusedChanged = refusedDiff(s.small.refusedBy, refusedBy)
		s.small.refused, s.small.refusedBy, s.small.refusedNames = refused, refusedBy, refusedNames
	}

	// The nodes to derive again, in node-id order, each with its new
	// records in their order in in.Add: the runs of adds sorted stably by
	// node row, and the nodes with none that a removal or a change of
	// their refused versions touched. A map of a slice per node, which
	// this replaces, cost about 170 bytes a node in a merge of one record
	// per node (finding investigate/alloc-bound-folder-merges).
	slices.SortStableFunc(adds, func(a, b added) int { return cmp.Compare(a.node, b.node) })
	more := make(map[uint32]bool, len(m.affected))
	for r := range m.affected {
		more[r] = true
	}
	// A deleted node out of memory whose refused versions changed comes
	// back to the node table, to be derived again (layout section 8, cut
	// 3).
	for _, r := range s.rowsOf(slices.Collect(maps.Keys(m.refusedChanged))) {
		more[r] = true
	}
	type group struct{ r, lo, hi uint32 } // node row r, with adds[lo:hi]
	runs := 0
	for i := range adds {
		if i == 0 || adds[i].node != adds[i-1].node {
			runs++
		}
	}
	groups := make([]group, 0, runs+len(more))
	for lo := 0; lo < len(adds); {
		hi := lo + 1
		for hi < len(adds) && adds[hi].node == adds[lo].node {
			hi++
		}
		groups = append(groups, group{adds[lo].node, uint32(lo), uint32(hi)})
		delete(more, adds[lo].node)
		lo = hi
	}
	for r := range more {
		groups = append(groups, group{r: r})
	}
	slices.SortFunc(groups, func(a, b group) int { return bytes.Compare(s.nodes.at(a.r).id[:], s.nodes.at(b.r).id[:]) })
	m.derived = make(map[uint32]bool, len(groups))
	for _, g := range groups {
		var these []added
		if g.hi > g.lo {
			these = adds[g.lo:g.hi:g.hi]
		}
		if err := m.node(g.r, these); err != nil {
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
	s.small.release, s.small.releaseAllBut = in.Release, in.ReleaseAllBut
	if beforePlacement != nil {
		beforePlacement(m.prev, s, m.derived)
	}
	m.written = s.placeIncremental(m.prev, m.derived)
	return nil
}

// findAffected finds the nodes that held a row of a removed segment: a
// Scan of the Store in file order and a look at the overlay (layout section
// 6). The Scan also meets blocks that other snapshots of the Store
// appended, whose segment numbers may differ; such a block can only name a
// node this snapshot does not hold, or one derived again for nothing, never
// hide one (the review's NOTE on the scan's scope). A deleted node out of
// memory among them comes back to the node table (layout section 8, cut 3).
// It also looks at the heads in memory, as section 6's step 2 first said:
// a node with a head whose Home, or whose content source, is in a removed
// segment holds a row of it, but the blocks of its chain may name another
// node in a cache Decode accepted, which cannot check them without the
// Store; derived again, such a node fails with ErrStore, where it kept the
// head before, and Decode refused the next cache (finding
// cache/decode-accepts-heads-in-removed-segment).
func (m *merger) findAffected() error {
	s := m.s
	ids := make(map[format.NodeID]bool)
	var rs rowSet
	look := func(ref Ref, b []byte) error {
		rs.reset()
		if err := decodeAnyBlock(b, ref, &rs); err != nil {
			return &StoreError{Ref: ref, Err: err}
		}
		for i := range rs.len() {
			if m.removed[rs.row(i).seg] {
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
	for _, r := range s.rowsOf(slices.Collect(maps.Keys(ids))) {
		m.affected[r] = true
	}
	// A free head row is all zeros, so its node row is 0.
	for h := uint32(1); h < s.heads.len(); h++ {
		if hr := s.heads.at(h); hr.node > rowRecovered && m.removed[uint32(hr.home>>32)] {
			m.affected[hr.node] = true
		}
	}
	for h, src := range s.small.moveSrc {
		if m.removed[src.seg] {
			m.affected[s.heads.at(h).node] = true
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

// sameRefused reports whether two refused-version maps hold the same
// versions, each with the same node and base ids.
func sameRefused(a, b map[format.VersionID]Refused) bool {
	return maps.EqualFunc(a, b, func(x, y Refused) bool { return x.Node == y.Node && slices.Equal(x.Base, y.Base) })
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
	ws := &m.ws
	if ws.rs == nil {
		ws.rs = new(rowSet)
	}
	ws.reset()
	rs := ws.rs
	// Room for the new rows, so the set does not grow while they come.
	ids, chunks := 0, 0
	for _, a := range adds {
		ids += max(len(a.e.Base), 1)
		chunks += len(a.e.Chunks)
	}
	rs.rows.reserve(len(adds))
	rs.ids.reserve(ids)
	rs.chunks = slices.Grow(rs.chunks, chunks)
	for _, a := range adds {
		rs.addEntry(a.e, a.seg, r)
	}
	k := rs.len()
	if m.fastOK(r, rs, k) {
		// Room for the heads the fast path seeds: a move head with the put
		// it takes its content from.
		rows, ids, chunks := 0, 0, 0
		for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
			rows, ids, chunks = rows+2, ids+1, chunks+2*int(s.heads.at(h).nchunks)
		}
		rs.rows.reserve(rows)
		rs.ids.reserve(ids)
		rs.chunks = slices.Grow(rs.chunks, chunks)
		seeds := s.seedHeads(r, rs)
		ws.fill()
		d, err := deriveSeededInto(&m.d, ws, refused, s.segID, seeds)
		if err != nil {
			return err
		}
		if d.state == StateLive {
			if err := m.addNew(r, rs, k); err != nil {
				return err
			}
			s.storeNode(r, d, s.release(r, true), !plantTreeBug)
			m.fast++
			m.finish(r, rs, k)
			ws.reset()
			d.reset()
			return nil
		}
		// The node would stop being live: the slow path derives its kind
		// and kept placement from its chain (condition LR-3).
		rs.truncate(k)
		ws.clearForm()
	}
	// The slow path: the new rows, then the chain in its working form
	// (condition LR-17).
	ws.fill()
	if err := s.readChain(r, ws); err != nil {
		return err
	}
	d, err := deriveSeededInto(&m.d, ws, refused, s.segID, nil)
	if err != nil {
		return err
	}
	if peakHook != nil {
		// The chain's rows and what is derived from them are alive
		// (condition LR-15).
		peakRows = ws.len()
		peakHook(peakSlowPath)
		peakRows = -1
	}
	if err := m.addNew(r, rs, k); err != nil {
		return err
	}
	s.storeNode(r, d, s.release(r, false), false)
	m.slow++
	m.finish(r, rs, k)
	// A large node's rows and derivation go now, not when Merge returns.
	ws.reset()
	d.reset()
	return nil
}

// addNew puts node row r's k new rows, the first of rs, in the overlay,
// and records in rs which overlay block holds each, so that a head stored
// from one of them names the block its content row, with its chunk list
// and modified time, is in (layout section 8, cuts 1 and 5). It runs once
// the node's chain is read, since the blocks it adds become the newest of
// the chain.
func (m *merger) addNew(r uint32, rs *rowSet, k int) error {
	if k == 0 {
		return nil
	}
	s := m.s
	rows := make([]int, k)
	for i := range rows {
		rows[i] = i
	}
	// The overlay copies each block, so the encoder's memory serves them
	// all.
	var spans []rowSpan
	first := 0
	m.enc.rs = rs
	err := m.enc.each(s.nodes.at(r).id, rows, func(b []byte, n int) {
		s.addOverlay(r, b)
		spans = append(spans, rowSpan{first: int32(first), at: *s.hist.at(r)})
		first += n
	})
	if err != nil {
		return err
	}
	rs.spans = slices.Insert(rs.spans, 0, spans...)
	return nil
}

// finish records node row r as derived again, and the ids of its k new
// rows, the first of rs, in the Bloom filter.
func (m *merger) finish(r uint32, rs *rowSet, k int) {
	m.derived[r] = true
	for i := range k {
		m.s.bloom.add(&rs.row(i).id)
	}
}

// fastOK reports whether node row r's k new rows, the first of rs, may
// take the fast path (layout 3.1, with conditions LR-3, LR-7 and LR-11):
// the node is live, its discards are not void, so its heads in memory say
// which of them applied discards target, and memory keeps its pending
// names and waiting discards (nfUnlisted); it lost no row to a removal and
// its refused versions did not change; and the new rows meet no row that
// is not in memory. That is: no new id is a head, an id the Bloom filter
// may hold, a pending name or waiting discard target of the node (so no
// version the node holds names a new one, and no move that is a version
// waits for one, LR-7), a refused version of the node, or an id that the
// base list of a refused version of the node names (so no move that is no
// version gains a candidate for a step of its chain: a move holds one base,
// F-230, which checkEntry enforces (finding
// merge/equivalence/move-of-two-bases-still-diverges), so only step 2's
// replacement through a refused version that is not present gives a step
// several, among them ids that may arrive later, and a move that is no
// version keeps no pending name; finding
// equivalence/nonversion-move-late-base); and every base, after step 2's
// replacement, and every discard target names a head, a new record or an
// id the filter certainly does not hold. Ids of other nodes count as any
// other: an index hit counts only for a head of this node (LR-11). A node
// the fast path would make deleted takes the slow path (LR-3).
func (m *merger) fastOK(r uint32, rs *rowSet, k int) bool {
	s := m.s
	nd := s.nodes.at(r)
	if forceSlow || k == 0 || nd.state() != StateLive || nd.flags&(nfVoid|nfUnlisted) != 0 || m.affected[r] || m.refusedChanged[nd.id] {
		return false
	}
	t := s.small
	refused, refusedNames, names := t.refusedOf(nd.id), t.refusedNames[nd.id], t.namesOf(r)
	fresh := make(map[format.VersionID]bool, k)
	for i := range k {
		fresh[rs.row(i).id] = true
	}
	for id := range fresh {
		if _, ok := refused[id]; ok || refusedNames[id] && !skipRefusedNames || names[id] || s.isHead(r, id) || s.bloom.mayContain(&id) {
			return false
		}
	}
	known := func(id format.VersionID) bool { return fresh[id] || s.isHead(r, id) || !s.bloom.mayContain(&id) }
	for i := range k {
		w := rs.row(i)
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

// seedHeads adds to rs a row for each head of node row r, as its head row
// holds it, and for each move head whose content is known a put holding
// that content, read from the put's Home, which the move's chain reaches;
// and returns each head's seed, with its group in the list of heads. A
// head's own bases are left out: they name no row in the set, which only
// seeds stand for.
func (s *Snapshot) seedHeads(r uint32, rs *rowSet) map[format.VersionID]seed {
	seeds := make(map[format.VersionID]seed)
	puts := make(map[format.VersionID]bool)
	rs.src = s
	group := int32(-1)
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		hr := s.heads.at(h)
		w := row{
			id: hr.id, written: hr.written, seg: uint32(hr.home >> 32), index: uint32(hr.home), node: r,
			kind: hr.kind(),
		}
		if hasPlacement(w.kind) {
			w.parent = rs.parentIndex(s.nodes.at(hr.parent).id)
			w.name = rs.nameIndex(s.names.get(hr.name))
		}
		sd := seed{psince: hr.psince, targeted: hr.sizeFlags&hfDiscarded != 0, group: -1}
		if w.kind != format.KindDelete && hr.sizeFlags&hfDiscarded == 0 {
			if hr.sizeFlags&hfGroupStart != 0 || group < 0 {
				group++
			}
			sd.group = group
		}
		switch {
		case w.kind == format.KindPut:
			s.headContent(h, &w, rs.len(), rs)
		case w.kind == format.KindMove && hr.sizeFlags&hfWaiting == 0:
			src := s.small.moveSrc[h]
			w.ref, w.nref = rs.addIDs(src.put), 1
			if !puts[src.put] {
				puts[src.put] = true
				p := row{
					id: src.put, written: hr.written, seg: src.seg, index: src.index, node: r,
					kind: format.KindPut, parent: w.parent, name: w.name,
				}
				s.headContent(h, &p, rs.len(), rs)
				rs.push(p)
			}
		}
		rs.push(w)
		seeds[hr.id] = sd
	}
	return seeds
}

// headContent gives w, a put that becomes row i of rs, the content head
// row h holds: its chunk list as memory keeps it, each id's first
// chunkPrefix bytes (listPrefixes), whose whole list is in the block h's
// content reference names (layout section 8, cut 1); and places w in that
// block, so that a head that takes its content names it, a head of a
// folder or an empty file included, whose modified time is there too
// (cut 5). Memory keeps no modified time, so w has none: the fast path
// derives nothing from it, and writes no seeded row.
func (s *Snapshot) headContent(h uint32, w *row, i int, rs *rowSet) {
	hr := s.heads.at(h)
	w.nodeKind = hr.nodeKind()
	w.size = hr.sizeFlags & hfSizeMask
	w.exec = hr.sizeFlags&hfExec != 0
	w.chunk, w.nchunk = uint32(len(rs.chunks)), hr.nchunks
	for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
		cr := s.chunks.at(c)
		ce := chunkEntry{offset: cr.offset, plain: cr.plain(), loc: cr.loc()}
		copy(ce.id[:], cr.prefix[:])
		if ce.loc == format.InPack || ce.loc == format.InlineElsewhere {
			ce.object = rs.objectIndex(*s.objects.at(cr.object))
		}
		rs.chunks = append(rs.chunks, ce)
	}
	if hr.nchunks > 0 {
		w.list = listPrefixes
	}
	rs.place(i, *s.crefs.at(h))
}

// rendering is what a snapshot shows of one node: its NodeView, whether
// Node reports it, and its conflict copies, as Conflicts gives them.
type rendering struct {
	view   NodeView
	ok     bool
	copies []Copy
}

// renderingOf returns what s shows of node id, reading a live node's heads
// once for both its view and its copies, and the entry of a deleted node
// out of memory (layout section 8, cut 3). roots is the pass's memo of
// missing parent ids over s.
func (s *Snapshot) renderingOf(id format.NodeID, roots *rootMemo) rendering {
	var g rendering
	r, ok := s.nodeRowOf(id)
	if !ok {
		if e, ok := s.deleted.find(id); ok {
			g.view, g.ok = e.view(), true
		}
		return g
	}
	if s.nodes.at(r).state() == StateUnknown {
		return g
	}
	var lh *liveHeads
	if s.nodes.at(r).state() == StateLive {
		h := s.headsOf(r)
		lh = &h
	}
	g.view, g.ok = s.nodeView(r, lh, roots), true
	if lh != nil && s.nodes.at(r).nheads >= 2 {
		for i, h := range lh.rows {
			if lh.slots[i] == SlotConflict {
				g.copies = append(g.copies, s.copyView(r, h, roots))
			}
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
// candidates, which hold every node that can differ: a node derived again
// or new, a node whose row the placement changed, a node one of whose
// orphan roots the release state releases or no longer releases; a node
// waiting for data under such a row on its way up, since its missing parent
// id comes from there; and a node with a conflict copy placed in such a row,
// or waiting under one. Waiting nodes and nodes with two or more heads
// come from s's lists, so it reads no other row, but on a change of the
// release set's mode, when any orphan root may have changed: it then walks
// s's node rows for the roots whose release changed, as incPlacer.releases
// does, building no set of them (the main Claude session's decision G1 of
// 2026-12-15). A new node has no
// rendering in m.prev, so it changed when Node shows it, when it is not
// unknown (F-206); a row the merge brought back from m.prev's directory of deleted nodes
// out of memory is compared with what m.prev shows of that node (layout
// section 8, cut 3). The missing parent ids of the candidates that wait
// come from one memo for each snapshot, so that a chain of rows that wait
// is walked once and not once for each of its rows (findings
// equivalence/deep-chain-quadratic and hostile/deep-chain-walks).
func (m *merger) changes() Changes {
	s, prev := m.s, m.prev
	switched := prev.small.releaseAllBut != s.small.releaseAllBut
	released := make(map[uint32]bool)
	if !switched {
		for _, rel := range []map[Root]bool{prev.small.release, s.small.release} {
			for rt := range rel {
				if prev.releases(rt) != s.releases(rt) {
					if r, ok := s.nodeRowOf(rt.Node); ok {
						released[r] = true
					}
				}
			}
		}
	}
	// relChanged says whether one of node row r's orphan roots is released
	// in one snapshot and not the other. On a change of mode it asks s's
	// roots of the row: a root that only one snapshot holds is one of a row
	// derived again, or whose placement changed, which is dirty anyway.
	var mine []Root
	relChanged := func(r uint32) bool {
		if !switched {
			return released[r]
		}
		mine = s.rootsOf(r, mine[:0])
		for _, rt := range mine {
			if prev.releases(rt) != s.releases(rt) {
				return true
			}
		}
		return false
	}
	wrote := func(r uint32) bool { _, ok := slices.BinarySearch(m.written, r); return ok }
	dirty := func(r uint32) bool { return r >= prev.nodes.len() || m.derived[r] || wrote(r) || relChanged(r) }
	// up says whether a row, or a row on the way up that its missing
	// parent id reads, is dirty.
	up := make(map[uint32]bool)
	var path []uint32
	dirtyUp := func(r uint32) bool {
		path = path[:0]
		res := false
		for x := r; x > rowRecovered && len(path) <= int(s.nodes.len()); {
			if v, ok := up[x]; ok {
				res = v
				break
			}
			visit(x)
			path = append(path, x)
			nd := s.nodes.at(x)
			if dirty(x) || nd.flags&nfWaits == 0 || nd.flags&nfOrphan != 0 {
				res = dirty(x)
				break
			}
			x = nd.rparent
		}
		for _, y := range path {
			up[y] = res
		}
		return res
	}
	// The largest of the sets the candidates join is the least they can
	// be, and in a merge of new nodes about all of them.
	cands := make(map[uint32]bool, max(len(m.derived), len(m.written), len(released), int(s.nodes.len()-prev.nodes.len())))
	for _, set := range []map[uint32]bool{m.derived, released} {
		for r := range set {
			cands[r] = true
		}
	}
	for _, r := range m.written {
		cands[r] = true
	}
	for r := prev.nodes.len(); r < s.nodes.len(); r++ {
		cands[r] = true
	}
	if switched {
		for r := uint32(rowRecovered + 1); r < min(prev.nodes.len(), s.nodes.len()); r++ {
			if !cands[r] && relChanged(r) {
				cands[r] = true
			}
		}
	}
	for _, r := range s.waits {
		if !cands[r] && dirtyUp(r) {
			cands[r] = true
		}
	}
	for _, r := range s.multi {
		if cands[r] || s.nodes.at(r).state() != StateLive {
			continue
		}
		visit(r)
		for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
			if hr := s.heads.at(h); hasPlacement(hr.kind()) && dirtyUp(hr.parent) {
				cands[r] = true
				break
			}
		}
	}
	out := make([]format.NodeID, 0, len(cands))
	var prevRoots, roots rootMemo
	for r := range cands {
		if r <= rowRecovered {
			continue
		}
		visit(r)
		nd := s.nodes.at(r)
		if r >= prev.nodes.len() {
			if _, back := prev.deleted.find(nd.id); !back {
				if nd.state() != StateUnknown {
					out = append(out, nd.id)
				}
				continue
			}
		}
		a, b := prev.renderingOf(nd.id, &prevRoots), s.renderingOf(nd.id, &roots)
		if !a.equal(&b) {
			out = append(out, nd.id)
		}
	}
	slices.SortFunc(out, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	return Changes{Nodes: out}
}
