// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"fmt"
	"iter"
	"math/bits"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The incremental placement (M2 design 3.5's incremental paragraph and 3.6;
// layout 3.1): once a merge has derived some nodes again (3.3 steps 1 to
// 6), it runs steps 7 to 9 again only where those nodes can change their
// result, reading what the previous snapshot's placement stored for every
// other node. A node's step 7 and 8 result depends only on its own rows,
// on its parent's state and kind, on the folders above it and, for a
// deleted folder, on the placements below it; step 9's on the names shown
// in its folder. So the region it places again is: the nodes derived again
// and the new ones; the deleted folders on the way up from their old and
// new placements whose kept state changes; the children of a node whose
// kind, or whether it is unknown (F-206), changed; the nodes one of whose
// orphan roots the release state releases or no longer releases, in either
// of its modes; the members of
// every cycle a changed edge closes or opened; and the nodes below a
// folder whose status (shown or waiting) changed. It
// names again the folders that gain, lose or change a shown child. For any
// record set the result is the one place gives
// (TestPlaceIncrementalEqualsFull).

// spot is what steps 7 and 8 give one node row: how it is placed, why it
// is in Recovered, its parent folder's row for a folder edge, whether that
// edge is the one its cycle leaves unused (F-208), so the node shows in
// Recovered, and whether it shows or waits.
type spot struct {
	how    uint8
	why    Why
	edge   uint32
	cut    bool
	status uint8
}

// spotOf returns what steps 7 and 8 stored for node row r of x.
func (x *Snapshot) spotOf(r uint32) spot {
	n := x.nodes.at(r)
	if st := n.state(); r <= rowRecovered || st != StateLive && st != StateKept {
		return spot{}
	}
	switch {
	case n.flags&nfWaits != 0:
		if n.flags&nfOrphan != 0 {
			return spot{how: howOrphan, status: statusWaits}
		}
		return spot{how: howFolder, edge: n.rparent, status: statusWaits}
	case n.flags&nfOrphan != 0:
		return spot{how: howOrphan, status: statusShown}
	case n.rparent == rowRoot:
		return spot{how: howRoot, status: statusShown}
	case n.rparent == rowRecovered:
		why := Why(n.flags & nfWhy >> nfWhyShift)
		if why == WhyCycle {
			pv, _ := x.placementOf(r)
			return spot{how: howFolder, edge: pv.parent, cut: true, status: statusShown}
		}
		return spot{how: howRecovered, why: why, status: statusShown}
	}
	return spot{how: howFolder, edge: n.rparent, status: statusShown}
}

// rspot is the new result of a node row of the region.
type rspot struct {
	spot
	kept      bool // a deleted folder kept for its children (step 7)
	statusSet bool
	suffix    uint8
	flags     uint16
	rparent   uint32
}

// incPlacer is the working state of one placeIncremental call. Its maps
// hold only the rows a merge reaches, never one entry per node; the
// indexes of prev's lists, built when the call first needs one, hold an
// entry for each row of the list.
type incPlacer struct {
	prev, s *Snapshot
	// d holds the node rows derived again, and the rows the merge added.
	d map[uint32]bool
	// region holds the rows whose steps 7 and 8 run again, each with the
	// number of its result in spots, in the order the rows joined; spots
	// holds the results in blocks that never move (spotPlace), so that a
	// result's pointer stays good while the region grows. A map of 8-byte
	// entries and results in blocks replace a map of 16-byte entries and a
	// result allocated for each row, which held 9.3 MiB at the 200,000 rows
	// of the release merge of the memory benchmark's orphans case (the
	// orphans profile's finding E1; the main Claude session's decision J79
	// of 2026-12-26).
	region map[uint32]uint32
	spots  [][]rspot
	// cand holds the deleted folders whose kept state may change, and
	// kept those of them kept for their children (step 7).
	cand, kept map[uint32]bool
	// status memoizes the status of rows outside the region.
	status map[uint32]uint8
	// copies says a conflict copy's placement may have changed outside the
	// nodes derived again, so recShown is found again by a scan.
	copies bool
	// waitsPlaced indexes prev's waiting rows, and recPlaced the rows it
	// showed in Recovered, by the parent row their placement names, for
	// childrenPrev; waitsIn indexes the waiting rows that are not orphan
	// roots by the row they wait in, for statuses. Each is built when
	// first needed, reading its list once, so that a call reads prev.waits
	// at most twice, once for each of its two indexes, and the rows shown
	// in Recovered once, however many rows it asks about (findings
	// equivalence/waits-multi-scan-quadratic and
	// hostile/placement-scans-waits), and builds no index it does not read:
	// one function built both indexes of the waiting rows in one reading,
	// and the release merge of the orphans case held 1.67 MiB of
	// waitsPlaced, which nothing read (finding D4; decision J79; note
	// waits-index-comment-reads-twice of the review of the orphans
	// placement, decision J80).
	waitsPlaced, waitsIn, recPlaced      keyedRows
	placedIndexed, inIndexed, recIndexed bool
	// near indexes the nodes of prev.multi that the call did not derive
	// again and that are live in s, by the parent row of each of their
	// heads with a placement; copyParents holds, for each of them that a
	// candidate looked up, the parent rows of its conflict copies,
	// ascending. supported builds them as it needs them (the same
	// findings).
	near        keyedRows
	nearIndexed bool
	copyParents map[uint32][]uint32
}

// keyedRows indexes node rows by a key row, such as the parent row their
// placement names: pairs in ascending order of key, then row, which a
// lookup finds by binary search. Its pairs are read only by at, which
// reports each pair's row to the counting hook (visit) as it hands the pair
// out, and by sort, which reports each pair once, so that the cost tests
// count every pair a lookup examines, whatever its form, a scan of every
// pair for each lookup included; the cost tests' source check
// (wantListsReadThroughCounters) names the functions that read pairs
// (finding round-d/tests/cost-tests-miss-scans-outside-the-two-lists).
type keyedRows struct{ pairs []keyedRow }

// keyedRow is one row of a keyedRows and its key.
type keyedRow struct{ key, row uint32 }

// add appends the pair of key and row, which sort then puts in its place.
func (x *keyedRows) add(key, row uint32) { x.pairs = append(x.pairs, keyedRow{key: key, row: row}) }

// len returns the number of pairs.
func (x *keyedRows) len() int { return len(x.pairs) }

// sort puts x in order, keeping each pair once when unique is set, and
// reports each pair's row to the counting hook as it reads it.
func (x *keyedRows) sort(unique bool) {
	for _, e := range x.pairs {
		visit(e.row)
	}
	slices.SortFunc(x.pairs, func(a, b keyedRow) int { return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.row, b.row)) })
	if unique {
		x.pairs = slices.Compact(x.pairs)
	}
}

// at returns pair i, reporting its row to the counting hook.
func (x *keyedRows) at(i int) keyedRow {
	e := x.pairs[i]
	visit(e.row)
	return e
}

// of yields the rows of the pairs whose key is k, in ascending order. It
// examines pairs only through at: those its binary search reads, each
// pair whose key is k, and the one after them.
func (x *keyedRows) of(k uint32) iter.Seq[uint32] {
	return func(yield func(uint32) bool) {
		lo, hi := 0, x.len()
		for lo < hi {
			if m := int(uint(lo+hi) >> 1); x.at(m).key < k {
				lo = m + 1
			} else {
				hi = m
			}
		}
		for i := lo; i < x.len(); i++ {
			if e := x.at(i); e.key != k || !yield(e.row) {
				return
			}
		}
	}
}

// st0 returns node row n's state before step 7: a folder kept for its
// children counts as deleted.
func st0(n *nodeRow) State {
	if st := n.state(); st != StateKept {
		return st
	}
	return StateDeleted
}

// delFolder reports whether node row r of x is a deleted folder.
func delFolder(x *Snapshot, r uint32) bool {
	if r <= rowRecovered || r >= x.nodes.len() {
		return false
	}
	n := x.nodes.at(r)
	return st0(n) == StateDeleted && n.kind() == format.NodeFolder
}

// placeIncremental runs 3.3 steps 7 to 9 again for s, which a merge made
// from prev by deriving the node rows in derived again (steps 1 to 6) and
// adding the rows from prev's count on, so that s's node rows, folder
// index, recShown, waits and multi are those place would give. It returns
// the node rows whose placement fields it changed, in ascending order.
func (s *Snapshot) placeIncremental(prev *Snapshot, derived map[uint32]bool) []uint32 {
	p := &incPlacer{
		prev: prev, s: s, d: make(map[uint32]bool, len(derived)), region: make(map[uint32]uint32),
		cand: make(map[uint32]bool), kept: make(map[uint32]bool), status: make(map[uint32]uint8),
	}
	for r := range derived {
		p.d[r] = true
	}
	for r := prev.nodes.len(); r < s.nodes.len(); r++ {
		p.d[r] = true
	}
	p.keptFolders()
	for _, r := range sortedRows(p.d) {
		p.join(r)
	}
	for _, c := range sortedRows(p.cand) {
		if c < prev.nodes.len() && p.kept[c] != (prev.nodes.at(c).state() == StateKept) {
			p.join(c)
		}
	}
	p.parentChanges()
	p.releases()
	p.cycles()
	p.statuses()
	return p.write()
}

// sortedRows returns the keys of m in ascending order, so that what a pass
// does never depends on a map's order.
func sortedRows[V any](m map[uint32]V) []uint32 {
	out := make([]uint32, 0, len(m))
	for r := range m {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

// keptNew reports whether deleted folder r is kept for its children in s:
// as step 7 now finds for a candidate, as before for any other.
func (p *incPlacer) keptNew(r uint32) bool {
	if p.cand[r] {
		return p.kept[r]
	}
	return p.s.nodes.at(r).state() == StateKept
}

// keptFolders runs step 7 (F-206) where it can change: it collects as
// candidates the deleted folders on the way up from the old and new
// placements, and the conflict copies' parents, of the rows derived again,
// and from those rows themselves when they are deleted folders, in prev and
// in s; and finds which candidates are kept: those a placement of a live
// node, or a conflict copy, names as its parent, and those a kept folder's
// placement names, the way up from each going through deleted folders
// only. A deleted folder no such way reaches keeps its state.
func (p *incPlacer) keptFolders() {
	prev, s := p.prev, p.s
	oldSeen, newSeen := make(map[uint32]bool), make(map[uint32]bool)
	up := func(x *Snapshot, f uint32, seen map[uint32]bool) {
		for delFolder(x, f) && !seen[f] {
			visit(f)
			seen[f], p.cand[f] = true, true
			kp, ok := x.small.kept[f]
			if !ok {
				return
			}
			f = kp.parent
		}
	}
	seeds := make(map[uint32]bool, len(p.d)) // parents the new live placements of rows derived again name
	from := func(x *Snapshot, r uint32, seen map[uint32]bool, newSeeds bool) {
		n := x.nodes.at(r)
		switch {
		case n.state() == StateLive:
			// A conflict copy's parent matters only when it is a deleted
			// folder, so copiesOf, which reads every head, runs only then.
			parents := []uint32{x.heads.at(n.winner).parent}
			near := false
			for h := n.head; h != 0; h = x.heads.at(h).next {
				if hr := x.heads.at(h); h != n.winner && hasPlacement(hr.kind()) && delFolder(x, hr.parent) {
					near = true
				}
			}
			if near {
				for _, h := range x.copiesOf(r) {
					parents = append(parents, x.heads.at(h).parent)
				}
			}
			for _, f := range parents {
				if newSeeds {
					seeds[f] = true
				}
				up(x, f, seen)
			}
		case delFolder(x, r):
			up(x, r, seen)
		}
	}
	for _, r := range sortedRows(p.d) {
		if r < prev.nodes.len() {
			from(prev, r, oldSeen, false)
		}
		from(s, r, newSeen, true)
	}
	var queue []uint32
	for _, c := range sortedRows(p.cand) {
		if delFolder(s, c) && (seeds[c] || p.supported(c)) {
			queue = append(queue, c)
		}
	}
	for len(queue) > 0 {
		c := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if p.kept[c] {
			continue
		}
		p.kept[c] = true
		if kp, ok := s.small.kept[c]; ok && kp.parent != c && p.cand[kp.parent] && delFolder(s, kp.parent) && !p.kept[kp.parent] {
			queue = append(queue, kp.parent)
		}
	}
}

// supported reports whether candidate c has a child that keeps it in s and
// that the merge did not derive again: a live node placed in c, a folder
// kept for its children placed in c that is no candidate, or a conflict
// copy placed in c. Such a child was rendered in prev, with c as its
// placement's parent.
func (p *incPlacer) supported(c uint32) bool {
	s := p.s
	found := false
	p.childrenPrev(c, func(y uint32) bool {
		if p.d[y] {
			return true
		}
		switch s.nodes.at(y).state() {
		case StateLive:
			found = true
		case StateKept:
			found = !p.cand[y]
		}
		return !found
	})
	if found {
		return true
	}
	for y := range p.nearOf(c) {
		if p.hasCopyIn(y, c) {
			return true
		}
	}
	return false
}

// nearOf returns the nodes of prev.multi that the call did not derive
// again and that are live in s with a head whose placement names row c as
// its parent: those alone can have a conflict copy in c. It reads every
// head of those nodes once in the call, to build near, so that a call that
// asks about many candidates does not read them for each (findings
// equivalence/waits-multi-scan-quadratic and hostile/placement-scans-waits).
func (p *incPlacer) nearOf(c uint32) iter.Seq[uint32] {
	if !p.nearIndexed {
		p.nearIndexed = true
		s := p.s
		for _, y := range p.prev.multi {
			if p.d[y] || s.nodes.at(y).state() != StateLive {
				continue
			}
			for h := s.nodes.at(y).head; h != 0; h = s.heads.at(h).next {
				visit(y)
				if hr := s.heads.at(h); hasPlacement(hr.kind()) {
					p.near.add(hr.parent, y)
				}
			}
		}
		p.near.sort(true)
	}
	return p.near.of(c)
}

// hasCopyIn reports whether live node row r of s has a conflict copy whose
// parent is row f. It finds r's copies once in the call (copiesOf reads
// every head of r), whatever the number of candidates r has a head in.
func (p *incPlacer) hasCopyIn(r, f uint32) bool {
	parents, ok := p.copyParents[r]
	if !ok {
		s := p.s
		for _, h := range s.copiesOf(r) {
			visit(r)
			parents = append(parents, s.heads.at(h).parent)
		}
		slices.Sort(parents)
		if p.copyParents == nil {
			p.copyParents = make(map[uint32][]uint32)
		}
		p.copyParents[r] = parents
	}
	_, found := slices.BinarySearch(parents, f)
	return found
}

// childrenPrev calls fn with each node row that prev rendered with x as its
// placement's parent, until fn returns false: the children x showed, the
// rows that waited with x as their parent or missing parent, and the rows
// shown in Recovered with x as their parent. It finds the last two in
// indexes of prev's lists, which it builds once in the call (findings
// equivalence/waits-multi-scan-quadratic and hostile/placement-scans-waits).
func (p *incPlacer) childrenPrev(x uint32, fn func(y uint32) bool) {
	prev := p.prev
	if x <= rowRecovered || x >= prev.nodes.len() {
		return
	}
	lo, hi := prev.folderSpan(x)
	for i := lo; i < hi; i++ {
		y := prev.folders.at(i).node
		visit(y)
		if !fn(y) {
			return
		}
	}
	p.indexWaitsPlaced()
	for y := range p.waitsPlaced.of(x) {
		visit(y)
		if !fn(y) {
			return
		}
	}
	p.indexRecovered()
	for y := range p.recPlaced.of(x) {
		visit(y)
		if !fn(y) {
			return
		}
	}
}

// prevWaits yields each node row that prev kept waiting, reporting each to
// the counting hook (visit) as it hands it out. It and prevRecovered are
// the only places this file reads prev's waiting rows or the rows prev
// showed in Recovered (TestStatusesReadWaitsOnce and
// TestChildrenPrevReadsListsOnce check the source), so the cost tests
// count every row any scan of those lists reads, whether or not the scan
// keeps it (finding tests/tests/statuses-cost-test-blind-to-prefix-scan).
func (p *incPlacer) prevWaits() iter.Seq[uint32] {
	return func(yield func(uint32) bool) {
		for _, y := range p.prev.waits {
			visit(y)
			if !yield(y) {
				return
			}
		}
	}
}

// prevRecovered yields each node row that prev showed directly in
// Recovered, reporting each to the counting hook as prevWaits does.
func (p *incPlacer) prevRecovered() iter.Seq[uint32] {
	return func(yield func(uint32) bool) {
		prev := p.prev
		lo, hi := prev.folderSpan(rowRecovered)
		for _, e := range prev.folders.appendRange(nil, lo, hi) {
			visit(e.node)
			if !yield(e.node) {
				return
			}
		}
	}
}

// indexWaitsPlaced builds waitsPlaced, reading prev.waits once.
func (p *incPlacer) indexWaitsPlaced() {
	if p.placedIndexed {
		return
	}
	p.placedIndexed = true
	prev := p.prev
	for y := range p.prevWaits() {
		if pv, ok := prev.placementOf(y); ok {
			p.waitsPlaced.add(pv.parent, y)
		}
	}
	p.waitsPlaced.sort(false)
}

// indexWaitsIn builds waitsIn, reading prev.waits once.
func (p *incPlacer) indexWaitsIn() {
	if p.inIndexed {
		return
	}
	p.inIndexed = true
	prev := p.prev
	for y := range p.prevWaits() {
		if n := prev.nodes.at(y); n.flags&nfOrphan == 0 {
			p.waitsIn.add(n.rparent, y)
		}
	}
	p.waitsIn.sort(false)
}

// indexRecovered builds recPlaced, reading the rows prev showed in
// Recovered once.
func (p *incPlacer) indexRecovered() {
	if p.recIndexed {
		return
	}
	p.recIndexed = true
	prev := p.prev
	for y := range p.prevRecovered() {
		if pv, ok := prev.placementOf(y); ok {
			p.recPlaced.add(pv.parent, y)
		}
	}
	p.recPlaced.sort(false)
}

// The blocks of the region's results (incPlacer.spots): the first two hold
// spotFirst results each, each block after them twice as many as the one
// before, up to spotBlock, and every later block spotBlock. So the room
// they keep past the region's rows is less than spotFirst results while
// the region holds fewer rows, less than the region's rows while the
// blocks grow, and less than spotBlock results after; and a merge whose
// region holds a few rows allocates spotFirst results, not a block of
// spotBlock, as finding E1's fix asks: with blocks of 1,024 results from
// the first, the placement of a merge that releases one root allocated
// 62,272 bytes, against 37,792 with these blocks and 37,888 with a result
// allocated for each row (TestReleaseModeSwitchAllocation). A first block
// of 16 results allocated 38,080 there, and 176 to 384 bytes more than a
// result for each row in seven of the nine merges of one record of the
// review's probe; with a first block of 4 those merges allocate no more
// than a result for each row did, but a file put into the root beside
// 2,000 orphan roots, up to 64 bytes more in the highest of three runs
// (finding small-merges-allocate-more of the review of the orphans
// placement; the main Claude session's decision J80 of 2026-12-26)
// [measured: the probe on 5e12f67 and on this code, the least of 20
// merges a run, three runs each, darwin/arm64, Go 1.26.0].
const (
	spotFirstLog = 2  // spotFirst is 1 << spotFirstLog
	spotBlockLog = 10 // spotBlock is 1 << spotBlockLog
	spotFirst    = 1 << spotFirstLog
	spotBlock    = 1 << spotBlockLog
)

// spotPlace returns the block of the region's result number i, counted
// from 0, and its place in that block.
func spotPlace(i uint32) (block, at uint32) {
	switch {
	case i < spotFirst:
		return 0, i
	case i < spotBlock:
		k := uint32(bits.Len32(i)) - 1 // 1<<k <= i < 2<<k: the block's first result and its size
		return k - spotFirstLog + 1, i - 1<<k
	}
	return i>>spotBlockLog + spotBlockLog - spotFirstLog, i & (spotBlock - 1)
}

// spot returns region row y's result, and whether y is in the region.
func (p *incPlacer) spot(y uint32) (*rspot, bool) {
	i, ok := p.region[y]
	if !ok {
		return nil, false
	}
	b, at := spotPlace(i)
	return &p.spots[b][at], true
}

// join adds node row y to the region, with how steps 7 and 8 place it in
// s before cycles are cut, and returns its result.
func (p *incPlacer) join(y uint32) *rspot {
	if rs, ok := p.spot(y); ok {
		return rs
	}
	visit(y)
	s := p.s
	i := uint32(len(p.region))
	b, at := spotPlace(i)
	if at == 0 {
		// A block starts: of spotFirst results first, then of as many as
		// the blocks before it hold, up to spotBlock.
		p.spots = append(p.spots, make([]rspot, min(max(i, spotFirst), spotBlock)))
	}
	rs := &p.spots[b][at]
	p.region[y] = i
	n := s.nodes.at(y)
	rs.kept = delFolder(s, y) && p.keptNew(y)
	if st0(n) != StateLive && !rs.kept {
		return rs
	}
	pv, ok := s.placementOf(y)
	if !ok {
		rs.how = howOrphan
		return rs
	}
	switch s.parentCase(y, pv.parent) {
	case caseRoot:
		rs.how = howRoot
	case caseRecovered:
		rs.how, rs.why = howRecovered, WhyParent
	case caseOrphan:
		rs.how = howOrphan
	default:
		rs.how, rs.edge = howFolder, pv.parent
	}
	return rs
}

// parentChanges adds to the region the children of each row derived again
// whose kind, or whether it is unknown (F-206), changed, since that changes
// how step 8 places them (F-207's cases).
func (p *incPlacer) parentChanges() {
	prev, s := p.prev, p.s
	for _, r := range sortedRows(p.d) {
		if r >= prev.nodes.len() {
			continue
		}
		o, n := prev.nodes.at(r), s.nodes.at(r)
		if (st0(o) == StateUnknown) == (st0(n) == StateUnknown) && o.kind() == n.kind() {
			continue
		}
		p.copies = true
		p.childrenPrev(r, func(y uint32) bool {
			p.join(y)
			return true
		})
	}
}

// releases adds to the region the rows of the nodes one of whose orphan
// roots the release state releases or no longer releases (the main Claude
// session's decision G1 of 2026-12-15). In one mode, those are roots that
// one of the two sets names: a pass over each set, sorting neither, finds
// those whose release changed, which it joins in the order of compareRoots,
// so that what it does never depends on a map's order. When the mode
// changed, any orphan root of prev may have changed: it walks prev's node
// rows, as OrphanRootsAfter does, and joins each row one of whose roots
// changed, building no set of them. A row the merge derived again, or
// added, is in the region already, and a root that prev does not hold is
// one of those rows', or of a child's of a node whose kind or whether it is
// unknown changed (parentChanges).
func (p *incPlacer) releases() {
	prev, s := p.prev, p.s
	if prev.small.releaseAllBut != s.small.releaseAllBut {
		var mine []Root
		for r := uint32(rowRecovered + 1); r < prev.nodes.len(); r++ {
			if p.d[r] {
				continue
			}
			mine = prev.rootsOf(r, mine[:0])
			for _, rt := range mine {
				if prev.releases(rt) != s.releases(rt) {
					p.copies = true
					p.join(r)
					break
				}
			}
		}
		return
	}
	var changed []Root
	for rt := range prev.small.release {
		if prev.releases(rt) != s.releases(rt) {
			changed = append(changed, rt)
		}
	}
	for rt := range s.small.release {
		if _, both := prev.small.release[rt]; !both && prev.releases(rt) != s.releases(rt) {
			changed = append(changed, rt)
		}
	}
	slices.SortFunc(changed, compareRoots)
	for _, rt := range changed {
		p.copies = true
		if r, ok := s.nodeRowOf(rt.Node); ok {
			p.join(r)
		}
	}
}

// compareRoots orders orphan roots by node id, then by the parent id that
// holds them back, as the cache writes the release set.
func compareRoots(a, b Root) int {
	return cmp.Or(bytes.Compare(a.Node[:], b.Node[:]), bytes.Compare(a.Missing[:], b.Missing[:]))
}

// cur returns row x's result in s before statuses: the region's, or what
// prev stored, which is s's for a row outside the region.
func (p *incPlacer) cur(x uint32) spot {
	if rs, ok := p.spot(x); ok {
		return rs.spot
	}
	return p.s.spotOf(x)
}

// cycles runs step 8's case 5 (F-208) where it can change. A cycle that
// holds no row of the region is as it was, with the same edge unused. So
// it walks up from each row of the region with a folder edge: in prev's
// edges, where a cycle through a row of the region has members whose cut
// may end, and in s's, where each cycle through a row of the region
// leaves its latest edge unused. Every member of either joins the region;
// a row of the region on no cycle of s is not cut. The walks of each pass
// share one cycleWalk, so that each row is walked once in a pass, as in
// the full pass's cycles, and not once for each row below it (findings
// equivalence/deep-chain-quadratic and hostile/deep-chain-walks). The
// cycles are disjoint, since each folder has one edge, so a cycle found
// from a row not on it holds a row of the region only if it held one when
// the pass began, and is the one that row's own walk would have found.
func (p *incPlacer) cycles() {
	prev := p.prev
	oldEdge := func(x uint32) (uint32, bool) {
		if x >= prev.nodes.len() {
			return 0, false
		}
		sp := prev.spotOf(x)
		return sp.edge, sp.how == howFolder
	}
	newEdge := func(x uint32) (uint32, bool) {
		sp := p.cur(x)
		return sp.edge, sp.how == howFolder
	}
	old := cycleWalk{edge: oldEdge, hint: len(p.region)}
	for _, y := range sortedRows(p.region) {
		if y >= prev.nodes.len() {
			continue
		}
		if cyc := old.from(y); p.holdsRegion(cyc) {
			for _, x := range cyc {
				p.join(x)
			}
		}
	}
	cur := cycleWalk{edge: newEdge, hint: len(p.region)}
	for _, y := range sortedRows(p.region) {
		if rs, _ := p.spot(y); rs.how != howFolder {
			continue
		}
		cyc := cur.from(y)
		if !p.holdsRegion(cyc) {
			continue
		}
		cut := cyc[0]
		for _, x := range cyc[1:] {
			if p.later(x, cut) > 0 {
				cut = x
			}
		}
		for _, x := range cyc {
			p.join(x).cut = x == cut
		}
	}
}

// holdsRegion reports whether a row of rows is in the region.
func (p *incPlacer) holdsRegion(rows []uint32) bool {
	for _, x := range rows {
		if _, ok := p.region[x]; ok {
			return true
		}
	}
	return false
}

// cycleWalk finds the cycles of a pass's folder edges, edge giving each
// row's, with one colouring that every walk of the pass shares: a walk
// ends at a row with no edge or at a row it met before, its own or an
// earlier walk's, so the pass walks each row once.
type cycleWalk struct {
	edge func(uint32) (uint32, bool)
	// at holds, for each row a walk met, its place on the path of the walk
	// going on, or walkEnded once that walk ended.
	at   map[uint32]int32
	path []uint32
	// hint is the room at is made with: the region's rows, about as many
	// as the pass's walks meet.
	hint int
}

// walkEnded marks a row met by a walk that has ended.
const walkEnded = -1

// from walks up the edges from row y and returns the rows of the cycle it
// closes, in the order walked, or nil when it closes none: when it meets a
// row an earlier walk met, any cycle above that row was found then.
func (w *cycleWalk) from(y uint32) []uint32 {
	if w.at == nil {
		w.at = make(map[uint32]int32, w.hint)
	}
	w.path = w.path[:0]
	var cyc []uint32
	for x := y; ; {
		if i, met := w.at[x]; met {
			if i != walkEnded {
				cyc = slices.Clone(w.path[i:])
			}
			break
		}
		visit(x)
		w.at[x] = int32(len(w.path))
		w.path = append(w.path, x)
		next, ok := w.edge(x)
		if !ok {
			break
		}
		x = next
	}
	for _, x := range w.path {
		w.at[x] = walkEnded
	}
	return cyc
}

// later compares the versions that place rows a and b in step 6's order
// (F-205), as the full pass's later does.
func (p *incPlacer) later(a, b uint32) int {
	va, _ := p.s.placementOf(a)
	vb, _ := p.s.placementOf(b)
	return versionOrder(va.written, &va.id, vb.written, &vb.id)
}

// statusOf returns row x's status in s: shown or waiting, from the top of
// its edges, which no longer form a cycle (F-207, F-208).
func (p *incPlacer) statusOf(x uint32) uint8 {
	var path []uint32
	var st uint8
	for steps := uint32(0); ; steps++ {
		if steps > p.s.nodes.len() {
			panic(fmt.Sprintf("tree: incremental placement: the edges above node row %d form a cycle", x))
		}
		if rs, ok := p.spot(x); ok && rs.statusSet {
			st = rs.status
			break
		}
		if v, ok := p.status[x]; ok {
			st = v
			break
		}
		path = append(path, x)
		sp := p.cur(x)
		if sp.how == howFolder && !sp.cut {
			visit(sp.edge)
			x = sp.edge
			continue
		}
		switch sp.how {
		case howNone:
			st = statusUnknown
		case howOrphan:
			st = statusWaits
			if p.s.releases(p.s.rootOf(x)) {
				st = statusShown
			}
		default:
			st = statusShown
		}
		break
	}
	for _, y := range path {
		if rs, ok := p.spot(y); ok {
			rs.status, rs.statusSet = st, true
		} else {
			p.status[y] = st
		}
	}
	return st
}

// statuses gives every row of the region its status, and joins to the
// region the rows below a row whose status changed: the children prev
// showed in it, or that waited in it, recursively.
func (p *incPlacer) statuses() {
	prev := p.prev
	oldStatus := func(y uint32) uint8 {
		if y >= prev.nodes.len() {
			return statusUnknown
		}
		return prev.spotOf(y).status
	}
	var queue []uint32
	for _, y := range sortedRows(p.region) {
		if p.statusOf(y) != oldStatus(y) {
			queue = append(queue, y)
		}
	}
	for len(queue) > 0 {
		f := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if f >= prev.nodes.len() {
			continue
		}
		var kids []uint32
		if prev.shown(f) {
			lo, hi := prev.folderSpan(f)
			for i := lo; i < hi; i++ {
				kids = append(kids, prev.folders.at(i).node)
			}
		} else if prev.nodes.at(f).flags&nfWaits != 0 {
			// The rows that waited in f, from the index of prev.waits
			// that the call builds once (findings
			// equivalence/waits-multi-scan-quadratic and
			// hostile/placement-scans-waits).
			p.indexWaitsIn()
			kids = slices.AppendSeq(kids, p.waitsIn.of(f))
		}
		for _, y := range kids {
			visit(y)
			if _, ok := p.region[y]; ok {
				continue
			}
			p.join(y)
			delete(p.status, y)
			if p.statusOf(y) != oldStatus(y) {
				queue = append(queue, y)
			}
		}
	}
}

// write stores the region's results and names again every folder whose
// shown children changed: each row's state, rendered parent, suffix and
// placement flags, the folder index's entries, recShown, waits and multi,
// and Recovered's name when the names shown in the root changed (finding
// hostile/recovered-name-per-stat). It returns the rows it changed, in
// ascending order: a slice of them, made at its own length, in place of a
// map, which held 2.29 MiB at the 200,000 rows of the orphans case's
// release merge where the slice holds 0.77 (finding D2; decision J79).
func (p *incPlacer) write() []uint32 {
	prev, s := p.prev, p.s
	rows := sortedRows(p.region)
	var removes []folderEntry
	adds := make([]folderEntry, 0, len(rows))
	// touched holds the folders named again, few beside the region's rows,
	// so it is made with no room for a row each, which held 2.27 MiB at
	// the 200,000 rows of the orphans case's release merge for the two
	// folders it named again (finding D5; decision J79).
	touched := make(map[uint32]bool)
	for _, y := range rows {
		rs, _ := p.spot(y)
		n := s.nodes.at(y)
		how, why := rs.how, rs.why
		if rs.cut {
			how, why = howRecovered, WhyCycle
		}
		status := rs.status
		if rs.how == howNone {
			status = statusUnknown
		}
		flags, rparent := placedFields(how, why, rs.edge, status)
		rs.flags = flags | n.flags&^(nfState|nfPlaced) | uint16(stateAfter(n, rs.kept))
		rs.rparent = rparent
		shown := rs.how != howNone && status == statusShown
		was := y < prev.nodes.len() && prev.shown(y)
		var oldName, newName string
		var oldE, newE folderEntry
		if was {
			oldName = prev.storedName(y)
			oldE = folderEntry{folder: prev.nodes.at(y).rparent, node: y, hash: keyHash(collisionKey(oldName))}
		}
		if shown {
			newName = s.storedName(y)
			newE = folderEntry{folder: rparent, node: y, hash: oldE.hash}
			if !was || newName != oldName {
				newE.hash = keyHash(collisionKey(newName))
			}
		}
		switch {
		case was && shown && oldE == newE:
			if newName != oldName || prev.psinceOf(y) != s.psinceOf(y) {
				touched[newE.folder] = true
			}
		default:
			if was {
				removes = append(removes, oldE)
				touched[oldE.folder] = true
			}
			if shown {
				adds = append(adds, newE)
				touched[newE.folder] = true
			}
		}
		if shown {
			rs.suffix = n.suffix // kept unless its folder is named again
		}
	}
	slices.SortFunc(removes, s.folderEntryCompare)
	slices.SortFunc(adds, s.folderEntryCompare)
	s.folders.apply(removes, adds, s.folderEntryCompare)

	suffixes := make(map[uint32]uint8)
	// moved holds the entries whose node starts or stops showing with a
	// suffix: the index keeps each hash's nodes that show with none first
	// (folderEntryCompare), so each leaves the place its node row's suffix
	// gives it before the node rows change, and takes the place its new
	// suffix gives it after.
	var moved []folderEntry
	for _, f := range sortedRows(touched) {
		es := s.folderEntries(f)
		named := make(map[uint32]uint8)
		nameFolder(s, es, nil, func(r uint32, k uint8) { named[r] = k })
		for _, e := range es {
			visit(e.node)
			k, was := named[e.node], s.nodes.at(e.node).suffix
			if (k == 0) != (was == 0) {
				moved = append(moved, e)
			}
			if rs, ok := p.spot(e.node); ok {
				rs.suffix = k
			} else if k != was {
				suffixes[e.node] = k
			}
		}
	}
	slices.SortFunc(moved, s.folderEntryCompare)
	s.folders.apply(moved, nil, s.folderEntryCompare)

	changed := func(y uint32) (*rspot, bool) {
		rs, _ := p.spot(y)
		n := s.nodes.at(y)
		return rs, n.flags != rs.flags || n.rparent != rs.rparent || n.suffix != rs.suffix
	}
	nw := len(suffixes)
	for _, y := range rows {
		if _, ok := changed(y); ok {
			nw++
		}
	}
	// The rows whose suffix alone changed are outside the region, so none
	// is written twice.
	written := make([]uint32, 0, nw)
	for _, y := range rows {
		if rs, ok := changed(y); ok {
			m := s.nodes.mut(y)
			m.flags, m.rparent, m.suffix = rs.flags, rs.rparent, rs.suffix
			written = append(written, y)
		}
	}
	for _, y := range sortedRows(suffixes) {
		s.nodes.mut(y).suffix = suffixes[y]
		written = append(written, y)
	}
	slices.Sort(written)
	slices.SortFunc(moved, s.folderEntryCompare)
	s.folders.apply(nil, moved, s.folderEntryCompare)
	if touched[rowRoot] {
		// Recovered's name depends only on the names shown in the root
		// (F-210), which change only in a folder named again.
		s.recName = s.recoveredName()
	}
	p.lists()
	p.recovered()
	return written
}

// lists keeps waits and multi: the region's rows join or leave waits by
// their new flags, and the rows derived again join or leave multi by their
// head counts.
func (p *incPlacer) lists() {
	s := p.s
	s.waits = updateList(s.waits, p.region, func(r uint32) bool { return s.nodes.at(r).flags&nfWaits != 0 })
	s.multi = updateList(s.multi, p.d, func(r uint32) bool { return s.nodes.at(r).nheads >= 2 })
}

// updateList returns list, a sorted list of node rows, with each row of
// rows in it when in says so and out of it otherwise: list itself when no
// row changes, or else a new list made at its own length. It reads the
// keys of rows where they are, so that lists passes it the region itself:
// a copy of the region as a map held 2.34 MiB at the 200,000 rows of the
// orphans case's release merge (finding D1); and the new list holds no
// array of the old one's length: the copy it was cut down from kept
// 200,000 slots for 2 rows in that merge's snapshot, 0.77 MiB, until its
// waiting rows next changed (finding D6; decision J79).
func updateList[V any](list []uint32, rows map[uint32]V, in func(r uint32) bool) []uint32 {
	n, changed := len(list), false
	for r := range rows {
		_, has := slices.BinarySearch(list, r)
		switch now := in(r); {
		case has && !now:
			n, changed = n-1, true
		case !has && now:
			n, changed = n+1, true
		}
	}
	if !changed {
		return list
	}
	out := make([]uint32, 0, n)
	for _, r := range list {
		if _, ok := rows[r]; !ok {
			out = append(out, r)
		}
	}
	for r := range rows {
		if in(r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// recovered finds recShown again: whether a node or a conflict copy shows
// directly in Recovered (F-210). The copies of nodes not derived again can
// change only when a copy's parent changed kind or a release changed, so
// it scans every node with two or more heads only then, or when Recovered
// showed before, since a copy of such a node may hold it.
func (p *incPlacer) recovered() {
	s, prev := p.s, p.prev
	if lo, hi := s.folderSpan(rowRecovered); hi > lo {
		s.recShown = true
		return
	}
	var roots rootMemo
	inRecovered := func(r uint32) bool {
		for _, h := range s.copiesOf(r) {
			if c := s.copyView(r, h, &roots); c.Shown && c.InRecovered {
				return true
			}
		}
		return false
	}
	for _, r := range sortedRows(p.d) {
		if s.nodes.at(r).nheads >= 2 && inRecovered(r) {
			s.recShown = true
			return
		}
	}
	if !p.copies && !prev.recShown {
		s.recShown = false
		return
	}
	s.recShown = false
	for _, r := range s.multi {
		visit(r)
		if !p.d[r] && inRecovered(r) {
			s.recShown = true
			return
		}
	}
}
