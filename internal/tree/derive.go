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

// derived is what 3.3 steps 1 to 6 give for one node, derived from all its
// rows (layout 3.1).
type derived struct {
	// recs are the node's distinct records (step 1), in ascending byte
	// order of id. cbase holds every version's counted bases, as indexes
	// into recs, by range.
	recs  []drec
	cbase []int32

	state   State
	kind    format.NodeKind // the winner's, or for a deleted node its latest version's other than a delete
	void    bool            // its discards are void (F-203)
	waiting bool            // the winner's content waits (F-202)
	heads   []int32         // the recs that are heads (F-201), ascending
	winner  int32           // the winner's representative, or -1
	kept    int32           // a deleted node's kept placement (F-206), or -1

	pending         []namedID // ids bases name that no version of the node has
	waitingDiscards []namedID // targets of discards that no version of the node has
	holders         []extraHolder
}

// drec is one distinct record of a node.
type drec struct {
	row     int32 // its canonical row in the rowSet: the one its Home reads
	version bool  // a version: a put, a delete, or a move whose chain reaches no delete
	// content is, for a put, itself; for a move that is a version, the put
	// whose content it takes, or -1 while that content waits (F-202); for
	// a delete or a record that is no version, -1.
	content   int32
	cbase     int32 // its counted bases: derived.cbase[cbase : cbase+ncbase]
	ncbase    int32
	head      bool
	discarded bool  // a head that an applied discard names
	slot      Slot  // step 6
	rep       int32 // a kept head's group representative, or -1
	psince    int64 // placement-since (step 9's input)
}

// namedID is an id that a version or discard names.
type namedID struct {
	id format.VersionID // the id named
	by format.VersionID // the version or discard that names it
}

// extraHolder is a segment's copy of a record other than its Home.
type extraHolder struct {
	id         format.VersionID
	seg, index uint32
}

// later compares recs a and b of d in step 6's order (F-205): written time
// as a signed integer, then version id as an unsigned number. It returns
// +1 when a is the later.
func (d *derived) later(rs *rowSet, a, b int32) int {
	return laterOf(&rs.rows[d.recs[a].row], &rs.rows[d.recs[b].row])
}

// laterOf compares two rows in step 6's order.
func laterOf(a, b *row) int { return versionOrder(a.written, &a.id, b.written, &b.id) }

// versionOrder is the order of versions (F-205, M2-D4): by written time as
// a signed integer, then by version id as an unsigned number. It returns
// +1 when the first is the later. Every comparison of versions uses it.
func versionOrder(wa int64, a *format.VersionID, wb int64, b *format.VersionID) int {
	if c := cmp.Compare(wa, wb); c != 0 {
		return c
	}
	return bytes.Compare(a[:], b[:])
}

// deriveNode runs 3.3 steps 1 to 6 for one node from all its rows, in rs,
// in any order and with duplicates: the Builder runs it once per node, and
// the incremental merge's slow path runs it again on a node it must derive
// from scratch (layout 3.1, 5; L-9). refused holds the refused versions of
// this node only, with their base ids (F-200 as condition LR-6 amends it).
// segID gives a segment row's object id, which orders a record's holders.
//
// It reads nothing outside the node: a base or a discard target that is
// not a version of the node is a pending name or a waiting discard, which
// gives the tree a fresh merge gives (layout 3.1, decision L-4). Step 3 runs
// between step 2's replacement and its counting, since a base counts only
// when it names a version, and whether a move is one is step 3's to say.
func deriveNode(rs *rowSet, refused map[format.VersionID][]format.VersionID, segID func(uint32) wire.ObjectID) *derived {
	return deriveSeeded(rs, refused, segID, nil)
}

// seed is what the incremental merge's fast path knows from memory of one
// head of a node: its placement-since, which its counted bases, rows not
// in the set it derives from, gave it; and whether an applied discard
// targets it, which only holds for a node whose discards are not void
// (layout 3.1).
type seed struct {
	psince   int64
	targeted bool
}

// deriveSeeded is deriveNode over a set that, for the fast path, holds a
// node's current heads (with, for a move head, a put holding the content
// it inherits) and its new rows, not all its rows: each head whose id
// seeds names keeps the placement-since its seed gives, and counts as a
// discard's target when its seed says so. With no seeds it is deriveNode.
func deriveSeeded(rs *rowSet, refused map[format.VersionID][]format.VersionID, segID func(uint32) wire.ObjectID, seeds map[format.VersionID]seed) *derived {
	d := &derived{winner: -1, kept: -1}
	if len(rs.rows) == 0 {
		return d
	}
	dv := &deriving{d: d, rs: rs, refused: refused, seeds: seeds}
	dv.step1(segID)
	dv.resolveBases()
	dv.step3()
	dv.step2()
	dv.step4()
	dv.step5()
	dv.placementSince()
	dv.step6()
	return d
}

// deriving is the working state of one deriveNode call.
type deriving struct {
	d       *derived
	rs      *rowSet
	refused map[format.VersionID][]format.VersionID
	seeds   map[format.VersionID]seed
	// bases holds each rec's base ids after step 2's replacement through
	// the refused versions, or a discard's target.
	bases [][]format.VersionID
	// targeted marks the versions that a discard names and would apply to.
	targeted []bool
}

func (dv *deriving) row(x int32) *row { return &dv.rs.rows[dv.d.recs[x].row] }

// find returns the rec whose id is id, or -1.
func (dv *deriving) find(id format.VersionID) int32 {
	recs := dv.d.recs
	i, ok := slices.BinarySearchFunc(recs, id, func(r drec, id format.VersionID) int {
		return bytes.Compare(dv.rs.rows[r.row].id[:], id[:])
	})
	if !ok {
		return -1
	}
	return int32(i)
}

// step1 keeps one record per id (F-199): equal ids are equal bytes, so the
// copies are one version, read from the holding segment with the smallest
// object id, then the smallest record index; the other holders are kept
// for removal.
func (dv *deriving) step1(segID func(uint32) wire.ObjectID) {
	rs, d := dv.rs, dv.d
	order := make([]int32, len(rs.rows))
	for i := range order {
		order[i] = int32(i)
	}
	slices.SortFunc(order, func(a, b int32) int {
		ra, rb := &rs.rows[a], &rs.rows[b]
		if c := bytes.Compare(ra.id[:], rb.id[:]); c != 0 {
			return c
		}
		return holderCompare(rs, ra, rb, segID)
	})
	for i := 0; i < len(order); {
		first := &rs.rows[order[i]]
		d.recs = append(d.recs, drec{row: order[i], content: -1, rep: -1})
		seg, index := first.seg, first.index
		j := i + 1
		for ; j < len(order) && rs.rows[order[j]].id == first.id; j++ {
			r := &rs.rows[order[j]]
			if r.seg != seg || r.index != index {
				d.holders = append(d.holders, extraHolder{id: r.id, seg: r.seg, index: r.index})
				seg, index = r.seg, r.index
			}
		}
		i = j
	}
}

// holderCompare orders two copies of one record: by their segment's object
// id, then their record index, then their contents, which equal ids make
// equal but which a test may set apart.
func holderCompare(rs *rowSet, a, b *row, segID func(uint32) wire.ObjectID) int {
	if a.seg != b.seg {
		sa, sb := segID(a.seg), segID(b.seg)
		if c := bytes.Compare(sa[:], sb[:]); c != 0 {
			return c
		}
	}
	if c := cmp.Compare(a.index, b.index); c != 0 {
		return c
	}
	return cmp.Or(
		cmp.Compare(a.kind, b.kind), cmp.Compare(a.nodeKind, b.nodeKind), cmpBool(a.exec, b.exec),
		cmp.Compare(a.written, b.written), cmp.Compare(a.modified, b.modified), cmp.Compare(a.size, b.size),
		placementCompare(rs, a, b),
		slices.CompareFunc(rs.refs(a), rs.refs(b), func(x, y format.VersionID) int { return bytes.Compare(x[:], y[:]) }),
		slices.CompareFunc(rs.chunkList(a), rs.chunkList(b), func(x, y chunkEntry) int {
			ox, oy := rs.objectOf(&x), rs.objectOf(&y)
			return cmp.Or(bytes.Compare(x.id[:], y.id[:]), cmp.Compare(x.loc, y.loc), cmp.Compare(x.plain, y.plain),
				cmp.Compare(x.offset, y.offset), bytes.Compare(ox[:], oy[:]))
		}),
	)
}

// placementCompare orders two rows by parent id and name, a row without
// placement first.
func placementCompare(rs *rowSet, a, b *row) int {
	pa, pb := hasPlacement(a.kind), hasPlacement(b.kind)
	if !pa || !pb {
		return cmpBool(pa, pb)
	}
	return cmp.Or(bytes.Compare(rs.parents[a.parent][:], rs.parents[b.parent][:]), cmp.Compare(rs.names[a.name], rs.names[b.name]))
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// resolveBases runs step 2's replacement for every rec: each base id that
// names a refused version of this node that is not present is replaced by
// that version's own base ids, and so on, a visited set ending any loop
// (F-200; R7-16). A record of this node of any kind with the id makes it
// present. A discard's "bases" are its target, never replaced.
func (dv *deriving) resolveBases() {
	d, rs := dv.d, dv.rs
	dv.bases = make([][]format.VersionID, len(d.recs))
	for x := range d.recs {
		r := &rs.rows[d.recs[x].row]
		raw := rs.refs(r)
		if r.kind == format.KindDiscard || !dv.replaces(raw) {
			dv.bases[x] = raw
			continue
		}
		var out []format.VersionID
		visited := make(map[format.VersionID]bool)
		stack := slices.Clone(raw)
		slices.Reverse(stack)
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if b, ok := dv.refused[id]; ok && dv.find(id) < 0 {
				if !visited[id] {
					visited[id] = true
					for i := len(b) - 1; i >= 0; i-- {
						stack = append(stack, b[i])
					}
				}
				continue
			}
			out = append(out, id)
		}
		slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		dv.bases[x] = slices.Compact(out)
	}
}

// replaces reports whether some id of ids names a refused version of this
// node that is not present.
func (dv *deriving) replaces(ids []format.VersionID) bool {
	if len(dv.refused) == 0 {
		return false
	}
	for _, id := range ids {
		if _, ok := dv.refused[id]; ok && dv.find(id) < 0 {
			return true
		}
	}
	return false
}

// The content a move's chain reaches, besides a put's rec (F-202).
const (
	contentWaits   = -1 // the chain reaches an id that is no record of the node, or no id
	contentDeleted = -2 // the chain reaches a delete
)

// step3 follows each move's chain through moves to a put (F-202, with
// decision L-4): at each step the base ids, after step 2's replacement,
// that name a put, move or delete of this node are the candidates, and the
// latest of them is followed. A chain that reaches a delete makes the move
// no version; one that reaches no candidate, or loops, which only records
// no writer can make give, makes a version whose content waits.
func (dv *deriving) step3() {
	d := dv.d
	const (
		unseen = iota
		walking
		done
	)
	state := make([]uint8, len(d.recs))
	for x := range d.recs {
		switch dv.row(int32(x)).kind {
		case format.KindPut:
			d.recs[x].content, state[x] = int32(x), done
		case format.KindDelete:
			d.recs[x].content, state[x] = contentDeleted, done
		}
	}
	var path []int32
	for x := range d.recs {
		path = path[:0]
		cur := int32(x)
		var result int32
		for {
			if state[cur] == done {
				result = d.recs[cur].content
				break
			}
			if state[cur] == walking || dv.row(cur).kind != format.KindMove {
				result = contentWaits
				break
			}
			state[cur] = walking
			path = append(path, cur)
			next := int32(-1)
			for _, id := range dv.bases[cur] {
				if y := dv.find(id); y >= 0 && isVersionKind(dv.row(y).kind) && (next < 0 || dv.d.later(dv.rs, y, next) > 0) {
					next = y
				}
			}
			if next < 0 {
				result = contentWaits
				break
			}
			cur = next
		}
		for _, p := range path {
			d.recs[p].content, state[p] = result, done
		}
	}
	for x := range d.recs {
		k, rec := dv.row(int32(x)).kind, &d.recs[x]
		rec.version = k == format.KindPut || k == format.KindDelete ||
			k == format.KindMove && rec.content != contentDeleted
		if rec.content < 0 {
			rec.content = -1
		}
	}
}

// step2 finds each version's counted bases (F-200): the ids, after the
// replacement, that name another version of this node. Any other id is a
// pending name: another node's version, a record that is no version, or an
// id no record has, which counts only once a version of this node with
// that id is present (layout 3.1, condition LR-11).
func (dv *deriving) step2() {
	d := dv.d
	for x := range d.recs {
		if !d.recs[x].version {
			continue
		}
		start := int32(len(d.cbase))
		self := dv.row(int32(x)).id
		for _, id := range dv.bases[x] {
			if id == self {
				continue
			}
			if y := dv.find(id); y >= 0 && d.recs[y].version {
				d.cbase = append(d.cbase, y)
			} else {
				d.pending = append(d.pending, namedID{id: id, by: self})
			}
		}
		cb := d.cbase[start:]
		slices.Sort(cb)
		d.cbase = append(d.cbase[:start], slices.Compact(cb)...)
		d.recs[x].cbase, d.recs[x].ncbase = start, int32(len(d.cbase))-start
	}
}

// counted returns rec x's counted bases.
func (d *derived) counted(x int32) []int32 {
	r := &d.recs[x]
	return d.cbase[r.cbase : r.cbase+r.ncbase]
}

// step4 finds the heads (F-201): the versions that no counted base of
// another version of the node names. A delete can be a head.
func (dv *deriving) step4() {
	d := dv.d
	named := make([]bool, len(d.recs))
	for x := range d.recs {
		for _, y := range d.counted(int32(x)) {
			named[y] = true
		}
	}
	for x := range d.recs {
		if d.recs[x].version && !named[x] {
			d.recs[x].head = true
			d.heads = append(d.heads, int32(x))
		}
	}
}

// step5 applies the discards (F-203): a discard applies to a version of its
// node that is not a delete; one whose target is a delete or all zero bytes
// is inert; one whose target is no version of the node waits, which also
// covers another node's version (layout 3.1). If the applied discards'
// targets include every head that is not a delete, none applies and the
// node's discards are void.
func (dv *deriving) step5() {
	d := dv.d
	dv.targeted = make([]bool, len(d.recs))
	for x := range d.recs {
		r := dv.row(int32(x))
		if r.kind != format.KindDiscard {
			continue
		}
		target := dv.bases[x][0]
		switch y := dv.find(target); {
		case target == format.VersionID{}:
		case y < 0 || !d.recs[y].version:
			d.waitingDiscards = append(d.waitingDiscards, namedID{id: target, by: r.id})
		case dv.row(y).kind == format.KindDelete:
		default:
			dv.targeted[y] = true
		}
	}
	for x := range d.recs {
		if sd, ok := dv.seeds[dv.row(int32(x)).id]; ok && sd.targeted {
			dv.targeted[x] = true
		}
	}
	live, hit := 0, 0
	for _, h := range d.heads {
		if dv.row(h).kind != format.KindDelete {
			live++
			if dv.targeted[h] {
				hit++
			}
		}
	}
	d.void = live > 0 && hit == live
	for _, h := range d.heads {
		d.recs[h].discarded = !d.void && dv.targeted[h] && dv.row(h).kind != format.KindDelete
	}
}

// placementSince gives each version its placement-since (3.3 step 9,
// F-209): its written time, unless it has counted bases with the same
// parent id and name, when it is the smallest placement-since among them,
// never its own written time, which a writer whose clock ran behind may
// have set below them. A loop of bases, which only records no writer can
// make give, is cut where the walk meets it.
func (dv *deriving) placementSince() {
	d := dv.d
	const (
		unseen = iota
		walking
		done
	)
	state := make([]uint8, len(d.recs))
	samePlace := func(x, y int32) bool {
		a, b := dv.row(x), dv.row(y)
		return hasPlacement(a.kind) && hasPlacement(b.kind) && a.parent == b.parent && a.name == b.name
	}
	for x := range d.recs {
		if sd, ok := dv.seeds[dv.row(int32(x)).id]; ok {
			d.recs[x].psince, state[x] = sd.psince, done
		}
	}
	var stack []int32
	for x := range d.recs {
		if !d.recs[x].version || state[x] != unseen {
			continue
		}
		stack = append(stack[:0], int32(x))
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			switch state[top] {
			case unseen:
				state[top] = walking
				for _, y := range d.counted(top) {
					if state[y] == unseen && samePlace(top, y) {
						stack = append(stack, y)
					}
				}
			case walking:
				stack = stack[:len(stack)-1]
				ps, found := dv.row(top).written, false
				for _, y := range d.counted(top) {
					if state[y] == done && samePlace(top, y) && (!found || d.recs[y].psince < ps) {
						ps, found = d.recs[y].psince, true
					}
				}
				d.recs[top].psince, state[top] = ps, done
			default:
				stack = stack[:len(stack)-1]
			}
		}
	}
}

// member returns what step 6 reads of head x.
func (dv *deriving) member(x int32) groupMember {
	rec, r := &dv.d.recs[x], dv.row(x)
	m := groupMember{id: r.id, written: r.written, kind: r.kind, discarded: rec.discarded}
	if hasPlacement(r.kind) {
		m.parent, m.name = dv.rs.parents[r.parent], dv.rs.names[r.name]
	}
	switch {
	case r.kind == format.KindDelete:
	case rec.content < 0:
		m.waiting = true
	default:
		src := dv.row(rec.content)
		m.nodeKind, m.size, m.exec = src.nodeKind, src.size, src.exec
		for _, c := range dv.rs.chunkList(src) {
			m.chunks = append(m.chunks, chunkKey{id: c.id, plain: c.plain})
		}
	}
	return m
}

// step6 groups the kept heads and finds the winner (F-204, F-205), and
// gives the node its state and kind (F-206, F-207): live with a kept head;
// deleted when every head is a delete, with the kind of its latest version
// other than a delete and the version that would place it as a folder
// kept for its children; and unknown, not shown, with no version, or with
// versions but no head, which only a loop of bases can give.
func (dv *deriving) step6() {
	d := dv.d
	ms := make([]groupMember, len(d.heads))
	for i, h := range d.heads {
		ms[i] = dv.member(h)
	}
	slots := make([]Slot, len(ms))
	reps := make([]int, len(ms))
	winner := groupHeads(ms, slots, reps)
	for i, h := range d.heads {
		d.recs[h].slot = slots[i]
		if reps[i] >= 0 {
			d.recs[h].rep = d.heads[reps[i]]
		}
	}
	switch {
	case winner >= 0:
		d.state, d.winner = StateLive, d.heads[winner]
		d.kind, d.waiting = ms[winner].nodeKind, ms[winner].waiting
	case len(d.heads) > 0:
		d.state = StateDeleted
		latest := int32(-1)
		for x := range d.recs {
			if d.recs[x].version && dv.row(int32(x)).kind != format.KindDelete && (latest < 0 || d.later(dv.rs, int32(x), latest) > 0) {
				latest = int32(x)
			}
		}
		if latest >= 0 && d.recs[latest].content >= 0 {
			d.kind = dv.row(d.recs[latest].content).nodeKind
		}
		for _, h := range d.heads {
			for _, y := range d.counted(h) {
				if dv.row(y).kind != format.KindDelete && (d.kept < 0 || d.later(dv.rs, y, d.kept) > 0) {
					d.kept = y
				}
			}
		}
	}
}

// groupMember is what step 6 reads of one head.
type groupMember struct {
	id        format.VersionID
	written   int64
	kind      format.RecordKind
	discarded bool
	waiting   bool
	nodeKind  format.NodeKind
	parent    format.NodeID
	name      string
	size      uint64
	exec      bool
	chunks    []chunkKey
}

// chunkKey is what step 6 compares of one chunk-list entry (F-204).
type chunkKey struct {
	id    format.ChunkID
	plain uint32
}

// groupHeads runs step 6 over a node's heads (F-204, F-205): it fills
// slots and reps (the index of each kept head's representative, else -1)
// and returns the index of the winner's representative, or -1 when no head
// is kept. The Builder and every query that shows slots use it, so they
// agree.
func groupHeads(ms []groupMember, slots []Slot, reps []int) int {
	kept := make([]int, 0, len(ms))
	for i := range ms {
		slots[i], reps[i] = SlotNotHead, -1
		switch {
		case ms[i].kind == format.KindDelete:
			slots[i] = SlotDeleteHead
		case ms[i].discarded:
			slots[i] = SlotDiscarded
		default:
			kept = append(kept, i)
		}
	}
	if len(kept) == 0 {
		return -1
	}
	slices.SortFunc(kept, func(a, b int) int {
		return cmp.Or(groupCompare(&ms[a], &ms[b]), memberLater(&ms[a], &ms[b]))
	})
	winner, start := -1, 0
	for i := 1; i <= len(kept); i++ {
		if i < len(kept) && groupCompare(&ms[kept[i-1]], &ms[kept[i]]) == 0 {
			continue
		}
		rep := kept[i-1] // each group is sorted oldest first
		for _, k := range kept[start:i] {
			reps[k] = rep
		}
		if winner < 0 || memberLater(&ms[rep], &ms[winner]) > 0 {
			winner = rep
		}
		start = i
	}
	folder := ms[winner].nodeKind == format.NodeFolder
	for _, k := range kept {
		switch {
		case k == winner:
			slots[k] = SlotWinner
		case reps[k] == winner:
			slots[k] = SlotWinnerMember
		case folder:
			slots[k] = SlotLosingPlacement
		case reps[k] == k:
			slots[k] = SlotConflict
		default:
			slots[k] = SlotConflictMember
		}
	}
	return winner
}

// memberLater compares two heads in step 6's order (F-205).
func memberLater(a, b *groupMember) int { return versionOrder(a.written, &a.id, b.written, &b.id) }

// The classes of the group key: a head whose content waits is a group of
// its own (F-204), and a file is never in a folder's group.
const (
	classWaiting = iota
	classFile
	classFolder
)

func groupClass(m *groupMember) int {
	switch {
	case m.waiting:
		return classWaiting
	case m.nodeKind == format.NodeFolder:
		return classFolder
	}
	return classFile
}

// groupCompare orders kept heads by their group key (F-204): two file heads
// are equal when their parent id, stored name bytes, size, executable bit
// and list of chunk ids and plain lengths are equal; two folder heads when
// their parent id and name are; a head whose content waits only to itself.
// Modified times and chunk locations are not compared.
func groupCompare(a, b *groupMember) int {
	ca, cb := groupClass(a), groupClass(b)
	if c := cmp.Compare(ca, cb); c != 0 {
		return c
	}
	if ca == classWaiting {
		return bytes.Compare(a.id[:], b.id[:])
	}
	if c := cmp.Or(bytes.Compare(a.parent[:], b.parent[:]), cmp.Compare(a.name, b.name)); c != 0 || ca == classFolder {
		return c
	}
	return cmp.Or(cmp.Compare(a.size, b.size), cmpBool(a.exec, b.exec),
		slices.CompareFunc(a.chunks, b.chunks, func(x, y chunkKey) int {
			return cmp.Or(bytes.Compare(x.id[:], y.id[:]), cmp.Compare(x.plain, y.plain))
		}))
}
