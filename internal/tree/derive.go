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
// rows (layout 3.1), over ws, the rows in their working form (layout
// condition LR-17). A record is named by the row of ws that holds it (step
// 1), and what is derived of each is in its wrow's flags and aux, or here.
type derived struct {
	ws *workSet

	state   State
	kind    format.NodeKind // the winner's, or for a deleted node its latest version's other than a delete
	void    bool            // its discards are void (F-203)
	waiting bool            // the winner's content waits (F-202)
	heads   []int32         // the records that are heads (F-201), ascending by id
	winner  int32           // the winner's representative, or -1
	kept    int32           // a deleted node's kept placement (F-206), or -1

	// reps and slots are, for each head by its index in heads, its group's
	// representative (-1 for none) and its slot (step 6).
	reps  []int32
	slots []Slot

	// content holds, for a move that is a version whose content is known,
	// the put whose content it takes (F-202); a put's is itself, and every
	// other record has none (contentOf).
	content map[int32]int32
	// long holds the counted bases of a version whose bases step 2's
	// replacement changed (wLong); every other version keeps them as its
	// references.
	long map[int32][]int32
	// seeded holds the placement-since that its seed gives a head in memory
	// (aux -1).
	seeded map[int32]int64

	pending         []namedID // ids bases name that no version of the node has
	waitingDiscards []namedID // targets of discards that no version of the node has
	// members is step 6's room for the heads' group members, kept, empty
	// of what they name, so that a merge deriving node after node into one
	// derived reuses its array (deriveSeededInto).
	members []groupMember
	// namesOver says the node has more pending names and waiting discards
	// than the two lists above hold (noteName).
	namesOver bool
}

// noteName adds e, a pending name or a waiting discard, to *list, unless
// the two lists already hold more than maxNodeNames between them, when it
// only notes that the node has more: memory keeps none of a node with more
// (storeNames), so deriving one holds no more of them than that.
func (d *derived) noteName(list *[]namedID, e namedID) {
	if len(d.pending)+len(d.waitingDiscards) > maxNodeNames {
		d.namesOver = true
		return
	}
	*list = append(*list, e)
}

// namedID is an id that a version or discard names.
type namedID struct {
	id format.VersionID // the id named
	by format.VersionID // the version or discard that names it
}

// later compares records a and b in step 6's order (F-205): written time
// as a signed integer, then version id as an unsigned number. It returns
// +1 when a is the later.
func (d *derived) later(a, b int32) int {
	x, y := d.ws.row(a), d.ws.row(b)
	return versionOrder(x.written, &x.id, y.written, &y.id)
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

// kindOf returns record x's kind.
func (d *derived) kindOf(x int32) format.RecordKind { return d.ws.row(x).kind() }

// version reports whether record x is a version.
func (d *derived) version(x int32) bool { return d.ws.row(x).flags&wVersion != 0 }

// contentOf returns the put whose content record x, a version, takes: for a
// put, itself; for a move, the put its chain reaches (F-202), or -1 while
// that content waits; for a delete or a record that is no version, -1.
func (d *derived) contentOf(x int32) int32 {
	switch d.kindOf(x) {
	case format.KindPut:
		return x
	case format.KindMove:
		if c, ok := d.content[x]; ok {
			return c
		}
	}
	return -1
}

// psince returns version x's placement-since (step 9's input).
func (d *derived) psince(x int32) int64 {
	if a := d.ws.row(x).aux; a >= 0 {
		return d.ws.row(a).written
	}
	return d.seeded[x]
}

// counted returns version x's counted bases (step 2), ascending by id. A
// version of one gives it in one.
func (d *derived) counted(x int32, one *[1]int32) []int32 {
	w := d.ws.row(x)
	switch {
	case w.flags&wVersion == 0:
		return nil
	case w.flags&wLong != 0:
		return d.long[x]
	}
	return d.ws.refsOf(x, one)
}

// headIndex returns the index in d.heads of record x, if it is a head.
func (d *derived) headIndex(x int32) (int, bool) {
	if d.ws.row(x).flags&wHead == 0 {
		return 0, false
	}
	return slices.BinarySearchFunc(d.heads, d.ws.id(x), func(h int32, id *format.VersionID) int {
		return bytes.Compare(d.ws.id(h)[:], id[:])
	})
}

// slotOf returns record x's slot (step 6): its head's, or SlotNotHead.
func (d *derived) slotOf(x int32) Slot {
	if i, ok := d.headIndex(x); ok {
		return d.slots[i]
	}
	return SlotNotHead
}

// find returns the record whose id is v.
func (d *derived) find(v *format.VersionID) (int32, bool) { return d.ws.find(v) }

// deriveNode runs 3.3 steps 1 to 6 for one node from all its rows, in ws,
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
// It reads from the node's blocks again only the rows the result needs in
// full that the set does not hold in full (workSet.need): the copies of a
// record (step 1), and the heads and the puts their content comes from; an
// error wraps ErrStore.
func deriveNode(ws *workSet, refused map[format.VersionID][]format.VersionID, segID func(uint32) wire.ObjectID) (*derived, error) {
	return deriveSeeded(ws, refused, segID, nil)
}

// seed is what the incremental merge's fast path knows from memory of one
// head of a node: its placement-since, which its counted bases, rows not
// in the set it derives from, gave it; whether an applied discard targets
// it, which only holds for a node whose discards are not void (layout
// 3.1); and, for a kept head, the number of its group in the node's list
// (hfGroupStart), -1 for a head that was not kept, so that two heads in
// memory are told apart or together without reading their chunk lists
// (layout section 8, cut 1).
type seed struct {
	psince   int64
	targeted bool
	group    int32
}

// deriveSeeded is deriveNode over a set that, for the fast path, holds a
// node's current heads (with, for a move head, a put holding the content
// it inherits) and its new rows, not all its rows: each head whose id
// seeds names keeps the placement-since its seed gives, and counts as a
// discard's target when its seed says so. With no seeds it is deriveNode.
func deriveSeeded(ws *workSet, refused map[format.VersionID][]format.VersionID, segID func(uint32) wire.ObjectID, seeds map[format.VersionID]seed) (*derived, error) {
	return deriveSeededInto(new(derived), ws, refused, segID, seeds)
}

// deriveSeededInto is deriveSeeded into d, whose earlier result it
// replaces: a merge derives node after node into one derived (merger.d),
// reusing the arrays of its slices and its maps, which nothing keeps once
// the node is stored, since storeNode and storeNames copy what they keep
// (finding investigate/alloc-bound-folder-merges). Every field starts as
// in a new derived: d is set whole, so a field not named below is zero, or
// -1 for winner and kept, and each slice and map it names is emptied here;
// step 6 then sets members, slots and reps to the length of heads and
// writes every entry.
func deriveSeededInto(d *derived, ws *workSet, refused map[format.VersionID][]format.VersionID, segID func(uint32) wire.ObjectID, seeds map[format.VersionID]seed) (*derived, error) {
	clear(d.content)
	clear(d.long)
	clear(d.seeded)
	*d = derived{
		ws: ws, winner: -1, kept: -1,
		heads: d.heads[:0], reps: d.reps[:0], slots: d.slots[:0], members: d.members[:0],
		content: d.content, long: d.long, seeded: d.seeded,
		pending: d.pending[:0], waitingDiscards: d.waitingDiscards[:0],
	}
	if ws.len() == 0 {
		return d, nil
	}
	dv := &deriving{d: d, ws: ws, refused: refused, seeds: seeds}
	if err := dv.step1(segID); err != nil {
		return nil, err
	}
	dv.resolveBases()
	dv.step3()
	dv.step2()
	dv.step4()
	dv.step5()
	dv.placementSince()
	// Step 6 compares the heads' content, and the tables keep the heads
	// and their content: their rows are needed in full.
	var rows []int32
	for _, h := range d.heads {
		rows = append(rows, h)
		if c := d.contentOf(h); c >= 0 {
			rows = append(rows, c)
		}
	}
	if err := ws.need(rows...); err != nil {
		return nil, err
	}
	if err := dv.step6(); err != nil {
		return nil, err
	}
	return d, nil
}

// Sizes held counts [judgement]: a group member takes 136 bytes and a
// pending name or a waiting discard 64, on a 64-bit system.
const (
	memberBytes  = 136
	namedIDBytes = 64
)

// held estimates the memory d's slices and maps hold, which a merge keeps
// for its next node, the arrays of the lists in long among them: step 2
// gives one to each version whose bases its replacement changed, and they
// grow as the square of a node's versions when those name a chain of
// refused versions (finding oracle-alloc/held-omits-long-lists).
func (d *derived) held() int {
	n := (cap(d.heads)+cap(d.reps))*4 + cap(d.slots) + cap(d.members)*memberBytes +
		(cap(d.pending)+cap(d.waitingDiscards))*namedIDBytes +
		(len(d.content)+len(d.long)+len(d.seeded))*mapEntryBytes
	for _, l := range d.long {
		n += 4 * cap(l)
	}
	return n
}

// reset lets d's memory go once a merge has stored its node, if it holds
// more than workSetKeep, as workSet.reset lets a large node's rows go;
// otherwise deriveSeededInto reuses it for the next node.
func (d *derived) reset() {
	if d.held() > workSetKeep {
		*d = derived{}
	}
}

// deriving is the working state of one deriveNode call.
type deriving struct {
	d       *derived
	ws      *workSet
	refused map[format.VersionID][]format.VersionID
	seeds   map[format.VersionID]seed
	// replaced holds, for the records whose base ids step 2's replacement
	// through the refused versions changed, the references it gives; every
	// other record's are its row's own (basesOf).
	replaced map[int32][]int32
	// one serves refsOf and counted for a record of one reference.
	one [1]int32
}

// basesOf returns record x's references after step 2's replacement: its
// base ids, or a discard's target.
func (dv *deriving) basesOf(x int32, one *[1]int32) []int32 {
	if b, ok := dv.replaced[x]; ok {
		return b
	}
	return dv.ws.refsOf(x, one)
}

// step1 keeps one record per id (F-199): equal ids are equal bytes, so the
// copies are one version, read from the holding segment with the smallest
// object id, then the smallest record index. The other holders are not
// kept: each holder's copy is a row of the node's chain, so a removal,
// which derives the node again from the rows its remaining segments hold,
// finds them there (layout section 6; finding
// equivalence/holders-never-read). The copies of a record are read in full
// to be ordered so. Then every reference names the row that holds its
// record, or an id that no record of the node has.
func (dv *deriving) step1(segID func(uint32) wire.ObjectID) error {
	ws := dv.ws
	n := int32(ws.len())
	order := slices.Grow(ws.byID[:0], int(n))
	for p := range n {
		order = append(order, p)
	}
	slices.SortFunc(order, func(a, b int32) int {
		return cmp.Or(bytes.Compare(ws.id(a)[:], ws.id(b)[:]), cmp.Compare(a, b))
	})
	// The copies of each record, read in full at once, each block once.
	var copies []int32
	for i := 0; i < len(order); {
		j := i + 1
		for j < len(order) && *ws.id(order[j]) == *ws.id(order[i]) {
			j++
		}
		if j-i > 1 {
			copies = append(copies, order[i:j]...)
		}
		i = j
	}
	if err := ws.need(copies...); err != nil {
		return err
	}
	for i := 0; i < len(order); {
		j := i + 1
		for j < len(order) && *ws.id(order[j]) == *ws.id(order[i]) {
			j++
		}
		if run := order[i:j]; len(run) > 1 {
			slices.SortFunc(run, func(a, b int32) int {
				return cmp.Or(holderCompare(ws.rs, ws.full(a), ws.full(b), segID), cmp.Compare(a, b))
			})
			for _, p := range run[1:] {
				w := ws.row(p)
				w.flags |= wCopy
				w.aux = run[0]
			}
		}
		i = j
	}
	recs := order[:0]
	for _, p := range order {
		if ws.row(p).flags&wCopy == 0 {
			recs = append(recs, p)
		}
	}
	ws.byID = recs
	// Each reference to an id that a record has names the row that holds
	// it; one to an id that none has names it in far.
	to := make([]int32, len(ws.far))
	for k := range ws.far {
		if p, ok := ws.find(&ws.far[k]); ok {
			to[k] = p
		} else {
			to[k] = -int32(k) - 1
		}
	}
	settle := func(p, ref int32) int32 {
		if _, full := fullRefK(ref); full {
			if q, ok := ws.find(ws.refID(p, ref)); ok {
				return q
			}
			return ref
		}
		if ref < 0 {
			return to[-ref-1]
		}
		if w := ws.row(ref); w.flags&wCopy != 0 {
			return w.aux
		}
		return ref
	}
	for p := range n {
		w := ws.row(p)
		switch {
		case w.flags&wCopy != 0 || w.nref == 0:
		case w.nref == 1:
			w.ref = settle(p, w.ref)
		default:
			refs := ws.refs.get(w.ref, int(w.nref))
			for i, ref := range refs {
				refs[i] = settle(p, ref)
			}
		}
	}
	return nil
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
		chunkListCompare(rs, a, b),
	)
}

// chunkListCompare orders two rows' chunk lists.
func chunkListCompare(rs *rowSet, a, b *row) int {
	return slices.CompareFunc(rs.chunkList(a), rs.chunkList(b), func(x, y chunkEntry) int {
		ox, oy := rs.objectOf(&x), rs.objectOf(&y)
		return cmp.Or(bytes.Compare(x.id[:], y.id[:]), cmp.Compare(x.loc, y.loc), cmp.Compare(x.plain, y.plain),
			cmp.Compare(x.offset, y.offset), bytes.Compare(ox[:], oy[:]))
	})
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

// resolveBases runs step 2's replacement for every record: each base id
// that names a refused version of this node that is not present is replaced
// by that version's own base ids, and so on, a visited set ending any loop
// (F-200; R7-16). A record of this node of any kind with the id makes it
// present. A discard's "bases" are its target, never replaced.
func (dv *deriving) resolveBases() {
	ws := dv.ws
	if len(dv.refused) == 0 {
		return
	}
	for _, x := range ws.byID {
		raw := ws.refsOf(x, &dv.one)
		if ws.row(x).kind() == format.KindDiscard || !dv.replaces(x, raw) {
			continue
		}
		var out []format.VersionID
		visited := make(map[format.VersionID]bool)
		stack := make([]format.VersionID, len(raw))
		for i, ref := range raw {
			stack[len(raw)-1-i] = *ws.refID(x, ref)
		}
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if b, ok := dv.refused[id]; ok {
				if _, present := ws.find(&id); !present {
					if !visited[id] {
						visited[id] = true
						for i := len(b) - 1; i >= 0; i-- {
							stack = append(stack, b[i])
						}
					}
					continue
				}
			}
			out = append(out, id)
		}
		slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		out = slices.Compact(out)
		refs := make([]int32, len(out))
		for i := range out {
			if p, ok := ws.find(&out[i]); ok {
				refs[i] = p
			} else {
				ws.far = append(ws.far, out[i])
				refs[i] = -int32(len(ws.far))
			}
		}
		if dv.replaced == nil {
			dv.replaced = make(map[int32][]int32)
		}
		dv.replaced[x] = refs
	}
}

// replaces reports whether some reference of refs, row x's, names a
// refused version of this node that is not present: one whose id no
// record has.
func (dv *deriving) replaces(x int32, refs []int32) bool {
	for _, ref := range refs {
		if ref < 0 {
			if _, ok := dv.refused[*dv.ws.refID(x, ref)]; ok {
				return true
			}
		}
	}
	return false
}

// The content a move's chain reaches, besides a put's record (F-202).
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
	d, ws := dv.d, dv.ws
	var reached map[int32]int32 // what each move walked reaches
	result := func(x int32) int32 {
		switch ws.row(x).kind() {
		case format.KindPut:
			return x
		case format.KindDelete:
			return contentDeleted
		}
		return reached[x]
	}
	for _, x := range ws.byID {
		w := ws.row(x)
		w.setWalk(walkUnseen)
		if k := w.kind(); k == format.KindPut || k == format.KindDelete {
			w.setWalk(walkDone)
		}
	}
	var path []int32
	var one [1]int32
	for _, x := range ws.byID {
		path = path[:0]
		cur := x
		var res int32
		for {
			w := ws.row(cur)
			if w.walk() == walkDone {
				res = result(cur)
				break
			}
			if w.walk() == walkWalking || w.kind() != format.KindMove {
				res = contentWaits
				break
			}
			w.setWalk(walkWalking)
			path = append(path, cur)
			next := int32(-1)
			for _, ref := range dv.basesOf(cur, &one) {
				if ref >= 0 && isVersionKind(ws.row(ref).kind()) && (next < 0 || d.later(ref, next) > 0) {
					next = ref
				}
			}
			if next < 0 {
				res = contentWaits
				break
			}
			cur = next
		}
		for _, p := range path {
			if reached == nil {
				reached = make(map[int32]int32)
			}
			reached[p] = res
			ws.row(p).setWalk(walkDone)
		}
	}
	for _, x := range ws.byID {
		w := ws.row(x)
		k := w.kind()
		if k == format.KindPut || k == format.KindDelete || k == format.KindMove && reached[x] != contentDeleted {
			w.flags |= wVersion
		}
		if c := reached[x]; k == format.KindMove && c >= 0 {
			if d.content == nil {
				d.content = make(map[int32]int32)
			}
			d.content[x] = c
		}
	}
}

// step2 finds each version's counted bases (F-200): the ids, after the
// replacement, that name another version of this node. Any other id is a
// pending name: another node's version, a record that is no version, or an
// id no record has, which counts only once a version of this node with
// that id is present (layout 3.1, condition LR-11). A version's counted
// bases, ascending by id, take the place of its references, or go to
// d.long when the replacement changed them; a move that is no version
// keeps none.
func (dv *deriving) step2() {
	d, ws := dv.d, dv.ws
	var cb []int32
	var one [1]int32
	for _, x := range ws.byID {
		w := ws.row(x)
		if w.flags&wVersion == 0 {
			if w.kind() != format.KindDiscard {
				w.nref = 0
			}
			continue
		}
		self := w.id
		cb = cb[:0]
		for _, ref := range dv.basesOf(x, &one) {
			if *ws.refID(x, ref) == self {
				continue
			}
			if ref >= 0 && ws.row(ref).flags&wVersion != 0 {
				cb = append(cb, ref)
			} else {
				d.noteName(&d.pending, namedID{id: *ws.refID(x, ref), by: self})
			}
		}
		slices.SortFunc(cb, func(a, b int32) int { return bytes.Compare(ws.id(a)[:], ws.id(b)[:]) })
		cb = slices.Compact(cb)
		if _, ok := dv.replaced[x]; ok {
			if d.long == nil {
				d.long = make(map[int32][]int32)
			}
			d.long[x] = slices.Clone(cb)
			w.flags |= wLong
		} else {
			ws.setRefs(x, cb)
		}
	}
}

// step4 finds the heads (F-201): the versions that no counted base of
// another version of the node names. A delete can be a head.
func (dv *deriving) step4() {
	d, ws := dv.d, dv.ws
	var one [1]int32
	for _, x := range ws.byID {
		for _, y := range d.counted(x, &one) {
			ws.row(y).flags |= wNamed
		}
	}
	for _, x := range ws.byID {
		if w := ws.row(x); w.flags&wVersion != 0 && w.flags&wNamed == 0 {
			w.flags |= wHead
			d.heads = append(d.heads, x)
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
	d, ws := dv.d, dv.ws
	var one [1]int32
	for _, x := range ws.byID {
		w := ws.row(x)
		if w.kind() != format.KindDiscard {
			continue
		}
		ref := ws.refsOf(x, &one)[0]
		target := *ws.refID(x, ref)
		switch {
		case target == format.VersionID{}:
		case ref < 0 || ws.row(ref).flags&wVersion == 0:
			d.noteName(&d.waitingDiscards, namedID{id: target, by: w.id})
		case ws.row(ref).kind() == format.KindDelete:
		default:
			ws.row(ref).flags |= wTargeted
		}
	}
	if len(dv.seeds) > 0 {
		for _, x := range ws.byID {
			if sd, ok := dv.seeds[*ws.id(x)]; ok && sd.targeted {
				ws.row(x).flags |= wTargeted
			}
		}
	}
	live, hit := 0, 0
	for _, h := range d.heads {
		if w := ws.row(h); w.kind() != format.KindDelete {
			live++
			if w.flags&wTargeted != 0 {
				hit++
			}
		}
	}
	d.void = live > 0 && hit == live
	for _, h := range d.heads {
		if w := ws.row(h); !d.void && w.flags&wTargeted != 0 && w.kind() != format.KindDelete {
			w.flags |= wDiscarded
		}
	}
}

// placementSince gives each version its placement-since (3.3 step 9,
// F-209): its written time, unless it has counted bases with the same
// parent id and name, when it is the smallest placement-since among them,
// never its own written time, which a writer whose clock ran behind may
// have set below them. A version's aux names the record whose written
// time is its placement-since, or is -1 for one its seed gives
// (d.seeded). A walk that meets a loop of such bases, which only records
// whose ids are not the hashes of their bytes (F-129), or a refused-version
// map whose base ids are not its versions' own (F-200, F-218), give
// (finding rules/rules/f209-loop-source-claim-incomplete), would give an
// answer that depends on where it starts, so loopSince then gives every
// version its placement-since by F-209's rule for loops (finding
// rules/f209-psince-loop-decoder-overflow).
func (dv *deriving) placementSince() {
	d, ws := dv.d, dv.ws
	samePlace := func(x, y int32) bool {
		a, b := ws.row(x), ws.row(y)
		return a.place != noPlace && a.place == b.place
	}
	for _, x := range ws.byID {
		ws.row(x).setWalk(walkUnseen)
	}
	if len(dv.seeds) > 0 {
		for _, x := range ws.byID {
			if sd, ok := dv.seeds[*ws.id(x)]; ok {
				if d.seeded == nil {
					d.seeded = make(map[int32]int64)
				}
				w := ws.row(x)
				d.seeded[x], w.aux = sd.psince, -1
				w.setWalk(walkDone)
			}
		}
	}
	var one [1]int32
	looped := false
	// A walk can go as deep as the node's versions, as a file saved again
	// and again in one place goes, so the stack has room for them all.
	var stack []int32
	for _, x := range ws.byID {
		if w := ws.row(x); w.flags&wVersion == 0 || w.walk() != walkUnseen {
			continue
		}
		if stack == nil {
			stack = make([]int32, 0, len(ws.byID))
		}
		stack = append(stack[:0], x)
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			tw := ws.row(top)
			switch tw.walk() {
			case walkUnseen:
				tw.setWalk(walkWalking)
				for _, y := range d.counted(top, &one) {
					if !samePlace(top, y) {
						continue
					}
					switch ws.row(y).walk() {
					case walkUnseen:
						stack = append(stack, y)
					case walkWalking:
						// y is on the walk's path: a loop.
						looped = true
					}
				}
			case walkWalking:
				stack = stack[:len(stack)-1]
				ps, src, found := tw.written, top, false
				for _, y := range d.counted(top, &one) {
					if ws.row(y).walk() == walkDone && samePlace(top, y) && (!found || d.psince(y) < ps) {
						ps, src, found = d.psince(y), y, true
					}
				}
				dv.sinceFrom(top, src, ps)
				tw.setWalk(walkDone)
			default:
				stack = stack[:len(stack)-1]
			}
		}
	}
	if looped {
		dv.loopSince(samePlace)
	}
}

// sinceFrom gives version x the placement-since ps: its own written time
// when src is x, else that of src, a version that has its placement-since,
// which src's aux names or its seed gives.
func (dv *deriving) sinceFrom(x, src int32, ps int64) {
	d, ws := dv.d, dv.ws
	xw := ws.row(x)
	switch a := ws.row(src).aux; {
	case src == x:
		xw.aux = x
	case a >= 0:
		xw.aux = a
	default:
		if d.seeded == nil {
			d.seeded = make(map[int32]int64)
		}
		xw.aux, d.seeded[x] = -1, ps
	}
}

// loopSince gives every version that no seed gives one its placement-since
// by F-209, loops included: two or more versions that each reach every
// other through counted bases with their parent id and name form a loop,
// whose members share one placement-since, the smallest that such a base
// of theirs outside the loop has, or, with none, the smallest written time
// among them; so the answer does not depend on where a walk starts. It
// finds the loops as the strongly connected components of those bases
// with Tarjan's algorithm, which closes a component only once every
// component that its members' bases lead to is closed, so each takes its
// placement-since from bases that have theirs. Only a node whose bases
// loop reaches it, which no vault's bytes give (F-129), and no
// refused-version map recorded faithfully from them (F-218), so the merge
// of a vault never pays for its working memory: two numbers and three
// marks per row, and a frame for each row on its walk.
func (dv *deriving) loopSince(samePlace func(x, y int32) bool) {
	d, ws := dv.d, dv.ws
	n := ws.len()
	order := make([]int32, n) // the order a row was met in, from 1; 0 while not met
	low := make([]int32, n)
	on := make([]bool, n)   // on Tarjan's stack
	in := make([]bool, n)   // in the component being closed
	seed := make([]bool, n) // its seed gives its placement-since
	for _, x := range ws.byID {
		if _, ok := dv.seeds[*ws.id(x)]; ok {
			seed[x] = true
		}
	}
	type frame struct {
		x   int32
		i   int // the next counted base to look at
		one [1]int32
	}
	var call []frame
	var stack, comp []int32
	met := int32(0)
	meet := func(x int32) {
		met++
		order[x], low[x] = met, met
		stack, on[x] = append(stack, x), true
		call = append(call, frame{x: x})
	}
	var one [1]int32
	for _, s := range ws.byID {
		if ws.row(s).flags&wVersion == 0 || order[s] != 0 {
			continue
		}
		meet(s)
		for len(call) > 0 {
			k := len(call) - 1
			x := call[k].x
			var bases []int32
			if !seed[x] {
				bases = d.counted(x, &call[k].one)
			}
			if i := call[k].i; i < len(bases) {
				call[k].i++
				switch y := bases[i]; {
				case !samePlace(x, y):
				case order[y] == 0:
					meet(y)
				case on[y]:
					low[x] = min(low[x], order[y])
				}
				continue
			}
			call = call[:k]
			if k > 0 {
				p := call[k-1].x
				low[p] = min(low[p], low[x])
			}
			if low[x] != order[x] {
				continue
			}
			comp = comp[:0]
			for {
				y := stack[len(stack)-1]
				stack, on[y], in[y] = stack[:len(stack)-1], false, true
				comp = append(comp, y)
				if y == x {
					break
				}
			}
			if !seed[x] {
				// The smallest placement-since of a base outside the
				// component, which has its own; or, with none, the
				// smallest written time in it.
				src, ps, found := int32(-1), int64(0), false
				for _, m := range comp {
					for _, y := range d.counted(m, &one) {
						if !in[y] && samePlace(m, y) && (!found || d.psince(y) < ps) {
							src, ps, found = y, d.psince(y), true
						}
					}
				}
				if !found {
					src = comp[0]
					for _, m := range comp[1:] {
						if ws.row(m).written < ws.row(src).written {
							src = m
						}
					}
					for _, m := range comp {
						ws.row(m).aux = src
					}
				} else {
					for _, m := range comp {
						dv.sinceFrom(m, src, ps)
					}
				}
			}
			for _, m := range comp {
				in[m] = false
			}
		}
	}
}

// member returns what step 6 reads of head x, whose content row, if it has
// one, is in full.
func (dv *deriving) member(x int32, keys *[]chunkKey) groupMember {
	d, ws := dv.d, dv.ws
	w := ws.row(x)
	m := groupMember{id: w.id, written: w.written, kind: w.kind(), discarded: w.flags&wDiscarded != 0, group: -1, content: -1}
	if sd, ok := dv.seeds[w.id]; ok {
		m.group = sd.group
	}
	if w.place != noPlace {
		m.parent, m.name = ws.placeIDs(x)
	}
	switch c := d.contentOf(x); {
	case m.kind == format.KindDelete:
	case c < 0:
		m.waiting = true
	default:
		src := ws.full(c)
		m.nodeKind, m.size, m.exec = src.nodeKind, src.size, src.exec
		m.content, m.short = c, src.list == listPrefixes
		m.chunks = dv.keysOf(src, keys)
	}
	return m
}

// keysOf appends what step 6 compares of row src's chunk list to keys and
// returns it.
func (dv *deriving) keysOf(src *row, keys *[]chunkKey) []chunkKey {
	start := len(*keys)
	for _, c := range dv.ws.rs.chunkList(src) {
		*keys = append(*keys, chunkKey{id: c.id, plain: c.plain})
	}
	return (*keys)[start:len(*keys):len(*keys)]
}

// step6 groups the kept heads and finds the winner (F-204, F-205), and
// gives the node its state and kind (F-206, F-207): live with a kept head;
// deleted when every head is a delete, with the kind of its latest version
// other than a delete and the version that would place it as a folder
// kept for its children; and unknown, not shown, with no version, or with
// versions but no head, which only a loop of bases can give. An error,
// from reading a block for a chunk list (classes), wraps ErrStore.
func (dv *deriving) step6() error {
	d, ws := dv.d, dv.ws
	d.members = slices.Grow(d.members[:0], len(d.heads))[:len(d.heads)]
	ms := d.members
	// The members name the heads' chunk lists and names, which a derived
	// kept for the next node must not keep alive.
	defer clear(ms)
	total := 0
	for _, h := range d.heads {
		if c := d.contentOf(h); c >= 0 && d.kindOf(h) != format.KindDelete {
			total += int(ws.full(c).nchunk)
		}
	}
	keys := make([]chunkKey, 0, total) // every member's list, in one array
	for i, h := range d.heads {
		ms[i] = dv.member(h, &keys)
	}
	cls, err := dv.classes(ms)
	if err != nil {
		return err
	}
	d.slots = slices.Grow(d.slots[:0], len(ms))[:len(ms)]
	clear(d.slots)
	reps := make([]int, len(ms))
	winner := groupClasses(ms, cls, d.slots, reps)
	d.reps = slices.Grow(d.reps[:0], len(ms))[:len(ms)]
	for i := range d.heads {
		d.reps[i] = -1
		if reps[i] >= 0 {
			d.reps[i] = d.heads[reps[i]]
		}
	}
	switch {
	case winner >= 0:
		d.state, d.winner = StateLive, d.heads[winner]
		d.kind, d.waiting = ms[winner].nodeKind, ms[winner].waiting
	case len(d.heads) > 0:
		d.state = StateDeleted
		latest := int32(-1)
		for _, x := range ws.byID {
			if d.version(x) && d.kindOf(x) != format.KindDelete && (latest < 0 || d.later(x, latest) > 0) {
				latest = x
			}
		}
		if latest >= 0 {
			if c := d.contentOf(latest); c >= 0 {
				d.kind = ws.row(c).nodeKind()
			}
		}
		var one [1]int32
		for _, h := range d.heads {
			for _, y := range d.counted(h, &one) {
				if d.kindOf(y) != format.KindDelete && (d.kept < 0 || d.later(y, d.kept) > 0) {
					d.kept = y
				}
			}
		}
	}
	return nil
}

// classes returns each member's group (F-204) as a number: the same for
// two kept heads exactly when their parent ids, stored names, sizes,
// executable bits and lists of chunk ids and plain lengths are equal; -1
// for a delete or discarded head. Members are first sorted by their keys
// with each chunk id cut to its first chunkPrefix bytes, all memory keeps
// of a head's list (layout section 8, cut 1); a run that ties on those is
// then told apart exactly. Heads in memory carry their group from the
// list (seed.group), which their whole lists decided when they were
// stored: a run of such heads alone is split by it, reading nothing. A run
// that also holds a new head reads the whole list of one head of each
// such group, from its block, and compares whole lists; so two ids that
// share the prefix never put two heads in one group. An error wraps
// ErrStore.
func (dv *deriving) classes(ms []groupMember) ([]int32, error) {
	cls := make([]int32, len(ms))
	var kept []int
	for i := range ms {
		cls[i] = -1
		if ms[i].kind != format.KindDelete && !ms[i].discarded {
			kept = append(kept, i)
		}
	}
	prefix := func(a, b int) int { return groupCompare(&ms[a], &ms[b], true) }
	whole := func(a, b int) int { return groupCompare(&ms[a], &ms[b], false) }
	slices.SortFunc(kept, prefix)
	next := int32(0)
	for lo := 0; lo < len(kept); {
		hi := lo + 1
		for hi < len(kept) && prefix(kept[lo], kept[hi]) == 0 {
			hi++
		}
		run := kept[lo:hi]
		lo = hi
		stored := true
		for _, i := range run {
			stored = stored && ms[i].group >= 0
		}
		same := whole
		switch {
		case len(run) == 1:
		case stored:
			same = func(a, b int) int { return cmp.Compare(ms[a].group, ms[b].group) }
		default:
			if err := dv.wholeKeys(ms, run); err != nil {
				return nil, err
			}
		}
		slices.SortFunc(run, same)
		for j, i := range run {
			if j > 0 && same(run[j-1], i) != 0 {
				next++
			}
			cls[i] = next
		}
		next++
	}
	return cls, nil
}

// wholeKeys gives the members of run whose chunk keys hold only each id's
// prefix their whole keys: it reads the whole list of one member of each
// group in memory, from its block (rowSet.loadPrefixed), and gives the
// others of that group the same keys, since one group's lists are equal.
func (dv *deriving) wholeKeys(ms []groupMember, run []int) error {
	first := make(map[int32]int) // group -> the member whose list is read
	var rows []int
	for _, i := range run {
		m := &ms[i]
		if !m.short {
			continue
		}
		if m.group >= 0 {
			if _, ok := first[m.group]; ok {
				continue
			}
			first[m.group] = i
		}
		at, _ := dv.ws.fullIndex(m.content)
		rows = append(rows, at)
	}
	if err := dv.ws.rs.loadPrefixed(rows...); err != nil {
		return err
	}
	var keys []chunkKey
	for _, i := range run {
		if m := &ms[i]; m.short {
			if f, ok := first[m.group]; m.group >= 0 && ok && f != i {
				continue
			}
			m.chunks, m.short = dv.keysOf(dv.ws.full(m.content), &keys), false
		}
	}
	for _, i := range run {
		if m := &ms[i]; m.short {
			m.chunks, m.short = ms[first[m.group]].chunks, false
		}
	}
	return nil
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
	// short says chunks holds each id's first chunkPrefix bytes only, as a
	// head in memory keeps them; content is the record whose chunk list it
	// is (-1 for none), whose row is in full, and group the head's group in
	// memory (seed.group).
	short   bool
	content int32
	group   int32
}

// chunkKey is what step 6 compares of one chunk-list entry (F-204).
type chunkKey struct {
	id    format.ChunkID
	plain uint32
}

// groupClasses runs step 6 over a node's heads (F-204, F-205), given each
// kept head's group as a number in cls (-1 for a head that is not kept):
// it fills slots and reps (the index of each kept head's representative,
// its group's latest member, else -1) and returns the index of the
// winner's representative, the latest of them, or -1 when no head is
// kept. The Builder and the merge, which derive the groups (classes), and
// every query that shows slots, which reads them from the list of heads
// (headsOf), use it, so they agree.
func groupClasses(ms []groupMember, cls []int32, slots []Slot, reps []int) int {
	rep := make([]int, len(ms)) // a group's representative, by its number
	for i := range rep {
		rep[i] = -1
	}
	for i := range ms {
		slots[i], reps[i] = SlotNotHead, -1
		switch {
		case ms[i].kind == format.KindDelete:
			slots[i] = SlotDeleteHead
		case ms[i].discarded:
			slots[i] = SlotDiscarded
		case cls[i] >= 0 && int(cls[i]) < len(ms):
			if c := cls[i]; rep[c] < 0 || memberLater(&ms[i], &ms[rep[c]]) > 0 {
				rep[c] = i
			}
		}
	}
	winner := -1
	for _, r := range rep {
		if r >= 0 && (winner < 0 || memberLater(&ms[r], &ms[winner]) > 0) {
			winner = r
		}
	}
	if winner < 0 {
		return -1
	}
	folder := ms[winner].nodeKind == format.NodeFolder
	for k := range ms {
		if slots[k] != SlotNotHead || cls[k] < 0 || int(cls[k]) >= len(ms) {
			continue
		}
		reps[k] = rep[cls[k]]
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
// Modified times and chunk locations are not compared. With prefix, it
// compares only each chunk id's first chunkPrefix bytes, which is all a
// head in memory keeps (classes).
func groupCompare(a, b *groupMember, prefix bool) int {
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
	n := len(format.ChunkID{})
	if prefix {
		n = chunkPrefix
	}
	return cmp.Or(cmp.Compare(a.size, b.size), cmpBool(a.exec, b.exec),
		slices.CompareFunc(a.chunks, b.chunks, func(x, y chunkKey) int {
			return cmp.Or(bytes.Compare(x.id[:n], y.id[:n]), cmp.Compare(x.plain, y.plain))
		}))
}
