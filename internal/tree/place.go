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
	"encoding/binary"
	"encoding/hex"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
)

// Placement flags of a node row, which place sets (layout 2.2: why under
// Recovered, orphan root). A node is rendered when it is live or kept for
// its children; a rendered node shows unless it waits.
const (
	// nfOrphan marks an orphan root (F-207): the parent id it is placed
	// by names a node with no version or one whose kind is not known yet,
	// or it is a folder kept for its children with no version to place it
	// from (F-206).
	nfOrphan uint16 = 0x0080
	// nfWaits marks a rendered node that waits for data: an orphan root
	// the release set does not name, or a node under one.
	nfWaits uint16 = 0x0100
	// nfWhy holds, for a node shown directly under Recovered, why: a Why.
	nfWhy      uint16 = 0x0600
	nfWhyShift        = 9
	// nfPlaced is every flag place sets.
	nfPlaced = nfOrphan | nfWaits | nfWhy
	// nfDefined is every node flag.
	nfDefined = nfState | nfKind | nfVoid | nfWaiting | nfKeptPlacement | nfUnlisted | nfPlaced
)

// The suffix lengths of F-209, in hex characters.
var suffixLengths = [...]uint8{8, 16, 32}

// placeVisit, when not nil, is called with each node row that a merge's
// placement (3.3 steps 7 to 9) or its Changes computation reads, once
// for each time it reads the row or one of its head rows; with each node
// row that a query over the rendered tree reads as it walks up to an
// orphan root (missingOf) or looks a name up in a folder (matches); and
// with the row of each pair of an index of node rows (keyedRows) that is
// read. Only tests set it (export_test.go), to count what a merge or a
// query visits (placecost_test.go), with every row the node table's
// accessors hand out, which they log apart (nodeReads), so that a read
// the code does not report is counted too (finding
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists).
var placeVisit func(r uint32)

// visit reports node row r to placeVisit.
func visit(r uint32) {
	if placeVisit != nil {
		placeVisit(r)
	}
}

// placeVersion is what places a rendered node (3.3 step 8): the version it
// is placed from, with its parent row, its name's arena offset and its
// placement-since.
type placeVersion struct {
	id      format.VersionID
	written int64
	psince  int64
	parent  uint32
	name    uint32
}

// placementOf returns what places node row r: its winner's representative
// when it is live, its kept placement when it is a deleted folder that
// has one (F-206, F-207); false otherwise.
func (s *Snapshot) placementOf(r uint32) (placeVersion, bool) {
	n := s.nodes.at(r)
	switch n.state() {
	case StateLive:
		h := s.heads.at(n.winner)
		return placeVersion{id: h.id, written: h.written, psince: h.psince, parent: h.parent, name: h.name}, true
	case StateDeleted, StateKept:
		if kp, ok := s.small.kept[r]; ok {
			return placeVersion{id: kp.id, written: kp.written, psince: kp.psince, parent: kp.parent, name: kp.name}, true
		}
	}
	return placeVersion{}, false
}

// The parent cases of 3.3 step 8 (F-207).
const (
	caseRoot      = iota // case 1: the zero id
	caseRecovered        // case 2: the node itself, or a file node, live or deleted
	caseOrphan           // case 3: a node with no version, or one whose kind is not known yet
	caseFolder           // case 4: a folder, live or deleted
)

// parentCase returns the case of step 8 for node row child placed by
// parent row p. Recovered's row has no id, so no parent names it.
func (s *Snapshot) parentCase(child, p uint32) int {
	switch {
	case p == rowRoot:
		return caseRoot
	case p == child:
		return caseRecovered
	}
	n := s.nodes.at(p)
	if n.state() == StateUnknown {
		return caseOrphan
	}
	switch n.kind() {
	case format.NodeFile:
		return caseRecovered
	case format.NodeFolder:
		return caseFolder
	}
	return caseOrphan
}

// copiesOf returns the head rows of node row r's conflict representatives
// (F-205), in ascending byte order of version id; none unless r is live
// with at least two heads.
func (s *Snapshot) copiesOf(r uint32) []uint32 {
	n := s.nodes.at(r)
	if n.state() != StateLive || n.nheads < 2 {
		return nil
	}
	lh := s.headsOf(r)
	var out []uint32
	for i, h := range lh.rows {
		if lh.slots[i] == SlotConflict {
			out = append(out, h)
		}
	}
	return out
}

// How a rendered node is placed, once cycles are cut (step 8).
const (
	howNone      = iota // not rendered: deleted and not kept, or unknown
	howRoot             // in the root
	howFolder           // in the folder edge names
	howRecovered        // directly under Recovered, for the reason why gives
	howOrphan           // an orphan root
)

// The status of a rendered node once placed.
const (
	statusUnknown = iota
	statusShown
	statusWaits
	statusHidden // under a folder that is not rendered, which steps 7 and 8 never give
)

// placer is the working state of one place call, by node row.
type placer struct {
	s       *Snapshot
	visited []bool // step 7: folders a walk went up through
	kept    []bool // step 7: deleted folders kept for their children
	how     []uint8
	why     []Why
	edge    []uint32 // howFolder: the parent folder's row
	status  []uint8
	suffix  []uint8
}

// place runs 3.3 steps 7 to 9 over the whole snapshot, once every node's
// steps 1 to 6 are in its rows, as the Builder's Finish does: node states
// (a deleted folder kept for its children becomes StateKept), placement
// (rendered parents, Recovered, orphan roots and their release by the
// release set, cycles) and the names in each folder (collision suffixes),
// filling each node row's state, rparent, suffix and placement flags, and
// the folder index, and deriving recShown, recName, waits and multi
// (derivePlaced). It reads node rows, head rows, the kept placements of
// deleted folders and the release set, and never the Store (layout 3.1,
// 3.2). A merge runs the same steps only where its records can change them
// (placeIncremental), with the same result.
//
// It derives everything from those tables, so its result depends only on
// the record set, never on row numbers: every order it uses is by node id,
// version order or bytes.
func (s *Snapshot) place() {
	p := s.placeSteps()
	p.write(p.names())
	s.derivePlaced()
}

// placeSteps runs 3.3 steps 7 and 8 over the whole snapshot, with each
// cycle cut and each rendered node's status found, and returns the placer
// that holds the result. It changes nothing: place then names the folders
// (step 9) and writes the result, and Decode's check compares it with the
// node rows a cache holds (layout section 7; findings
// hostile/cache-rparent-unchecked and hostile/cache-folder-hash-unchecked).
func (s *Snapshot) placeSteps() *placer {
	n := s.nodes.len()
	p := &placer{
		s: s, visited: make([]bool, n), kept: make([]bool, n), how: make([]uint8, n),
		why: make([]Why, n), edge: make([]uint32, n), status: make([]uint8, n), suffix: make([]uint8, n),
	}
	p.step7()
	p.step8()
	p.cycles()
	p.resolve()
	return p
}

// placed returns the flags, its state among them, and the rendered parent
// that steps 7 and 8 give node row r, as write stores them: the placement
// flags and the state step 7 gives, and the row's other flags as they are.
func (p *placer) placed(r uint32) (flags uint16, rparent uint32) {
	n := p.s.nodes.at(r)
	flags, rparent = placedFields(p.how[r], p.why[r], p.edge[r], p.status[r])
	return flags | n.flags&^(nfState|nfPlaced) | uint16(stateAfter(n, p.kept[r])), rparent
}

// step7 finds the deleted folders kept for their children (F-206): a walk
// starts at the parent row of each live node's winner and of each of its
// conflict heads' representatives (condition M2R-2), and goes up through
// the rows that place each folder it meets; every deleted folder met is
// kept. The walks share one visited set: the way up from a folder is the
// same whichever walk meets it.
func (p *placer) step7() {
	s := p.s
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		visit(r)
		n := s.nodes.at(r)
		if n.state() != StateLive {
			continue
		}
		p.walk(r, s.heads.at(n.winner).parent)
		for _, h := range s.copiesOf(r) {
			p.walk(r, s.heads.at(h).parent)
		}
	}
}

// walk goes up from child's parent row par. It stops at the root, at the
// child itself, at a row it visited before, and at a parent that step 8
// does not take as a folder: a file, a node with no version, or one whose
// kind is not known yet.
func (p *placer) walk(child, par uint32) {
	s := p.s
	for par != rowRoot && par != child && par != rowRecovered {
		n := s.nodes.at(par)
		if n.state() == StateUnknown || n.kind() != format.NodeFolder || p.visited[par] {
			return
		}
		p.visited[par] = true
		next := uint32(rowRoot)
		if n.state() == StateLive {
			next = s.heads.at(n.winner).parent
		} else {
			p.kept[par] = true
			kp, ok := s.small.kept[par]
			if !ok {
				return
			}
			next = kp.parent
		}
		child, par = par, next
	}
}

// rendered reports whether node row r is live or kept for its children.
func (p *placer) rendered(r uint32) bool {
	switch p.s.nodes.at(r).state() {
	case StateLive:
		return true
	case StateDeleted, StateKept:
		return p.kept[r]
	}
	return false
}

// step8 places each rendered node by its parent case (F-207).
func (p *placer) step8() {
	s := p.s
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if !p.rendered(r) {
			continue
		}
		pv, ok := s.placementOf(r)
		if !ok {
			p.how[r] = howOrphan // a kept folder with no version to place it from
			continue
		}
		switch s.parentCase(r, pv.parent) {
		case caseRoot:
			p.how[r] = howRoot
		case caseRecovered:
			p.how[r], p.why[r] = howRecovered, WhyParent
		case caseOrphan:
			p.how[r] = howOrphan
		default:
			p.how[r], p.edge[r] = howFolder, pv.parent
		}
	}
}

// cycles cuts each cycle of folder edges at the edge the latest version
// gives (F-208): that folder goes under Recovered with its subtree. Each
// folder has one edge, so the cycles are disjoint and one walk over the
// edges finds each.
func (p *placer) cycles() {
	s := p.s
	const (
		fresh = iota
		onPath
		done
	)
	color := make([]uint8, s.nodes.len())
	pos := make([]int, s.nodes.len())
	var path []uint32
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if p.how[r] != howFolder || color[r] != fresh {
			continue
		}
		path = path[:0]
		for x := r; p.how[x] == howFolder && color[x] != done; x = p.edge[x] {
			if color[x] == onPath {
				cut := path[pos[x]]
				for _, y := range path[pos[x]+1:] {
					if p.later(y, cut) > 0 {
						cut = y
					}
				}
				p.how[cut], p.why[cut] = howRecovered, WhyCycle
				break
			}
			color[x], pos[x] = onPath, len(path)
			path = append(path, x)
		}
		for _, y := range path {
			color[y] = done
		}
	}
}

// later compares the versions that place rendered node rows a and b in
// step 6's order (F-205).
func (p *placer) later(a, b uint32) int {
	va, _ := p.s.placementOf(a)
	vb, _ := p.s.placementOf(b)
	return versionOrder(va.written, &va.id, vb.written, &vb.id)
}

// released reports whether the release set names node row r's orphan
// root.
func (p *placer) released(r uint32) bool { return p.s.releases(p.s.rootOf(r)) }

// rootOf returns node row r's orphan root as the release set names it
// (Root, F-207): its node and the parent id that holds it back, its own id
// for a kept folder with no version to place it from (F-206), as Orphans
// gives them. Only a row that is an orphan root has one.
func (s *Snapshot) rootOf(r uint32) Root {
	id := s.nodes.at(r).id
	if pv, ok := s.placementOf(r); ok {
		return Root{Node: id, Missing: s.nodes.at(pv.parent).id}
	}
	return Root{Node: id, Missing: id}
}

// releases reports whether the release set releases orphan root rt: the
// set names it, or, in the mode "every orphan root but these"
// (Input.ReleaseAllBut), does not name it (the main Claude session's
// decision G1 of 2026-12-15). A node's own placement and each of its
// conflict copies are roots of their own, released apart (finding
// rules/f207-release-keyed-by-node), but two of them that one parent id
// holds back are one root, released together (finding
// rules/rules/release-apart-overstated): a winner and a copy waiting for
// one missing folder show once that one root is released.
func (s *Snapshot) releases(rt Root) bool { return s.small.release[rt] != s.small.releaseAllBut }

// resolve gives each rendered node its status by going up its edges, which
// no longer form a cycle, to the root, Recovered or an orphan root: shown,
// or waiting under an orphan root the release set does not name.
func (p *placer) resolve() {
	s := p.s
	var path []uint32
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if p.how[r] == howNone || p.status[r] != statusUnknown {
			continue
		}
		path = path[:0]
		x := r
		var st uint8
		for {
			if p.status[x] != statusUnknown {
				st = p.status[x]
				break
			}
			path = append(path, x)
			switch p.how[x] {
			case howRoot, howRecovered:
				st = statusShown
			case howOrphan:
				st = statusWaits
				if p.released(x) {
					st = statusShown
				}
			case howFolder:
				x = p.edge[x]
				continue
			default:
				st = statusHidden
			}
			break
		}
		for _, y := range path {
			p.status[y] = st
		}
	}
}

// storedName returns the name node row r is shown under before any suffix:
// the stored name of the version that places it, or for a kept folder
// with no such version its node id in 32 lower-case hex characters
// [judgement: no record gives it a name].
func (s *Snapshot) storedName(r uint32) string {
	if pv, ok := s.placementOf(r); ok {
		return s.names.get(pv.name)
	}
	id := s.nodes.at(r).id
	return hex.EncodeToString(id[:])
}

// psinceOf returns node row r's placement-since (3.3 step 9): that of the
// version that places it, or 0 for a kept folder with none [judgement].
func (s *Snapshot) psinceOf(r uint32) int64 {
	pv, _ := s.placementOf(r)
	return pv.psince
}

// collisionKey returns name's collision key (names.CollisionKey), which
// costs about 0.15 µs for a 12-byte ASCII name and 9 to 10 µs for one of
// 254 bytes that folds case by case [measured by the review of commit
// d9f5327, and again at commit 664a985, Apple M4 Max], so the tree
// computes it through here, where a test can count it.
func collisionKey(name string) string {
	if keyComputed != nil {
		keyComputed(name)
	}
	return names.CollisionKey(name)
}

// keyComputed, when not nil, is called with each name whose collision key
// the tree computes (collisionKey). Only tests set it, to count the keys
// Decode computes (finding cache/decode-step9-cost-same-name-group).
var keyComputed func(name string)

// keyHash returns the first 8 bytes of the SHA-256 of a collision key, as
// the folder index keeps it (layout 2.2).
func keyHash(key string) uint64 {
	sum := sha256.Sum256([]byte(key))
	return binary.BigEndian.Uint64(sum[:8])
}

// folderOf returns the folder row where a shown node row r shows: its
// edge, the root or Recovered.
func (p *placer) folderOf(r uint32) uint32 {
	switch {
	case p.how[r] == howFolder:
		return p.edge[r]
	case p.how[r] == howRoot:
		return rowRoot
	}
	return rowRecovered
}

// names runs step 9 (F-209) in every folder that shows, the root and
// Recovered included, and returns the folder index's entries in its order
// (folderEntryCompare). In each folder the children whose stored names
// have equal collision keys form a group, ordered by placement-since and
// node id; the first member keeps its name, and the other members of
// every group, in ascending order of (placement-since, node id), get a
// suffix of 8 hex characters, or 16 or 32 when that name's key equals the
// key of a name already shown in the folder.
func (p *placer) names() []folderEntry {
	s := p.s
	var entries []folderEntry
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if p.status[r] == statusShown {
			entries = append(entries, folderEntry{folder: p.folderOf(r), node: r, hash: keyHash(collisionKey(s.storedName(r)))})
		}
	}
	slices.SortFunc(entries, func(a, b folderEntry) int {
		return cmp.Or(cmp.Compare(a.folder, b.folder), cmp.Compare(a.hash, b.hash),
			bytes.Compare(s.nodes.at(a.node).id[:], s.nodes.at(b.node).id[:]))
	})
	for lo := 0; lo < len(entries); {
		hi := lo + 1
		for hi < len(entries) && entries[hi].folder == entries[lo].folder {
			hi++
		}
		nameFolder(s, entries[lo:hi], nil, func(r uint32, n uint8) { p.suffix[r] = n })
		lo = hi
	}
	unsuffixedFirst(entries, func(r uint32) bool { return p.suffix[r] != 0 })
	return entries
}

// folderEntryCompare orders folder index entries by folder, key hash,
// whether the node shows with a collision suffix, the nodes that show with
// none first, and node id (layout 2.2, as the note of 2026-12-12 beside it
// changes it): so the member of a group that keeps its stored name, the
// one a lookup in exact mode can find before any suffixed member, is the
// first of its hash's entries, and Stat of it reads no other member of
// its group (finding tests/hostile/recovered-name-per-stat-unsuffixed-member).
// A node's suffix is read from its node row, and only for two entries of
// one folder and hash: an entry compared with those of other folders, as
// the folder index's pages' last entries are, reads no node row of theirs
// (finding round-d/tests/cost-tests-miss-scans-outside-the-two-lists,
// whose counting at the node table's accessors showed those reads).
func (s *Snapshot) folderEntryCompare(a, b folderEntry) int {
	if c := cmp.Or(cmp.Compare(a.folder, b.folder), cmp.Compare(a.hash, b.hash)); c != 0 {
		return c
	}
	na, nb := s.nodes.at(a.node), s.nodes.at(b.node)
	return cmp.Or(cmpBool(na.suffix != 0, nb.suffix != 0), bytes.Compare(na.id[:], nb.id[:]))
}

// unsuffixedFirst puts, in each run of es with one folder and hash, the
// entries whose node shows with no suffix (suffixed false) before the
// others, each part keeping its order: from entries ordered by folder, hash
// and node id, the folder index's order for those suffixes.
func unsuffixedFirst(es []folderEntry, suffixed func(r uint32) bool) {
	var later []folderEntry
	for lo := 0; lo < len(es); {
		hi := lo + 1
		for hi < len(es) && es[hi].folder == es[lo].folder && es[hi].hash == es[lo].hash {
			hi++
		}
		if hi-lo > 1 {
			run, k := es[lo:hi], 0
			later = later[:0]
			for _, e := range run {
				if suffixed(e.node) {
					later = append(later, e)
				} else {
					run[k] = e
					k++
				}
			}
			copy(run[k:], later)
		}
		lo = hi
	}
}

// since orders two node rows by placement-since, then node id (F-209).
func (s *Snapshot) since(a, b uint32) int {
	return cmp.Or(cmp.Compare(s.psinceOf(a), s.psinceOf(b)), bytes.Compare(s.nodes.at(a).id[:], s.nodes.at(b).id[:]))
}

// nameFolder names the children of one folder, given as its index entries
// in index order, calling set with the suffix of each member that does not
// keep its stored name; every other child's suffix is 0. keys is nil, or
// holds the collision key of each entry's stored name, which the caller
// has computed for the entry's hash, so that nameFolder computes none of
// them again (finding cache/decode-step9-cost-same-name-group).
func nameFolder(s *Snapshot, es []folderEntry, keys []string, set func(r uint32, n uint8)) {
	keyOf := func(i int) string {
		if keys != nil {
			return keys[i]
		}
		return collisionKey(s.storedName(es[i].node))
	}
	var others []uint32
	for lo := 0; lo < len(es); {
		hi := lo + 1
		for hi < len(es) && es[hi].hash == es[lo].hash {
			hi++
		}
		if hi-lo > 1 {
			// Equal hashes: group by the keys themselves.
			type keyed struct {
				key string
				row uint32
			}
			ks := make([]keyed, 0, hi-lo)
			for i := lo; i < hi; i++ {
				ks = append(ks, keyed{keyOf(i), es[i].node})
			}
			slices.SortFunc(ks, func(a, b keyed) int { return cmp.Or(cmp.Compare(a.key, b.key), s.since(a.row, b.row)) })
			for i := 1; i < len(ks); i++ {
				if ks[i].key == ks[i-1].key {
					others = append(others, ks[i].row)
				}
			}
		}
		lo = hi
	}
	if len(others) == 0 {
		return
	}
	slices.SortFunc(others, s.since)
	given := make(map[string]bool)
	for _, r := range others {
		stored, id := s.storedName(r), s.nodes.at(r).id
		for _, n := range suffixLengths {
			name := withSuffix(stored, hex.EncodeToString(id[:])[:n])
			key := collisionKey(name)
			if n == 32 || !given[key] && !hasKey(es, key, keyOf) {
				set(r, n)
				given[key] = true
				break
			}
		}
	}
}

// hasKey reports whether a child among es, a folder's index entries in
// index order, has a stored name whose collision key is key; keyOf gives
// the key of the i'th entry's stored name. Every member of a group has its
// group's key, and the group's first member shows under its stored name,
// so this says whether a stored name shown in the folder has that key.
func hasKey(es []folderEntry, key string, keyOf func(i int) string) bool {
	h := keyHash(key)
	i, _ := slices.BinarySearchFunc(es, h, func(e folderEntry, h uint64) int { return cmp.Compare(e.hash, h) })
	for ; i < len(es) && es[i].hash == h; i++ {
		if keyOf(i) == key {
			return true
		}
	}
	return false
}

// withSuffix returns name with " (" + hexid + ")" inserted before its
// extension, the last "." and the bytes after it unless that "." is the
// name's first or last byte, or added at the end when it has none (F-209).
func withSuffix(name, hexid string) string {
	if i := lastDot(name); i > 0 {
		return name[:i] + " (" + hexid + ")" + name[i:]
	}
	return name + " (" + hexid + ")"
}

// lastDot returns the index of name's extension: its last ".", unless that
// "." is its first or last byte; else -1.
func lastDot(name string) int {
	i := bytes.LastIndexByte([]byte(name), '.')
	if i <= 0 || i == len(name)-1 {
		return -1
	}
	return i
}

// placedFields returns the placement flags and rendered parent of a node
// placed by how, why, edge and status, a cut cycle edge being howRecovered
// with WhyCycle (3.3 steps 7 and 8).
func placedFields(how uint8, why Why, edge uint32, status uint8) (flags uint16, rparent uint32) {
	switch {
	case how == howNone:
	case status == statusShown:
		rparent = folderOfHow(how, edge)
		if how == howOrphan {
			flags |= nfOrphan
			why = WhyReleased
		}
		flags |= uint16(why) << nfWhyShift
	case status == statusWaits:
		flags |= nfWaits
		if how == howOrphan {
			flags |= nfOrphan
		} else {
			rparent = edge
		}
	}
	return flags, rparent
}

// folderOfHow returns the folder row a shown node placed by how shows in:
// its edge, the root or Recovered.
func folderOfHow(how uint8, edge uint32) uint32 {
	switch how {
	case howFolder:
		return edge
	case howRoot:
		return rowRoot
	}
	return rowRecovered
}

// stateAfter returns the state node row n has once step 7 has run: a
// deleted folder is StateKept when kept is true, StateDeleted otherwise.
func stateAfter(n *nodeRow, kept bool) State {
	switch st := n.state(); {
	case st != StateDeleted && st != StateKept:
		return st
	case kept:
		return StateKept
	}
	return StateDeleted
}

// write stores what steps 7 to 9 gave: each node row's state, rendered
// parent, suffix and placement flags, changing only the rows that differ,
// and the folder index, built whole.
func (p *placer) write(entries []folderEntry) {
	s := p.s
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		n := s.nodes.at(r)
		flags, rparent := p.placed(r)
		if n.flags != flags || n.rparent != rparent || n.suffix != p.suffix[r] {
			m := s.nodes.mut(r)
			m.flags, m.rparent, m.suffix = flags, rparent, p.suffix[r]
		}
	}
	s.folders = newFolderIndex(entries)
}
