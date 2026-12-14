// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// This file is the decoder's tree: section 7's "How records combine into a
// tree" (F-199 to F-210) and its tree listing (F-211), written from the
// specification's words alone. mergeTree applies the rules in their order:
// versions (F-199), a move's content (F-202), counted bases and heads
// (F-200, F-201), discards and kept heads (F-203), groups, winner and
// conflict heads (F-204, F-205), states and folders kept for their
// children (F-206), placement (F-207), cycles (F-208), and the names shown
// in each folder (F-209, F-210).

// Node kinds as a put's node kind field gives them; 0 is a kind not known
// yet (F-207).
const (
	kindNotKnown byte = 0
	kindFile     byte = 1
	kindFolder   byte = 2
)

// The record kinds the tree reads (section 7).
const (
	recPut     byte = 0x01
	recMove    byte = 0x02
	recDelete  byte = 0x03
	recDiscard byte = 0x04
)

// rootID is the root folder's id, 16 zero bytes (F-125).
var rootID = string(make([]byte, 16))

// refusedVersion is what a device recorded for a version of a segment it
// refused: its node id and its base ids (F-200, F-218).
type refusedVersion struct {
	node  string
	bases []string
}

// orphanRoot names an orphan root (F-207): its node id and the parent id
// that holds it back, the parent id of the version it is placed from, or
// the node's own id for a folder kept for its children with no version to
// place it from. A device's release set is a set of them.
type orphanRoot struct {
	node, holder string
}

// tversion is a merged put, move or delete: a version (F-199), unless it is
// a move whose chain reaches a delete (F-202).
type tversion struct {
	id, node string   // version id (F-129) and node id
	rec      byte     // record kind
	parent   string   // a put's or a move's parent id
	name     string   // a put's or a move's stored name bytes (F-133)
	bases    []string // base ids
	written  int64    // written time (F-128)

	kind    byte   // a put's node kind, or a move's from its content (F-202)
	content string // a file's size, executable bit and (chunk id, plain length) list (F-204)
	waiting bool   // a move whose content is waiting (F-202)
	gone    bool   // a move whose chain reaches a delete, so not a version (F-202)

	counted []*tversion // its counted bases (F-200)
	since   *int64      // its placement-since, once known (F-209)
	busy    bool        // its placement-since is being found (F-209)
}

// tnode is a node that has a version (F-199).
type tnode struct {
	id        string
	versions  []*tversion
	heads     []*tversion   // F-201
	groups    [][]*tversion // the kept heads in groups, each latest last (F-203, F-204)
	state     string        // "live", "deleted", "kept" or, with no head, "unknown" (F-206)
	kind      byte          // F-205, F-207
	winner    *tversion     // the winner's representative, when live (F-205)
	conflicts []*tversion   // the conflict heads' representatives (F-205)
	keptFrom  *tversion     // for a deleted folder, what F-206 places it from
	item      *titem        // where it shows, when live or kept
}

// titem is what the tree places (F-207): a live node, a folder kept for its
// children, or a conflict head.
type titem struct {
	node     *tnode
	from     *tversion // the version it is placed from; nil for a kept folder with none (F-206)
	conflict bool
	at       int    // where its parent id puts it
	in       *tnode // for atFolder, the folder
	holder   string // for atOrphan, the id that holds the orphan root back (F-211)
	name     string // the name a node shows under (F-209)
}

// Where an item's parent id puts it (F-207, F-208).
const (
	atRoot = iota
	atRecovered
	atFolder
	atOrphan
)

// tree is the tree a device shows (section 7).
type tree struct {
	versions  map[string]*tversion      // every merged put, move and delete, by version id
	refused   map[string]refusedVersion // the device's refused versions, by version id
	release   map[orphanRoot]bool       // the device's release set (F-207)
	nodes     map[string]*tnode         // every node that has a version, by node id
	items     []*titem
	recovered string // the name Recovered shows under (F-210)
	fault     error  // a rule this tree could not follow, which mergeTree returns
}

// mergeTree merges records into the tree of a device that refused the
// versions refused and whose release set is release (section 7).
func mergeTree(recs []record, refused map[string]refusedVersion, release map[orphanRoot]bool) (*tree, error) {
	t := &tree{versions: map[string]*tversion{}, refused: refused, release: release, nodes: map[string]*tnode{}}
	discards := map[string][]string{} // targets, by the discard's node id
	for _, r := range recs {
		switch r.kind {
		case recPut, recMove, recDelete:
			v, err := parseVersion(r)
			if err != nil {
				return nil, err
			}
			t.versions[v.id] = v // records with equal version ids are one version (F-199)
		case recDiscard:
			var node, target string
			for _, f := range r.fields {
				switch f.tag {
				case 0x01:
					node = string(f.value)
				case 0x0b:
					target = string(f.value)
				}
			}
			discards[node] = append(discards[node], target)
		} // a raise-min-writer, or a record of any other kind, is not a version (F-199)
	}
	for _, v := range t.versions {
		if v.rec == recMove {
			t.follow(v)
		}
	}
	for _, v := range t.versions {
		if v.gone {
			continue
		}
		n := t.nodes[v.node]
		if n == nil {
			n = &tnode{id: v.node}
			t.nodes[v.node] = n
		}
		n.versions = append(n.versions, v)
	}
	for _, n := range t.nodes {
		t.derive(n, discards[n.id])
	}
	for _, n := range t.nodes {
		if n.state == "live" {
			t.walk(n.winner.parent)
			for _, c := range n.conflicts {
				t.walk(c.parent)
			}
		}
	}
	if err := t.place(); err != nil {
		return nil, err
	}
	t.cutCycles()
	t.nameAll()
	if t.fault != nil {
		return nil, t.fault
	}
	return t, nil
}

// parseVersion reads a put's, move's or delete's fields (section 7's field
// table), which the decoder has checked (F-172).
func parseVersion(r record) (*tversion, error) {
	v := &tversion{id: string(r.version), rec: r.kind}
	var size, exec, chunks []byte
	for _, f := range r.fields {
		switch f.tag {
		case 0x01:
			v.node = string(f.value)
		case 0x02:
			v.parent = string(f.value)
		case 0x03:
			v.name = string(f.value)
		case 0x04:
			v.kind = f.value[0]
		case 0x05:
			size = f.value
		case 0x07:
			exec = f.value
		case 0x08:
			chunks = f.value
		case 0x09:
			for i := 0; i+32 <= len(f.value); i += 32 {
				v.bases = append(v.bases, string(f.value[i:i+32]))
			}
		case 0x0a:
			v.written = int64(binary.BigEndian.Uint64(f.value))
		}
	}
	if v.rec == recPut && v.kind == kindFile {
		sr := &reader{b: size}
		n := sr.varint()
		pairs, err := chunkPairs(chunks)
		if sr.err != nil || err != nil {
			return nil, fmt.Errorf("record %x: a size or chunk list that does not read: %v %v", r.version, sr.err, err)
		}
		v.content = fmt.Sprintf("%d %x %x", n, exec, pairs)
	}
	return v, nil
}

// chunkPairs reads a chunk list (F-126) and returns each entry's chunk id
// and plain length, without its location.
func chunkPairs(list []byte) ([]byte, error) {
	r := &reader{b: list}
	var out []byte
	for len(r.b) > 0 && r.err == nil {
		loc := r.num(1)
		id := r.take(32)
		if loc != 0x02 {
			r.take(16)
		}
		if loc == 0x01 {
			r.varint()
			r.varint()
		}
		out = binary.BigEndian.AppendUint64(append(out, id...), r.varint())
	}
	return out, r.err
}

// order orders versions by written time, a signed number, then by version
// id, an unsigned one (F-205).
func order(a, b *tversion) int {
	if c := cmp.Compare(a.written, b.written); c != 0 {
		return c
	}
	return strings.Compare(a.id, b.id)
}

// later reports whether a is later than b (F-205); any version is later
// than none.
func later(a, b *tversion) bool { return b == nil || order(a, b) > 0 }

// replace returns what ids become once each id that names a refused version
// of the node, one that is not present, is replaced by that version's own
// base ids, and so on, a visited set ending any loop (F-200). An id of
// another node's refused version is not replaced.
func (t *tree) replace(node string, ids []string) []string {
	var out []string
	seen := map[string]bool{}
	var visit func(id string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		if r, ok := t.refused[id]; ok && r.node == node && t.versions[id] == nil {
			for _, b := range r.bases {
				visit(b)
			}
			return
		}
		out = append(out, id)
	}
	for _, id := range ids {
		visit(id)
	}
	return out
}

// follow follows a move's base through moves to a put (F-202), each step's
// ids replaced through refused versions (F-200), taking the latest present
// version of the move's node among them. The move takes that put's kind
// and content. Its content is waiting when a step reaches no version of
// its node, and it is not a version when a step reaches a delete.
func (t *tree) follow(m *tversion) {
	seen := map[string]bool{}
	for cur := m; ; {
		if seen[cur.id] { // a loop, which only a cycle of version ids could make
			m.waiting = true
			return
		}
		seen[cur.id] = true
		var next *tversion
		for _, id := range t.replace(m.node, cur.bases) {
			if v := t.versions[id]; v != nil && v.node == m.node && later(v, next) {
				next = v
			}
		}
		switch {
		case next == nil:
			m.waiting = true
			return
		case next.rec == recDelete:
			m.gone = true
			return
		case next.rec == recPut:
			m.kind, m.content = next.kind, next.content
			return
		}
		cur = next
	}
}

// derive finds a node's counted bases and heads (F-200, F-201), its kept
// heads (F-203), their groups, its winner and conflict heads (F-204,
// F-205), its state, its kind and, for a deleted folder, what it would be
// placed from (F-206, F-207).
func (t *tree) derive(n *tnode, discarded []string) {
	present := map[string]*tversion{}
	for _, v := range n.versions {
		present[v.id] = v
	}
	named := map[string]bool{}
	for _, v := range n.versions {
		for _, id := range t.replace(n.id, v.bases) {
			// An id of no present version, or another node's, never
			// counts, and a version is never its own counted base.
			if b := present[id]; b != nil && b != v {
				v.counted = append(v.counted, b)
				named[id] = true
			}
		}
	}
	for _, v := range n.versions {
		if !named[v.id] {
			n.heads = append(n.heads, v)
		}
	}
	applied := map[string]bool{}
	for _, target := range discarded {
		if v := present[target]; v != nil && v.rec != recDelete {
			applied[target] = true
		}
	}
	var live, kept []*tversion
	for _, h := range n.heads {
		if h.rec != recDelete {
			live = append(live, h)
			if !applied[h.id] {
				kept = append(kept, h)
			}
		}
	}
	if len(kept) == 0 {
		kept = live // the node's discards are void
	}
	switch {
	case len(kept) > 0:
		n.state = "live"
		n.group(kept)
	case len(n.heads) > 0:
		n.state = "deleted"
		var latest *tversion
		for _, v := range n.versions {
			if v.rec != recDelete && later(v, latest) {
				latest = v
			}
		}
		if latest != nil {
			n.kind = latest.kind
		}
		for _, h := range n.heads {
			for _, b := range h.counted {
				if b.rec != recDelete && later(b, n.keptFrom) {
					n.keptFrom = b
				}
			}
		}
	default:
		// Versions but no head, which only versions whose bases name
		// each other in a loop give: unknown, and not shown (F-206).
		n.state = "unknown"
	}
}

// group puts a live node's kept heads in groups, and finds its winner,
// kind and conflict heads (F-204, F-205): every group but the winner of a
// node that is not a folder node, a file node or one whose kind is not
// known because its winner's content is waiting.
func (n *tnode) group(kept []*tversion) {
	byKey := map[string][]*tversion{}
	for _, h := range kept {
		key := fmt.Sprintf("folder %x %x", h.parent, h.name)
		switch {
		case h.waiting:
			key = fmt.Sprintf("waiting %x", h.id)
		case h.kind == kindFile:
			key = fmt.Sprintf("file %x %x %x", h.parent, h.name, h.content)
		}
		byKey[key] = append(byKey[key], h)
	}
	for _, g := range byKey {
		slices.SortFunc(g, order)
		n.groups = append(n.groups, g)
	}
	slices.SortFunc(n.groups, func(a, b []*tversion) int { return order(a[len(a)-1], b[len(b)-1]) })
	last := n.groups[len(n.groups)-1]
	n.winner = last[len(last)-1]
	n.kind = n.winner.kind
	if n.kind != kindFolder {
		for _, g := range n.groups[:len(n.groups)-1] {
			n.conflicts = append(n.conflicts, g[len(g)-1])
		}
	}
}

// walk walks up from a parent id: it keeps each deleted folder it meets for
// its children and goes on from each folder's placement, and it stops at
// the root, at a node it already visited, and at a parent that is not a
// folder (F-206).
func (t *tree) walk(id string) {
	seen := map[string]bool{}
	for id != rootID && !seen[id] {
		seen[id] = true
		n := t.nodes[id]
		if n == nil || n.kind != kindFolder {
			return
		}
		from := n.winner
		if n.state != "live" {
			n.state, from = "kept", n.keptFrom
		}
		if from == nil {
			return
		}
		id = from.parent
	}
}

// place makes the items and finds where each one's parent id puts it
// (F-206, F-207). An orphan root that the release set names, by its node
// id and the id that holds it back, is placed under Recovered, and the
// placements of a node that one parent id holds back are one such root.
func (t *tree) place() error {
	for _, id := range slices.Sorted(maps.Keys(t.nodes)) {
		n := t.nodes[id]
		switch n.state {
		case "live":
			n.item = &titem{node: n, from: n.winner}
			t.items = append(t.items, n.item)
			for _, c := range n.conflicts {
				t.items = append(t.items, &titem{node: n, from: c, conflict: true})
			}
		case "kept":
			n.item = &titem{node: n, from: n.keptFrom}
			t.items = append(t.items, n.item)
		}
	}
	for _, it := range t.items {
		if it.from == nil { // a kept folder with nothing to place it from: an orphan root (F-206)
			it.at, it.holder = atOrphan, it.node.id
			continue
		}
		p := it.from.parent
		q := t.nodes[p]
		switch {
		case p == rootID:
			it.at = atRoot
		case p == it.node.id || (q != nil && q.kind == kindFile):
			it.at = atRecovered
		case q == nil || q.kind == kindNotKnown:
			it.at, it.holder = atOrphan, p
		case q.item == nil:
			return fmt.Errorf("node %x is placed in folder %x, which is deleted and not kept for its children", it.node.id, p)
		default:
			it.at, it.in = atFolder, q
		}
	}
	for _, it := range t.items {
		if it.at == atOrphan && t.release[orphanRoot{it.node.id, it.holder}] {
			it.at, it.holder = atRecovered, ""
		}
	}
	return nil
}

// cutCycles adds the folders' parent edges in ascending order of the
// versions that give them, and sends to Recovered each folder whose edge
// would close a cycle (F-208).
func (t *tree) cutCycles() {
	var edges []*titem
	for _, it := range t.items {
		if !it.conflict && it.node.kind == kindFolder && it.at == atFolder {
			edges = append(edges, it)
		}
	}
	slices.SortFunc(edges, func(a, b *titem) int { return order(a.from, b.from) })
	up := map[string]string{} // a forest of the edges added, for whether two folders are joined
	top := func(id string) string {
		for up[id] != "" {
			id = up[id]
		}
		return id
	}
	for _, it := range edges {
		a, b := top(it.node.id), top(it.in.id)
		if a == b {
			it.at, it.in = atRecovered, nil
			continue
		}
		up[a] = b
	}
}

// nameAll names the nodes shown in each folder (F-209) and then Recovered
// (F-210).
func (t *tree) nameAll() {
	const inRoot, inRecovered = "root", "Recovered" // neither is 16 bytes, so neither is a node id
	children := map[string][]*titem{}
	for _, it := range t.items {
		switch {
		case it.conflict:
			// a conflict copy's name is the mirror's (F-205)
		case it.at == atRoot:
			children[inRoot] = append(children[inRoot], it)
		case it.at == atRecovered:
			children[inRecovered] = append(children[inRecovered], it)
		case it.at == atFolder:
			children[it.in.id] = append(children[it.in.id], it)
		}
	}
	var shownInRoot map[string]bool
	for folder, items := range children {
		shown := t.nameChildren(items)
		if folder == inRoot {
			shownInRoot = shown
		}
	}
	t.recovered = "Recovered"
	for i := 1; shownInRoot[string(collisionKey([]byte(t.recovered)))]; i++ {
		t.recovered = "Recovered (CloudCrypt)"
		if i > 1 {
			t.recovered = fmt.Sprintf("Recovered (CloudCrypt %d)", i)
		}
	}
}

// nameChildren names the nodes shown in one folder (F-209). Those whose
// stored names have equal collision keys form a group, ordered by
// placement-since and then node id; the first keeps its name, and the
// others, in that order across the folder, take 8, 16 or 32 hex characters
// of their node id. It returns the collision keys of the names shown.
func (t *tree) nameChildren(items []*titem) map[string]bool {
	byPlace := func(a, b *titem) int {
		if c := cmp.Compare(t.itemSince(a), t.itemSince(b)); c != 0 {
			return c
		}
		return strings.Compare(a.node.id, b.node.id)
	}
	groups := map[string][]*titem{}
	for _, it := range items {
		key := string(collisionKey([]byte(stored(it))))
		groups[key] = append(groups[key], it)
	}
	shown := map[string]bool{}
	var others []*titem
	for key, g := range groups {
		slices.SortFunc(g, byPlace)
		g[0].name, shown[key] = stored(g[0]), true
		others = append(others, g[1:]...)
	}
	slices.SortFunc(others, byPlace)
	for _, it := range others {
		id := hex.EncodeToString([]byte(it.node.id))
		for _, n := range []int{8, 16, 32} {
			if it.name = suffixed(stored(it), id[:n]); !shown[string(collisionKey([]byte(it.name)))] {
				break
			}
		}
		shown[string(collisionKey([]byte(it.name)))] = true
	}
	return shown
}

// stored is the stored name an item is named from (F-209): that of the
// version it is placed from, or, for a folder kept for its children with
// no version to place it from, shown once released directly under
// Recovered, its node id in 32 lower-case hex characters.
func stored(it *titem) string {
	if it.from == nil {
		return hex.EncodeToString([]byte(it.node.id))
	}
	return it.from.name
}

// itemSince is an item's placement-since (F-209): that of the version it
// is placed from, or 0 for a folder kept for its children with no version
// to place it from.
func (t *tree) itemSince(it *titem) int64 {
	if it.from == nil {
		return 0
	}
	return t.since(it.from)
}

// since is a version's placement-since (F-209): its written time, unless
// it has counted bases with its parent id and stored name, in which case
// the smallest placement-since among those bases. Two or more versions
// each of which reaches every other through such bases form a loop, and
// share one: the smallest placement-since of such a base of theirs outside
// the loop, or, with none, the smallest written time among them. A
// version whose placement-since is being found is marked busy, so that a
// walk that came back to it stops with an error, never going on without
// end; the loop rule leaves no such walk.
func (t *tree) since(v *tversion) int64 {
	if v.since != nil {
		return *v.since
	}
	if v.busy {
		t.fault = fmt.Errorf("the placement-since of version %x depends on itself (F-209)", v.id)
		return v.written
	}
	loop := loopOf(v)
	for _, m := range loop {
		m.busy = true
	}
	s, found := int64(0), false
	for _, m := range loop {
		for _, b := range samePlace(m) {
			if !slices.Contains(loop, b) {
				if bs := t.since(b); !found || bs < s {
					s, found = bs, true
				}
			}
		}
	}
	if !found {
		s = v.written
		for _, m := range loop {
			s = min(s, m.written)
		}
	}
	for _, m := range loop {
		m.busy, m.since = false, &s
	}
	return s
}

// samePlace returns v's counted bases with its parent id and stored name
// (F-209); a delete has neither.
func samePlace(v *tversion) []*tversion {
	var out []*tversion
	for _, b := range v.counted {
		if v.rec != recDelete && b.rec != recDelete && b.parent == v.parent && b.name == v.name {
			out = append(out, b)
		}
	}
	return out
}

// reach returns the versions that v reaches through counted bases with
// their parent id and stored name, each once (F-209).
func reach(v *tversion) map[*tversion]bool {
	seen := map[*tversion]bool{}
	todo := samePlace(v)
	for len(todo) > 0 {
		u := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if !seen[u] {
			seen[u] = true
			todo = append(todo, samePlace(u)...)
		}
	}
	return seen
}

// loopOf returns v and every other version that v reaches and that reaches
// v, through counted bases with their parent id and stored name: the loop
// v is in, or v alone, when v does not reach itself (F-209).
func loopOf(v *tversion) []*tversion {
	out := []*tversion{v}
	r := reach(v)
	if !r[v] {
		return out
	}
	for u := range r {
		if u != v && reach(u)[v] {
			out = append(out, u)
		}
	}
	return out
}

// suffixed inserts " (", the id and ")" before a name's extension, its last
// "." and the bytes after it unless that "." is the name's first or last
// byte, or adds them at the end when it has no extension (F-209).
func suffixed(name, id string) string {
	if i := strings.LastIndexByte(name, '.'); i > 0 && i < len(name)-1 {
		return name[:i] + " (" + id + ")" + name[i:]
	}
	return name + " (" + id + ")"
}

// folderPath returns the path of the folder an item shows in, or the id
// that holds back the orphan root it waits under (F-207, F-211).
func (t *tree) folderPath(it *titem) (path, holder string) {
	switch it.at {
	case atRoot:
		return "/", ""
	case atRecovered:
		return "/" + hex.EncodeToString([]byte(t.recovered)), ""
	case atOrphan:
		return "", it.holder
	}
	return t.nodePath(it.in.item)
}

// nodePath returns the path of a node's item, or the id that holds back the
// orphan root it waits under (F-211).
func (t *tree) nodePath(it *titem) (path, holder string) {
	path, holder = t.folderPath(it)
	if holder != "" {
		return "", holder
	}
	return strings.TrimSuffix(path, "/") + "/" + hex.EncodeToString([]byte(it.name)), ""
}

// fields gives a path and a holder as the listing writes them (F-211).
func fields(path, holder string) (string, string) {
	if holder != "" {
		return "-", hex.EncodeToString([]byte(holder))
	}
	return path, "-"
}

// listing writes the tree listing (F-211): a line for each node that is
// live, deleted or kept, and for each conflict head, sorted, each once.
func (t *tree) listing() []byte {
	var lines []string
	for _, n := range t.nodes {
		if n.state == "unknown" {
			continue
		}
		kind := map[byte]string{kindNotKnown: "-", kindFile: "file", kindFolder: "folder"}[n.kind]
		winner, path, holder := "-", "-", "-"
		if n.state == "live" {
			winner = hex.EncodeToString([]byte(n.winner.id))
		}
		if n.item != nil {
			path, holder = fields(t.nodePath(n.item))
		}
		lines = append(lines, fmt.Sprintf("node %x %s %s %s %s %s", n.id, n.state, kind, winner, path, holder))
	}
	for _, it := range t.items {
		if it.conflict {
			path, holder := fields(t.folderPath(it))
			lines = append(lines, fmt.Sprintf("conflict %x %x %s %s", it.node.id, it.from.id, path, holder))
		}
	}
	slices.Sort(lines)
	var out bytes.Buffer
	for _, line := range slices.Compact(lines) {
		out.WriteString(line + "\n")
	}
	return out.Bytes()
}

// vaultTree merges the records of every segment of a decoded vault, with
// no refused version and no orphan root released, and returns its tree
// listing (F-211).
func vaultTree(v *vault) ([]byte, error) {
	var recs []record
	for _, id := range slices.Sorted(maps.Keys(v.segs)) {
		recs = append(recs, v.segs[id].records...)
	}
	t, err := mergeTree(recs, nil, nil)
	if err != nil {
		return nil, err
	}
	return t.listing(), nil
}

// collisionKey is the collision key of a stored name (F-209).
func collisionKey(name []byte) []byte { return collisionKeyWith(name, norm.NFD.String) }

// collisionKeyWith computes a collision key in F-209's three steps, with
// nfd as NFD. It splits the name into stretches of well-formed UTF-8
// characters between stray bytes, which stay in place; then decomposes
// each stretch, replaces each character by its fold class's
// representative, and decomposes the result again.
func collisionKeyWith(name []byte, nfd func(string) string) []byte {
	var key, stretch []byte
	end := func() {
		var folded strings.Builder
		for _, r := range nfd(string(stretch)) {
			folded.WriteRune(foldRep(r))
		}
		key = append(key, nfd(folded.String())...)
		stretch = stretch[:0]
	}
	for len(name) > 0 {
		r, n := utf8.DecodeRune(name) // well-formed: no overlong form, no surrogate, nothing above U+10FFFF
		if r == utf8.RuneError && n == 1 {
			end()
			key = append(key, name[0])
		} else {
			stretch = append(stretch, name[:n]...)
		}
		name = name[n:]
	}
	end()
	return key
}

// foldRep is the representative of a character's fold class (F-209), the
// set unicode.SimpleFold iterates over from it: the member with the
// smallest code point that is not a nonspacing mark (category Mn), or the
// smallest member when every member is one.
func foldRep(r rune) rune {
	best := r
	for c := unicode.SimpleFold(r); c != r; c = unicode.SimpleFold(c) {
		mn, bestMn := unicode.Is(unicode.Mn, c), unicode.Is(unicode.Mn, best)
		if (bestMn && !mn) || (mn == bestMn && c < best) {
			best = c
		}
	}
	return best
}
