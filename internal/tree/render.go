// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"io"
	"slices"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The queries over the rendered tree (M2 design 3.2 and 3.4, as the layout
// changes them). None reads the Store, and none gives an answer that
// depends on row numbers: lists are ordered by node id, version id or
// rendered name.

// RecoveredName returns the name Recovered shows under in the root (F-210)
// and whether it shows, which it does while a node or a conflict copy
// shows directly in it.
func (s *Snapshot) RecoveredName() (string, bool) { return s.recName, s.recShown }

// recoveredName returns Recovered's name: "Recovered", unless a name shown
// in the root has its collision key; then "Recovered (CloudCrypt)",
// "Recovered (CloudCrypt 2)" and so on, the first that collides with no
// name shown in the root (F-210). The root's children are named before it,
// so a real node keeps the name. It tries one name after another, so the
// snapshot keeps its answer in recName, which place, Decode and the
// incremental placement set when the names shown in the root change, and
// a query reads that (finding hostile/recovered-name-per-stat).
func (s *Snapshot) recoveredName() string {
	for i := range s.folders.len() + 2 {
		name := "Recovered"
		switch {
		case i == 1:
			name = "Recovered (CloudCrypt)"
		case i > 1:
			name = fmt.Sprintf("Recovered (CloudCrypt %d)", i)
		}
		if !s.anyMatch(rowRoot, name, false) {
			return name
		}
	}
	return "Recovered" // not reached: each name has its own key, and the root has fewer children
}

// recoveredShown reports whether a node or a conflict copy shows directly
// in Recovered; place keeps the answer in recShown.
func (s *Snapshot) recoveredShown() bool {
	if lo, hi := s.folderSpan(rowRecovered); hi > lo {
		return true
	}
	var roots rootMemo
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		for _, h := range s.copiesOf(r) {
			if c := s.copyView(r, h, &roots); c.Shown && c.InRecovered {
				return true
			}
		}
	}
	return false
}

// suffixCut is a name with a collision suffix taken out: the name it may
// have been rendered from, and the suffix's hex characters.
type suffixCut struct{ base, hex string }

// suffixCuts returns the names name may have been rendered from (F-209):
// name with a " (" + 8, 16 or 32 hex characters + ")" taken out of its end,
// or out of the place just before its last ".". A name whose collision key
// equals a suffixed name's key carries the same suffix in ASCII, since no
// other character folds to a space, a parenthesis, a dot or a hex digit
// (TestSuffixLettersFoldOnlyFromASCII), so the cuts find every such name.
func suffixCuts(name string) []suffixCut {
	var out []suffixCut
	cut := func(end, n int) {
		start := end - n - 3
		if start < 0 || name[start:start+2] != " (" || name[end-1] != ')' || !isHex(name[start+2:end-1]) {
			return
		}
		out = append(out, suffixCut{base: name[:start] + name[end:], hex: name[start+2 : end-1]})
	}
	dot := strings.LastIndexByte(name, '.')
	for _, n := range suffixLengths {
		cut(len(name), int(n))
		if dot > 0 {
			cut(dot, int(n))
		}
	}
	return out
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// matches calls fn with each child shown in folder row f whose rendered
// name equals name (exact) or whose shown name has name's collision key
// (not exact), until fn returns false. It looks names up by collision key
// in the folder index, then again with a suffix taken out (layout 2.2). In
// the second mode a child whose stored name has the key counts even when it
// shows with a suffix, since its group's first member shows that stored
// name. In exact mode a child that shows with no suffix matches only
// through the first lookup, and the index keeps such children first among
// their hash's entries, so it stops at the first child that shows with one
// (finding tests/hostile/recovered-name-per-stat-unsuffixed-member); and a
// child that shows with a suffix matches through the cut its rendered name
// was made by, whose hex characters are the first of its node id's, in
// lower case (withSuffix); so for each cut it looks only at the entries
// whose node id begins with the cut's bytes, and not at every member of a
// group whose size a writer chooses (finding
// hostile/recovered-name-per-stat). Another cut can meet such a child only
// as well, so fn is called with the same children.
func (s *Snapshot) matches(f uint32, name string, exact bool, fn func(r uint32) bool) {
	key := collisionKey(name)
	lo, hi := s.hashSpan(f, keyHash(key))
	for i := lo; i < hi; i++ {
		r := s.folders.at(i).node
		visit(r)
		if exact && s.nodes.at(r).suffix != 0 {
			break
		}
		stored := s.storedName(r)
		if exact && (s.nodes.at(r).suffix != 0 || stored != name) || !exact && collisionKey(stored) != key {
			continue
		}
		if !fn(r) {
			return
		}
	}
	for _, c := range suffixCuts(name) {
		h := keyHash(collisionKey(c.base))
		lo, hi := s.hashSpan(f, h)
		if exact {
			prefix, err := hex.DecodeString(c.hex)
			if err != nil || hex.EncodeToString(prefix) != c.hex {
				continue // not lower-case hex: no suffix withSuffix gives
			}
			lo, hi = s.idSpan(f, h, prefix)
		}
		for i := lo; i < hi; i++ {
			r := s.folders.at(i).node
			visit(r)
			if int(s.nodes.at(r).suffix) != len(c.hex) {
				continue
			}
			rn := s.renderedName(r)
			if exact && rn == name || !exact && collisionKey(rn) == key {
				if !fn(r) {
					return
				}
			}
		}
	}
}

// anyMatch reports whether matches finds a child.
func (s *Snapshot) anyMatch(f uint32, name string, exact bool) bool {
	found := false
	s.matches(f, name, exact, func(uint32) bool {
		found = true
		return false
	})
	return found
}

// shownFolderRow returns the row of a folder that shows, the root's for
// the zero id.
func (s *Snapshot) shownFolderRow(id format.NodeID) (uint32, bool) {
	if id == (format.NodeID{}) {
		return rowRoot, true
	}
	r, ok := s.nodeRowOf(id)
	if !ok || !s.shown(r) || s.nodes.at(r).kind() != format.NodeFolder {
		return 0, false
	}
	return r, true
}

// Stat returns the node that shows at path: rendered names, collision
// suffixes and Recovered's name included, with "/" between them and an
// optional "/" before the first. It matches each name exactly; it reports
// false for the root and for Recovered, which have no version, and for a
// path through a file. Should two children show under one name, which only
// the 32-character suffix that collides can give (F-209), the one with the
// smaller node id answers.
func (s *Snapshot) Stat(path string) (NodeView, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	f, cur := uint32(rowRoot), uint32(0)
	for i, part := range parts {
		if part == "" {
			return NodeView{}, false
		}
		if f == rowRoot && s.recShown && part == s.recName {
			if i == len(parts)-1 {
				return NodeView{}, false
			}
			f = rowRecovered
			continue
		}
		found := false
		s.matches(f, part, true, func(r uint32) bool {
			if !found || bytes.Compare(s.nodes.at(r).id[:], s.nodes.at(cur).id[:]) < 0 {
				cur, found = r, true
			}
			return true
		})
		if !found {
			return NodeView{}, false
		}
		if i < len(parts)-1 {
			if s.nodes.at(cur).kind() != format.NodeFolder {
				return NodeView{}, false
			}
			f = cur
		}
	}
	return s.Node(s.nodes.at(cur).id)
}

// List returns the children that show in folder, the root for the zero id,
// in byte order of rendered name and then node id; nil when folder is not
// a folder that shows.
func (s *Snapshot) List(folder format.NodeID) []NodeView {
	f, ok := s.shownFolderRow(folder)
	if !ok {
		return nil
	}
	return s.listRow(f)
}

// ListRecovered returns the children that show directly in Recovered, which
// has no node id, ordered as List orders them.
func (s *Snapshot) ListRecovered() []NodeView { return s.listRow(rowRecovered) }

// listRow returns the children that show in folder row f.
func (s *Snapshot) listRow(f uint32) []NodeView {
	lo, hi := s.folderSpan(f)
	out := make([]NodeView, 0, hi-lo)
	for i := lo; i < hi; i++ {
		v, _ := s.Node(s.nodes.at(s.folders.at(i).node).id)
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b NodeView) int {
		return cmp.Or(cmp.Compare(a.RenderedName, b.RenderedName), bytes.Compare(a.ID[:], b.ID[:]))
	})
	return out
}

// Collides reports whether name's collision key equals that of a name
// shown in folder, the root for the zero id: a stored name a child keeps,
// a name with a collision suffix, or in the root Recovered's name while it
// shows. The mirror checks the names it gives conflict copies with it
// (M2 design 3.3 step 9). It reports false for a folder that does not
// show.
func (s *Snapshot) Collides(folder format.NodeID, name string) bool {
	f, ok := s.shownFolderRow(folder)
	if !ok {
		return false
	}
	if f == rowRoot && s.recShown && collisionKey(s.recName) == collisionKey(name) {
		return true
	}
	return s.anyMatch(f, name, false)
}

// CollidesRecovered is Collides for Recovered, which has no node id.
func (s *Snapshot) CollidesRecovered(name string) bool { return s.anyMatch(rowRecovered, name, false) }

// copyView returns where the conflict copy whose representative is head row
// h of node row r shows: placed from its own parent id by step 8's cases
// (condition M2R-2), and shown, or waiting, with the folder it is in.
// roots, when not nil, is the pass's memo of missing parent ids
// (missingOf).
func (s *Snapshot) copyView(r, h uint32, roots *rootMemo) Copy {
	hr := s.heads.at(h)
	c := Copy{Representative: hr.id}
	switch s.parentCase(r, hr.parent) {
	case caseRoot:
		c.Shown = true
	case caseRecovered:
		c.Shown, c.InRecovered, c.Why = true, true, WhyParent
	case caseOrphan:
		c.OrphanRoot = true
		missing := s.nodes.at(hr.parent).id
		if s.releases(Root{Node: s.nodes.at(r).id, Missing: missing}) {
			c.Shown, c.InRecovered, c.Why = true, true, WhyReleased
		} else {
			c.Waiting, c.Missing = true, missing
		}
	default:
		switch p := s.nodes.at(hr.parent); {
		case s.shown(hr.parent):
			c.Shown, c.Folder = true, p.id
		case p.flags&nfWaits != 0:
			c.Waiting, c.Missing = true, s.missingOf(hr.parent, roots)
		}
	}
	return c
}

// Conflicts returns the file nodes with conflict heads (F-205), in
// ascending byte order of node id, each with its winner and its copies.
func (s *Snapshot) Conflicts() []Conflict {
	var out []Conflict
	var roots rootMemo
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		hs := s.copiesOf(r)
		if len(hs) == 0 {
			continue
		}
		n := s.nodes.at(r)
		c := Conflict{Node: n.id, Winner: s.heads.at(n.winner).id}
		for _, h := range hs {
			c.Copies = append(c.Copies, s.copyView(r, h, &roots))
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Conflict) int { return bytes.Compare(a.Node[:], b.Node[:]) })
	return out
}

// Orphans returns every orphan root (F-207), a conflict copy's included,
// released or not, in ascending byte order of node id and then version id,
// so the engine can keep the clock that decides when to release each
// (M2 design 5.3.1).
func (s *Snapshot) Orphans() []Orphan {
	var out []Orphan
	var roots rootMemo
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		n := s.nodes.at(r)
		if n.flags&nfOrphan != 0 {
			rt := s.rootOf(r)
			o := Orphan{Node: rt.Node, Missing: rt.Missing, Released: n.flags&nfWaits == 0}
			if pv, ok := s.placementOf(r); ok {
				o.Version = pv.id
			}
			out = append(out, o)
		}
		for _, h := range s.copiesOf(r) {
			if c := s.copyView(r, h, &roots); c.OrphanRoot {
				out = append(out, Orphan{Node: n.id, Version: c.Representative, Copy: true,
					Missing: s.nodes.at(s.heads.at(h).parent).id, Released: !c.Waiting})
			}
		}
	}
	slices.SortFunc(out, func(a, b Orphan) int {
		return cmp.Or(bytes.Compare(a.Node[:], b.Node[:]), bytes.Compare(a.Version[:], b.Version[:]))
	})
	return out
}

// OrphanRootsAfter returns the orphan roots (F-207) that come after after,
// at most n of them, in ascending byte order of node id and then of the
// parent id that holds each back, and how many orphan roots the snapshot
// holds in all: each root once by the name the release set gives it
// (Root), released or not, a node's own and each of its conflict copies'
// (condition M2R-2), two that one parent id holds back being one root, the
// roots Orphans lists. A nil after starts at the first root. It reads every
// node row once and holds at most n roots besides its answer, so a caller
// can count the roots, and page through them, with memory for one page:
// the engine's orphan clock keeps a bounded share of them and counts the
// rest (the M2 slice 4 plan's S4-10 and its sub-step 8).
func (s *Snapshot) OrphanRootsAfter(after *Root, n int) ([]Root, int) {
	var h []Root // a heap of the least roots after after, the greatest on top
	total := 0
	var mine []Root
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		mine = s.rootsOf(r, mine[:0])
		for _, rt := range mine {
			total++
			switch {
			case n <= 0, after != nil && compareRoots(rt, *after) <= 0:
			case len(h) < n:
				h = append(h, rt)
				rootsUp(h, len(h)-1)
			case compareRoots(rt, h[0]) < 0:
				h[0] = rt
				rootsDown(h, 0)
			}
		}
	}
	slices.SortFunc(h, compareRoots)
	return h, total
}

// OrphanRootFingerprints appends to out the fingerprint under seed
// (Root.Fingerprint) of each orphan root (F-207) the snapshot holds, each
// root once by the name the release set gives it, released or not, the
// roots OrphanRootsAfter counts and IsOrphanRoot reports, and returns out
// with what it appended in ascending order, so that the answer depends on
// the roots and the seed alone, not on row numbers. It reads every node row
// once, as one count of OrphanRootsAfter does, with no paging, and holds
// nothing besides out and the roots of one node: the engine's orphan clock
// keeps so the roots of the tree it last read, 8 bytes a root, and not that
// tree (the main Claude session's decision J80 of 2026-12-26). Out made
// with room for the count, OrphanRootsAfter(nil, 0)'s, it allocates only
// what that count does: a node's conflict copies, where a missing parent
// places one of its heads (rootsOf).
func (s *Snapshot) OrphanRootFingerprints(seed maphash.Seed, out []uint64) []uint64 {
	from := len(out)
	var mine []Root
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		mine = s.rootsOf(r, mine[:0])
		for _, rt := range mine {
			out = append(out, rt.Fingerprint(seed))
		}
	}
	slices.Sort(out[from:])
	return out
}

// IsOrphanRoot reports whether rt names one of the snapshot's orphan roots
// (F-207), released or not, as OrphanRootsAfter and Orphans give them. It
// reads the row of rt's node alone, and allocates only to find the
// conflict copies of a node that a missing parent places one of.
func (s *Snapshot) IsOrphanRoot(rt Root) bool {
	r, ok := s.nodeRowOf(rt.Node)
	var mine [4]Root
	return ok && slices.Contains(s.rootsOf(r, mine[:0]), rt)
}

// rootsOf appends to out the orphan roots of node row r, each once: its
// own, when the row is one (Orphans), and those of its conflict copies that
// a parent id naming a node with no version, or one whose kind is not known
// yet, places (step 8's case 3; copyView), two that one parent id holds
// back being one root. It finds a node's copies, which reading its heads
// allocates for, only when a head of it is placed so.
func (s *Snapshot) rootsOf(r uint32, out []Root) []Root {
	n := s.nodes.at(r)
	if n.flags&nfOrphan != 0 {
		out = append(out, s.rootOf(r))
	}
	if n.nheads < 2 || !s.headPlacedByMissing(r) {
		return out
	}
	for _, h := range s.copiesOf(r) {
		hr := s.heads.at(h)
		if s.parentCase(r, hr.parent) != caseOrphan {
			continue
		}
		if rt := (Root{Node: n.id, Missing: s.nodes.at(hr.parent).id}); !slices.Contains(out, rt) {
			out = append(out, rt)
		}
	}
	return out
}

// headPlacedByMissing reports whether a head row of node row r is placed by
// a parent id that names a node with no version, or one whose kind is not
// known yet (step 8's case 3), as a conflict copy that is an orphan root is.
func (s *Snapshot) headPlacedByMissing(r uint32) bool {
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		if s.parentCase(r, s.heads.at(h).parent) == caseOrphan {
			return true
		}
	}
	return false
}

// rootsUp and rootsDown keep h a heap of roots whose greatest, by
// compareRoots, is at h[0], after h[i] was added at its end, or replaced.
func rootsUp(h []Root, i int) {
	for i > 0 {
		p := (i - 1) / 2
		if compareRoots(h[p], h[i]) >= 0 {
			return
		}
		h[p], h[i] = h[i], h[p]
		i = p
	}
}

func rootsDown(h []Root, i int) {
	for {
		c := 2*i + 1
		if c >= len(h) {
			return
		}
		if c+1 < len(h) && compareRoots(h[c+1], h[c]) > 0 {
			c++
		}
		if compareRoots(h[i], h[c]) >= 0 {
			return
		}
		h[i], h[c] = h[c], h[i]
		i = c
	}
}

// Canonical writes the tree listing of F-211 to w: for each conflict head a
// line "conflict", node id, representative, the path of the folder it
// shows in or "-", the missing id it waits for or "-"; for each node that
// is live, deleted or kept (F-206), so not for an unknown one, which has
// no version or has versions but no head, a line "node", node id, state,
// kind, winner or "-", its path or "-", the missing id it waits for or
// "-"; in ascending byte order,
// which puts every conflict line first. A path is "/" for the root and
// otherwise "/" before each name shown from the root down, in hex. It is
// written line by line, so a caller at the year scale need not hold it
// (layout condition LR-20). A deleted node out of memory is listed from
// its entry in the directory (layout section 8, cut 3).
func (s *Snapshot) Canonical(w io.Writer) error {
	bw := bufio.NewWriter(w)
	// Only folders' paths are kept, about a tenth of the nodes.
	folders := map[uint32]string{rowRoot: "/", rowRecovered: "/" + hex.EncodeToString([]byte(s.recName))}
	// One memo of missing parent ids for the pass, so a chain of rows that
	// wait is walked once (findings equivalence/deep-chain-quadratic and
	// hostile/deep-chain-walks).
	var roots rootMemo
	join := func(parent string, r uint32) string {
		if parent == "/" {
			parent = ""
		}
		return parent + "/" + hex.EncodeToString([]byte(s.renderedName(r)))
	}
	var chain []uint32
	folderPath := func(f uint32) string {
		chain = chain[:0]
		for x := f; len(chain) <= int(s.nodes.len()); x = s.nodes.at(x).rparent {
			if _, ok := folders[x]; ok {
				break
			}
			chain = append(chain, x)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			folders[chain[i]] = join(folders[s.nodes.at(chain[i]).rparent], chain[i])
		}
		return folders[f]
	}
	var rows []uint32
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if s.nodes.at(r).state() != StateUnknown {
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b uint32) int { return bytes.Compare(s.nodes.at(a).id[:], s.nodes.at(b).id[:]) })
	for _, r := range rows {
		id := s.nodes.at(r).id
		for _, h := range s.copiesOf(r) {
			c := s.copyView(r, h, &roots)
			folder, missing := "-", "-"
			switch {
			case c.Shown && c.InRecovered:
				folder = folders[rowRecovered]
			case c.Shown:
				folder = folderPath(s.heads.at(h).parent)
			case c.Waiting:
				missing = hex.EncodeToString(c.Missing[:])
			}
			fmt.Fprintf(bw, "conflict %x %x %s %s\n", id[:], c.Representative[:], folder, missing)
		}
	}
	// The deleted nodes out of memory (layout section 8, cut 3) join the
	// node rows in byte order of id; each is deleted, not placed and has no
	// winner.
	gone := s.deleted.len()
	for i, j := 0, uint32(0); i < len(rows) || j < gone; {
		if j < gone {
			if e := s.deleted.at(j); i == len(rows) || bytes.Compare(e.id[:], s.nodes.at(rows[i]).id[:]) < 0 {
				fmt.Fprintf(bw, "node %x %s %s - - -\n", e.id[:], stateWord(StateDeleted), kindWord(e.kind()))
				j++
				continue
			}
		}
		r := rows[i]
		i++
		n := s.nodes.at(r)
		winner, path, missing := "-", "-", "-"
		if n.state() == StateLive {
			winner = hex.EncodeToString(s.heads.at(n.winner).id[:])
		}
		if s.shown(r) {
			path = join(folderPath(n.rparent), r)
		}
		if n.flags&nfWaits != 0 {
			m := s.missingOf(r, &roots)
			missing = hex.EncodeToString(m[:])
		}
		fmt.Fprintf(bw, "node %x %s %s %s %s %s\n", n.id[:], stateWord(n.state()), kindWord(n.kind()), winner, path, missing)
	}
	return bw.Flush()
}

// stateWord and kindWord are a node's state and kind as F-211 writes them.
func stateWord(st State) string {
	switch st {
	case StateLive:
		return "live"
	case StateDeleted:
		return "deleted"
	}
	return "kept"
}

func kindWord(k format.NodeKind) string {
	switch k {
	case format.NodeFile:
		return "file"
	case format.NodeFolder:
		return "folder"
	}
	return "-"
}
