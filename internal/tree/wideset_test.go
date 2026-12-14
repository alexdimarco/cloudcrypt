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
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
)

// The wide record sets of the property tests (M2 design 11.4; layout 3.1,
// 3.5), the rules' own account of a node that the tests compare the merge
// with, and a rendering of every query's answer.

// The universe of the wide sets: few nodes, so that bases, moves,
// discards, cycles and collisions occur often (M2 design 11.4).
var (
	wideFolders = []format.NodeID{nid(0x10), nid(0x11), nid(0x12), nid(0x13), nid(0x14)}
	wideFiles   = []format.NodeID{nid(0x20), nid(0x21), nid(0x22), nid(0x23), nid(0x24), nid(0x25), nid(0x26), nid(0x27)}
	// wideVague is a folder written mostly by moves of a put no record
	// has, so its kind is often not known and what it holds waits (F-207).
	wideVague = nid(0x15)
	// wideGhosts are parent ids no record gives a version; wideNoRow is a
	// node id no record names, which the release set names all the same.
	wideGhosts = []format.NodeID{nid(0x30), nid(0x31)}
	wideNoRow  = nid(0x7f)
	// wideLadder, wideCycle, wideInside, wideLeft and wideVoid are the
	// nodes of the part every wide set holds (wideGen.fixed): files in the
	// root whose names need collision suffixes of 16 and 32 characters
	// (F-209); two folders that moves put in a cycle (F-208), the first
	// holding wideInside; a deleted folder that a winning move left with a
	// conflict copy in it, and that file (condition M2R-2); and a file whose
	// conflict two devices resolved in opposite ways (F-203).
	wideLadder = []format.NodeID{nid(0x28), nid(0x29), nid(0x2a), nid(0x2c), nid(0x2d), nid(0x2e)}
	wideCycle  = []format.NodeID{nid(0x16), nid(0x17)}
	wideInside = nid(0x18)
	wideLeft   = []format.NodeID{nid(0x19), nid(0x1a)}
	wideVoid   = nid(0x1b)
	// wideRing, wideRingPeer, wideLoop and wideLoopPeer are the nodes of
	// the loops of bases every wide set holds (wideGen.loops).
	wideRing, wideRingPeer = nid(0x1c), nid(0x1d)
	wideLoop, wideLoopPeer = nid(0x2f), nid(0x2b)
)

// wideNames are stored names that fold alike in groups (letter case, NFC
// and NFD, the Kelvin sign, stray bytes), names that look like node
// 0x20's collision suffixes ("4e200000" and "4e20000000000000"), names of
// Recovered and its longer forms, and names whose last "." starts no
// extension (F-209, F-210). Every character folds the same under Unicode
// 15 and 17, as M2 design 3.5 asks [judgement: Basic Latin, U+00C9, U+00E9,
// U+0301 and U+212A].
var wideNames = []string{
	"a.txt", "A.TXT", "a.Txt",
	"\u00e9.txt", "e\u0301.txt", "\u00c9.TXT",
	"K", "k", "\u212a",
	"b", "B",
	"x.txt", "x (4e200000).txt", "X (4E200000).TXT", "x (4e20000000000000).txt",
	"Recovered", "recovered", "Recovered (CloudCrypt)", "RECOVERED (CLOUDCRYPT 2)",
	".rc", ".RC", "end.", "END.",
	"\xff.txt", "\xffA", "\xffa",
}

// wideXNames are node 0x20's name, its collision group's other names, and
// names that look like its 8- and 16-character suffixed names.
var wideXNames = []string{"x.txt", "x (4e200000).txt", "X (4E200000).TXT", "x (4e20000000000000).txt"}

// wideNodes returns every node id the wide sets' queries ask about: the
// root, the folders, the files, the fixed part's nodes, the parents with
// no version and the node with no row.
func wideNodes() []format.NodeID {
	out := []format.NodeID{root}
	out = append(out, wideFolders...)
	out = append(out, wideVague)
	out = append(out, wideCycle...)
	out = append(out, wideInside)
	out = append(out, wideLeft...)
	out = append(out, wideVoid, wideRing, wideRingPeer)
	out = append(out, wideFiles...)
	out = append(out, wideLadder...)
	out = append(out, wideLoopPeer, wideLoop)
	out = append(out, wideGhosts...)
	return append(out, wideNoRow)
}

// wideGen writes a wide set the way devices write: each record of a node
// names the versions its writer sees as the node's heads, with the
// departures listed on bases.
type wideGen struct {
	r       *rand.Rand
	pre     string
	made    int
	clock   int64
	times   []int64
	entries []Entry
	refused map[format.VersionID]Refused
	// view is, per node, the versions a writer builds on; all lists every
	// version made, refused ones included, per node.
	view map[format.NodeID][]string
	all  map[format.NodeID][]string
	// last holds, per node, the bases of its latest record, which a writer
	// that has not seen that record names again: a conflict follows.
	last map[format.NodeID][]string
	// future holds labels that records name before any record has them:
	// a late arrival, a waiting discard's target, a move's waiting
	// content, or, once a record that names one of its namers takes it, a
	// loop of bases.
	future []string
	// index is each segment's next record index.
	index map[byte]int
}

// wideSet makes a record set over the wide universe in which the cases the
// merge must keep independent of order occur often: conflicts and their
// copies, groups, moves of files and folders, moves whose chain meets a
// delete, deletes of folders that hold live children, void discards and
// what resolves them, cycles, orphan roots under parents with no version or
// of a kind not known yet, collisions, cross-node bases and discard targets
// (condition LR-11), refused versions of the node and of other nodes
// (LR-6), loops of bases, copies in several segments, equal and negative
// written times, raise-min-writer records and a record of a kind the merge
// ignores. It returns the entries, the refused-version map, the release set
// and every node id the queries should ask about.
func wideSet(seed uint64) ([]Entry, map[format.VersionID]Refused, map[Root]bool, []format.NodeID) {
	g := newWideGen(seed, fmt.Sprint("w", seed, "-"))
	g.fixed()
	g.random(70)
	g.loops()
	for i := range 3 {
		g.add(Entry{Version: vid(fmt.Sprint(g.pre, "raise", i)), Kind: format.KindRaiseMinWriter, Level: uint16(1 + g.r.IntN(9))})
	}
	g.add(Entry{Version: vid(g.pre + "checkpoint"), Kind: 0x07, Node: wideFiles[0]})
	return g.entries, g.refused, g.release(), wideNodes()
}

// largeWideSet is wideSet's universe and generator with 1,500 random
// records instead of 70, and neither the raise-min-writer records nor the
// record of a kind the merge ignores: in such sets a move's chain meets a
// refused version with two or more bases, as wideGen.finish writes them,
// which the sets of 70 records never gave (finding
// equivalence/nonversion-move-late-base). Its labels start with "bw".
func largeWideSet(seed uint64) ([]Entry, map[format.VersionID]Refused, map[Root]bool, []format.NodeID) {
	g := newWideGen(seed, fmt.Sprint("bw", seed, "-"))
	g.fixed()
	g.random(1500)
	g.loops()
	return g.entries, g.refused, g.release(), wideNodes()
}

// newWideGen returns a wide set's generator for seed, whose labels start
// with pre.
func newWideGen(seed uint64, pre string) *wideGen {
	return &wideGen{
		r: rand.New(rand.NewPCG(seed, 0x57)), pre: pre,
		refused: make(map[format.VersionID]Refused), view: make(map[format.NodeID][]string),
		all: make(map[format.NodeID][]string), last: make(map[format.NodeID][]string), index: make(map[byte]int),
	}
}

// random writes count records of random nodes: about a third of folders,
// a twentieth of the folder of unknown kind, and the rest of files.
func (g *wideGen) random(count int) {
	for range count {
		var n format.NodeID
		switch k := g.r.IntN(100); {
		case k < 32:
			n = wideFolders[g.r.IntN(len(wideFolders))]
		case k < 37:
			n = wideVague
		default:
			n = wideFiles[g.r.IntN(len(wideFiles))]
		}
		g.record(n)
	}
}

// release returns the release set, of orphan roots (Root): a root of the
// node with no row, and, for each other node with probability 30 percent,
// its roots that each id of the universe holds back, each with probability
// 70 percent, the node's own id among them for a kept folder with no
// version to place it from. So a node's own placement and its conflict
// copies, held back by different parent ids, are released together, apart
// or not at all (finding rules/f207-release-keyed-by-node).
func (g *wideGen) release() map[Root]bool {
	release := map[Root]bool{{Node: wideNoRow, Missing: wideGhosts[0]}: true}
	ids := wideNodes()[1:]
	for _, n := range ids {
		if !g.chance(30) {
			continue
		}
		for _, m := range ids {
			if g.chance(70) {
				release[Root{Node: n, Missing: m}] = true
			}
		}
	}
	return release
}

// fixed adds the part every wide set holds, so that shapes the random part
// seldom makes occur in each set: a ladder of names in the root, where
// node 0x2a's 8-character suffixed name is node 0x29's stored name, so it
// takes 16 characters, and node 0x2c's 8- and 16-character suffixed names
// are nodes 0x2d's and 0x2e's, so it takes 32 (F-209); folders 0x16 and
// 0x17, each moved into the other, 0x16 holding a file (F-208); folder
// 0x19, deleted, holding a conflict copy of file 0x1a, whose winner moved
// it to the root, so only the copy keeps the folder for its children
// (condition M2R-2); and file 0x1b, edited on two devices, each of which
// then discarded the other's edit, so its discards are void and both
// edits are kept (F-203). Records of the random part may name these
// versions as bases of other nodes.
func (g *wideGen) fixed() {
	suffixed := func(stem string, n format.NodeID, digits int, ext string) string {
		return stem + " (" + hexN(n, digits) + ")" + ext
	}
	l, c, d := wideLadder, wideCycle, wideLeft
	es := []Entry{
		filePut(g.pre+"y0", l[0], root, "y.txt", 1, inline("y", 2)),
		filePut(g.pre+"y1", l[1], root, suffixed("y", l[2], 8, ".txt"), 1, inline("y", 2)),
		filePut(g.pre+"y2", l[2], root, "Y.TXT", 2, inline("y", 2)),
		filePut(g.pre+"y3", l[3], l[0], "z", 1, inline("z", 2)),
		move(g.pre+"y3m", l[3], root, "y.txt", 3, g.pre+"y3"),
		filePut(g.pre+"y4", l[4], root, suffixed("y", l[3], 8, ".txt"), 1, inline("y", 2)),
		filePut(g.pre+"y5", l[5], root, suffixed("y", l[3], 16, ".txt"), 1, inline("y", 2)),
		folderPut(g.pre+"c0", c[0], root, "C0", 1),
		folderPut(g.pre+"c1", c[1], root, "C1", 2),
		move(g.pre+"c0m", c[0], c[1], "C0", 5, g.pre+"c0"),
		move(g.pre+"c1m", c[1], c[0], "C1", 6, g.pre+"c1"),
		filePut(g.pre+"in", wideInside, c[0], "inside", 1, inline("in", 2)),
		folderPut(g.pre+"d0", d[0], root, "Left", 1),
		del(g.pre+"d0x", d[0], 20, g.pre+"d0"),
		filePut(g.pre+"d1", d[1], d[0], "kept.txt", 2, inline("d1", 2)),
		move(g.pre+"d1m", d[1], root, "moved.txt", 12, g.pre+"d1"),
		filePut(g.pre+"d1e", d[1], d[0], "kept.txt", 9, inline("d1e", 2), g.pre+"d1"),
		filePut(g.pre+"v0", wideVoid, root, "v.txt", 1, inline("v0", 2)),
		filePut(g.pre+"v1", wideVoid, root, "v.txt", 3, inline("v1", 2), g.pre+"v0"),
		filePut(g.pre+"v2", wideVoid, root, "v.txt", 4, inline("v2", 2), g.pre+"v0"),
		discard(g.pre+"v1x", wideVoid, 6, g.pre+"v1"),
		discard(g.pre+"v2x", wideVoid, 7, g.pre+"v2"),
	}
	for _, e := range es {
		g.add(e)
		g.all[e.Node] = append(g.all[e.Node], lbl(e.Version))
	}
}

// loops adds two loops of counted bases at one parent id and name, which
// only records whose ids are not the hashes of their bytes (F-129), as
// here, or a refused-version map whose base ids are not its versions' own
// (F-200, F-218), can make, each in a collision group, so that the
// placement-since F-209 gives a loop decides which name takes a suffix
// (finding rules/f209-psince-loop-decoder-overflow): node 0x1c's two
// versions, written at 10 and 20, that name only each other, under its
// head written at 30, beside node 0x1d's name written at 15; and node
// 0x2f's two, written at 5 and 7, one of which also names a version
// written at 50, under its head written at 60, beside node 0x2b's name
// written at 40.
// The random part has written its records by then, so it does not change.
func (g *wideGen) loops() {
	p := g.pre
	for _, e := range []Entry{
		filePut(p+"rg1", wideRing, root, "ring.txt", 10, inline("rg1", 2), p+"rg2"),
		filePut(p+"rg2", wideRing, root, "ring.txt", 20, inline("rg2", 2), p+"rg1"),
		filePut(p+"rg3", wideRing, root, "ring.txt", 30, inline("rg3", 2), p+"rg1"),
		filePut(p+"rgp", wideRingPeer, root, "RING.TXT", 15, inline("rgp", 2)),
		filePut(p+"lp0", wideLoop, root, "loop.txt", 50, inline("lp0", 2)),
		filePut(p+"lp1", wideLoop, root, "loop.txt", 5, inline("lp1", 2), p+"lp0", p+"lp2"),
		filePut(p+"lp2", wideLoop, root, "loop.txt", 7, inline("lp2", 2), p+"lp1"),
		filePut(p+"lp3", wideLoop, root, "loop.txt", 60, inline("lp3", 2), p+"lp1"),
		filePut(p+"lpp", wideLoopPeer, root, "LOOP.TXT", 40, inline("lpp", 2)),
	} {
		g.add(e)
	}
}

// chance reports true with probability p percent.
func (g *wideGen) chance(p int) bool { return g.r.IntN(100) < p }

// label returns the label of the next record: now and then one that
// records already name.
func (g *wideGen) label() string {
	if len(g.future) > 0 && g.chance(30) {
		i := g.r.IntN(len(g.future))
		l := g.future[i]
		g.future = slices.Delete(g.future, i, i+1)
		return l
	}
	g.made++
	return fmt.Sprint(g.pre, g.made)
}

// later returns a label no record has yet, which a record made later may
// take.
func (g *wideGen) later() string {
	g.made++
	l := fmt.Sprint(g.pre, "f", g.made)
	g.future = append(g.future, l)
	return l
}

// absent returns a label no record ever has.
func (g *wideGen) absent() string { return fmt.Sprint(g.pre, "absent", g.r.IntN(3)) }

// time returns a written time: mostly the clock's next tick, now and then
// a skewed one, one equal to an earlier record's, or a negative one, which
// compares as a signed integer (F-205).
func (g *wideGen) time() int64 {
	g.clock += int64(1 + g.r.IntN(3))
	w := g.clock
	switch k := g.r.IntN(100); {
	case k < 8:
		w -= int64(3 + g.r.IntN(12))
	case k < 14 && len(g.times) > 0:
		w = g.times[g.r.IntN(len(g.times))]
	case k < 17:
		w = -w
	}
	g.times = append(g.times, w)
	return w
}

// placement returns the parent id and stored name of a placement of node
// n. A quarter go in the root under a name of node 0x20's family, node
// 0x20 itself taking "x.txt", so suffixes of 16 and 32 characters occur
// (F-209). The rest go under any name in the root, a folder (most of a
// folder's placements, so cycles form), the folder of unknown kind, a
// parent with no version, a file node, or n itself (F-207's cases).
func (g *wideGen) placement(n format.NodeID) (format.NodeID, string) {
	// Cumulative percentages of the x family in the root, any name in the
	// root, a folder, the folder of unknown kind, a parent with no
	// version and a file node; n itself takes the rest.
	odds := [...]int{25, 45, 82, 87, 92, 96}
	if n == wideVague || slices.Contains(wideFolders, n) {
		odds = [...]int{8, 16, 87, 90, 93, 96}
	}
	name := wideNames[g.r.IntN(len(wideNames))]
	switch k := g.r.IntN(100); {
	case k < odds[0] && n == wideFiles[0]:
		return root, "x.txt"
	case k < odds[0]:
		return root, wideXNames[g.r.IntN(len(wideXNames))]
	case k < odds[1]:
		return root, name
	case k < odds[2]:
		return wideFolders[g.r.IntN(len(wideFolders))], name
	case k < odds[3]:
		return wideVague, name
	case k < odds[4]:
		return wideGhosts[g.r.IntN(len(wideGhosts))], name
	case k < odds[5]:
		return wideFiles[g.r.IntN(len(wideFiles))], name
	}
	return n, name
}

// content returns a file's content: one of four inline contents that
// groups may share, a chunk in a pack, a chunk inline in another segment,
// or two chunks; now and then executable.
func (g *wideGen) content() content {
	var c content
	switch k := g.r.IntN(10); {
	case k < 6:
		c = inline(fmt.Sprint("wc", k%4), uint32(3+k%2))
	case k < 7:
		c = content{size: 20, chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: cid("wp"), Object: sid(0x40), Offset: 42, SealedLen: 60, PlainLen: 20}}}
	case k < 8:
		c = content{size: 6, chunks: []format.ChunkRef{{Location: format.InlineElsewhere, ChunkID: cid("we"), Object: sid(0x41), PlainLen: 6}}}
	default:
		a, b := inline("wc0", 3), inline("wc3", 4)
		c = content{size: 7, chunks: append(a.chunks, b.chunks...)}
	}
	c.exec = g.chance(10)
	return c
}

// other returns a version of a node other than n, refused ones included,
// or "" when there is none.
func (g *wideGen) other(n format.NodeID) string {
	var ids []string
	for _, m := range wideNodes() {
		if m != n {
			ids = append(ids, g.all[m]...)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return ids[g.r.IntN(len(ids))]
}

// bases returns what a writer of node n names: the heads it sees, and now
// and then one fewer (a conflict follows), a stale version (one of n's
// versions, refused ones included, possibly a delete or a move), an id no
// record has, a record still to come, or another node's version, refused
// or not (conditions LR-6 and LR-11).
func (g *wideGen) bases(n format.NodeID) []string {
	out := slices.Clone(g.view[n])
	if g.chance(22) {
		out = slices.Clone(g.last[n])
	}
	if len(out) > 1 && g.chance(15) {
		i := g.r.IntN(len(out))
		out = slices.Delete(out, i, i+1)
	}
	if all := g.all[n]; len(all) > 0 && g.chance(10) {
		out = append(out, all[g.r.IntN(len(all))])
	}
	if g.chance(5) {
		out = append(out, g.absent())
	}
	if g.chance(4) {
		out = append(out, g.later())
	}
	if g.chance(5) {
		out = append(out, g.other(n))
	}
	out = slices.DeleteFunc(out, func(l string) bool { return l == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// pick returns the one base of a move of node n: mostly a head its writer
// sees, else a stale version, an id no record has, a record still to come
// or another node's version (layout decision L-4).
func (g *wideGen) pick(n format.NodeID) string {
	heads, all := g.view[n], g.all[n]
	switch k := g.r.IntN(100); {
	case k < 72 && len(heads) > 0:
		return heads[g.r.IntN(len(heads))]
	case k < 86 && len(all) > 0:
		return all[g.r.IntN(len(all))]
	case k < 91:
		return g.absent()
	case k < 96:
		return g.later()
	}
	if o := g.other(n); o != "" {
		return o
	}
	return g.absent()
}

// put returns a put of node n, a folder's or a file's, now and then of the
// other kind, which only records no writer makes give.
func (g *wideGen) put(v string, n format.NodeID, folder bool, w int64) Entry {
	if g.chance(3) {
		folder = !folder
	}
	p, name := g.placement(n)
	if folder {
		return folderPut(v, n, p, name, w, g.bases(n)...)
	}
	return filePut(v, n, p, name, w, g.content(), g.bases(n)...)
}

// record writes one record of node n, or the discards of a conflict
// resolved two ways.
func (g *wideGen) record(n format.NodeID) {
	folder := n == wideVague || slices.Contains(wideFolders, n)
	v, w := g.label(), g.time()
	var e Entry
	switch k := g.r.IntN(100); {
	case n == wideVague && k < 70:
		p, name := g.placement(n)
		e = move(v, n, p, name, w, g.absent())
	case len(g.view[n]) == 0 || k < 30:
		e = g.put(v, n, folder, w)
	case k < 52:
		p, name := g.placement(n)
		e = move(v, n, p, name, w, g.pick(n))
	case k < 64:
		bases := g.bases(n)
		if len(bases) == 0 {
			// A delete names one base at least (F-172's table): the heads
			// its writer sees.
			bases = g.view[n]
		}
		e = del(v, n, w, bases...)
	case k < 84:
		g.discards(n, v, w)
		return
	default:
		// A version that names every version of n made so far: it ends a
		// void state, or brings a deleted node back (F-203).
		e = g.put(v, n, folder, w)
		e.Base = baseIDs(g.all[n]...)
	}
	g.finish(n, e)
}

// finish keeps version e of node n: now and then as a version the device
// refused (R7-16), whose node and bases go in the refused-version map and
// which mostly no merged record has, though a writer may build on it.
func (g *wideGen) finish(n format.NodeID, e Entry) {
	v := lbl(e.Version)
	g.all[n] = append(g.all[n], v)
	if g.chance(7) {
		g.refused[e.Version] = Refused{Node: n, Base: slices.Clone(e.Base)}
		if g.chance(50) {
			g.view[n] = []string{v}
		}
		if g.chance(85) {
			return
		}
	}
	g.add(e)
	named := make(map[string]bool)
	g.last[n] = nil
	for _, b := range e.Base {
		named[lbl(b)] = true
		g.last[n] = append(g.last[n], lbl(b))
	}
	next := slices.DeleteFunc(slices.Clone(g.view[n]), func(h string) bool { return named[h] })
	g.view[n] = append(next, v)
}

// discards writes a discard of node n (F-203): of a head mostly; of a
// stale version, a delete, another node's version, the zero id, a record
// still to come or an id no record has; or one discard of each head, as
// two devices that resolved a conflict in opposite ways write, which voids
// the node's discards, followed now and then by the put or the delete that
// names every head and so resolves it (M2-D54, condition M2R-4).
func (g *wideGen) discards(n format.NodeID, v string, w int64) {
	heads := g.view[n]
	if len(heads) >= 2 && g.chance(35) {
		for i, h := range heads {
			if i > 0 {
				v, w = g.label(), g.time()
			}
			g.add(discard(v, n, w, h))
		}
		if g.chance(50) {
			e := del(g.label(), n, g.time(), heads...)
			if g.chance(60) {
				e = g.put(lbl(e.Version), n, slices.Contains(wideFolders, n), e.Written)
				e.Base = baseIDs(heads...)
			}
			g.finish(n, e)
		}
		return
	}
	e := discard(v, n, w, "")
	switch k := g.r.IntN(100); {
	case k < 55 && len(heads) > 0:
		e.Target = vid(heads[g.r.IntN(len(heads))])
	case k < 65 && len(g.all[n]) > 0:
		e.Target = vid(g.all[n][g.r.IntN(len(g.all[n]))])
	case k < 72:
		if o := g.other(n); o != "" {
			e.Target = vid(o)
		}
	case k < 77:
		e.Target = format.VersionID{}
	case k < 87:
		e.Target = vid(g.later())
	default:
		e.Target = vid(g.absent())
	}
	g.add(e)
}

// add appends e as the next record of a random segment, and now and then a
// copy of it in another segment, or the same copy twice (F-199).
func (g *wideGen) add(e Entry) {
	e = g.home(e)
	g.entries = append(g.entries, e)
	switch k := g.r.IntN(100); {
	case k < 10:
		g.entries = append(g.entries, g.home(e))
	case k < 14:
		g.entries = append(g.entries, e)
	}
}

// home returns e read as the next record of a random segment.
func (g *wideGen) home(e Entry) Entry {
	seg := byte(1 + g.r.IntN(10))
	g.index[seg]++
	return in(e, seg, g.index[seg]-1)
}

// namedIDs returns, in ascending order, every id a set has or names: its
// records' ids, bases and discard targets, and the refused-version map's
// ids and bases.
func namedIDs(entries []Entry, refused map[format.VersionID]Refused) []format.VersionID {
	var out []format.VersionID
	for _, e := range entries {
		out = append(out, e.Version, e.Target)
		out = append(out, e.Base...)
	}
	for id, r := range refused {
		out = append(out, id)
		out = append(out, r.Base...)
	}
	slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// answers renders the answer of every query of s over a set, for comparing
// two snapshots of one record set (layout 3.5): what everything renders,
// and Group's members for every id the set has or names; Present and
// Version of the ids no record has, refused ids among them; Descends from
// and to the ids a node's records name; History without chunk lists; Stat
// of each shown path written otherwise (letter case changed, the stored
// name in place of the rendered one, through a file, without its leading
// "/", with a trailing "/") and of Recovered's names; Collides and
// CollidesRecovered with every name shown and Recovered's names; and Chunk
// of a chunk no record names. It asks Descends through descender, as
// everything does.
func answers(t *testing.T, s *Snapshot, entries []Entry, refused map[format.VersionID]Refused, nodes []format.NodeID) string {
	t.Helper()
	return answersBy(t, s, entries, refused, nodes, descender)
}

// answersBy is answers, asking whether one version of a node descends from
// another through descends, here and in the everything it renders.
func answersBy(t *testing.T, s *Snapshot, entries []Entry, refused map[format.VersionID]Refused, nodes []format.NodeID, descends descendsOf) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(everythingBy(t, s, entries, nodes, descends))
	named := namedIDs(entries, refused)
	have := make(map[format.VersionID]bool)
	byNode := make(map[format.NodeID][]format.VersionID)
	for _, e := range entries {
		have[e.Version] = true
		byNode[e.Node] = append(byNode[e.Node], e.Target)
		byNode[e.Node] = append(byNode[e.Node], e.Base...)
	}
	for _, id := range named {
		if g := s.Group(id); g != nil {
			fmt.Fprintf(&sb, "group %s: %s\n", lbl(id), labels(g))
		}
	}
	for _, n := range nodes {
		var hist []format.VersionID
		for v, err := range s.History(n, false) {
			if err != nil {
				t.Fatal(err)
			}
			hist = append(hist, v.ID)
			fmt.Fprintf(&sb, "history %x without chunks: %s %v\n", n[:2], lbl(v.ID), v.Chunks == nil)
		}
		for _, id := range named {
			if have[id] {
				continue
			}
			p, err := s.Present(n, id)
			if err != nil {
				t.Fatal(err)
			}
			v, ok, err := s.Version(n, id)
			if err != nil {
				t.Fatal(err)
			}
			if p || ok {
				fmt.Fprintf(&sb, "no record has %s, yet of %x: %v %v %+v\n", lbl(id), n[:2], p, ok, v)
			}
		}
		probe := slices.Compact(slices.SortedFunc(slices.Values(byNode[n]), func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) }))
		asks := descends(t, s, n)
		for _, h := range hist {
			for _, x := range probe {
				for _, pair := range [][2]format.VersionID{{h, x}, {x, h}} {
					if asks(pair[0], pair[1]) {
						fmt.Fprintf(&sb, "descends %x: %s %s\n", n[:2], lbl(pair[0]), lbl(pair[1]))
					}
				}
			}
		}
	}
	recName, recShown := s.RecoveredName()
	shownNames := []string{recName, "Recovered", "recovered (cloudcrypt)", "Recovered (CloudCrypt 2)"}
	var paths []string
	for _, n := range nodes {
		v, ok := s.Node(n)
		if !ok || !v.Shown {
			continue
		}
		p := pathOf(t, s, n)
		shownNames = append(shownNames, v.RenderedName)
		dir := p[:strings.LastIndexByte(p, '/')+1]
		paths = append(paths, strings.ToUpper(p), strings.ToLower(p), dir+v.Name, p+"/x", strings.TrimPrefix(p, "/"), p+"/")
	}
	paths = append(paths, "/"+recName, "/Recovered", "/Recovered (CloudCrypt)", "/"+recName+"/x", "/", "")
	for _, p := range paths {
		v, ok := s.Stat(p)
		fmt.Fprintf(&sb, "stat %q: %x %v\n", p, v.ID[:2], ok)
	}
	slices.Sort(shownNames)
	shownNames = slices.Compact(shownNames)
	for _, f := range nodes {
		for _, name := range shownNames {
			if s.Collides(f, name) {
				fmt.Fprintf(&sb, "collides %x %q\n", f[:2], name)
			}
		}
	}
	for _, name := range shownNames {
		if s.CollidesRecovered(name) {
			fmt.Fprintf(&sb, "collides recovered %q\n", name)
		}
	}
	l, ok, err := s.Chunk(cid("no record names this chunk"))
	fmt.Fprintf(&sb, "recovered shown %v; absent chunk %+v %v %v\n", recShown, l, ok, err)
	return sb.String()
}

// ruleNode is what rules F-199 to F-205 give for one node, computed from
// their words over the whole record set, sharing no code with the merge.
// Where a rule leaves a choice, it follows the one the merge documents:
// a base naming the version itself neither counts nor waits (design 3.3
// step 4, "another version"); a step of a move's chain with several ids,
// which only refused versions give, follows the latest record of the node
// that is a put, a move or a delete (F-202's "latest present resulting
// version", as part 1 of the slice reads it); and a loop of moves waits.
type ruleNode struct {
	recs     map[format.VersionID]Entry // the node's records, one per id
	versions map[format.VersionID]bool
	counted  map[format.VersionID][]format.VersionID // ascending
	waits    map[format.VersionID]bool               // a move whose content waits (F-202)
	source   map[format.VersionID]format.VersionID   // the put whose content a version has
	heads    map[format.VersionID]bool
	// psince is each version's placement-since (F-209), loops of counted
	// bases included, which only records no writer can make give.
	psince map[format.VersionID]int64
	// several says a step of some move's chain met several versions of
	// the node, which only a refused version with several bases gives:
	// F-202 then follows the latest, so the clock decides which one, and
	// whether the move reaches a delete and is no version.
	several bool
	// discarded are the heads an applied discard names; kept the heads
	// that are not deletes and not discarded (F-203).
	discarded map[format.VersionID]bool
	kept      map[format.VersionID]bool
	void      bool
	// winner and others are the kept heads' groups (F-204, F-205), others
	// in ascending byte order of representative; kind is the winner's node
	// kind, 0 while not known, or for a deleted node that of its latest
	// version other than a delete (F-207); keptAt is, for a deleted folder,
	// the latest version other than a delete that its delete heads'
	// counted bases name, which places it if it is kept for its children
	// (F-206).
	winner GroupView
	others []GroupView
	kind   format.NodeKind
	keptAt format.VersionID
	hasKep bool
}

// live reports whether the node has a kept head, deleted whether it has
// heads and every one is a delete (F-206).
func (rn *ruleNode) live() bool    { return len(rn.kept) > 0 }
func (rn *ruleNode) deleted() bool { return len(rn.heads) > 0 && len(rn.kept) == 0 }

// isVersionRecord reports whether a record of kind k can be a version
// (F-199).
func isVersionRecord(k format.RecordKind) bool {
	return k == format.KindPut || k == format.KindMove || k == format.KindDelete
}

// laterEntry orders two records by written time as a signed integer, then
// by version id (F-205).
func laterEntry(a, b Entry) int {
	return cmp.Or(cmp.Compare(a.Written, b.Written), bytes.Compare(a.Version[:], b.Version[:]))
}

// byRules computes ruleNode for every node a set's records name.
func byRules(entries []Entry, refused map[format.VersionID]Refused) map[format.NodeID]*ruleNode {
	out := make(map[format.NodeID]*ruleNode)
	for _, e := range entries {
		if !isVersionRecord(e.Kind) && e.Kind != format.KindDiscard {
			continue
		}
		rn := out[e.Node]
		if rn == nil {
			rn = &ruleNode{recs: make(map[format.VersionID]Entry)}
			out[e.Node] = rn
		}
		if _, ok := rn.recs[e.Version]; !ok {
			rn.recs[e.Version] = e
		}
	}
	for n, rn := range out {
		rn.derive(n, refused)
	}
	return out
}

// derive fills rn from its records.
func (rn *ruleNode) derive(n format.NodeID, refused map[format.VersionID]Refused) {
	// F-200's replacement: an id naming a refused version of n that no
	// record has is replaced by that version's bases, a visited set ending
	// any loop.
	replace := func(ids []format.VersionID) []format.VersionID {
		var out []format.VersionID
		seen := make(map[format.VersionID]bool)
		var walk func(id format.VersionID)
		walk = func(id format.VersionID) {
			if r, ok := refused[id]; ok && r.Node == n {
				if _, present := rn.recs[id]; !present {
					if !seen[id] {
						seen[id] = true
						for _, b := range r.Base {
							walk(b)
						}
					}
					return
				}
			}
			out = append(out, id)
		}
		for _, id := range ids {
			walk(id)
		}
		slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		return slices.Compact(out)
	}

	// F-202: a move follows its chain to a put; one that reaches a delete
	// is no version, one that reaches no record of n waits.
	rn.versions = make(map[format.VersionID]bool)
	rn.waits = make(map[format.VersionID]bool)
	rn.source = make(map[format.VersionID]format.VersionID)
	for id, e := range rn.recs {
		switch e.Kind {
		case format.KindPut:
			rn.versions[id], rn.source[id] = true, id
		case format.KindDelete:
			rn.versions[id] = true
		case format.KindMove:
			cur, seen := id, make(map[format.VersionID]bool)
			for {
				c := rn.recs[cur]
				if c.Kind == format.KindPut {
					rn.versions[id], rn.source[id] = true, cur
					break
				}
				if c.Kind == format.KindDelete {
					break
				}
				if seen[cur] {
					rn.versions[id], rn.waits[id] = true, true
					break
				}
				seen[cur] = true
				var next format.VersionID
				found := false
				for _, b := range replace(c.Base) {
					be, ok := rn.recs[b]
					if !ok || !isVersionRecord(be.Kind) {
						continue
					}
					rn.several = rn.several || found
					if !found || laterEntry(be, rn.recs[next]) > 0 {
						next, found = b, true
					}
				}
				if !found {
					rn.versions[id], rn.waits[id] = true, true
					break
				}
				cur = next
			}
		}
	}

	// F-200, F-201: counted bases and heads.
	rn.counted = make(map[format.VersionID][]format.VersionID)
	named := make(map[format.VersionID]bool)
	for id := range rn.versions {
		for _, c := range replace(rn.recs[id].Base) {
			if c != id && rn.versions[c] {
				rn.counted[id] = append(rn.counted[id], c)
				named[c] = true
			}
		}
	}
	rn.heads = make(map[format.VersionID]bool)
	for id := range rn.versions {
		if !named[id] {
			rn.heads[id] = true
		}
	}

	// F-209: a version's placement-since is its written time, unless it
	// has counted bases with the same parent id and stored name, when it
	// is the smallest placement-since among those bases; two or more
	// versions each of which reaches every other through such bases form
	// a loop, whose members share one, the smallest placement-since of
	// such a base of theirs outside the loop, or, with none, the smallest
	// written time among them.
	same := func(id format.VersionID) []format.VersionID {
		e := rn.recs[id]
		var out []format.VersionID
		for _, c := range rn.counted[id] {
			if b := rn.recs[c]; e.Kind != format.KindDelete && b.Kind != format.KindDelete && b.Parent == e.Parent && b.Name == e.Name {
				out = append(out, c)
			}
		}
		return out
	}
	reached := make(map[format.VersionID]map[format.VersionID]bool)
	reach := func(id format.VersionID) map[format.VersionID]bool {
		if r, ok := reached[id]; ok {
			return r
		}
		r := make(map[format.VersionID]bool)
		for todo := same(id); len(todo) > 0; {
			x := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if !r[x] {
				r[x] = true
				todo = append(todo, same(x)...)
			}
		}
		reached[id] = r
		return r
	}
	rn.psince = make(map[format.VersionID]int64)
	var since func(id format.VersionID) int64
	since = func(id format.VersionID) int64 {
		if ps, ok := rn.psince[id]; ok {
			return ps
		}
		loop := map[format.VersionID]bool{id: true}
		for x := range reach(id) {
			if reach(x)[id] {
				loop[x] = true
			}
		}
		ps, found := int64(0), false
		for m := range loop {
			for _, c := range same(m) {
				if loop[c] {
					continue
				}
				if bs := since(c); !found || bs < ps {
					ps, found = bs, true
				}
			}
		}
		if !found {
			ps = rn.recs[id].Written
			for m := range loop {
				ps = min(ps, rn.recs[m].Written)
			}
		}
		for m := range loop {
			rn.psince[m] = ps
		}
		return ps
	}
	for id := range rn.versions {
		since(id)
	}

	// F-203: discards and the void rule.
	targets := make(map[format.VersionID]bool)
	for _, e := range rn.recs {
		if e.Kind == format.KindDiscard && rn.versions[e.Target] && rn.recs[e.Target].Kind != format.KindDelete {
			targets[e.Target] = true
		}
	}
	live, hit := 0, 0
	for h := range rn.heads {
		if rn.recs[h].Kind != format.KindDelete {
			live++
			if targets[h] {
				hit++
			}
		}
	}
	rn.void = live > 0 && hit == live
	rn.discarded = make(map[format.VersionID]bool)
	rn.kept = make(map[format.VersionID]bool)
	for h := range rn.heads {
		switch {
		case rn.recs[h].Kind == format.KindDelete:
		case targets[h] && !rn.void:
			rn.discarded[h] = true
		default:
			rn.kept[h] = true
		}
	}

	// F-204, F-205: groups, representatives and the winner.
	groups := make(map[string][]format.VersionID)
	for h := range rn.kept {
		groups[rn.groupKey(h)] = append(groups[rn.groupKey(h)], h)
	}
	var all []GroupView
	for _, members := range groups {
		slices.SortFunc(members, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		rep := members[0]
		for _, m := range members[1:] {
			if laterEntry(rn.recs[m], rn.recs[rep]) > 0 {
				rep = m
			}
		}
		all = append(all, GroupView{Representative: rep, Members: members})
	}
	slices.SortFunc(all, func(a, b GroupView) int { return bytes.Compare(a.Representative[:], b.Representative[:]) })
	w := -1
	for i, g := range all {
		if w < 0 || laterEntry(rn.recs[g.Representative], rn.recs[all[w].Representative]) > 0 {
			w = i
		}
	}
	if w >= 0 {
		rn.winner = all[w]
		rn.others = slices.Delete(all, w, w+1)
		if src, ok := rn.source[rn.winner.Representative]; ok {
			rn.kind = rn.recs[src].NodeKind
		}
		return
	}
	if !rn.deleted() {
		return
	}
	var latest format.VersionID
	found := false
	for id := range rn.versions {
		if rn.recs[id].Kind != format.KindDelete && (!found || laterEntry(rn.recs[id], rn.recs[latest]) > 0) {
			latest, found = id, true
		}
	}
	if src, ok := rn.source[latest]; found && ok {
		rn.kind = rn.recs[src].NodeKind
	}
	for h := range rn.heads {
		for _, c := range rn.counted[h] {
			if rn.recs[c].Kind != format.KindDelete && (!rn.hasKep || laterEntry(rn.recs[c], rn.recs[rn.keptAt]) > 0) {
				rn.keptAt, rn.hasKep = c, true
			}
		}
	}
}

// groupKey is F-204's key of kept head h: a head whose content waits is a
// group of its own; a file's key is its parent id, stored name, size,
// executable bit and list of (chunk id, plain length); a folder's its
// parent id and stored name; a file and a folder never share one.
func (rn *ruleNode) groupKey(h format.VersionID) string {
	if rn.waits[h] {
		return fmt.Sprintf("waits %x", h)
	}
	e, c := rn.recs[h], rn.recs[rn.source[h]]
	if c.NodeKind == format.NodeFolder {
		return fmt.Sprintf("folder %x %q", e.Parent, e.Name)
	}
	key := fmt.Sprintf("file %x %q %d %v", e.Parent, e.Name, c.Size, c.Executable)
	for _, ch := range c.Chunks {
		key += fmt.Sprintf(" %x/%d", ch.ChunkID, ch.PlainLen)
	}
	return key
}

// slot returns the slot rules F-201 to F-205 give head h of the node.
func (rn *ruleNode) slot(h format.VersionID) Slot {
	switch {
	case rn.recs[h].Kind == format.KindDelete:
		return SlotDeleteHead
	case rn.discarded[h]:
		return SlotDiscarded
	case slices.Contains(rn.winner.Members, h):
		if h == rn.winner.Representative {
			return SlotWinner
		}
		return SlotWinnerMember
	case rn.kind == format.NodeFolder:
		return SlotLosingPlacement
	}
	for _, g := range rn.others {
		if g.Representative == h {
			return SlotConflict
		}
	}
	return SlotConflictMember
}

// sortedIDs returns the ids of a set in ascending byte order.
func sortedIDs(set map[format.VersionID]bool) []format.VersionID {
	return slices.SortedFunc(maps.Keys(set), func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
}

// wantRules fails the test unless s gives every node of rules, and every
// node of nodes, what rules F-199 to F-205 give: its versions and their
// counted bases and waiting content, its heads with their slots, whether
// its discards are void, its groups, and its state.
func wantRules(t *testing.T, s *Snapshot, rules map[format.NodeID]*ruleNode, nodes []format.NodeID) {
	t.Helper()
	ids := slices.Clone(nodes)
	for n := range rules {
		ids = append(ids, n)
	}
	slices.SortFunc(ids, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	for _, n := range slices.Compact(ids) {
		rn := rules[n]
		if rn == nil {
			rn = &ruleNode{}
		}
		heads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, h := range heads {
			got = append(got, lbl(h.ID)+":"+slotNames[h.Slot])
		}
		for _, h := range sortedIDs(rn.heads) {
			want = append(want, lbl(h)+":"+slotNames[rn.slot(h)])
		}
		if !slices.Equal(got, want) {
			t.Fatalf("node %x: heads %q, the rules give %q", n[:2], got, want)
		}
		for id, e := range rn.recs {
			p, err := s.Present(n, id)
			if err != nil {
				t.Fatal(err)
			}
			v, ok, err := s.Version(n, id)
			if err != nil {
				t.Fatal(err)
			}
			if p != rn.versions[id] || ok != rn.versions[id] {
				t.Fatalf("node %x: %s (kind %d) is a version: Present %v, Version %v; the rules say %v", n[:2], lbl(id), e.Kind, p, ok, rn.versions[id])
			}
			if !ok {
				continue
			}
			if labels(v.Bases) != labels(rn.counted[id]) || v.ContentWaiting != rn.waits[id] {
				t.Fatalf("node %x: %s has counted bases %q, content waiting %v; the rules give %q, %v",
					n[:2], lbl(id), labels(v.Bases), v.ContentWaiting, labels(rn.counted[id]), rn.waits[id])
			}
			if v.PlacementSince != rn.psince[id] {
				t.Fatalf("node %x: %s (written %d) has placement-since %d; F-209 gives %d",
					n[:2], lbl(id), e.Written, v.PlacementSince, rn.psince[id])
			}
		}
		v, ok := s.Node(n)
		switch {
		case rn.live():
			w := rn.recs[rn.winner.Representative]
			if !ok || v.State != StateLive || v.DiscardsVoid != rn.void || v.Kind != rn.kind ||
				v.ContentWaiting != rn.waits[w.Version] || v.Parent != w.Parent || v.Name != w.Name {
				t.Fatalf("node %x: Node %v %+v; the rules give live, kind %d, void %v, placed by %s", n[:2], ok, v, rn.kind, rn.void, lbl(w.Version))
			}
			others := v.Conflicts
			if v.Kind == format.NodeFolder {
				others = v.Losing
			}
			if !groupsEqual(append([]GroupView{v.Winner}, others...), append([]GroupView{rn.winner}, rn.others...)) {
				t.Fatalf("node %x: groups %v %v; the rules give %v %v", n[:2], v.Winner, others, rn.winner, rn.others)
			}
		case rn.deleted():
			if !ok || v.State != StateDeleted && v.State != StateKept || v.Kind != rn.kind {
				t.Fatalf("node %x: Node %v, state %d, kind %d; the rules give deleted, kind %d", n[:2], ok, v.State, v.Kind, rn.kind)
			}
			var parent format.NodeID
			var name string
			if rn.hasKep && rn.kind == format.NodeFolder {
				parent, name = rn.recs[rn.keptAt].Parent, rn.recs[rn.keptAt].Name
			}
			if v.Parent != parent || v.Name != name {
				t.Fatalf("node %x: deleted, placed by %x %q; the rules give %x %q", n[:2], v.Parent[:2], v.Name, parent[:2], name)
			}
		default:
			if ok {
				t.Fatalf("node %x: Node %+v; the rules give no head, so it is not shown", n[:2], v)
			}
		}
	}
}

func groupsEqual(a, b []GroupView) bool {
	return slices.EqualFunc(a, b, func(x, y GroupView) bool {
		return x.Representative == y.Representative && slices.Equal(x.Members, y.Members)
	})
}

// wantNothingDropped fails the test unless every kept head of every node
// that rules give is rendered or reported waiting (M2 design 11.4, 7.1):
// a live node shows, its path running through shown folders up to the
// root or Recovered, or waits under an orphan root that Orphans lists
// unreleased; each conflict group of a file node is a conflict copy that
// shows, in the root, in Recovered or in a folder that itself shows
// (condition M2R-2), or waits likewise; and each losing group of a folder
// node stays in its history with the slot of a losing placement.
func wantNothingDropped(t *testing.T, s *Snapshot, rules map[format.NodeID]*ruleNode) {
	t.Helper()
	orphans := s.Orphans()
	waitsFor := func(missing format.NodeID) bool {
		return slices.ContainsFunc(orphans, func(o Orphan) bool { return !o.Released && o.Missing == missing })
	}
	conflicts := make(map[format.NodeID]Conflict)
	for _, c := range s.Conflicts() {
		conflicts[c.Node] = c
	}
	recName, recShown := s.RecoveredName()
	ids := slices.SortedFunc(maps.Keys(rules), func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	for _, n := range ids {
		rn := rules[n]
		if !rn.live() {
			continue
		}
		v, ok := s.Node(n)
		switch {
		case !ok:
			t.Fatalf("node %x: live by the rules, not reported", n[:2])
		case v.Shown:
			if p := pathOf(t, s, n); p == "-" || v.InRecovered && !strings.HasPrefix(p, "/"+recName+"/") {
				t.Fatalf("node %x shows at %q", n[:2], p)
			}
		case v.Waiting:
			if !waitsFor(v.Missing) {
				t.Fatalf("node %x waits for %x, which no unreleased orphan root waits for: %+v", n[:2], v.Missing[:2], orphans)
			}
		default:
			t.Fatalf("node %x: live with kept heads %s, yet neither shown nor waiting: %+v", n[:2], labels(sortedIDs(rn.kept)), v)
		}
		for _, g := range rn.others {
			if rn.kind == format.NodeFolder {
				for _, m := range g.Members {
					if mv, ok, err := s.Version(n, m); err != nil || !ok || mv.Slot != SlotLosingPlacement {
						t.Fatalf("node %x: losing placement %s: %v %+v %v", n[:2], lbl(m), ok, mv, err)
					}
				}
				continue
			}
			i := slices.IndexFunc(conflicts[n].Copies, func(c Copy) bool { return c.Representative == g.Representative })
			if i < 0 {
				t.Fatalf("node %x: conflict group of %s is no conflict copy: %+v", n[:2], lbl(g.Representative), conflicts[n])
			}
			c := conflicts[n].Copies[i]
			switch {
			case c.Shown && c.InRecovered:
				if !recShown {
					t.Fatalf("node %x: copy %s shows in Recovered, which does not show", n[:2], lbl(c.Representative))
				}
			case c.Shown && c.Folder != root:
				if f, ok := s.Node(c.Folder); !ok || !f.Shown || f.Kind != format.NodeFolder {
					t.Fatalf("node %x: copy %s shows in %x, which is not a shown folder (M2R-2): %+v", n[:2], lbl(c.Representative), c.Folder[:2], f)
				}
				pathOf(t, s, c.Folder)
			case c.Shown:
			case c.Waiting:
				if !waitsFor(c.Missing) {
					t.Fatalf("node %x: copy %s waits for %x, which no unreleased orphan root waits for", n[:2], lbl(c.Representative), c.Missing[:2])
				}
			default:
				t.Fatalf("node %x: copy %s neither shows nor waits: %+v", n[:2], lbl(c.Representative), c)
			}
		}
	}
}

// Placement as rules F-206 to F-210 give it (byPlacement).
const (
	ruleRoot      = iota // in the root
	ruleRecovered        // directly under Recovered, for a reason
	ruleOrphan           // an orphan root
	ruleFolder           // in the folder edge names
)

// copyKey names one conflict copy: its node and its representative.
type copyKey struct {
	node format.NodeID
	rep  format.VersionID
}

// rulePlace is where rules F-206 to F-210 put one rendered node, or one
// conflict copy.
type rulePlace struct {
	how     int
	edge    format.NodeID // ruleFolder: the folder
	why     Why
	shown   bool
	missing format.NodeID // while it waits: the parent id that holds it back
	name    string        // a shown node's name, collision suffix included
	// root is, for an orphan root, its name in the release set (Root): the
	// parent id that holds it back stays in it once missing is cleared.
	root Root
}

// ruleSuffixed returns name with " (" + hexid + ")" before its extension,
// the last "." and what follows unless that "." is the first or last byte,
// or at the end (F-209).
func ruleSuffixed(name, hexid string) string {
	if i := strings.LastIndexByte(name, '.'); i > 0 && i < len(name)-1 {
		return name[:i] + " (" + hexid + ")" + name[i:]
	}
	return name + " (" + hexid + ")"
}

// byPlacement computes, from rules' account of each node and the release
// set, where F-206 to F-210 put every rendered node and conflict copy:
// the deleted folders kept for their children; each node's parent case,
// with orphan roots and their release; the cycles, each cut at its latest
// edge; what waits, and for what; the names in each folder; and the name
// of Recovered and whether it shows. It reads nothing of a snapshot.
func byPlacement(rules map[format.NodeID]*ruleNode, release map[Root]bool) (map[format.NodeID]*rulePlace, map[copyKey]*rulePlace, string, bool) {
	var none format.NodeID
	// placing returns the version that places node n: its winner's
	// representative, or a deleted folder's kept placement (F-206, F-207).
	placing := func(n format.NodeID) (Entry, bool) {
		rn := rules[n]
		switch {
		case rn == nil:
		case rn.live():
			return rn.recs[rn.winner.Representative], true
		case rn.deleted() && rn.hasKep && rn.kind == format.NodeFolder:
			return rn.recs[rn.keptAt], true
		}
		return Entry{}, false
	}
	// caseOf is F-207's case for a placement of node n by parent id p.
	caseOf := func(n, p format.NodeID) int {
		switch pr := rules[p]; {
		case p == none:
			return ruleRoot
		case p == n:
			return ruleRecovered
		case pr == nil || !pr.live() && !pr.deleted():
			return ruleOrphan
		case pr.kind == format.NodeFile:
			return ruleRecovered
		case pr.kind == format.NodeFolder:
			return ruleFolder
		}
		return ruleOrphan
	}

	// F-206: walks up from every kept group's representative of every
	// live node keep the deleted folders they meet.
	kept := make(map[format.NodeID]bool)
	visited := make(map[format.NodeID]bool)
	walk := func(child, p format.NodeID) {
		for p != none && p != child {
			pr := rules[p]
			if pr == nil || !pr.live() && !pr.deleted() || pr.kind != format.NodeFolder || visited[p] {
				return
			}
			visited[p] = true
			if pr.deleted() {
				kept[p] = true
			}
			e, ok := placing(p)
			if !ok {
				return
			}
			child, p = p, e.Parent
		}
	}
	ids := slices.SortedFunc(maps.Keys(rules), func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	for _, n := range ids {
		if rn := rules[n]; rn.live() {
			walk(n, rn.recs[rn.winner.Representative].Parent)
			if rn.kind != format.NodeFolder {
				for _, g := range rn.others {
					walk(n, rn.recs[g.Representative].Parent)
				}
			}
		}
	}

	// F-207: each rendered node's case.
	out := make(map[format.NodeID]*rulePlace)
	for _, n := range ids {
		if !rules[n].live() && !kept[n] {
			continue
		}
		pl := &rulePlace{}
		out[n] = pl
		e, ok := placing(n)
		if !ok {
			pl.how, pl.missing, pl.root = ruleOrphan, n, Root{Node: n, Missing: n}
			continue
		}
		switch pl.how = caseOf(n, e.Parent); pl.how {
		case ruleRecovered:
			pl.why = WhyParent
		case ruleOrphan:
			pl.missing, pl.root = e.Parent, Root{Node: n, Missing: e.Parent}
		case ruleFolder:
			pl.edge = e.Parent
		}
	}

	// F-208: in each cycle of folder edges, the edge of the latest version
	// is not used.
	for _, start := range ids {
		var path []format.NodeID
		for x := start; out[x] != nil && out[x].how == ruleFolder && !slices.Contains(path, x); x = out[x].edge {
			path = append(path, x)
		}
		if len(path) == 0 {
			continue
		}
		last := out[path[len(path)-1]]
		if last == nil || last.how != ruleFolder || !slices.Contains(path, last.edge) {
			continue
		}
		cycle := path[slices.Index(path, last.edge):]
		cut := cycle[0]
		for _, x := range cycle[1:] {
			a, _ := placing(x)
			b, _ := placing(cut)
			if laterEntry(a, b) > 0 {
				cut = x
			}
		}
		out[cut].how, out[cut].why, out[cut].edge = ruleRecovered, WhyCycle, none
	}

	// What shows and what waits: up the edges to the root, Recovered or an
	// orphan root, which shows under Recovered once the release set names
	// it and waits until then.
	var status func(n format.NodeID, depth int) (bool, format.NodeID)
	status = func(n format.NodeID, depth int) (bool, format.NodeID) {
		pl := out[n]
		switch {
		case pl == nil || depth > len(ids):
			return false, none // a folder that is not rendered: steps 7 and 8 never give it
		case pl.how == ruleOrphan && release[pl.root]:
			return true, none
		case pl.how == ruleOrphan:
			return false, pl.root.Missing
		case pl.how == ruleFolder:
			return status(pl.edge, depth+1)
		}
		return true, none
	}
	for _, n := range ids {
		if pl := out[n]; pl != nil {
			pl.shown, pl.missing = status(n, 0)
			if pl.shown {
				pl.missing = none
				if pl.how == ruleOrphan {
					pl.why = WhyReleased
				}
			}
		}
	}

	// F-209: the names in each folder, the root and Recovered included.
	type child struct {
		n      format.NodeID
		stored string
		psince int64
	}
	recovered := format.NodeID{0xff} // a key for Recovered, which has no id
	folders := make(map[format.NodeID][]child)
	for _, n := range ids {
		pl := out[n]
		if pl == nil || !pl.shown {
			continue
		}
		f := none
		switch pl.how {
		case ruleFolder:
			f = pl.edge
		case ruleRecovered, ruleOrphan:
			f = recovered
		}
		c := child{n: n, stored: fmt.Sprintf("%x", n[:])}
		if e, ok := placing(n); ok {
			c.stored, c.psince = e.Name, rules[n].psince[e.Version]
		}
		folders[f] = append(folders[f], c)
	}
	since := func(a, b child) int { return cmp.Or(cmp.Compare(a.psince, b.psince), bytes.Compare(a.n[:], b.n[:])) }
	for _, cs := range folders {
		slices.SortFunc(cs, since)
		shownKeys, given := make(map[string]bool), make(map[string]bool)
		var others []child
		for _, c := range cs {
			k := names.CollisionKey(c.stored)
			if shownKeys[k] {
				others = append(others, c)
				continue
			}
			shownKeys[k] = true
			out[c.n].name = c.stored
		}
		for _, c := range others {
			hexid := fmt.Sprintf("%x", c.n[:])
			for _, digits := range []int{8, 16, 32} {
				name := ruleSuffixed(c.stored, hexid[:digits])
				if k := names.CollisionKey(name); digits == 32 || !shownKeys[k] && !given[k] {
					out[c.n].name, given[k] = name, true
					break
				}
			}
		}
	}

	// M2R-2: each conflict copy is placed from its own parent id.
	copies := make(map[copyKey]*rulePlace)
	recShown := false
	for _, n := range ids {
		if pl := out[n]; pl != nil && pl.shown && (pl.how == ruleRecovered || pl.how == ruleOrphan) {
			recShown = true
		}
		rn := rules[n]
		if !rn.live() || rn.kind == format.NodeFolder {
			continue
		}
		for _, g := range rn.others {
			p := rn.recs[g.Representative].Parent
			c := &rulePlace{how: caseOf(n, p)}
			switch c.how {
			case ruleRoot:
				c.shown = true
			case ruleRecovered:
				c.shown, c.why = true, WhyParent
			case ruleOrphan:
				c.shown = release[Root{Node: n, Missing: p}]
				if c.shown {
					c.why = WhyReleased
				} else {
					c.missing = p
				}
			case ruleFolder:
				c.edge = p
				c.shown, c.missing = status(p, 0)
			}
			if c.shown && c.how != ruleRoot && c.how != ruleFolder {
				recShown = true
			}
			copies[copyKey{n, g.Representative}] = c
		}
	}

	// F-210: Recovered's name collides with no name shown in the root.
	var rootKeys []string
	for _, c := range folders[none] {
		rootKeys = append(rootKeys, names.CollisionKey(out[c.n].name))
	}
	recName := "Recovered"
	for i := 1; slices.Contains(rootKeys, names.CollisionKey(recName)); i++ {
		recName = "Recovered (CloudCrypt)"
		if i > 1 {
			recName = fmt.Sprintf("Recovered (CloudCrypt %d)", i)
		}
	}
	return out, copies, recName, recShown
}

// wantPlacement fails the test unless s places every node and conflict
// copy as byPlacement says rules F-206 to F-210 do: which deleted folders
// are kept for their children, what shows where and under which name, why
// a node is directly under Recovered, what is an orphan root, what waits
// and for which parent id, where each conflict copy shows or what it
// waits for, and Recovered's name and whether it shows.
func wantPlacement(t *testing.T, s *Snapshot, rules map[format.NodeID]*ruleNode, release map[Root]bool, nodes []format.NodeID) {
	t.Helper()
	places, copies, recName, recShown := byPlacement(rules, release)
	if name, shown := s.RecoveredName(); shown != recShown || name != recName {
		t.Fatalf("Recovered: %q, shown %v; the rules give %q, shown %v", name, shown, recName, recShown)
	}
	ids := slices.Clone(nodes)
	for n := range rules {
		ids = append(ids, n)
	}
	slices.SortFunc(ids, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	for _, n := range slices.Compact(ids) {
		v, ok := s.Node(n)
		pl := places[n]
		if pl == nil {
			if ok && (v.State == StateKept || v.Shown || v.Waiting) {
				t.Fatalf("node %x: %+v; the rules do not render it", n[:2], v)
			}
			continue
		}
		want := fmt.Sprintf("shown %v, waiting %v, missing %x, orphan %v", pl.shown, !pl.shown, pl.missing[:2], pl.how == ruleOrphan)
		got := fmt.Sprintf("shown %v, waiting %v, missing %x, orphan %v", v.Shown, v.Waiting, v.Missing[:2], v.OrphanRoot)
		if pl.shown {
			// Every shown node has a name by F-209, so an empty one is
			// the oracle's slip, never a case to pass over (finding
			// rules/tests/oracle-name-comment-stale).
			if pl.name == "" {
				t.Fatalf("node %x shows, and the rules give it no name", n[:2])
			}
			inRec := pl.how == ruleRecovered || pl.how == ruleOrphan
			want += fmt.Sprintf(", in %x, in Recovered %v, why %d, name %q", pl.edge[:2], inRec, pl.why, pl.name)
			got += fmt.Sprintf(", in %x, in Recovered %v, why %d, name %q", v.RenderedParent[:2], v.InRecovered, v.Why, v.RenderedName)
		}
		if rn := rules[n]; rn.deleted() && v.State != StateKept {
			got += ", not kept for its children"
		}
		if got != want {
			t.Fatalf("node %x is placed: %s; the rules give: %s", n[:2], got, want)
		}
	}
	for _, c := range s.Conflicts() {
		for _, cp := range c.Copies {
			pl := copies[copyKey{c.Node, cp.Representative}]
			if pl == nil {
				t.Fatalf("node %x: conflict copy %s, which the rules do not give", c.Node[:2], lbl(cp.Representative))
			}
			inRec := pl.how == ruleRecovered || pl.how == ruleOrphan
			var folder format.NodeID
			if pl.shown {
				folder = pl.edge
			}
			want := fmt.Sprintf("shown %v, in %x, in Recovered %v, why %d, orphan %v, waiting %v, missing %x",
				pl.shown, folder[:2], pl.shown && inRec, pl.why, pl.how == ruleOrphan, !pl.shown, pl.missing[:2])
			got := fmt.Sprintf("shown %v, in %x, in Recovered %v, why %d, orphan %v, waiting %v, missing %x",
				cp.Shown, cp.Folder[:2], cp.InRecovered, cp.Why, cp.OrphanRoot, cp.Waiting, cp.Missing[:2])
			if got != want {
				t.Fatalf("node %x: conflict copy %s is placed: %s; the rules give: %s", c.Node[:2], lbl(cp.Representative), got, want)
			}
		}
	}
}
