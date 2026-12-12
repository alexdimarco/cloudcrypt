// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The tests in this file check the decoder's tree (tree_test.go) on record
// sets built here, against listings written by hand from the rules of
// section 7. The golden vaults hold too few records to show most rules.

// treeKit builds the records a tree test merges. Each is encoded as section
// 7 says, so its version id is the SHA-256 of its bytes (F-129), and goes
// straight to the merge, with no vault around it.
type treeKit struct {
	t       *testing.T
	recs    []record
	refused map[string]refusedVersion
	release map[orphanRoot]bool
}

func newTreeKit(t *testing.T) *treeKit {
	return &treeKit{t: t, refused: map[string]refusedVersion{}, release: map[orphanRoot]bool{}}
}

// treeRoot is the root's id as a parent id (F-125).
var treeRoot = make([]byte, 16)

// treePack is the pack id of the chunk lists the kit writes.
var treePack = sum([]byte("tree pack"))[:16]

// nid is a node id made from a label.
func nid(label string) []byte {
	s := sha256.Sum256([]byte("node " + label))
	return s[:16]
}

// vid is a version id that no record of a test has.
func vid(label string) []byte { return sum([]byte("version " + label)) }

// hexID is a node id given as 32 hex characters, for a test whose names
// show its first characters (F-209).
func hexID(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		t.Fatalf("hexID(%q): not 32 hex characters", s)
	}
	return b
}

// wt is a written or modified time as its field holds it (F-001).
func wt(n int64) []byte { return be64(uint64(n)) }

// add keeps a record of the kind with the fields, in order, and returns
// its version id.
func (k *treeKit) add(kind byte, fields ...fld) []byte {
	return k.addAs(rec{kind, fields}.version(), kind, fields...)
}

// addAs keeps a record of the kind with the fields under the version id
// id, which need not be the hash of its bytes, and returns id: only such
// ids can name each other in a loop of bases, which no vault's bytes can
// hold (F-129).
func (k *treeKit) addAs(id []byte, kind byte, fields ...fld) []byte {
	r := record{version: id, kind: kind}
	for _, f := range fields {
		r.fields = append(r.fields, field{f.tag, f.value})
	}
	k.recs = append(k.recs, r)
	return r.version
}

// baseField is the base field naming the ids, ascending, or nothing.
func baseField(bases [][]byte) []fld {
	if len(bases) == 0 {
		return nil
	}
	return []fld{{0x09, cat(sorted(slices.Clone(bases)...)...)}}
}

// folder adds a put of a folder.
func (k *treeKit) folder(node, parent []byte, name string, written int64, bases ...[]byte) []byte {
	f := []fld{{0x01, node}, {0x02, parent}, {0x03, []byte(name)}, {0x04, []byte{2}}, {0x06, wt(written)}}
	f = append(f, baseField(bases)...)
	return k.add(0x01, append(f, fld{0x0a, wt(written)})...)
}

// file adds a put of a file whose content is one chunk in a pack, or none
// when content is empty, modified when it is written.
func (k *treeKit) file(node, parent []byte, name string, written int64, content string, bases ...[]byte) []byte {
	return k.fileWith(node, parent, name, written, written, 0, packed(content), len(content), bases...)
}

// fileWith adds a put of a file with every field given.
func (k *treeKit) fileWith(node, parent []byte, name string, written, modified int64, exec byte, chunks []byte, size int, bases ...[]byte) []byte {
	return k.add(0x01, fileFields(node, parent, name, written, modified, exec, chunks, size, bases...)...)
}

// fileAs adds a put of a file, as file does, under the version id id.
func (k *treeKit) fileAs(id, node, parent []byte, name string, written int64, content string, bases ...[]byte) []byte {
	return k.addAs(id, 0x01, fileFields(node, parent, name, written, written, 0, packed(content), len(content), bases...)...)
}

// fileFields returns the fields of a put of a file.
func fileFields(node, parent []byte, name string, written, modified int64, exec byte, chunks []byte, size int, bases ...[]byte) []fld {
	f := []fld{{0x01, node}, {0x02, parent}, {0x03, []byte(name)}, {0x04, []byte{1}}, {0x05, uvarint(size)},
		{0x06, wt(modified)}, {0x07, []byte{exec}}, {0x08, chunks}}
	f = append(f, baseField(bases)...)
	return append(f, fld{0x0a, wt(written)})
}

// move adds a move.
func (k *treeKit) move(node, parent []byte, name string, written int64, base []byte) []byte {
	return k.add(0x02, fld{0x01, node}, fld{0x02, parent}, fld{0x03, []byte(name)}, fld{0x09, base}, fld{0x0a, wt(written)})
}

// del adds a delete.
func (k *treeKit) del(node []byte, written int64, bases ...[]byte) []byte {
	f := append([]fld{{0x01, node}}, baseField(bases)...)
	return k.add(0x03, append(f, fld{0x0a, wt(written)})...)
}

// discard adds a discard.
func (k *treeKit) discard(node []byte, written int64, target []byte) []byte {
	return k.add(0x04, fld{0x01, node}, fld{0x0a, wt(written)}, fld{0x0b, target})
}

// refuse records a refused version of node with the base ids, as a device
// that refused its segment does (F-218).
func (k *treeKit) refuse(version, node []byte, bases ...[]byte) {
	r := refusedVersion{node: string(node)}
	for _, b := range bases {
		r.bases = append(r.bases, string(b))
	}
	k.refused[string(version)] = r
}

// releaseRoot puts in the release set the orphan root of node that the
// parent id holder holds back, or, for a folder kept for its children with
// no version to place it from, its own id (F-207).
func (k *treeKit) releaseRoot(node, holder []byte) {
	k.release[orphanRoot{string(node), string(holder)}] = true
}

// packed is the chunk list of content as one chunk in a pack (F-126).
func packed(content string) []byte {
	if content == "" {
		return nil
	}
	return inPack(sum([]byte(content)), treePack, headerLen, len(content))
}

// inlined is the chunk list of content as one chunk inline in the record's
// own segment (F-126).
func inlined(content string) []byte {
	return cat([]byte{2}, sum([]byte(content)), uvarint(len(content)))
}

// merge merges the kit's records.
func (k *treeKit) merge() *tree {
	k.t.Helper()
	tr, err := mergeTree(k.recs, k.refused, k.release)
	if err != nil {
		k.t.Fatalf("mergeTree: %v", err)
	}
	return tr
}

// check merges the kit's records and compares the tree listing, byte for
// byte, with the lines want in the form of F-211: sorted, each once, each
// ended by a line feed.
func (k *treeKit) check(what string, want ...string) *tree {
	k.t.Helper()
	tr := k.merge()
	want = slices.Compact(slices.Sorted(slices.Values(want)))
	wantText := strings.Join(want, "\n") + "\n"
	if got := tr.listing(); string(got) != wantText {
		k.t.Errorf("%s: the tree listing differs (- want, + got):\n%s", what, lineDiff([]byte(wantText), got))
	}
	return tr
}

// nodeLine is a node line of F-211; a nil winner is "-".
func nodeLine(node []byte, state, kind string, winner []byte, path, waiting string) string {
	w := "-"
	if winner != nil {
		w = hex.EncodeToString(winner)
	}
	return fmt.Sprintf("node %x %s %s %s %s %s", node, state, kind, w, path, waiting)
}

// conflictLine is a conflict line of F-211.
func conflictLine(node, rep []byte, path, waiting string) string {
	return fmt.Sprintf("conflict %x %x %s %s", node, rep, path, waiting)
}

// tpath is the path of F-211 of a node shown under the names, from the
// root down: "/" for none, and "/" before each name's bytes in hex.
func tpath(names ...string) string {
	if len(names) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, n := range names {
		b.WriteString("/" + hex.EncodeToString([]byte(n)))
	}
	return b.String()
}

// waitOn is the waiting field of F-211 for an orphan root held back by id.
func waitOn(id []byte) string { return hex.EncodeToString(id) }

// TestTreeHeads checks the heads of a node: its versions that no counted
// base of a version of the node names. An edit ends its base; two edits of
// one base are both heads; a delete head is never rendered, so a node whose
// only head is a delete is deleted and one with a delete head and a put
// head shows the put alone; a base that names an absent id, or a version
// of another node, ends nothing. Bases are first replaced through the
// refused versions of their own node: through a chain, past a loop, never
// through another node's refused version, and never in place of a version
// that is present. A version is never its own counted base, even when its
// base is a refused version whose own base names it, so it stays a head.
// A move whose chain reaches a delete is not a version, so not a head; a
// discard, a raise-min-writer and a record of an unknown kind are not
// versions; and a record held by two segments is one version.
// Rules: F-201.
// Break it by: in tree_test.go, make replace also replace an id that names
// a refused version of another node (drop its node check), so i2's base
// counts i1 and node i's conflict line goes.
func TestTreeHeads(t *testing.T) {
	k := newTreeKit(t)
	a, b, c, d, e, f, g := nid("a"), nid("b"), nid("c"), nid("d"), nid("e"), nid("f"), nid("g")
	h, i, j, kn, l, m := nid("h"), nid("i"), nid("j"), nid("k"), nid("l"), nid("m")

	a1 := k.file(a, treeRoot, "a", 10, "a1")
	a2 := k.file(a, treeRoot, "a", 20, "a2", a1)
	b1 := k.file(b, treeRoot, "b", 10, "b1")
	b2 := k.file(b, treeRoot, "b", 20, "b2", b1)
	b3 := k.file(b, treeRoot, "b", 30, "b3", b1)
	c1 := k.file(c, treeRoot, "c", 10, "c1")
	k.del(c, 20, c1)
	d1 := k.file(d, treeRoot, "d", 10, "d1")
	k.del(d, 20, d1)
	d2 := k.file(d, treeRoot, "d", 30, "d2", d1)
	e1 := k.file(e, treeRoot, "e", 10, "e1", vid("absent"))
	f1 := k.file(f, treeRoot, "f", 10, "f1")
	g1 := k.file(g, treeRoot, "g", 20, "g1", f1) // a base across nodes never counts

	// h2's base is a refused version of h, whose own base is h1.
	h1 := k.file(h, treeRoot, "h", 10, "h1")
	k.refuse(vid("refused h"), h, h1)
	h2 := k.file(h, treeRoot, "h", 30, "h2", vid("refused h"))
	// i2's base is a refused version of another node, j, whose base is i1.
	i1 := k.file(i, treeRoot, "i", 10, "i1")
	k.refuse(vid("refused j"), j, i1)
	i2 := k.file(i, treeRoot, "i", 30, "i2", vid("refused j"))
	// Two refused versions of k name each other, and one also names k1.
	k1 := k.file(kn, treeRoot, "k", 10, "k1")
	k.refuse(vid("refused k 3"), kn, vid("refused k 4"))
	k.refuse(vid("refused k 4"), kn, vid("refused k 3"), k1)
	k2 := k.file(kn, treeRoot, "k", 20, "k2", vid("refused k 3"))
	// l1 is refused, with no base, but also present: it is not replaced.
	l1 := k.file(l, treeRoot, "l", 10, "l1")
	k.refuse(l1, l)
	l2 := k.file(l, treeRoot, "l", 20, "l2", l1)
	// sh2's base is a refused version of sh whose own base is sh2: after
	// the replacement sh2 names itself, which counts for nothing.
	sh := nid("sh")
	sh1 := k.file(sh, treeRoot, "sh", 10, "sh1")
	sh2 := k.file(sh, treeRoot, "sh", 20, "sh2", vid("refused sh"))
	k.refuse(vid("refused sh"), sh, sh2)

	// A move whose base is a delete is not a version: the delete stays
	// the only head.
	mv := nid("mv")
	k.move(mv, treeRoot, "mv2", 30, k.del(mv, 20, k.file(mv, treeRoot, "mv", 10, "mv")))

	k.discard(m, 10, a1) // m has no version, and the target is a's
	k.add(0x85, fld{0x0c, be16(1)})
	k.add(0x07)
	k.recs = append(k.recs, k.recs[0]) // a1 again, as a second segment holds it

	k.check("heads",
		nodeLine(a, "live", "file", a2, tpath("a"), "-"),
		nodeLine(b, "live", "file", b3, tpath("b"), "-"),
		conflictLine(b, b2, "/", "-"),
		nodeLine(c, "deleted", "file", nil, "-", "-"),
		nodeLine(d, "live", "file", d2, tpath("d"), "-"),
		nodeLine(e, "live", "file", e1, tpath("e"), "-"),
		nodeLine(f, "live", "file", f1, tpath("f"), "-"),
		nodeLine(g, "live", "file", g1, tpath("g"), "-"),
		nodeLine(h, "live", "file", h2, tpath("h"), "-"),
		nodeLine(i, "live", "file", i2, tpath("i"), "-"),
		conflictLine(i, i1, "/", "-"),
		nodeLine(kn, "live", "file", k2, tpath("k"), "-"),
		nodeLine(l, "live", "file", l2, tpath("l"), "-"),
		nodeLine(sh, "live", "file", sh2, tpath("sh"), "-"),
		conflictLine(sh, sh1, "/", "-"),
		nodeLine(mv, "deleted", "file", nil, "-", "-"),
	)
}

// TestTreeGroups checks how a node's kept heads are grouped: two file
// versions are one group when their parent ids, stored names, sizes,
// executable bits and lists of (chunk id, plain length) are equal, whatever
// their modified times and chunk locations; two folder versions when their
// parent ids and names are equal; a file version and a folder version
// never; and a move whose content is waiting is a group of its own. It
// reads the groups, and the listing, where a file node shows one conflict
// head for each group but its winner's.
// Rules: F-204.
// Break it by: in tree_test.go, make parseVersion skip field 0x07, the
// executable bit, so e3 joins the group of e1 and e2.
func TestTreeGroups(t *testing.T) {
	k := newTreeKit(t)
	m, n, o, p, x := nid("m"), nid("n"), nid("o"), nid("p"), nid("x")
	x0 := k.folder(x, treeRoot, "x", 5)
	m0 := k.file(m, treeRoot, "m", 10, "zero")
	e1 := k.fileWith(m, treeRoot, "m", 20, 21, 0, packed("same"), 4, m0)
	e2 := k.fileWith(m, treeRoot, "m", 30, 99, 0, inlined("same"), 4, m0) // another modified time and location
	e3 := k.fileWith(m, treeRoot, "m", 40, 40, 1, packed("same"), 4, m0)  // executable
	e4 := k.fileWith(m, treeRoot, "m", 50, 50, 0, packed("diff"), 4, m0)  // another chunk, of the same size
	e5 := k.fileWith(m, x, "m", 60, 60, 0, packed("same"), 4, m0)         // another parent
	e6 := k.fileWith(m, treeRoot, "m6", 70, 70, 0, packed("same"), 4, m0) // another name
	n0 := k.folder(n, treeRoot, "n", 10)
	n1 := k.folder(n, treeRoot, "n", 20, n0)
	n2 := k.folder(n, treeRoot, "n", 30, n0)
	n3 := k.folder(n, treeRoot, "n3", 40, n0)
	o1 := k.file(o, treeRoot, "o", 10, "") // an empty file and a folder, of one parent and name
	o2 := k.folder(o, treeRoot, "o", 20)
	w1 := k.move(p, treeRoot, "w", 10, vid("absent"))
	w2 := k.move(p, treeRoot, "w", 20, vid("absent"))
	p0 := k.file(p, treeRoot, "p", 50, "p0")

	tr := k.check("groups",
		nodeLine(m, "live", "file", e6, tpath("m6"), "-"),
		conflictLine(m, e2, "/", "-"),
		conflictLine(m, e3, "/", "-"),
		conflictLine(m, e4, "/", "-"),
		conflictLine(m, e5, tpath("x"), "-"),
		nodeLine(n, "live", "folder", n3, tpath("n3"), "-"),
		nodeLine(o, "live", "folder", o2, tpath("o"), "-"),
		nodeLine(p, "live", "file", p0, tpath("p"), "-"),
		conflictLine(p, w1, "/", "-"),
		conflictLine(p, w2, "/", "-"),
		nodeLine(x, "live", "folder", x0, tpath("x"), "-"),
	)
	for _, c := range []struct {
		node []byte
		want [][][]byte
	}{
		{m, [][][]byte{{e1, e2}, {e3}, {e4}, {e5}, {e6}}},
		{n, [][][]byte{{n1, n2}, {n3}}},
		{o, [][][]byte{{o1}, {o2}}},
		{p, [][][]byte{{p0}, {w1}, {w2}}},
	} {
		var want, got []string
		for _, g := range c.want {
			var ids []string
			for _, id := range g {
				ids = append(ids, hex.EncodeToString(id))
			}
			want = append(want, strings.Join(slices.Sorted(slices.Values(ids)), ","))
		}
		if n := tr.nodes[string(c.node)]; n != nil {
			for _, g := range n.groups {
				var ids []string
				for _, v := range g {
					ids = append(ids, hex.EncodeToString([]byte(v.id)))
				}
				got = append(got, strings.Join(slices.Sorted(slices.Values(ids)), ","))
			}
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("node %x: groups\n%s\nwant\n%s", c.node, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// TestTreeWinner checks the order of versions, by written time as a signed
// number, then by version id; that a group's representative is its latest
// member and the winner the group with the latest representative; that
// every other group of a file node is a conflict head, placed from its own
// parent id, while a folder node shows only its winner; that a node's kind
// is its winner's, a move's kind being that of the put its chain reaches,
// through moves and refused versions; that a node whose winner's content is
// waiting, as a move's is when its base is another node's version, shows
// with its kind not known, its other groups conflict heads as a file node's
// are; and that a conflict group whose content is waiting is kept. Only
// kept heads take part: a discard of the node takes its target out, once
// the target is present; a discard keyed to another node takes out nothing;
// discards that would take out every head are void until a version names
// every head.
// Rules: F-205.
// Break it by: in tree_test.go, make order compare written times as
// unsigned numbers, so q1, written at -5, wins over q2, written at 5.
func TestTreeWinner(t *testing.T) {
	k := newTreeKit(t)
	q, r, s, tn, u, v, w, x, y, z, fold := nid("q"), nid("r"), nid("s"), nid("t"), nid("u"), nid("v"), nid("w"), nid("x"), nid("y"), nid("z"), nid("fold")
	fl := k.folder(fold, treeRoot, "fold", 5)
	q1 := k.file(q, treeRoot, "q", -5, "q1")
	q2 := k.file(q, treeRoot, "q", 5, "q2")
	r1 := k.file(r, treeRoot, "r", 7, "r1")
	r2 := k.file(r, treeRoot, "r", 7, "r2")
	rWin, rLose := r1, r2
	if bytes.Compare(r2, r1) > 0 {
		rWin, rLose = r2, r1
	}
	s0 := k.file(s, treeRoot, "s", 1, "s0")
	k.fileWith(s, treeRoot, "s", 10, 10, 0, packed("one"), 3, s0)
	k.fileWith(s, treeRoot, "s", 20, 20, 0, packed("two"), 3, s0)
	s3 := k.fileWith(s, treeRoot, "s", 30, 31, 0, packed("one"), 3, s0)
	s4 := k.fileWith(s, treeRoot, "s", 25, 26, 0, packed("two"), 3, s0)
	k.folder(tn, treeRoot, "t1", 10)
	t2 := k.folder(tn, treeRoot, "t2", 20)
	k.file(u, treeRoot, "u", 10, "u1")
	u2 := k.folder(u, treeRoot, "u", 20)
	v1 := k.folder(v, treeRoot, "v", 10)
	v2 := k.file(v, treeRoot, "v", 20, "v2")
	w0 := k.file(w, treeRoot, "w0", 10, "w0")
	wm := k.move(w, treeRoot, "wm", 20, vid("absent"))
	xm := k.move(x, treeRoot, "xm", 20, vid("absent"))
	xa := k.file(x, treeRoot, "xa", 30, "xa")
	y0 := k.file(y, treeRoot, "y", 10, "y0")
	y1 := k.file(y, fold, "y", 20, "y1", y0)
	y2 := k.file(y, treeRoot, "y", 30, "y2", y0)
	z0 := k.file(z, treeRoot, "z0", 10, "z0")
	zm := k.move(z, treeRoot, "zm", 20, z0)
	// Two moves, then a move through a refused version, reach a put; a move
	// of another node's version waits.
	mc, mr, mo := nid("mc"), nid("mr"), nid("mo")
	mc2 := k.move(mc, treeRoot, "mc2", 30, k.move(mc, treeRoot, "mc1", 20, k.file(mc, treeRoot, "mc", 10, "mc")))
	k.refuse(vid("refused mr"), mr, k.file(mr, treeRoot, "mr", 10, "mr"))
	mr2 := k.move(mr, treeRoot, "mr2", 30, vid("refused mr"))
	mo1 := k.move(mo, treeRoot, "mo", 30, z0)

	// Discards decide which heads are kept.
	da, db, dd, de, di := nid("da"), nid("db"), nid("dd"), nid("de"), nid("di")
	da0 := k.file(da, treeRoot, "da", 10, "da0")
	da1 := k.file(da, treeRoot, "da", 20, "da1", da0)
	k.discard(da, 40, k.file(da, treeRoot, "da", 30, "da2", da0)) // applies: the later head goes
	k.discard(da, 41, make([]byte, 32))                           // all zero bytes: inert
	db0 := k.file(db, treeRoot, "db", 10, "db0")
	db1 := k.file(db, treeRoot, "db", 20, "db1", db0)
	db2 := k.file(db, treeRoot, "db", 30, "db2", db0)
	k.discard(db, 40, db1)
	k.discard(db, 41, db2) // every head: void, both stay
	de1 := k.file(de, treeRoot, "de", 10, "de1")
	de2 := k.file(de, treeRoot, "de", 20, "de2")
	k.discard(dd, 30, de2) // a discard of node dd, whose target is de's: inert
	di0 := k.file(di, treeRoot, "di", 10, "di0")
	di1 := k.file(di, treeRoot, "di", 20, "di1", di0)
	di2 := k.file(di, treeRoot, "di", 30, "di2", di0)
	k.discard(di, 40, di1)
	k.discard(di, 41, di2)
	di3 := k.file(di, treeRoot, "di", 50, "di3", di1, di2) // names every head: the void ends

	k.check("winner",
		nodeLine(fold, "live", "folder", fl, tpath("fold"), "-"),
		nodeLine(q, "live", "file", q2, tpath("q"), "-"),
		conflictLine(q, q1, "/", "-"),
		nodeLine(r, "live", "file", rWin, tpath("r"), "-"),
		conflictLine(r, rLose, "/", "-"),
		nodeLine(s, "live", "file", s3, tpath("s"), "-"),
		conflictLine(s, s4, "/", "-"),
		nodeLine(tn, "live", "folder", t2, tpath("t2"), "-"),
		nodeLine(u, "live", "folder", u2, tpath("u"), "-"),
		nodeLine(v, "live", "file", v2, tpath("v"), "-"),
		conflictLine(v, v1, "/", "-"),
		nodeLine(w, "live", "-", wm, tpath("wm"), "-"),
		conflictLine(w, w0, "/", "-"),
		nodeLine(x, "live", "file", xa, tpath("xa"), "-"),
		conflictLine(x, xm, "/", "-"),
		nodeLine(y, "live", "file", y2, tpath("y"), "-"),
		conflictLine(y, y1, tpath("fold"), "-"),
		nodeLine(z, "live", "file", zm, tpath("zm"), "-"),
		nodeLine(mc, "live", "file", mc2, tpath("mc2"), "-"),
		nodeLine(mr, "live", "file", mr2, tpath("mr2"), "-"),
		nodeLine(mo, "live", "-", mo1, tpath("mo"), "-"),
		nodeLine(da, "live", "file", da1, tpath("da"), "-"),
		nodeLine(db, "live", "file", db2, tpath("db"), "-"),
		conflictLine(db, db1, "/", "-"),
		nodeLine(de, "live", "file", de2, tpath("de"), "-"),
		conflictLine(de, de1, "/", "-"),
		nodeLine(di, "live", "file", di3, tpath("di"), "-"),
	)

	// A discard whose target is not present applies once it is.
	k2 := newTreeKit(t)
	dg := nid("dg")
	dg0 := k2.file(dg, treeRoot, "dg", 10, "dg0")
	dg1 := k2.file(dg, treeRoot, "dg", 20, "dg1", dg0)
	late := rec{0x01, []fld{{0x01, dg}, {0x02, treeRoot}, {0x03, []byte("dg")}, {0x04, []byte{1}}, {0x05, uvarint(3)},
		{0x06, wt(30)}, {0x07, []byte{0}}, {0x08, packed("dg2")}, {0x09, dg0}, {0x0a, wt(30)}}}
	k2.discard(dg, 40, late.version())
	k2.check("before the discard's target", nodeLine(dg, "live", "file", dg1, tpath("dg"), "-"))
	if got := k2.fileWith(dg, treeRoot, "dg", 30, 30, 0, packed("dg2"), 3, dg0); !bytes.Equal(got, late.version()) {
		t.Fatal("the late version was not built as the discard names it")
	}
	k2.check("with the discard's target", nodeLine(dg, "live", "file", dg1, tpath("dg"), "-"))
}

// TestTreeStates checks the states of nodes and the folders kept for their
// children: a node with a kept head is live, one whose heads are all
// deletes is deleted, and one with no version has no line; nor has one
// whose versions name each other in a loop, so that it has no head, and
// what it would hold waits on its id, as under a parent with no version. A
// deleted folder is kept when a walk up from a live node meets it, starting
// from its winner's parent or from a conflict head's, and going on through
// live and deleted folders; the walk stops at a file, so a deleted folder
// above it stays deleted, as does one no walk meets. A kept folder is
// placed from the latest version, other than a delete, that its delete
// heads' counted bases name, and waits on its own id when there is none.
// Orphan roots, under a parent with no version or one whose kind is not
// known, wait on that parent's id with everything under them, a conflict
// head included.
// Rules: F-206.
// Break it by: in tree_test.go, make walk return at the first deleted
// folder it keeps, instead of going on from its placement, so F2 is not
// kept and F1 has no folder to show in.
func TestTreeStates(t *testing.T) {
	k := newTreeKit(t)
	a := nid("a")
	a1 := k.file(a, treeRoot, "a", 10, "a1")
	b := nid("b")
	k.del(b, 20, k.file(b, treeRoot, "b", 10, "b1"))
	k.discard(nid("c"), 10, a1) // c has no version: no line

	// D, deleted, holds a live file.
	dn, cn := nid("D"), nid("c in D")
	k.del(dn, 20, k.folder(dn, treeRoot, "D", 10))
	c1 := k.file(cn, dn, "c", 30, "c1")
	// E, deleted, holds only a conflict head of g.
	en, g := nid("E"), nid("g")
	k.del(en, 20, k.folder(en, treeRoot, "E", 10))
	g0 := k.file(g, treeRoot, "g", 5, "g0")
	g1 := k.file(g, en, "g", 30, "g1", g0)
	g2 := k.file(g, treeRoot, "g", 40, "g2", g0)
	// F2 deleted, F1 deleted in it, G1 live in F1, h in G1.
	f2, f1, g1n, hn := nid("F2"), nid("F1"), nid("G1"), nid("h")
	k.del(f2, 11, k.folder(f2, treeRoot, "F2", 10))
	k.del(f1, 13, k.folder(f1, f2, "F1", 12))
	gf := k.folder(g1n, f1, "G1", 14)
	h1 := k.file(hn, g1n, "h", 15, "h1")
	// L deleted, K a deleted file in L, j under K: the walk stops at K.
	ln, kn, jn := nid("L"), nid("K"), nid("j")
	k.del(ln, 11, k.folder(ln, treeRoot, "L", 10))
	k.del(kn, 13, k.file(kn, ln, "K", 12, "k0"))
	j1 := k.file(jn, kn, "j", 14, "j1")
	// N deleted, met by no walk.
	nn := nid("N")
	k.del(nn, 11, k.folder(nn, treeRoot, "N", 10))
	// P renamed twice at once, each rename then deleted: placed from pb.
	pn, qn := nid("P"), nid("q")
	p0 := k.folder(pn, treeRoot, "p0", 10)
	k.del(pn, 40, k.move(pn, treeRoot, "pa", 20, p0))
	k.del(pn, 50, k.move(pn, treeRoot, "pb", 30, p0))
	q1 := k.file(qn, pn, "q", 60, "q1")
	// H's only head is a delete of a delete: nothing to place it from.
	hf, rn := nid("H"), nid("r")
	k.del(hf, 30, k.del(hf, 20, k.folder(hf, treeRoot, "H", 10)))
	r1 := k.file(rn, hf, "r", 40, "r1")
	// S under a parent with no version, t in S; v under U, whose content waits.
	sn, tn, un, vn, nobody := nid("S"), nid("t"), nid("U"), nid("v"), nid("nobody")
	s1 := k.folder(sn, nobody, "S", 10)
	t1 := k.file(tn, sn, "t", 20, "t1")
	u0 := k.move(un, treeRoot, "U", 10, vid("absent"))
	v1 := k.file(vn, un, "v", 20, "v1")
	// W's conflict head is under a parent with no version.
	wn, nobody2 := nid("W"), nid("nobody 2")
	w0 := k.file(wn, treeRoot, "w", 10, "w0")
	w1 := k.file(wn, nobody2, "w", 20, "w1", w0)
	w2 := k.file(wn, treeRoot, "w", 30, "w2", w0)
	// Y's two versions name each other, y1 through a refused version of Y
	// whose base is y2, so Y has no head; z is placed in Y.
	yn, zn := nid("Y"), nid("z")
	y1 := k.folder(yn, treeRoot, "Y", 10, vid("refused Y"))
	k.refuse(vid("refused Y"), yn, k.folder(yn, treeRoot, "Y", 20, y1))
	z1 := k.file(zn, yn, "z", 30, "z1")

	k.check("states",
		nodeLine(a, "live", "file", a1, tpath("a"), "-"),
		nodeLine(b, "deleted", "file", nil, "-", "-"),
		nodeLine(dn, "kept", "folder", nil, tpath("D"), "-"),
		nodeLine(cn, "live", "file", c1, tpath("D", "c"), "-"),
		nodeLine(en, "kept", "folder", nil, tpath("E"), "-"),
		nodeLine(g, "live", "file", g2, tpath("g"), "-"),
		conflictLine(g, g1, tpath("E"), "-"),
		nodeLine(f2, "kept", "folder", nil, tpath("F2"), "-"),
		nodeLine(f1, "kept", "folder", nil, tpath("F2", "F1"), "-"),
		nodeLine(g1n, "live", "folder", gf, tpath("F2", "F1", "G1"), "-"),
		nodeLine(hn, "live", "file", h1, tpath("F2", "F1", "G1", "h"), "-"),
		nodeLine(ln, "deleted", "folder", nil, "-", "-"),
		nodeLine(kn, "deleted", "file", nil, "-", "-"),
		nodeLine(jn, "live", "file", j1, tpath("Recovered", "j"), "-"),
		nodeLine(nn, "deleted", "folder", nil, "-", "-"),
		nodeLine(pn, "kept", "folder", nil, tpath("pb"), "-"),
		nodeLine(qn, "live", "file", q1, tpath("pb", "q"), "-"),
		nodeLine(hf, "kept", "folder", nil, "-", waitOn(hf)),
		nodeLine(rn, "live", "file", r1, "-", waitOn(hf)),
		nodeLine(sn, "live", "folder", s1, "-", waitOn(nobody)),
		nodeLine(tn, "live", "file", t1, "-", waitOn(nobody)),
		nodeLine(un, "live", "-", u0, tpath("U"), "-"),
		nodeLine(vn, "live", "file", v1, "-", waitOn(un)),
		nodeLine(wn, "live", "file", w2, tpath("w"), "-"),
		conflictLine(wn, w1, "-", waitOn(nobody2)),
		nodeLine(zn, "live", "file", z1, "-", waitOn(yn)),
	)
}

// TestTreeCycles checks that in each cycle of folders' parent edges, the
// edge given by the latest version is not used, and the folder it would
// place goes under Recovered with everything under it: two live folders;
// three written at one time, where the largest version id decides; two
// deleted folders kept for a child, whose walk ends where it began; and a
// conflict head inside such a cycle. The latest edge stays when it closes
// no cycle, and a folder that names itself goes under Recovered at once.
// Rules: F-208.
// Break it by: in tree_test.go, sort the folder edges latest first, so the
// earliest edge of each cycle is the one not used.
func TestTreeCycles(t *testing.T) {
	k := newTreeKit(t)
	an, bn, cn := nid("A"), nid("B"), nid("c")
	a1 := k.folder(an, bn, "A", 10)
	b1 := k.folder(bn, an, "B", 20)
	c1 := k.file(cn, an, "c", 30, "c1")

	xn, yn, zn := nid("X"), nid("Y"), nid("Z")
	x1 := k.folder(xn, yn, "X", 50)
	y1 := k.folder(yn, zn, "Y", 50)
	z1 := k.folder(zn, xn, "Z", 50)
	// The largest version id gives the edge not used; each folder of the
	// cycle is placed in the one its parent id names.
	type cyc struct {
		node, version []byte
		name          string
	}
	ring := []cyc{{xn, x1, "X"}, {yn, y1, "Y"}, {zn, z1, "Z"}} // each one's parent is the next
	cut := 0
	for i := range ring {
		if bytes.Compare(ring[i].version, ring[cut].version) > 0 {
			cut = i
		}
	}
	top := ring[cut]
	mid := ring[(cut+2)%3] // its parent is the cut folder
	low := ring[(cut+1)%3]

	sn := nid("S")
	s1 := k.folder(sn, sn, "S", 10)

	m1n, m2n, kn := nid("M1"), nid("M2"), nid("k")
	k.del(m1n, 15, k.folder(m1n, m2n, "M1", 10))
	k.del(m2n, 25, k.folder(m2n, m1n, "M2", 20))
	k1 := k.file(kn, m1n, "k", 30, "k1")

	p1n, p2n := nid("P1"), nid("P2")
	p1 := k.folder(p1n, treeRoot, "P1", 100)
	p2 := k.folder(p2n, p1n, "P2", 5)

	qn := nid("q")
	q0 := k.file(qn, treeRoot, "q", 1, "q0")
	qa := k.file(qn, an, "q", 40, "qa", q0)
	qb := k.file(qn, treeRoot, "q", 41, "qb", q0)

	k.check("cycles",
		nodeLine(bn, "live", "folder", b1, tpath("Recovered", "B"), "-"),
		nodeLine(an, "live", "folder", a1, tpath("Recovered", "B", "A"), "-"),
		nodeLine(cn, "live", "file", c1, tpath("Recovered", "B", "A", "c"), "-"),
		conflictLine(qn, qa, tpath("Recovered", "B", "A"), "-"),
		nodeLine(qn, "live", "file", qb, tpath("q"), "-"),
		nodeLine(top.node, "live", "folder", top.version, tpath("Recovered", top.name), "-"),
		nodeLine(mid.node, "live", "folder", mid.version, tpath("Recovered", top.name, mid.name), "-"),
		nodeLine(low.node, "live", "folder", low.version, tpath("Recovered", top.name, mid.name, low.name), "-"),
		nodeLine(sn, "live", "folder", s1, tpath("Recovered", "S"), "-"),
		nodeLine(m2n, "kept", "folder", nil, tpath("Recovered", "M2"), "-"),
		nodeLine(m1n, "kept", "folder", nil, tpath("Recovered", "M2", "M1"), "-"),
		nodeLine(kn, "live", "file", k1, tpath("Recovered", "M2", "M1", "k"), "-"),
		nodeLine(p1n, "live", "folder", p1, tpath("P1"), "-"),
		nodeLine(p2n, "live", "folder", p2, tpath("P1", "P2"), "-"),
	)
}

// TestTreeNames checks the names shown in a folder. Children whose stored
// names have equal collision keys form a group, ordered by placement-since
// and then node id: a version's placement-since is its written time, or
// the smallest of its counted bases' with the same parent id and name, so
// an edit keeps its node's place and a rename does not; a kept folder's is
// that of the version it is placed from. The first member keeps its name,
// and the others, in order of (placement-since, node id), take 8 hex
// characters of their node id before the extension, or at the end when the
// last "." is the first or last byte; 16 and then 32 when the name's key is
// one already shown, a kept name or one given before, and 32 even if that
// still collides. Names are used as stored, invalid UTF-8 included, and
// groups are formed in each folder on its own, Recovered included.
// Rules: F-209.
// Break it by: in tree_test.go, make since return a version's own written
// time always, so node d keeps "Plan.txt" and node c is the one named
// again.
func TestTreeNames(t *testing.T) {
	k := newTreeKit(t)
	id := func(s string) []byte { return hexID(t, s) }
	var want []string
	show := func(node, version []byte, names ...string) {
		want = append(want, nodeLine(node, "live", "file", version, tpath(names...), "-"))
	}
	showFolder := func(node, version []byte, names ...string) {
		want = append(want, nodeLine(node, "live", "folder", version, tpath(names...), "-"))
	}

	a, b := id("a0000000000000000000000000000001"), id("b0000000000000000000000000000002")
	show(a, k.file(a, treeRoot, "Readme.TXT", 10, "a"), "Readme.TXT")
	show(b, k.file(b, treeRoot, "README.txt", 20, "b"), "README (b0000000).txt")

	c, d := id("c0000000000000000000000000000003"), id("d0000000000000000000000000000004")
	c1 := k.file(c, treeRoot, "plan.txt", 5, "c1")
	show(c, k.file(c, treeRoot, "plan.txt", 50, "c2", c1), "plan.txt") // an edit keeps placement-since 5
	show(d, k.file(d, treeRoot, "Plan.txt", 30, "d"), "Plan (d0000000).txt")

	e, f := id("e0000000000000000000000000000005"), id("f0000000000000000000000000000006")
	e1 := k.file(e, treeRoot, "old", 1, "e")
	show(e, k.move(e, treeRoot, "notes", 60, e1), "notes (e0000000)") // a rename starts again at 60
	show(f, k.file(f, treeRoot, "NOTES", 40, "f"), "NOTES")

	g, h := id("10000000000000000000000000000007"), id("20000000000000000000000000000008")
	show(h, k.file(h, treeRoot, "SAME", 70, "h"), "SAME (20000000)") // equal placement-since: node id
	show(g, k.file(g, treeRoot, "same", 70, "g"), "same")

	for _, c := range []struct{ id1, id2, keeps, other, shown string }{
		{"30000000000000000000000000000009", "3100000000000000000000000000000a", ".BASHRC", ".bashrc", ".bashrc (31000000)"},
		{"3200000000000000000000000000000b", "3300000000000000000000000000000c", "FILE.", "file.", "file. (33000000)"},
		{"3400000000000000000000000000000d", "3500000000000000000000000000000e", "A.B.C", "a.b.c", "a.b (35000000).c"},
	} {
		n1, n2 := id(c.id1), id(c.id2)
		show(n1, k.file(n1, treeRoot, c.keeps, 1, c.keeps), c.keeps)
		show(n2, k.file(n2, treeRoot, c.other, 2, c.other), c.shown)
	}

	// A kept name takes p's 8-character name: p takes 16.
	o, p, q := id("3600000000000000000000000000000f"), id("11111111222222223333333344444444"), id("37000000000000000000000000000010")
	show(o, k.file(o, treeRoot, "k", 10, "o"), "k")
	show(p, k.file(p, treeRoot, "K", 20, "p"), "K (1111111122222222)")
	show(q, k.file(q, treeRoot, "k (11111111)", 1, "q"), "k (11111111)")
	// Kept names take s's 8- and 16-character names, and its 32-character
	// name stays though a kept name has its key too.
	r, s := id("38000000000000000000000000000011"), id("ffffffffeeeeeeeeddddddddcccccccc")
	show(r, k.file(r, treeRoot, "z", 10, "r"), "z")
	show(s, k.file(s, treeRoot, "Z", 20, "s"), "Z (ffffffffeeeeeeeeddddddddcccccccc)")
	for i, name := range []string{"z (ffffffff)", "Z (FFFFFFFFEEEEEEEE)", "z (ffffffffeeeeeeeeddddddddcccccccc)"} {
		n := id(fmt.Sprintf("39%030x", i))
		show(n, k.file(n, treeRoot, name, int64(1+i), name), name)
	}
	// A name given before takes y's 8-character name.
	w, x, y := id("3c000000000000000000000000000015"), id("77777777aaaaaaaaaaaaaaaaaaaaaaaa"), id("77777777bbbbbbbbbbbbbbbbbbbbbbbb")
	show(w, k.file(w, treeRoot, "dup", 1, "w"), "dup")
	show(x, k.file(x, treeRoot, "Dup", 2, "x"), "Dup (77777777)")
	show(y, k.file(y, treeRoot, "DUP", 3, "y"), "DUP (77777777bbbbbbbb)")
	// Names as stored: NFC and NFD forms collide, and keep their bytes;
	// stray bytes stay in place.
	z1, z2 := id("3d000000000000000000000000000016"), id("3e000000000000000000000000000017")
	show(z1, k.file(z1, treeRoot, "café", 1, "z1"), "café")
	show(z2, k.file(z2, treeRoot, "café", 2, "z2"), "café (3e000000)")
	for i, c := range []struct{ name, shown string }{
		{"a\xffb", "a\xffb"}, {"A\xffB", "A\xffB (40000000)"}, {"a\xfe", "a\xfe"}, {"a\xff", "a\xff"},
	} {
		n := id(fmt.Sprintf("%02x%030x", 0x3f+i, i))
		show(n, k.file(n, treeRoot, c.name, int64(1+i), c.name), c.shown)
	}
	// Each folder on its own: "x" in the root and "X" in F do not collide.
	fn, x1, x2, x3 := id("43000000000000000000000000000018"), id("44000000000000000000000000000019"), id("4500000000000000000000000000001a"), id("4600000000000000000000000000001b")
	showFolder(fn, k.folder(fn, treeRoot, "F", 1), "F")
	show(x1, k.file(x1, fn, "x", 1, "x1"), "F", "x")
	show(x2, k.file(x2, fn, "X", 2, "x2"), "F", "X (45000000)")
	show(x3, k.file(x3, treeRoot, "x", 3, "x3"), "x")
	// In Recovered: two files whose parent is a file.
	pf, y1, y2 := id("4700000000000000000000000000001c"), id("4800000000000000000000000000001d"), id("4900000000000000000000000000001e")
	show(pf, k.file(pf, treeRoot, "p0", 1, "pf"), "p0")
	show(y1, k.file(y1, pf, "y", 1, "y1"), "Recovered", "y")
	show(y2, k.file(y2, pf, "Y", 2, "y2"), "Recovered", "Y (49000000)")
	// A kept folder's placement-since is its placing version's, here an
	// edit of a version written at 3.
	kf, inner, live := id("4a00000000000000000000000000001f"), id("4b000000000000000000000000000020"), id("4c000000000000000000000000000021")
	k.del(kf, 90, k.folder(kf, treeRoot, "dir", 80, k.folder(kf, treeRoot, "dir", 3)))
	want = append(want, nodeLine(kf, "kept", "folder", nil, tpath("dir"), "-"))
	show(inner, k.file(inner, kf, "inner", 1, "inner"), "dir", "inner")
	showFolder(live, k.folder(live, treeRoot, "DIR", 50), "DIR (4c000000)")

	k.check("names", want...)
}

// TestTreeCopyJoinsNoGroup checks that a conflict head's copy joins no
// collision group, not even in the folder it shows in, since the name it
// shows under is the mirror's (finding rules/f209-draft6-clauses-untested).
// In folder F, node x's "a.txt", written at 10, keeps its name beside node
// y's conflict copy stored as "A.TXT" and written at 5, earlier, whose
// winner is in the root; and the copy's line names F.
// Rules: F-205, F-209.
// Break it by: in tree_test.go, let nameAll put a conflict copy in its
// folder's groups (drop its case it.conflict), so x's name takes a
// suffix.
func TestTreeCopyJoinsNoGroup(t *testing.T) {
	k := newTreeKit(t)
	f, x, y := nid("copy f"), nid("copy x"), nid("copy y")
	fp := k.folder(f, treeRoot, "F", 1)
	xp := k.file(x, f, "a.txt", 10, "x")
	y0 := k.file(y, treeRoot, "y.txt", 1, "y0")
	y1 := k.file(y, f, "A.TXT", 5, "y1", y0)
	y2 := k.file(y, treeRoot, "y.txt", 20, "y2", y0)
	k.check("a copy beside a node of its name",
		nodeLine(f, "live", "folder", fp, tpath("F"), "-"),
		nodeLine(x, "live", "file", xp, tpath("F", "a.txt"), "-"),
		nodeLine(y, "live", "file", y2, tpath("y.txt"), "-"),
		conflictLine(y, y1, tpath("F"), "-"),
	)
}

// TestTreeLoopPlacementSince checks the placement-since of a loop: two or
// more versions each of which reaches every other through counted bases
// with their parent id and stored name share one, the smallest that such
// a base of theirs outside the loop has, or, with none, the smallest
// written time among them, whichever of them is looked at first. Only
// version ids that are not the hashes of the records' bytes can make a
// loop (F-129), so the loops' records here have such ids. Node n's b
// (written 10) and c (20) name each other, and its head v (30) names b, so
// n keeps "f.txt" beside node m's "F.TXT", written at 15. Node p's a1 (5)
// and a2 (7) name each other, a1 also names a0 (50), and its head top (60)
// names a1, so node q's "G.TXT", written at 40, keeps its name. Each of
// eight labellings of the loops' versions, which order their ids, in each
// of two orders of the records, gives this listing (finding
// rules/f209-psince-loop-decoder-overflow).
// Rules: F-209.
// Break it by: in tree_test.go, make loopOf return v alone, so that since
// comes back to a version whose placement-since it is finding, and
// mergeTree refuses the records.
func TestTreeLoopPlacementSince(t *testing.T) {
	n, m, p, q := nid("loop n"), nid("loop m"), nid("loop p"), nid("loop q")
	v, top, a0 := vid("loop v"), vid("loop top"), vid("loop a0")
	for i := range 8 {
		for _, reversed := range []bool{false, true} {
			k := newTreeKit(t)
			b, c := vid(fmt.Sprint("loop b", i)), vid(fmt.Sprint("loop c", i))
			a1, a2 := vid(fmt.Sprint("loop a1 ", i)), vid(fmt.Sprint("loop a2 ", i))
			k.fileAs(b, n, treeRoot, "f.txt", 10, "b", c)
			k.fileAs(c, n, treeRoot, "f.txt", 20, "c", b)
			k.fileAs(v, n, treeRoot, "f.txt", 30, "v", b)
			w := k.file(m, treeRoot, "F.TXT", 15, "w")
			k.fileAs(a0, p, treeRoot, "g.txt", 50, "a0")
			k.fileAs(a1, p, treeRoot, "g.txt", 5, "a1", a0, a2)
			k.fileAs(a2, p, treeRoot, "g.txt", 7, "a2", a1)
			k.fileAs(top, p, treeRoot, "g.txt", 60, "top", a1)
			g := k.file(q, treeRoot, "G.TXT", 40, "g")
			if reversed {
				slices.Reverse(k.recs)
			}
			suffixed := func(node []byte, stem, ext string) string {
				return stem + " (" + hex.EncodeToString(node)[:8] + ")" + ext
			}
			k.check(fmt.Sprintf("labelling %d, reversed %v", i, reversed),
				nodeLine(n, "live", "file", v, tpath("f.txt"), "-"),
				nodeLine(m, "live", "file", w, tpath(suffixed(m, "F", ".TXT")), "-"),
				nodeLine(p, "live", "file", top, tpath(suffixed(p, "g", ".txt")), "-"),
				nodeLine(q, "live", "file", g, tpath("G.TXT"), "-"),
			)
		}
	}
}

// TestTreeRecovered checks Recovered: a folder in the root with no node
// id, so no line, holding what its rules send it, derived on every merge,
// so a late parent or a move that ends a cycle brings a node home; and its
// name, chosen after the root's other children's, which keep theirs:
// "Recovered", then "Recovered (CloudCrypt)", "Recovered (CloudCrypt 2)",
// "Recovered (CloudCrypt 3)", the first whose collision key is that of no
// name shown in the root.
// Rules: F-210.
// Break it by: in tree_test.go, number the names after "Recovered
// (CloudCrypt)" from 1, so the third name tried is "Recovered (CloudCrypt
// 1)".
func TestTreeRecovered(t *testing.T) {
	sent := func(k *treeKit) []string {
		self, child, file := nid("self"), nid("child"), nid("a file")
		return []string{
			nodeLine(self, "live", "folder", k.folder(self, self, "self", 10), "", ""),
			nodeLine(file, "live", "file", k.file(file, treeRoot, "f", 10, "f"), tpath("f"), "-"),
			nodeLine(child, "live", "file", k.file(child, file, "child", 20, "c"), "", ""),
		}
	}
	for _, c := range []struct {
		root []string // the names of the root's other children
		name string   // Recovered's name
	}{
		{nil, "Recovered"},
		{[]string{"RECOVERED"}, "Recovered (CloudCrypt)"},
		{[]string{"recovered", "Recovered (cloudcrypt)"}, "Recovered (CloudCrypt 2)"},
		{[]string{"Recovered", "RECOVERED (CLOUDCRYPT)", "recovered (cloudcrypt 2)"}, "Recovered (CloudCrypt 3)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newTreeKit(t)
			lines := sent(k)
			lines[0] = strings.Replace(lines[0], "  ", " "+tpath(c.name, "self")+" -", 1)
			lines[2] = strings.Replace(lines[2], "  ", " "+tpath(c.name, "child")+" -", 1)
			for i, name := range c.root {
				n := nid(fmt.Sprintf("root child %d", i))
				lines = append(lines, nodeLine(n, "live", "folder", k.folder(n, treeRoot, name, int64(i)), tpath(name), "-"))
			}
			k.check("Recovered", lines...)
		})
	}

	t.Run("a late parent", func(t *testing.T) {
		k := newTreeKit(t)
		pn, cn := nid("parent"), nid("child")
		c1 := k.file(cn, pn, "c", 20, "c1")
		k.check("before the parent", nodeLine(cn, "live", "file", c1, "-", waitOn(pn)))
		p1 := k.folder(pn, treeRoot, "p", 10)
		k.check("with the parent", nodeLine(pn, "live", "folder", p1, tpath("p"), "-"), nodeLine(cn, "live", "file", c1, tpath("p", "c"), "-"))
	})

	t.Run("a move that ends a cycle", func(t *testing.T) {
		k := newTreeKit(t)
		an, bn := nid("A"), nid("B")
		a1 := k.folder(an, bn, "A", 10)
		b1 := k.folder(bn, an, "B", 20)
		k.check("in a cycle",
			nodeLine(bn, "live", "folder", b1, tpath("Recovered", "B"), "-"),
			nodeLine(an, "live", "folder", a1, tpath("Recovered", "B", "A"), "-"))
		b2 := k.move(bn, treeRoot, "B", 30, b1)
		k.check("moved home",
			nodeLine(bn, "live", "folder", b2, tpath("B"), "-"),
			nodeLine(an, "live", "folder", a1, tpath("B", "A"), "-"))
	})
}

// TestTreeRelease checks the release set as F-207 says since its amendment
// of 2026-12-12 (finding rules/rules/f207-root-identity-unstated): an
// orphan root is named by its node id and the parent id that holds it
// back, or, for a folder kept for its children with no version to place it
// from, by its own id; the placements of a node that one parent id holds
// back are one root; and a pair in the release set places its root under
// Recovered, with everything under it, where F-209 names it among
// Recovered's children. Folder A waits under X with the file in it, and
// (A, X) shows both. File b's winner waits under Y and its conflict head
// under Z: (b, Z) shows the copy in Recovered while the winner waits, (b,
// Y) too shows the winner, and (b, Y) alone sends the copy back to wait.
// File c's winner and conflict head both wait under W, one root, which (c,
// W) shows whole. Folder K, deleted and kept for its child with no version
// to place it from, waits on its own id; (K, K) shows it under its id in
// 32 lower-case hex characters, whose placement-since is 0, so it keeps
// that name beside node e, released too, stored under the same id in
// upper case and written at 1, which takes a suffix. A pair that names no
// orphan root, (d, X) for a node d in the root, changes nothing.
// F-207 waits in ci/rules-later.txt for the engine's orphan clock, so this
// cites the rules of the names, Recovered and the listing it checks.
// Rules: F-209, F-210, F-211.
// Break it by: in tree_test.go, make place release an orphan root when the
// release set names any root of its node, so that (b, Z) shows b's winner
// too.
func TestTreeRelease(t *testing.T) {
	k := newTreeKit(t)
	X, Y, Z, W, X2 := nid("X"), nid("Y"), nid("Z"), nid("W"), nid("X2")
	an, in := nid("A"), nid("in")
	a1 := k.folder(an, X, "A", 10)
	in1 := k.file(in, an, "in", 20, "in1")
	b := nid("b")
	b0 := k.file(b, treeRoot, "b", 1, "b0")
	b1 := k.file(b, Z, "b", 20, "b1", b0)
	b2 := k.file(b, Y, "b", 30, "b2", b0)
	c := nid("c")
	c0 := k.file(c, treeRoot, "c", 1, "c0")
	c1 := k.file(c, W, "c", 20, "c1", c0)
	c2 := k.file(c, W, "c", 30, "c2", c0)
	kn, kc := nid("K"), nid("kc")
	k.del(kn, 30, k.del(kn, 20, k.folder(kn, treeRoot, "K", 10)))
	kc1 := k.file(kc, kn, "kc", 40, "kc1")
	kHex := hex.EncodeToString(kn)
	e := nid("e")
	e1 := k.file(e, X2, strings.ToUpper(kHex), 1, "e1")
	d := nid("d")
	d1 := k.file(d, treeRoot, "d", 1, "d1")

	waits := []string{
		nodeLine(an, "live", "folder", a1, "-", waitOn(X)),
		nodeLine(in, "live", "file", in1, "-", waitOn(X)),
		nodeLine(b, "live", "file", b2, "-", waitOn(Y)),
		conflictLine(b, b1, "-", waitOn(Z)),
		nodeLine(c, "live", "file", c2, "-", waitOn(W)),
		conflictLine(c, c1, "-", waitOn(W)),
		nodeLine(kn, "kept", "folder", nil, "-", waitOn(kn)),
		nodeLine(kc, "live", "file", kc1, "-", waitOn(kn)),
		nodeLine(e, "live", "file", e1, "-", waitOn(X2)),
		nodeLine(d, "live", "file", d1, tpath("d"), "-"),
	}
	k.check("none released", waits...)

	k.releaseRoot(d, X)
	k.check("a pair that names no orphan root", waits...)

	for _, r := range [][2][]byte{{an, X}, {b, Z}, {c, W}, {kn, kn}, {e, X2}} {
		k.releaseRoot(r[0], r[1])
	}
	shown := []string{
		nodeLine(an, "live", "folder", a1, tpath("Recovered", "A"), "-"),
		nodeLine(in, "live", "file", in1, tpath("Recovered", "A", "in"), "-"),
		nodeLine(c, "live", "file", c2, tpath("Recovered", "c"), "-"),
		conflictLine(c, c1, tpath("Recovered"), "-"),
		nodeLine(kn, "kept", "folder", nil, tpath("Recovered", kHex), "-"),
		nodeLine(kc, "live", "file", kc1, tpath("Recovered", kHex, "kc"), "-"),
		nodeLine(e, "live", "file", e1, tpath("Recovered", strings.ToUpper(kHex)+" ("+hex.EncodeToString(e)[:8]+")"), "-"),
		nodeLine(d, "live", "file", d1, tpath("d"), "-"),
	}
	k.check("the copy's root released, not the winner's", append(slices.Clone(shown),
		nodeLine(b, "live", "file", b2, "-", waitOn(Y)),
		conflictLine(b, b1, tpath("Recovered"), "-"))...)

	k.releaseRoot(b, Y)
	k.check("both of b's roots released", append(slices.Clone(shown),
		nodeLine(b, "live", "file", b2, tpath("Recovered", "b"), "-"),
		conflictLine(b, b1, tpath("Recovered"), "-"))...)

	delete(k.release, orphanRoot{string(b), string(Z)})
	k.check("the winner's root alone", append(slices.Clone(shown),
		nodeLine(b, "live", "file", b2, tpath("Recovered", "b"), "-"),
		conflictLine(b, b1, "-", waitOn(Z)))...)
}
