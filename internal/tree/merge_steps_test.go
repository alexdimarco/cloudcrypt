// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The tests of M2 design 3.3 steps 1 to 6 on small hand-built record sets,
// each built fresh by the Builder. A test cites a rule only when it checks
// all of it; the tests of F-200, F-202 and F-203 check their merge and
// leave out the records `doctor` lists, which is not the tree's work.

// TestMergeDuplicates checks that one record held by two segments, as a
// commit sealed again after a name already taken leaves it (M2 design
// 4.9), is one version, whatever order and however often the copies
// arrive: one head, ended by one base, whose Home, with its device label
// and time, is the holding segment with the smallest object id.
// Scenario: SC-09 (partial).
// Rules: F-199.
// Break it by: in deriveNode's step 1, key records by segment and record
// index instead of by version id.
func TestMergeDuplicates(t *testing.T) {
	a, c := nid(1), nid(3)
	p := edit("p", a, 10)
	r := edit("r", c, 10)
	entries := []Entry{
		in(p, 2, 3), in(p, 1, 7), in(p, 2, 3),
		in(edit("q", a, 20, "p"), 2, 4),
		in(r, 3, 0), in(r, 2, 9),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "q:winner")
		wantHeads(t, s, c, "r:winner")
		present(t, s, a, "p", true)
		if v := version(t, s, a, "p"); v.Home != home(1, 7) {
			t.Errorf("Home of p: got %+v, want segment 1's copy %+v", v.Home, home(1, 7))
		}
		if v := version(t, s, c, "r"); v.Home != home(2, 9) {
			t.Errorf("Home of r: got %+v, want segment 2's copy %+v", v.Home, home(2, 9))
		}
		if got := labels(version(t, s, a, "q").Bases); got != "p" {
			t.Errorf("counted bases of q: got %q, want %q", got, "p")
		}
	})
}

// TestMergeVersionKinds checks which records are versions: a put of a file
// or a folder, a move and a delete are, a move whose chain reaches a
// delete is not (F-202), and a discard is not; a raise-min-writer only
// raises MaxRaiseLevel, and a record of another kind is ignored, making no
// node and changing none.
// Rules: F-199.
// Break it by: in deriveNode, make every record of a node a version,
// discards and moves onto a delete included.
func TestMergeVersionKinds(t *testing.T) {
	a, b, f, x := nid(1), nid(2), nid(6), nid(9)
	raise := func(level uint16, seg byte) Entry {
		return Entry{Version: vid("raise" + string(rune('0'+level))), Kind: format.KindRaiseMinWriter, Level: level, Home: home(seg, 0)}
	}
	other := Entry{Version: vid("checkpoint"), Kind: format.RecordKind(0x07), Node: x, Home: home(1, 9)}
	otherOnA := Entry{Version: vid("checkpoint on a"), Kind: format.RecordKind(0x07), Node: a, Home: home(1, 8)}
	entries := []Entry{
		edit("p", a, 10), move("m", a, root, "g.txt", 20, "p"), del("d", a, 30, "m"),
		edit("p2", a, 40, "d"), discard("x", a, 50, "p2"),
		folderPut("fp", f, root, "dir", 10),
		edit("bp", b, 10), del("bd", b, 20, "bp"), move("bm", b, root, "h.txt", 30, "bd"),
		raise(2, 1), raise(3, 2), raise(1, 2), other, otherOnA,
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		for _, v := range []string{"p", "m", "d", "p2"} {
			present(t, s, a, v, true)
		}
		present(t, s, f, "fp", true)
		present(t, s, a, "x", false)
		present(t, s, b, "bm", false)
		present(t, s, a, "checkpoint on a", false)
		present(t, s, x, "checkpoint", false)
		wantHeads(t, s, a, "p2:winner")
		wantHeads(t, s, b, "bd:delete")
		wantHeads(t, s, f, "fp:winner")
		if _, ok := s.Node(x); ok {
			t.Error("a record of an unknown kind made a node")
		}
		if got := s.MaxRaiseLevel(); got != 3 {
			t.Errorf("MaxRaiseLevel: got %d, want 3", got)
		}
		if _, ok, _ := s.Version(a, vid("x")); ok {
			t.Error("Version answers for a discard")
		}
	})
}

// TestMergeCountedBases checks step 2 as amended by layout condition LR-6:
// a base counts only when it names a version of its own node; an id no
// version has stays pending and counts once a version of the node with
// that id is present; another node's version never counts and stays a
// head of its own node (condition LR-11); and a base that names a refused
// version of its own node that is not present is replaced by that
// version's bases, through a chain, with a loop ended, while one that is
// present, or that is another node's, is not replaced; and a version is
// never its own counted base, even when its base is a refused version
// whose own base names it (F-200 as amended on 2026-12-10). It leaves out
// F-200's doctor clause.
// Break it by: in smallTables.refusedOf, return every refused version,
// whatever its node, so another node's refused version replaces a base.
func TestMergeCountedBases(t *testing.T) {
	a, b, c, d, e, g, h, i, j := nid(1), nid(2), nid(3), nid(4), nid(5), nid(7), nid(8), nid(10), nid(11)
	k := nid(12)
	refused := map[format.VersionID]Refused{
		vid("r1"): {Node: e, Base: vids("r2")},
		vid("r2"): {Node: e, Base: vids("e2")},
		vid("r3"): {Node: e, Base: vids("r4")},
		vid("r4"): {Node: e, Base: vids("r3")},
		vid("g1"): {Node: g, Base: vids("g0")},
		vid("r5"): {Node: h, Base: baseIDs("h1", "h2")},
		vid("x"):  {Node: nid(99), Base: vids("i1")},
		vid("y"):  {Node: j, Base: vids("j1")},
		vid("r6"): {Node: k, Base: vids("k2")},
	}
	entries := []Entry{
		edit("a1", a, 10), edit("a2", a, 20, "a1"),
		edit("b2", b, 20, "b1"),
		edit("c1", c, 10), edit("d1", d, 20, "c1"),
		edit("e1", e, 10), edit("e2", e, 20, "e1"), edit("e3", e, 30, "r1"), edit("e4", e, 40, "r3"),
		edit("g0", g, 5), edit("g1", g, 10), edit("g2", g, 30, "g1"),
		edit("h1", h, 10), edit("h2", h, 20), edit("h3", h, 30, "r5"),
		edit("i1", i, 10), edit("i2", i, 20, "x"),
		edit("j1", j, 10), edit("j2", j, 20, "y"),
		edit("k1", k, 10), edit("k2", k, 20, "r6"),
	}
	bases := func(t *testing.T, s *Snapshot, n [16]byte, v, want string) {
		t.Helper()
		if got := labels(version(t, s, n, v).Bases); got != want {
			t.Errorf("counted bases of %s: got %q, want %q", v, got, want)
		}
	}
	buildEach(t, refused, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "a2:winner")
		bases(t, s, a, "a2", "a1")
		wantHeads(t, s, b, "b2:winner")
		bases(t, s, b, "b2", "")
		wantHeads(t, s, c, "c1:winner")
		wantHeads(t, s, d, "d1:winner")
		bases(t, s, d, "d1", "")
		wantHeads(t, s, e, "e3:conflict e4:winner")
		bases(t, s, e, "e3", "e2")
		bases(t, s, e, "e4", "")
		wantHeads(t, s, g, "g0:conflict g2:winner")
		bases(t, s, g, "g2", "g1")
		wantHeads(t, s, h, "h3:winner")
		bases(t, s, h, "h3", "h1 h2")
		wantHeads(t, s, i, "i1:conflict i2:winner")
		bases(t, s, i, "i2", "")
		wantHeads(t, s, j, "j2:winner")
		bases(t, s, j, "j2", "j1")
		wantHeads(t, s, k, "k1:conflict k2:winner")
		bases(t, s, k, "k2", "")
	})
	// The pending name b1 counts once a version of b with that id is
	// present.
	s := build(t, refused, append(slices.Clone(entries), edit("b1", b, 10))...)
	wantHeads(t, s, b, "b2:winner")
	bases(t, s, b, "b2", "b1")
	present(t, s, b, "b1", true)
}

// TestMergeHeads checks step 4: the heads of a node are its versions that
// no counted base of another of its versions names; a delete head is a
// head, never shown, so a node whose heads are all deletes is deleted and
// a delete beside a live head leaves only the live head shown.
// Rules: F-201.
// Break it by: in deriveNode's step 4, leave delete heads out of a node's
// heads.
func TestMergeHeads(t *testing.T) {
	a, b, c, d, e, f, g := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6), nid(7)
	entries := []Entry{
		edit("p1", a, 10), edit("p2", a, 20, "p1"), edit("p3", a, 30, "p2"),
		edit("b0", b, 5), edit("b1", b, 20, "b0"), edit("b2", b, 30, "b0"),
		edit("c0", c, 5), del("cd", c, 10, "c0"),
		edit("d0", d, 5), del("dd", d, 10, "d0"), edit("de", d, 20, "d0"),
		edit("e0", e, 5), del("ed", e, 10, "e0"), edit("e2", e, 20, "ed"),
		edit("f1", f, 10), edit("f2", f, 20), edit("f3", f, 30, "f1", "f2"),
		edit("g0", g, 5), del("gd1", g, 10, "g0"), del("gd2", g, 20, "g0"),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "p3:winner")
		wantHeads(t, s, b, "b1:conflict b2:winner")
		wantHeads(t, s, c, "cd:delete")
		wantHeads(t, s, d, "dd:delete de:winner")
		wantHeads(t, s, e, "e2:winner")
		wantHeads(t, s, f, "f3:winner")
		wantHeads(t, s, g, "gd1:delete gd2:delete")
		for _, n := range []format.NodeID{c, g} {
			if v := node(t, s, n); v.State != StateDeleted || len(v.Winner.Members) != 0 || v.Kind != format.NodeFile {
				t.Errorf("node %x: state %d, winner %v, kind %d; want deleted, no winner, a file", n[:2], v.State, v.Winner.Members, v.Kind)
			}
		}
		if v := node(t, s, d); v.State != StateLive || labels(v.Winner.Members) != "de" || len(v.Conflicts) != 0 {
			t.Errorf("node d: state %d, winner %q, %d conflicts; want live, de alone shown", v.State, labels(v.Winner.Members), len(v.Conflicts))
		}
	})
}

// TestLoserStaysHeadAfterWinnerEdit checks that a version naming only the
// winner of a conflict ends the winner alone: the losing head stays a head
// and stays a conflict until a version names it too.
// Scenario: SC-46.
// Rules: F-201.
// Break it by: in deriveNode's step 4, let a version that names one head
// of its node end every other head too.
func TestLoserStaysHeadAfterWinnerEdit(t *testing.T) {
	a := nid(1)
	entries := []Entry{
		edit("p0", a, 5), edit("p1", a, 10, "p0"), edit("p2", a, 20, "p0"), edit("p3", a, 30, "p2"),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "p1:conflict p3:winner")
	})
}

// TestMergeMoves checks step 3 as decision L-4 amends it: a move takes its
// node kind, size, modified time, executable bit and chunk list from the
// put its chain reaches through moves, and that put's Home is its content
// home; a chain that reaches a delete, directly, through moves, or through
// a delete that arrives after the move (condition LR-7), makes the move no
// version; a chain that reaches an absent id, or no id (its base a refused
// version of its node that names none: a move names one base, F-172's
// table), makes a version whose content waits; and a refused base of the
// move's own node gives the content of the latest present version it
// resolves to, while another node's refused version is not replaced, so
// the content waits. It leaves out F-202's doctor clause.
// Break it by: in deriveNode's step 3, make a move whose chain reaches a
// delete a version whose content waits.
func TestMergeMoves(t *testing.T) {
	a, b, c, d, e, f, g, h := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6), nid(7), nid(8)
	x := content{size: 7, exec: true, chunks: []format.ChunkRef{
		{Location: format.InPack, ChunkID: cid("x1"), Object: sid(40), Offset: 42, SealedLen: 3 + sealOverhead, PlainLen: 3},
		{Location: format.InlineHere, ChunkID: cid("x2"), PlainLen: 4},
	}}
	p := filePut("p", a, root, "a.txt", 10, x)
	p.Modified = 123
	refused := map[format.VersionID]Refused{
		vid("r"):  {Node: g, Base: baseIDs("g1", "g2")},
		vid("rx"): {Node: nid(99), Base: vids("hp")},
		vid("fr"): {Node: f},
	}
	entries := []Entry{
		in(p, 5, 2), in(move("m1", a, nid(50), "n1", 20, "p"), 6, 0), in(move("m2", a, root, "n2", 30, "m1"), 7, 1),
		edit("bp", b, 10), del("bd", b, 20, "bp"), move("bm", b, root, "b", 30, "bd"),
		edit("cp", c, 10), del("cd", c, 20, "cp"), move("cm1", c, root, "c", 30, "cd"), move("cm2", c, root, "c", 40, "cm1"),
		edit("dp", d, 1), move("dm", d, root, "d", 5, "dd"), del("dd", d, 3, "dp"),
		edit("ep", e, 10), move("em", e, root, "e", 20, "absent"),
		move("fm", f, root, "f", 10, "fr"),
		edit("g1", g, 10), edit("g2", g, 20), move("gm", g, root, "g", 30, "r"),
		edit("hp", h, 10), move("hm", h, root, "h", 20, "rx"),
	}
	buildEach(t, refused, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "m2:winner")
		m2 := version(t, s, a, "m2")
		if m2.Kind != format.KindMove || m2.NodeKind != format.NodeFile || m2.Size != 7 || !m2.Executable ||
			m2.Modified != 123 || !slices.Equal(m2.Chunks, x.chunks) || m2.ContentWaiting {
			t.Errorf("m2's content: %+v; want p's", m2)
		}
		if m2.ContentHome != home(5, 2) || m2.Home != home(7, 1) || m2.Parent != root || m2.Name != "n2" {
			t.Errorf("m2: content home %+v, home %+v, placement %x %q; want p's home, its own, root, n2", m2.ContentHome, m2.Home, m2.Parent[:2], m2.Name)
		}
		if m1 := version(t, s, a, "m1"); m1.Size != 7 || m1.ContentHome != home(5, 2) || m1.Parent != nid(50) {
			t.Errorf("m1: %+v; want p's content in folder 50", m1)
		}
		heads, _ := s.Heads(a)
		if len(heads) != 1 || heads[0].ContentHome != home(5, 2) || !slices.Equal(heads[0].Chunks, x.chunks) || heads[0].Size != 7 {
			t.Errorf("the head of a: %+v; want m2 with p's content", heads)
		}
		present(t, s, b, "bm", false)
		wantHeads(t, s, b, "bd:delete")
		present(t, s, c, "cm1", false)
		present(t, s, c, "cm2", false)
		wantHeads(t, s, c, "cd:delete")
		present(t, s, d, "dm", false)
		wantHeads(t, s, d, "dd:delete")
		if v := node(t, s, d); v.State != StateDeleted {
			t.Errorf("node d: state %d, want deleted", v.State)
		}
		wantHeads(t, s, e, "em:winner ep:conflict")
		if em := version(t, s, e, "em"); !em.ContentWaiting || em.NodeKind != 0 || em.Chunks != nil {
			t.Errorf("em: %+v; want its content waiting", em)
		}
		if v := node(t, s, e); !v.ContentWaiting || v.Kind != 0 {
			t.Errorf("node e: content waiting %v, kind %d; want waiting, kind not known", v.ContentWaiting, v.Kind)
		}
		wantHeads(t, s, f, "fm:winner")
		if fm := version(t, s, f, "fm"); !fm.ContentWaiting {
			t.Errorf("fm, a move whose chain reaches no id: %+v; want its content waiting", fm)
		}
		wantHeads(t, s, g, "gm:winner")
		if gm := version(t, s, g, "gm"); gm.ContentWaiting || gm.Chunks[0].ChunkID != cid("content g2") {
			t.Errorf("gm: %+v; want g2's content, the latest its refused base resolves to", gm)
		}
		wantHeads(t, s, h, "hm:winner hp:conflict")
		if hm := version(t, s, h, "hm"); !hm.ContentWaiting {
			t.Errorf("hm: %+v; want its content waiting, since rx is another node's", hm)
		}
	})
}

// TestMergeMoveBaseOtherNode checks decision L-4: a move whose base is a
// version of another node is a version of its own node whose content
// waits, ends no head of its own node, and leaves the other node's version
// a head of that node.
// Break it by: in deriveNode's step 3, make a move whose chain reaches an
// id that is not a version of its node no version, as draft 5 of F-202
// said.
func TestMergeMoveBaseOtherNode(t *testing.T) {
	a, b := nid(1), nid(2)
	entries := []Entry{edit("a1", a, 10), edit("b1", b, 5), move("am", a, root, "moved", 20, "b1")}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		present(t, s, a, "am", true)
		wantHeads(t, s, a, "a1:conflict am:winner")
		wantHeads(t, s, b, "b1:winner")
		if am := version(t, s, a, "am"); !am.ContentWaiting || len(am.Bases) != 0 {
			t.Errorf("am: %+v; want its content waiting and no counted base", am)
		}
		if v := node(t, s, a); !v.ContentWaiting {
			t.Error("node a: want its content waiting, as its winner's")
		}
	})
}

// digestOf returns the head-set digest of heads, each with its discard
// byte, as M2 design 3.4 defines it.
func digestOf(heads map[string]bool) [32]byte {
	ids := make([]format.VersionID, 0, len(heads))
	byID := make(map[format.VersionID]bool)
	for l, disc := range heads {
		ids = append(ids, vid(l))
		byID[vid(l)] = disc
	}
	slices.SortFunc(ids, func(x, y format.VersionID) int { return slices.Compare(x[:], y[:]) })
	h := sha256.New()
	for _, id := range ids {
		h.Write(id[:])
		if byID[id] {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	}
	return [32]byte(h.Sum(nil))
}

// TestMergeDiscards checks step 5: a discard applies to a present version
// of its node that is not a delete, also when it arrives before it; one
// whose target is a delete, another node's version (condition LR-11) or
// all zero bytes changes nothing; the kept heads are the heads that are
// not deletes less the applied discards' targets, unless those include
// every such head, when the node's discards are void and every head is
// kept, a delete head beside them included; a discard ends no head, so a
// version naming only the winner leaves a discarded head a head, while one
// that also names it, as F-230 writes (condition M2R-22), ends it, and a
// later void brings back only the heads discarded since. It leaves out
// F-203's doctor clause.
// Break it by: in deriveNode's step 5, apply the discards even when they
// would leave no kept head (drop the void rule).
func TestMergeDiscards(t *testing.T) {
	ns := func(b byte) format.NodeID { return nid(b) }
	a, b, c, d, e, f, g, h, i, k, m := ns(1), ns(2), ns(3), ns(4), ns(5), ns(6), ns(7), ns(8), ns(9), ns(11), ns(13)
	pair := func(n format.NodeID, p string) []Entry {
		return []Entry{edit(p+"0", n, 5), edit(p+"1", n, 10, p+"0"), edit(p+"2", n, 20, p+"0")}
	}
	var entries []Entry
	for _, nd := range []struct {
		n format.NodeID
		p string
	}{{a, "a"}, {b, "b"}, {c, "c"}, {e, "e"}, {f, "f"}, {g, "g"}, {h, "h"}, {i, "i"}, {k, "k"}} {
		entries = append(entries, pair(nd.n, nd.p)...)
	}
	zero := discard("fz", f, 30, "f1")
	zero.Target = format.VersionID{}
	entries = append(entries,
		discard("da", a, 30, "a1"),
		discard("db", b, 30, "absent"),
		edit("c3", c, 15, "c0"), discard("dc", c, 30, "c3"),
		edit("d0", d, 5), del("dd", d, 10, "d0"), edit("de", d, 20, "d0"), discard("dx", d, 30, "dd"),
		discard("de2", e, 30, "a2"),
		zero,
		discard("dg1", g, 30, "g1"), discard("dg2", g, 31, "g2"),
		discard("dh", h, 30, "h1"), edit("h3", h, 40, "h2"),
		discard("di", i, 30, "i1"), edit("i3", i, 40, "i1", "i2"),
		edit("i4", i, 50, "i3"), edit("i5", i, 60, "i3"), discard("di4", i, 70, "i4"), discard("di5", i, 71, "i5"),
		discard("dk", k, 30, "k0"),
		edit("m0", m, 5), del("md", m, 10, "m0"), edit("m1", m, 20, "m0"), discard("dm", m, 30, "m1"),
	)
	// The discards arrive before their targets in the reversed orders of
	// buildEach.
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "a1:discarded a2:winner")
		if v := node(t, s, a); len(v.Conflicts) != 0 || v.DiscardsVoid {
			t.Errorf("node a: %d conflicts, void %v; want none, not void", len(v.Conflicts), v.DiscardsVoid)
		}
		wantHeads(t, s, b, "b1:conflict b2:winner")
		wantHeads(t, s, c, "c1:conflict c2:winner c3:discarded")
		wantHeads(t, s, d, "dd:delete de:winner")
		wantHeads(t, s, e, "e1:conflict e2:winner")
		wantHeads(t, s, f, "f1:conflict f2:winner")
		wantHeads(t, s, g, "g1:conflict g2:winner")
		if v := node(t, s, g); !v.DiscardsVoid {
			t.Error("node g: want its discards void")
		}
		if got, err := s.HeadSetDigest(g); err != nil || got != digestOf(map[string]bool{"g1": false, "g2": false}) {
			t.Errorf("HeadSetDigest of a void node: %x, %v; want no discard byte set", got[:4], err)
		}
		if got, err := s.HeadSetDigest(a); err != nil || got != digestOf(map[string]bool{"a1": true, "a2": false}) {
			t.Errorf("HeadSetDigest of a: %x, %v; want a1's discard byte set", got[:4], err)
		}
		wantHeads(t, s, h, "h1:discarded h3:winner")
		wantHeads(t, s, i, "i4:conflict i5:winner")
		if v := node(t, s, i); !v.DiscardsVoid {
			t.Error("node i: want its discards void")
		}
		wantHeads(t, s, k, "k1:conflict k2:winner")
		wantHeads(t, s, m, "m1:winner md:delete")
		if v := node(t, s, m); !v.DiscardsVoid || v.State != StateLive {
			t.Errorf("node m: void %v, state %d; want void and live", v.DiscardsVoid, v.State)
		}
	})
}

// TestMergeOppositeDiscardsResolvable checks that two devices resolving one
// conflict in opposite ways leave both heads kept and the node void, that
// a third discard leaves it void, that a put naming every live head leaves
// one head, and that a delete naming every head ends the void node as
// deleted (M2 design 11.6, condition M2R-4).
// Break it by: in deriveNode's step 5, apply every discard whose target is
// present, without the void rule.
func TestMergeOppositeDiscardsResolvable(t *testing.T) {
	a := nid(1)
	conflict := []Entry{edit("p0", a, 5), edit("x", a, 10, "p0"), edit("y", a, 20, "p0")}
	opposite := append(slices.Clone(conflict), discard("dx", a, 30, "x"), discard("dy", a, 31, "y"))
	third := append(slices.Clone(opposite), discard("dx2", a, 32, "x"))
	for _, tc := range []struct {
		name    string
		entries []Entry
		heads   string
		void    bool
		state   State
	}{
		{"opposite discards", opposite, "x:conflict y:winner", true, StateLive},
		{"a third discard", third, "x:conflict y:winner", true, StateLive},
		{"a put naming every head", append(slices.Clone(third), edit("r", a, 40, "x", "y")), "r:winner", false, StateLive},
		{"a delete naming every head", append(slices.Clone(third), del("dl", a, 40, "x", "y")), "dl:delete", false, StateDeleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := build(t, nil, tc.entries...)
			wantHeads(t, s, a, tc.heads)
			v := node(t, s, a)
			if v.DiscardsVoid != tc.void || v.State != tc.state {
				t.Errorf("void %v, state %d; want %v, %d", v.DiscardsVoid, v.State, tc.void, tc.state)
			}
		})
	}
}

// TestMergeGroups checks the group key: two file heads are one group when
// their parent, stored name, size, executable bit and list of chunk ids and
// plain lengths are equal, whatever their modified times and chunk
// locations, a move included through the content it inherits; a change to
// any of those makes another group; two folder heads are one group when
// their parent and name are equal; a file and a folder are never one
// group; and a head whose content waits is a group of its own.
// Rules: F-204.
// Break it by: in groupCompare, leave the chunk lists out of a file's group
// key.
func TestMergeGroups(t *testing.T) {
	a, b, c := nid(1), nid(2), nid(3)
	x := content{size: 20, chunks: []format.ChunkRef{
		{Location: format.InlineHere, ChunkID: cid("x1"), PlainLen: 10},
		{Location: format.InPack, ChunkID: cid("x2"), Object: sid(40), Offset: 42, SealedLen: 50, PlainLen: 10},
	}}
	xMoved := content{size: 20, chunks: []format.ChunkRef{
		{Location: format.InPack, ChunkID: cid("x1"), Object: sid(41), Offset: 100, SealedLen: 50, PlainLen: 10},
		{Location: format.InlineElsewhere, ChunkID: cid("x2"), Object: sid(9), PlainLen: 10},
	}}
	xExec := x
	xExec.exec = true
	y := content{size: 20, chunks: []format.ChunkRef{x.chunks[0], {Location: format.InlineHere, ChunkID: cid("y"), PlainLen: 10}}}
	g2 := filePut("g2", a, root, "f.txt", 20, xMoved, "p0")
	g2.Modified = 99
	entries := []Entry{
		edit("p0", a, 1),
		filePut("g1", a, root, "f.txt", 10, x, "p0"),
		g2,
		filePut("g3", a, root, "f.txt", 30, xExec, "p0"),
		filePut("g4", a, root, "g.txt", 40, x, "p0"),
		filePut("g5", a, nid(60), "f.txt", 50, x, "p0"),
		filePut("g6", a, root, "f.txt", 60, y, "p0"),
		move("g7", a, root, "f.txt", 70, "absent"),
		filePut("q", a, nid(61), "q.txt", 2, x, "p0"),
		move("g8", a, root, "f.txt", 80, "q"),
		folderPut("fb1", b, root, "dir", 10),
		folderPut("fb2", b, root, "dir", 20),
		folderPut("fb3", b, nid(61), "dir", 5),
		filePut("cf", c, root, "x", 10, x),
		folderPut("cd", c, root, "x", 20),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "g1:winner-member g2:winner-member g3:conflict g4:conflict g5:conflict g6:conflict g7:conflict g8:winner")
		for _, tc := range []struct{ v, want string }{
			{"g1", "g1 g2 g8"}, {"g2", "g1 g2 g8"}, {"g8", "g1 g2 g8"}, {"g3", "g3"}, {"g7", "g7"},
			{"fb1", "fb1 fb2"}, {"fb3", "fb3"}, {"cf", "cf"}, {"cd", "cd"},
		} {
			if got := labels(s.Group(vid(tc.v))); got != tc.want {
				t.Errorf("Group(%s): got %q, want %q", tc.v, got, tc.want)
			}
		}
		if s.Group(vid("q")) != nil || s.Group(vid("absent")) != nil {
			t.Error("Group answers for a version that is not a head")
		}
		wantHeads(t, s, b, "fb1:winner-member fb2:winner fb3:losing")
		wantHeads(t, s, c, "cd:winner cf:losing")
		heads, _ := s.Heads(a)
		for _, hd := range heads {
			if want := map[string]string{"g1": "g8", "g2": "g8", "g8": "g8", "g3": "g3"}[lbl(hd.ID)]; want != "" && lbl(hd.Representative) != want {
				t.Errorf("representative of %s: got %s, want %s", lbl(hd.ID), lbl(hd.Representative), want)
			}
		}
	})
}

// TestMergeWinner checks the order and the winner: versions are ordered by
// written time as a signed integer, then by version id as an unsigned
// number; a group's representative is its latest member and the winner is
// the group with the latest representative; every other group of a file
// node is a conflict head, while a folder node shows only its winner and
// keeps the others as losing placements; a node's kind is its winner's;
// a winner whose content waits makes the node's content wait and its kind
// not known, and its other groups are conflict heads, as a file node's
// are (F-205 as amended on 2026-12-10); and a conflict group whose content
// waits is kept.
// Rules: F-205.
// Break it by: in versionOrder, compare written times as unsigned numbers.
func TestMergeWinner(t *testing.T) {
	a, b, c, d, e, f, g, h, i := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6), nid(7), nid(8), nid(9)
	same := func(v string, n format.NodeID, w int64, label string, bases ...string) Entry {
		return filePut(v, n, root, "f.txt", w, inline(label, 10), bases...)
	}
	hi := edit("b-hi", b, 10, "b0")
	hi.Version = rawVid("b-hi", 0x80)
	lo := edit("b-lo", b, 10, "b0")
	lo.Version = rawVid("b-lo", 0x7f)
	entries := []Entry{
		edit("a0", a, -10), edit("an", a, -1, "a0"), edit("ap", a, 1, "a0"),
		edit("b0", b, 1), hi, lo,
		same("c0", c, 1, "c0"), same("c1", c, 10, "A", "c0"), same("c2", c, 30, "A", "c0"), same("c3", c, 20, "B", "c0"),
		same("d0", d, 1, "d0"), same("d1", d, 10, "A", "d0"), same("d2", d, 20, "A", "d0"), same("d3", d, 30, "B", "d0"),
		folderPut("ef1", e, root, "x", 10), folderPut("ef2", e, root, "y", 20),
		edit("ff", f, 10), folderPut("fd", f, root, "f.txt", 20),
		folderPut("gd", g, root, "g", 10), edit("gf", g, 20),
		edit("hp", h, 10), move("hm", h, root, "h", 20, "absent"),
		edit("ip", i, 20), move("im", i, root, "i", 10, "absent"),
	}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "an:conflict ap:winner")
		wantHeads(t, s, b, "b-hi:winner b-lo:conflict")
		wantHeads(t, s, c, "c1:winner-member c2:winner c3:conflict")
		if v := node(t, s, c); lbl(v.Winner.Representative) != "c2" || labels(v.Winner.Members) != "c1 c2" ||
			len(v.Conflicts) != 1 || lbl(v.Conflicts[0].Representative) != "c3" || v.Parent != root || v.Name != "f.txt" {
			t.Errorf("node c: %+v; want winner c2 with c1, conflict c3", v)
		}
		wantHeads(t, s, d, "d1:conflict-member d2:conflict d3:winner")
		wantHeads(t, s, e, "ef1:losing ef2:winner")
		if v := node(t, s, e); v.Kind != format.NodeFolder || len(v.Conflicts) != 0 || len(v.Losing) != 1 || v.Name != "y" {
			t.Errorf("node e: %+v; want a folder named y with one losing placement and no conflict", v)
		}
		wantHeads(t, s, f, "fd:winner ff:losing")
		if v := node(t, s, f); v.Kind != format.NodeFolder {
			t.Errorf("node f: kind %d, want its winner's, a folder", v.Kind)
		}
		wantHeads(t, s, g, "gd:conflict gf:winner")
		if v := node(t, s, g); v.Kind != format.NodeFile {
			t.Errorf("node g: kind %d, want its winner's, a file", v.Kind)
		}
		wantHeads(t, s, h, "hm:winner hp:conflict")
		if v := node(t, s, h); !v.ContentWaiting || v.Kind != 0 {
			t.Errorf("node h: waiting %v, kind %d; want its winner's content waiting", v.ContentWaiting, v.Kind)
		}
		wantHeads(t, s, i, "im:conflict ip:winner")
		if v := node(t, s, i); v.ContentWaiting || len(v.Conflicts) != 1 || lbl(v.Conflicts[0].Representative) != "im" {
			t.Errorf("node i: %+v; want ip shown and the waiting im kept as a conflict", v)
		}
	})
}
