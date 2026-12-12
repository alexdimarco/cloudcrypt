// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The tests of a merge's reuse of one derivation for node after node
// (merger.d, deriveSeededInto; finding investigate/alloc-bound-folder-merges).

// storedOf renders what the tables keep of node n from its derivation
// (storeNode): its state and kind, whether its discards are void, whether
// its winner's content waits, its kept placement, its number of heads, and
// the pending names and waiting discards that memory keeps (namesOfNode).
// A deleted node out of memory keeps only its kind (layout section 8, cut
// 3), and the rest as a deleted node that is no folder has it in memory.
func storedOf(s *Snapshot, n format.NodeID) string {
	r, ok := s.nodeRowOf(n)
	if !ok {
		if e, out := s.deleted.find(n); out {
			return fmt.Sprintf("state %d kind %d void false waits false kept placement false (none) heads 0; pending [] waiting [] unlisted false", StateDeleted, e.kind())
		}
		return "no row"
	}
	nd := s.nodes.at(r)
	kept := "none"
	if kp, ok := s.small.kept[r]; ok {
		kept = fmt.Sprintf("%s written %d since %d in %x as %q", lbl(kp.id), kp.written, kp.psince, s.nodes.at(kp.parent).id[:2], s.names.get(kp.name))
	}
	return fmt.Sprintf("state %d kind %d void %v waits %v kept placement %v (%s) heads %d; %s",
		nd.state(), nd.kind(), nd.flags&nfVoid != 0, nd.flags&nfWaiting != 0, nd.flags&nfKeptPlacement != 0, kept, nd.nheads, namesOfNode(s, n))
}

// mergePaths merges in into prev as Merge does, without its Changes,
// failing the test on an error, and returns the snapshot and the number of
// nodes each path derived.
func mergePaths(t *testing.T, prev *Snapshot, in Input) (s *Snapshot, fast, slow int) {
	t.Helper()
	m := &merger{prev: prev, s: prev.fork(), removed: map[uint32]bool{}, affected: map[uint32]bool{}}
	if err := m.run(&in); err != nil {
		t.Fatal(err)
	}
	return m.s, m.fast, m.slow
}

// TestMergeDerivesEachNodeAfresh checks that a merge, which derives node
// after node into one derived, reusing its slices and maps (merger.d,
// deriveSeededInto), starts each node as a new derived starts it, so that
// nothing derived of one node reaches the next (finding
// investigate/alloc-bound-folder-merges). The merge takes its nodes in
// node-id order, and each node below is followed by one that differs from
// it in a field of the derivation: a move whose content is known, then a
// move at the same row whose content waits (content); a live node whose
// winner's content waits, then a deleted node (waiting); a deleted folder
// with a kept placement, then one whose head's only base is a delete,
// which holds a child (kept); a live folder, then a node with no version,
// only a discard (state); a live folder, then a node of one delete, whose
// kind is not known (kind); a live node with a pending name and a waiting
// discard, then one with none (pending, waitingDiscards); a live node with
// more names than maxNodeNames, then one with one (namesOver); and every
// pair differs in its heads. The nodes are merged in one call, every one
// by the slow path; then new versions of two of them, the first with a
// pending name, by the fast path; then a removal that leaves a node no
// row, so that its derivation starts from none (layout section 6), right
// after a node whose discards are void (void). After each merge the
// snapshot answers every query as the fresh merge of the records it holds
// does (answers), and keeps of every node what the fresh merge keeps
// (storedOf). The fresh merge (the Builder) derives each node into a new
// derived. The fields not named cannot carry what is read: step 6 writes
// every entry of reps, slots and members, and winner whenever the node is
// live, the only time it is read; long is read only for a version that
// step 2 marked wLong, and seeded only for one whose aux this derivation
// set to -1 as it wrote seeded; and ws is the merge's own working set for
// every node.
// Break it by: in deriveSeededInto, keep d.content as the node before left
// it instead of clearing it.
func TestMergeDerivesEachNodeAfresh(t *testing.T) {
	const removed = 9 // the segment the last merge removes
	n := nid
	index := 0
	at := func(seg byte, e Entry) Entry {
		index++
		return in(e, seg, index)
	}
	var overBases []string
	for i := range maxNodeNames + 6 {
		overBases = append(overBases, fmt.Sprint("no absent ", i))
	}
	first := []Entry{
		// content
		at(1, filePut("ca put", n(0x10), root, "ca.txt", 1, inline("ca", 3))),
		at(1, move("ca move", n(0x10), root, "ca moved.txt", 2, "ca put")),
		at(1, filePut("cb put", n(0x11), root, "cb.txt", 1, inline("cb", 3))),
		at(1, move("cb move", n(0x11), root, "cb moved.txt", 2, "cb absent")),
		// waiting
		at(1, move("wa move", n(0x12), root, "wa.txt", 1, "wa absent")),
		at(1, filePut("wd put", n(0x13), root, "wd.txt", 1, inline("wd", 3))),
		at(1, del("wd del", n(0x13), 2, "wd put")),
		// kept
		at(1, folderPut("ke put", n(0x14), root, "ke", 1)),
		at(1, del("ke del", n(0x14), 2, "ke put")),
		at(1, folderPut("kf put", n(0x15), root, "kf", 1)),
		at(1, del("kf del1", n(0x15), 2, "kf put")),
		at(1, del("kf del2", n(0x15), 3, "kf del1")),
		at(1, filePut("kf child", n(0x30), n(0x15), "child.txt", 1, inline("kf child", 3))),
		// state
		at(1, folderPut("st put", n(0x16), root, "st", 1)),
		at(1, discard("st disc", n(0x17), 1, "st absent")),
		// kind
		at(1, folderPut("kd put", n(0x18), root, "kd", 1)),
		at(1, del("kd del", n(0x19), 1, "kd absent")),
		// pending, waitingDiscards
		at(1, filePut("nl put", n(0x1a), root, "nl.txt", 2, inline("nl", 3), "nl absent")),
		at(1, discard("nl disc", n(0x1a), 3, "nl target")),
		at(1, filePut("nm put", n(0x1b), root, "nm.txt", 1, inline("nm", 3))),
		// namesOver
		at(1, filePut("no put", n(0x1c), root, "no.txt", 1, inline("no", 3), overBases...)),
		at(1, filePut("np put", n(0x1d), root, "np.txt", 2, inline("np", 3), "np absent")),
		// void, and a node the removal leaves no row, holding a child
		at(1, filePut("vo put", n(0x1e), root, "vo.txt", 1, inline("vo", 3))),
		at(1, discard("vo disc", n(0x1e), 2, "vo put")),
		at(removed, discard("vo disc2", n(0x1e), 3, "vo put")),
		at(removed, folderPut("em put", n(0x1f), root, "em", 1)),
		at(1, filePut("em child", n(0x31), n(0x1f), "child.txt", 1, inline("em child", 3))),
	}
	second := []Entry{
		at(2, filePut("nl put2", n(0x1a), root, "nl.txt", 4, inline("nl2", 3), "nl put", "nl absent2")),
		at(2, filePut("nm put2", n(0x1b), root, "nm.txt", 2, inline("nm2", 3), "nm put")),
	}
	var nodes []format.NodeID
	seen := map[format.NodeID]bool{}
	for _, e := range append(append([]Entry{}, first...), second...) {
		for _, id := range []format.NodeID{e.Node, e.Parent} {
			if id != root && !seen[id] {
				seen[id] = true
				nodes = append(nodes, id)
			}
		}
	}

	var held model
	check := func(what string, s *Snapshot, want map[format.NodeID]string) {
		t.Helper()
		f := fresh(t, held.entries, nil, nil)
		if got, w := answers(t, s, held.entries, nil, nodes), answers(t, f, held.entries, nil, nodes); got != w {
			t.Fatalf("%s: the merge answers otherwise than the fresh merge: %s", what, firstDiff(got, w))
		}
		for _, id := range nodes {
			if got, w := storedOf(s, id), storedOf(f, id); got != w {
				t.Errorf("%s: of node %x the merge keeps %s; the fresh merge %s", what, id[:2], got, w)
			}
		}
		// Each pair differs as described, so that a field carried from
		// one node to the next shows.
		for id, part := range want {
			if got := storedOf(f, id); !strings.Contains(got, part) {
				t.Errorf("%s: the fresh merge keeps of node %x %s, without %q", what, id[:2], got, part)
			}
		}
	}

	held.apply(step{add: first})
	s, fast, slow := mergePaths(t, Empty(newMemStore()), Input{Add: first})
	if fast != 0 || slow == 0 {
		t.Fatalf("the first merge derived %d nodes by the fast path and %d by the slow path; want every one by the slow path", fast, slow)
	}
	if v, ok := s.Node(n(0x11)); !ok || !v.ContentWaiting {
		t.Fatalf("node 4e11's winner, a move of an absent base, should wait: %+v", v)
	}
	check("one merge of every node", s, map[format.NodeID]string{
		n(0x11): "waits true", n(0x12): "waits true", n(0x13): "state 2 kind 1 void false waits false",
		n(0x14): "kept placement true", n(0x15): "kind 2 void false waits false kept placement false",
		n(0x16): "state 1 kind 2", n(0x17): "state 0 kind 0", n(0x18): "state 1 kind 2", n(0x19): "state 2 kind 0",
		n(0x1a): `pending ["nl absent by nl put"] waiting ["nl target by nl disc"]`, n(0x1b): "pending [] waiting []",
		n(0x1c): "unlisted true", n(0x1d): `pending ["np absent by np put"] waiting [] unlisted false`,
		n(0x1e): "void true",
	})

	held.apply(step{add: second})
	s, fast, _ = mergePaths(t, s, Input{Add: second})
	if fast != 2 {
		t.Fatalf("the second merge derived %d nodes by the fast path; want both", fast)
	}
	check("new versions by the fast path", s, map[format.NodeID]string{
		n(0x1a): `pending ["nl absent by nl put" "nl absent2 by nl put2"]`, n(0x1b): "pending [] waiting []",
	})

	gone := step{remove: []wire.ObjectID{sid(removed)}}
	held.apply(gone)
	s, _, _ = mergePaths(t, s, Input{Remove: gone.remove})
	check("a removal that leaves a node no row", s, map[format.NodeID]string{
		n(0x1e): "state 1 kind 1 void true", n(0x1f): "state 0 kind 0 void false waits false kept placement false (none) heads 0",
	})
}

// TestMergeLetsALargeDerivationGo checks that a merge, which keeps one
// node's derivation for the next (merger.d), lets it go once the node is
// stored if it holds more than workSetKeep, as the working set lets a large
// node's rows go (workSet.reset), and does not hold it until Merge returns,
// where condition LR-15's hook samples the merger's tables (finding
// investigate/alloc-bound-folder-merges): a file put and then moved 30,000
// times, each move naming the one before, merged in one call, whose
// derivation holds a content source for each move; and a file of 1,500
// puts, put i naming refused version r_i, whose bases are put i-1 and
// r_(i-1), so that step 2 gives put i a list of i counted bases, kept in
// the derivation's long, about 4.8 MB in all, which held's estimate must
// count (finding oracle-alloc/held-omits-long-lists). A merge of small
// nodes keeps the derivation for the next, but no head's chunk list or
// name in step 6's members.
// Break it by: in merger.node, leave out the derivation's reset once the
// slow path's node is stored; or in deriving.step6, leave out the clearing
// of the members; or in derived.held, leave out the lists in long.
func TestMergeLetsALargeDerivationGo(t *testing.T) {
	const moves = 30000
	a := nid(0x62)
	file := []Entry{in(filePut("mv 0", a, root, "mv 0.txt", 1, inline("mv", 3)), 1, 0)}
	for i := 1; i <= moves; i++ {
		file = append(file, in(move(fmt.Sprint("mv ", i), a, root, fmt.Sprint("mv ", i, ".txt"), int64(1+i), fmt.Sprint("mv ", i-1)), byte(1+i%200), i/200))
	}
	const puts = 1500
	b := nid(0x77)
	var chain []Entry
	refused := make(map[format.VersionID]Refused)
	for i := range puts {
		p, r := fmt.Sprint("hl p", i), fmt.Sprint("hl r", i)
		var bases []format.VersionID
		if i > 0 {
			bases = baseIDs(fmt.Sprint("hl p", i-1), fmt.Sprint("hl r", i-1))
		}
		refused[vid(r)] = Refused{Node: b, Base: bases}
		chain = append(chain, in(filePut(p, b, root, "f.txt", int64(i+1), inline(p, 3), r), 1, i))
	}
	// longBytes returns what the arrays of the lists in d's long hold.
	longBytes := func(d *derived) int {
		n := 0
		for _, l := range d.long {
			n += 4 * cap(l)
		}
		return n
	}
	defer func() { peakHook = nil }()
	for _, c := range []struct {
		name string
		in   Input
	}{
		{fmt.Sprint("the file of ", moves, " moves"), Input{Add: file}},
		{fmt.Sprint("the file of ", puts, " puts naming a chain of refused versions"), Input{Add: chain, Refused: refused}},
	} {
		m := &merger{prev: Empty(newMemStore()), removed: map[uint32]bool{}, affected: map[uint32]bool{}}
		m.s = m.prev.fork()
		var peak, peakLong int
		peakHook = func(p peakPoint) {
			if p == peakSlowPath {
				peak, peakLong = max(peak, m.d.held()), max(peakLong, longBytes(&m.d))
			}
		}
		err := m.run(&c.in)
		peakHook = nil
		if err != nil {
			t.Fatal(err)
		}
		if size := max(peak, peakLong); size <= workSetKeep {
			t.Fatalf("%s: the derivation held %d bytes at the slow path, by held's estimate, its lists in long %d; want more than workSetKeep, %d", c.name, peak, peakLong, workSetKeep)
		}
		if peak < peakLong {
			t.Errorf("%s: held's estimate at the slow path was %d bytes, less than the %d bytes of the lists in long", c.name, peak, peakLong)
		}
		if got, kept := m.d.held(), longBytes(&m.d); got != 0 || kept != 0 {
			t.Errorf("%s: once it was stored, the merge kept %d bytes of its derivation by held's estimate, of the %d it held, and %d lists in long of %d bytes; want none", c.name, got, peak, len(m.d.long), kept)
		}
	}

	var small []Entry
	for i := range 8 {
		label := fmt.Sprint("small ", i)
		small = append(small, in(filePut(label, nid(0x63+byte(i)), root, label+".txt", 1, inline(label, 3)), 1, i))
	}
	m := &merger{prev: Empty(newMemStore()), removed: map[uint32]bool{}, affected: map[uint32]bool{}}
	m.s = m.prev.fork()
	if err := m.run(&Input{Add: small}); err != nil {
		t.Fatal(err)
	}
	if m.d.held() == 0 {
		t.Errorf("a merge of %d small files kept nothing of the last one's derivation for the next node", len(small))
	}
	for i, x := range m.d.members[:cap(m.d.members)] {
		if x.chunks != nil || x.name != "" {
			t.Errorf("member %d of the derivation the merge keeps names a chunk list of %d entries and the name %q", i, len(x.chunks), x.name)
		}
	}
}
