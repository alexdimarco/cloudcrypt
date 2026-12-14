// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
	"unsafe"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The tests of deleted nodes out of memory (layout section 8, cut 3;
// deleted.go).

// The nodes of deletedSet.
var (
	dlD, dlA, dlB, dlC = nid(60), nid(61), nid(62), nid(63)
	dlE, dlK, dlK1     = nid(64), nid(65), nid(66)
	dlW, dlX           = nid(67), nid(68)
)

// deletedSet is a record set whose deleted nodes are of every kind cut 3
// tells apart: files a, in folder D, and x, in the root, each put and then
// deleted, which nothing names, so they leave memory; w, a move whose
// content waits, then deleted, whose kind is not known (F-207), which
// leaves memory too; file b, deleted, which the put of c names as its
// parent, so that c shows in Recovered (F-207) and b stays in memory;
// folder E, deleted, which stays, as every deleted folder does; and folder
// K, deleted, kept for its child k (F-206). Each delete is in a segment of
// its own, so that a removal can take it out.
func deletedSet() []Entry {
	return []Entry{
		folderPut("dl-D", dlD, root, "Docs", 1),
		in(filePut("dl-a1", dlA, dlD, "a.txt", 2, inline("dl-a1", 10)), 1, 1),
		in(del("dl-a2", dlA, 3, "dl-a1"), 21, 0),
		in(filePut("dl-b1", dlB, root, "b.txt", 2, inline("dl-b1", 10)), 1, 2),
		in(del("dl-b2", dlB, 3, "dl-b1"), 22, 0),
		in(filePut("dl-c1", dlC, dlB, "c.txt", 4, inline("dl-c1", 10)), 1, 3),
		in(folderPut("dl-E1", dlE, root, "Gone", 1), 1, 4),
		in(del("dl-E2", dlE, 3, "dl-E1"), 23, 0),
		in(folderPut("dl-K1", dlK, root, "Kept", 1), 1, 5),
		in(del("dl-K2", dlK, 3, "dl-K1"), 24, 0),
		in(filePut("dl-k1", dlK1, dlK, "k.txt", 4, inline("dl-k1", 10)), 1, 6),
		in(move("dl-w1", dlW, root, "w", 1, "dl-w-absent"), 1, 7),
		in(del("dl-w2", dlW, 2, "dl-w1"), 25, 0),
		in(filePut("dl-x1", dlX, root, "x.txt", 1, inline("dl-x1", 10)), 1, 8),
		in(del("dl-x2", dlX, 5, "dl-x1"), 26, 0),
	}
}

// deletedNodes lists the nodes of deletedSet and of the steps the tests
// merge after it.
func deletedNodes() []format.NodeID {
	return []format.NodeID{dlD, dlA, dlB, dlC, dlE, dlK, dlK1, dlW, dlX, nid(69)}
}

// wantOutOfMemory fails the test unless each of out is a deleted node out
// of memory, with no node row and an entry in the directory, and each of
// in has a node row and no entry.
func wantOutOfMemory(t *testing.T, s *Snapshot, out, in []format.NodeID) {
	t.Helper()
	for _, n := range out {
		_, row := s.nodeRowOf(n)
		_, entry := s.deleted.find(n)
		if row || !entry {
			t.Errorf("node %x: node row %v, directory entry %v; want it out of memory", n[:2], row, entry)
		}
	}
	for _, n := range in {
		_, row := s.nodeRowOf(n)
		_, entry := s.deleted.find(n)
		if !row || entry {
			t.Errorf("node %x: node row %v, directory entry %v; want it in memory", n[:2], row, entry)
		}
	}
}

// TestDeletedNodesLeaveMemory checks cut 3 of layout section 8 in the fresh
// merge: Finish takes out of the node table each deleted node that is no
// folder and that no row in memory names, into the directory of deleted
// nodes, where an entry of 24 bytes in 4 KiB pages keeps its id, its
// newest block and its kind; it keeps in memory a deleted file that a
// head names as its parent, every deleted folder, a folder kept for its
// children, and every live node. Node and the tree listing answer for a
// node out of memory as for one in memory, reading nothing.
// Rules: F-206, F-211.
// Break it by: in Snapshot.evictable, leave out the heads' parents from
// the rows that memory names, so that file b leaves the node table while
// c's head names it.
func TestDeletedNodesLeaveMemory(t *testing.T) {
	if got := unsafe.Sizeof(deletedNode{}); got != 24 {
		t.Errorf("a deleted node out of memory takes %d bytes, want 24", got)
	}
	if got := unsafe.Sizeof(deletedPage{}); got > 4096 {
		t.Errorf("a page of the directory takes %d bytes, more than 4 KiB", got)
	}
	entries := deletedSet()
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantOutOfMemory(t, s, []format.NodeID{dlA, dlW, dlX}, []format.NodeID{dlD, dlB, dlC, dlE, dlK, dlK1})
	// The root, Recovered, D, b, c, E, K and k.
	if n := s.nodes.len(); n != 8 {
		t.Errorf("%d node rows, want 8", n)
	}
	if n := s.deleted.len(); n != 3 {
		t.Errorf("%d deleted nodes out of memory, want 3", n)
	}
	reads := st.reads
	for _, c := range []struct {
		n    format.NodeID
		kind format.NodeKind
	}{{dlA, format.NodeFile}, {dlW, 0}, {dlX, format.NodeFile}} {
		v, ok := s.Node(c.n)
		if want := (NodeView{ID: c.n, Kind: c.kind, State: StateDeleted}); !ok || !reflectEqual(v, want) {
			t.Errorf("Node(%x) = %+v, %v; want %+v", c.n[:2], v, ok, want)
		}
	}
	if v := node(t, s, dlC); !v.Shown || !v.InRecovered || v.Why != WhyParent {
		t.Errorf("c, whose parent is the deleted file b: %+v; want it shown in Recovered", v)
	}
	if v := node(t, s, dlK); v.State != StateKept || !v.Shown {
		t.Errorf("K: %+v; want it kept for its child and shown", v)
	}
	listing := canonical(t, s)
	for _, n := range []format.NodeID{dlA, dlW, dlX} {
		v := node(t, s, n)
		line := fmt.Sprintf("node %x deleted %s - - -\n", n[:], kindWord(v.Kind))
		if !bytes.Contains([]byte(listing), []byte(line)) {
			t.Errorf("the tree listing lacks %q:\n%s", line, listing)
		}
	}
	if st.reads != reads {
		t.Errorf("Node and the tree listing read the Store %d times", st.reads-reads)
	}
}

// reflectEqual reports whether two node views are alike, for views that
// hold no groups.
func reflectEqual(a, b NodeView) bool { return fmt.Sprintf("%+v", a) == fmt.Sprintf("%+v", b) }

// TestDeletedNodesLeaveMemoryAtEncode checks cut 3 of layout section 8 in
// the incremental merge: a merge leaves a node it deletes in memory, and
// Encode takes it out, into the cache's directory of deleted nodes, once
// its rows are in the Store; while its delete is in the overlay it stays a
// node row. The decoded snapshot answers every query as the fresh merge
// does, and encodes to the same bytes again.
// Rules: F-206.
// Break it by: in Snapshot.evictable, leave the overlay's blocks out of the
// rows that memory names, so that a node whose delete is in the overlay
// leaves memory too.
func TestDeletedNodesLeaveMemoryAtEncode(t *testing.T) {
	entries := deletedSet()
	nodes := deletedNodes()
	want := answers(t, fresh(t, entries, nil, nil), entries, nil, nodes)
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: entries})
	if err != nil {
		t.Fatal(err)
	}
	round := func(s *Snapshot) *Snapshot {
		t.Helper()
		key := CacheKey{StoreGen: [16]byte{1}, StoreLen: st.size()}
		var b bytes.Buffer
		if err := s.Encode(&b, key); err != nil {
			t.Fatalf("Encode: %v", err)
		}
		d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		var again bytes.Buffer
		if err := d.Encode(&again, key); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again.Bytes(), b.Bytes()) {
			t.Fatal("encoding the decoded snapshot gave other bytes")
		}
		return d
	}
	all := []format.NodeID{dlD, dlA, dlB, dlC, dlE, dlK, dlK1, dlW, dlX}
	wantOutOfMemory(t, s, nil, all)
	inOverlay := round(s)
	wantOutOfMemory(t, inOverlay, nil, all)
	if got := answers(t, inOverlay, entries, nil, nodes); got != want {
		t.Fatalf("decoded with the rows in the overlay: %s", firstDiff(got, want))
	}
	spilled, err := s.Spill()
	if err != nil {
		t.Fatal(err)
	}
	d := round(spilled)
	wantOutOfMemory(t, d, []format.NodeID{dlA, dlW, dlX}, []format.NodeID{dlD, dlB, dlC, dlE, dlK, dlK1})
	if got := answers(t, d, entries, nil, nodes); got != want {
		t.Fatalf("decoded after the spill: %s", firstDiff(got, want))
	}
}

// deletedStep is one merge after a record set: its input, whether it
// reads x's chain from the Store, and the nodes whose rendering it
// changes.
type deletedStep struct {
	name    string
	in      Input
	reads   bool
	changed []format.NodeID
}

// runDeletedSteps merges each step into the fresh merge of entries with
// the refused-version map refused, from which x is out of memory, and
// checks that the merge reads the Store when the step says so, and
// nothing otherwise; that the snapshot answers every query as the fresh
// merge of the records it then holds does, with the step's refused-version
// map; and that Changes names the step's nodes, which is what every node's
// rendering says.
func runDeletedSteps(t *testing.T, entries []Entry, refused map[format.VersionID]Refused, steps []deletedStep) {
	t.Helper()
	nodes := deletedNodes()
	for _, stp := range steps {
		t.Run(stp.name, func(t *testing.T) {
			st := newMemStore()
			b := NewBuilder(st)
			if err := b.Add(entries); err != nil {
				t.Fatal(err)
			}
			prev, err := b.Finish(refused, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantOutOfMemory(t, prev, []format.NodeID{dlX}, nil)
			reads := st.reads
			s, ch, err := Merge(prev, stp.in)
			if err != nil {
				t.Fatalf("Merge: %v", err)
			}
			if got := st.reads - reads; (got > 0) != stp.reads {
				t.Errorf("the merge read the Store %d times; want reads %v", got, stp.reads)
			}
			wantChanges(t, prev, s, ch)
			if !slices.Equal(ch.Nodes, stp.changed) {
				t.Errorf("Changes: %x, want %x", ch.Nodes, stp.changed)
			}
			var m model
			m.entries = entries
			m.apply(step{add: stp.in.Add, remove: stp.in.Remove})
			want := answers(t, fresh(t, m.entries, stp.in.Refused, nil), m.entries, stp.in.Refused, nodes)
			if got := answers(t, s, m.entries, stp.in.Refused, nodes); got != want {
				t.Fatalf("%s", firstDiff(got, want))
			}
			// prev still answers as it did.
			if v, ok := prev.Node(dlX); !ok || v.State != StateDeleted {
				t.Errorf("the snapshot before the merge now shows x as %+v, %v", v, ok)
			}
		})
	}
}

// TestDeletedNodeBroughtBackByRecords checks the merges whose records
// touch a deleted node out of memory (layout section 8, cut 3): a late
// edit of the deleted file x, whose base is the put the delete names, so
// x is live again with the delete still a head (F-201, F-206); a second
// delete of x, which leaves it deleted and its rendering as it was; each
// brings x back into the node table and reads its chain from the Store.
// And a put of a new file whose parent is x, a deleted file, which shows in
// Recovered (F-207), where a node x not found would make it wait as an
// orphan root: it brings x back with the kind its entry keeps, reading
// nothing, and leaves x deleted. Each answers as the fresh merge of the
// records does (runDeletedSteps).
// Rules: F-201, F-206.
// Break it by: in Snapshot.ensureNode, add a new node row for an id that
// the directory of deleted nodes holds, instead of bringing it back.
func TestDeletedNodeBroughtBackByRecords(t *testing.T) {
	runDeletedSteps(t, deletedSet(), nil, []deletedStep{
		{name: "a late edit of a deleted file", reads: true,
			in:      Input{Add: []Entry{in(filePut("dl-x3", dlX, root, "x.txt", 4, inline("dl-x3", 10), "dl-x1"), 30, 0)}},
			changed: []format.NodeID{dlX}},
		{name: "a delete of an already deleted node", reads: true,
			in: Input{Add: []Entry{in(del("dl-x4", dlX, 6, "dl-x1"), 30, 0)}}},
		{name: "a put whose parent is a deleted file",
			in:      Input{Add: []Entry{in(filePut("dl-y1", nid(69), dlX, "y.txt", 6, inline("dl-y1", 10)), 30, 0)}},
			changed: []format.NodeID{nid(69)}},
	})
}

// TestDeletedNodeBroughtBackByRemoval checks the removals that touch a
// deleted node out of memory (layout section 8, cut 3): removing the
// segment that holds x's delete undeletes x, whose put is a head again
// (F-201, F-206), and removing a segment that holds a second copy of the
// delete leaves x deleted. Each brings x back into the node table, reads
// its chain from the Store, and answers as the fresh merge of the records
// that remain does (runDeletedSteps).
// Rules: F-199, F-206.
// Break it by: in merger.findAffected, look the nodes that held a removed
// segment's rows up in the node table alone.
func TestDeletedNodeBroughtBackByRemoval(t *testing.T) {
	runDeletedSteps(t, deletedSet(), nil, []deletedStep{
		{name: "a removal that undeletes", reads: true,
			in:      Input{Remove: []wire.ObjectID{sid(26)}},
			changed: []format.NodeID{dlX}},
	})

	// The delete held twice: removing one copy leaves x deleted.
	entries := append(deletedSet(), in(del("dl-x2", dlX, 5, "dl-x1"), 27, 0))
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	prev, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantOutOfMemory(t, prev, []format.NodeID{dlX}, nil)
	s, ch, err := Merge(prev, Input{Remove: []wire.ObjectID{sid(26)}})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, prev, s, ch)
	if len(ch.Nodes) != 0 {
		t.Errorf("Changes: %x, want none", ch.Nodes)
	}
	m := model{entries: entries}
	m.apply(step{remove: []wire.ObjectID{sid(26)}})
	nodes := deletedNodes()
	want := answers(t, fresh(t, m.entries, nil, nil), m.entries, nil, nodes)
	if got := answers(t, s, m.entries, nil, nodes); got != want {
		t.Fatalf("a removal of one copy of the delete: %s", firstDiff(got, want))
	}
	if h := version(t, s, dlX, "dl-x2"); h.Home.Segment != sid(27) {
		t.Errorf("the delete's Home after the removal: %+v, want segment 27", h.Home)
	}
}

// TestDeletedNodeBroughtBackByRefused checks a change to the refused
// versions of a deleted node out of memory (layout section 8, cut 3; F-200
// with condition LR-6): x's delete names a version the device refused,
// whose own base is x's put, and not the put itself. With the
// refused-version map the delete counts the put as its base, so x is
// deleted and leaves memory; once the map no longer holds the refused
// version, the put is a head again and x is live. The merge brings x back
// into the node table and derives it again from its chain, as the fresh
// merge of the records with the new map does (runDeletedSteps).
// Rules: F-206.
// Break it by: in merger.run, look the nodes whose refused versions
// changed up in the node table alone.
func TestDeletedNodeBroughtBackByRefused(t *testing.T) {
	entries := slices.DeleteFunc(deletedSet(), func(e Entry) bool { return e.Version == vid("dl-x2") })
	entries = append(entries, in(del("dl-x5", dlX, 5, "dl-xr"), 26, 0))
	refused := map[format.VersionID]Refused{vid("dl-xr"): {Node: dlX, Base: vids("dl-x1")}}
	runDeletedSteps(t, entries, refused, []deletedStep{
		{name: "the refused version leaves the map", reads: true,
			in:      Input{Refused: map[format.VersionID]Refused{}},
			changed: []format.NodeID{dlX}},
	})
}

// TestDeletedNodeHistoryOutOfMemory checks the queries that read a deleted
// node's history (layout 3.2, section 8 cut 3): Heads, HeadSetDigest,
// Present, Version, Descends and History of a deleted node out of memory
// read its chain from the Store, from the block its directory entry names,
// and answer as they do for the same node in memory, in a snapshot merged
// step by step that never left it; Node reads nothing for either.
// Rules: F-199, F-201, F-206.
// Break it by: in Snapshot.chainOf, look a node up in the node table alone.
func TestDeletedNodeHistoryOutOfMemory(t *testing.T) {
	entries := deletedSet()
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem, _, err := Merge(Empty(newMemStore()), Input{Add: entries})
	if err != nil {
		t.Fatal(err)
	}
	wantOutOfMemory(t, out, []format.NodeID{dlA, dlW, dlX}, nil)
	wantOutOfMemory(t, mem, nil, []format.NodeID{dlA, dlW, dlX})
	render := func(s *Snapshot, n format.NodeID) string {
		var sb bytes.Buffer
		heads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		dg, err := s.HeadSetDigest(n)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sb, "heads %+v digest %x\n", heads, dg)
		var ids []format.VersionID
		for v, err := range s.History(n, true) {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, v.ID)
			fmt.Fprintf(&sb, "history %+v\n", v)
		}
		for _, e := range entries {
			p, err := s.Present(n, e.Version)
			if err != nil {
				t.Fatal(err)
			}
			v, ok, err := s.Version(n, e.Version)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&sb, "version %s: %v %v %+v\n", lbl(e.Version), p, ok, v)
		}
		for _, h := range ids {
			for _, a := range ids {
				ok, err := s.Descends(n, h, a)
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&sb, "descends %s %s %v\n", lbl(h), lbl(a), ok)
			}
		}
		return sb.String()
	}
	for _, n := range []format.NodeID{dlA, dlW, dlX} {
		reads := st.reads
		got := render(out, n)
		if st.reads == reads {
			t.Errorf("node %x: the history queries read nothing from the Store", n[:2])
		}
		if want := render(mem, n); got != want {
			t.Errorf("node %x out of memory: %s", n[:2], firstDiff(got, want))
		}
	}
	// x's delete is its one head, and names its put.
	wantHeads(t, out, dlX, "dl-x2:delete")
	dg, err := out.HeadSetDigest(dlX)
	if err != nil {
		t.Fatal(err)
	}
	x2 := vid("dl-x2")
	if want := sha256.Sum256(append(x2[:], 0)); dg != want {
		t.Errorf("HeadSetDigest of x: %x, want %x", dg, want)
	}
	present(t, out, dlX, "dl-x1", true)
	present(t, out, dlX, "dl-nothing", false)
	if ok, err := out.Descends(dlX, vid("dl-x2"), vid("dl-x1")); err != nil || !ok {
		t.Errorf("Descends(x2, x1) = %v, %v; want true", ok, err)
	}
}

// TestDeletedNodeChanges checks Changes for the merges that bring a
// deleted node back from the directory (layout section 8, cut 3): its row
// is new in the merged snapshot, but the node is not new, so Changes
// compares what the snapshot before showed of it, from its entry, with
// what the merged one shows. A second delete leaves x deleted and out of
// Changes; a put whose parent is x shows only the new child; a late edit
// makes x live, and Changes names it.
// Rules: F-206.
// Break it by: in merger.changes, take a row past the previous snapshot's
// rows for a new node even when the previous snapshot's directory holds it.
func TestDeletedNodeChanges(t *testing.T) {
	prev := build(t, nil, deletedSet()...)
	wantOutOfMemory(t, prev, []format.NodeID{dlX}, nil)
	for _, c := range []struct {
		add  Entry
		want []format.NodeID
	}{
		{in(del("dl-x4", dlX, 6, "dl-x1"), 30, 0), nil},
		{in(filePut("dl-y1", nid(69), dlX, "y.txt", 6, inline("dl-y1", 10)), 30, 0), []format.NodeID{nid(69)}},
		{in(filePut("dl-x3", dlX, root, "x.txt", 4, inline("dl-x3", 10), "dl-x1"), 30, 0), []format.NodeID{dlX}},
	} {
		s, ch, err := Merge(prev, Input{Add: []Entry{c.add}})
		if err != nil {
			t.Fatal(err)
		}
		if r, ok := s.nodeRowOf(dlX); !ok || r < prev.nodes.len() {
			t.Fatalf("%s: x's row %d, %v; want one past the previous snapshot's %d rows", lbl(c.add.Version), r, ok, prev.nodes.len())
		}
		if !slices.Equal(ch.Nodes, c.want) {
			t.Errorf("%s: Changes %x, want %x", lbl(c.add.Version), ch.Nodes, c.want)
		}
	}
}
