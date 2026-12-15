// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The queries slice 4's engine asks of the tree (the slice 4 plan's
// decision Q12): the objects kept heads name and the heads that use one,
// for the presence check of M2 design 5.7, and the folders with a losing
// placement, for the Status fact of condition M2R-28.

// packEntry returns the chunk-list entry of chunk label in pack sid(pack)
// at off, of plain length n.
func packEntry(label string, pack byte, off uint64, n uint32) format.ChunkRef {
	return format.ChunkRef{Location: format.InPack, ChunkID: cid(label), Object: sid(pack), Offset: off, SealedLen: n + sealOverhead, PlainLen: n}
}

// elsewhereEntry returns the entry of chunk label in the inline table of
// segment sid(seg), of plain length n.
func elsewhereEntry(label string, seg byte, n uint32) format.ChunkRef {
	return format.ChunkRef{Location: format.InlineElsewhere, ChunkID: cid(label), Object: sid(seg), PlainLen: n}
}

// chunks returns content holding entries, its size their sum.
func chunks(entries ...format.ChunkRef) content {
	c := content{chunks: entries}
	for _, e := range entries {
		c.size += uint64(e.PlainLen)
	}
	return c
}

// underKey returns e read at index in segment sid(seg), whose key id ends
// in key: home gives every segment the key id ending in 1.
func underKey(e Entry, seg byte, index int, key byte) Entry {
	e = in(e, seg, index)
	e.Home.KeyID = [16]byte{0x4b, key}
	return e
}

// objectSet is the record set of the Objects and Using tests. Packs are
// sid(0x41) to sid(0x47), and the segments that location-0x03 entries name
// sid(0x61) and sid(0x62); records are read from segments 1 to 9.
//   - a: one head naming pack 41 twice (frames ending at 92 and 640), an
//     inline chunk of its own segment, longer than any frame's end, and
//     segment 61.
//   - b: two heads in conflict, naming pack 42 at frames ending at 92 and
//     1,060.
//   - c: head c1, which a discard names, naming pack 43 and segment 62; and
//     head c2, under the key ending in 0, naming pack 41's first frame.
//   - d: deleted; its put named pack 44.
//   - e: a move head taking its content from a put under the key ending in
//     2, which names pack 45.
//   - f: a put naming pack 46 that an edit replaced, so it is no head.
//   - g: two heads whose discards are void, so both are kept; g1 names pack
//     47.
func objectSet() []Entry {
	a, b, c, d := nid(1), nid(2), nid(3), nid(4)
	e, f, g := nid(5), nid(6), nid(7)
	return []Entry{
		in(filePut("a1", a, root, "a.txt", 10, chunks(packEntry("a-1", 0x41, 42, 10), packEntry("a-2", 0x41, 500, 100),
			format.ChunkRef{Location: format.InlineHere, ChunkID: cid("a-3"), PlainLen: 2000}, elsewhereEntry("a-4", 0x61, 6))), 1, 0),
		in(filePut("b1", b, root, "b.txt", 10, chunks(packEntry("b-1", 0x42, 42, 10))), 2, 0),
		in(filePut("b2", b, root, "b.txt", 20, chunks(packEntry("b-2", 0x42, 1000, 20))), 2, 1),
		in(filePut("c1", c, root, "c.txt", 10, chunks(packEntry("c-1", 0x43, 42, 10), elsewhereEntry("c-2", 0x62, 6))), 3, 0),
		underKey(filePut("c2", c, root, "c.txt", 20, chunks(packEntry("a-1", 0x41, 42, 10))), 4, 0, 0),
		in(discard("cx", c, 30, "c1"), 3, 1),
		in(filePut("d1", d, root, "d.txt", 10, chunks(packEntry("d-1", 0x44, 42, 10))), 5, 0),
		in(del("d2", d, 20, "d1"), 5, 1),
		underKey(filePut("e1", e, root, "e.txt", 10, chunks(packEntry("e-1", 0x45, 42, 10))), 6, 0, 2),
		in(move("e2", e, root, "e2.txt", 20, "e1"), 7, 0),
		in(filePut("f1", f, root, "f.txt", 10, chunks(packEntry("f-1", 0x46, 42, 10))), 8, 0),
		in(filePut("f2", f, root, "f.txt", 20, inline("f-2", 3), "f1"), 8, 1),
		in(filePut("g1", g, root, "g.txt", 10, chunks(packEntry("g-1", 0x47, 42, 30))), 9, 0),
		in(filePut("g2", g, root, "g.txt", 20, inline("g-2", 3)), 9, 1),
		in(discard("gx", g, 30, "g1"), 9, 2),
		in(discard("gy", g, 31, "g2"), 9, 3),
	}
}

// eachObjectSnapshot calls check with the fresh merge of entries in every
// order of orders, and with entries merged one per call, spilled after
// each or never.
func eachObjectSnapshot(t *testing.T, entries []Entry, check func(t *testing.T, s *Snapshot)) {
	t.Helper()
	buildEach(t, nil, entries, check)
	for _, spill := range []bool{false, true} {
		t.Run(fmt.Sprintf("merged one by one, spilled %v", spill), func(t *testing.T) {
			check(t, mergeEach(t, spill, entries...))
		})
	}
}

// objectsText writes what Objects gives, one object a line.
func objectsText(s *Snapshot) string {
	var b strings.Builder
	for u := range s.Objects {
		fmt.Fprintf(&b, "%#x %x key %x end %d\n", byte(u.Location), u.Object[:2], u.KeyID[:2], u.End)
	}
	return b.String()
}

// usingText writes what Using(obj) gives, as node/label pairs.
func usingText(s *Snapshot, obj wire.ObjectID) string {
	var out []string
	for _, v := range s.Using(obj) {
		out = append(out, fmt.Sprintf("%x/%s", v.Node[:2], lbl(v.Version)))
	}
	return strings.Join(out, " ")
}

// TestObjectsListsWhatKeptHeadsName checks that Objects gives each pack
// and each location-0x03 segment that a kept head's chunk list names, once,
// in ascending order of location and object id, with the end of the last
// frame a pack's entries name and the key id of their content home (M2
// design 5.7; the slice 4 plan, section 2.6). A move head names what its
// put names, under that put's key. Not listed: what only a head that an
// applied discard names, a deleted node, or a version that is no head
// names; an inline chunk of the head's own segment (location 0x02). When
// two discards make a node's discards void, both heads are kept (F-203),
// and their objects are listed. Entries under two key ids name pack 41,
// which takes the least. Objects stops when fn returns false.
// Rules: F-126.
// Break it by: in Snapshot.eachKeptHead, also pass heads that an applied
// discard names.
func TestObjectsListsWhatKeptHeadsName(t *testing.T) {
	want := strings.Join([]string{
		"0x1 5341 key 4b00 end 640",
		"0x1 5342 key 4b01 end 1060",
		"0x1 5345 key 4b02 end 92",
		"0x1 5347 key 4b01 end 112",
		"0x3 5361 key 4b01 end 0",
	}, "\n") + "\n"
	eachObjectSnapshot(t, objectSet(), func(t *testing.T, s *Snapshot) {
		if got := objectsText(s); got != want {
			t.Errorf("Objects:\n%swant:\n%s", got, want)
		}
		calls := 0
		s.Objects(func(ObjectUse) bool {
			calls++
			return false
		})
		if calls != 1 {
			t.Errorf("Objects called fn %d times after it returned false, want 1", calls)
		}
	})
}

// TestUsingListsKeptHeadsOfObject checks that Using gives the kept heads
// whose chunk lists name an object as a pack or as a location-0x03
// segment, by node and version, in ascending order of node id and version
// id: the versions whose content a missing object holds (M2 design 5.7,
// 1.4). An object that only a discarded head, a deleted node or a version
// that is no head names gives none, as does a content home, which a
// location-0x02 entry does not name, and an id nothing names. So Using
// gives some head exactly for each object Objects lists.
// Rules: F-126.
// Break it by: in Snapshot.Using, match only entries of location 0x01.
func TestUsingListsKeptHeadsOfObject(t *testing.T) {
	want := []struct {
		obj  byte
		uses string
	}{
		{0x41, "4e01/a1 4e03/c2"},
		{0x42, "4e02/b1 4e02/b2"},
		{0x43, ""},
		{0x44, ""},
		{0x45, "4e05/e2"},
		{0x46, ""},
		{0x47, "4e07/g1"},
		{0x61, "4e01/a1"},
		{0x62, ""},
		{1, ""},
		{0xee, ""},
	}
	eachObjectSnapshot(t, objectSet(), func(t *testing.T, s *Snapshot) {
		listed := make(map[wire.ObjectID]bool)
		for u := range s.Objects {
			listed[u.Object] = true
		}
		for _, w := range want {
			id := sid(w.obj)
			got := usingText(s, id)
			if got != w.uses {
				t.Errorf("Using(%x) = %q, want %q", id[:2], got, w.uses)
			}
			if (got != "") != listed[id] {
				t.Errorf("Using(%x) = %q, and Objects lists it: %v", id[:2], got, listed[id])
			}
		}
	})
}

// TestLosingFolders checks that LosingFolders gives the folder nodes with
// a losing placement, a kept head in a group other than the winner's,
// which the tree does not show (F-205; M2-D6): condition M2R-28's
// warn-only fact, in ascending order of node id, exactly the nodes whose
// NodeView has Losing groups. Not losing folders: two moves to one place,
// which are one group; a file node's conflict; a folder whose later put
// names both moves; one whose winner is a move whose content waits, whose
// other group is a conflict head; one whose losing move a discard names;
// and a deleted folder. A merge that ends a folder's losing head takes it
// off the list.
// Rules: F-205.
// Break it by: in Snapshot.LosingFolders, list every folder node with two
// or more heads.
func TestLosingFolders(t *testing.T) {
	f0, f1, f2, n := nid(0x10), nid(0x11), nid(0x12), nid(0x13)
	f3, f4, f6, f7 := nid(0x14), nid(0x15), nid(0x16), nid(0x17)
	entries := []Entry{
		folderPut("F0p", f0, root, "Z", 1), move("F0m1", f0, root, "Y", 10, "F0p"), move("F0m2", f0, root, "X", 20, "F0p"),
		folderPut("F1p", f1, root, "A", 1), move("F1m1", f1, root, "B", 10, "F1p"), move("F1m2", f1, root, "C", 20, "F1p"),
		folderPut("F2p", f2, root, "D", 1), move("F2m1", f2, root, "E", 10, "F2p"), move("F2m2", f2, root, "E", 20, "F2p"),
		filePut("Na", n, root, "n.txt", 10, inline("na", 1)), filePut("Nb", n, root, "n.txt", 20, inline("nb", 1)),
		folderPut("F3p", f3, root, "F", 1), move("F3m1", f3, root, "G", 10, "F3p"), move("F3m2", f3, root, "H", 20, "F3p"),
		folderPut("F3q", f3, root, "H", 30, "F3m1", "F3m2"),
		folderPut("F4q", f4, root, "I", 10), move("F4m", f4, root, "J", 30, "F4-absent"),
		folderPut("F6p", f6, root, "K", 1), move("F6m1", f6, root, "L", 10, "F6p"), move("F6m2", f6, root, "M", 20, "F6p"),
		discard("F6x", f6, 30, "F6m1"),
		folderPut("F7p", f7, root, "N", 1), move("F7m1", f7, root, "O", 10, "F7p"), move("F7m2", f7, root, "P", 20, "F7p"),
		del("F7d", f7, 30, "F7m1", "F7m2"),
	}
	all := []format.NodeID{f0, f1, f2, n, f3, f4, f6, f7}
	check := func(t *testing.T, s *Snapshot, want ...format.NodeID) {
		t.Helper()
		got := s.LosingFolders()
		if !slices.Equal(got, want) {
			t.Errorf("LosingFolders() = %x, want %x", got, want)
		}
		for _, id := range all {
			v, _ := s.Node(id)
			if (len(v.Losing) > 0) != slices.Contains(got, id) {
				t.Errorf("node %x has %d losing groups, and LosingFolders lists it: %v", id[:2], len(v.Losing), slices.Contains(got, id))
			}
		}
	}
	eachObjectSnapshot(t, entries, func(t *testing.T, s *Snapshot) {
		check(t, s, f0, f1)
		ended, _, err := Merge(s, Input{Add: []Entry{folderPut("F1q", f1, root, "C", 40, "F1m1", "F1m2")}})
		if err != nil {
			t.Fatal(err)
		}
		check(t, ended, f0)
		check(t, s, f0, f1)
	})
}

// TestConflictCounts checks that ConflictCounts gives how many nodes
// Conflicts lists, the file nodes with conflict heads, and how many
// LosingFolders lists, the folder nodes with a losing placement (F-205;
// M2-D6; condition M2R-28), without building either list: it allocates
// nothing, so the engine's Status can count both once for each view it
// publishes (the M2 slice 4 plan's sub-step 12, part 12.1; the main Claude
// session's decisions J4 and J24 of 2026-12-15). The set is
// TestLosingFolders' with one more file node: the folders F0 and F1 with a
// losing placement; the file N with one conflict head and the file M with
// two, each counted once; the folder F4, whose winner is a move whose
// content waits, so its other group is a conflict head and it counts with
// the conflicts; and, counted in neither, two moves to one place, which
// are one group, a folder whose later put names both moves, one whose
// losing move a discard names, and a deleted folder. A merge that ends
// F1's losing head, and one that ends N's conflict, each lower their count
// by one, the snapshot merged from keeping its counts.
//
// Rules: F-205.
// Break it by: in Snapshot.ConflictCounts, count a folder node's losing
// placement as a conflict (5 conflicts); or count a node once for each of
// its conflict heads (M counts twice, 4 conflicts).
func TestConflictCounts(t *testing.T) {
	f0, f1, f2, n := nid(0x10), nid(0x11), nid(0x12), nid(0x13)
	f3, f4, f6, f7, m := nid(0x14), nid(0x15), nid(0x16), nid(0x17), nid(0x18)
	entries := []Entry{
		folderPut("F0p", f0, root, "Z", 1), move("F0m1", f0, root, "Y", 10, "F0p"), move("F0m2", f0, root, "X", 20, "F0p"),
		folderPut("F1p", f1, root, "A", 1), move("F1m1", f1, root, "B", 10, "F1p"), move("F1m2", f1, root, "C", 20, "F1p"),
		folderPut("F2p", f2, root, "D", 1), move("F2m1", f2, root, "E", 10, "F2p"), move("F2m2", f2, root, "E", 20, "F2p"),
		filePut("Na", n, root, "n.txt", 10, inline("na", 1)), filePut("Nb", n, root, "n.txt", 20, inline("nb", 1)),
		filePut("Ma", m, root, "m.txt", 10, inline("ma", 1)), filePut("Mb", m, root, "m.txt", 20, inline("mb", 1)),
		filePut("Mc", m, root, "m.txt", 30, inline("mc", 1)),
		folderPut("F3p", f3, root, "F", 1), move("F3m1", f3, root, "G", 10, "F3p"), move("F3m2", f3, root, "H", 20, "F3p"),
		folderPut("F3q", f3, root, "H", 30, "F3m1", "F3m2"),
		folderPut("F4q", f4, root, "I", 10), move("F4m", f4, root, "J", 30, "F4-absent"),
		folderPut("F6p", f6, root, "K", 1), move("F6m1", f6, root, "L", 10, "F6p"), move("F6m2", f6, root, "M", 20, "F6p"),
		discard("F6x", f6, 30, "F6m1"),
		folderPut("F7p", f7, root, "N", 1), move("F7m1", f7, root, "O", 10, "F7p"), move("F7m2", f7, root, "P", 20, "F7p"),
		del("F7d", f7, 30, "F7m1", "F7m2"),
	}
	check := func(t *testing.T, when string, s *Snapshot, conflicts, losing int) {
		t.Helper()
		gotC, gotL := s.ConflictCounts()
		if gotC != conflicts || gotL != losing {
			t.Errorf("%s: ConflictCounts() = %d, %d; want %d conflicts and %d losing folders", when, gotC, gotL, conflicts, losing)
		}
		if c, l := len(s.Conflicts()), len(s.LosingFolders()); gotC != c || gotL != l {
			t.Errorf("%s: ConflictCounts() = %d, %d; Conflicts lists %d nodes and LosingFolders %d", when, gotC, gotL, c, l)
		}
		if a := testing.AllocsPerRun(10, func() { s.ConflictCounts() }); a != 0 {
			t.Errorf("%s: ConflictCounts allocates %v times a call; want none, a count that builds no list", when, a)
		}
	}
	eachObjectSnapshot(t, entries, func(t *testing.T, s *Snapshot) {
		check(t, "the set", s, 3, 2)
		ended, _, err := Merge(s, Input{Add: []Entry{folderPut("F1q", f1, root, "C", 40, "F1m1", "F1m2")}})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "F1's losing head ended", ended, 3, 1)
		both, _, err := Merge(ended, Input{Add: []Entry{filePut("Nc", n, root, "n.txt", 40, inline("nc", 1), "Na", "Nb")}})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "N's conflict ended too", both, 2, 1)
		check(t, "the snapshot merged from", s, 3, 2)
	})
}

// TestScanBlockValidUntilFnReturns checks that the tree keeps nothing of a
// block that Store.Scan hands it once fn returns, as the Scan contract
// says, since the engine's Store passes on state.Log.Scan's buffer, which
// is reused for the next block (the slice 4 plan, section 2.4). The test's
// memStore reuses one buffer the same way and overwrites it after each fn,
// which the test checks first. Then a spill past the Bloom filter's
// capacity (which builds the filter again with a Scan), and a merge that
// removes a spilled segment (which finds the nodes it touches with a
// Scan), must leave a snapshot that answers as the fresh merge of what is
// left does.
// Break it by: in merger.findAffected, keep each block Scan gives and
// decode them all after Scan returns.
func TestScanBlockValidUntilFnReturns(t *testing.T) {
	st := newMemStore()
	refs, err := st.Append([][]byte{[]byte("first block"), []byte("second")})
	if err != nil {
		t.Fatal(err)
	}
	var kept [][]byte
	if err := st.Scan(func(r Ref, b []byte) error {
		kept = append(kept, b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(kept) != len(refs) {
		t.Fatalf("Scan gave %d blocks, want %d", len(kept), len(refs))
	}
	for i, b := range kept {
		if !bytes.Equal(b, bytes.Repeat([]byte{scanScribble}, len(b))) {
			t.Fatalf("block %d holds %q after its fn returned; the memStore must overwrite it", i, b)
		}
	}

	var entries []Entry
	for i := range 1500 {
		n := nid(byte(1 + i%150))
		var bases []string
		if i >= 150 {
			bases = []string{fmt.Sprint("s", i-150)}
		}
		entries = append(entries, in(edit(fmt.Sprint("s", i), n, int64(i), bases...), byte(1+i/300), i%300))
	}
	st = newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: entries})
	if err != nil {
		t.Fatal(err)
	}
	if s.bloom.count <= s.bloom.capacity {
		t.Fatalf("the Bloom filter holds %d ids of %d: the spill would not build it again", s.bloom.count, s.bloom.capacity)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatalf("Spill: %v", err)
	}
	gone, _, err := Merge(s, Input{Remove: []wire.ObjectID{sid(5)}})
	if err != nil {
		t.Fatalf("Merge with a removal: %v", err)
	}
	rest := slices.DeleteFunc(slices.Clone(entries), func(e Entry) bool { return e.Home.Segment == sid(5) })
	// answers renders each node's heads, whether each record is present,
	// and the tree listing.
	answers := func(s *Snapshot) string {
		var b strings.Builder
		for i := range 150 {
			b.WriteString(headSlots(t, s, nid(byte(1+i))) + "\n")
		}
		for _, e := range entries {
			ok, err := s.Present(e.Node, e.Version)
			if err != nil {
				t.Fatalf("Present: %v", err)
			}
			fmt.Fprintf(&b, "%s %v\n", lbl(e.Version), ok)
		}
		return b.String() + canonical(t, s)
	}
	if got, want := answers(gone), answers(fresh(t, rest, nil, nil)); got != want {
		t.Fatalf("after the removal: %s", firstDiff(got, want))
	}
}
