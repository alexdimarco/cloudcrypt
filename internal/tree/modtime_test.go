// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// Tests of cut 5 of layout section 8: the heads' modified times in the
// history, read from the block that holds the row of the put whose content
// a head takes. The other tests' helpers give a put a modified time equal
// to its written time; these give each put a time of its own, so that a
// head showing another row's time, or a written time, is seen.

// modifiedAt returns e, a put, with its modified time set to m.
func modifiedAt(e Entry, m int64) Entry {
	e.Modified = m
	return e
}

// TestHeadRowsHoldNoModifiedTime checks the memory cut 5 of layout section
// 8 saves: a head row keeps no modified time, which the row of the put
// whose content the head takes holds in the history, so it takes 88
// bytes, and no page of the snapshot's head rows holds the modified time
// of any of its heads, a file's, a folder's or a move's, which is its
// put's. Heads still shows each of them.
// Break it by: give headRow a modified field again, which headRowFor sets
// from the row the head's content comes from.
func TestHeadRowsHoldNoModifiedTime(t *testing.T) {
	if got := unsafe.Sizeof(headRow{}); got != 88 {
		t.Errorf("a head row takes %d bytes, want 88", got)
	}
	var entries []Entry
	var nodes []format.NodeID
	var times []int64
	for i := range 300 {
		n := format.NodeID{0x4d, byte(i >> 8), byte(i)}
		v := fmt.Sprint("mt", i)
		// A time no other field of a head row holds: "MODI", the head's
		// number, "ED".
		m := int64(0x4d4f444900004544) | int64(i)<<16
		var e Entry
		switch i % 3 {
		case 0:
			e = filePut(v, n, root, v, int64(i+1), packed(cid(v), byte(i)))
		case 1:
			e = folderPut(v, n, root, v, int64(i+1))
		default:
			// An empty file, moved: the head is the move.
			e = filePut(v, n, root, v, int64(i+1), content{})
			entries = append(entries, move(v+"m", n, root, v+".moved", int64(i+2), v))
		}
		entries = append(entries, modifiedAt(e, m))
		nodes = append(nodes, n)
		times = append(times, m)
	}
	s := build(t, nil, entries...)
	size := int(unsafe.Sizeof(headRow{}))
	var mem []byte
	for _, pg := range s.heads.pages {
		mem = append(mem, unsafe.Slice((*byte)(unsafe.Pointer(&pg[0])), pageRows*size)...)
	}
	for _, m := range times {
		for _, b := range [][]byte{binary.LittleEndian.AppendUint64(nil, uint64(m)), binary.BigEndian.AppendUint64(nil, uint64(m))} {
			if bytes.Contains(mem, b) {
				t.Fatalf("the head rows hold the modified time %#x", m)
			}
		}
	}
	for i := range 3 {
		hs, err := s.Heads(nodes[i])
		if err != nil || len(hs) != 1 || hs[0].Modified != times[i] {
			t.Errorf("Heads of node %d: %+v, %v; want one head modified at %#x", i, hs, err, times[i])
		}
	}
}

// TestHeadsReadTheirModifiedTime checks cut 5 of layout section 8: Heads
// gives each head with content the modified time of the put whose content
// it takes, read from the one block that holds that put's row, the block a
// head with a chunk list reads for its list (cut 1). So the head of a
// folder or of an empty file, which has no chunk list, now reads that
// block too; a move head shows its put's modified time, not its own
// written time; a discarded head shows its own; and a delete head and a
// head whose content waits show none and read nothing for it. A node's
// heads read one block for each block their content rows are in, and none
// for rows in the overlay: with the rows in the Store, in the overlay,
// after Spill gives each head whose row it appends its Store block, and
// after a cache round trip of each.
// Break it by: in storeNode, give a content block only to a head with a
// chunk list, as before cut 5.
func TestHeadsReadTheirModifiedTime(t *testing.T) {
	F, E, P, G, Q, D, X, Z, H := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6), nid(7), nid(8), nid(9)
	entries := []Entry{
		modifiedAt(folderPut("f0", F, root, "F", 10), 7010),
		modifiedAt(filePut("e0", E, root, "e.txt", 20, content{}), 7020),
		modifiedAt(filePut("p0", P, root, "p.txt", 30, packed(cid("p0"), 40)), 7030),
		modifiedAt(folderPut("g0", G, root, "G", 40), 7040),
		move("g1", G, F, "G", 41, "g0"),
		modifiedAt(filePut("q0", Q, root, "q.txt", 50, packed(cid("q0"), 41)), 7050),
		move("q1", Q, F, "q.txt", 51, "q0"),
		modifiedAt(filePut("d1", D, root, "d.txt", 60, packed(cid("d1"), 42)), 7061),
		modifiedAt(filePut("d2", D, root, "d.txt", 61, packed(cid("d2"), 42)), 7062),
		discard("dx", D, 62, "d1"),
		modifiedAt(filePut("x0", X, root, "x.txt", 70, packed(cid("x0"), 43)), 7070),
		del("xd", X, 71, "xd absent"),
		modifiedAt(filePut("z0", Z, root, "z.txt", 80, packed(cid("z0"), 44)), 7080),
		move("zm", Z, root, "z.txt", 81, "absent"),
	}
	more := []Entry{
		modifiedAt(folderPut("h0", H, root, "H", 90), 7090),
		modifiedAt(folderPut("f1", F, root, "F", 91), 7091),
	}
	// Each head's modified time: 0 for a delete head and for a head whose
	// content waits.
	want := map[string]int64{
		"f0": 7010, "f1": 7091, "e0": 7020, "p0": 7030, "g1": 7040, "q1": 7050, "d1": 7061, "d2": 7062,
		"x0": 7070, "xd": 0, "z0": 7080, "zm": 0, "h0": 7090,
	}
	st := newMemStore()
	bld := NewBuilder(st)
	if err := bld.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// check asks for the heads of each node of heads, which are given as
	// their labels, and wants the blocks reads gives.
	check := func(t *testing.T, s *Snapshot, heads map[format.NodeID]string, reads map[format.NodeID]int) {
		t.Helper()
		for n, labelsWant := range heads {
			var hs []Head
			var err error
			got := readsOf(st, func() { hs, err = s.Heads(n) })
			if err != nil || got != reads[n] {
				t.Errorf("Heads(%x) read %d blocks, %v; want %d", n[:2], got, err, reads[n])
			}
			var ls []string
			for _, h := range hs {
				ls = append(ls, lbl(h.ID))
				if h.Modified != want[lbl(h.ID)] {
					t.Errorf("head %s: modified %d, want %d", lbl(h.ID), h.Modified, want[lbl(h.ID)])
				}
			}
			slices.Sort(ls)
			if strings.Join(ls, " ") != labelsWant {
				t.Errorf("heads of node %x: %q, want %q", n[:2], strings.Join(ls, " "), labelsWant)
			}
		}
	}
	roundTrip := func(t *testing.T, s *Snapshot) *Snapshot {
		t.Helper()
		var buf bytes.Buffer
		if err := s.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
			t.Fatal(err)
		}
		d, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	heads := map[format.NodeID]string{
		F: "f0", E: "e0", P: "p0", G: "g1", Q: "q1", D: "d1 d2", X: "x0 xd", Z: "z0 zm",
	}
	one := map[format.NodeID]int{F: 1, E: 1, P: 1, G: 1, Q: 1, D: 1, X: 1, Z: 1}
	t.Run("store", func(t *testing.T) {
		check(t, s, heads, one)
		check(t, roundTrip(t, s), heads, one)
	})

	next, _, err := Merge(s, Input{Add: more})
	if err != nil {
		t.Fatal(err)
	}
	heads[F], heads[H] = "f0 f1", "h0"
	t.Run("overlay", func(t *testing.T) {
		reads := map[format.NodeID]int{F: 1, E: 1, G: 1, H: 0, D: 1, X: 1, Z: 1, P: 1, Q: 1}
		check(t, next, heads, reads)
		check(t, roundTrip(t, next), heads, reads)
	})
	spilled, err := next.Spill()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("spilled", func(t *testing.T) {
		reads := map[format.NodeID]int{F: 2, E: 1, G: 1, H: 1, D: 1, X: 1, Z: 1, P: 1, Q: 1}
		check(t, spilled, heads, reads)
		check(t, roundTrip(t, spilled), heads, reads)
	})
}

// TestFastPathGivesContentBlocks checks that a head the fast path derives
// from the heads in memory names the block that holds the row of the put
// its content comes from (layout section 8, cut 5), when that put is a
// head with no chunk list, a folder or an empty file, or the put a move
// head in memory takes its content from: a move whose base is such a head
// merges reading nothing, and Heads then gives the put's modified time,
// read from the one block that holds its row.
// Break it by: in Snapshot.headContent, place a seeded row in its head's
// block only when the head has a chunk list.
func TestFastPathGivesContentBlocks(t *testing.T) {
	G, E := nid(1), nid(2)
	st := newMemStore()
	bld := NewBuilder(st)
	if err := bld.Add([]Entry{
		modifiedAt(folderPut("g0", G, root, "G", 10), 7010),
		modifiedAt(filePut("e0", E, root, "e.txt", 20, content{}), 7020),
	}); err != nil {
		t.Fatal(err)
	}
	s, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	steps := [][]Entry{
		{move("g1", G, root, "G1", 11, "g0"), move("e1", E, root, "e1.txt", 21, "e0")},
		{move("g2", G, root, "G2", 12, "g1"), move("e2", E, root, "e2.txt", 22, "e1")},
	}
	for i, add := range steps {
		var next *Snapshot
		if reads := readsOf(st, func() { next, _, err = Merge(s, Input{Add: add}) }); err != nil || reads != 0 {
			t.Fatalf("merging step %d read %d blocks, %v; want the fast path, which reads none", i, reads, err)
		}
		s = next
		for n, m := range map[format.NodeID]int64{G: 7010, E: 7020} {
			var hs []Head
			reads := readsOf(st, func() { hs, err = s.Heads(n) })
			if err != nil || reads != 1 || len(hs) != 1 || hs[0].Modified != m {
				var got []string
				for _, h := range hs {
					got = append(got, fmt.Sprintf("%s modified at %d", lbl(h.ID), h.Modified))
				}
				t.Errorf("after step %d, Heads(%x) = %q, %v after %d reads; want one head modified at %d after 1", i, n[:2], got, err, reads, m)
			}
		}
	}
}

// TestHeadsRefuseAWrongContentBlock checks that Heads takes a head's
// modified time only from the row of the put whose content the head
// takes, found by its version id and Home in the block the head's content
// reference names (layout section 8, cut 5): a reference that names
// another block of the node's, which Decode cannot tell from the right one
// since it reads no block, gives an error wrapping ErrStore, never another
// version's modified time, before and after a cache round trip. So does a
// reference to another node's block, the case cut 5 took out of
// TestCacheDecodeRefusals (finding
// cuts-memory-tests/tests/cut5-replaced-case-unpinned): a folder's head
// and an empty file's head each given a file's content block, after a
// round trip, after a move of the node on the fast path, whose head takes
// the put's content and so the same block, and after a spill and a second
// round trip. Three guards each refuse those: the block decoder's check of
// the block's node, the search for the put's version id and Home, and the
// comparison with what memory keeps of the head.
// Break it by: in blockReads.content, take the block's first put row
// without comparing its version id and Home; for another node's block,
// also decode the block whatever node it holds (decodeAnyBlock) and leave
// out readContent's comparison with what memory keeps of the head.
func TestHeadsRefuseAWrongContentBlock(t *testing.T) {
	F := nid(1)
	st := newMemStore()
	s := Empty(st)
	var err error
	// f0 and f1 are two heads of folder F, at two places, in two blocks.
	for _, e := range []Entry{
		modifiedAt(folderPut("f0", F, root, "F", 10), 7010),
		modifiedAt(folderPut("f1", F, root, "F1", 11), 7011),
	} {
		if s, _, err = Merge(s, Input{Add: []Entry{e}}); err != nil {
			t.Fatal(err)
		}
		if s, err = s.Spill(); err != nil {
			t.Fatal(err)
		}
	}
	if hs, err := s.Heads(F); err != nil || len(hs) != 2 || hs[0].Modified+hs[1].Modified != 7010+7011 {
		t.Fatalf("Heads(F) = %+v, %v; want f0 and f1 with their modified times", hs, err)
	}
	r, _ := s.nodeRowOf(F)
	var h0, h1 uint32
	for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
		switch s.heads.at(h).id {
		case vid("f0"):
			h0 = h
		case vid("f1"):
			h1 = h
		}
	}
	if h0 == 0 || h1 == 0 || *s.crefs.at(h0) == *s.crefs.at(h1) {
		t.Fatalf("the heads of F: rows %d and %d, want two in blocks of their own", h0, h1)
	}
	c := corrupt(s)
	*c.crefs.mut(h0) = *c.crefs.at(h1)
	refused := func(t *testing.T, s *Snapshot) {
		t.Helper()
		hs, err := s.Heads(F)
		if !errors.Is(err, ErrStore) || !errors.Is(err, errBlockContent) {
			var got []string
			for _, h := range hs {
				got = append(got, fmt.Sprintf("%s modified at %d", lbl(h.ID), h.Modified))
			}
			t.Errorf("Heads(F) with f0's content block naming f1's = %q, %v; want an error wrapping ErrStore", got, err)
		}
	}
	refused(t, c)
	var buf bytes.Buffer
	if err := c.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	d, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
	if err != nil {
		t.Fatalf("Decode: %v; it reads no block, so it cannot refuse this", err)
	}
	refused(t, d)

	// Another node's block: file f's, given to folder G's head and to
	// empty file e's.
	G, f, e := nid(2), nid(3), nid(4)
	s2, st2 := spilled(t,
		in(folderPut("g0", G, root, "G", 20), 1, 0),
		in(filePut("f0", f, root, "f.txt", 21, inline("f0", 5)), 2, 0),
		in(filePut("e0", e, root, "e.txt", 22, content{}), 3, 0),
	)
	headOf := func(s *Snapshot, n format.NodeID) uint32 {
		r, ok := s.nodeRowOf(n)
		if !ok {
			t.Fatalf("no node row of %x", n[:2])
		}
		return s.nodes.at(r).head
	}
	for _, tc := range []struct {
		name string
		node format.NodeID
		put  string
	}{{"the folder's head", G, "g0"}, {"the empty file's head", e, "e0"}} {
		t.Run(tc.name, func(t *testing.T) {
			refusedOf := func(what string, s *Snapshot) {
				t.Helper()
				if hs, err := s.Heads(tc.node); !errors.Is(err, ErrStore) {
					t.Errorf("%s: Heads = %d heads, %v; want an error wrapping ErrStore", what, len(hs), err)
				}
			}
			c := corrupt(s2)
			*c.crefs.mut(headOf(c, tc.node)) = *c.crefs.at(headOf(c, f))
			refusedOf("given another node's block", c)
			d, err := damagedRoundTrip(t, c, st2)
			if err != nil {
				t.Fatalf("Decode: %v; it reads no block, so it cannot refuse this", err)
			}
			refusedOf("after a round trip", d)
			var next *Snapshot
			mv := in(move("mv of "+tc.put, tc.node, root, "moved", 30, tc.put), 4, 0)
			fast, slow := pathsDuring(func() { next, _, err = Merge(d, Input{Add: []Entry{mv}}) })
			if err != nil || fast != 1 || slow != 0 {
				t.Fatalf("the merge of a move: %v, %d nodes on the fast path and %d on the slow; want the fast path", err, fast, slow)
			}
			if h := headOf(next, tc.node); next.heads.at(h).kind() != format.KindMove || *next.crefs.at(h) != *next.crefs.at(headOf(next, f)) {
				t.Fatal("after the move, the node's head is no move that names the file's block")
			}
			refusedOf("after a move on the fast path", next)
			sp, err := next.Spill()
			if err != nil {
				t.Fatal(err)
			}
			refusedOf("after a spill", sp)
			d2, err := damagedRoundTrip(t, sp, st2)
			if err != nil {
				t.Fatalf("Decode after the spill: %v", err)
			}
			refusedOf("after a spill and a second round trip", d2)
		})
	}
}
