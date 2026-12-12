// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"testing"
	"unsafe"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// Tests of cut 1 of layout section 8: the heads' chunk lists in the
// history, with an entry of each chunk's id prefix in memory.

// twinID returns cid(label) with byte at changed, so that ids made with
// at 8 or above share their first 8 bytes, the prefix memory keeps, and
// differ only in the history.
func twinID(label string, at int) format.ChunkID {
	id := cid(label)
	id[at] ^= 0xff
	return id
}

// packed returns content of one chunk of 10 bytes in pack sid(obj).
func packed(id format.ChunkID, obj byte) content {
	return content{size: 10, chunks: []format.ChunkRef{
		{Location: format.InPack, ChunkID: id, Object: sid(obj), Offset: 42, SealedLen: 50, PlainLen: 10},
	}}
}

// readsOf returns how many times fn read st.
func readsOf(st *memStore, fn func()) int {
	st.mu.Lock()
	before := st.reads
	st.mu.Unlock()
	fn()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.reads - before
}

// TestChunkRowsHoldPrefixes checks the memory cut 1 of layout section 8
// saves: an entry of a head's chunk list keeps in memory the chunk id's
// first 8 bytes, not the whole id, so it takes 24 bytes, and no page of
// the snapshot's chunk rows holds the rest of any id its heads name.
// Break it by: add the other 24 bytes of the chunk id to chunkRow.
func TestChunkRowsHoldPrefixes(t *testing.T) {
	if got := unsafe.Sizeof(chunkRow{}); got != 24 {
		t.Errorf("a chunk row takes %d bytes, want 24", got)
	}
	var entries []Entry
	var ids []format.ChunkID
	for i := range 300 {
		id := cid(fmt.Sprint("prefix only ", i))
		ids = append(ids, id)
		entries = append(entries, filePut(fmt.Sprint("p", i), nid(byte(i)), root, fmt.Sprint("f", i), 1, packed(id, byte(i))))
	}
	s := build(t, nil, entries...)
	size := int(unsafe.Sizeof(chunkRow{}))
	var mem []byte
	for _, pg := range s.chunks.pages {
		mem = append(mem, unsafe.Slice((*byte)(unsafe.Pointer(&pg[0])), pageRows*size)...)
	}
	for _, id := range ids {
		if bytes.Contains(mem, id[8:]) {
			t.Fatalf("the chunk rows hold the last 24 bytes of chunk id %x", id[:8])
		}
	}
}

// TestChunkHitReadsOneBlock checks cut 1 of layout section 8: Chunk, the
// dedup lookup (M2 design 3.4), finds a head's entry by its id's first 8
// bytes in memory and confirms the whole id in the one block that holds
// the row whose chunk list the head takes, so a hit reads exactly one
// block of the Store, even when that row is in the oldest of the node's
// blocks; a chunk that no head names reads none. Heads reads that one
// block too for the head's chunk list, which the engine's Entry gives (M2
// design 5.7). Both hold with the rows in the Store, with new rows in the
// overlay, which takes no read, after Spill appends them, and after a
// cache round trip.
// Rules: F-126.
// Break it by: in Spill, leave each head's content reference as it was,
// naming an overlay block that the spill empties.
func TestChunkHitReadsOneBlock(t *testing.T) {
	a, b := nid(1), nid(2)
	x, y := cid("deep"), cid("new")
	// The head of a is the last of 2,500 moves of one put, so the put's
	// row, which holds the chunk list, is in the oldest of a's 3 blocks.
	entries := []Entry{in(filePut("a0", a, root, "a", 1, packed(x, 40)), 2, 0)}
	for k := 1; k <= 2500; k++ {
		entries = append(entries, in(move(fmt.Sprint("am", k), a, root, fmt.Sprint("a", k), int64(1+k), prevMove(k)), byte(3+k%200), k/200))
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
	wantX := Location{Location: format.InPack, Object: sid(40), Offset: 42, SealedLen: 50, PlainLen: 10, KeyID: home(2, 0).KeyID}
	wantY := Location{Location: format.InPack, Object: sid(41), Offset: 42, SealedLen: 50, PlainLen: 10, KeyID: home(1, 0).KeyID}
	hit := func(t *testing.T, s *Snapshot, id format.ChunkID, want Location, wantReads int) {
		t.Helper()
		var got Location
		var ok bool
		var err error
		if reads := readsOf(st, func() { got, ok, err = s.Chunk(id) }); reads != wantReads {
			t.Errorf("Chunk(%x) read %d blocks, want %d", id[:4], reads, wantReads)
		}
		if err != nil || !ok || got != want {
			t.Errorf("Chunk(%x) = %+v %v %v, want %+v", id[:4], got, ok, err, want)
		}
	}
	heads := func(t *testing.T, s *Snapshot, n format.NodeID, id format.ChunkID, wantReads int) {
		t.Helper()
		var hs []Head
		var err error
		if reads := readsOf(st, func() { hs, err = s.Heads(n) }); reads != wantReads {
			t.Errorf("Heads(%x) read %d blocks, want %d", n[:2], reads, wantReads)
		}
		if err != nil || len(hs) != 1 || len(hs[0].Chunks) != 1 || hs[0].Chunks[0].ChunkID != id {
			t.Errorf("Heads(%x) = %+v, %v; want one head whose chunk list names %x", n[:2], hs, err, id[:4])
		}
	}
	miss := func(t *testing.T, s *Snapshot) {
		t.Helper()
		var ok bool
		var err error
		if reads := readsOf(st, func() { _, ok, err = s.Chunk(cid("no head names this")) }); reads != 0 || ok || err != nil {
			t.Errorf("Chunk of an id no head names: %v %v, %d reads; want not found and no read", ok, err, reads)
		}
	}

	t.Run("store", func(t *testing.T) {
		hit(t, s, x, wantX, 1)
		heads(t, s, a, x, 1)
		miss(t, s)
	})
	next, _, err := Merge(s, Input{Add: []Entry{filePut("b0", b, root, "b", 1, packed(y, 41))}})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("overlay", func(t *testing.T) {
		hit(t, next, y, wantY, 0)
		heads(t, next, b, y, 0)
		hit(t, next, x, wantX, 1)
	})
	spilled, err := next.Spill()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("spilled", func(t *testing.T) {
		hit(t, spilled, y, wantY, 1)
		heads(t, spilled, b, y, 1)
		hit(t, spilled, x, wantX, 1)
	})
	t.Run("decoded", func(t *testing.T) {
		var buf bytes.Buffer
		if err := next.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
			t.Fatal(err)
		}
		d, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
		if err != nil {
			t.Fatal(err)
		}
		hit(t, d, y, wantY, 0)
		hit(t, d, x, wantX, 1)
		heads(t, d, a, x, 1)
		miss(t, d)
	})
}

// prevMove returns the label of the version move k of TestChunkHitReadsOneBlock
// names: the put, or the move before.
func prevMove(k int) string {
	if k == 1 {
		return "a0"
	}
	return fmt.Sprint("am", k-1)
}

// TestChunkPrefixTwins checks that a chunk id that shares its first 8
// bytes with another, the part memory keeps (cut 1 of layout section 8),
// never gives a wrong dedup (M2 design 3.4): Chunk answers with the
// location of a head whose chunk list names the whole id, read from that
// head's block, and not with a twin's, even when the twin's location
// sorts first; and an id that only shares the prefix is not found. It
// holds for heads in the Store, in the overlay and after a round trip.
// Rules: F-126.
// Break it by: in Snapshot.Chunk, take an entry whose 8-byte prefix
// matches without comparing the whole id read from its block.
func TestChunkPrefixTwins(t *testing.T) {
	a, b := nid(1), nid(2)
	x1, x2, x3 := cid("twin"), twinID("twin", 31), twinID("twin", 8)
	put := func(v string, n format.NodeID, id format.ChunkID, obj byte) Entry {
		return in(filePut(v, n, root, v, 1, packed(id, obj)), obj, 0)
	}
	// b's entry names pack 40, which sorts before a's pack 41.
	entries := []Entry{put("a0", a, x1, 41), put("b0", b, x2, 40)}
	want := map[format.ChunkID]Location{
		x1: {Location: format.InPack, Object: sid(41), Offset: 42, SealedLen: 50, PlainLen: 10, KeyID: home(41, 0).KeyID},
		x2: {Location: format.InPack, Object: sid(40), Offset: 42, SealedLen: 50, PlainLen: 10, KeyID: home(40, 0).KeyID},
	}
	check := func(t *testing.T, s *Snapshot) {
		t.Helper()
		for _, id := range []format.ChunkID{x1, x2} {
			if got, ok, err := s.Chunk(id); err != nil || !ok || got != want[id] {
				t.Errorf("Chunk(%x...%x) = %+v %v %v, want %+v", id[:2], id[31], got, ok, err, want[id])
			}
		}
		if got, ok, err := s.Chunk(x3); err != nil || ok {
			t.Errorf("Chunk of an id that only shares the prefix = %+v %v %v, want not found", got, ok, err)
		}
	}
	t.Run("built", func(t *testing.T) { check(t, build(t, nil, entries...)) })
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			u := newRunner(t, mode, uint64(mode))
			for _, e := range entries {
				u.merge(step{add: []Entry{e}})
			}
			check(t, u.s)
			check(t, u.roundTrip(u.s))
		})
	}
}

// TestGroupsTellPrefixTwinsApart checks the group key (F-204) when chunk
// ids share their first 8 bytes, the part memory keeps (cut 1 of layout
// section 8): two heads at one place whose chunk lists differ only after
// that prefix are two groups, and heads whose lists are equal, at other
// locations, are one; whether the heads come in one fresh merge, one by
// one on the fast path beside heads in memory, after spills or round
// trips, or with a discard of one of them. Every query answers as the
// fresh merge does. A new head whose list ties with heads in memory on the
// prefix reads at most one block for each group of them; a discard, which
// adds no head, reads none.
// Rules: F-204.
// Break it by: in deriving.classes, compare chunk ids by their first 8
// bytes only.
func TestGroupsTellPrefixTwinsApart(t *testing.T) {
	a := nid(1)
	x1, x2 := cid("group twin"), twinID("group twin", 20)
	same := func(v string, w int64, seg byte, c content) Entry {
		return in(filePut(v, a, root, "f.txt", w, c), seg, 0)
	}
	at := func(obj byte, off uint64) content {
		c := packed(x1, obj)
		c.chunks[0].Offset = off
		return c
	}
	// g1, g3 and g4 hold x1 at three places, g2 its twin x2; none names
	// another, so each is a head, and each comes on the fast path.
	entries := []Entry{
		same("g1", 10, 2, at(40, 42)),
		same("g2", 20, 3, packed(x2, 40)),
		same("g3", 30, 4, at(77, 4096)),
		same("g4", 40, 5, at(78, 100)),
	}
	maxReads := map[string]int{"g1": 0, "g2": 1, "g3": 2, "g4": 2}
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		wantHeads(t, s, a, "g1:winner-member g2:conflict g3:winner-member g4:winner")
		if got := labels(s.Group(vid("g1"))); got != "g1 g3 g4" {
			t.Errorf("Group(g1) = %q, want %q", got, "g1 g3 g4")
		}
	})
	want := build(t, nil, entries...)
	nodes := []format.NodeID{a}
	for mode, name := range modeNames {
		t.Run(name, func(t *testing.T) {
			u := newRunner(t, mode, 7)
			for _, e := range entries {
				if reads := readsOf(u.st, func() { u.merge(step{add: []Entry{e}}) }); reads > maxReads[lbl(e.Version)] {
					t.Errorf("merging %s read %d blocks, want at most %d", lbl(e.Version), reads, maxReads[lbl(e.Version)])
				}
			}
			wantHeads(t, u.s, a, "g1:winner-member g2:conflict g3:winner-member g4:winner")
			if got, w := everything(t, u.s, u.all, nodes), everything(t, want, entries, nodes); got != w {
				t.Fatalf("answers:\n%s\nwant:\n%s", got, w)
			}
			d := in(discard("dx", a, 50, "g2"), 6, 0)
			if reads := readsOf(u.st, func() { u.merge(step{add: []Entry{d}}) }); reads != 0 {
				t.Errorf("merging a discard of g2 read %d blocks, want none", reads)
			}
			all := append(append([]Entry(nil), entries...), d)
			if got, w := everything(t, u.s, u.all, nodes), everything(t, build(t, nil, all...), all, nodes); got != w {
				t.Fatalf("after a discard of g2, answers:\n%s\nwant:\n%s", got, w)
			}
			wantHeads(t, u.s, a, "g1:winner-member g2:discarded g3:winner-member g4:winner")
		})
	}
}

// TestSpillGivesHeadsTheirBlocks checks that Spill, which appends the
// overlay's rows to the Store, gives each head whose chunk list was in the
// overlay the Store block its row went to (layout section 8, cut 1): here
// node c's 1,101 new rows go to two blocks, and one head's row to the
// second. Afterwards Heads reads one block for each head and Chunk one for
// a hit, each giving the list the head took, also after a round trip.
// Rules: F-126.
// Break it by: in Snapshot.movedHeads, send every head to the first of its
// node's new blocks.
func TestSpillGivesHeadsTheirBlocks(t *testing.T) {
	c := nid(3)
	ya, yb := cid("spill a"), cid("spill b")
	// The line b0, b1, ... and the head a0 in one merge: a0 is the last
	// row of the overlay's older block, so the spill puts it in c's
	// second new block (readOverlay reads the newer block first).
	var add []Entry
	put := func(k int, id format.ChunkID) Entry {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint("b", k-1)}
		}
		return in(filePut(fmt.Sprint("b", k), c, root, "b.txt", int64(10+k), packed(id, 50), bases...), byte(1+k%200), k/200)
	}
	for k := range 1023 {
		add = append(add, put(k, cid(fmt.Sprint("line ", k))))
	}
	add = append(add, in(filePut("a0", c, root, "a.txt", 5, packed(ya, 51)), 201, 0))
	for k := 1023; k < 1100; k++ {
		id := cid(fmt.Sprint("line ", k))
		if k == 1099 {
			id = yb
		}
		add = append(add, put(k, id))
	}
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: add})
	if err != nil {
		t.Fatal(err)
	}
	if s.ov.blocks.len() != 2 {
		t.Fatalf("the merge put %d blocks in the overlay, want 2", s.ov.blocks.len())
	}
	spilled, err := s.Spill()
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, s *Snapshot) {
		t.Helper()
		var hs []Head
		if reads := readsOf(st, func() { hs, err = s.Heads(c) }); reads != 2 || err != nil {
			t.Fatalf("Heads read %d blocks, %v; want 2, one for each head", reads, err)
		}
		got := make(map[string]format.ChunkID)
		for _, h := range hs {
			if len(h.Chunks) != 1 {
				t.Fatalf("head %s has %d chunks, want 1", lbl(h.ID), len(h.Chunks))
			}
			got[lbl(h.ID)] = h.Chunks[0].ChunkID
		}
		if got["a0"] != ya || got["b1099"] != yb || len(got) != 2 {
			t.Fatalf("heads' chunk lists: %x, want a0's %x and b1099's %x", got, ya[:4], yb[:4])
		}
		for id, obj := range map[format.ChunkID]byte{ya: 51, yb: 50} {
			var ok bool
			var l Location
			if reads := readsOf(st, func() { l, ok, err = s.Chunk(id) }); reads != 1 || err != nil || !ok || l.Object != sid(obj) {
				t.Errorf("Chunk(%x) = %+v %v %v after %d reads; want pack %d after 1", id[:4], l, ok, err, reads, obj)
			}
		}
	}
	check(t, spilled)
	var buf bytes.Buffer
	if err := spilled.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	d, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
	if err != nil {
		t.Fatal(err)
	}
	check(t, d)
}
