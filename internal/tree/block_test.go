// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// rowFacts is what a row holds, with its table numbers resolved, for
// comparing rows of two rowSets.
type rowFacts struct {
	Kind     format.RecordKind
	NodeKind format.NodeKind
	Exec     bool
	ID       format.VersionID
	Written  int64
	Modified int64
	Size     uint64
	Seg      uint32
	Index    uint32
	Parent   format.NodeID
	Name     string
	Refs     []format.VersionID
	Chunks   []format.ChunkRef
}

func factsOf(rs *rowSet, r *row) rowFacts {
	f := rowFacts{
		Kind: r.kind, NodeKind: r.nodeKind, Exec: r.exec, ID: r.id, Written: r.written,
		Modified: r.modified, Size: r.size, Seg: r.seg, Index: r.index,
		Refs: append([]format.VersionID(nil), rs.refs(r)...), Chunks: rs.chunkRefs(r),
	}
	if hasPlacement(r.kind) {
		f.Parent, f.Name = rs.parents[r.parent], rs.names[r.name]
	}
	return f
}

// blockEntries are entries of every kind a row holds, for node n.
func blockEntries(n format.NodeID) []Entry {
	c := content{size: 30, exec: true, chunks: []format.ChunkRef{
		{Location: format.InPack, ChunkID: cid("1"), Object: sid(40), Offset: 1 << 20, SealedLen: 10 + sealOverhead, PlainLen: 10},
		{Location: format.InlineHere, ChunkID: cid("2"), PlainLen: 10},
		{Location: format.InlineElsewhere, ChunkID: cid("3"), Object: sid(41), PlainLen: 10},
	}}
	file := filePut("put", n, nid(70), "file.txt", -5, c, "b1", "b2")
	file.Modified = 1<<62 + 7
	return []Entry{
		file,
		folderPut("folder", n, root, "dir", 6, "put"),
		move("move", n, nid(70), "renamed", 7, "folder"),
		del("delete", n, 8, "move", "b3"),
		discard("discard", n, 9, "put"),
		filePut("empty", n, nid(70), "file.txt", 10, content{}),
	}
}

// TestBlockRoundTrip checks that a block gives back every row it was made
// from, of every kind, with its parents, names and objects resolved through
// the block's tables (layout 2.4), and that a node's rows past 1,024, or
// past 2 MiB, start another block.
// Break it by: in encodeBlock, leave out a folder put's modified time.
func TestBlockRoundTrip(t *testing.T) {
	n := nid(1)
	var rs rowSet
	entries := blockEntries(n)
	for i := range entries {
		entries[i].Home = home(1, i)
		rs.addEntry(&entries[i], 3, 0)
	}
	idx := make([]int, rs.len())
	for i := range idx {
		idx[i] = i
	}
	blocks, err := encodeBlocks(n, &rs, idx)
	if err != nil || len(blocks) != 1 {
		t.Fatalf("encodeBlocks: %d blocks, %v; want 1", len(blocks), err)
	}
	var out rowSet
	prev, err := decodeBlock(blocks[0], n, Ref{Off: 1000, Len: uint32(len(blocks[0]))}, 4, &out)
	if err != nil || prev != (Ref{}) {
		t.Fatalf("decodeBlock: previous %+v, %v; want none", prev, err)
	}
	if out.len() != rs.len() {
		t.Fatalf("got %d rows, want %d", out.len(), rs.len())
	}
	for i := range rs.len() {
		if got, want := factsOf(&out, out.row(i)), factsOf(&rs, rs.row(i)); !reflect.DeepEqual(got, want) {
			t.Errorf("row %d:\ngot  %+v\nwant %+v", i, got, want)
		}
	}

	// 2,000 small rows make two blocks, 1,024 rows and the rest.
	var many rowSet
	for i := range 2000 {
		e := del("d", n, int64(i), "x")
		many.addEntry(&e, 0, 0)
	}
	idx = make([]int, many.len())
	for i := range idx {
		idx[i] = i
	}
	if blocks, err := encodeBlocks(n, &many, idx); err != nil || len(blocks) != 2 || blocks[0][blockPrevAt+8] != 0x80 {
		t.Errorf("2,000 rows: %d blocks, %v; want 2, the first of 1,024 rows", len(blocks), err)
	}
	// Rows of 31,000 chunk entries, about 1.05 MB each, pass 2 MiB two at
	// a time.
	big := content{size: 31000}
	for i := range 31000 {
		big.chunks = append(big.chunks, format.ChunkRef{Location: format.InlineHere, ChunkID: cid(string(rune(i))), PlainLen: 1})
	}
	var large rowSet
	for range 3 {
		e := filePut("big", n, root, "big", 1, big)
		if err := checkEntry(&e); err != nil {
			t.Fatalf("checkEntry: %v", err)
		}
		large.addEntry(&e, 0, 0)
	}
	blocks, err = encodeBlocks(n, &large, []int{0, 1, 2})
	if err != nil || len(blocks) != 3 {
		t.Fatalf("3 rows of 1.05 MB: %d blocks, %v; want 3", len(blocks), err)
	}
	for _, b := range blocks {
		if len(b) > MaxBlock {
			t.Errorf("a block of %d bytes, over MaxBlock", len(b))
		}
	}
}

// assemble writes a block from its parts, as encodeBlock lays it out, so a
// test can put any number anywhere.
func assemble(n format.NodeID, prev uint64, nrows int, parents []format.NodeID, names []string, objects int, rows ...[]byte) []byte {
	b := append([]byte(blockMagic), blockVersion)
	b = append(b, n[:]...)
	b = binary.BigEndian.AppendUint64(b, prev)
	b = binary.AppendUvarint(b, uint64(nrows))
	b = binary.AppendUvarint(b, uint64(len(parents)))
	for _, p := range parents {
		b = append(b, p[:]...)
	}
	b = binary.AppendUvarint(b, uint64(len(names)))
	for _, s := range names {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	b = binary.AppendUvarint(b, uint64(objects))
	for i := range objects {
		o := sid(byte(i))
		b = append(b, o[:]...)
	}
	for _, r := range rows {
		b = append(b, r...)
	}
	return b
}

// moveRow writes a move row naming parent and name numbers, with one base,
// read from segment row seg.
func moveRow(parent, name, seg uint64) []byte {
	id := vid("raw move")
	b := append([]byte{byte(format.KindMove), 0}, id[:]...)
	b = binary.BigEndian.AppendUint64(b, 7)
	b = binary.AppendUvarint(b, parent)
	b = binary.AppendUvarint(b, name)
	b = binary.AppendUvarint(b, 1)
	base := vid("raw base")
	b = append(b, base[:]...)
	b = binary.AppendUvarint(b, seg)
	return binary.AppendUvarint(b, 0)
}

// packRow writes a file put row of one chunk in pack number object.
func packRow(object uint64) []byte {
	id := vid("raw put")
	b := append([]byte{byte(format.KindPut), byte(format.NodeFile)}, id[:]...)
	b = binary.BigEndian.AppendUint64(b, 7)
	b = binary.AppendUvarint(b, 0) // parent number
	b = binary.AppendUvarint(b, 0) // name number
	b = binary.AppendUvarint(b, 10)
	b = binary.BigEndian.AppendUint64(b, 7)
	b = binary.AppendUvarint(b, 1)
	c := cid("raw")
	b = append(b, byte(format.InPack))
	b = append(b, c[:]...)
	b = binary.AppendUvarint(b, object)
	b = binary.AppendUvarint(b, 42)
	b = binary.AppendUvarint(b, 10)
	b = binary.AppendUvarint(b, 0) // no base
	b = binary.AppendUvarint(b, 0) // segment row
	return binary.AppendUvarint(b, 0)
}

// chunkPutRow writes a file put row of one chunk at loc, with object
// number object (for locations 0x01 and 0x03), offset (for 0x01) and plain
// length plain.
func chunkPutRow(loc format.ChunkLocation, object, offset, plain uint64) []byte {
	id := vid("raw chunk put")
	b := append([]byte{byte(format.KindPut), byte(format.NodeFile)}, id[:]...)
	b = binary.BigEndian.AppendUint64(b, 7)
	b = binary.AppendUvarint(b, 0) // parent number
	b = binary.AppendUvarint(b, 0) // name number
	b = binary.AppendUvarint(b, plain)
	b = binary.BigEndian.AppendUint64(b, 7)
	b = binary.AppendUvarint(b, 1)
	c := cid("raw chunk")
	b = append(b, byte(loc))
	b = append(b, c[:]...)
	if loc == format.InPack || loc == format.InlineElsewhere {
		b = binary.AppendUvarint(b, object)
	}
	if loc == format.InPack {
		b = binary.AppendUvarint(b, offset)
	}
	b = binary.AppendUvarint(b, plain)
	b = binary.AppendUvarint(b, 0) // no base
	b = binary.AppendUvarint(b, 0) // segment row
	return binary.AppendUvarint(b, 0)
}

// TestBlockDecodeRefusals checks the block decoder's refusals that
// condition LR-9 asks for, since a checksum finds damage but not a
// reference to another valid block: a block of another node than the one
// walked; a previous block that does not lie wholly before the block, so
// that a chain walk could loop; and a row number out of range, whether a
// Home's segment row or a number in the block's own tables. It refuses too
// a chunk entry that Merge has refused since finding
// merge/checkentry-accepts-format-refused-fields, so that no block the
// tree writes holds it (finding
// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461): of a pack
// at an offset below 42 or whose frame ends past 33,554,336, or inline,
// here or elsewhere, over 1 MiB; each at its bound decodes. It also checks
// that no prefix of a valid block, and no single changed byte, makes the
// decoder panic.
// Break it by: in decodeRows, skip the check of the block's node id; or,
// in decodeChunk, skip the check of a pack entry's offset and its frame's
// end, or that of an inline entry's plain length.
func TestBlockDecodeRefusals(t *testing.T) {
	n, other := nid(1), nid(2)
	at := Ref{Off: 1000}
	parents := []format.NodeID{root}
	names := []string{"x"}
	ref := func(off int64, l uint32) uint64 {
		h, ok := packRef(Ref{Off: off, Len: l})
		if !ok {
			t.Fatalf("packRef(%d, %d) failed", off, l)
		}
		return h
	}
	for _, tc := range []struct {
		name  string
		block []byte
		walk  format.NodeID
		want  error
	}{
		{"valid", assemble(n, 0, 1, parents, names, 0, moveRow(0, 0, 2)), n, nil},
		{"valid previous block", assemble(n, ref(100, 900), 1, parents, names, 0, moveRow(0, 0, 2)), n, nil},
		{"another node's block", assemble(other, 0, 1, parents, names, 0, moveRow(0, 0, 2)), n, errBlockOtherNode},
		{"previous block is itself", assemble(n, ref(1000, 100), 1, parents, names, 0, moveRow(0, 0, 2)), n, errBlockPrev},
		{"previous block after it", assemble(n, ref(5000, 100), 1, parents, names, 0, moveRow(0, 0, 2)), n, errBlockPrev},
		{"previous block overlaps it", assemble(n, ref(990, 20), 1, parents, names, 0, moveRow(0, 0, 2)), n, errBlockPrev},
		{"previous block of no length", assemble(n, 990<<refLenBits, 1, parents, names, 0, moveRow(0, 0, 2)), n, errBlockPrev},
		{"segment row out of range", assemble(n, 0, 1, parents, names, 0, moveRow(0, 0, 3)), n, errBlockRange},
		{"parent number out of range", assemble(n, 0, 1, parents, names, 0, moveRow(1, 0, 2)), n, errBlockRange},
		{"name number out of range", assemble(n, 0, 1, parents, names, 0, moveRow(0, 1, 2)), n, errBlockRange},
		{"object number out of range", assemble(n, 0, 1, parents, names, 1, packRow(1)), n, errBlockRange},
		{"pack entry at offset 42", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InPack, 0, format.ObjectHeaderSize, 10)), n, nil},
		{"pack entry at offset 41", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InPack, 0, format.ObjectHeaderSize-1, 10)), n, errBlockMalformed},
		{"pack entry whose frame ends at 33,554,336", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InPack, 0, maxFrameEnd-10-sealOverhead, 10)), n, nil},
		{"pack entry whose frame ends past 33,554,336", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InPack, 0, maxFrameEnd-10-sealOverhead+1, 10)), n, errBlockMalformed},
		{"inline entry of 1 MiB", assemble(n, 0, 1, parents, names, 0, chunkPutRow(format.InlineHere, 0, 0, format.MaxInlineSize)), n, nil},
		{"inline entry over 1 MiB", assemble(n, 0, 1, parents, names, 0, chunkPutRow(format.InlineHere, 0, 0, format.MaxInlineSize+1)), n, errBlockMalformed},
		{"inline entry elsewhere of 1 MiB", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InlineElsewhere, 0, 0, format.MaxInlineSize)), n, nil},
		{"inline entry elsewhere over 1 MiB", assemble(n, 0, 1, parents, names, 1, chunkPutRow(format.InlineElsewhere, 0, 0, format.MaxInlineSize+1)), n, errBlockMalformed},
		{"no rows", assemble(n, 0, 0, parents, names, 0), n, errBlockMalformed},
		{"bytes after the last row", append(assemble(n, 0, 1, parents, names, 0, moveRow(0, 0, 2)), 0), n, errBlockMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rs rowSet
			r := at
			r.Len = uint32(len(tc.block))
			_, err := decodeBlock(tc.block, tc.walk, r, 3, &rs)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}

	// No prefix and no changed byte of a valid block panics.
	var rs rowSet
	entries := blockEntries(n)
	for i := range entries {
		rs.addEntry(&entries[i], 0, 0)
	}
	idx := []int{0, 1, 2, 3, 4, 5}
	blocks, err := encodeBlocks(n, &rs, idx)
	if err != nil {
		t.Fatal(err)
	}
	good := blocks[0]
	for i := range len(good) {
		var out rowSet
		if _, err := decodeBlock(good[:i], n, Ref{Off: 1000, Len: uint32(i)}, 1, &out); err == nil {
			t.Fatalf("a prefix of %d bytes of a %d-byte block decoded", i, len(good))
		}
		for _, v := range []byte{0x00, 0x01, 0x7f, 0x80, 0xff} {
			b := append([]byte(nil), good...)
			b[i] = v
			_, _ = decodeBlock(b, n, Ref{Off: 1000, Len: uint32(len(b))}, 1, &out)
		}
	}
}

// TestReadChainRefusals checks that a chain walk through the Store returns
// ErrStore, naming the block, when a node's chain reaches a block of
// another node or a row whose Home names a segment the snapshot does not
// have (condition LR-9). The deleted node a whose chain is walked is out
// of memory after the fresh merge (layout section 8, cut 3), so its newest
// block is its directory entry's; a put that names it as a parent brings
// it back to the node table, where the newest block is its node row's, and
// each is checked.
// Break it by: in decodeRow, skip the range check of a row's segment row.
func TestReadChainRefusals(t *testing.T) {
	a, b := nid(1), nid(2)
	st := newMemStore()
	bl := NewBuilder(st)
	if err := bl.Add([]Entry{edit("a1", a, 10), del("a2", a, 20, "a1"), edit("b1", b, 10)}); err != nil {
		t.Fatal(err)
	}
	out, err := bl.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := Merge(out, Input{Add: []Entry{filePut("c1", nid(3), a, "c.txt", 30, inline("c1", 1))}})
	if err != nil {
		t.Fatal(err)
	}
	// setNewest makes h a's newest block in s, where a has its node row or
	// its directory entry.
	setNewest := func(s *Snapshot, h uint64) {
		if r, ok := s.nodeRowOf(a); ok {
			*s.hist.mut(r) = h
			return
		}
		var d deletedIndex
		s.deleted.each(func(e *deletedNode) bool {
			if e.id == a {
				d.add(newDeletedNode(a, h, e.kind()))
			} else {
				d.add(*e)
			}
			return true
		})
		s.deleted = d
	}
	for _, c := range []struct {
		name string
		s    *Snapshot
		row  bool
	}{{"out of memory", out, false}, {"brought back", back, true}} {
		t.Run(c.name, func(t *testing.T) {
			s := c.s
			if _, row := s.nodeRowOf(a); row != c.row {
				t.Fatalf("a has a node row: %v, want %v", row, c.row)
			}
			rb, _ := s.nodeRowOf(b)

			// a's chain made to name b's block.
			setNewest(s, *s.hist.at(rb))
			_, err := s.Heads(a)
			if !errors.Is(err, ErrStore) || !errors.Is(err, errBlockOtherNode) {
				t.Errorf("a chain reaching another node's block: %v; want ErrStore for another node", err)
			}
			var se *StoreError
			if !errors.As(err, &se) || se.Ref != unpackRef(*s.hist.at(rb)) {
				t.Errorf("the error names %+v, want b's block", se)
			}

			// a's chain made to name a block whose row names segment row 7.
			blk := assemble(a, 0, 1, []format.NodeID{root}, []string{"x"}, 0, moveRow(0, 0, 7))
			refs, err := st.Append([][]byte{blk})
			if err != nil {
				t.Fatal(err)
			}
			h, _ := packRef(refs[0])
			setNewest(s, h)
			if _, err := s.Heads(a); !errors.Is(err, ErrStore) || !errors.Is(err, errBlockRange) {
				t.Errorf("a row naming a segment the snapshot lacks: %v; want ErrStore for a number out of range", err)
			}
		})
	}
}
