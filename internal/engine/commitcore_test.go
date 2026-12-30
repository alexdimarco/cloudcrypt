// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the commit core and the own record (the slice 5 plan's 6.2,
// sub-step 3): a commit's bytes, the facts file of an own segment, and a
// fresh tag after this device's state is lost.

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// putFileOp returns the op that puts a file of content named name in the
// root folder, a new node unless node is given, replacing base.
func putFileOp(name string, content []byte, node format.NodeID, base ...format.VersionID) Op {
	return Op{
		Kind: OpPutFile, Node: node, Name: name, Base: base,
		Content: bytes.NewReader(content), Size: int64(len(content)), Modified: fakeEpoch.UnixNano(),
	}
}

// committedSegment returns the bytes of the segment of r in the vault
// folder f, and the segment opened under k.
func committedSegment(tb testing.TB, f *store.Folder, k testKey, r Receipt) ([]byte, *format.Segment) {
	tb.Helper()
	b := readStoreFile(tb, f, store.KindSegment, strings.TrimPrefix(format.SegmentPath(r.Segment), "log/"))
	seg, err := format.OpenSegment(b, &k.Key)
	if err != nil {
		tb.Fatalf("opening the committed segment: %v", err)
	}
	return b, seg
}

// factsRead returns the facts file of the segment id in this device's state
// of vault under root, read without writing, and whether state.Dir.FactsIDs
// reports it own, its second copy present.
func factsRead(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) (*state.Facts, bool) {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	own, listed := false, false
	err = d.FactsIDs(func(got [16]byte, o bool) error {
		if got == id {
			own, listed = o, true
		}
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	f, err := d.LoadFacts(id)
	if err != nil {
		tb.Fatalf("loading the facts file of %v: %v", id, err)
	}
	if !listed {
		tb.Fatalf("FactsIDs does not list the facts file of %v, which loads", id)
	}
	return f, own
}

// ownChainRead returns own/chain as this device's state of vault under root
// holds it, read without writing.
func ownChainRead(tb testing.TB, root string, vault [16]byte) *state.OwnChain {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	c, err := d.LoadOwnChain()
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// stateFolderOf returns the folder of this device's state of vault under
// root (internal/state: vaults/<vault id in hex>).
func stateFolderOf(root string, vault [16]byte) string {
	return filepath.Join(root, "vaults", hex.EncodeToString(vault[:]))
}

// TestCommitDeterministic checks F-179 for Commit (the slice 5 plan's 4.5
// and its 6.2 row): two vaults whose key files, ids and keys come from one
// deterministic source (seal.TestOnlySource), each opened by a session
// whose source has that same name and whose fake clock starts at the same
// time, give the same receipts and the same segment bytes for the same
// batches: a folder and two files put, their chunks inline, then an edit of
// one file and a delete of the folder, each naming its base. Every time a
// record or the segment carries comes from the engine's clock, which the
// test drives, and every random value from the session's source, so
// nothing in the bytes depends on when they were sealed. From sub-step 7
// the packs' bytes join the comparison (the plan's 6.2 row).
//
// Rules: F-179.
// Break it by: read the system clock for a record's written time.
func TestCommitDeterministic(t *testing.T) {
	small, large := chunkTestData(31, 3000), chunkTestData(32, 300<<10)
	edited := append(slices.Clone(small), "and one line more"...)
	run := func() (rs []Receipt, segs [][]byte) {
		a := newAcceptFixture(t, "commit deterministic")
		r1 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{
			{Kind: OpPutFolder, Name: "folder", Modified: fakeEpoch.UnixNano()},
			putFileOp("small.txt", small, format.NodeID{}),
			putFileOp("large.bin", large, format.NodeID{}),
		}})
		r2 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{
			putFileOp("small.txt", edited, r1.Nodes[1], r1.Versions[1]),
			{Kind: OpDelete, Node: r1.Nodes[0], Base: []format.VersionID{r1.Versions[0]}},
		}})
		for _, r := range []Receipt{r1, r2} {
			b, _ := committedSegment(t, a.f, a.k1, r)
			rs, segs = append(rs, r), append(segs, b)
		}
		return rs, segs
	}
	rs1, segs1 := run()
	rs2, segs2 := run()
	for i := range rs1 {
		if !reflect.DeepEqual(rs1[i], rs2[i]) {
			t.Errorf("commit %d: the two vaults give the receipts %+v and %+v; want them equal", i+1, rs1[i], rs2[i])
		}
		if !bytes.Equal(segs1[i], segs2[i]) {
			t.Errorf("commit %d: the two vaults sealed segments of %d and %d bytes that differ (%v, %v); want the same bytes", i+1, len(segs1[i]), len(segs2[i]), wire.ObjectIDOf(segs1[i]), wire.ObjectIDOf(segs2[i]))
		}
	}
	if len(rs1) == 2 && (rs1[0].Seq != 1 || rs1[1].Seq != 2 || rs1[0].Tag != rs1[1].Tag) {
		t.Errorf("the two commits carry tag %x at %d and tag %x at %d; want one tag at 1 and 2", rs1[0].Tag, rs1[0].Seq, rs1[1].Tag, rs1[1].Seq)
	}
}

// TestLostStateRejoin checks F-228's fresh tag when this device's record of
// own segments is lost (design 4.8, "Lost local state"; the engine half of
// SC-16, whose row stays planned until M3's mirror half, M2R-44; the slice
// 5 plan's 4.7 and its 6.2 row): a device commits twice, its state folder
// is removed, and it opens the vault again with its password, as a device
// that lost its state does, its random source another than before, as a
// device's draws are after a loss: its next commit carries a fresh tag at
// sequence 1 with an all-zero previous hash (F-102, F-104), not the earlier
// tag, and the earlier segments are merged as another device's, their
// facts files of one copy with Own clear, and the new own/chain names no
// earlier tag. From sub-step 9, SealedByThisDevice gives false for their
// versions (the plan's 6.2 row).
//
// Rules: F-228.
// Break it by: when own/chain holds no tag, take the tag of the newest
// merged segment that carries this device's label, which keeps the old tag
// after state loss (design 11.2's SC-16 row).
func TestLostStateRejoin(t *testing.T) {
	a := newAcceptFixture(t, "lost state rejoin")
	r1 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{
		{Kind: OpPutFolder, Name: "folder", Modified: fakeEpoch.UnixNano()},
		putFileOp("one.txt", []byte("one"), format.NodeID{}),
	}})
	r2 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("two.txt", []byte("two"), format.NodeID{})}})
	if r1.Tag != r2.Tag || r2.Seq != 2 {
		t.Fatalf("before the loss, the commits carry tag %x at %d and tag %x at %d; want one tag at 1 and 2", r1.Tag, r1.Seq, r2.Tag, r2.Seq)
	}
	a.v.Close()
	if err := os.RemoveAll(stateFolderOf(a.o.StateRoot, a.tv.ID)); err != nil {
		t.Fatal(err)
	}
	a.o.Source = seal.TestOnlySource("engine lost state rejoin, after the loss")
	a.open()
	r3 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("three.txt", []byte("three"), format.NodeID{})}})
	_, seg := committedSegment(t, a.f, a.k1, r3)
	if r3.Tag == r1.Tag || r3.Seq != 1 || seg.DeviceTag != r3.Tag || seg.Seq != 1 || seg.Prev != ([32]byte{}) {
		t.Errorf("after the loss, the commit carries tag %x at %d after %x (receipt: tag %x at %d); want a fresh tag, not %x, at 1 after an all-zero hash", seg.DeviceTag, seg.Seq, seg.Prev[:4], r3.Tag, r3.Seq, r1.Tag)
	}
	for _, r := range []Receipt{r1, r2} {
		for i, n := range r.Nodes {
			heads, err := a.v.Snapshot().Heads(n)
			if err != nil || len(heads) != 1 || heads[0].ID != r.Versions[i] || heads[0].Home.Tag != r1.Tag {
				t.Errorf("after the loss, node %x shows the heads %v (%v); want the one version %x of the earlier tag, merged", n, heads, err, r.Versions[i][:4])
			}
		}
		if f, own := factsRead(t, a.o.StateRoot, a.tv.ID, r.Segment); own || f.Own {
			t.Errorf("the facts file of the earlier segment at %d: own %v, Own %v; want another device's, one copy, Own clear", r.Seq, own, f.Own)
		}
	}
	chain := ownChainRead(t, a.o.StateRoot, a.tv.ID)
	if chain.Tag != r3.Tag || chain.NextSeq != 2 || slices.Contains(chain.OldTags, r1.Tag) {
		t.Errorf("own/chain after the loss: tag %x, next %d, old tags %x; want the fresh tag at 2, naming no earlier tag", chain.Tag, chain.NextSeq, chain.OldTags)
	}
}
