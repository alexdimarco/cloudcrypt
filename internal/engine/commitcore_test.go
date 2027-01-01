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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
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

// TestCommitWritesOwnFacts checks F-228's write-ahead of an own segment's
// facts (M2-D60, M2R-12; the slice 5 plan's 4.5 and its 6.2 row) and the
// version ids in them (F-129): a commit of a put, a move, a delete, a
// discard and a raise-min-writer saves, before its segment, a facts file
// whose two copies are present, so state.Dir.FactsIDs reports it own, with
// Own set and one fact per record of the segment, in record order, each
// with the version id that is the SHA-256 of the record's bytes, its node id
// and its kind byte, and with the record's exact bytes for the delete, the
// discard and the raise-min-writer and none for the put and the move. The
// discard ends one of two heads of a conflict, which no rule makes into
// anything else. And after a commit whose save of its seen row failed, its
// published line and own/chain saved, with the second copy of its facts
// file then removed and the vault opened again, as a crash past the
// published line leaves it, Open keeps the facts file, whose segment is not
// in the seen set, and writes its second copy again (S5-19), where slice 4's
// cleanFacts removed a facts file that has no second copy and that no seen
// row names, Open's listing then writing another device's facts file in its
// place; and the same once more with an Open whose LoadFacts fails, as a
// copy that cannot be read now or a write of the second copy that fails on
// a full disk gives it: Open keeps the file, and its listing, admitting the
// segment, keeps it as it is, the delete's bytes and the Own flag in it.
//
// Rules: F-228, F-129.
// Break it by: write the facts without the records' bytes; or let cleanFacts
// remove an own facts file whose second copy is missing; or let it remove
// one that LoadFacts cannot read now.
func TestCommitWritesOwnFacts(t *testing.T) {
	a := newAcceptFixture(t, "commit writes own facts")
	a.v.Close()
	fd := a.faultOpen()
	r1 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{
		putFileOp("a.txt", []byte("a"), format.NodeID{}),
		putFileOp("b.txt", []byte("b"), format.NodeID{}),
		putFileOp("c.txt", []byte("c"), format.NodeID{}),
	}})
	nodeA, nodeB, nodeC := r1.Nodes[0], r1.Nodes[1], r1.Nodes[2]
	// Two edits of c.txt from its first version: two heads, a conflict.
	r2 := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("c.txt", []byte("c, one way"), nodeC, r1.Versions[2])}})
	mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("c.txt", []byte("c, the other way"), nodeC, r1.Versions[2])}})
	r := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{
		putFileOp("d.txt", []byte("d"), format.NodeID{}),
		{Kind: OpMove, Node: nodeA, Name: "a, moved.txt", Base: []format.VersionID{r1.Versions[0]}},
		{Kind: OpDelete, Node: nodeB, Base: []format.VersionID{r1.Versions[1]}},
		{Kind: OpDiscard, Node: nodeC, Target: r2.Versions[0]},
		{Kind: OpRaiseMinWriter, Level: 1},
	}})
	kinds := []format.RecordKind{format.KindPut, format.KindMove, format.KindDelete, format.KindDiscard, format.KindRaiseMinWriter}
	_, seg := committedSegment(t, a.f, a.k1, r)
	facts, own := factsRead(t, a.o.StateRoot, a.tv.ID, r.Segment)
	if !own || !facts.Own {
		t.Errorf("the facts file of the committed segment: FactsIDs reports it own %v, Own %v; want both, two copies (M2R-12)", own, facts.Own)
	}
	if len(facts.Records) != seg.RecordCount() || seg.RecordCount() != len(kinds) {
		t.Fatalf("the facts file holds %d facts for a segment of %d records; want %d, one per record", len(facts.Records), seg.RecordCount(), len(kinds))
	}
	for i, rec := range seg.Records() {
		f := facts.Records[i]
		var bytesWant []byte
		if k := rec.Kind; k == format.KindDelete || k == format.KindDiscard || k == format.KindRaiseMinWriter {
			bytesWant = rec.Raw
		}
		switch {
		case rec.Kind != kinds[i]:
			t.Errorf("record %d is of kind %#x; want %#x, in op order", i, rec.Kind, kinds[i])
		case f.Version != sha256.Sum256(rec.Raw) || f.Version != rec.VersionID || f.Version != r.Versions[i]:
			t.Errorf("fact %d names the version %x; want the SHA-256 of the record's bytes, %x, the receipt's (F-129)", i, f.Version[:4], rec.VersionID[:4])
		case f.Node != rec.NodeID || f.Kind != uint8(rec.Kind):
			t.Errorf("fact %d names node %x of kind %#x; want node %x of kind %#x", i, f.Node, f.Kind, rec.NodeID, rec.Kind)
		case !bytes.Equal(f.Bytes, bytesWant):
			t.Errorf("fact %d, of kind %#x, keeps %d bytes of its record; want %d, the record's exact bytes for a delete, a discard or a raise-min-writer and none otherwise", i, rec.Kind, len(f.Bytes), len(bytesWant))
		}
	}

	// A commit whose save of its seen row fails, past its published line
	// and own/chain: the segment is in the folder, and the seen set lacks it.
	// The save fails only once the segment's PutNew has returned, so that
	// the commit's refresh, which saves the row updates of its listing,
	// goes through.
	var put atomic.Bool
	a.s.failAfterCalls(func(c storeCall) error {
		put.Store(put.Load() || c.Kind == store.KindSegment)
		return nil
	})
	fd.failCalls(func(call string) error {
		if call == "SaveSeenShard" && put.Load() {
			return errInjected
		}
		return nil
	})
	_, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{{Kind: OpDelete, Node: r.Nodes[0], Base: []format.VersionID{r.Versions[0]}}}})
	fd.failCalls(nil)
	a.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) {
		t.Fatalf("Commit, with the save of its seen row failing: %v; want that failure", err)
	}
	chain := ownChainRead(t, a.o.StateRoot, a.tv.ID)
	line := ownLineRead(t, a.o.StateRoot, a.tv.ID, chain.Tag, 5)
	lost := wire.ObjectID(line.ObjectID())
	if chain.NextSeq != 6 || line.State != state.OwnPublished || seenHolds(t, a.o.StateRoot, a.tv.ID, lost) {
		t.Fatalf("after that commit own/chain is at %d, its line in state %d, the seen set holding it %v; want 6, published, not held", chain.NextSeq, line.State, seenHolds(t, a.o.StateRoot, a.tv.ID, lost))
	}
	a.v.Close()
	before, own := factsRead(t, a.o.StateRoot, a.tv.ID, lost)
	if !own || !before.Own {
		t.Fatalf("before the crash, the facts file of that segment: own %v, Own %v; want two copies, Own set", own, before.Own)
	}
	second := filepath.Join(stateFolderOf(a.o.StateRoot, a.tv.ID), "facts", lost.Shard(), lost.String()+".2")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	a.o.openDir = nil
	a.open()
	after, own := factsRead(t, a.o.StateRoot, a.tv.ID, lost)
	if !own || !reflect.DeepEqual(after, before) {
		t.Errorf("after Open, the facts file whose second copy a crash cut: own %v, Own %v, %d facts; want it kept, its second copy written again, the same facts (S5-19)", own, after.Own, len(after.Records))
	}

	// Once more, with an Open whose LoadFacts cannot read the file for now,
	// as when a copy cannot be read or the write of its second copy again
	// fails on a full disk: Open keeps it (S5-19), and its listing, which
	// admits the segment, finds the file holding other facts than another
	// device's and keeps it as it is (classify's saveFacts), so that the
	// delete's bytes and the Own flag stay.
	a.v.Close()
	fd = a.faultOpen()
	put.Store(false)
	a.s.failAfterCalls(func(c storeCall) error {
		put.Store(put.Load() || c.Kind == store.KindSegment)
		return nil
	})
	fd.failCalls(func(call string) error {
		if call == "SaveSeenShard" && put.Load() {
			return errInjected
		}
		return nil
	})
	_, err = commitNow(t, a.v, a.clock, &Batch{Ops: []Op{{Kind: OpDelete, Node: r.Nodes[1], Base: []format.VersionID{r.Versions[1]}}}})
	fd.failCalls(nil)
	a.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) {
		t.Fatalf("Commit at 6, with the save of its seen row failing: %v; want that failure", err)
	}
	line = ownLineRead(t, a.o.StateRoot, a.tv.ID, chain.Tag, 6)
	lost = wire.ObjectID(line.ObjectID())
	a.v.Close()
	before, _ = factsRead(t, a.o.StateRoot, a.tv.ID, lost)
	second = filepath.Join(stateFolderOf(a.o.StateRoot, a.tv.ID), "facts", lost.Shard(), lost.String()+".2")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	var loads atomic.Int64
	a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd := newFaultDir(d)
		fd.failCalls(func(call string) error {
			if call == "LoadFacts" {
				loads.Add(1)
				return fmt.Errorf("%w: the facts file cannot be read now", errInjected)
			}
			return nil
		})
		return fd, nil
	}
	a.open()
	a.v.Close()
	if loads.Load() == 0 {
		t.Fatal("setup: that Open loaded no facts file")
	}
	if kept, _ := factsRead(t, a.o.StateRoot, a.tv.ID, lost); !reflect.DeepEqual(kept, before) {
		t.Errorf("after an Open whose LoadFacts failed, the facts file whose second copy is gone holds Own %v, %d facts, %d bytes in its first; want its first copy kept as it was, Own set, %d facts, %d bytes (S5-19)", kept.Own, len(kept.Records), len(kept.Records[0].Bytes), len(before.Records), len(before.Records[0].Bytes))
	}
}

// ownLineRead returns the own line of sequence number seq under tag in this
// device's state of vault under root, read without writing: the last of
// that number in its shard.
func ownLineRead(tb testing.TB, root string, vault [16]byte, tag [16]byte, seq uint64) state.OwnLine {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	n, _ := state.OwnShardOf(seq)
	sh, err := d.LoadOwnTag(tag, n)
	if err != nil {
		tb.Fatal(err)
	}
	for i := len(sh.Lines) - 1; i >= 0; i-- {
		if sh.Lines[i].Seq == seq {
			return sh.Lines[i]
		}
	}
	tb.Fatalf("no own line of tag %x at %d", tag, seq)
	return state.OwnLine{}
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

// TestCommitRefusesMalformedOp checks step 0 of the slice 5 plan's 3.1,
// the checks of each op before anything is read or written: a batch whose
// second op is malformed gives an *OpError naming that op, index 1, before
// Commit refreshes, the store seeing no call and the state folder no
// write. The ops: a kind design 4.1 does not define, below its first kind
// and past its last; a move with no base, and with two (the record table's
// "exactly 1 id", F-172); a discard that names no version; a
// raise-min-writer above this build's level (F-184) and one to level 0
// (F-136); an op marked New whose kind creates no node (the plan's S5-2);
// a put of a file with no Content; and puts whose names the encoder
// refuses, empty, "..", holding "/" and of 1,025 bytes (F-131, F-134), as
// step 0's encoding of each op's record refuses them (F-177). Design 4.1's
// kinds, a discard's version, New and Content are no rule's; F-131, F-134,
// F-136, F-172, F-177 and F-184 are the rules its cases check. An op of a
// kind design 4.1 does not define, and a move without exactly one base, is
// refused twice in step 0, by its check and by the encoding of its record,
// so the cases of each fail only once both are dropped.
//
// Rules: F-131, F-134, F-136, F-172, F-177, F-184.
// Break it by: drop one of step 0's checks of an op (Op.problem's cases),
// with the encoding of each op's record in checkOps for the kinds and the
// move; or drop that encoding.
func TestCommitRefusesMalformedOp(t *testing.T) {
	a := newAcceptFixture(t, "commit refuses a malformed op")
	a.v.Close()
	fd := a.faultOpen()
	r := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("one.txt", []byte("one"), format.NodeID{})}})
	node, base := r.Nodes[0], r.Versions[0]
	folder := func(name string) Op {
		return Op{Kind: OpPutFolder, Name: name, Modified: fakeEpoch.UnixNano()}
	}
	for _, c := range []struct {
		name string
		op   Op
	}{
		{"a kind below design 4.1's first", Op{Kind: OpPutFile - 1, Node: node}},
		{"a kind past design 4.1's last", Op{Kind: OpRaiseMinWriter + 1, Node: node}},
		{"a move with no base", Op{Kind: OpMove, Node: node, Name: "moved.txt"}},
		{"a move with two bases", Op{Kind: OpMove, Node: node, Name: "moved.txt", Base: []format.VersionID{base, {1}}}},
		{"a discard that names no version", Op{Kind: OpDiscard, Node: node}},
		{"a raise-min-writer above this build's level", Op{Kind: OpRaiseMinWriter, Level: format.BuildLevel + 1}},
		{"a raise-min-writer to level 0", Op{Kind: OpRaiseMinWriter}},
		{"a delete marked New", Op{Kind: OpDelete, Node: node, New: true, Base: []format.VersionID{base}}},
		{"a put of a file with no Content", Op{Kind: OpPutFile, Name: "no content.txt", Modified: fakeEpoch.UnixNano()}},
		{"a put of an empty name", folder("")},
		{"a put named ..", folder("..")},
		{"a put whose name holds a slash", folder("a/b")},
		{"a put of a name of 1,025 bytes", folder(strings.Repeat("n", 1025))},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls, writes := len(a.s.Calls()), len(writeCalls(fd.Calls()))
			_, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("fine.txt", []byte("fine"), format.NodeID{}), c.op}})
			var oe *OpError
			if !errors.As(err, &oe) || oe.Index != 1 {
				t.Errorf("Commit: %v; want an *OpError naming op 1", err)
			}
			if got := a.s.Calls()[calls:]; len(got) > 0 {
				t.Errorf("the store saw %d calls, the first %+v; want none, the op refused before the refresh", len(got), got[0])
			}
			if got := writeCalls(fd.Calls())[writes:]; len(got) > 0 {
				t.Errorf("the state folder saw the writes %v; want none", got)
			}
		})
	}
}

// TestEmptyBatchRefused checks F-115 for Commit (the slice 5 plan's
// question P-18, as the main Claude session's decision J89 of 2026-12-30
// answered it, and its 6.2 row): a segment holds at least one record, so a
// batch with no op, and a nil batch, give ErrEmptyBatch before Commit
// refreshes, the store seeing no call, so no PutNew, and the state folder
// no write. From sub-step 6, SplitBatch of a nil or an empty batch gives
// ErrEmptyBatch too (the plan's 6.2 row).
//
// Rules: F-115.
// Break it by: let an empty batch reach the encoder; or read the ops of a
// nil batch.
func TestEmptyBatchRefused(t *testing.T) {
	a := newAcceptFixture(t, "empty batch refused")
	a.v.Close()
	fd := a.faultOpen()
	for _, c := range []struct {
		name string
		b    *Batch
	}{{"a batch with no op", &Batch{}}, {"a nil batch", nil}} {
		t.Run(c.name, func(t *testing.T) {
			calls, writes := len(a.s.Calls()), len(writeCalls(fd.Calls()))
			_, err := commitNow(t, a.v, a.clock, c.b)
			if !errors.Is(err, ErrEmptyBatch) {
				t.Errorf("Commit: %v; want ErrEmptyBatch (F-115)", err)
			}
			if got := a.s.Calls()[calls:]; len(got) > 0 {
				t.Errorf("the store saw %d calls, the first %+v; want none, no refresh and no PutNew", len(got), got[0])
			}
			if got := writeCalls(fd.Calls())[writes:]; len(got) > 0 {
				t.Errorf("the state folder saw the writes %v; want none", got)
			}
		})
	}
}
