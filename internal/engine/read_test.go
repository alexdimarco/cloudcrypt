// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of reading (design 5.1 and 5.7; the slice 4 plan's 6.8, built
// in its sub-step 10): Content, Read of chunks in packs and inline, and
// MatchContent.

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// packOf seals chunks into one pack under k, through format's own writer,
// and returns its bytes and each chunk's entry as a record names it
// (F-126).
func packOf(t *testing.T, tv *testVault, k testKey, chunks ...[]byte) ([]byte, []format.ChunkRef) {
	t.Helper()
	pb, err := format.NewPackBuilder(tv.src, &k.Key, k.ID)
	if err != nil {
		t.Fatal(err)
	}
	var pes []format.PackEntry
	for _, c := range chunks {
		pe, err := pb.Add(c)
		if err != nil {
			t.Fatal(err)
		}
		pes = append(pes, pe)
	}
	b, err := pb.Finish()
	if err != nil {
		t.Fatal(err)
	}
	id := wire.ObjectIDOf(b)
	refs := make([]format.ChunkRef, len(pes))
	for i, pe := range pes {
		refs[i] = format.ChunkRef{Location: format.InPack, ChunkID: pe.ChunkID, Object: id, Offset: pe.Offset, SealedLen: pe.SealedLen, PlainLen: pe.PlainLen}
	}
	return b, refs
}

// filePut returns a put of the file node n, named name under the root,
// written at written, holding the chunks of chunks, on the bases base
// (F-135: its size is the sum of their plain lengths).
func filePut(n format.NodeID, name string, written int64, chunks []format.ChunkRef, base ...format.VersionID) format.Record {
	var size uint64
	for _, c := range chunks {
		size += uint64(c.PlainLen)
	}
	return format.Record{
		Kind: format.KindPut, NodeID: n, Name: name, NodeKind: format.NodeFile, Size: size,
		Modified: written, Written: written, Chunks: chunks, Base: base,
	}
}

// segGets counts the reads of files of log/ among calls, by Get and
// GetRange.
func segGets(calls []storeCall) int {
	n := 0
	for _, c := range calls {
		if c.Kind == store.KindSegment && (c.Method == "Get" || c.Method == "GetRange") {
			n++
		}
	}
	return n
}

// TestContentFromHistoryFile checks Content (design 5.1; layout L-8; the
// slice 4 plan's 2.2 and 6.8): a put P1 of a file, then a put P2 of it on
// the base P1, so P1 is no longer a head; a reopen made to rebuild the
// tree (forceRebuild) leaves P1's row in the history file alone. Content of
// P1 gives its key id and its chunk list, read from the history file: the
// session reads no file of log/ for it, and gives the same once P1's
// segment has left the vault folder. Content of the head P2 gives P2's.
// Content of a version id the view does not hold, or of P1 asked of another
// node, gives ErrNoVersion (the main Claude session's decision C3 of
// 2026-12-14), and Content after Close gives ErrClosed.
//
// Rules: F-126.
// Break it by: make Content read the put's segment in the vault folder (the
// session reads a file of log/ for P1, and once P1's segment has left the
// folder Content fails).
func TestContentFromHistoryFile(t *testing.T) {
	lv := newListingVault(t, "content from history")
	o, clock := testOptions(t, "content from history")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	node := format.NodeID{0x31, 1}
	c1 := []format.ChunkRef{{Location: format.InPack, ChunkID: format.ChunkID{0x31, 1}, Object: junkID("content pack 1"), Offset: format.ObjectHeaderSize, SealedLen: 1040, PlainLen: 1000}}
	c2 := []format.ChunkRef{
		{Location: format.InPack, ChunkID: format.ChunkID{0x31, 2}, Object: junkID("content pack 2"), Offset: format.ObjectHeaderSize, SealedLen: 540, PlainLen: 500},
		{Location: format.InPack, ChunkID: format.ChunkID{0x31, 3}, Object: junkID("content pack 2"), Offset: format.ObjectHeaderSize + 540, SealedLen: 340, PlainLen: 300},
	}
	s1 := lv.tv.segmentOf(lv.k1, 0x31, 1, [32]byte{}, filePut(node, "the file", 1, c1))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	v := mustOpen(t, f, lv.u, o)
	p1 := oneHead(t, v.Snapshot(), node)
	s2 := lv.tv.segmentOf(lv.k1, 0x31, 2, sha256.Sum256(s1), filePut(node, "the file", 2, c2, p1))
	plantFile(t, f.Root(), "log/"+segName(s2), s2)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	p2 := oneHead(t, v.Snapshot(), node)
	if p2 == p1 {
		t.Fatal("the second put did not become the head")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	s := newRecordingFolder(f)
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer v.Close()
	content := func(when string, n format.NodeID, ver format.VersionID, want []format.ChunkRef) {
		t.Helper()
		before := segGets(s.Calls())
		k, chunks, err := v.Content(t.Context(), n, ver)
		if read := segGets(s.Calls()) - before; read != 0 {
			t.Errorf("%s: Content read %d files of log/; want none, the chunk list coming from the history file", when, read)
		}
		if err != nil || k != lv.k1.ID || !slices.Equal(chunks, want) {
			t.Errorf("%s: Content gives the key id %x and the chunk list %v (%v); want %x and %v", when, k, chunks, err, lv.k1.ID, want)
		}
	}
	content("after the reopen, the first put", node, p1, c1)
	content("after the reopen, the head", node, p2, c2)

	removeFile(t, f.Root(), "log/"+segName(s1))
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	content("once the first put's segment has left the folder", node, p1, c1)

	for _, c := range []struct {
		name string
		n    format.NodeID
		ver  format.VersionID
	}{
		{"a version id the view does not hold", node, format.VersionID{0xee}},
		{"the first put asked of another node", format.NodeID{0x31, 2}, p1},
	} {
		if _, chunks, err := v.Content(t.Context(), c.n, c.ver); !errors.Is(err, ErrNoVersion) || chunks != nil {
			t.Errorf("Content of %s gives %v, %v; want ErrNoVersion and no chunk list", c.name, chunks, err)
		}
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Content(t.Context(), node, p1); !errors.Is(err, ErrClosed) {
		t.Errorf("Content after Close gives %v; want ErrClosed", err)
	}
}
