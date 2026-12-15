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
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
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

// readAll reads the whole content of e through Read, with one ReadAt.
func readAll(t *testing.T, v *Vault, e Entry) ([]byte, error) {
	t.Helper()
	ra, n, err := v.Read(t.Context(), e)
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	got, err := ra.ReadAt(b, 0)
	if errors.Is(err, io.EOF) && int64(got) == n {
		err = nil
	}
	return b[:got], err
}

// packRanges returns the ranges of packs/ that calls read, each by GetRange
// as its offset and length, a Get as the offset -1.
func packRanges(calls []storeCall) [][2]int64 {
	var out [][2]int64
	for _, c := range calls {
		switch {
		case c.Kind != store.KindPack:
		case c.Method == "GetRange":
			out = append(out, [2]int64{c.Off, c.N})
		case c.Method == "Get":
			out = append(out, [2]int64{-1, 0})
		}
	}
	return out
}

// headEntry returns the Entry of the one head of node in v's view.
func headEntry(t *testing.T, v *Vault, node format.NodeID) Entry {
	t.Helper()
	e, ok, err := v.Snapshot().Entry(node, oneHead(t, v.Snapshot(), node))
	if err != nil || !ok {
		t.Fatalf("Entry of the head of %x gives %v, %v", node, ok, err)
	}
	return e
}

// writerOnly is a writer with no ReadFrom, so io.Copy into it reads its
// source in pieces of 32 KiB.
type writerOnly struct{ w io.Writer }

func (w writerOnly) Write(p []byte) (int, error) { return w.w.Write(p) }

// TestReadInPackOneHeaderOneFrame checks Read of chunks in a pack (design
// 5.7 and 11.6; the slice 4 plan's 6.8): a file of three chunks in one pack,
// read through a store that records its calls. A ReadAt inside the third
// chunk reads the pack twice, its 42-byte header with GetRange(0, 42) and
// the third frame by the offset and sealed length its chunk-list entry
// gives (F-094), and gives the chunk's bytes; a ReadAt inside the first
// chunk, through another reader of the same file, then reads the first
// frame alone, the header being kept for the session. And io.Copy of a file
// of three chunks of 100 KiB, which reads in pieces of 32 KiB, reads each of
// its frames once, the reader keeping the last chunk it read (finding
// readat-rereads-whole-chunk of the check of the design of the plan's
// sub-steps 9 and 10).
//
// Rules: F-094.
// Break it by: read the whole pack for each chunk (the first read reads
// the pack whole); or keep no pack header (the second read reads the header
// again); or keep no chunk between two ReadAt calls (io.Copy reads each
// frame four times).
func TestReadInPackOneHeaderOneFrame(t *testing.T) {
	lv := newListingVault(t, "read one frame")
	o, _ := testOptions(t, "read one frame")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	c1, c2, c3 := bytes.Repeat([]byte("a"), 100), bytes.Repeat([]byte("b"), 200), bytes.Repeat([]byte("c"), 300)
	pack, refs := packOf(t, lv.tv, lv.k1, c1, c2, c3)
	plantFile(t, f.Root(), format.PackPath(refs[0].Object), pack)
	var big [][]byte
	for i := range 3 {
		big = append(big, bytes.Repeat([]byte{byte('x' + i)}, 100<<10))
	}
	bigPack, bigRefs := packOf(t, lv.tv, lv.k1, big...)
	plantFile(t, f.Root(), format.PackPath(bigRefs[0].Object), bigPack)
	small, large := format.NodeID{0x32, 1}, format.NodeID{0x32, 2}
	seg := lv.tv.segmentOf(lv.k1, 0x32, 1, [32]byte{}, filePut(small, "three chunks", 1, refs), filePut(large, "three large chunks", 1, bigRefs))
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()

	e := headEntry(t, v, small)
	ra, size, err := v.Read(t.Context(), e)
	if err != nil || size != 600 {
		t.Fatalf("Read gives the size %d, %v; want 600", size, err)
	}
	before := len(s.Calls())
	buf := make([]byte, 10)
	if _, err := ra.ReadAt(buf, 450); err != nil || !bytes.Equal(buf, c3[:10]) {
		t.Fatalf("a ReadAt inside the third chunk gives %q, %v", buf, err)
	}
	want := [][2]int64{{0, format.ObjectHeaderSize}, {int64(refs[2].Offset), int64(refs[2].SealedLen)}}
	if got := packRanges(s.Calls()[before:]); !slices.Equal(got, want) {
		t.Errorf("a ReadAt inside the third chunk read the pack at %v (an offset of -1 is a Get of the whole pack); want one header read and one frame read, %v", got, want)
	}
	ra2, _, err := v.Read(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	before = len(s.Calls())
	if _, err := ra2.ReadAt(buf, 20); err != nil || !bytes.Equal(buf, c1[:10]) {
		t.Fatalf("a ReadAt inside the first chunk gives %q, %v", buf, err)
	}
	want = [][2]int64{{int64(refs[0].Offset), int64(refs[0].SealedLen)}}
	if got := packRanges(s.Calls()[before:]); !slices.Equal(got, want) {
		t.Errorf("a ReadAt inside the first chunk, the header read before, read the pack at %v; want the first frame alone, %v", got, want)
	}

	ra, size, err = v.Read(t.Context(), headEntry(t, v, large))
	if err != nil {
		t.Fatal(err)
	}
	before = len(s.Calls())
	var out bytes.Buffer
	if n, err := io.Copy(writerOnly{&out}, io.NewSectionReader(ra, 0, size)); err != nil || n != size || !bytes.Equal(out.Bytes(), bytes.Join(big, nil)) {
		t.Fatalf("io.Copy of the file of three large chunks copies %d bytes, %v; want its %d bytes", n, err, size)
	}
	want = [][2]int64{{0, format.ObjectHeaderSize}}
	for _, r := range bigRefs {
		want = append(want, [2]int64{int64(r.Offset), int64(r.SealedLen)})
	}
	if got := packRanges(s.Calls()[before:]); !slices.Equal(got, want) {
		t.Errorf("io.Copy of the file of three chunks of 100 KiB read the pack at %v; want its header and each frame once, %v", got, want)
	}
}

// TestReadUncheckedPackNotDelivered checks how Read classes a chunk it
// cannot read from a pack (design 5.7 and 11.6, its "not delivered" and
// "refused chunk"; the slice 4 plan's 6.8), a pack of three chunks whose
// file reads whole first:
//   - a frame byte changed, so the pack no longer hashes to its name, its
//     header kept from the read before: not delivered (F-163), the whole
//     pack checked;
//   - the same changed bytes named by their own hash, which a record's
//     chunk list names: a refused chunk, of class wire.Malformed wrapping
//     format.ErrChunkIDMismatch (F-163, F-095), and the chunk that reads
//     whole in it reads;
//   - a pack of zeros at the pack's name, as one still arriving: not
//     delivered (the slice 1 note beside design 5.7);
//   - the pack gone: waiting (F-023);
//   - another pack, never read before, whose name holds a pack sealed
//     under a key the device does not hold, as junk a writer with no key
//     can put there: waiting, its header naming that key; once the real
//     pack is at its name, the same session reads it, the header read from
//     those unchecked bytes not kept (finding
//     header-cache-poisoned-by-unchecked-bytes of the check of the design
//     of the plan's sub-steps 9 and 10).
//
// Rules: F-163, F-095, F-023.
// Break it by: class a frame failure from an unchecked pack as malformed
// (design 11.2's SC-06 break; the changed frame byte and the pack of zeros
// fail); or keep the header of a pack read from unchecked bytes (the last
// case still waits).
func TestReadUncheckedPackNotDelivered(t *testing.T) {
	lv := newListingVault(t, "read unchecked")
	o, _ := testOptions(t, "read unchecked")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	c1, c2, c3 := bytes.Repeat([]byte("d"), 100), bytes.Repeat([]byte("e"), 200), bytes.Repeat([]byte("f"), 300)
	pack, refs := packOf(t, lv.tv, lv.k1, c1, c2, c3)
	rel := format.PackPath(refs[0].Object)
	plantFile(t, f.Root(), rel, pack)
	bad := bytes.Clone(pack)
	bad[refs[1].Offset+5] ^= 1
	badRefs := slices.Clone(refs)
	for i := range badRefs {
		badRefs[i].Object = wire.ObjectIDOf(bad)
	}
	plantFile(t, f.Root(), format.PackPath(wire.ObjectIDOf(bad)), bad)
	other, otherRefs := packOf(t, lv.tv, lv.k1, []byte("the other pack's one chunk"))
	k9 := lv.tv.newKey(0)
	junk, _ := packOf(t, lv.tv, k9, []byte("a pack under a key this device does not hold"))
	otherRel := format.PackPath(otherRefs[0].Object)
	plantFile(t, f.Root(), otherRel, junk)
	file, changed, second := format.NodeID{0x33, 1}, format.NodeID{0x33, 2}, format.NodeID{0x33, 3}
	seg := lv.tv.segmentOf(lv.k1, 0x33, 1, [32]byte{},
		filePut(file, "the file", 1, refs), filePut(changed, "the changed bytes", 1, badRefs), filePut(second, "the other file", 1, otherRefs))
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()

	e := headEntry(t, v, file)
	if got, err := readAll(t, v, e); err != nil || !bytes.Equal(got, bytes.Join([][]byte{c1, c2, c3}, nil)) {
		t.Fatalf("the whole pack: Read gives %d bytes, %v", len(got), err)
	}
	plantFile(t, f.Root(), rel, bad)
	if _, err := readAll(t, v, e); wire.ClassOf(err) != wire.NotDelivered {
		t.Errorf("a frame byte changed, the pack not hashing to its name: Read gives %v; want an error of class not delivered", err)
	}
	ce := headEntry(t, v, changed)
	if _, err := readAll(t, v, ce); wire.ClassOf(err) != wire.Malformed || !errors.Is(err, format.ErrChunkIDMismatch) {
		t.Errorf("the changed bytes at their own name: Read gives %v; want a refused chunk, malformed and format.ErrChunkIDMismatch", err)
	}
	ra, _, err := v.Read(t.Context(), ce)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(c3))
	if _, err := ra.ReadAt(buf, 300); err != nil || !bytes.Equal(buf, c3) {
		t.Errorf("the changed bytes at their own name: the third chunk, whole, reads %q, %v; want its bytes", buf, err)
	}
	plantFile(t, f.Root(), rel, make([]byte, len(pack)))
	if _, err := readAll(t, v, e); wire.ClassOf(err) != wire.NotDelivered {
		t.Errorf("a pack of zeros at its name: Read gives %v; want an error of class not delivered", err)
	}
	if err := os.Remove(filepath.Join(f.Root(), filepath.FromSlash(rel))); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(t, v, e); wire.ClassOf(err) != wire.Waiting {
		t.Errorf("the pack gone: Read gives %v; want an error of class waiting (F-023)", err)
	}

	oe := headEntry(t, v, second)
	if _, err := readAll(t, v, oe); wire.ClassOf(err) != wire.Waiting {
		t.Errorf("a pack under a key not held at the other pack's name: Read gives %v; want an error of class waiting", err)
	}
	plantFile(t, f.Root(), otherRel, other)
	if got, err := readAll(t, v, oe); err != nil || string(got) != "the other pack's one chunk" {
		t.Errorf("the real pack at its name, in the same session: Read gives %q, %v; want its chunk", got, err)
	}
}
