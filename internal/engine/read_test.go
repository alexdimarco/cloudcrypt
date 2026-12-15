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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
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

// inlineOf returns the inline chunk data under k, with its chunk-list entry
// of location 0x02 (F-126, F-045).
func inlineOf(t *testing.T, k testKey, data []byte) (format.InlineChunk, format.ChunkRef) {
	t.Helper()
	id, err := format.ChunkIDOf(&k.Key, data)
	if err != nil {
		t.Fatal(err)
	}
	return format.InlineChunk{ID: id, Data: data}, format.ChunkRef{Location: format.InlineHere, ChunkID: id, PlainLen: uint32(len(data))}
}

// inlineSegmentOf returns a segment sealed under k, by the device of tag
// {tag, 0, ...} at sequence number seq after prev, whose inline table holds
// inline, with the records recs (F-110).
func (v *testVault) inlineSegmentOf(k testKey, tag byte, seq uint64, prev [32]byte, inline []format.InlineChunk, recs ...format.Record) []byte {
	v.tb.Helper()
	s := &format.Segment{DeviceTag: [16]byte{tag}, Seq: seq, Prev: prev, Time: int64(seq), Label: "engine test", Inline: inline}
	b, err := format.EncodeSegment(v.src, &k.Key, k.ID, s, recs)
	if err != nil {
		v.tb.Fatalf("EncodeSegment: %v", err)
	}
	return b
}

// elsewhere returns the entry of location 0x03 of the inline chunk of ref,
// in the segment seg (F-126).
func elsewhere(ref format.ChunkRef, seg wire.ObjectID) format.ChunkRef {
	ref.Location, ref.Object = format.InlineElsewhere, seg
	return ref
}

// TestReadInlineElsewhere checks Read of inline chunks (design 5.7 and
// 11.6; the slice 4 plan's 6.8): a file whose chunk is inline in its own
// segment S1, of location 0x02, reads; and of the files of another
// segment, each of whose chunks has location 0x03 (F-176):
//   - one naming S1, whole, at the chunk's id and plain length, reads;
//   - one naming S1 at a chunk id its inline table does not hold is refused,
//     of class wire.Malformed wrapping format.ErrChunkIDMismatch;
//   - one naming a segment held for an unknown must-understand item
//     (F-036), the fixture's held segment, waits (wire.Waiting);
//   - one naming a segment not in the vault folder waits;
//   - one naming bytes at a segment's name that hash to it but that no
//     decoder takes for a segment, refused by a decoder (F-008), is refused.
//
// A segment that the acceptance filter refused still resolving an entry is
// slice 6's (F-235).
//
// Rules: F-176.
// Break it by: refuse a 0x03 chunk whose segment is held instead of
// waiting.
func TestReadInlineElsewhere(t *testing.T) {
	lv := newListingVault(t, "read inline elsewhere")
	o, _ := testOptions(t, "read inline elsewhere")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	data := []byte("a small file, inline in its segment")
	ic, ref := inlineOf(t, lv.k1, data)
	here := format.NodeID{0x34, 1}
	s1 := lv.tv.inlineSegmentOf(lv.k1, 0x34, 1, [32]byte{}, []format.InlineChunk{ic}, filePut(here, "inline here", 1, []format.ChunkRef{ref}))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	held := lv.tv.held(lv.k1, 0x36, 1, [32]byte{}, folderPut(0x36, 1, 1))
	plantFile(t, f.Root(), "log/"+segName(held), held)
	junk := []byte("not a segment, at a segment's name: its own hash")
	plantFile(t, f.Root(), format.SegmentPath(wire.ObjectIDOf(junk)), junk)
	other := ref
	other.ChunkID[0] ^= 1
	cases := []struct {
		name  string
		ref   format.ChunkRef
		class wire.Class
	}{
		{"naming the first segment, whole", elsewhere(ref, wire.ObjectIDOf(s1)), 0},
		{"naming the first segment at a chunk id its table does not hold", elsewhere(other, wire.ObjectIDOf(s1)), wire.Malformed},
		{"naming a held segment", elsewhere(ref, wire.ObjectIDOf(held)), wire.Waiting},
		{"naming a segment not in the vault folder", elsewhere(ref, junkID("an inline segment not here")), wire.Waiting},
		{"naming bytes no decoder takes for a segment", elsewhere(ref, wire.ObjectIDOf(junk)), wire.Malformed},
	}
	var recs []format.Record
	for i, c := range cases {
		recs = append(recs, filePut(format.NodeID{0x35, byte(i + 1)}, c.name, 1, []format.ChunkRef{c.ref}))
	}
	s2 := lv.tv.segmentOf(lv.k1, 0x35, 1, [32]byte{}, recs...)
	plantFile(t, f.Root(), "log/"+segName(s2), s2)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()

	if got, err := readAll(t, v, headEntry(t, v, here)); err != nil || !bytes.Equal(got, data) {
		t.Errorf("a chunk inline in its own segment (0x02) reads %q, %v; want %q", got, err, data)
	}
	for i, c := range cases {
		got, err := readAll(t, v, headEntry(t, v, format.NodeID{0x35, byte(i + 1)}))
		switch {
		case c.class == 0 && (err != nil || !bytes.Equal(got, data)):
			t.Errorf("a chunk of location 0x03 %s reads %q, %v; want %q", c.name, got, err, data)
		case c.class != 0 && wire.ClassOf(err) != c.class:
			t.Errorf("a chunk of location 0x03 %s: Read gives %v; want an error of class %v", c.name, err, c.class)
		case c.class == wire.Malformed && !errors.Is(err, format.ErrChunkIDMismatch):
			t.Errorf("a chunk of location 0x03 %s: Read gives %v; want a refused chunk, wrapping format.ErrChunkIDMismatch", c.name, err)
		}
	}
}

// TestReadMovedFileWhosePutIsNotAHead checks the content of a move (design
// 3.3 step 3 and 11.6; layout L-8; the slice 4 plan's 6.8): a file whose
// put P, in segment S1, holds its chunk inline (0x02), then moved in
// segment S2, so P is no longer a head. The move's Entry names P's segment
// S1 as its content record and content home, and reads P's content, which
// Content gives too. Its chunk is inline on purpose: a chunk in a pack never
// reads the content home, so a wrong one would not show.
//
// Rules: F-126.
// Break it by: in Snapshot.Entry, take the content home from the
// version's own record rather than from its put's (the moved file reads
// no content: the move's segment holds no inline table).
func TestReadMovedFileWhosePutIsNotAHead(t *testing.T) {
	lv := newListingVault(t, "read moved file")
	o, clock := testOptions(t, "read moved file")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	data := []byte("the content of a file that is moved")
	ic, ref := inlineOf(t, lv.k1, data)
	node := format.NodeID{0x37, 1}
	s1 := lv.tv.inlineSegmentOf(lv.k1, 0x37, 1, [32]byte{}, []format.InlineChunk{ic}, filePut(node, "before", 1, []format.ChunkRef{ref}))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	put := oneHead(t, v.Snapshot(), node)
	move := format.Record{Kind: format.KindMove, NodeID: node, Name: "after", Written: 2, Base: []format.VersionID{put}}
	s2 := lv.tv.segmentOf(lv.k1, 0x37, 2, sha256.Sum256(s1), move)
	plantFile(t, f.Root(), "log/"+segName(s2), s2)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	head := oneHead(t, v.Snapshot(), node)
	if head == put {
		t.Fatal("the move did not become the head")
	}
	e := headEntry(t, v, node)
	if e.Version != head || e.ContentRecord.Segment != wire.ObjectIDOf(s1) || e.ContentHome != wire.ObjectIDOf(s1) || e.KeyID != lv.k1.ID {
		t.Errorf("the move's Entry gives the version %x, the content record in %v, the content home %v and the key id %x; want %x, the put's segment %v for both, and %x",
			e.Version[:4], e.ContentRecord.Segment, e.ContentHome, e.KeyID, head[:4], wire.ObjectIDOf(s1), lv.k1.ID)
	}
	if got, err := readAll(t, v, e); err != nil || !bytes.Equal(got, data) {
		t.Errorf("the moved file reads %q, %v; want its put's content %q", got, err, data)
	}
	if k, chunks, err := v.Content(t.Context(), node, head); err != nil || k != lv.k1.ID || !slices.Equal(chunks, []format.ChunkRef{ref}) {
		t.Errorf("Content of the move gives %x, %v, %v; want the put's key id and chunk list", k, chunks, err)
	}
}

// TestMatchContentAtVersionLengths checks MatchContent (design 5.1, M2-D29;
// the slice 4 plan's 6.8): 10,000 bytes cut into chunks of 1, 4,096 and
// 5,903 bytes, not the default chunk sizes (F-158), each chunk id computed
// under the vault key K1 (F-045), as a version's chunk list gives them. The
// same bytes match, read in small pieces too; a changed byte, a byte left
// over, and a byte short do not, nor do the bytes with two chunks' lengths
// swapped. A key id the session does not hold waits (wire.Waiting; F-187
// comes with the plan's part 10.5).
//
// Rules: F-045, F-158.
// Break it by: split the reader with DefaultChunkParams instead of the
// version's plain lengths (the same bytes do not match).
func TestMatchContentAtVersionLengths(t *testing.T) {
	lv := newListingVault(t, "match content")
	v, _, _, _ := lv.open(t, "match content")
	content := bytes.Repeat([]byte("0123456789"), 1000)
	k1 := lv.k1
	var chunks []format.ChunkRef
	for _, cut := range [][2]int{{0, 1}, {1, 4097}, {4097, 10000}} {
		id, err := format.ChunkIDOf(&k1.Key, content[cut[0]:cut[1]])
		if err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, format.ChunkRef{Location: format.InPack, ChunkID: id, PlainLen: uint32(cut[1] - cut[0])})
	}
	swapped := slices.Clone(chunks)
	swapped[1].PlainLen, swapped[2].PlainLen = swapped[2].PlainLen, swapped[1].PlainLen
	changed := bytes.Clone(content)
	changed[5000] ^= 1
	for _, c := range []struct {
		name   string
		chunks []format.ChunkRef
		r      io.Reader
		want   bool
	}{
		{"the same bytes", chunks, bytes.NewReader(content), true},
		{"the same bytes, read 7 at a time", chunks, &smallReads{b: content, n: 7}, true},
		{"a changed byte", chunks, bytes.NewReader(changed), false},
		{"a byte left over", chunks, bytes.NewReader(append(bytes.Clone(content), 'x')), false},
		{"a byte short", chunks, bytes.NewReader(content[:len(content)-1]), false},
		{"two chunks' lengths swapped", swapped, bytes.NewReader(content), false},
	} {
		if ok, err := v.MatchContent(t.Context(), k1.ID, c.chunks, c.r); err != nil || ok != c.want {
			t.Errorf("%s: MatchContent gives %v, %v; want %v", c.name, ok, err, c.want)
		}
	}
	if _, err := v.MatchContent(t.Context(), [16]byte{0xee}, chunks, bytes.NewReader(content)); wire.ClassOf(err) != wire.Waiting {
		t.Errorf("a key id the session does not hold: MatchContent gives %v; want an error of class waiting", err)
	}
}

// smallReads is a reader that gives at most n bytes of b at each Read.
type smallReads struct {
	b []byte
	n int
}

func (s *smallReads) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	k := copy(p[:min(len(p), s.n)], s.b)
	s.b = s.b[k:]
	return k, nil
}

// copiesFixture is the vault of TestReadCopiesUnderOtherNames: segment S1
// holds file F1's one chunk inline (0x02), segment S2 file F2's, and a
// third segment puts G1 and G2, whose chunks are those inline chunks,
// named by location-0x03 entries in S1 and S2 (F-176).
type copiesFixture struct {
	lv             *listingVault
	root           string
	f              *store.Folder
	s1, s2         []byte
	id1, id2       wire.ObjectID
	data           map[format.NodeID][]byte
	f1, f2, g1, g2 format.NodeID
}

func newCopiesFixture(t *testing.T, name string) *copiesFixture {
	lv := newListingVault(t, name)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	x := &copiesFixture{lv: lv, root: f.Root(), f: f,
		f1: format.NodeID{0x62, 1}, f2: format.NodeID{0x63, 1}, g1: format.NodeID{0x64, 1}, g2: format.NodeID{0x64, 2}}
	one, two := []byte("a small file, inline in its own segment"), []byte("another small file, inline in its own segment")
	ic1, ref1 := inlineOf(t, lv.k1, one)
	ic2, ref2 := inlineOf(t, lv.k1, two)
	x.s1 = lv.tv.inlineSegmentOf(lv.k1, 0x62, 1, [32]byte{}, []format.InlineChunk{ic1}, filePut(x.f1, "inline in its own segment", 1, []format.ChunkRef{ref1}))
	x.s2 = lv.tv.inlineSegmentOf(lv.k1, 0x63, 1, [32]byte{}, []format.InlineChunk{ic2}, filePut(x.f2, "inline in its own segment too", 1, []format.ChunkRef{ref2}))
	x.id1, x.id2 = wire.ObjectIDOf(x.s1), wire.ObjectIDOf(x.s2)
	s3 := lv.tv.segmentOf(lv.k1, 0x64, 1, [32]byte{},
		filePut(x.g1, "inline in the first segment", 1, []format.ChunkRef{elsewhere(ref1, x.id1)}),
		filePut(x.g2, "inline in the second segment", 1, []format.ChunkRef{elsewhere(ref2, x.id2)}))
	for _, b := range [][]byte{x.s1, x.s2, s3} {
		plantFile(t, x.root, "log/"+segName(b), b)
	}
	x.data = map[format.NodeID][]byte{x.f1: one, x.f2: two, x.g1: one, x.g2: two}
	return x
}

// rename moves S1 to its conflict-copy name in its shard folder, and S2
// into the shard folder "<xx> (1)" beside its own, which stays, empty, as a
// sync client leaves it (F-017 makes both shard folders).
func (x *copiesFixture) rename(t *testing.T) {
	t.Helper()
	renameFile(t, x.root, "log/"+segName(x.s1), "log/"+conflictCopyName(x.s1))
	plantFolder(t, x.root, "log/"+x.id2.Shard()+" (1)")
	renameFile(t, x.root, "log/"+segName(x.s2), "log/"+x.id2.Shard()+" (1)/"+x.id2.String()+".ccj")
}

// reads fails t unless each of the four files is shown and reads its
// content.
func (x *copiesFixture) reads(t *testing.T, when string, v *Vault) {
	t.Helper()
	for _, n := range []format.NodeID{x.f1, x.f2, x.g1, x.g2} {
		if _, ok := v.Snapshot().Node(n); !ok {
			t.Errorf("%s: the view does not show file %x", when, n[:2])
			continue
		}
		if got, err := readAll(t, v, headEntry(t, v, n)); err != nil || !bytes.Equal(got, x.data[n]) {
			t.Errorf("%s: file %x reads %q, %v; want %q", when, n[:2], got, err, x.data[n])
		}
	}
}

// nothingMissing fails t unless Status counts no data missing and lists
// none, and the view is not report-only.
func nothingMissing(t *testing.T, when string, v *Vault) {
	t.Helper()
	st := v.Status()
	if st.Waiting.DataMissing.Count != 0 || len(st.MissingData) != 0 || v.Snapshot().ReportOnly() {
		t.Errorf("%s: Status counts %d data missing and lists %+v, the view report-only %v; want none and not report-only",
			when, st.Waiting.DataMissing.Count, st.MissingData, v.Snapshot().ReportOnly())
	}
}

// TestReadCopiesUnderOtherNames checks that Read reads a segment that the
// vault folder holds only under another name, and that the presence of the
// segments of location-0x03 entries counts such a copy (F-019: a misnamed
// file is used exactly as if it were correctly named; F-021: any copy of an
// object is that object; F-176; the main Claude session's decision G12 of
// 2026-12-15). File F1's chunk is inline (0x02) in its own segment S1, F2's
// in S2, and G1 and G2, of a third segment, name those chunks by
// location-0x03 entries in S1 and S2. While the device is off, S1 is
// renamed to its conflict-copy name in its shard folder, and S2 moved into
// the shard folder "<xx> (1)" beside its own, which stays, empty. Then:
//   - a restart whose Open takes the cache, which merges nothing, and one
//     made to rebuild the tree (forceRebuild), each with an empty cache of
//     inline tables: the four files read their content, and nothing is
//     counted missing, at Open and through 25 hours of refreshes, a full
//     listing among them, nor listed in Status.MissingData;
//   - a device that joins the folder as renamed: the same;
//   - S1's correct name then holding the first half of S1, as a copy still
//     arriving, and S2's a file past the segment cap: an Open's session
//     reads all four from the copies, the files at the correct names not
//     hashing to their ids (F-018, F-007);
//   - S1's correct name then holding a folder, and then a link to a
//     folder: neither is a file there (F-017), so an Open's session reads
//     all four from the copies, as when the name holds nothing, and nothing
//     is counted missing (the main Claude session's decision G22 of
//     2026-12-15, finding notregular-at-name-blocks-copy-read of the review
//     of sub-step 10's round 2).
//
// Packs under other names stay the slice 4 plan's question Q23's residual
// (TestMissingPackReportedAfter24h).
//
// Rules: F-019, F-021, F-176, F-017.
// Break it by: read a segment's inline table at its correct name only
// (every read after the rename fails); or count no copy under another name
// in the check of the segments of location-0x03 entries (S1 and S2 are
// counted missing after the restarts); or publish the index of copies only
// before a batch's merge (the Open that takes the cache reads neither
// renamed segment); or check no shard of those segments again once the
// listing of log/ ends (the Open that takes the cache, the first to list the
// renamed files, counts S2, in the folder listed after its own, missing);
// or read a copy only when the correct name holds no file (the step of the
// copy still arriving fails); or take a folder or a link at a segment's
// correct name for a file that cannot be read now, which sends Read to no
// copy (segmentBytes: the steps of the folder and the link fail, F1 and G1
// unread).
func TestReadCopiesUnderOtherNames(t *testing.T) {
	x := newCopiesFixture(t, "read copies")
	o, clock := testOptions(t, "read copies")
	v := mustOpen(t, x.f, x.lv.u, o)
	x.reads(t, "before the rename", v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	x.rename(t)
	hours := func(when string, v *Vault, clock *fakeClock) {
		t.Helper()
		for range 25 {
			clock.Advance(time.Hour)
			mustRefresh(t, v)
		}
		x.reads(t, when+", 25 hours on", v)
		nothingMissing(t, when+", 25 hours on", v)
	}
	for _, c := range []struct {
		name string
		o    Options
	}{{"a restart that takes the cache", o}, {"a restart made to rebuild the tree", forceRebuild(o)}} {
		v = mustOpen(t, x.f, x.lv.u, c.o)
		x.reads(t, c.name, v)
		nothingMissing(t, c.name, v)
		hours(c.name, v, clock)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
	}

	jo, jclock := testOptions(t, "read copies joining")
	v = mustOpen(t, x.f, x.lv.u, jo)
	x.reads(t, "a joining device", v)
	nothingMissing(t, "a joining device", v)
	hours("a joining device", v, jclock)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	plantFile(t, x.root, "log/"+segName(x.s1), x.s1[:len(x.s1)/2])
	plantFile(t, x.root, "log/"+segName(x.s2), make([]byte, format.SegmentMaxSize+1))
	clock.Advance(time.Minute)
	v = mustOpen(t, x.f, x.lv.u, o)
	x.reads(t, "the correct names holding a copy still arriving and a file past the cap", v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	at := "log/" + segName(x.s1)
	removeFile(t, x.root, at)
	for _, c := range []struct {
		name  string
		plant func()
	}{
		{"S1's correct name holding a folder", func() { plantFolder(t, x.root, at) }},
		{"S1's correct name holding a link to a folder", func() {
			removeFile(t, x.root, at)
			plantLink(t, filepath.Join(x.root, filepath.FromSlash(at)), t.TempDir())
		}},
	} {
		c.plant()
		clock.Advance(time.Minute)
		v = mustOpen(t, x.f, x.lv.u, o)
		x.reads(t, c.name, v)
		nothingMissing(t, c.name, v)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// readsWith fails t unless Read of the head of node in v's view gives an
// error of class class.
func readsWith(t *testing.T, when string, v *Vault, node format.NodeID, class wire.Class) {
	t.Helper()
	if _, err := readAll(t, v, headEntry(t, v, node)); wire.ClassOf(err) != class {
		t.Errorf("%s: file %x reads with %v; want an error of class %v", when, node[:2], err, class)
	}
}

// TestReadWaitShowsInStatus checks that each way in which Read of an
// inline chunk waits for good, short of a key replacement (M7), shows in
// Status (the main Claude session's decision G12 of 2026-12-15; F-023,
// F-176), with the files of TestReadCopiesUnderOtherNames: F1's chunk
// inline (0x02) in its own segment S1, G1's named by a location-0x03 entry
// in S1:
//   - S1 removed while the device is off: at the Open after, F1 and G1
//     wait; the view is report-only, Status listing S1 among the seen
//     segments missing (F-222's sentinel) with StopReportOnly; and
//     Status.Waiting.DataMissing counts S1, which Status.MissingData lists
//     24 hours on with G1's version (design 5.7);
//   - S1 renamed while the device is off, with the budget of S4-11 so low
//     that its copy keeps no identification (Status.Overflow.Segments
//     counts it): F1 and G1 wait, the copy being one Read has no name for;
//     the view is not report-only, the sentinel counting the seen segment
//     present by that copy until the next full listing finds it again
//     (rowCopy), and Status.Waiting.DataMissing counts S1;
//   - files whose chunks are named by location-0x03 entries in segments
//     at their correct names that wait: one under a key the device does not
//     hold, counted in Status.Waiting.ForKey (F-187); one held for an
//     unknown must-understand item (F-036), counted in
//     Status.NeedsNewer.NewerFormat with StopNewerFormat; and one of another
//     format minor (F-028), counted in Status.NewerFiles; none counted in
//     Status.Waiting.DataMissing;
//   - S2, whose chunk G2 names by a location-0x03 entry, never reaching the
//     device, a file one byte past the segment cap at its correct name
//     instead: the file is never S2 (F-007), so at the Open after a restart,
//     whose tree names S2 as the listing begins, G2 waits and
//     Status.Waiting.DataMissing counts S2, which Status.MissingData lists
//     24 hours on with G2's version (the main Claude session's decision G23
//     of 2026-12-15, finding past-cap-file-hides-unmerged-0x03-segment of
//     the review of sub-step 10's round 2).
//
// A segment at its correct name that does not hash to it is counted in
// Status.Waiting.NotDelivered from the listing that reads it (F-188), as
// any file not delivered is (TestReadInlineNotDelivered). The ways that
// only two keys of a vault reach, as after a key replacement (M7), are
// filed with question Q32 (b) of the slice 4 plan: a content home or a
// 0x03 segment merged under a key this session does not hold, which no fact
// counts (the main Claude session's note (c) of 2026-12-15), one that no
// key held opens, and a held segment under a retired key.
//
// Rules: F-023, F-187, F-036, F-028, F-007.
// Break it by: give no segment of a location-0x03 entry a first-seen time
// when the listing checks its shard (the first two cases and the last count
// nothing missing); or count a segment of a location-0x03 entry found at its
// correct name at any length (lister.handle: the last case counts nothing
// missing); or list no seen segment in Status.ReportOnly (the first case);
// or count no file past S4-11's budget in Status.Overflow.Segments (the
// second case); or let the sentinel count no copy past that budget (the
// second case's view turns report-only); or count no segment under a key not
// held in Status.Waiting.ForKey, or no held segment in
// Status.NeedsNewer.NewerFormat, or no segment of another minor in
// Status.NewerFiles (the third case).
func TestReadWaitShowsInStatus(t *testing.T) {
	t.Run("the segment gone", func(t *testing.T) {
		x := newCopiesFixture(t, "read wait gone")
		o, clock := testOptions(t, "read wait gone")
		mustOpen(t, x.f, x.lv.u, o).Close()
		removeFile(t, x.root, "log/"+segName(x.s1))
		v := mustOpen(t, x.f, x.lv.u, o)
		defer v.Close()
		t0 := clock.Now()
		readsWith(t, "S1 gone", v, x.f1, wire.Waiting)
		readsWith(t, "S1 gone", v, x.g1, wire.Waiting)
		st := v.Status()
		if !v.Snapshot().ReportOnly() || !hasStop(st, StopReportOnly) || !slices.ContainsFunc(st.ReportOnly.Segments, func(s SegmentRef) bool { return s.ObjectID == x.id1 }) {
			t.Errorf("S1 gone: the view is report-only %v, Status stops %+v and lists %+v; want report-only, StopReportOnly and S1", v.Snapshot().ReportOnly(), st.Stops, st.ReportOnly.Segments)
		}
		if st.Waiting.DataMissing.Count != 1 || !st.Waiting.DataMissing.Oldest.Equal(t0) {
			t.Errorf("S1 gone: Status counts %+v data missing; want S1, first seen at %v", st.Waiting.DataMissing, t0)
		}
		clock.Advance(o.Limits.Grace)
		mustRefresh(t, v)
		if st := v.Status(); len(st.MissingData) != 1 || st.MissingData[0].Object != x.id1 ||
			!slices.Equal(st.MissingData[0].Versions, []tree.VersionRef{{Node: x.g1, Version: oneHead(t, v.Snapshot(), x.g1)}}) {
			t.Errorf("S1 gone, 24 hours on: Status lists %+v missing; want S1 with G1's version", st.MissingData)
		}
	})
	t.Run("the copy past the budget of S4-11", func(t *testing.T) {
		x := newCopiesFixture(t, "read wait past budget")
		o, _ := testOptions(t, "read wait past budget")
		o.caps = &tableCaps{keyRows: 4096, segBytes: 1, folderBytes: 128 << 10}
		mustOpen(t, x.f, x.lv.u, o).Close()
		renameFile(t, x.root, "log/"+segName(x.s1), "log/"+conflictCopyName(x.s1))
		v := mustOpen(t, x.f, x.lv.u, o)
		defer v.Close()
		readsWith(t, "S1's copy past the budget", v, x.f1, wire.Waiting)
		readsWith(t, "S1's copy past the budget", v, x.g1, wire.Waiting)
		st := v.Status()
		if v.Snapshot().ReportOnly() || st.Overflow.Segments != 1 || st.Waiting.DataMissing.Count != 1 {
			t.Errorf("S1's copy past the budget: the view is report-only %v, and Status counts %d segments past the budget and %+v data missing; want not report-only, 1 and 1",
				v.Snapshot().ReportOnly(), st.Overflow.Segments, st.Waiting.DataMissing)
		}
	})
	t.Run("segments of location-0x03 entries that wait", func(t *testing.T) {
		lv := newListingVault(t, "read wait in the folder")
		o, _ := testOptions(t, "read wait in the folder")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		k9 := lv.tv.newKey(0)
		noKey := lv.tv.segmentOf(k9, 0x65, 1, [32]byte{}, folderPut(0x65, 1, 1))
		held := lv.tv.held(lv.k1, 0x66, 1, [32]byte{}, folderPut(0x66, 1, 1))
		otherMinor := patchU16(lv.tv.segment(lv.k1, 0x67), 6, 2)
		ref := format.ChunkRef{Location: format.InlineElsewhere, ChunkID: format.ChunkID{0x68, 1}, PlainLen: 10}
		files := map[string]format.NodeID{}
		var recs []format.Record
		for i, b := range [][]byte{noKey, held, otherMinor} {
			plantFile(t, f.Root(), "log/"+segName(b), b)
			n := format.NodeID{0x68, byte(i + 1)}
			files[[]string{"under a key not held", "held", "of another minor"}[i]] = n
			recs = append(recs, filePut(n, fmt.Sprint("inline elsewhere ", i), 1, []format.ChunkRef{elsewhere(ref, wire.ObjectIDOf(b))}))
		}
		s := lv.tv.segmentOf(lv.k1, 0x68, 1, [32]byte{}, recs...)
		plantFile(t, f.Root(), "log/"+segName(s), s)
		v := mustOpen(t, f, lv.u, o)
		defer v.Close()
		for name, n := range files {
			readsWith(t, "a segment "+name, v, n, wire.Waiting)
		}
		st := v.Status()
		if st.Waiting.ForKey.Count != 1 || st.NeedsNewer.NewerFormat != 1 || !hasStop(st, StopNewerFormat) || st.NewerFiles != 1 || st.Waiting.DataMissing.Count != 0 {
			t.Errorf("Status counts %d waiting for a key, %d held with stops %+v, %d newer files and %d data missing; want 1, 1 with StopNewerFormat, 1 and 0",
				st.Waiting.ForKey.Count, st.NeedsNewer.NewerFormat, st.Stops, st.NewerFiles, st.Waiting.DataMissing.Count)
		}
	})
	t.Run("a file past the cap at the name of a 0x03 segment never merged", func(t *testing.T) {
		x := newCopiesFixture(t, "read wait past the cap")
		o, clock := testOptions(t, "read wait past the cap")
		plantFile(t, x.root, "log/"+segName(x.s2), make([]byte, format.SegmentMaxSize+1))
		mustOpen(t, x.f, x.lv.u, o).Close()
		clock.Advance(time.Minute)
		v := mustOpen(t, x.f, x.lv.u, o)
		defer v.Close()
		t0 := clock.Now()
		if _, ok := v.Snapshot().Node(x.f2); ok {
			t.Fatal("setup: the view shows F2, though S2 never reached the device")
		}
		readsWith(t, "S2 never merged, its name past the cap", v, x.g2, wire.Waiting)
		if st := v.Status(); st.Waiting.DataMissing.Count != 1 || !st.Waiting.DataMissing.Oldest.Equal(t0) {
			t.Errorf("S2 never merged, its name past the cap: Status counts %+v data missing; want S2, first seen at %v", st.Waiting.DataMissing, t0)
		}
		clock.Advance(o.Limits.Grace)
		mustRefresh(t, v)
		if st := v.Status(); len(st.MissingData) != 1 || st.MissingData[0].Object != x.id2 ||
			!slices.Equal(st.MissingData[0].Versions, []tree.VersionRef{{Node: x.g2, Version: oneHead(t, v.Snapshot(), x.g2)}}) {
			t.Errorf("S2 never merged, its name past the cap, 24 hours on: Status lists %+v missing; want S2 with G2's version", st.MissingData)
		}
	})
}

// TestReadInlineNotDelivered checks Read of an inline chunk whose segment's
// correct name holds a file that does not hash to it, as a copy still
// arriving (F-018: not delivered, never damage; F-176; finding
// inline-not-delivered-untested of the review of the slice 4 plan's
// sub-step 10 and the main Claude session's decision G14 of 2026-12-15),
// with the files of TestReadCopiesUnderOtherNames: F1's chunk inline (0x02)
// in its own segment S1, and G1's named by a location-0x03 entry in S1. In
// sessions whose cache of inline tables is empty, with S1's correct name
// holding a file of zeros of S1's length, then S1's first half:
//   - F1's chunk is not delivered (wire.NotDelivered), S1 not hashing to
//     its name, as a pack still arriving is (F-163);
//   - G1's chunk waits (wire.Waiting), S1 not hashing to its name: F-176
//     has a chunk of a location-0x03 entry wait while its segment is not
//     delivered;
//   - neither is refused, and Status.Waiting.NotDelivered counts S1's file
//     (F-188).
//
// Rules: F-018, F-176, F-188.
// Break it by: drop the hash check of a segment read for its inline table
// (the files of zeros refuse both chunks, and the halves wait for a key
// that opens them); or give the chunk of a location-0x03 entry whose
// segment is not delivered the class not delivered (G1's reads fail).
func TestReadInlineNotDelivered(t *testing.T) {
	x := newCopiesFixture(t, "read inline not delivered")
	o, clock := testOptions(t, "read inline not delivered")
	mustOpen(t, x.f, x.lv.u, o).Close()
	for _, c := range []struct {
		name string
		b    []byte
	}{{"S1's name holding zeros", make([]byte, len(x.s1))}, {"S1's name holding its first half", x.s1[:len(x.s1)/2]}} {
		plantFile(t, x.root, "log/"+segName(x.s1), c.b)
		clock.Advance(time.Minute)
		v := mustOpen(t, x.f, x.lv.u, o)
		if _, err := readAll(t, v, headEntry(t, v, x.f1)); wire.ClassOf(err) != wire.NotDelivered || !errors.Is(err, errSegmentNotItsName) {
			t.Errorf("%s: F1's chunk, inline in S1 (0x02), reads with %v; want not delivered, S1 not hashing to its name", c.name, err)
		}
		if _, err := readAll(t, v, headEntry(t, v, x.g1)); wire.ClassOf(err) != wire.Waiting || !errors.Is(err, errSegmentNotItsName) {
			t.Errorf("%s: G1's chunk, named in S1 (0x03), reads with %v; want waiting, S1 not hashing to its name (F-176)", c.name, err)
		}
		if w := v.Status().Waiting.NotDelivered; w.Count != 1 {
			t.Errorf("%s: Status counts %d files not delivered; want 1, S1's", c.name, w.Count)
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestMatchContentEmptyNeedsNoKey checks MatchContent of an empty chunk
// list (design 5.1; finding matchcontent-waits-for-folder-and-delete of the
// review of the slice 4 plan's sub-step 10 and the main Claude session's
// decision G15 of 2026-12-15): Content gives a folder's version and a
// delete the zero key id and an empty chunk list (decision C4 of
// 2026-12-14), and an empty file its key id and an empty chunk list
// (F-135). MatchContent of each answers whether the reader is empty,
// whatever the key id: an empty reader matches and a reader of one byte
// does not, and so for an empty list under a key id the session does not
// hold, which needs no key, where such a key id makes a list that holds
// chunks wait (F-187). A nil chunk list, which Entry gives while a
// version's content waits (L-8), waits with an empty reader, under the zero
// key id and under the vault key's, as Read of it does (the main Claude
// session's decision G28 of 2026-12-15, finding
// matchcontent-nil-list-matches-empty of the review of sub-step 10's round
// 2).
//
// Rules: F-135, F-187.
// Break it by: look the key id up before the chunk list (the folder's and
// the delete's empty lists wait for the zero key id, and the empty list
// under a key id not held waits); or take a nil chunk list for an empty
// one (MatchContent: the nil list matches the empty reader).
func TestMatchContentEmptyNeedsNoKey(t *testing.T) {
	lv := newListingVault(t, "match content empty")
	o, clock := testOptions(t, "match content empty")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	file, empty, folder := format.NodeID{0x69, 1}, format.NodeID{0x69, 2}, format.NodeID{0x69, 3}
	data := []byte("a file, then deleted")
	ic, ref := inlineOf(t, lv.k1, data)
	s1 := lv.tv.inlineSegmentOf(lv.k1, 0x69, 1, [32]byte{}, []format.InlineChunk{ic},
		folderPut(0x69, 3, 1), filePut(file, "a file", 1, []format.ChunkRef{ref}), filePut(empty, "an empty file", 1, nil))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	put := oneHead(t, v.Snapshot(), file)
	del := format.Record{Kind: format.KindDelete, NodeID: file, Written: 2, Base: []format.VersionID{put}}
	s2 := lv.tv.segmentOf(lv.k1, 0x69, 2, sha256.Sum256(s1), del)
	plantFile(t, f.Root(), "log/"+segName(s2), s2)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	heads, err := v.Snapshot().Heads(file)
	if err != nil || len(heads) != 1 || heads[0].Kind != format.KindDelete {
		t.Fatalf("the file's heads after the delete: %+v, %v; want the delete alone", heads, err)
	}
	for _, c := range []struct {
		name string
		n    format.NodeID
		ver  format.VersionID
		key  [16]byte
	}{
		{"a folder", folder, oneHead(t, v.Snapshot(), folder), [16]byte{}},
		{"a delete", file, heads[0].ID, [16]byte{}},
		{"an empty file", empty, oneHead(t, v.Snapshot(), empty), lv.k1.ID},
	} {
		k, chunks, err := v.Content(t.Context(), c.n, c.ver)
		if err != nil || k != c.key || chunks == nil || len(chunks) != 0 {
			t.Errorf("Content of %s gives the key id %x and %d chunks (nil %v), %v; want %x and an empty list", c.name, k, len(chunks), chunks == nil, err, c.key)
			continue
		}
		if ok, err := v.MatchContent(t.Context(), k, chunks, bytes.NewReader(nil)); !ok || err != nil {
			t.Errorf("MatchContent of %s and an empty reader gives %v, %v; want a match", c.name, ok, err)
		}
		if ok, err := v.MatchContent(t.Context(), k, chunks, bytes.NewReader([]byte{0})); ok || err != nil {
			t.Errorf("MatchContent of %s and a reader of one byte gives %v, %v; want no match", c.name, ok, err)
		}
	}
	notHeld := [16]byte{0xee}
	if ok, err := v.MatchContent(t.Context(), notHeld, []format.ChunkRef{}, bytes.NewReader(nil)); !ok || err != nil {
		t.Errorf("MatchContent of an empty list under a key id not held and an empty reader gives %v, %v; want a match", ok, err)
	}
	if _, err := v.MatchContent(t.Context(), notHeld, []format.ChunkRef{ref}, bytes.NewReader(data)); wire.ClassOf(err) != wire.Waiting {
		t.Errorf("MatchContent of a list that holds a chunk under a key id not held gives %v; want an error of class waiting (F-187)", err)
	}
	for _, key := range [][16]byte{{}, lv.k1.ID} {
		if ok, err := v.MatchContent(t.Context(), key, nil, bytes.NewReader(nil)); ok || wire.ClassOf(err) != wire.Waiting || !errors.Is(err, errContentWaiting) {
			t.Errorf("MatchContent of a nil chunk list under the key id %x and an empty reader gives %v, %v; want no match and the content waiting (L-8), as Read gives", key, ok, err)
		}
	}
}

// TestReadKeepsPackHeadersWithinBound checks the bound of the pack headers
// Read keeps for the session (design 5.7: "keeps it for the session"; the
// slice 4 plan's note of 2026-12-14 beside its 5.7, item (1); the main
// Claude session's decision G16 of 2026-12-15): 4,096 headers kept, the
// first then kept again, so it is the newest, and one more: the second,
// now the oldest, is dropped, and the 4,096 others are kept
// (maxPackHeaders), each with its own header.
//
// Rules: F-094.
// Break it by: drop no header past the bound (the second stays kept).
func TestReadKeepsPackHeadersWithinBound(t *testing.T) {
	var p packHeaders
	id := func(i int) wire.ObjectID { return wire.ObjectID{0x5d, byte(i >> 8), byte(i)} }
	header := func(i int) format.ObjectHeader { return format.ObjectHeader{KeyID: [16]byte{byte(i >> 8), byte(i)}} }
	for i := range maxPackHeaders {
		p.put(id(i), header(i))
	}
	p.put(id(0), header(0))
	p.put(id(maxPackHeaders), header(maxPackHeaders))
	if _, ok := p.get(id(1)); ok {
		t.Errorf("the oldest of %d headers kept is still kept once one more is; want it dropped", maxPackHeaders+1)
	}
	kept := 0
	for i := range maxPackHeaders + 1 {
		if h, ok := p.get(id(i)); ok {
			kept++
			if h != header(i) {
				t.Errorf("header %d kept as %+v; want %+v", i, h, header(i))
			}
		}
	}
	if kept != maxPackHeaders {
		t.Errorf("%d headers kept; want %d", kept, maxPackHeaders)
	}
}

// TestReadKeepsInlineTablesWithinBound checks the bound of the inline
// tables Read keeps (design 5.7: "at most 8 MiB"; the slice 4 plan's note
// of 2026-12-14 beside its 5.7, item (2); the main Claude session's
// decision G16 of 2026-12-15), with tables of one chunk of 1 MiB, the most
// inline data F-110 allows a segment, each counting its chunk's bytes and
// 64 more (inlineEntryCost): seven are kept within 8 MiB; the first read
// again, so it is the most recently used, an eighth drops the least
// recently used, the second, and keeps the others, each table handing out
// its own bytes.
//
// Rules: F-110.
// Break it by: drop no table past the bound (the second stays kept).
func TestReadKeepsInlineTablesWithinBound(t *testing.T) {
	var c inlineTables
	id := func(i int) wire.ObjectID { return wire.ObjectID{0x5e, byte(i)} }
	data := func(i int) []byte { return bytes.Repeat([]byte{byte('a' + i)}, 1<<20) }
	seg := func(i int) *format.Segment {
		return &format.Segment{Inline: []format.InlineChunk{{ID: format.ChunkID{byte(i)}, Data: data(i)}}}
	}
	for i := range 7 {
		c.keep(id(i), seg(i))
	}
	if c.bytes != 7*(1<<20+inlineEntryCost) {
		t.Fatalf("seven tables of 1 MiB count %d bytes; want %d", c.bytes, 7*(1<<20+inlineEntryCost))
	}
	if c.get(id(0)) == nil {
		t.Fatal("the first table is not kept")
	}
	c.keep(id(7), seg(7))
	if c.get(id(1)) != nil || c.bytes > inlineBudget {
		t.Errorf("an eighth table of 1 MiB: the least recently used is still kept, and the tables count %d bytes; want it dropped, within %d", c.bytes, inlineBudget)
	}
	for _, i := range []int{0, 2, 3, 4, 5, 6, 7} {
		tb := c.get(id(i))
		if tb == nil || len(tb.Inline) != 1 || !bytes.Equal(tb.Inline[0].Data, data(i)) {
			t.Errorf("table %d is not kept with its bytes", i)
		}
	}
}

// TestReadFoundWithinBound checks the bound of what Read finds missing
// (the slice 4 plan's note of 2026-12-14 beside its 5.7, item (6); the
// main Claude session's decision G16 of 2026-12-15): of 1,025 packs that
// Read finds missing, 1,024 are handed to the next refresh (maxReadFound),
// a pack found again keeping the larger end; and the listing session keeps
// at most 1,024 that Read handed over (listSession.readNeeds), until a
// listing finds each present, so a second refresh that is handed 1,024
// others keeps none of them, each one kept having a first-seen time
// (timers.DataMissing, whose share has room).
//
// Rules: F-023.
// Break it by: keep every pack that Read finds missing (1,025 are handed
// over); or keep every one handed over in the listing session (the second
// refresh keeps 1,024 more).
func TestReadFoundWithinBound(t *testing.T) {
	o, _ := testOptions(t, "read found within bound")
	v := &Vault{o: o}
	id := func(i int) wire.ObjectID { return wire.ObjectID{0x5f, byte(i >> 8), byte(i)} }
	for i := range maxReadFound + 1 {
		v.found.add(id(i), readNeed{end: 100})
	}
	v.found.add(id(0), readNeed{end: 200})
	if m := v.found.take(); len(m) != maxReadFound || m[id(0)].end != 200 {
		t.Errorf("%d packs found missing hand over %d, the first with the end %d; want %d, and the larger end, 200", maxReadFound+1, len(m), m[id(0)].end, maxReadFound)
	}
	ls := newListSession(&state.Timers{}, o.tableCaps().segBytes, o.timerShares(), shareUse{})
	l := &lister{v: v, ls: ls, now: fakeEpoch}
	for round := range 2 {
		for i := range maxReadFound {
			v.found.add(id(round*maxReadFound+i), readNeed{end: 100})
		}
		l.takeFound()
		if len(ls.readNeeds) != maxReadFound || len(ls.missing) != maxReadFound {
			t.Errorf("refresh %d: the listing session keeps %d packs that Read handed over, %d with a first-seen time; want %d and %d", round+1, len(ls.readNeeds), len(ls.missing), maxReadFound, maxReadFound)
		}
	}
	if _, ok := ls.readNeeds[id(maxReadFound)]; ok {
		t.Error("the second refresh kept a pack Read handed over past the bound")
	}
}
