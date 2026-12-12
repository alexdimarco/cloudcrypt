// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The tests of checkEntry and checkRefused against the record decoder,
// internal/format's DecodeRecord (finding
// merge/checkentry-accepts-format-refused-fields). ErrEntry's promise has
// two directions: the tree accepts no entry that no decoded record can be,
// which TestBuilderRefusesEntries and TestMergeRefusesEntries check case
// by case, and it refuses none that one can be. The bounds below are
// F-127's and F-172's numbers as the specification writes them, not the
// tree's constants, so that a wrong constant fails here.
const (
	specPackHeader = 42       // the smallest pack offset (F-127)
	specFrameEnd   = 33554336 // the farthest a pack frame ends (F-127)
	specInlineMax  = 1 << 20  // the largest inline entry (F-127)
	specChunkMax   = 16 << 20 // the largest chunk (F-127)
	specBaseMax    = 256      // the most base ids a record names (F-172)
)

// entryOf returns the Entry the engine copies out of decoded record rec
// (Entry's doc), read at index in its segment.
func entryOf(rec *format.Record, index int) Entry {
	return Entry{
		Version: rec.VersionID, Kind: rec.Kind, Node: rec.NodeID, Parent: rec.ParentID, Name: rec.Name,
		NodeKind: rec.NodeKind, Size: rec.Size, Modified: rec.Modified, Executable: rec.Executable,
		Chunks: rec.Chunks, Base: rec.Base, Written: rec.Written, Target: rec.Target, Level: rec.Level,
		Home: Home{Index: index},
	}
}

// recordOf returns the record that e is a copy of, without its version id.
func recordOf(e *Entry) format.Record {
	return format.Record{
		Kind: e.Kind, NodeID: e.Node, ParentID: e.Parent, Name: e.Name, NodeKind: e.NodeKind, Size: e.Size,
		Modified: e.Modified, Executable: e.Executable, Chunks: e.Chunks, Base: e.Base, Written: e.Written, Target: e.Target,
	}
}

// randomBytes fills b from r.
func randomBytes(r *rand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(r.Uint32())
	}
}

// TestCheckEntryRefusesNoDecodedRecord checks that checkEntry accepts every
// entry a decoded record gives, and checkRefused a refused-version map of
// the versions they are (finding
// merge/checkentry-accepts-format-refused-fields, whose check ran 200,000
// records so; this runs 50,000, in 0.7 seconds, and 4.9 under the race
// detector [measured once, Apple M4 Max]). Records of every kind the merge
// takes are made at random, with chunk-list entries at F-127's bounds as
// often as within them (a pack entry at offset 42 or whose frame ends at
// 33,554,336, a plain length of 1, of 1 MiB inline or of 16 MiB in a
// pack), names of up to 1,024 bytes and base lists of up to 256 ids;
// format.EncodeRecord keeps those a reader accepts, and each is also tried
// with one to three of its bytes changed at random, kept when
// format.DecodeRecord accepts it. Each kept record gives an Entry, which
// checkEntry must accept, and the versions among them, with their nodes
// and base lists, a refused-version map, which checkRefused must accept.
// Rules: F-127, F-172.
// Break it by: in checkChunkRef, refuse an inline entry of 1 MiB, writing
// >= for > in its bound; or in checkRefused, refuse a base list of 256 ids.
func TestCheckEntryRefusesNoDecodedRecord(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 9))
	id := func() (v format.VersionID) {
		randomBytes(r, v[:])
		return v
	}
	object := func() (o wire.ObjectID) {
		randomBytes(r, o[:])
		return o
	}
	node := func() (n format.NodeID) {
		randomBytes(r, n[:])
		n[0] |= 1
		return n
	}
	bases := func(n int) []format.VersionID {
		out := make([]format.VersionID, n)
		for i := range out {
			out[i] = id()
		}
		slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		return slices.Compact(out)
	}
	baseCount := func(least int) int {
		if r.IntN(50) == 0 {
			return specBaseMax
		}
		return max(least, r.IntN(4)*r.IntN(86))
	}
	chunk := func() format.ChunkRef {
		c := format.ChunkRef{ChunkID: format.ChunkID(id())}
		switch r.IntN(3) {
		case 0:
			c.Location, c.Object = format.InPack, object()
			c.PlainLen = []uint32{1, 1 + uint32(r.IntN(1<<20)), specChunkMax}[r.IntN(3)]
			c.SealedLen = c.PlainLen + 40
			switch r.IntN(3) {
			case 0:
				c.Offset = specPackHeader
			case 1:
				c.Offset = specFrameEnd - uint64(c.SealedLen)
			default:
				c.Offset = specPackHeader + uint64(r.IntN(specFrameEnd-specPackHeader-int(c.SealedLen)+1))
			}
		case 1:
			c.Location = format.InlineHere
			c.PlainLen = []uint32{1, 1 + uint32(r.IntN(1<<20)), specInlineMax}[r.IntN(3)]
		default:
			c.Location, c.Object = format.InlineElsewhere, object()
			c.PlainLen = []uint32{1, 1 + uint32(r.IntN(1<<20)), specInlineMax}[r.IntN(3)]
		}
		return c
	}

	refused := make(map[format.VersionID]Refused)
	kinds := make(map[format.RecordKind]int)
	made, checked, mutated, atBounds := 0, 0, 0, 0
	try := func(raw []byte) bool {
		rec, err := format.DecodeRecord(raw)
		if err != nil || !rec.Known() || rec.Kind == format.KindRaiseMinWriter {
			return false
		}
		e := entryOf(&rec, r.IntN(1000))
		checked++
		if err := checkEntry(&e); err != nil {
			t.Fatalf("a record DecodeRecord accepts (kind %#x, %d base ids, %d chunks, size %d, name of %d bytes): checkEntry: %v", byte(rec.Kind), len(rec.Base), len(rec.Chunks), rec.Size, len(rec.Name), err)
		}
		if isVersionKind(rec.Kind) {
			refused[rec.VersionID] = Refused{Node: rec.NodeID, Base: rec.Base}
		}
		return true
	}
	for i := range 50000 {
		rec := format.Record{NodeID: node(), Written: int64(r.Uint64())}
		switch r.IntN(5) {
		case 0, 1:
			rec.Kind, rec.Modified, rec.ParentID = format.KindPut, int64(r.Uint64()), node()
			if r.IntN(4) == 0 {
				rec.ParentID = format.NodeID{}
			}
			rec.Name = fmt.Sprintf("n%d", i)
			if r.IntN(50) == 0 {
				rec.Name = string(bytes.Repeat([]byte{'z'}, 1024))
			}
			rec.NodeKind = format.NodeFolder
			if r.IntN(2) == 0 {
				rec.NodeKind, rec.Executable = format.NodeFile, r.IntN(2) == 0
				for range r.IntN(6) {
					c := chunk()
					rec.Chunks = append(rec.Chunks, c)
					rec.Size += uint64(c.PlainLen)
				}
			}
			rec.Base = bases(baseCount(0))
		case 2:
			rec.Kind, rec.ParentID, rec.Name, rec.Base = format.KindMove, node(), fmt.Sprintf("m%d", i), bases(1)
		case 3:
			rec.Kind, rec.Base = format.KindDelete, bases(baseCount(1))
		default:
			rec.Kind, rec.Target = format.KindDiscard, id()
			if r.IntN(5) == 0 {
				rec.Target = format.VersionID{}
			}
		}
		raw, err := format.EncodeRecord(&rec)
		if errors.Is(err, format.ErrWouldBeRefused) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		made++
		kinds[rec.Kind]++
		for _, c := range rec.Chunks {
			if c.Offset == specPackHeader || c.Location == format.InPack && c.Offset+uint64(c.SealedLen) == specFrameEnd ||
				c.Location != format.InPack && c.PlainLen == specInlineMax || c.PlainLen == specChunkMax {
				atBounds++
				break
			}
		}
		if !try(raw) {
			t.Fatalf("DecodeRecord refuses what EncodeRecord wrote, of kind %#x", byte(rec.Kind))
		}
		for range 3 {
			m := slices.Clone(raw)
			for range 1 + r.IntN(3) {
				m[r.IntN(len(m))] = byte(r.Uint32())
			}
			if try(m) {
				mutated++
			}
		}
	}
	if err := checkRefused(refused); err != nil {
		t.Fatalf("a refused-version map of %d decoded versions: %v", len(refused), err)
	}
	t.Logf("%d records made, by kind %v, %d of them with a chunk at a bound of F-127; %d decoded records checked, %d of them changed at random; %d versions in the refused-version map", made, kinds, atBounds, checked, mutated, len(refused))
	if atBounds < 1000 || mutated < 1000 {
		t.Fatalf("%d records with a chunk at a bound and %d changed records checked; the generator should give at least 1,000 of each", atBounds, mutated)
	}
}

// TestCheckEntryRefusesWhatTheDecoderRefuses checks that checkEntry refuses
// a file put exactly when the record decoder refuses its record, for chunk
// lists and sizes at and around F-127's bounds (finding
// merge/checkentry-accepts-format-refused-fields): one to four entries,
// each a pack entry at offset 41, 42 or 43, or whose frame ends at
// 33,554,335, 33,554,336 or 33,554,337, of a sealed length of its plain
// length plus 39, 40 or 41, or an inline entry, here or elsewhere, of 1 MiB
// less a byte, 1 MiB or 1 MiB and a byte, each with a plain length of 0, 1,
// 16 MiB, 16 MiB and a byte or between; and a size of the plain lengths'
// sum, a byte less or a byte more. The decoder's verdict is
// format.EncodeRecord's, which decodes what it writes and refuses what a
// reader would (F-177). Each verdict must occur at least 1,000 times.
// Rules: F-127.
// Break it by: in checkEntry, leave out the check that a file's size is
// the sum of its chunks' plain lengths; or in checkChunkRef, leave out the
// bound on where a pack frame ends.
func TestCheckEntryRefusesWhatTheDecoderRefuses(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 17))
	plain := func(inline bool) uint32 {
		if inline && r.IntN(2) == 0 {
			return specInlineMax - 1 + uint32(r.IntN(3))
		}
		return []uint32{0, 1, 1 + uint32(r.IntN(1<<20)), specChunkMax, specChunkMax + 1}[r.IntN(5)]
	}
	chunk := func(i int) format.ChunkRef {
		c := format.ChunkRef{ChunkID: cid(fmt.Sprint("agree ", i))}
		switch r.IntN(3) {
		case 0:
			c.Location, c.Object = format.InPack, sid(4)
			c.PlainLen = plain(false)
			c.SealedLen = c.PlainLen + 39 + uint32(r.IntN(3))
			if r.IntN(2) == 0 {
				c.Offset = specPackHeader - 1 + uint64(r.IntN(3))
			} else {
				c.Offset = specFrameEnd - 1 + uint64(r.IntN(3)) - uint64(c.SealedLen)
			}
		case 1:
			c.Location, c.PlainLen = format.InlineHere, plain(true)
		default:
			c.Location, c.Object, c.PlainLen = format.InlineElsewhere, sid(5), plain(true)
		}
		return c
	}
	var accepted, refused int
	for i := range 20000 {
		var c content
		for j := range 1 + r.IntN(4) {
			ch := chunk(4*i + j)
			c.chunks = append(c.chunks, ch)
			c.size += uint64(ch.PlainLen)
		}
		switch k := r.IntN(4); {
		case k == 0 && c.size > 0:
			c.size--
		case k == 1:
			c.size++
		}
		c.exec = r.IntN(2) == 0
		e := filePut(fmt.Sprint("agree ", i), nid(1), root, "f.txt", int64(i), c)
		rec := recordOf(&e)
		_, err := format.EncodeRecord(&rec)
		if err != nil && !errors.Is(err, format.ErrWouldBeRefused) {
			t.Fatal(err)
		}
		cerr := checkEntry(&e)
		if (cerr != nil) != (err != nil) {
			t.Fatalf("put %d, size %d, chunks %+v: checkEntry %v; the decoder %v", i, c.size, c.chunks, cerr, err)
		}
		if err != nil {
			refused++
		} else {
			accepted++
		}
	}
	t.Logf("%d puts accepted by both, %d refused by both", accepted, refused)
	if accepted < 1000 || refused < 1000 {
		t.Fatalf("%d puts accepted and %d refused; the generator should give at least 1,000 of each", accepted, refused)
	}
}
