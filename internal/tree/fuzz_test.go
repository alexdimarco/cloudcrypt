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
	"hash/crc32"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// fuzzDecodeMax is the max FuzzCacheDecode gives Decode: far above any
// input, so that only the bytes present, never a count or a length the
// cache states, bound what Decode allocates (M2 design 11.5).
const fuzzDecodeMax = 1 << 30

// Decode may allocate at most fuzzDecodePerByte bytes per byte of its
// input, plus fuzzDecodeSlack [judgement, after F-160 and FuzzMerge's
// bound in design 11.5]: the slack holds the first page of each table, of
// the name arena and of the overlay's log (about 0.4 MiB), the hash
// indexes' first slot arrays, the 64 KiB read buffer, and one read of at
// most MaxBlock bytes that the input then cuts short. A count that
// allocated before its bytes were read would pass the bound by far: 2^25
// node rows are 1 GiB.
const (
	fuzzDecodePerByte = 16
	fuzzDecodeSlack   = 8 << 20
)

// fuzzQueryCap bounds how many versions of one node the target asks
// Version, Present and Group about, since each such query reads and
// derives the node's whole history again.
const fuzzQueryCap = 16

// allocatedBy returns how many bytes fn allocated on the heap.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// imageStore is a Store over a store image as the fuzzer gives it: the bytes
// a memStore holds, a 32-byte header and then frames of a u32 length, a
// block and a CRC-32C. Read checks that the frame lies in the image and that
// its length field is the reference's, but not the CRC, so a changed byte
// inside a block reaches the tree's block decoder, which must refuse
// whatever a Store returns (layout 2.4, condition LR-9). Append adds frames
// after the image without changing the fuzzer's bytes. It is safe for
// concurrent use.
type imageStore struct {
	mu   sync.Mutex
	data []byte
}

func (m *imageStore) Read(r Ref) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Off < memHeader || r.Off > int64(len(m.data)) || int64(len(m.data))-r.Off < 8+int64(r.Len) ||
		binary.BigEndian.Uint32(m.data[r.Off:]) != r.Len {
		return nil, fmt.Errorf("imageStore: no frame of %d bytes at %d", r.Len, r.Off)
	}
	return bytes.Clone(m.data[r.Off+4 : r.Off+4+int64(r.Len)]), nil
}

func (m *imageStore) Append(blocks [][]byte) ([]Ref, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data := slices.Clip(m.data)
	refs := make([]Ref, len(blocks))
	for i, b := range blocks {
		off := len(data)
		refs[i] = Ref{Off: int64(off), Len: uint32(len(b))}
		data = binary.BigEndian.AppendUint32(data, uint32(len(b)))
		data = append(data, b...)
		data = binary.BigEndian.AppendUint32(data, crc32.Checksum(data[off:], castagnoli))
	}
	m.data = data
	return refs, nil
}

func (m *imageStore) Scan(fn func(r Ref, block []byte) error) error {
	m.mu.Lock()
	var frames []Ref
	off := int64(memHeader)
	for off+4 <= int64(len(m.data)) {
		n := binary.BigEndian.Uint32(m.data[off:])
		frames = append(frames, Ref{Off: off, Len: n})
		off += 4 + int64(n) + 4
	}
	m.mu.Unlock()
	for _, r := range frames {
		b, err := m.Read(r)
		if err != nil {
			return err
		}
		if err := fn(r, b); err != nil {
			return err
		}
	}
	return nil
}

// fuzzCacheSeeds returns caches with the store images they name, for
// FuzzCacheDecode's seed corpus: eight small sets whose caches are mostly
// what places their nodes and the folder index; the fresh merge of a set
// that fills every table the cache holds (cacheSet), in each of the release
// set's two modes; the part of that set
// with placements of every kind, without its random histories, as a fresh
// merge, merged step by step with blocks in the overlay and a removed
// segment, and spilled; the fresh merge of a set whose deleted nodes leave
// memory (deletedSet); and the snapshot of no records. Each carries a
// saturated Bloom filter, one with no pages: the filter of a snapshot
// whose Builder had no rows, once a merge adds one. A filter with pages
// takes at least 16 KiB, where any bits decode, and the fuzzer minimizes
// each input that finds new coverage, for up to a minute by default, by
// removing bytes one at a time and then in every range, so seeds of a few
// KiB leave it more of a short run to change them. TestCacheRoundTrip and
// TestCacheDecodeNeverPanics cover the pages.
func fuzzCacheSeeds(tb testing.TB) [][2][]byte {
	tb.Helper()
	var out [][2][]byte
	add := func(s *Snapshot, st *memStore, entries []Entry) {
		tb.Helper()
		key := CacheKey{Segments: segmentsOf(entries), Profile: 1, Unicode: "seed", StoreGen: [16]byte{0x47, 2}, StoreLen: st.size()}
		c := *s
		c.bloom = bloom{count: s.bloom.count, saturated: true}
		var b bytes.Buffer
		if err := c.Encode(&b, key); err != nil {
			tb.Fatalf("Encode: %v", err)
		}
		out = append(out, [2][]byte{b.Bytes(), slices.Clone(st.data)})
	}
	// addNoBlocks adds s with an image of st's header only.
	addNoBlocks := func(s *Snapshot, st *memStore, entries []Entry) {
		tb.Helper()
		add(s, st, entries)
		out[len(out)-1][1] = slices.Clone(st.data[:memHeader])
	}
	build := func(entries []Entry, refused map[format.VersionID]Refused, release map[Root]bool) (*Snapshot, *memStore) {
		tb.Helper()
		st := newMemStore()
		bld := NewBuilder(st)
		if err := bld.Add(entries); err != nil {
			tb.Fatal(err)
		}
		s, err := bld.Finish(refused, release)
		if err != nil {
			tb.Fatal(err)
		}
		return s, st
	}

	// First, small sets whose caches are mostly node rows, rows of what
	// places them and the folder index, so that the fuzzer's changes land
	// in a folder entry more often than in the seeds after them (finding
	// tests/fuzz-plant-signals-not-reliable): for n of 8 to 19, n folders,
	// each in the one before and each deleted, kept for the empty file at
	// the bottom; and n empty files with short names, half in the root and
	// half in a folder. They come first and there are 24 of them, since the
	// fuzzer gives the inputs of its corpus turns in order, a turn ends at
	// the first input that finds new coverage, and a short run has few
	// rounds of turns; and each has a store image with no block, so that a
	// turn runs more inputs: the queries that read the history then return
	// ErrStore at once. In these caches one change of a bit in 18 to 25
	// reaches the bug that fuzz_plant_test.go plants, against one in 40 to
	// 85 in the others, but for the snapshot of no records, which has no
	// folder entry [measured on 2026-12-11: every bit of every byte of each
	// cache flipped once, and counted when the planted Decode accepts the
	// bytes and Decode refuses them].
	var entries []Entry
	var s *Snapshot
	var st *memStore
	for n := 8; n < 20; n++ {
		entries = nil
		parent := root
		for i := range n {
			f := format.NodeID{0x4b, byte(i)}
			entries = append(entries, folderPut(fmt.Sprint("chain", i), f, parent, fmt.Sprint(i), 1), del(fmt.Sprint("chain gone", i), f, 2, fmt.Sprint("chain", i)))
			parent = f
		}
		entries = append(entries, filePut("chain file", format.NodeID{0x4b, 0xff}, parent, "f", 3, content{}))
		s, st = build(entries, nil, nil)
		addNoBlocks(s, st, entries)
		entries = []Entry{folderPut("flat", format.NodeID{0x4c, 0xff}, root, "F", 1)}
		for i := range n {
			p := root
			if i%2 == 1 {
				p = format.NodeID{0x4c, 0xff}
			}
			entries = append(entries, filePut(fmt.Sprint("flat", i), format.NodeID{0x4c, byte(i)}, p, fmt.Sprint(i), 1, content{}))
		}
		s, st = build(entries, nil, nil)
		addNoBlocks(s, st, entries)
	}

	entries, refused, release, _ := cacheSet(1)
	s, st = build(entries, refused, release)
	add(s, st, entries)

	// The same set in the release set's mode "every orphan root but these"
	// (the main Claude session's decision G1 of 2026-12-15), so that a seed
	// holds the mode byte 1.
	st = newMemStore()
	bld := NewBuilder(st)
	if err := bld.Add(entries); err != nil {
		tb.Fatal(err)
	}
	if s, err := bld.FinishAllBut(refused, release); err != nil {
		tb.Fatal(err)
	} else {
		add(s, st, entries)
	}

	// The part of the set with placements of every kind: randomSet's
	// histories are on nodes 1 to 4.
	random := map[format.NodeID]bool{nid(1): true, nid(2): true, nid(3): true, nid(4): true}
	entries = slices.DeleteFunc(entries, func(e Entry) bool { return random[e.Node] })
	s, st = build(entries, refused, release)
	add(s, st, entries)

	st = newMemStore()
	s = Empty(st)
	var err error
	for i := 0; i < len(entries); i += 8 {
		if s, _, err = Merge(s, Input{Add: entries[i:min(i+8, len(entries))], Refused: refused, Release: release}); err != nil {
			tb.Fatal(err)
		}
	}
	if s, _, err = Merge(s, Input{Remove: []wire.ObjectID{sid(3)}, Refused: refused, Release: release}); err != nil {
		tb.Fatal(err)
	}
	add(s, st, entries)
	if s, err = s.Spill(); err != nil {
		tb.Fatal(err)
	}
	add(s, st, entries)

	// A set whose deleted nodes leave memory (layout section 8, cut 3), so
	// that the directory of deleted nodes out of memory is in the cache.
	entries = deletedSet()
	s, st = build(entries, nil, nil)
	if s.deleted.len() == 0 {
		tb.Fatal("the fresh merge of deletedSet holds no deleted node out of memory")
	}
	add(s, st, entries)

	st = newMemStore()
	add(Empty(st), st, nil)

	// Every seed decodes, so the queries run from the first input on.
	for i, seed := range out {
		if _, _, err := Decode(bytes.NewReader(seed[0]), int64(len(seed[0])), &imageStore{data: seed[1]}); err != nil {
			tb.Fatalf("seed %d of %d bytes does not decode: %v", i, len(seed[0]), err)
		}
	}
	return out
}

// FuzzCacheDecode decodes arbitrary merged-tree cache bytes over an
// arbitrary store image (M2 design 11.5; layout 3.5, the fuzzer's input
// split in two): Decode must return a snapshot or an error wrapping
// ErrCache, never panic, and allocate within a bound of the cache's bytes,
// though it is told it may read a GiB, so nothing is sized by a count or a
// length the cache states. What decoded must then hold the placement that
// the full placement gives over its rows (wantPlacedAsFull, which
// FuzzMergeAfterDecode checks after Decode too), so that a folder entry
// whose hash is not its node's name's fails the target, though no query
// panics on it and the round trip's Decode, planted too, accepts it again
// [judgement, from the code] (the main Claude session's decision of
// 2026-12-12). Every query then runs over what decoded, the history
// queries reading the image through the tree's block decoder: none may
// panic, every error must wrap ErrStore, and the snapshot must encode to a
// cache that decodes again and encodes to the same bytes. So a snapshot
// that decodes but would make a later query panic is caught, and so is a
// block that would make a chain walk panic. One 60-second run with 4
// workers, from an empty fuzz cache, ran 105,457 inputs with
// wantPlacedAsFull, about 1,760 a second, and 103,920 without it, about
// 1,730 [measured once each on 2026-12-12 on an Apple M4 Max, under a load
// average of 9.3 and 7.6].
// Break it by: make checker.folders return at once, the bug that building
// with -tags cloudcrypt_plant_cache_bug plants in Decode itself
// (plantCacheBug): the fuzzer then finds a cache whose folder index is not
// the one the full placement gives, on which wantPlacedAsFull fails, in 10
// of 10 runs of 30 seconds, each from an empty fuzz cache with -parallel=4
// and -fuzzminimizetime=1s, at 1 to 16 seconds, 9 of them within 8
// seconds: in 4 a folder entry with another hash, in 5 one in another
// folder and in 1 one that names another node; 10 runs without
// wantPlacedAsFull, interleaved with those, found the plant in 8, at 1 to
// 28 seconds, each time List panicking on a folder entry that names a node
// row out of range [measured on 2026-12-12 on an Apple M4 Max, at commit
// 9432677 with and without that check, under a load average of 3 to 8].
// Before that check the fuzzer found a cache whose folder index names a
// node row out of range, on which List panics, in 8 of 10 such runs, at 2
// to 24 seconds [measured on 2026-12-11 on that Mac, under a load average
// of 20 to 26 from other work; one of the other two runs ended at 30
// seconds with the fuzzer's "context deadline exceeded" and no failing
// input]. Each of the 8 was such a panic: the round trip's Decode is the
// planted one too, so a cache that the check refuses only for an entry's
// hash or order decodes again, and no query panics on it [judgement, from
// the code]. At commit 2c727ee it found such a cache in 9 of 10 such runs,
// at 2 to 29 seconds, each time List panicking on it [measured on
// 2026-12-12 on that Mac, under a load average of 4 to 11 from other
// work]. When the plant was a copy of Decode, and the round trip's Decode
// kept the check, the fuzzer found the bug in 10 of 10 such runs, at 1 to
// 23 seconds, and in 7 of 10 before the first 24 seeds were added (finding
// tests/fuzz-plant-signals-not-reliable) [measured on 2026-12-11 on an
// Apple M4 Max]. A hosted runner, whose cores are slower [judgement], may
// find it less often.
func FuzzCacheDecode(f *testing.F) {
	for _, seed := range fuzzCacheSeeds(f) {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, cache, image []byte) {
		st := &imageStore{data: image}
		var s *Snapshot
		var key CacheKey
		var err error
		n := allocatedBy(func() { s, key, err = fuzzDecode(bytes.NewReader(cache), fuzzDecodeMax, st) })
		if bound := fuzzDecodePerByte*uint64(len(cache)) + fuzzDecodeSlack; n > bound {
			t.Fatalf("Decode allocated %d bytes for a cache of %d, above its bound %d", n, len(cache), bound)
		}
		if err != nil {
			if !errors.Is(err, ErrCache) || s != nil {
				t.Fatalf("Decode returned a snapshot %v and %v; want one or an error wrapping ErrCache", s != nil, err)
			}
			return
		}
		wantPlacedAsFull(t, "after Decode", s)
		queryEvery(t, s, key)
	})
}

// queryEvery runs every query of s over ids, names and paths taken from s
// itself, its deleted nodes out of memory included, and some it does not
// hold, and fails t when a store-reading
// query returns an error that does not wrap ErrStore, or when s does not
// encode to a cache that Decode reads back and that encodes to the same
// bytes. It checks no answer: the fuzzer gives tables no merge would
// make, and the target asks only that the queries stay safe.
func queryEvery(t *testing.T, s *Snapshot, key CacheKey) {
	t.Helper()
	typed := func(what string, err error) {
		t.Helper()
		if err != nil && !errors.Is(err, ErrStore) {
			t.Fatalf("%s returned %v, which does not wrap ErrStore", what, err)
		}
	}
	absentV, absentN := format.VersionID{0xab, 0xcd}, format.NodeID{0xab, 0xcd}
	var chunkIDs []format.ChunkID
	nodes := []format.NodeID{{}, absentN}
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		nodes = append(nodes, s.nodes.at(r).id)
	}
	// The deleted nodes out of memory (layout section 8, cut 3), whose
	// history queries read the chain their entries name.
	s.deleted.each(func(e *deletedNode) bool {
		nodes = append(nodes, e.id)
		return true
	})
	names := []string{"Recovered", "recovered (cloudcrypt)", "a.txt"}
	for h := uint32(1); h < s.heads.len() && len(names) < 8; h++ {
		if hr := s.heads.at(h); hasPlacement(hr.kind()) {
			names = append(names, s.names.get(hr.name))
		}
	}

	var paths []string
	for _, n := range nodes {
		if v, ok := s.Node(n); ok && v.Shown {
			paths = append(paths, shownPath(s, v))
		}
		s.List(n)
		for _, name := range names {
			s.Collides(n, name)
		}
		heads, err := s.Heads(n)
		typed("Heads", err)
		_, err = s.HeadSetDigest(n)
		typed("HeadSetDigest", err)
		vs := []format.VersionID{absentV}
		for _, h := range heads {
			vs = append(vs, h.ID)
			for _, c := range h.Chunks {
				chunkIDs = append(chunkIDs, c.ChunkID)
			}
		}
		for v, err := range s.History(n, true) {
			typed("History", err)
			if err == nil {
				vs = append(vs, v.ID)
				for _, c := range v.Chunks {
					chunkIDs = append(chunkIDs, c.ChunkID)
				}
			}
		}
		for _, v := range vs[:min(len(vs), fuzzQueryCap)] {
			_, _, err := s.Version(n, v)
			typed("Version", err)
			_, err = s.Present(n, v)
			typed("Present", err)
			s.Group(v)
		}
		first, last := vs[min(1, len(vs)-1)], vs[len(vs)-1]
		for _, pair := range [][2]format.VersionID{{last, first}, {first, last}, {last, absentV}} {
			_, err := s.Descends(n, pair[0], pair[1])
			typed("Descends", err)
		}
	}
	// The ids the heads' and the versions' chunk lists name, and for each
	// chunk row in memory, which keeps only an id's first bytes, that
	// prefix with zeros after it.
	for c := uint32(1); c < s.chunks.len(); c++ {
		var id format.ChunkID
		copy(id[:], s.chunks.at(c).prefix[:])
		chunkIDs = append(chunkIDs, id)
	}
	for _, id := range append(chunkIDs, format.ChunkID{0xab}) {
		_, _, err := s.Chunk(id)
		typed("Chunk", err)
	}
	for _, p := range append(paths, "", "/", "/Recovered", "//", "a/b/c", "/Recovered/a") {
		s.Stat(p)
	}
	s.ListRecovered()
	s.RecoveredName()
	for _, name := range names {
		s.CollidesRecovered(name)
	}
	s.Conflicts()
	s.Orphans()
	s.LosingFolders()
	s.ConflictCounts()
	objects := []wire.ObjectID{{0xab, 0xcd}}
	s.Objects(func(u ObjectUse) bool {
		objects = append(objects, u.Object)
		return len(objects) < fuzzQueryCap
	})
	for _, o := range objects {
		s.Using(o)
	}
	s.MaxRaiseLevel()
	s.OverlayBytes()
	if err := s.Canonical(io.Discard); err != nil {
		t.Fatalf("Canonical: %v", err)
	}

	var once, twice bytes.Buffer
	if err := s.Encode(&once, key); err != nil {
		t.Fatalf("a decoded snapshot does not encode: %v", err)
	}
	d, key2, err := Decode(bytes.NewReader(once.Bytes()), int64(once.Len()), s.st)
	if err != nil {
		t.Fatalf("Decode refused what Encode wrote of a decoded snapshot: %v", err)
	}
	if err := d.Encode(&twice, key2); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(once.Bytes(), twice.Bytes()) {
		t.Fatal("encoding a decoded snapshot twice gave other bytes")
	}
}

// shownPath returns the path Stat should find v at, walking up through
// the folders that show, at most once per node row.
func shownPath(s *Snapshot, v NodeView) string {
	parts := []string{v.RenderedName}
	for range s.nodes.len() {
		if v.InRecovered {
			name, _ := s.RecoveredName()
			parts = append(parts, name)
			break
		}
		if v.RenderedParent == (format.NodeID{}) {
			break
		}
		p, ok := s.Node(v.RenderedParent)
		if !ok || !p.Shown {
			break
		}
		parts = append(parts, p.RenderedName)
		v = p
	}
	slices.Reverse(parts)
	return "/" + strings.Join(parts, "/")
}
