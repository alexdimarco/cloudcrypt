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
	"hash/maphash"
	"maps"
	"math/bits"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// chainedEdits returns n edits over nodes nodes, in segments of 1,000
// records, each naming the node's edit before it, labelled with tag.
func chainedEdits(tag string, n, nodes int) []Entry {
	out := make([]Entry, 0, n)
	for i := range n {
		var bases []string
		if i >= nodes {
			bases = []string{fmt.Sprint(tag, i-nodes)}
		}
		e := edit(fmt.Sprint(tag, i), nid(byte(1+i%nodes)), int64(1+i), bases...)
		out = append(out, in(e, byte(1+i/1000), i%1000))
	}
	return out
}

// falseMaybes returns how many of n ids that no record has the snapshot's
// Bloom filter answers "maybe" for.
func falseMaybes(s *Snapshot, n int) int {
	maybes := 0
	for i := range n {
		id := vid(fmt.Sprint("never merged ", i))
		if s.bloom.mayContain(&id) {
			maybes++
		}
	}
	return maybes
}

// TestBuilderBloomForNoRows checks that a Builder with no rows, a new
// vault's or a rebuild of a set with no records, gives a Bloom filter
// built for emptyBloomIDs, as Empty does, not one built for no id
// (finding concurrency/bloom-rebuild-after-empty-builder-sized-for-two):
// such a filter answers "maybe" for every id once one is added, so every
// node a merge touches would take the slow path until a spill. After 1,000
// records merged into it, it must still rule out 99% of 100,000 ids that
// no record has.
// Break it by: in Builder.Finish, build the filter for bloomFor(b.total)
// alone.
func TestBuilderBloomForNoRows(t *testing.T) {
	s, err := NewBuilder(newMemStore()).Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.bloom.capacity < emptyBloomIDs || s.bloom.saturated {
		t.Fatalf("the empty Builder's filter is built for %d ids (saturated %v), want at least %d", s.bloom.capacity, s.bloom.saturated, emptyBloomIDs)
	}
	if s, _, err = Merge(s, Input{Add: chainedEdits("nr", 1000, 50)}); err != nil {
		t.Fatal(err)
	}
	if got := falseMaybes(s, 100000); s.bloom.saturated || got >= 1000 {
		t.Errorf("after 1,000 records the filter is saturated %v and answers maybe for %d of 100,000 absent ids, want under 1,000", s.bloom.saturated, got)
	}
}

// TestSpillSizesASaturatedFilter checks that a Bloom filter built for no
// id, as a cache may hold one, counts the ids added to it, so that the
// next Spill builds the filter again for twice as many (layout 2.2; finding
// concurrency/bloom-rebuild-after-empty-builder-sized-for-two). Before,
// the count stayed 0 and Spill built a filter for 2 ids that it then
// filled with every id of the Store: 20,000 ids gave 5.5% false "maybe"
// answers until the next spill, against under 1% here.
// Break it by: in bloom.add, return before counting when the filter was
// built for none.
func TestSpillSizesASaturatedFilter(t *testing.T) {
	const n = 20000
	s := Empty(newMemStore())
	s.bloom = newBloom(0)
	s, _, err := Merge(s, Input{Add: chainedEdits("sat", n, 200)})
	if err != nil {
		t.Fatal(err)
	}
	if !s.bloom.saturated || s.bloom.count != n {
		t.Fatalf("after %d records the filter built for none is saturated %v with count %d, want saturated with count %d", n, s.bloom.saturated, s.bloom.count, n)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	if s.bloom.saturated || s.bloom.capacity < 2*n {
		t.Errorf("after the spill the filter is built for %d ids (saturated %v), want at least %d", s.bloom.capacity, s.bloom.saturated, 2*n)
	}
	if got := falseMaybes(s, 100000); got >= 1000 {
		t.Errorf("after the spill the filter answers maybe for %d of 100,000 absent ids, want under 1,000", got)
	}
}

// wideNode returns the node id of file i of a test with many files.
func wideNode(i int) format.NodeID {
	return format.NodeID{0x57, byte(i >> 16), byte(i >> 8), byte(i)}
}

// chunksOf returns content of k inline chunks of one byte, made from v.
func chunksOf(v string, k int) content {
	c := content{size: uint64(k)}
	for i := range k {
		c.chunks = append(c.chunks, format.ChunkRef{Location: format.InlineHere, ChunkID: cid(fmt.Sprint(v, "/", i)), PlainLen: 1})
	}
	return c
}

// TestAllocChunksReadsFewFreeRanges checks that allocating a head's chunk
// rows examines a few entries of the free chunk ranges, however many are
// free (finding hostile/free-chunk-range-scan). Before, an allocation that
// found no free range of its exact length read every free length and
// every start of each, so a merge of k files cost k times the free ranges.
// Two cases, each at n and 2n: n files of one chunk emptied, which leaves
// free ranges of length 1, then n files of two chunks, which no free range
// fits; and n files of 2, 4, ..., 2n chunks emptied, which leaves a free
// range of each even length, then n files of 2n-1, 2n-3, ..., 1 chunks,
// each taking the shortest longer range. The entries examined (the
// counting hook freeRangesRead) must grow at most 2.5 times when n
// doubles, and be at most 2 log2 of the free lengths plus 2 per
// allocation; and each result must list as the fresh merge of its records
// does.
// Break it by: in smallTables.longerFree, read the free lengths one by one
// from the shortest, through freeLen, instead of searching them.
func TestAllocChunksReadsFewFreeRanges(t *testing.T) {
	type outcome struct{ reads, allocs, lengths int }
	run := func(t *testing.T, n int, first, second func(i int) int) outcome {
		t.Helper()
		s := Empty(newMemStore())
		var all, puts []Entry
		for i := range n {
			v := fmt.Sprint("a", i)
			puts = append(puts, in(filePut(v, wideNode(i), root, v, 1, chunksOf(v, first(i))), 1, i))
		}
		var err error
		if s, _, err = Merge(s, Input{Add: puts}); err != nil {
			t.Fatal(err)
		}
		all = append(all, puts...)
		var empties []Entry
		for i := range n {
			v := fmt.Sprint("a", i)
			empties = append(empties, in(filePut(fmt.Sprint("e", i), wideNode(i), root, v, 2, content{}, v), 2, i))
		}
		if s, _, err = Merge(s, Input{Add: empties}); err != nil {
			t.Fatal(err)
		}
		all = append(all, empties...)
		lengths := len(s.small.freeLens)
		var news []Entry
		for i := range n {
			v := fmt.Sprint("b", i)
			news = append(news, in(filePut(v, wideNode(n+i), root, v, 3, chunksOf(v, second(i))), 3, i))
		}
		reads := freeRangesReadDuring(func() {
			if s, _, err = Merge(s, Input{Add: news}); err != nil {
				t.Fatal(err)
			}
		})
		all = append(all, news...)
		if got, want := canonical(t, s), canonical(t, fresh(t, all, nil, nil)); got != want {
			t.Fatalf("n %d: the listing differs from the fresh merge's", n)
		}
		return outcome{reads: reads, allocs: n, lengths: lengths}
	}
	for _, tc := range []struct {
		name          string
		n             int
		first, second func(n, i int) int
	}{
		{"ranges of one length, then longer lists", 1000, func(_, _ int) int { return 1 }, func(_, _ int) int { return 2 }},
		{"ranges of every even length, then odd lists", 150, func(_, i int) int { return 2 * (i + 1) }, func(n, i int) int { return 2*(n-i) - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := func(n int) outcome {
				return run(t, n, func(i int) int { return tc.first(n, i) }, func(i int) int { return tc.second(n, i) })
			}
			a, b := at(tc.n), at(2*tc.n)
			t.Logf("n %d: %d entries read for %d allocations, %d free lengths; n %d: %d for %d, %d", tc.n, a.reads, a.allocs, a.lengths, 2*tc.n, b.reads, b.allocs, b.lengths)
			if float64(b.reads) > 2.5*float64(max(a.reads, 1)) {
				t.Errorf("entries read grew %.1f times when n doubled (%d to %d), want at most 2.5", float64(b.reads)/float64(max(a.reads, 1)), a.reads, b.reads)
			}
			for _, o := range []outcome{a, b} {
				if limit := o.allocs * (2*bits.Len(uint(o.lengths)) + 2); o.reads > limit {
					t.Errorf("%d entries read for %d allocations with %d free lengths, want at most %d", o.reads, o.allocs, o.lengths, limit)
				}
			}
		})
	}
}

// sameChunks returns content of n inline chunk-list entries that all name
// chunk id of one byte, as a zero-filled file's list, or a record that
// repeats one inline chunk, holds.
func sameChunks(id format.ChunkID, n int) content {
	c := content{size: uint64(n)}
	for range n {
		c.chunks = append(c.chunks, format.ChunkRef{Location: format.InlineHere, ChunkID: id, PlainLen: 1})
	}
	return c
}

// TestChunkIndexLinearInEqualIDs checks that the chunk index costs time
// linear in its rows when many share one chunk id (finding
// hostile/chunk-index-equal-ids). Before, each row had a slot in one probe
// chain with every row of its id, so n equal ids cost about n*n/2 slot
// reads to insert, and each removal read the chain: a record may repeat
// one inline chunk about 30,800 times (F-110, F-127), and a zero-filled
// file gives every chunk one id. At n and 2n equal ids, n = 8,000, the
// slots the hash indexes read (the counting hook indexProbes) must grow at
// most 3 times, for each of: one file of n equal ids merged; it edited to
// n-1; Chunk of the id; n files of that one chunk built (Builder.Finish);
// the cache of those decoded; and the n files edited in one merge. Linear
// growth read 1.9 to 2.4 times in 15 runs, and quadratic growth reads 4
// times; each count is the least of three runs, each under a hash seed of
// its own, since where a seed puts the keys moves a single run's count by
// up to a quarter. Each Chunk must find the id.
// Break it by: set chunkChain to 1 << 30, so that every row of a prefix
// stays on its prefix's probe chain, as before.
func TestChunkIndexLinearInEqualIDs(t *testing.T) {
	id := cid("one chunk for all")
	saved := idxSeed
	t.Cleanup(func() { idxSeed = saved })
	measure := func(t *testing.T, n int) map[string]int {
		t.Helper()
		least := map[string]int{}
		for range 3 {
			idxSeed = maphash.MakeSeed()
			for step, c := range measureOnce(t, id, n) {
				if l, ok := least[step]; !ok || c < l {
					least[step] = c
				}
			}
		}
		return least
	}
	const n = 8000
	a, b := measure(t, n), measure(t, 2*n)
	for _, step := range slices.Sorted(maps.Keys(a)) {
		t.Logf("%s: %d slots read at %d equal ids, %d at %d", step, a[step], n, b[step], 2*n)
		if float64(b[step]) > 3*float64(a[step]) {
			t.Errorf("%s: the slots read grew %.1f times when the equal ids doubled (%d to %d), want at most 3", step, float64(b[step])/float64(a[step]), a[step], b[step])
		}
	}
}

// measureOnce returns, for each step of TestChunkIndexLinearInEqualIDs at
// n equal ids of id, the slots the hash indexes read.
func measureOnce(t *testing.T, id format.ChunkID, n int) map[string]int {
	t.Helper()
	got := map[string]int{}
	merge := func(s *Snapshot, e ...Entry) *Snapshot {
		t.Helper()
		s, _, err := Merge(s, Input{Add: e})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	chunk := func(s *Snapshot) {
		t.Helper()
		if _, ok, err := s.Chunk(id); !ok || err != nil {
			t.Fatalf("Chunk of the shared id: %v, %v", ok, err)
		}
	}
	var s *Snapshot
	got["one file, merged"] = indexProbesDuring(func() {
		s = merge(Empty(newMemStore()), filePut("z1", wideNode(0), root, "zeros.img", 1, sameChunks(id, n)))
	})
	got["one file, edited"] = indexProbesDuring(func() {
		s = merge(s, filePut("z2", wideNode(0), root, "zeros.img", 2, sameChunks(id, n-1), "z1"))
	})
	got["Chunk"] = indexProbesDuring(func() { chunk(s) })

	st := newMemStore()
	b := NewBuilder(st)
	var files, edits []Entry
	for i := range n {
		v := fmt.Sprint("c", i)
		files = append(files, in(filePut(v, wideNode(1+i), root, v, 1, sameChunks(id, 1)), 1, i))
		edits = append(edits, in(filePut(fmt.Sprint("d", i), wideNode(1+i), root, v, 2, sameChunks(id, 2), v), 2, i))
	}
	if err := b.Add(files); err != nil {
		t.Fatal(err)
	}
	got["n files, built"] = indexProbesDuring(func() {
		var err error
		if s, err = b.Finish(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	var cache bytes.Buffer
	if err := s.Encode(&cache, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	got["n files, decoded"] = indexProbesDuring(func() {
		var err error
		if s, _, err = Decode(bytes.NewReader(cache.Bytes()), int64(cache.Len()), st); err != nil {
			t.Fatal(err)
		}
	})
	got["n files, edited"] = indexProbesDuring(func() { s = merge(s, edits...) })
	chunk(s)
	return got
}

// TestCacheDecodeRefusesSharedHeadID checks that Decode refuses a cache in
// which one version id is a head of two nodes (layout section 7, condition
// LR-9: a repeated id in any indexed table). No record set gives one,
// since a version id is the hash of the record's bytes, its node id among
// them (F-129), and such a cache put every head of the id on one probe
// chain of the head index: 80,000 heads of one id took 2.2 s to decode
// (finding hostile/chunk-index-equal-ids). Two folders whose heads share
// an id, and 1,000, must be refused.
// Break it by: in checker.lists, leave out the look-up of each head's id
// in the head index before the head joins it.
func TestCacheDecodeRefusesSharedHeadID(t *testing.T) {
	for _, n := range []int{2, 1000} {
		st := newMemStore()
		b := NewBuilder(st)
		var folders []Entry
		for i := range n {
			folders = append(folders, in(folderPut(fmt.Sprint("sh", i), wideNode(i), root, fmt.Sprint("d", i), 1), 1, i))
		}
		if err := b.Add(folders); err != nil {
			t.Fatal(err)
		}
		s, err := b.Finish(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := corrupt(s)
		for h := uint32(1); h < c.heads.len(); h++ {
			c.heads.mut(h).id = vid("one id for every head")
		}
		if _, err := damagedRoundTrip(t, c, st); !errors.Is(err, ErrCache) {
			t.Errorf("%d heads of one id: Decode gave %v, want an error wrapping ErrCache", n, err)
		}
	}
}

// TestChunkIndexManyRowsAnswerAsFresh checks that the chunk index answers
// as the fresh merge does when one chunk id has more rows than its
// prefix's chain keeps (chunkChain), so that rows take places, give them
// up, and move to the chain when its last row of the prefix goes (finding
// hostile/chunk-index-equal-ids): 40 files each name one chunk id three
// times, at pack locations that differ, merged at once; half are edited
// to drop it, and spilled; a quarter put it back at other locations; and
// the edits' segment is removed. After each step, and after a round trip
// through the cache, every answer, Chunk of each id included, must equal
// the fresh merge's.
// Break it by: in unindexChunk, leave out the move of the row of the last
// place to the chain when the chain's last row of the prefix goes.
func TestChunkIndexManyRowsAnswerAsFresh(t *testing.T) {
	shared := cid("one id, many places")
	const files = 40
	placesOf := func(i, gen int) content {
		var c content
		for j := range 3 {
			plain := uint32(100 + (i*7+j+gen*3)%23)
			c.chunks = append(c.chunks, format.ChunkRef{
				Location: format.InPack, ChunkID: shared, Object: sid(byte(10 + (i*7+j*3+gen)%50)),
				Offset: 42 + uint64((i*13+j*5+gen*11)%17)*1000, SealedLen: plain + sealOverhead, PlainLen: plain,
			})
			c.size += uint64(plain)
		}
		return c
	}
	alone := func(v string) content { return inline("alone "+v, 10) }
	var nodes []format.NodeID
	for i := range files {
		nodes = append(nodes, wideNode(i))
	}
	st := newMemStore()
	s := Empty(st)
	var all []Entry
	check := func(step string, s *Snapshot) {
		t.Helper()
		if got, want := everything(t, s, all, nodes), everything(t, fresh(t, all, nil, nil), all, nodes); got != want {
			t.Fatalf("%s: the snapshot answers otherwise than the fresh merge: %s", step, firstDiff(got, want))
		}
	}
	merge := func(step string, in Input) {
		t.Helper()
		var err error
		if s, _, err = Merge(s, in); err != nil {
			t.Fatal(err)
		}
		gone := map[wire.ObjectID]bool{}
		for _, id := range in.Remove {
			gone[id] = true
		}
		all = append(slices.DeleteFunc(all, func(e Entry) bool { return gone[e.Home.Segment] }), in.Add...)
		check(step, s)
	}
	var puts, edits, again []Entry
	for i := range files {
		v := fmt.Sprint("p", i)
		puts = append(puts, in(filePut(v, wideNode(i), root, v, 1, placesOf(i, 0)), 1, i))
		if i < files/2 {
			edits = append(edits, in(filePut(fmt.Sprint("e", i), wideNode(i), root, v, 2, alone(v), v), 2, i))
		}
		if i < files/4 {
			again = append(again, in(filePut(fmt.Sprint("a", i), wideNode(i), root, v, 3, placesOf(i, 1), fmt.Sprint("e", i)), 3, i))
		}
	}
	merge("the puts", Input{Add: puts})
	if _, m := s.placed((*[chunkPrefix]byte)(shared[:chunkPrefix]), hashBytes(shared[:chunkPrefix])); m == 0 {
		t.Fatalf("120 rows of one id hold no places: the test does not reach them")
	}
	merge("the edits", Input{Add: edits})
	var err error
	if s, err = s.Spill(); err != nil {
		t.Fatal(err)
	}
	merge("the puts again", Input{Add: again})
	merge("the edits' segment removed", Input{Remove: []wire.ObjectID{sid(2)}})
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreLen: st.size()}); err != nil {
		t.Fatal(err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
	if err != nil {
		t.Fatal(err)
	}
	check("a round trip", d)
}
