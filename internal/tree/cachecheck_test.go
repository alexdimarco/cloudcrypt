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
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Caches that pass every check Decode made before the fixes of findings
// hostile/cache-folder-hash-unchecked and hostile/cache-rparent-unchecked,
// and that a later merge or query then trips on. Each test damages a
// snapshot in memory, encodes it, and requires Decode to refuse the bytes
// (layout section 7); when Decode accepts them, it runs what goes wrong
// next and says what happened.

// damagedRoundTrip encodes c, a snapshot a test damaged in memory, under a
// key of st's length, and decodes the bytes over st, as Open would.
func damagedRoundTrip(t *testing.T, c *Snapshot, st *memStore) (*Snapshot, error) {
	t.Helper()
	var b bytes.Buffer
	if err := c.Encode(&b, CacheKey{StoreGen: [16]byte{0x47, 4}, StoreLen: st.size()}); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
	return d, err
}

// afterAccept runs fn, which uses a snapshot Decode should have refused,
// and returns what it reports, or the panic it ends in.
func afterAccept(fn func() string) (what string) {
	defer func() {
		if r := recover(); r != nil {
			what = fmt.Sprintf("panicked: %v", r)
		}
	}()
	return fn()
}

// spilled merges entries into an empty snapshot over a new Store and
// spills it, so that every row is in the Store, as after a session.
func spilled(t *testing.T, entries ...Entry) (*Snapshot, *memStore) {
	t.Helper()
	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: entries})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatalf("Spill: %v", err)
	}
	return s, st
}

// TestCacheDecodeRefusesFolderHash checks that Decode refuses a folder
// index entry whose key hash is not the hash of its node's stored name's
// collision key (layout section 7: folder entries "disagreeing with their
// nodes"; finding hostile/cache-folder-hash-unchecked). The folder holds
// one entry, so any hash keeps the order. Accepted, the snapshot's Stat
// misses the node, and the next merge that moves it panics in the folder
// index, at every Open once a catch-up merge has moved it.
// Break it by: in checker.folders, skip the comparison of an entry's hash
// with its node's name's.
func TestCacheDecodeRefusesFolderHash(t *testing.T) {
	a := nid(1)
	s, st := spilled(t, folderPut("alpha", a, root, "alpha", 1))
	if s.folders.len() != 1 {
		t.Fatalf("%d folder entries, want 1", s.folders.len())
	}
	c := corrupt(s)
	c.folders.mut(0).hash ^= 1
	d, err := damagedRoundTrip(t, c, st)
	if errors.Is(err, ErrCache) && d == nil {
		return
	}
	what := afterAccept(func() string {
		_, found := d.Stat("/alpha")
		_, _, err := Merge(d, Input{Add: []Entry{in(move("beta", a, root, "beta", 2, "alpha"), 2, 0)}})
		return fmt.Sprintf("Stat(\"/alpha\") found it: %v; a move to \"beta\" then returned %v", found, err)
	})
	t.Fatalf("Decode gave %v, %v; want ErrCache. %s", d != nil, err, what)
}

// TestCacheDecodeRefusesHiddenCycle checks that Decode refuses a node whose
// rendered parent is not the one its winner names (finding
// hostile/cache-rparent-unchecked): folder y, shown in f, has a winner
// placed in g, a folder shown in y, so the placements form a cycle that
// the rendered parents hide. Accepted, the next merge that changes the
// status of a folder above them, here f moved under a node no record has,
// panics in the incremental placement ("the edges above node row ... form
// a cycle").
// Break it by: drop k.placement from the stages checkSnapshot runs.
func TestCacheDecodeRefusesHiddenCycle(t *testing.T) {
	f, y, g := nid(1), nid(2), nid(3)
	s, st := spilled(t, folderPut("f", f, root, "f", 1), in(folderPut("y", y, f, "y", 2), 1, 1), in(folderPut("g", g, y, "g", 3), 1, 2))
	ry, okY := s.nodeRowOf(y)
	rg, okG := s.nodeRowOf(g)
	if !okY || !okG || s.nodes.at(rg).rparent != ry {
		t.Fatalf("the set does not show g in y: %v %v", okY, okG)
	}
	c := corrupt(s)
	c.heads.mut(c.nodes.at(ry).winner).parent = rg
	d, err := damagedRoundTrip(t, c, st)
	if errors.Is(err, ErrCache) && d == nil {
		return
	}
	what := afterAccept(func() string {
		_, _, err := Merge(d, Input{Add: []Entry{in(move("f moved", f, nid(9), "f", 5, "f"), 2, 0)}})
		return fmt.Sprintf("moving f under a node no record has returned %v", err)
	})
	t.Fatalf("Decode gave %v, %v; want ErrCache. %s", d != nil, err, what)
}

// TestCacheDecodeRefusesKeptState checks that Decode refuses a deleted
// folder marked kept for its children (step 7, F-206) that no node keeps,
// with its folder entry, which every check before the fix of finding
// hostile/cache-rparent-unchecked passed: accepted, the snapshot shows an
// empty folder that the fresh merge of its records does not show.
// Break it by: in checker.placement, leave the state's bits out of the
// comparison of a node row's flags.
func TestCacheDecodeRefusesKeptState(t *testing.T) {
	D := nid(1)
	s, st := spilled(t, folderPut("D", D, root, "D", 1), in(del("D gone", D, 2, "D"), 1, 1))
	r, ok := s.nodeRowOf(D)
	if !ok || s.nodes.at(r).state() != StateDeleted || s.nodes.at(r).flags&nfKeptPlacement == 0 || s.folders.len() != 0 {
		t.Fatalf("the set does not hold D deleted, with a kept placement and no folder entry: %v", ok)
	}
	c := corrupt(s)
	n := c.nodes.mut(r)
	n.flags = n.flags&^nfState | uint16(StateKept)
	c.folders = newFolderIndex([]folderEntry{{folder: rowRoot, node: r, hash: keyHash(names.CollisionKey("D"))}})
	d, err := damagedRoundTrip(t, c, st)
	if errors.Is(err, ErrCache) && d == nil {
		return
	}
	_, found := d.Stat("/D")
	t.Fatalf("Decode gave %v, %v; want ErrCache. Stat(\"/D\") found the deleted folder: %v", d != nil, err, found)
}

// largestDecodedBloom returns the capacity of the largest Bloom filter
// Decode reads back: one of capBloom bytes.
func largestDecodedBloom() uint64 {
	perPage := uint64(capBloom / (bloomPages * bloomBlockWords * 8))
	return perPage * bloomPages * 512 / bloomBitsPerID
}

// TestBloomWithinDecodeCap checks that every Bloom filter the Builder and
// Spill build (bloomFor) is one Decode reads back, however many ids the
// Store holds or a cache's count claims (finding
// hostile/encode-past-decode-caps): for more than about 19.2 million ids,
// twice the count needs more than Decode's 64 MiB, and a count of 2^40,
// which Decode accepts, would make the next Spill build a filter of about
// 3.8 TB. It checks the filter's size (bloomPerPage) and never builds one.
// Break it by: in bloomFor, return twice ids, with no cap.
func TestBloomWithinDecodeCap(t *testing.T) {
	top := largestDecodedBloom()
	if bloomPerPage(top) != capBloom/(bloomPages*bloomBlockWords*8) || bloomPerPage(top+1) == bloomPerPage(top) {
		t.Fatalf("%d is not the capacity of the largest filter Decode reads back", top)
	}
	for _, ids := range []uint64{0, 1, 1024, top/2 - 1, top / 2, top/2 + 1, top, 1 << 40} {
		if got := bloomFor(ids); got != min(2*ids, top) {
			t.Errorf("the filter built for %d ids has capacity %d, want %d", ids, got, min(2*ids, top))
		}
	}

	st := newMemStore()
	s, _, err := Merge(Empty(st), Input{Add: []Entry{folderPut("a", nid(1), root, "a", 1)}})
	if err != nil {
		t.Fatal(err)
	}
	c := corrupt(s)
	c.bloom.count = 1 << 40
	d, err := damagedRoundTrip(t, c, st)
	if err != nil {
		t.Fatalf("Decode of a filter that claims 2^40 ids: %v", err)
	}
	if got := bloomFor(max(d.bloom.count, 1)); bloomPerPage(got) > bloomPerPage(top) {
		t.Errorf("a cache whose filter claims 2^40 ids makes the next Spill build one for %d ids, %d blocks per page, above Decode's cap %d", got, bloomPerPage(got), bloomPerPage(top))
	}
}

// TestSpillKeepsAFilterAtTheCap checks that Spill does not build the Bloom
// filter again once it is as large as Decode reads back, though it holds
// more ids than it was built for (finding hostile/encode-past-decode-caps):
// the new filter would be no larger, and building it reads the whole Store,
// which would then happen at every spill.
// Break it by: in Spill, build the filter again whenever it holds more ids
// than its capacity, at the cap too.
func TestSpillKeepsAFilterAtTheCap(t *testing.T) {
	top := largestDecodedBloom()
	s := Empty(newMemStore())
	s.bloom = bloom{capacity: top, perPage: bloomPerPage(top), count: top + 1}
	got, err := s.Spill()
	if err != nil || got != s {
		t.Fatalf("Spill of a snapshot with nothing in its overlay and a filter at the cap gave another snapshot (%v), with a filter for %d ids", err, got.bloom.capacity)
	}
}

// TestEncodeRefusesWhatDecodeRefuses checks that Encode refuses, with an
// error, a snapshot that holds more than one of Decode's caps allows,
// instead of writing a cache that Decode refuses, and every Open then
// rebuilds from (finding hostile/encode-past-decode-caps): a Bloom filter
// with more blocks per page than Decode reads, and a segment label longer
// than Decode reads.
// Break it by: in cacheWriter.count, write the count without comparing it
// with its cap.
func TestEncodeRefusesWhatDecodeRefuses(t *testing.T) {
	s := build(t, nil, folderPut("a", nid(1), root, "a", 1))
	top := largestDecodedBloom()
	cases := []struct {
		name string
		do   func(c *Snapshot)
	}{
		// The pages are left out: Encode must refuse before it writes them.
		{"a Bloom filter past the cap", func(c *Snapshot) { c.bloom = bloom{capacity: top + 1, perPage: bloomPerPage(top + 1)} }},
		{"a label past the cap", func(c *Snapshot) {
			c.small.labels = append(slices.Clone(c.small.labels), strings.Repeat("l", capLabel+1))
		}},
	}
	for _, tc := range cases {
		c := corrupt(s)
		tc.do(c)
		var b bytes.Buffer
		if err := c.Encode(&b, CacheKey{StoreLen: 1 << 40}); err == nil {
			_, _, derr := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), s.st)
			t.Errorf("%s: Encode wrote %d bytes, which Decode refuses: %v", tc.name, b.Len(), derr)
		}
	}
}

// TestDecodeComputesEachNameKeyOnce checks that Decode computes the
// collision key of each shown node's stored name once, for the check of
// the folder index's hashes, and that the check of the suffixes step 9
// gives (nameFolder) takes those keys instead of computing a member's
// again (finding cache/decode-step9-cost-same-name-group): a writer with
// the key chooses the names, whose keys cost about 10 µs each at 254
// bytes, and Decode of a folder of 40,000 files of one such name took
// 1.04 to 1.08 s, about three keys per file [measured on commit 664a985].
// The root holds n files named "x" and n named "X", one group whose
// members but one get a suffix, and one named "other".
// Break it by: in checker.folders, call nameFolder with nil keys, so that
// it computes each member's key again.
func TestDecodeComputesEachNameKeyOnce(t *testing.T) {
	const n = 20
	var entries []Entry
	for i := range n {
		entries = append(entries,
			filePut(fmt.Sprint("x", i), nid(byte(0x80+i)), root, "x", int64(1+i), content{}),
			filePut(fmt.Sprint("X", i), nid(byte(0xa0+i)), root, "X", int64(1+i), content{}))
	}
	entries = append(entries, filePut("other", nid(0x70), root, "other", 1, content{}))
	s := build(t, nil, entries...)
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreLen: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	var d *Snapshot
	var err error
	keys := keysDuring(func() { d, _, err = Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), s.st) })
	if err != nil {
		t.Fatal(err)
	}
	suffixed := 0
	for r := uint32(rowRecovered + 1); r < d.nodes.len(); r++ {
		if d.nodes.at(r).suffix != 0 {
			suffixed++
		}
	}
	if suffixed != 2*n-1 {
		t.Fatalf("%d of the decoded snapshot's nodes have a suffix; want %d", suffixed, 2*n-1)
	}
	for name, want := range map[string]int{"x": n, "X": n, "other": 1} {
		if keys[name] != want {
			t.Errorf("Decode computed the collision key of %q %d times; want %d, once for each shown node of that name", name, keys[name], want)
		}
	}
}

// TestRemovalReachesEveryHeadOfItsSegment checks that a removal derives
// again every node that has a head whose Home is in the removed segment,
// or whose content source is, even when the blocks of the node's chain name
// another node, which no merge writes and Decode cannot check without the
// Store: the merge then fails with ErrStore, as every merge that reads a
// block of another node does, and the engine rebuilds. The removal finds
// the nodes by the ids their blocks hold, so it missed such a node, which
// kept its head, and Decode refused the next cache since it refuses a head
// in a removed segment (finding cache/decode-accepts-heads-in-removed-segment;
// FuzzMergeAfterDecode found it from set 1's cache with one node id
// changed). Each node here has its rows in the Store, as after a session.
// Break it by: in merger.findAffected, leave out the look at the heads and
// the move heads' content sources.
func TestRemovalReachesEveryHeadOfItsSegment(t *testing.T) {
	f, m := nid(0x31), nid(0x32)
	cases := []struct {
		name    string
		entries []Entry
		node    format.NodeID
		remove  wire.ObjectID
	}{
		{"a head's Home", []Entry{folderPut("f", f, root, "f", 1)}, f, sid(1)},
		{"a move head's content source", []Entry{
			in(filePut("m0", m, root, "m", 1, inline("m0", 2)), 5, 0), in(move("m1", m, root, "n", 2, "m0"), 6, 0),
		}, m, sid(5)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, st := spilled(t, tc.entries...)
			c := corrupt(s)
			r, _ := c.nodeRowOf(tc.node)
			c.nodes.mut(r).id = nid(0x41) // the blocks of its chain still name tc.node
			d, err := damagedRoundTrip(t, c, st)
			if err != nil {
				t.Fatalf("Decode refused the cache whose node row names another id than its blocks: %v", err)
			}
			next, _, err := Merge(d, Input{Remove: []wire.ObjectID{tc.remove}})
			if errors.Is(err, ErrStore) {
				return
			}
			if err != nil {
				t.Fatalf("Merge: %v; want nil or an error wrapping ErrStore", err)
			}
			if _, err := damagedRoundTrip(t, next, st); err != nil {
				t.Fatalf("the removal kept the node's head, and Decode refused the next cache: %v", err)
			}
		})
	}
}

// TestEncodeRefusesANegativeStoreLength checks that Encode refuses a key
// whose StoreLen is negative, which Decode refuses (layout section 7),
// whatever the snapshot names: the snapshot of no records, and one whose
// rows are all in the overlay, name no block of the Store, so no block's
// end is compared with StoreLen (finding cache/encode-negative-storelen).
// Break it by: in Encode, leave out the comparison of key.StoreLen with 0
// at its top.
func TestEncodeRefusesANegativeStoreLength(t *testing.T) {
	st := newMemStore()
	overlay, _, err := Merge(Empty(st), Input{Add: []Entry{folderPut("neg", nid(1), root, "neg", 1)}})
	if err != nil {
		t.Fatal(err)
	}
	inStore, err := overlay.Spill()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		s    *Snapshot
	}{{"no records", Empty(newMemStore())}, {"rows in the overlay", overlay}, {"rows in the Store", inStore}} {
		var b bytes.Buffer
		if err := c.s.Encode(&b, CacheKey{StoreLen: -1}); err == nil {
			_, _, derr := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), c.s.st)
			t.Errorf("%s: Encode wrote %d bytes under store length -1, which Decode refuses: %v", c.name, b.Len(), derr)
		}
	}
}

// TestCacheDecodeRefusesOverlayRowsNotInTheFilter checks that Decode
// refuses a Bloom filter that does not hold the id of a row in the
// overlay, which every merge adds to it (layout 2.2): accepted, Present
// answers false for a version the overlay holds, since the filter is to
// answer "absent" only for an id that is absent. The rows in the Store,
// which Decode does not read, it cannot check this way (layout section 7).
// Break it by: in checker.overlay, skip the check of each row's id against
// the filter.
func TestCacheDecodeRefusesOverlayRowsNotInTheFilter(t *testing.T) {
	st := newMemStore()
	a := nid(1)
	s, _, err := Merge(Empty(st), Input{Add: []Entry{folderPut("a", a, root, "a", 1)}})
	if err != nil {
		t.Fatal(err)
	}
	if s, _, err = Merge(s, Input{Add: []Entry{in(folderPut("a2", a, root, "a", 2, "a"), 2, 0)}}); err != nil {
		t.Fatal(err)
	}
	if s.OverlayBytes() == 0 || !s.bloom.mayContain(ptr(vid("a"))) {
		t.Fatal("the set's rows are not in the overlay and the filter")
	}
	c := corrupt(s)
	c.bloom = newBloom(s.bloom.capacity)
	d, err := damagedRoundTrip(t, c, st)
	if errors.Is(err, ErrCache) && d == nil {
		return
	}
	ok, perr := d.Present(a, vid("a"))
	t.Fatalf("Decode gave %v, %v; want ErrCache. Present(a, \"a\") then gave %v, %v; the fresh merge gives true", d != nil, err, ok, perr)
}

// ptr returns a pointer to a copy of v.
func ptr[T any](v T) *T { return &v }

// TestArenaRefusesPastItsOffsets checks that the name arena refuses a name
// that would start a page its offsets do not reach, the 65,537th, a page
// number past 16 bits (finding hostile/arena-offset-wrap): it panics, so
// that the merge stops, rather than return an offset that wraps onto a
// name of page 0, which every query would then show in its place. Only a
// session that merges about 4 GiB of names gets there; the arena's pages
// are left empty but the last.
// Break it by: in arena.add, leave out the check of the page count.
func TestArenaRefusesPastItsOffsets(t *testing.T) {
	a := arena{pages: make([]*arenaPage, 1<<16), used: arenaPageSize}
	a.pages[len(a.pages)-1] = new(arenaPage)
	var off uint32
	msg := afterAccept(func() string {
		off = a.add("x")
		return ""
	})
	if msg == "" {
		t.Fatalf("add past the last page the offsets reach returned offset %#x, which names page %d", off, off>>16)
	}
	if !strings.Contains(msg, "name arena") {
		t.Fatalf("add past the last page the offsets reach %s; want it to name the name arena", msg)
	}
}
