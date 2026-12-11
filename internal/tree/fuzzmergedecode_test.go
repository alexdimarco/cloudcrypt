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
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// FuzzMergeAfterDecode's input is one byte that chooses the record set
// (mergeOrigins), one that gives the plan's length, the plan, and the
// cache's bytes. They share one byte string so that the fuzzer's changes
// fall mostly on the cache: with three arguments, two thirds of them
// changed the set or the plan, whose new coverage the fuzzer then spent
// the run minimizing, and a 30-second run missed the planted bug in one of
// five runs, against none of five so.
//
// The plan is two bytes per step, at most madMaxSteps steps. Byte 0 holds
// the step's kind in bits 0 to 2 and, in bits 3 to 7,
// the node it is about, an index into the set's nodes and those the plan
// added; byte 1 its argument, whose bits 4 to 7 choose a name of madNames.
// The kinds: 0 a move of the node into the node or the root that bits 0
// to 3 choose; 1 a move under a node no record has, so that the node and
// what shows under it wait; 2 a delete of the node's heads; 3 a folder put
// of the node in the root, based on its heads; 4 a put of a new file in
// the node; 5 a spill; 6 a move within the folder the node is placed in,
// a rename; 7 the removal of the segment sid(1 + bits 0 to 2), which may
// hold records of the set.
const (
	madMaxSteps = 8
	// madLimit is how long one input may run before the target ends the
	// process, as a merge or a query that does not end [judgement: an
	// input takes milliseconds; a minute leaves room for the race detector
	// on a slow runner].
	madLimit = time.Minute
)

// madNames are the names the plan's records give: names that fold alike,
// names of the sets' nodes, and Recovered's.
var madNames = []string{"m", "M", "m.txt", "M.TXT", "alpha", "y", "g", "Recovered"}

// madGhost is a parent id no record gives a version.
var madGhost = nid(0xcf)

// mergeOrigin is a record set FuzzMergeAfterDecode starts from: its
// records, the refused-version map and release set of their merge, the
// node ids they name in byte order, the root's left out, and the cache of
// their fresh merge over the store image it names, with what the decoded
// cache claims (madClaims) and the decoded cache encoded under madKey.
type mergeOrigin struct {
	entries []Entry
	refused map[format.VersionID]Refused
	release map[format.NodeID]bool
	nodes   []format.NodeID
	cache   []byte
	image   []byte
	claims  []byte
	whole   []byte
}

// madKey is the key under which the target encodes snapshots to compare
// them. Its store length bounds no block: a cache Decode accepted may name
// blocks up to its own key's store length, past the image's end.
var madKey = CacheKey{StoreGen: [16]byte{0x47, 5}, StoreLen: math.MaxInt64}

// madEncode encodes s under madKey.
func madEncode(tb testing.TB, s *Snapshot) []byte {
	tb.Helper()
	var b bytes.Buffer
	if err := s.Encode(&b, madKey); err != nil {
		tb.Fatalf("a decoded snapshot does not encode: %v", err)
	}
	return b.Bytes()
}

// madClaims encodes what s holds of its records: every table but what
// steps 7 to 9 derive from them and Decode derives again (layout section
// 7), that is, each node row's placement flags, rendered parent and
// suffix, the state of a folder kept for its children, which is then a
// deleted folder's, and the folder index. Two snapshots that Decode
// accepted and that claim the same hold the same tables.
func madClaims(tb testing.TB, s *Snapshot) []byte {
	tb.Helper()
	c := corrupt(s)
	for r := uint32(rowRecovered + 1); r < c.nodes.len(); r++ {
		n := *c.nodes.at(r)
		n.flags &^= nfPlaced
		if n.state() == StateKept {
			n.flags = n.flags&^nfState | uint16(StateDeleted)
		}
		n.rparent, n.suffix = 0, 0
		if n != *c.nodes.at(r) {
			*c.nodes.mut(r) = n
		}
	}
	c.folders = folderIndex{}
	return madEncode(tb, c)
}

// mergeOrigins returns FuzzMergeAfterDecode's record sets. Each cache's
// Bloom filter is saturated and has no pages, which keeps it small
// (fuzzCacheSeeds). The sets: 0, one folder in the root, the folder
// index's only entry, so that any change to its hash leaves the index in
// order (finding hostile/cache-folder-hash-unchecked); 1, folder f in the
// root, y in f and g in y, merged in the order f, g, y, which numbers
// their rows 2, 4 and 3, so that one bit of y's winner's parent field names
// g instead of f, a cycle of placements that the rendered parents hide
// (finding hostile/cache-rparent-unchecked); 2, six folders, each in the
// one before, and a file in each; 3, a folder whose files' names fold
// alike, so that two of them have suffixes (F-209); 4, the placements of
// every kind that cacheSet(1) holds, without its random histories, with
// its refused-version map and release set (fuzzCacheSeeds); 5, deletedSet,
// whose deleted nodes leave memory; and 6, no records.
// TestMergeAfterDecodeSeedsAsDescribed checks sets 0 and 1.
func mergeOrigins(tb testing.TB) []mergeOrigin {
	tb.Helper()
	f, y, g := nid(0x31), nid(0x32), nid(0x33)
	var deep []Entry
	parent := root
	for i := range byte(6) {
		d := nid(0x40 + i)
		deep = append(deep, in(folderPut(fmt.Sprint("deep", i), d, parent, fmt.Sprint("d", i), 1), 1, 2*int(i)),
			in(filePut(fmt.Sprint("deep file", i), nid(0x50+i), d, "f", 1, content{}), 1, 2*int(i)+1))
		parent = d
	}
	F := nid(0x60)
	fold := []Entry{
		folderPut("fold", F, root, "F", 1),
		in(filePut("fold a", nid(0x61), F, "a.txt", 1, inline("fold a", 2)), 1, 1),
		in(filePut("fold A", nid(0x62), F, "A.TXT", 2, inline("fold A", 2)), 1, 2),
		in(filePut("fold a2", nid(0x63), F, "a.txt", 3, inline("fold a2", 2)), 1, 3),
		in(filePut("fold b", nid(0x64), F, "b", 1, content{}), 1, 4),
	}
	every, refused, release, _ := cacheSet(1)
	random := map[format.NodeID]bool{nid(1): true, nid(2): true, nid(3): true, nid(4): true}
	every = slices.DeleteFunc(every, func(e Entry) bool { return random[e.Node] })
	sets := []struct {
		entries []Entry
		refused map[format.VersionID]Refused
		release map[format.NodeID]bool
	}{
		{entries: []Entry{folderPut("alpha", nid(0x30), root, "alpha", 1)}},
		{entries: []Entry{folderPut("f", f, root, "f", 1), in(folderPut("g", g, y, "g", 3), 1, 2), in(folderPut("y", y, f, "y", 2), 1, 1)}},
		{entries: deep},
		{entries: fold},
		{entries: every, refused: refused, release: release},
		{entries: deletedSet()},
		{},
	}
	var out []mergeOrigin
	for i, set := range sets {
		st := newMemStore()
		b := NewBuilder(st)
		if err := b.Add(set.entries); err != nil {
			tb.Fatal(err)
		}
		s, err := b.Finish(set.refused, set.release)
		if err != nil {
			tb.Fatal(err)
		}
		c := *s
		c.bloom = bloom{count: s.bloom.count, saturated: true}
		var buf bytes.Buffer
		key := CacheKey{Segments: segmentsOf(set.entries), Profile: 1, Unicode: "seed", StoreGen: [16]byte{0x47, 6}, StoreLen: st.size()}
		if err := c.Encode(&buf, key); err != nil {
			tb.Fatal(err)
		}
		o := mergeOrigin{entries: set.entries, refused: set.refused, release: set.release, cache: buf.Bytes(), image: slices.Clone(st.data)}
		ids := make(map[format.NodeID]bool)
		for _, e := range set.entries {
			if e.Kind != format.KindRaiseMinWriter {
				ids[e.Node], ids[e.Parent] = true, true
			}
		}
		delete(ids, root)
		o.nodes = slices.SortedFunc(func(yield func(format.NodeID) bool) {
			for n := range ids {
				if !yield(n) {
					return
				}
			}
		}, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
		ist := &imageStore{data: o.image}
		d, _, err := Decode(bytes.NewReader(o.cache), int64(len(o.cache)), ist)
		if err != nil {
			tb.Fatalf("set %d does not decode: %v", i, err)
		}
		o.claims, o.whole = madClaims(tb, d), madEncode(tb, d)
		out = append(out, o)
	}
	return out
}

// madPlan returns a plan of the steps given, each its two bytes.
func madPlan(steps ...[2]byte) []byte {
	var out []byte
	for _, s := range steps {
		out = append(out, s[0], s[1])
	}
	return out
}

// madSeedPlans are the plans each set is merged with in the seeds: each
// node in turn moved under a node no record has, so that what shows under
// it waits and the statuses below it are found again; each node renamed
// in its folder, under names that fold alike, so that its folder entry
// leaves the index and comes back; and steps of every kind.
var madSeedPlans = [][]byte{
	madPlan([2]byte{1, 0}, [2]byte{1 | 1<<3, 0x10}, [2]byte{1 | 2<<3, 0x20}, [2]byte{1 | 3<<3, 0x30}, [2]byte{1 | 4<<3, 0x40}, [2]byte{1 | 5<<3, 0x50}),
	madPlan([2]byte{6, 0x00}, [2]byte{6 | 1<<3, 0x10}, [2]byte{6 | 2<<3, 0x20}, [2]byte{6 | 3<<3, 0x30}, [2]byte{6 | 4<<3, 0x40}, [2]byte{6 | 5<<3, 0x70}),
	madPlan([2]byte{0, 0x31}, [2]byte{4 | 1<<3, 0x22}, [2]byte{5, 0}, [2]byte{2 | 2<<3, 0}, [2]byte{3, 0x13}, [2]byte{7, 0}, [2]byte{6 | 3<<3, 0x60}, [2]byte{1 | 1<<3, 0}),
}

// madInput returns FuzzMergeAfterDecode's input for set, plan and cache.
func madInput(set int, plan, cache []byte) []byte {
	return append(append([]byte{byte(set), byte(len(plan))}, plan...), cache...)
}

// madEntry returns the record of the plan's step i, of kind kind about node
// nodes[who] with argument arg, based on the node's heads in s; a step of
// kind 4 is about a new node, nid(0xd0 + i).
func madEntry(s *Snapshot, nodes []format.NodeID, i int, kind uint8, who int, arg byte) Entry {
	n := nodes[who%len(nodes)]
	var heads []format.VersionID
	if hs, err := s.Heads(n); err == nil {
		for _, h := range hs {
			heads = append(heads, h.ID)
		}
	}
	slices.SortFunc(heads, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	heads = heads[:min(len(heads), maxBases)]
	first := heads[:min(len(heads), 1)]
	name := madNames[int(arg>>4)%len(madNames)]
	e := Entry{Version: vid(fmt.Sprint("mad", i)), Node: n, Written: int64(100 + i), Home: home(0x60+byte(i), 0)}
	switch kind {
	case 0:
		parent := root
		if k := int(arg&15) % (len(nodes) + 1); k < len(nodes) {
			parent = nodes[k]
		}
		e.Kind, e.Parent, e.Name, e.Base = format.KindMove, parent, name, first
	case 1:
		e.Kind, e.Parent, e.Name, e.Base = format.KindMove, madGhost, name, first
	case 2:
		e.Kind, e.Base = format.KindDelete, heads
	case 3:
		e.Kind, e.NodeKind, e.Parent, e.Name, e.Modified, e.Base = format.KindPut, format.NodeFolder, root, name, e.Written, heads
	case 4:
		c := inline(fmt.Sprint("mad", i), 3)
		e.Node, e.Kind, e.NodeKind, e.Parent, e.Name = nid(0xd0+byte(i)), format.KindPut, format.NodeFile, n, name
		e.Size, e.Modified, e.Chunks = c.size, e.Written, c.chunks
	default:
		parent := root
		if v, ok := s.Node(n); ok {
			parent = v.Parent
		}
		e.Kind, e.Parent, e.Name, e.Base = format.KindMove, parent, name, first
	}
	return e
}

// queriesAgree returns "", or how two of s's queries disagree about a node
// that shows: Stat of the path Node gives it finds it, or a node of
// smaller id shown at the same path (Stat's rule for the one clash F-209
// allows); List of its folder, or ListRecovered, holds what Node shows of
// it; and Collides, or CollidesRecovered, finds its name taken there.
func queriesAgree(s *Snapshot) string {
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		id := s.nodes.at(r).id
		v, ok := s.Node(id)
		if !ok || !v.Shown {
			continue
		}
		p := shownPath(s, v)
		got, found := s.Stat(p)
		switch {
		case !found:
			return fmt.Sprintf("node %x shows at %q, where Stat finds nothing", id[:4], p)
		case got.ID != id && (shownPath(s, got) != p || bytes.Compare(got.ID[:], id[:]) > 0):
			return fmt.Sprintf("node %x shows at %q, where Stat finds node %x", id[:4], p, got.ID[:4])
		}
		listed, taken := s.ListRecovered(), s.CollidesRecovered(v.RenderedName)
		if !v.InRecovered {
			listed, taken = s.List(v.RenderedParent), s.Collides(v.RenderedParent, v.RenderedName)
		}
		if !slices.ContainsFunc(listed, func(x NodeView) bool { return reflect.DeepEqual(x, v) }) {
			return fmt.Sprintf("node %x shows at %q, but the list of its folder does not hold it as Node gives it", id[:4], p)
		}
		if !taken {
			return fmt.Sprintf("node %x shows at %q, but its name is not taken in its folder", id[:4], p)
		}
	}
	return ""
}

// FuzzMergeAfterDecode decodes arbitrary merged-tree cache bytes over the
// store image of one of a few record sets (mergeOrigins), and whatever
// Decode accepts, merges the plan's records into it, as Open's catch-up and
// the session that follows do, then runs every query (layout section 7;
// findings hostile/cache-folder-hash-unchecked and
// hostile/cache-rparent-unchecked). It requires: that Decode returns a
// snapshot or an error wrapping ErrCache; that no merge, spill or query
// panics, and none fails to end within madLimit, after which the process
// ends; that a merge fails only with an error wrapping ErrStore, which a
// cache naming a block of another node gives; that after Decode and after
// each step the queries agree with each other (queriesAgree), and the
// placement is the one the full placement gives (wantPlacedAsFull); that
// the result answers every query safely and encodes to a cache that
// Decode accepts (queryEvery); and, when the accepted cache claims what
// the set's own cache claims (madClaims), that it is that cache, and that
// the plan's merges answer every query as the fresh merge of the set and
// the plan's records does. It cannot require that of every cache whose
// tree listing (F-211) is the set's: a cache may change what memory keeps
// of the history, such as a pending name, which Decode cannot check
// without reading the Store, and which a later merge then reads.
//
// Run from its seeds with an empty fuzz cache, -fuzzminimizetime=1s and
// 14 workers, it found a cache on which Stat misses a node that shows
// within 6 to 9 seconds with the break below; with checker.placement as it
// was before the fix of finding hostile/cache-rparent-unchecked, a
// rendered parent that is not the full placement's within 21 to 24
// seconds, and, with wantPlacedAsFull also left out of the target, the
// incremental placement's panic on a cycle that the rendered parents hid
// within 144 to 147 seconds [measured once each on 2026-12-11 on an Apple
// M4 Max; the fuzzer reports every 3 seconds]. Its signal (M2 design
// 11.5): it decodes through fuzzDecode, so a build with the tag
// cloudcrypt_plant_cache_bug plants for it the bug it plants for
// FuzzCacheDecode (fuzz_plant_test.go), which it found in 5 of 5 runs of
// 30 seconds with -parallel=4, within 3 to 18 seconds [measured on
// 2026-12-11 on an Apple M4 Max]; a hosted runner, whose cores are slower
// [judgement], may find it later.
// Break it by: in checker.folders, skip the comparison of an entry's hash
// with its node's name's (finding hostile/cache-folder-hash-unchecked).
func FuzzMergeAfterDecode(f *testing.F) {
	origins := mergeOrigins(f)
	for i, o := range origins {
		for _, plan := range madSeedPlans {
			f.Add(madInput(i, plan, o.cache))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2 || len(data) < 2+int(data[1]) {
			return
		}
		set, plan, cache := data[0], data[2:2+int(data[1])], data[2+int(data[1]):]
		o := &origins[int(set)%len(origins)]
		st := &imageStore{data: o.image}
		s, key, err := fuzzDecode(bytes.NewReader(cache), fuzzDecodeMax, st)
		if err != nil {
			if !errors.Is(err, ErrCache) || s != nil {
				t.Fatalf("Decode returned a snapshot %v and %v; want one or an error wrapping ErrCache", s != nil, err)
			}
			return
		}
		watchdog := time.AfterFunc(madLimit, func() {
			panic(fmt.Sprintf("FuzzMergeAfterDecode: an input ran for %v: a merge or a query that does not end", madLimit))
		})
		defer watchdog.Stop()
		if msg := queriesAgree(s); msg != "" {
			t.Fatalf("after Decode: %s", msg)
		}
		wantPlacedAsFull(t, "after Decode", s)
		same := bytes.Equal(madClaims(t, s), o.claims)
		if same && !bytes.Equal(madEncode(t, s), o.whole) {
			t.Fatal("Decode accepted a cache that claims the set's records and differs from the set's cache in what steps 7 to 9 derive")
		}

		model, all := slices.Clone(o.entries), slices.Clone(o.entries)
		nodes := append(slices.Clone(o.nodes), madGhost)
		for i := 0; i+1 < len(plan) && i/2 < madMaxSteps; i += 2 {
			step, kind, who, arg := i/2, plan[i]&7, int(plan[i]>>3), plan[i+1]
			var next *Snapshot
			var err error
			switch kind {
			case 5:
				next, err = s.Spill()
			case 7:
				seg := sid(1 + arg&7)
				model = slices.DeleteFunc(model, func(e Entry) bool { return e.Home.Segment == seg })
				next, _, err = Merge(s, Input{Remove: []wire.ObjectID{seg}, Refused: o.refused, Release: o.release})
			default:
				e := madEntry(s, nodes, step, kind, who, arg)
				model, all = append(model, e), append(all, e)
				if !slices.Contains(nodes, e.Node) {
					nodes = append(nodes, e.Node)
				}
				next, _, err = Merge(s, Input{Add: []Entry{e}, Refused: o.refused, Release: o.release})
			}
			if err != nil {
				if !errors.Is(err, ErrStore) || same {
					t.Fatalf("step %d (kind %d): %v", step, kind, err)
				}
				continue
			}
			what := fmt.Sprintf("after step %d (kind %d)", step, kind)
			wantPlacedAsFull(t, what, next)
			if msg := queriesAgree(next); msg != "" {
				t.Fatalf("%s: %s", what, msg)
			}
			s = next
		}
		// Spills appended blocks after the image, which the key must cover.
		key.StoreLen = max(key.StoreLen, int64(len(st.data)))
		queryEvery(t, s, key)
		if same {
			nodes = append(nodes, root)
			want := fresh(t, model, o.refused, o.release)
			if got, w := answers(t, s, all, o.refused, nodes), answers(t, want, all, o.refused, nodes); got != w {
				t.Fatalf("the plan's merges after Decode answer otherwise than the fresh merge: %s", firstDiff(got, w))
			}
		}
	})
}

// TestMergeAfterDecodeSeedsAsDescribed checks that sets 0 and 1 of
// FuzzMergeAfterDecode are one change from the findings they stand near
// (mergeOrigins): in set 0's cache, a change of one bit of the folder
// entry's hash; in set 1's, a change of one bit of the parent field of y's
// winner, which then names g; and that Decode refuses both caches.
// Break it by: in mergeOrigins, merge set 1's records in the order f, y,
// g, which numbers y's row before g's, so that g's row number is two bits
// from f's.
func TestMergeAfterDecodeSeedsAsDescribed(t *testing.T) {
	origins := mergeOrigins(t)
	oneBit := func(t *testing.T, what string, a, b []byte) {
		t.Helper()
		if len(a) != len(b) {
			t.Fatalf("%s: %d bytes, the set's cache %d", what, len(a), len(b))
		}
		bits := 0
		for i := range a {
			for x := a[i] ^ b[i]; x != 0; x &= x - 1 {
				bits++
			}
		}
		if bits != 1 {
			t.Errorf("%s: %d bits from the set's cache, want 1", what, bits)
		}
		if d, _, err := Decode(bytes.NewReader(b), int64(len(b)), &imageStore{}); !errors.Is(err, ErrCache) || d != nil {
			t.Errorf("%s: Decode gave %v, %v; want ErrCache", what, d != nil, err)
		}
	}
	damaged := func(o *mergeOrigin, change func(c *Snapshot)) []byte {
		st := &imageStore{data: o.image}
		d, key, err := Decode(bytes.NewReader(o.cache), int64(len(o.cache)), st)
		if err != nil {
			t.Fatal(err)
		}
		c := corrupt(d)
		c.bloom = d.bloom
		change(c)
		var b bytes.Buffer
		if err := c.Encode(&b, key); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	o := &origins[0]
	oneBit(t, "set 0, its folder entry's hash", o.cache, damaged(o, func(c *Snapshot) { c.folders.mut(0).hash ^= 1 << 7 }))

	o = &origins[1]
	oneBit(t, "set 1, y's winner placed in g", o.cache, damaged(o, func(c *Snapshot) {
		y, _ := c.nodeRowOf(nid(0x32))
		g, _ := c.nodeRowOf(nid(0x33))
		c.heads.mut(c.nodes.at(y).winner).parent = g
	}))
}
