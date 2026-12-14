// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// refusedEntry is an entry of node a that no decoded record can be, which
// Merge and the Builder refuse with ErrEntry, and what makes it so.
type refusedEntry struct {
	name string
	e    Entry
}

// refusedEntries returns an entry of node a for each way that an entry
// can be one no decoded record can be (ErrEntry): among them each base
// list the record decoder refuses (F-172's table; finding
// merge/equivalence/move-of-two-bases-still-diverges), and each chunk-list
// entry and size it refuses (F-127): for each bound, the case of the
// skeptic's check of commits cd01346 to 4a505ee and one a byte past the
// bound (finding merge/checkentry-accepts-format-refused-fields).
func refusedEntries(a format.NodeID) []refusedEntry {
	bad := func(f func(e *Entry)) Entry {
		e := edit("bad", a, 10)
		f(&e)
		return e
	}
	// pack returns a pack entry of 10 plain bytes, which edit's size is,
	// at offset off.
	pack := func(off uint64) func(e *Entry) {
		return func(e *Entry) {
			e.Chunks[0] = format.ChunkRef{Location: format.InPack, ChunkID: cid("c"), Object: sid(4), Offset: off, SealedLen: 10 + sealOverhead, PlainLen: 10}
		}
	}
	// inlineOf returns an entry of location loc and n plain bytes, with the
	// size of the put n.
	inlineOf := func(loc format.ChunkLocation, n uint32) func(e *Entry) {
		return func(e *Entry) {
			e.Chunks[0] = format.ChunkRef{Location: loc, ChunkID: cid("c"), PlainLen: n}
			if loc == format.InlineElsewhere {
				e.Chunks[0].Object = sid(4)
			}
			e.Size = uint64(n)
		}
	}
	tooMany := make([]string, maxBases+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprint("b", i)
	}
	huge := content{size: 33000}
	for i := range 33000 {
		huge.chunks = append(huge.chunks, format.ChunkRef{Location: format.InlineHere, ChunkID: cid(fmt.Sprint(i)), PlainLen: 1})
	}
	xy := baseIDs("x", "y")
	return []refusedEntry{
		{"a version of the root", edit("bad", root, 10)},
		{"a discard of the root", discard("bad", root, 10, "x")},
		{"an unknown node kind", bad(func(e *Entry) { e.NodeKind = 3 })},
		{"an empty name", bad(func(e *Entry) { e.Name = "" })},
		{"a name with a slash", bad(func(e *Entry) { e.Name = "a/b" })},
		{"a name of 1,025 bytes", bad(func(e *Entry) { e.Name = strings.Repeat("n", 1025) })},
		{"257 base ids", edit("bad", a, 10, tooMany...)},
		{"base ids out of ascending order", bad(func(e *Entry) { e.Base = []format.VersionID{xy[1], xy[0]} })},
		{"a base id twice", bad(func(e *Entry) { e.Base = []format.VersionID{xy[0], xy[0]} })},
		{"a delete of no base", del("bad", a, 10)},
		{"a move of no base", bad(func(e *Entry) { *e = move("bad", a, root, "m", 10, "x"); e.Base = nil })},
		{"a move of two bases", bad(func(e *Entry) { *e = move("bad", a, root, "m", 10, "x"); e.Base = xy })},
		{"a chunk of no bytes", bad(func(e *Entry) { e.Chunks[0].PlainLen = 0 })},
		{"an unknown location", bad(func(e *Entry) { e.Chunks[0].Location = 4 })},
		{"a pack entry's sealed length", bad(func(e *Entry) {
			e.Chunks[0] = format.ChunkRef{Location: format.InPack, ChunkID: cid("c"), Object: sid(4), Offset: 42, SealedLen: 10, PlainLen: 10}
		})},
		{"an inline entry with an object", bad(func(e *Entry) { e.Chunks[0].Object = sid(4) })},
		{"a pack entry at offset 9", bad(pack(9))},
		{"a pack entry at offset 41, in the pack's header", bad(pack(41))},
		{"a pack frame past 33,554,336", bad(pack(1 << 30))},
		{"a pack frame ending at 33,554,337", bad(pack(33554337 - 10 - sealOverhead))},
		{"an inline chunk of 2 MiB", bad(inlineOf(format.InlineHere, 2<<20))},
		{"an inline chunk of 1 MiB and a byte", bad(inlineOf(format.InlineHere, 1<<20+1))},
		{"a chunk inline elsewhere of 1 MiB and a byte", bad(inlineOf(format.InlineElsewhere, 1<<20+1))},
		{"a size that is not the sum of the chunks", bad(func(e *Entry) { e.Size++ })},
		{"a size and no chunk", bad(func(e *Entry) { e.Chunks = nil })},
		{"a size of 2^48", bad(func(e *Entry) { e.Size = 1 << 48 })},
		{"a negative record index", bad(func(e *Entry) { e.Home.Index = -1 })},
		{"an executable folder", bad(func(e *Entry) { *e = folderPut("bad", a, root, "d", 1); e.Executable = true })},
		{"a row too large for a block", filePut("bad", a, root, "huge", 1, huge)},
	}
}

// refusedMap is a refused-version map that decoded records cannot give,
// which Merge and Finish refuse with ErrEntry, and what makes it so.
type refusedMap struct {
	name    string
	refused map[format.VersionID]Refused
}

// refusedMaps returns, for each way a base list can be one no decoded
// record holds (F-172's table, as the record decoder's readBase keeps it),
// a map of one refused version of node a with such a list (finding
// merge/checkentry-accepts-format-refused-fields); and a map of one refused
// version recorded under the root node, which is no record's node (F-125;
// finding round-d/merge/errentry-doc-omits-refused-map-gaps). A refused
// version's kind is not in the map, so a move's one base and a delete's at
// least one are not among them.
func refusedMaps(a format.NodeID) []refusedMap {
	tooMany := make([]string, maxBases+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprint("rb", i)
	}
	xy := baseIDs("x", "y")
	one := func(base ...format.VersionID) map[format.VersionID]Refused {
		return map[format.VersionID]Refused{vid("bad refused"): {Node: a, Base: base}}
	}
	return []refusedMap{
		{"a refused version of 257 base ids", one(baseIDs(tooMany...)...)},
		{"a refused version whose base ids are out of ascending order", one(xy[1], xy[0])},
		{"a refused version that names a base id twice", one(xy[0], xy[0])},
		{"a refused version recorded under the root node", map[format.VersionID]Refused{vid("bad refused"): {Node: root, Base: xy}}},
	}
}

// TestBuilderRefusesEntries checks that Add refuses with ErrEntry each entry
// that no decoded record can be (refusedEntries), keeps nothing of it, and
// goes on; and that Finish refuses with ErrEntry a refused-version map that
// decoded records cannot give (refusedMaps), and can be called again.
// Break it by: in checkEntry, accept a version of the root node; or in
// checkChunkRef, accept a pack entry at offset 41; or in refusedFault,
// accept a base id twice, or a refused version recorded under the root
// node.
func TestBuilderRefusesEntries(t *testing.T) {
	a := nid(1)
	for _, tc := range refusedEntries(a) {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBuilder(newMemStore())
			if err := b.Add([]Entry{tc.e}); !errors.Is(err, ErrEntry) {
				t.Fatalf("Add: %v, want ErrEntry", err)
			}
			if err := b.Add([]Entry{edit("good", a, 20)}); err != nil {
				t.Fatalf("Add after a refusal: %v", err)
			}
			s, err := b.Finish(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantHeads(t, s, a, "good:winner")
		})
	}
	for _, tc := range refusedMaps(a) {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBuilder(newMemStore())
			if err := b.Add([]Entry{edit("good", a, 20)}); err != nil {
				t.Fatal(err)
			}
			if s, err := b.Finish(tc.refused, nil); !errors.Is(err, ErrEntry) || s != nil {
				t.Fatalf("Finish: %v, %v; want ErrEntry", s != nil, err)
			}
			s, err := b.Finish(nil, nil)
			if err != nil {
				t.Fatalf("Finish after a refusal: %v", err)
			}
			wantHeads(t, s, a, "good:winner")
		})
	}
}

// TestBuilderStoreErrors checks that a failed Append fails Add with
// ErrStore and spends the Builder; that a failed Read fails Finish with
// ErrStore; and that the queries that read a node's history return ErrStore
// when the Store fails, while those that read nothing still answer (layout
// L-5). The line below named Builder.appendBlocks, which does not exist
// (finding tests/builder-store-errors-names-missing-func).
// Break it by: in Snapshot.appendBlocks, ignore the error Append returns.
func TestBuilderStoreErrors(t *testing.T) {
	a, d := nid(1), nid(2)
	entries := []Entry{edit("a0", a, 5), edit("a1", a, 10, "a0"), edit("d0", d, 5), del("d1", d, 10, "d0")}

	st := newMemStore()
	st.failAppend = true
	b := NewBuilder(st)
	b.limit = 1
	if err := b.Add(entries); !errors.Is(err, ErrStore) || !errors.Is(err, errMemAppend) {
		t.Fatalf("Add with a failing Append: %v, want ErrStore wrapping the error Append returned", err)
	}
	if err := b.Add(entries); err == nil {
		t.Error("Add after a failed Append succeeded")
	}
	if _, err := b.Finish(nil, nil); err == nil {
		t.Error("Finish after a failed Append succeeded")
	}

	st = newMemStore()
	b = NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	st.failRead = 1
	if _, err := b.Finish(nil, nil); !errors.Is(err, ErrStore) || !errors.Is(err, errMemRead) {
		t.Fatalf("Finish with a failing Read: %v, want ErrStore wrapping the error Read returned", err)
	}

	s := build(t, nil, entries...)
	s.st.(*memStore).failRead = 1
	if _, err := s.Heads(d); !errors.Is(err, ErrStore) {
		t.Errorf("Heads of a deleted node with a failing Read: %v, want ErrStore", err)
	}
	s.st.(*memStore).failRead = 1
	if _, err := s.Present(a, vid("a0")); !errors.Is(err, ErrStore) {
		t.Errorf("Present of a version that is not a head with a failing Read: %v, want ErrStore", err)
	}
	s.st.(*memStore).failRead = 1
	if _, _, err := s.Version(a, vid("a1")); !errors.Is(err, ErrStore) {
		t.Errorf("Version with a failing Read: %v, want ErrStore", err)
	}
	s.st.(*memStore).failRead = 0
	if v := node(t, s, a); lbl(v.Winner.Representative) != "a1" {
		t.Errorf("Node after a failed Read: %+v", v)
	}
	wantHeads(t, s, a, "a1:winner")
}

// TestBuilderLongChain checks a node whose history spans many blocks: more
// than 1,024 rows in one flush, or one row per flush, still form one chain
// that a walk reads whole.
// Break it by: in readChainFrom, stop after the newest block.
func TestBuilderLongChain(t *testing.T) {
	a := nid(1)
	var entries []Entry
	entries = append(entries, edit("v0", a, 0))
	for i := 1; i < 3000; i++ {
		entries = append(entries, edit(fmt.Sprint("v", i), a, int64(i), fmt.Sprint("v", i-1)))
	}
	entries = append(entries, del("gone", a, 3000, "v2999"))
	for _, limit := range []int{bufferBytes, 1} {
		t.Run(fmt.Sprint("buffer ", limit), func(t *testing.T) {
			b := NewBuilder(newMemStore())
			b.limit = limit
			if err := b.Add(entries); err != nil {
				t.Fatal(err)
			}
			s, err := b.Finish(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantHeads(t, s, a, "gone:delete")
			if v := version(t, s, a, "v0"); len(v.Bases) != 0 || v.Slot != SlotNotHead {
				t.Errorf("v0: %+v", v)
			}
			if v := version(t, s, a, "v1500"); labels(v.Bases) != "v1499" {
				t.Errorf("v1500's counted bases: %q, want v1499", labels(v.Bases))
			}
		})
	}
}

// randomSet makes a random record set over a few nodes, with bases,
// discard targets and refused versions drawn from the set itself, from
// other nodes and from ids no record has; duplicate copies; and equal
// written times.
func randomSet(seed uint64) ([]Entry, map[format.VersionID]Refused, []format.NodeID) {
	r := rand.New(rand.NewPCG(seed, 7))
	nodes := []format.NodeID{nid(1), nid(2), nid(3), nid(4)}
	var entries []Entry
	byNode := make(map[format.NodeID][]string)
	refused := make(map[format.VersionID]Refused)
	pick := func(n format.NodeID) string {
		switch k := r.IntN(10); {
		case k < 6 && len(byNode[n]) > 0:
			return byNode[n][r.IntN(len(byNode[n]))]
		case k < 8:
			o := nodes[r.IntN(len(nodes))]
			if len(byNode[o]) > 0 {
				return byNode[o][r.IntN(len(byNode[o]))]
			}
		}
		return fmt.Sprint("absent", r.IntN(4))
	}
	for i := range 40 {
		n := nodes[r.IntN(len(nodes))]
		v := fmt.Sprint("s", seed, "-", i)
		w := int64(r.IntN(6))
		var e Entry
		switch r.IntN(7) {
		case 0, 1:
			e = edit(v, n, w, pick(n))
			if r.IntN(3) == 0 {
				e = filePut(v, n, root, "f.txt", w, inline(fmt.Sprint("c", r.IntN(3)), 10), pick(n))
			}
		case 2:
			e = folderPut(v, n, nodes[r.IntN(len(nodes))], fmt.Sprint("d", r.IntN(2)), w, pick(n))
		case 3:
			e = move(v, n, root, fmt.Sprint("m", r.IntN(2)), w, pick(n))
		case 4:
			e = del(v, n, w, pick(n), pick(n))
		case 5:
			e = discard(v, n, w, pick(n))
		case 6:
			refused[vid(v)] = Refused{Node: nodes[r.IntN(len(nodes))], Base: baseIDs(pick(n), pick(n))}
			continue
		}
		e.Base = slices.Compact(e.Base)
		e = in(e, byte(1+r.IntN(4)), r.IntN(3))
		entries = append(entries, e)
		if r.IntN(5) == 0 {
			entries = append(entries, in(e, byte(1+r.IntN(4)), 5))
		}
		if e.Kind != format.KindDiscard {
			byNode[n] = append(byNode[n], v)
		}
	}
	return entries, refused, nodes
}

// summary renders everything the queries of steps 1 to 6 show of nodes.
func summary(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID) string {
	t.Helper()
	var sb strings.Builder
	for _, n := range nodes {
		heads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := s.Node(n)
		dg, _ := s.HeadSetDigest(n)
		fmt.Fprintf(&sb, "node %x: %v %+v %x\n", n[:2], ok, v, dg[:4])
		for _, h := range heads {
			fmt.Fprintf(&sb, "  head %+v group %d\n", h, len(s.Group(h.ID)))
		}
	}
	ids := make(map[format.VersionID]format.NodeID)
	for _, e := range entries {
		ids[e.Version] = e.Node
	}
	keys := slices.SortedFunc(func(yield func(format.VersionID) bool) {
		for id := range ids {
			if !yield(id) {
				return
			}
		}
	}, func(x, y format.VersionID) int { return slices.Compare(x[:], y[:]) })
	for _, id := range keys {
		for _, n := range nodes {
			v, ok, err := s.Version(n, id)
			p, perr := s.Present(n, id)
			if err != nil || perr != nil {
				t.Fatal(err, perr)
			}
			if ok || p {
				fmt.Fprintf(&sb, "version %s of %x: %v %+v\n", lbl(id), n[:2], p, v)
			}
		}
	}
	return sb.String()
}

// TestBuilderOrderDoesNotMatter checks, on random record sets, that the
// fresh merge gives the same answers to every query of steps 1 to 6
// whatever the order and number of Add calls, and whatever the buffer's
// size, since every step is defined on the set (M2 design 3.5). The full
// property tests of M2 design 11.4 are the incremental merge's.
// Break it by: in deriveNode's step 1, keep the first row read of each id
// instead of the one whose Home sorts first.
func TestBuilderOrderDoesNotMatter(t *testing.T) {
	for seed := range uint64(60) {
		entries, refused, nodes := randomSet(seed)
		var want string
		r := rand.New(rand.NewPCG(seed, 9))
		for try := range 4 {
			order := slices.Clone(entries)
			r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
			b := NewBuilder(newMemStore())
			if try%2 == 1 {
				b.limit = 1
			}
			for len(order) > 0 {
				k := 1 + r.IntN(len(order))
				if err := b.Add(order[:k]); err != nil {
					t.Fatal(err)
				}
				order = order[k:]
			}
			s, err := b.Finish(refused, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := summary(t, s, entries, nodes)
			if try == 0 {
				want = got
			} else if got != want {
				t.Fatalf("seed %d, order %d differs:\n%s\nfrom the first order:\n%s", seed, try, got, want)
			}
		}
	}
}

// TestHeadsAgreeWithVersion checks that what Heads shows of each head of a
// live node, from the head rows in memory, equals what Version shows of it
// from the history, but for the counted bases, which only Version reads;
// a move head's content home included.
// Break it by: in storeNode, leave a move head's content source out of the
// small tables.
func TestHeadsAgreeWithVersion(t *testing.T) {
	for seed := range uint64(30) {
		entries, refused, nodes := randomSet(seed)
		a := nid(9)
		entries = append(entries,
			in(edit("p", a, 1), 3, 1), in(move("m1", a, root, "x", 2, "p"), 4, 0), in(move("m2", a, root, "y", 3, "p"), 2, 2))
		s := build(t, refused, entries...)
		for _, n := range append(nodes, a) {
			heads, err := s.Heads(n)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range heads {
				v, ok, err := s.Version(n, h.ID)
				if err != nil || !ok {
					t.Fatalf("Version of head %s: %v %v", lbl(h.ID), ok, err)
				}
				v.Bases = nil
				if fmt.Sprint(v) != fmt.Sprint(h.VersionView) {
					t.Errorf("seed %d, head %s:\nHeads   %+v\nVersion %+v", seed, lbl(h.ID), h.VersionView, v)
				}
			}
		}
		if h, _ := s.Heads(a); len(h) != 2 || h[0].ContentHome != home(3, 1) {
			t.Fatalf("the moves of p: %+v; want two heads with p's content home", h)
		}
	}
}

// TestSegmentFactsPastOldCaps checks condition LR-12: segment rows keep a
// number for their tag, label and key id, and no table of those values
// fills before the segment table's own cap, so 66,000 segments, more than
// 16 bits can number, each keep their own facts.
// Break it by: in internValue, keep the number in 16 bits.
func TestSegmentFactsPastOldCaps(t *testing.T) {
	const n = 66000
	segHome := func(i int) Home {
		var h Home
		h.Segment = wire.ObjectID{0x53, byte(i >> 16), byte(i >> 8), byte(i)}
		h.Tag = [16]byte{0x54, byte(i >> 16), byte(i >> 8), byte(i)}
		h.KeyID = [16]byte{0x4b, byte(i >> 16), byte(i >> 8), byte(i)}
		h.Label = fmt.Sprint("label ", i)
		h.Time = int64(i)
		return h
	}
	a := nid(1)
	entries := make([]Entry, n)
	for i := range entries {
		e := edit(fmt.Sprint("seg", i), a, int64(i))
		e.Home = segHome(i)
		entries[i] = e
	}
	s := build(t, nil, entries...)
	heads, err := s.Heads(a)
	if err != nil || len(heads) != n {
		t.Fatalf("%d heads, %v; want %d", len(heads), err, n)
	}
	for _, h := range heads {
		var i int
		if _, err := fmt.Sscanf(lbl(h.ID), "seg%d", &i); err != nil {
			t.Fatal(err)
		}
		if h.Home != segHome(i) {
			t.Fatalf("head %d's Home: %+v, want %+v", i, h.Home, segHome(i))
		}
	}
}

// TestChunkLocation checks Chunk (M2 design 3.4): it finds a chunk that a
// head of a node that is not deleted names, with its location, object, key
// id and, for a chunk inline in its put's segment, that segment; the least
// location when two heads name one chunk; and nothing for a chunk that only
// a version that is not a head, or a deleted node, names.
// Break it by: in Snapshot.location, give an inline chunk's object as zero
// instead of its content home's segment.
func TestChunkLocation(t *testing.T) {
	a, b, d := nid(1), nid(2), nid(3)
	pack := format.ChunkRef{Location: format.InPack, ChunkID: cid("shared"), Object: sid(40), Offset: 42, SealedLen: 50, PlainLen: 10}
	here := format.ChunkRef{Location: format.InlineHere, ChunkID: cid("shared"), PlainLen: 10}
	entries := []Entry{
		in(filePut("old", a, root, "a", 1, content{size: 10, chunks: []format.ChunkRef{{Location: format.InlineHere, ChunkID: cid("old"), PlainLen: 10}}}), 4, 0),
		in(filePut("a1", a, root, "a", 2, content{size: 10, chunks: []format.ChunkRef{pack}}, "old"), 5, 0),
		in(filePut("b1", b, root, "b", 2, content{size: 10, chunks: []format.ChunkRef{here}}), 6, 3),
		in(filePut("d0", d, root, "d", 1, content{size: 10, chunks: []format.ChunkRef{{Location: format.InlineHere, ChunkID: cid("deleted"), PlainLen: 10}}}), 4, 1),
		del("d1", d, 2, "d0"),
	}
	s := build(t, nil, entries...)
	got, ok, err := s.Chunk(cid("shared"))
	want := Location{Location: format.InPack, Object: sid(40), Offset: 42, SealedLen: 50, PlainLen: 10, KeyID: home(5, 0).KeyID}
	if err != nil || !ok || got != want {
		t.Errorf("Chunk(shared): %+v %v %v; want the pack entry, the least location: %+v", got, ok, err, want)
	}
	s2 := build(t, nil, entries[2])
	got, ok, err = s2.Chunk(cid("shared"))
	want = Location{Location: format.InlineHere, Object: sid(6), PlainLen: 10, KeyID: home(6, 3).KeyID}
	if err != nil || !ok || got != want {
		t.Errorf("Chunk(shared) inline: %+v %v %v; want %+v", got, ok, err, want)
	}
	if _, ok, err := s.Chunk(cid("old")); ok || err != nil {
		t.Errorf("Chunk found a chunk only a version that is not a head names, or failed: %v", err)
	}
	if _, ok, err := s.Chunk(cid("deleted")); ok || err != nil {
		t.Errorf("Chunk found a chunk only a deleted node names, or failed: %v", err)
	}
}

// TestWorkSetResetLetsLargeSetsGo checks that the working set Finish and a
// merge reuse from node to node (layout condition LR-17) keeps a small
// node's memory for the next node but lets a large node's go, as its row
// set does (TestRowSetResetLetsLargeSetsGo), so that the working form of
// the largest node, which Finish derives first, does not stay alive while
// the rest of Finish fills the tables (layout section 5).
// Break it by: in workSet.clearForm, keep the memory of every set, whatever
// it holds.
func TestWorkSetResetLetsLargeSetsGo(t *testing.T) {
	fill := func(ws *workSet, n int) {
		for i := range n {
			e := edit(fmt.Sprint("r", i), nid(1), int64(i), fmt.Sprint("r", i-1), fmt.Sprint("q", i))
			ws.rs.addEntry(&e, 0, 2)
			ws.addFull(ws.rs.len() - 1)
		}
	}
	// caps returns the room the set's rows and references hold, over their
	// pages.
	caps := func(ws *workSet) (rows, refs int) {
		for _, pg := range ws.rows.pages {
			rows += cap(pg)
		}
		for _, pg := range ws.refs.pages {
			refs += cap(pg)
		}
		return rows, refs
	}
	ws := &workSet{rs: new(rowSet)}
	fill(ws, 10)
	rows, refs := caps(ws)
	ws.reset()
	if r, f := caps(ws); ws.len() != 0 || ws.rs.len() != 0 || r != rows || f != refs {
		t.Errorf("a set of 10 rows: after reset, %d rows (%d in full) held in %d, references in %d; want none held in %d and %d",
			ws.len(), ws.rs.len(), r, f, rows, refs)
	}
	fill(ws, 20000)
	if held := ws.held(); held <= workSetKeep {
		t.Fatalf("a set of 20,000 rows holds %d bytes by its estimate, not more than %d", held, workSetKeep)
	}
	ws.reset()
	if r, f := caps(ws); r != 0 || f != 0 || cap(ws.far) != 0 || cap(ws.byID) != 0 {
		t.Errorf("a set of 20,000 rows: after reset, rows %d, references %d, far ids %d and an index of %d still held; want none",
			r, f, cap(ws.far), cap(ws.byID))
	}
	fill(ws, 3)
	if ws.len() != 3 || ws.nfull != 3 || ws.row(2).id != vid("r2") {
		t.Error("a set let go by reset does not take new rows")
	}
}

// TestRowSetResetLetsLargeSetsGo checks that Finish's reused row set keeps
// a small node's memory for the next node but lets a large node's go, so
// the working set of the largest node, which Finish derives first, does
// not stay alive while the rest of Finish fills the tables (layout section
// 5: "largest first puts the big working sets where the head and chunk
// tables are still nearly empty").
// Break it by: in rowSet.reset, keep the memory of every set, whatever it
// holds.
func TestRowSetResetLetsLargeSetsGo(t *testing.T) {
	fill := func(rs *rowSet, n int) {
		for i := range n {
			e := edit(fmt.Sprint("r", i), nid(1), int64(i), fmt.Sprint("r", i-1))
			rs.addEntry(&e, 0, 2)
		}
	}
	// caps returns the room the set's rows and ids hold, over their pages.
	caps := func(rs *rowSet) (rows, ids int) {
		for _, pg := range rs.rows.pages {
			rows += cap(pg)
		}
		for _, pg := range rs.ids.pages {
			ids += cap(pg)
		}
		return rows, ids
	}
	var rs rowSet
	fill(&rs, 10)
	rows, ids := caps(&rs)
	chunks := cap(rs.chunks)
	rs.reset()
	if r, i := caps(&rs); rs.len() != 0 || r != rows || i != ids || cap(rs.chunks) != chunks {
		t.Errorf("a set of 10 rows: after reset, %d rows held in %d, ids in %d, chunks in %d; want none held in %d, %d and %d",
			rs.len(), r, i, cap(rs.chunks), rows, ids, chunks)
	}
	fill(&rs, 20000)
	if held := rs.held(); held <= rowSetKeep {
		t.Fatalf("a set of 20,000 rows holds %d bytes by its estimate, not more than %d", held, rowSetKeep)
	}
	rs.reset()
	if r, i := caps(&rs); r != 0 || i != 0 || cap(rs.chunks) != 0 || cap(rs.names) != 0 || rs.nameAt != nil {
		t.Errorf("a set of 20,000 rows: after reset, rows %d, ids %d, chunks %d, names %d and a name map %v still held; want none",
			r, i, cap(rs.chunks), cap(rs.names), rs.nameAt != nil)
	}
	fill(&rs, 3)
	if rs.len() != 3 || rs.refs(rs.row(2))[0] != vid("r1") {
		t.Error("a set let go by reset does not take new rows")
	}
}
