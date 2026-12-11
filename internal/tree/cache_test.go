// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// updateGolden writes the golden files of TestCodeVersionPinned for the
// current CodeVersion, and only when none exist for it.
var updateGolden = flag.Bool("update-tree-golden", false, "write the tree's golden cache and listing for a new CodeVersion")

// cacheSet makes a record set that fills every table the cache holds: a
// random set over a few nodes (randomSet) and placements of every kind,
// with chunks in packs and in other segments, duplicates, a kept folder,
// orphan roots, a cycle, collisions, conflict copies, a pending name, a
// waiting discard and raise-min-writer levels. It returns the entries, the
// refused-version map, the release set and every node id they name.
func cacheSet(seed uint64) ([]Entry, map[format.VersionID]Refused, map[format.NodeID]bool, []format.NodeID) {
	entries, refused, _ := randomSet(seed)
	F, G, H, O, P := nid(20), nid(21), nid(22), nid(23), nid(24)
	X, Y, m, w := nid(30), nid(31), nid(32), nid(33)
	pack := content{size: 20, chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: cid("p"), Object: sid(40), Offset: 7, SealedLen: 60, PlainLen: 20}}}
	elsewhere := content{size: 5, exec: true, chunks: []format.ChunkRef{{Location: format.InlineElsewhere, ChunkID: cid("e"), Object: sid(41), PlainLen: 5}}}
	pre := fmt.Sprint("cs", seed, "-")
	entries = append(entries,
		folderPut(pre+"F", F, root, "Fold", 1),
		in(folderPut(pre+"G", G, F, "fold", 2), 3, 1),
		filePut(pre+"a", nid(26), F, "A.txt", 1, inline("a", 3)),
		in(filePut(pre+"b", nid(27), F, "a.TXT", 2, pack), 4, 2),
		filePut(pre+"c", nid(28), G, "c", 1, elsewhere),
		folderPut(pre+"K", H, root, "Kept", 1),
		del(pre+"Kd", H, 5, pre+"K"),
		filePut(pre+"k", nid(29), H, "k", 6, inline("k", 2)),
		filePut(pre+"o", O, nid(90), "o", 1, inline("o", 2)),
		filePut(pre+"p", P, nid(91), "p", 1, inline("p", 2)),
		folderPut(pre+"X", X, root, "X", 1),
		folderPut(pre+"Y", Y, root, "Y", 2),
		move(pre+"Xm", X, Y, "X", 10, pre+"X"),
		move(pre+"Ym", Y, X, "Y", 20, pre+"Y"),
		in(filePut(pre+"m0", m, root, "Fold", 1, inline("m0", 2)), 5, 0),
		in(move(pre+"m1", m, F, "moved", 3, pre+"m0"), 6, 0),
		in(move(pre+"m2", m, G, "moved", 4, pre+"m0"), 6, 1),
		filePut(pre+"w1", w, root, "w", 10, inline("w1", 2)),
		filePut(pre+"w2", w, F, "w", 5, inline("w2", 2), pre+"gone"),
		discard(pre+"wx", w, 11, pre+"nowhere"),
		Entry{Version: vid(pre + "raise"), Kind: format.KindRaiseMinWriter, Level: 4, Home: home(7, 0)},
	)
	entries = append(entries, in(entries[len(entries)-5], 8, 3))
	release := map[format.NodeID]bool{O: true, nid(77): true}
	set := make(map[format.NodeID]bool)
	for _, e := range entries {
		if e.Kind != format.KindRaiseMinWriter {
			set[e.Node] = true
			set[e.Parent] = true
		}
	}
	ids := slices.SortedFunc(func(yield func(format.NodeID) bool) {
		for n := range set {
			if !yield(n) {
				return
			}
		}
	}, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	return entries, refused, release, ids
}

// everything renders the answer of every query of s over the nodes and
// entries of a set, for comparing two snapshots.
func everything(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(summary(t, s, entries, nodes))
	sb.WriteString(canonical(t, s))
	name, shown := s.RecoveredName()
	fmt.Fprintf(&sb, "recovered %q %v\n", name, shown)
	for _, v := range s.ListRecovered() {
		fmt.Fprintf(&sb, "in recovered %x %q\n", v.ID[:2], v.RenderedName)
	}
	fmt.Fprintf(&sb, "conflicts %+v\norphans %+v\nmax raise %d\n", s.Conflicts(), s.Orphans(), s.MaxRaiseLevel())
	fmt.Fprintf(&sb, "losing folders %x\n", s.LosingFolders())
	objects := []wire.ObjectID{{0xee, 0xee}}
	for u := range s.Objects {
		fmt.Fprintf(&sb, "object %+v\n", u)
		objects = append(objects, u.Object)
	}
	var storedNames []string
	for _, e := range entries {
		storedNames = append(storedNames, e.Name)
		for _, c := range e.Chunks {
			l, ok, err := s.Chunk(c.ChunkID)
			if err != nil {
				t.Fatalf("Chunk(%x): %v", c.ChunkID[:4], err)
			}
			fmt.Fprintf(&sb, "chunk %x %+v %v\n", c.ChunkID[:4], l, ok)
			objects = append(objects, c.Object, e.Home.Segment)
		}
	}
	slices.SortFunc(objects, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	for _, o := range slices.Compact(objects) {
		var uses []string
		for _, v := range s.Using(o) {
			uses = append(uses, fmt.Sprintf("%x/%s", v.Node[:2], lbl(v.Version)))
		}
		fmt.Fprintf(&sb, "using %x: %s\n", o[:2], strings.Join(uses, " "))
	}
	slices.Sort(storedNames)
	storedNames = slices.Compact(storedNames)
	for _, n := range nodes {
		if v, ok := s.Node(n); ok && v.Shown {
			p := pathOf(t, s, n)
			if got, ok := s.Stat(p); !ok || got.ID != n {
				t.Errorf("Stat(%q) = %x, %v; want node %x, which shows there", p, got.ID[:2], ok, n[:2])
			}
			fmt.Fprintf(&sb, "stat %q\n", p)
		}
		for _, v := range s.List(n) {
			fmt.Fprintf(&sb, "list %x: %x %q\n", n[:2], v.ID[:2], v.RenderedName)
		}
		for _, name := range storedNames {
			if s.Collides(n, name) {
				fmt.Fprintf(&sb, "collides %x %q\n", n[:2], name)
			}
		}
		var versions []format.VersionID
		for v, err := range s.History(n, true) {
			if err != nil {
				t.Fatal(err)
			}
			versions = append(versions, v.ID)
			fmt.Fprintf(&sb, "history %x: %+v\n", n[:2], v)
		}
		for _, h := range versions {
			for _, b := range versions {
				ok, err := s.Descends(n, h, b)
				if err != nil {
					t.Fatal(err)
				}
				if ok {
					fmt.Fprintf(&sb, "descends %s %s\n", lbl(h), lbl(b))
				}
			}
		}
	}
	for _, name := range storedNames {
		if s.CollidesRecovered(name) {
			fmt.Fprintf(&sb, "collides recovered %q\n", name)
		}
	}
	return sb.String()
}

// cacheKey returns a key for a snapshot of entries over st.
func cacheKey(entries []Entry, st *memStore) CacheKey {
	var segs []wire.ObjectID
	for _, e := range entries {
		segs = append(segs, e.Home.Segment)
	}
	slices.SortFunc(segs, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return CacheKey{
		Segments: slices.Compact(segs), Retirements: [32]byte{1}, CountingRuns: [32]byte{2},
		Refused: [32]byte{3}, Release: [32]byte{4}, Profile: names.ProfileID, Unicode: names.UnicodeTables(),
		StoreGen: [16]byte{0x47, 1}, StoreLen: st.size(),
	}
}

// encodeSet builds the fresh merge of cacheSet(seed) and encodes it.
func encodeSet(t *testing.T, seed uint64) (*Snapshot, *memStore, CacheKey, []byte) {
	t.Helper()
	entries, refused, release, _ := cacheSet(seed)
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(refused, release)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey(entries, st)
	var buf bytes.Buffer
	if err := s.Encode(&buf, key); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return s, st, key, buf.Bytes()
}

// TestCacheRoundTrip checks the merged-tree cache (layout section 7): a
// snapshot encoded and decoded over the same Store answers every query as
// the original did, its key comes back with the build's CodeVersion, and
// encoding the decoded snapshot gives the same bytes. Decode rebuilds the
// hash indexes with another per-process seed than the one that built the
// snapshot, and the Bloom filter still answers, since its probes come from
// the ids' own bytes (condition LR-8).
// Break it by: in cacheReader.bloom, set every word of the filter's pages
// to 0.
func TestCacheRoundTrip(t *testing.T) {
	old := idxSeed
	t.Cleanup(func() { idxSeed = old })
	for seed := range uint64(25) {
		entries, _, _, nodes := cacheSet(seed)
		idxSeed = maphash.MakeSeed()
		s, st, key, enc := encodeSet(t, seed)
		want := everything(t, s, entries, nodes)

		idxSeed = maphash.MakeSeed()
		got, gotKey, err := Decode(bytes.NewReader(enc), int64(len(enc)), st)
		if err != nil {
			t.Fatalf("seed %d: Decode: %v", seed, err)
		}
		key.Code = CodeVersion
		if !reflect.DeepEqual(gotKey, key) {
			t.Errorf("seed %d: key %+v, want %+v", seed, gotKey, key)
		}
		if g := everything(t, got, entries, nodes); g != want {
			t.Fatalf("seed %d: the decoded snapshot answers otherwise:\n%s\nwant:\n%s", seed, g, want)
		}
		var again bytes.Buffer
		if err := got.Encode(&again, key); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again.Bytes(), enc) {
			t.Errorf("seed %d: encoding the decoded snapshot gave other bytes", seed)
		}
	}

	st := newMemStore()
	var buf bytes.Buffer
	if err := Empty(st).Encode(&buf, CacheKey{}); err != nil {
		t.Fatal(err)
	}
	e, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
	if err != nil {
		t.Fatalf("Decode of the empty snapshot: %v", err)
	}
	if _, shown := e.RecoveredName(); shown || canonical(t, e) != "" || len(e.Orphans()) != 0 || len(e.List(root)) != 0 {
		t.Error("the empty snapshot came back with something in it")
	}
}

// corrupt returns a copy of s whose tables a test may change, and Encode
// then writes as they are.
func corrupt(s *Snapshot) *Snapshot {
	c := *s
	c.nodes, c.hist, c.heads, c.chunks = s.nodes.fork(), s.hist.fork(), s.heads.fork(), s.chunks.fork()
	c.crefs = s.crefs.fork()
	c.objects, c.segs, c.folders = s.objects.fork(), s.segs.fork(), s.folders.fork()
	small := *s.small
	small.kept = make(map[uint32]keptPlacement)
	for k, v := range s.small.kept {
		small.kept[k] = v
	}
	small.moveSrc = make(map[uint32]contentSource)
	for k, v := range s.small.moveSrc {
		small.moveSrc[k] = v
	}
	c.small = &small
	return &c
}

// gone gives c a directory of deleted nodes out of memory of its own
// (layout section 8, cut 3) that holds ids, in the order given, each a
// file whose newest block is block.
func gone(c *Snapshot, block uint64, ids ...format.NodeID) {
	c.deleted = deletedIndex{}
	for _, id := range ids {
		c.deleted.add(newDeletedNode(id, block, format.NodeFile))
	}
}

// goneAt gives c a directory of its own that holds one deleted node, whose
// newest block is block and whose kind is kind.
func goneAt(c *Snapshot, block uint64, kind format.NodeKind) {
	c.deleted = deletedIndex{}
	c.deleted.add(newDeletedNode(nid(200), block, kind))
}

// TestCacheDecodeRefusals checks that Decode refuses with ErrCache, and
// never panics on, cache bytes over its max, cut short at any byte, with a
// byte after the end, written by another code version, or naming a block
// past the key's store length; and snapshots whose tables disagree: a
// repeated node, segment or object id, a head outside its node's list, a
// winner that is not one of its heads, a rendered parent that is a file or
// part of a cycle, folder entries out of order or disagreeing with their
// node, an undefined flag, a row number or chunk range out of range, a
// block longer than MaxBlock, a kept placement of a live node, and a move
// source of a head that is no move (layout section 7, condition LR-9);
// and, since the heads' chunk lists are in the history (layout section 8,
// cut 1), a head's content block past the store's length or in no overlay
// block, a head with a chunk list and no content block, a kept head first
// in its list with no group mark, a group mark on a head that is not kept,
// a group whose members differ in what memory holds of them, and a winner
// that is not its groups' latest representative; since their modified
// times are there too (cut 5), a head with content but no chunk list, a
// folder's, with no content block, and a content block on a head with no
// content, a delete head or a head whose content waits; and,
// since deleted nodes leave memory (layout section 8, cut 3), a directory
// of deleted nodes out of order or holding a node twice, a deleted node
// with a node row or with the root's id, of a folder or of an undefined
// kind, or whose newest block is missing, in the overlay, longer than
// MaxBlock or past the store's length.
// Break it by: in checker.placement, skip the check that rendered parents
// form no cycle.
func TestCacheDecodeRefusals(t *testing.T) {
	s, st, key, enc := encodeSet(t, 1)
	if _, _, err := Decode(bytes.NewReader(enc), int64(len(enc)), st); err != nil {
		t.Fatalf("Decode of a valid cache: %v", err)
	}
	refused := func(t *testing.T, what string, b []byte, max int64) {
		t.Helper()
		got, _, err := Decode(bytes.NewReader(b), max, st)
		if !errors.Is(err, ErrCache) || got != nil {
			t.Errorf("%s: Decode gave %v, %v; want ErrCache", what, got != nil, err)
		}
	}
	refused(t, "one byte over max", enc, int64(len(enc))-1)
	refused(t, "a byte after the end", append(slices.Clone(enc), 0), int64(len(enc))+1)
	for i := range len(enc) {
		if i > 4096 && i%97 != 0 {
			continue
		}
		refused(t, fmt.Sprintf("cut at byte %d", i), enc[:i], int64(len(enc)))
	}

	reencode := func(t *testing.T, c *Snapshot, k CacheKey) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := c.Encode(&buf, k); err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return buf.Bytes()
	}
	other := key
	other.Code = CodeVersion + 1
	b := reencode(t, s, key)
	if !bytes.Equal(b, enc) {
		t.Fatal("encoding twice gave other bytes")
	}
	refused(t, "another code version", patchCode(t, enc, CodeVersion+1), int64(len(enc)))
	short := key
	short.StoreLen = 0
	refused(t, "a block past the store's length", patchStoreLen(t, enc, key, 10), int64(len(enc)))

	// Rows to corrupt: folder F (nid 20) in the root, folder G (nid 21) in
	// F, a live file, and a move head.
	F, okF := s.nodeRowOf(nid(20))
	G, okG := s.nodeRowOf(nid(21))
	var file, moveHead uint32
	for r := uint32(2); r < s.nodes.len(); r++ {
		if n := s.nodes.at(r); n.state() == StateLive && n.kind() == format.NodeFile && n.flags&nfWaits == 0 {
			file = r
		}
	}
	for h := range s.small.moveSrc {
		moveHead = h
	}
	if !okF || !okG || s.nodes.at(G).rparent != F || file == 0 || moveHead == 0 {
		t.Fatalf("the set lacks rows to corrupt: F %v, G %v in F, file %d, move head %d", okF, okG, file, moveHead)
	}
	// Heads with no content: a delete head and a head whose content waits.
	var deleteHead, waitingHead uint32
	for h := uint32(1); h < s.heads.len(); h++ {
		switch hr := s.heads.at(h); {
		case hr.kind() == format.KindDelete:
			deleteHead = h
		case hr.sizeFlags&hfWaiting != 0:
			waitingHead = h
		}
	}
	if deleteHead == 0 || waitingHead == 0 {
		t.Fatalf("the set lacks heads with no content to corrupt: delete head %d, waiting head %d", deleteHead, waitingHead)
	}
	// w (nid 33) has two groups: w1 in the root, the winner, and w2 in F.
	W, okW := s.nodeRowOf(nid(33))
	var w1, w2 uint32
	for h := s.nodes.at(W).head; okW && h != 0; h = s.heads.at(h).next {
		switch s.heads.at(h).id {
		case vid("cs1-w1"):
			w1 = h
		case vid("cs1-w2"):
			w2 = h
		}
	}
	if !okW || w1 == 0 || w2 == 0 || s.nodes.at(W).winner != w1 || s.heads.at(s.nodes.at(W).head).sizeFlags&hfGroupStart == 0 {
		t.Fatalf("the set lacks node w with heads w1, the winner, and w2: %v %d %d", okW, w1, w2)
	}
	second := s.heads.at(s.nodes.at(W).head).next
	// refold rebuilds the folder index after a change to its entries, so
	// that the index agrees with the rendered parents.
	refold := func(c *Snapshot, change func(e *folderEntry)) {
		var es []folderEntry
		for i := range c.folders.len() {
			e := *c.folders.at(i)
			change(&e)
			es = append(es, e)
		}
		slices.SortFunc(es, func(a, b folderEntry) int {
			return cmp.Or(cmp.Compare(a.folder, b.folder), cmp.Compare(a.hash, b.hash),
				bytes.Compare(c.nodes.at(a.node).id[:], c.nodes.at(b.node).id[:]))
		})
		c.folders = newFolderIndex(es)
	}
	cases := []struct {
		name string
		do   func(c *Snapshot)
	}{
		{"repeated node id", func(c *Snapshot) { c.nodes.mut(F).id = c.nodes.at(G).id }},
		{"repeated segment id", func(c *Snapshot) { c.segs.mut(1).id = c.segs.at(0).id }},
		{"repeated object id", func(c *Snapshot) { c.objects.add(*c.objects.at(0)) }},
		{"head outside its node's list", func(c *Snapshot) { c.heads.mut(c.nodes.at(file).head).node = F }},
		{"winner not one of its heads", func(c *Snapshot) { c.nodes.mut(file).winner = c.nodes.at(F).winner }},
		{"rendered parent is a file", func(c *Snapshot) {
			c.nodes.mut(G).rparent = file
			refold(c, func(e *folderEntry) {
				if e.node == G {
					e.folder = file
				}
			})
		}},
		{"rendered parents in a cycle", func(c *Snapshot) {
			c.nodes.mut(F).rparent = G
			refold(c, func(e *folderEntry) {
				if e.node == F {
					e.folder = G
				}
			})
		}},
		{"folder entries out of order", func(c *Snapshot) {
			a, b := *c.folders.at(0), *c.folders.at(1)
			*c.folders.mut(0), *c.folders.mut(1) = b, a
		}},
		{"folder entry of another folder", func(c *Snapshot) { c.folders.mut(0).folder = G }},
		{"undefined node flag", func(c *Snapshot) { c.nodes.mut(file).flags |= 0x8000 }},
		{"head parent out of range", func(c *Snapshot) { c.heads.mut(c.nodes.at(file).head).parent = 1 << 20 }},
		{"chunk range out of range", func(c *Snapshot) { c.heads.mut(c.nodes.at(file).head).nchunks = 1 << 20 }},
		{"segment row out of range", func(c *Snapshot) { c.heads.mut(c.nodes.at(file).head).home = 1 << 50 }},
		{"block longer than MaxBlock", func(c *Snapshot) { *c.hist.mut(file) = 64<<refLenBits | (MaxBlock + 1) }},
		{"kept placement of a live node", func(c *Snapshot) { c.small.kept[file] = keptPlacement{parent: rowRoot} }},
		{"move source of a head that is no move", func(c *Snapshot) {
			c.small.moveSrc[c.nodes.at(F).head] = c.small.moveSrc[moveHead]
		}},
		{"content block past the store's length", func(c *Snapshot) {
			*c.crefs.mut(c.nodes.at(file).head) = 1<<30<<refLenBits | 10
		}},
		{"content block in no overlay block", func(c *Snapshot) { *c.crefs.mut(c.nodes.at(file).head) = ovTag(5) }},
		{"chunk list with no content block", func(c *Snapshot) { *c.crefs.mut(c.nodes.at(file).head) = 0 }},
		// Since cut 5 every head with content has a content block, a
		// folder's included, so a block on F's head is no longer a
		// refusal: a block that holds no row of F's content is found by
		// the query that reads it (TestHeadsRefuseAWrongContentBlock).
		// These cases refuse what Decode still can see.
		{"folder head with no content block", func(c *Snapshot) { *c.crefs.mut(c.nodes.at(F).head) = 0 }},
		{"content block of a delete head", func(c *Snapshot) {
			*c.crefs.mut(deleteHead) = *c.crefs.at(c.nodes.at(file).head)
		}},
		{"content block of a head whose content waits", func(c *Snapshot) {
			*c.crefs.mut(waitingHead) = *c.crefs.at(c.nodes.at(file).head)
		}},
		{"first kept head with no group mark", func(c *Snapshot) {
			c.heads.mut(c.nodes.at(W).head).sizeFlags &^= hfGroupStart
		}},
		{"group mark on a head that is not kept", func(c *Snapshot) { c.heads.mut(w2).sizeFlags |= hfDiscarded }},
		{"group whose members differ", func(c *Snapshot) { c.heads.mut(second).sizeFlags &^= hfGroupStart }},
		{"winner not its groups' latest representative", func(c *Snapshot) { c.nodes.mut(W).winner = w2 }},
		// The directory of deleted nodes out of memory (layout section 8,
		// cut 3), replaced by entries that decode but for the change.
		{"deleted nodes out of order", func(c *Snapshot) { gone(c, *c.hist.at(file), nid(201), nid(200)) }},
		{"deleted node twice", func(c *Snapshot) { gone(c, *c.hist.at(file), nid(200), nid(200)) }},
		{"deleted node with a node row", func(c *Snapshot) { gone(c, *c.hist.at(file), nid(200), c.nodes.at(file).id) }},
		{"deleted node with the root's id", func(c *Snapshot) { gone(c, *c.hist.at(file), root, nid(200)) }},
		{"deleted node of a folder", func(c *Snapshot) { goneAt(c, *c.hist.at(file), format.NodeFolder) }},
		{"deleted node of an undefined kind", func(c *Snapshot) { goneAt(c, *c.hist.at(file), 3) }},
		{"deleted node with no block", func(c *Snapshot) { goneAt(c, 0, format.NodeFile) }},
		{"deleted node in the overlay", func(c *Snapshot) { goneAt(c, ovTag(0), format.NodeFile) }},
		{"deleted node's block longer than MaxBlock", func(c *Snapshot) {
			goneAt(c, 64<<refLenBits|(MaxBlock+1), format.NodeFile)
		}},
		{"deleted node's block past the store's length", func(c *Snapshot) {
			goneAt(c, 1<<30<<refLenBits|10, format.NodeFile)
		}},
	}
	// The directory those cases change decodes as it is.
	valid := corrupt(s)
	gone(valid, *valid.hist.at(file), nid(200), nid(201))
	vb := reencode(t, valid, key)
	if d, _, err := Decode(bytes.NewReader(vb), int64(len(vb)), st); err != nil || d.deleted.len() != 2 {
		t.Errorf("a valid directory of deleted nodes: Decode gave %v; want it with its 2 entries", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := corrupt(s)
			tc.do(c)
			k := key
			if tc.name == "block longer than MaxBlock" || tc.name == "deleted node's block longer than MaxBlock" {
				k.StoreLen = 1 << 30 // so that only the block's length is wrong
			}
			if tc.name == "content block past the store's length" || tc.name == "deleted node's block past the store's length" {
				// Encode refuses the store's own length; Decode must refuse
				// it too, written into bytes encoded with a longer one.
				var buf bytes.Buffer
				if err := c.Encode(&buf, k); err == nil {
					t.Error("Encode wrote a key whose store length ends before a block the snapshot names")
				}
				k.StoreLen = 1 << 40
				b := patchStoreLen(t, reencode(t, c, k), k, key.StoreLen)
				refused(t, tc.name, b, int64(len(b)))
				return
			}
			b := reencode(t, c, k)
			refused(t, tc.name, b, int64(len(b)))
		})
	}
	var buf bytes.Buffer
	if err := s.Encode(&buf, short); err == nil {
		t.Error("Encode wrote a key whose store length ends before a block the snapshot names")
	}
}

// patchCode returns enc with its key's code version changed to code.
func patchCode(t *testing.T, enc []byte, code uint32) []byte {
	t.Helper()
	b := slices.Clone(enc)
	at := len(cacheMagic) + 1
	b[at], b[at+1], b[at+2], b[at+3] = byte(code>>24), byte(code>>16), byte(code>>8), byte(code)
	return b
}

// patchStoreLen returns enc with its key's store length changed to n,
// finding the field by encoding the key alone.
func patchStoreLen(t *testing.T, enc []byte, key CacheKey, n int64) []byte {
	t.Helper()
	var kb bytes.Buffer
	key.Code = CodeVersion
	if err := writeKey(&kb, &key); err != nil {
		t.Fatal(err)
	}
	at := len(cacheMagic) + 1 + kb.Len() - 8
	b := slices.Clone(enc)
	for i := range 8 {
		b[at+i] = byte(uint64(n) >> (56 - 8*i))
	}
	return b
}

// allQueries runs every query of s over a few ids, its node rows' and its
// deleted nodes' out of memory among them, for snapshots that decoded from
// damaged bytes: none may panic or loop. With deep false it
// leaves out the queries that read the history from the Store, whose
// blocks a damaged cache does not change.
func allQueries(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID, deep bool) {
	t.Helper()
	for i := range s.nodes.len() {
		id := s.nodes.at(i).id
		nodes = append(nodes, id)
	}
	s.deleted.each(func(e *deletedNode) bool {
		nodes = append(nodes, e.id)
		return true
	})
	for _, n := range nodes {
		s.Node(n)
		s.List(n)
		s.Collides(n, "Fold")
		if !deep {
			continue
		}
		s.Heads(n)
		s.HeadSetDigest(n)
		var first format.VersionID
		for v := range s.History(n, true) {
			if first == (format.VersionID{}) {
				first = v.ID
			}
			s.Group(v.ID)
		}
		s.Descends(n, first, vid("nothing"))
	}
	for i, e := range entries {
		if deep && i%4 == 0 {
			s.Present(e.Node, e.Version)
			s.Version(e.Node, e.Version)
		}
		s.Group(e.Version)
		for _, c := range e.Chunks {
			s.Chunk(c.ChunkID)
			s.Using(c.Object)
		}
	}
	s.Objects(func(u ObjectUse) bool {
		s.Using(u.Object)
		return true
	})
	s.LosingFolders()
	s.Stat("/Fold/fold/c")
	s.Stat("/Recovered/o")
	s.ListRecovered()
	s.RecoveredName()
	s.CollidesRecovered("o")
	s.Conflicts()
	s.Orphans()
	s.MaxRaiseLevel()
	var b bytes.Buffer
	s.Canonical(&b)
	s.Encode(&b, CacheKey{StoreLen: 1 << 40})
}

// TestCacheDecodeNeverPanics changes bytes of a valid cache one at a time,
// each to two values, and requires Decode to refuse the result with
// ErrCache or to return a snapshot on which every query runs without a
// panic (M2 design 11.5): Decode checks the snapshot's consistency before
// it returns it. The queries that read the history run on every fourth
// snapshot that decodes. It changes every byte of the first 600 (the key
// and the first rows), a third of the others, shifting which third every
// 97 bytes so that each field of every row size is reached, and every 61st
// byte of the Bloom filter's pages, where any bits decode; the cache's fuzz
// target covers the rest.
// Break it by: in checker.heads, skip the range check of a head row's
// parent.
func TestCacheDecodeNeverPanics(t *testing.T) {
	entries, _, _, nodes := cacheSet(2)
	s, st, key, enc := encodeSet(t, 2)
	// The Bloom filter's pages take most of a small cache, and any bits
	// there decode; find them by encoding a copy whose bits are all set,
	// and change only every 61st byte of them.
	c := corrupt(s)
	c.bloom = s.bloom.fork()
	for p := range c.bloom.pages {
		c.bloom.pages[p] = slices.Repeat([]uint64{^uint64(0)}, len(s.bloom.pages[p]))
	}
	var full bytes.Buffer
	if err := c.Encode(&full, key); err != nil {
		t.Fatal(err)
	}
	lo, hi := -1, -1
	for i := range min(len(enc), full.Len()) {
		if enc[i] != full.Bytes()[i] {
			if lo < 0 {
				lo = i
			}
			hi = i
		}
	}
	if lo < 0 || full.Len() != len(enc) {
		t.Fatal("could not find the Bloom filter's bytes")
	}
	decoded, refusals := 0, 0
	for i := range len(enc) {
		if lo <= i && i <= hi && i%61 != 0 || i >= 600 && (i+i/97)%3 != 0 {
			continue
		}
		for _, v := range []byte{enc[i] ^ 0xff, enc[i] + 1} {
			b := slices.Clone(enc)
			b[i] = v
			s, _, err := Decode(bytes.NewReader(b), int64(len(b)), st)
			switch {
			case err == nil:
				decoded++
				allQueries(t, s, entries, nodes, decoded%4 == 0)
			case errors.Is(err, ErrCache):
				refusals++
			default:
				t.Fatalf("byte %d set to %#x: Decode returned %v, not ErrCache", i, v, err)
			}
		}
	}
	t.Logf("%d changed caches decoded and answered every query; %d refused", decoded, refusals)
}

// goldenSet is a fixed record set for TestCodeVersionPinned, added in this
// order: placements of every kind, with ASCII names only, so that the
// golden files do not depend on the build's Unicode tables.
func goldenSet() ([]Entry, map[format.VersionID]Refused, map[format.NodeID]bool) {
	F, a, b, c, k, K := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)
	o, X, Y, s1 := nid(7), nid(8), nid(9), nid(10)
	entries := []Entry{
		folderPut("g-F", F, root, "Docs", 1),
		filePut("g-a", a, F, "plan.txt", 2, inline("g-a", 10)),
		in(filePut("g-b", b, F, "Plan.TXT", 3, inline("g-b", 10)), 2, 1),
		filePut("g-c1", c, root, "c.txt", 10, content{size: 20, chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: cid("g-c"), Object: sid(9), Offset: 3, SealedLen: 60, PlainLen: 20}}}),
		in(filePut("g-c2", c, F, "c.txt", 4, inline("g-c2", 10)), 3, 0),
		folderPut("g-K", K, root, "Kept", 1),
		del("g-Kd", K, 5, "g-K"),
		filePut("g-k", k, K, "k.txt", 6, inline("g-k", 10)),
		filePut("g-o", o, nid(99), "o.txt", 1, inline("g-o", 10)),
		folderPut("g-X", X, root, "X", 1),
		folderPut("g-Y", Y, root, "Y", 2),
		move("g-Xm", X, Y, "X", 10, "g-X"),
		move("g-Ym", Y, X, "Y", 20, "g-Y"),
		filePut("g-s", s1, s1, "s.txt", 1, inline("g-s", 10)),
		filePut("g-m0", nid(11), root, "m.txt", 1, inline("g-m0", 10)),
		in(move("g-m1", nid(11), F, "moved.txt", 7, "g-m0"), 4, 0),
		filePut("g-p", nid(12), root, "p.txt", 1, inline("g-p", 10), "g-absent"),
		discard("g-x", nid(12), 2, "g-nowhere"),
		in(filePut("g-c2", c, F, "c.txt", 4, inline("g-c2", 10)), 6, 2),
		Entry{Version: vid("g-raise"), Kind: format.KindRaiseMinWriter, Level: 2, Home: home(5, 0)},
	}
	refused := map[format.VersionID]Refused{vid("g-r"): {Node: a, Base: vids("g-a")}}
	return entries, refused, map[format.NodeID]bool{o: true}
}

// TestCodeVersionPinned pins CodeVersion (M2 design 6.2, condition
// M2R-53): the cache bytes and the tree listing of a fixed record set must
// equal the golden files of the current CodeVersion. A change to what the
// merge derives, or to the cache's bytes, therefore fails here until
// CodeVersion is raised and the new golden files are written with
// -update-tree-golden, which writes them only for a CodeVersion that has
// none, so a cache an older build wrote is rebuilt, never trusted.
// Break it by: change the first entry of suffixLengths from 8 to 9,
// without raising CodeVersion.
func TestCodeVersionPinned(t *testing.T) {
	entries, refused, release := goldenSet()
	st := newMemStore()
	b := NewBuilder(st)
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(refused, release)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey(entries, st)
	key.Unicode = "fixed for the golden test"
	var cache bytes.Buffer
	if err := s.Encode(&cache, key); err != nil {
		t.Fatal(err)
	}
	listing := canonical(t, s)

	cachePath := filepath.Join("testdata", fmt.Sprintf("cache-v%d.golden", CodeVersion))
	listingPath := filepath.Join("testdata", fmt.Sprintf("canonical-v%d.golden", CodeVersion))
	if *updateGolden {
		for _, p := range []string{cachePath, listingPath} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s exists: a change to the merge or the cache raises CodeVersion before new golden files are written", p)
			}
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, cache.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(listingPath, []byte(listing), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	wantCache, err1 := os.ReadFile(cachePath)
	wantListing, err2 := os.ReadFile(listingPath)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatalf("CodeVersion %d has no golden files (%v): raise CodeVersion only with new golden files, written by go test ./internal/tree -run TestCodeVersionPinned -update-tree-golden", CodeVersion, err)
	}
	if listing != string(wantListing) {
		t.Errorf("the tree listing of the fixed set changed; raise CodeVersion and write new golden files:\n%s\nwant:\n%s", listing, wantListing)
	}
	if !bytes.Equal(cache.Bytes(), wantCache) {
		at := 0
		for at < min(len(wantCache), cache.Len()) && wantCache[at] == cache.Bytes()[at] {
			at++
		}
		t.Errorf("the cache bytes of the fixed set changed at byte %d (%d bytes, golden %d); raise CodeVersion and write new golden files", at, cache.Len(), len(wantCache))
	}
}
