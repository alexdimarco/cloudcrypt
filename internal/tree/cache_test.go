// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"maps"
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
func cacheSet(seed uint64) ([]Entry, map[format.VersionID]Refused, map[Root]bool, []format.NodeID) {
	entries, refused, _ := randomSet(seed)
	F, G, H, O, P := nid(20), nid(21), nid(22), nid(23), nid(24)
	X, Y, m, w := nid(30), nid(31), nid(32), nid(33)
	pack := content{size: 20, chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: cid("p"), Object: sid(40), Offset: 42, SealedLen: 60, PlainLen: 20}}}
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
	release := map[Root]bool{{Node: O, Missing: nid(90)}: true, {Node: nid(77), Missing: nid(90)}: true}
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
// entries of a set, for comparing two snapshots. It asks Descends of every
// pair of a node's versions through descender, which derives the node's
// chain once for them all.
func everything(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID) string {
	t.Helper()
	return everythingBy(t, s, entries, nodes, descender)
}

// everythingBy is everything, asking whether one version of a node
// descends from another through descends.
func everythingBy(t *testing.T, s *Snapshot, entries []Entry, nodes []format.NodeID, descends descendsOf) string {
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
	// The bounded queries of orphan roots give the roots Orphans lists, each
	// once, in their order, a page after the first root the rest of them.
	var roots []Root
	for _, o := range s.Orphans() {
		roots = append(roots, o.Root())
	}
	slices.SortFunc(roots, compareRoots)
	roots = slices.Compact(roots)
	if got, total := s.OrphanRootsAfter(nil, len(roots)+1); !slices.Equal(got, roots) || total != len(roots) {
		t.Errorf("OrphanRootsAfter(nil, %d) = %x, %d; want the roots Orphans lists, %x", len(roots)+1, got, total, roots)
	}
	if len(roots) > 0 {
		if got, _ := s.OrphanRootsAfter(&roots[0], len(roots)); !slices.Equal(got, roots[1:]) {
			t.Errorf("OrphanRootsAfter(%x, %d) = %x; want %x", roots[0], len(roots), got, roots[1:])
		}
	}
	for _, rt := range roots {
		if !s.IsOrphanRoot(rt) {
			t.Errorf("IsOrphanRoot(%x) = false for a root Orphans lists", rt)
		}
	}
	fmt.Fprintf(&sb, "orphan roots %x\n", roots)
	fmt.Fprintf(&sb, "losing folders %x\n", s.LosingFolders())
	// The counts give as many nodes as the two lists hold, building neither.
	conflicts, losing := s.ConflictCounts()
	if c, l := len(s.Conflicts()), len(s.LosingFolders()); conflicts != c || losing != l {
		t.Errorf("ConflictCounts() = %d, %d; Conflicts lists %d nodes and LosingFolders %d", conflicts, losing, c, l)
	}
	fmt.Fprintf(&sb, "conflict counts %d %d\n", conflicts, losing)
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
		pair := descends(t, s, n)
		for _, h := range versions {
			for _, b := range versions {
				if pair(h, b) {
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
// MaxBlock or past the store's length; and what steps 7 to 9 derive, which
// Decode derives again (findings hostile/cache-folder-hash-unchecked and
// hostile/cache-rparent-unchecked): a folder entry whose hash is not its
// node's name's, a winner placed in a folder below the one it shows in, a
// node in Recovered whose parent is a folder that shows, a reason for
// Recovered other than step 8's, a released orphan root that the release
// set does not name, and a suffix step 9 does not give, or none where it
// gives one; and a head whose Home, or a move head whose content source,
// is a segment that left the set, which no removal leaves (finding
// cache/decode-accepts-heads-in-removed-segment); and what Merge has
// refused since finding merge/checkentry-accepts-format-refused-fields, so
// that no snapshot holds it (finding
// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461): a refused
// version whose base list is out of ascending order or names an id twice,
// or that is recorded under the root node, a chunk row of a pack at an
// offset below 42 or whose frame ends past 33,554,336, and an inline chunk
// row over 1 MiB, while each such field at its bound decodes.
// Break it by: in checker.placement, leave out the comparison of a node
// row's rendered parent; or, in cacheReader.smallTables, leave out the
// refusedFault check of each refused version; or, in checker.chunks, leave
// out a pack row's bounds on its offset and its frame's end, or an inline
// row's bound on its plain length.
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
	// Y (nid 31) is the folder of the cycle X, Y that shows in Recovered
	// (F-208); O (nid 23) a released orphan root, in Recovered; and a.TXT
	// (nid 27) the member of F's collision group that has a suffix (F-209).
	Y, okY := s.nodeRowOf(nid(31))
	O, okO := s.nodeRowOf(nid(23))
	collider, okC := s.nodeRowOf(nid(27))
	if !okY || !okO || !okC || s.nodes.at(Y).rparent != rowRecovered || Why(s.nodes.at(Y).flags&nfWhy>>nfWhyShift) != WhyCycle ||
		s.nodes.at(O).rparent != rowRecovered || !s.small.release[Root{Node: nid(23), Missing: nid(90)}] || s.nodes.at(collider).suffix == 0 {
		t.Fatalf("the set lacks the cycle's folder Y in Recovered, the released orphan root O or a suffixed member of a collision group: %v %v %v", okY, okO, okC)
	}
	// A segment row that holds a head's Home and no move head's content
	// source, and one that holds a move head's content source and no head's
	// Home, so that each case meets one check (finding
	// cache/decode-accepts-heads-in-removed-segment).
	homes, sources := make(map[uint32]bool), make(map[uint32]bool)
	for h := uint32(1); h < s.heads.len(); h++ {
		homes[uint32(s.heads.at(h).home>>32)] = true
	}
	for _, src := range s.small.moveSrc {
		sources[src.seg] = true
	}
	headSeg, okHead, srcSeg, okSrc := uint32(0), false, uint32(0), false
	for seg := range s.segs.len() {
		switch {
		case !okHead && homes[seg] && !sources[seg]:
			headSeg, okHead = seg, true
		case !okSrc && sources[seg] && !homes[seg]:
			srcSeg, okSrc = seg, true
		}
	}
	if !okHead || !okSrc {
		t.Fatalf("the set lacks a segment that holds a head's Home and no move's content source (%v), or one that holds a move's content source and no head's Home (%v)", okHead, okSrc)
	}
	// A chunk row of a pack and an inline one, and a refused version, to
	// take past the bounds Merge keeps (finding
	// round-d/cache/decode-admits-what-merge-refuses-since-cbbe461).
	var packChunk, inlineChunk uint32
	for i := uint32(1); i < s.chunks.len(); i++ {
		switch s.chunks.at(i).loc() {
		case format.InPack:
			packChunk = i
		case format.InlineHere:
			inlineChunk = i
		}
	}
	if packChunk == 0 || inlineChunk == 0 {
		t.Fatalf("the set lacks a chunk row of a pack (%d) or an inline one (%d)", packChunk, inlineChunk)
	}
	// refuse gives c a refused-version map of its own that holds, beside
	// the set's, a refused version recorded under node with base list base.
	refuse := func(c *Snapshot, node format.NodeID, base ...format.VersionID) {
		c.small.refused = maps.Clone(c.small.refused)
		if c.small.refused == nil {
			c.small.refused = make(map[format.VersionID]Refused)
		}
		c.small.refused[vid("cache refused")] = Refused{Node: node, Base: base}
	}
	xy := baseIDs("cache refused x", "cache refused y")
	// frameEnd moves the pack chunk row so that its frame ends at end, and
	// inlineLen gives the inline one plain length n.
	frameEnd := func(c *Snapshot, end uint32) {
		cr := c.chunks.mut(packChunk)
		cr.offset = end - cr.plain() - sealOverhead
	}
	inlineLen := func(c *Snapshot, n uint32) {
		cr := c.chunks.mut(inlineChunk)
		cr.plainLoc = packPlainLoc(n, cr.loc())
	}
	// leave marks segment row seg as left the set, as a removal does, and
	// gives the snapshot the highest level the other segments give.
	leave := func(c *Snapshot, seg uint32) {
		c.segs.mut(seg).flags |= sfRemoved
		c.maxRaise = 0
		for i := range c.segs.len() {
			if sr := c.segs.at(i); sr.flags&sfRemoved == 0 {
				c.maxRaise = max(c.maxRaise, sr.level)
			}
		}
	}
	// refold rebuilds the folder index after a change to its entries, so
	// that the index agrees with the rendered parents.
	refold := func(c *Snapshot, change func(e *folderEntry)) {
		var es []folderEntry
		for i := range c.folders.len() {
			e := *c.folders.at(i)
			change(&e)
			es = append(es, e)
		}
		slices.SortFunc(es, c.folderEntryCompare)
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
		// What steps 7 to 9 derive from the rows above (layout section 7),
		// each changed so that every check before the fix still passed
		// (findings hostile/cache-folder-hash-unchecked and
		// hostile/cache-rparent-unchecked, and the gaps of the same kind
		// beside them).
		{"folder entry whose hash is not its node's name's", func(c *Snapshot) { // hostile/cache-folder-hash-unchecked
			refold(c, func(e *folderEntry) {
				if e.node == file {
					e.hash ^= 1
				}
			})
		}},
		{"winner placed in a folder below the one it shows in", func(c *Snapshot) { // hostile/cache-rparent-unchecked
			c.heads.mut(c.nodes.at(F).winner).parent = G
		}},
		{"node in Recovered whose parent is a folder that shows", func(c *Snapshot) {
			n := c.nodes.mut(file)
			n.rparent, n.flags = rowRecovered, n.flags|uint16(WhyParent)<<nfWhyShift
			refold(c, func(e *folderEntry) {
				if e.node == file {
					e.folder = rowRecovered
				}
			})
		}},
		{"reason for Recovered that step 8 does not give", func(c *Snapshot) {
			n := c.nodes.mut(Y)
			n.flags = n.flags&^nfWhy | uint16(WhyParent)<<nfWhyShift
		}},
		{"released orphan root the release set does not name", func(c *Snapshot) {
			c.small.release = maps.Clone(c.small.release)
			delete(c.small.release, Root{Node: nid(23), Missing: nid(90)})
		}},
		{"suffix that step 9 does not give", func(c *Snapshot) { c.nodes.mut(file).suffix = 8 }},
		{"colliding name with no suffix", func(c *Snapshot) { c.nodes.mut(collider).suffix = 0 }},
		// A segment that left the set: a removal derives again every node
		// that held a row of it, so no head keeps its Home or its content
		// source there (layout section 6).
		{"head whose Home is a segment that left the set", func(c *Snapshot) { leave(c, headSeg) }}, // cache/decode-accepts-heads-in-removed-segment
		{"move source in a segment that left the set", func(c *Snapshot) { leave(c, srcSeg) }},      // cache/decode-accepts-heads-in-removed-segment
		// What Merge refuses since commit cbbe461, which no snapshot holds
		// (round-d/cache/decode-admits-what-merge-refuses-since-cbbe461).
		{"refused base list out of ascending order", func(c *Snapshot) { refuse(c, nid(20), xy[1], xy[0]) }},
		{"refused base list naming an id twice", func(c *Snapshot) { refuse(c, nid(20), xy[0], xy[0]) }},
		{"refused version recorded under the root node", func(c *Snapshot) { refuse(c, root, xy...) }},
		{"chunk row of a pack at offset 41", func(c *Snapshot) { c.chunks.mut(packChunk).offset = format.ObjectHeaderSize - 1 }},
		{"chunk row of a pack whose frame ends past 33,554,336", func(c *Snapshot) { frameEnd(c, maxFrameEnd+1) }},
		{"inline chunk row over 1 MiB", func(c *Snapshot) { inlineLen(c, format.MaxInlineSize+1) }},
	}
	// Those fields at their bounds decode.
	for _, tc := range []struct {
		name string
		do   func(c *Snapshot)
	}{
		{"a refused version with an ascending base list", func(c *Snapshot) { refuse(c, nid(20), xy...) }},
		{"a chunk row of a pack at offset 42", func(c *Snapshot) { c.chunks.mut(packChunk).offset = format.ObjectHeaderSize }},
		{"a chunk row of a pack whose frame ends at 33,554,336", func(c *Snapshot) { frameEnd(c, maxFrameEnd) }},
		{"an inline chunk row of 1 MiB", func(c *Snapshot) { inlineLen(c, format.MaxInlineSize) }},
	} {
		c := corrupt(s)
		tc.do(c)
		b := reencode(t, c, key)
		if _, _, err := Decode(bytes.NewReader(b), int64(len(b)), st); err != nil {
			t.Errorf("%s: Decode: %v; want it decoded", tc.name, err)
		}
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
	s.ConflictCounts()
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
// order, with ASCII names only, so that the golden files do not depend on
// the build's Unicode tables. Its first part, the nodes 0x01 to 0x0c,
// holds placements of every kind. The rest, added for CodeVersion 5
// (finding tests/codeversion-pin-claims-too-much), holds one case of each
// outcome of F-199 to F-210 that the first part lacked, each on nodes of
// its own, in the folders Cases and Names or in Recovered under names no
// other node there has, so that the lines of the first part's nodes in
// the tree listing are those of version 4; TestGoldenSetOutcomes checks
// that each case gives its outcome. Two outcomes are not in it: the
// lengthened names of Recovered (F-210), since a name in the root that
// takes "Recovered" would change the paths of the first part's nodes in
// Recovered, and the collision keys of names that are not ASCII (F-209),
// which depend on the build's Unicode tables, as the cache key's Unicode
// field records; goldenNamesSet holds both, for TestCodeVersionPinnedNames
// (open item open/pinned-set-gaps). The last part, added for CodeVersion
// 7 in folder Names and on nodes 0x50 to 0x52, holds a node whose winner
// and conflict copy wait for different parents, only the copy's root
// released (findings rules/f207-release-keyed-by-node), and a loop of
// counted bases at one place in a collision group
// (rules/f209-psince-loop-decoder-overflow).
func goldenSet() ([]Entry, map[format.VersionID]Refused, map[Root]bool) {
	F, a, b, c, k, K := nid(1), nid(2), nid(3), nid(4), nid(5), nid(6)
	o, X, Y, s1 := nid(7), nid(8), nid(9), nid(10)
	entries := []Entry{
		folderPut("g-F", F, root, "Docs", 1),
		filePut("g-a", a, F, "plan.txt", 2, inline("g-a", 10)),
		in(filePut("g-b", b, F, "Plan.TXT", 3, inline("g-b", 10)), 2, 1),
		filePut("g-c1", c, root, "c.txt", 10, content{size: 20, chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: cid("g-c"), Object: sid(9), Offset: 42, SealedLen: 60, PlainLen: 20}}}),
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
	release := map[Root]bool{{Node: o, Missing: nid(99)}: true}

	// The second part. Q and N are the folders Cases and Names; the cases
	// are in Q unless said otherwise, each file named as its case.
	Q, N := nid(0x0d), nid(0x0e)
	file := func(v string, n, p format.NodeID, name string, w int64, bases ...string) Entry {
		return filePut(v, n, p, name, w, inline(v, 10), bases...)
	}
	sized := func(v string, n format.NodeID, name string, w int64, size uint32, bases ...string) Entry {
		return filePut(v, n, Q, name, w, inline(v, size), bases...)
	}
	one := func(v string, n format.NodeID, name string, w int64, c format.ChunkRef, bases ...string) Entry {
		return filePut(v, n, Q, name, w, content{size: uint64(c.PlainLen), chunks: []format.ChunkRef{c}}, bases...)
	}
	twoHeads := func(p string, n format.NodeID, name string) []Entry {
		return []Entry{file(p+"0", n, Q, name, 1), file(p+"1", n, Q, name, 2, p+"0"), file(p+"2", n, Q, name, 3, p+"0")}
	}
	zeroTarget := discard("g-inz", nid(0x26), 5, "unused")
	zeroTarget.Target = format.VersionID{}
	noBase := move("g-mn", nid(0x25), Q, "nobase.txt", 2, "g-mn-r")
	checkpoint := Entry{Version: vid("g-ckpt"), Kind: format.RecordKind(0x07), Node: nid(0x1a), Home: home(8, 0)}
	tieLo, tieHi := file("g-tlo", nid(0x2b), Q, "tie.txt", 5, "g-t0"), file("g-thi", nid(0x2b), Q, "tie.txt", 5, "g-t0")
	tieLo.Version, tieHi.Version = rawVid("g-tlo", 0x7f), rawVid("g-thi", 0x80)
	prefix2 := cid("g-cp")
	prefix2[31] ^= 1
	entries = append(entries,
		folderPut("g-Q", Q, root, "Cases", 1),
		folderPut("g-N", N, root, "Names", 1),
	)
	// F-203: an applied discard of one of two heads; two discards that
	// target every head that is not a delete, so they are void; a
	// version naming every head of a void node, which ends the void
	// state; and discards whose target is a delete, all zero bytes or
	// another node's version, which change nothing.
	entries = append(entries, twoHeads("g-ad", nid(0x10), "applied.txt")...)
	entries = append(entries, discard("g-add", nid(0x10), 4, "g-ad2"))
	entries = append(entries, twoHeads("g-vd", nid(0x11), "void.txt")...)
	entries = append(entries, discard("g-vdd1", nid(0x11), 4, "g-vd1"), discard("g-vdd2", nid(0x11), 5, "g-vd2"))
	entries = append(entries, twoHeads("g-ve", nid(0x27), "ended.txt")...)
	entries = append(entries, discard("g-ved1", nid(0x27), 4, "g-ve1"), discard("g-ved2", nid(0x27), 5, "g-ve2"),
		file("g-ve3", nid(0x27), Q, "ended.txt", 6, "g-ve1", "g-ve2"))
	entries = append(entries, file("g-in0", nid(0x26), Q, "inert.txt", 1), file("g-in1", nid(0x26), Q, "inert.txt", 2, "g-in0"),
		del("g-in2", nid(0x26), 3, "g-in0"), discard("g-ind", nid(0x26), 4, "g-in2"), zeroTarget, discard("g-ino", nid(0x26), 6, "g-ob0"))
	// F-204: two file heads that differ only in their chunks' modified
	// times and locations, one group; two that differ only in a chunk id,
	// and two whose chunk ids differ only after their first 8 bytes, two
	// groups each; two folder heads with the same parent and name, one
	// group; a file head and a folder head, never one group; and two moves
	// whose content waits, with the same parent and name, a group each.
	entries = append(entries, sized("g-gr0", nid(0x12), "group.txt", 1, 10),
		one("g-gr1", nid(0x12), "group.txt", 2, format.ChunkRef{Location: format.InPack, ChunkID: cid("g-gr"), Object: sid(10), Offset: 42, SealedLen: 50, PlainLen: 10}, "g-gr0"),
		one("g-gr2", nid(0x12), "group.txt", 3, format.ChunkRef{Location: format.InlineElsewhere, ChunkID: cid("g-gr"), Object: sid(11), PlainLen: 10}, "g-gr0"))
	entries = append(entries, file("g-ch0", nid(0x13), Q, "chunks.txt", 1),
		one("g-ch1", nid(0x13), "chunks.txt", 2, format.ChunkRef{Location: format.InlineHere, ChunkID: cid("g-chA"), PlainLen: 10}, "g-ch0"),
		one("g-ch2", nid(0x13), "chunks.txt", 3, format.ChunkRef{Location: format.InlineHere, ChunkID: cid("g-chB"), PlainLen: 10}, "g-ch0"))
	entries = append(entries, file("g-cp0", nid(0x14), Q, "prefix.txt", 1),
		one("g-cp1", nid(0x14), "prefix.txt", 2, format.ChunkRef{Location: format.InlineHere, ChunkID: cid("g-cp"), PlainLen: 10}, "g-cp0"),
		one("g-cp2", nid(0x14), "prefix.txt", 3, format.ChunkRef{Location: format.InlineHere, ChunkID: prefix2, PlainLen: 10}, "g-cp0"))
	entries = append(entries, folderPut("g-fg1", nid(0x28), Q, "Same", 1), folderPut("g-fg2", nid(0x28), Q, "Same", 2))
	entries = append(entries, file("g-ff1", nid(0x29), Q, "mixed", 2), folderPut("g-ff2", nid(0x29), Q, "mixed", 1))
	entries = append(entries, move("g-wg1", nid(0x2a), Q, "waits.txt", 2, "g-wg-absent1"), move("g-wg2", nid(0x2a), Q, "waits.txt", 3, "g-wg-absent2"))
	// F-205: a folder's losing placement; a tie of written times, which
	// the larger version id wins; a negative written time, compared as a
	// signed integer; and a conflict head whose own parent has no version,
	// so that it waits.
	entries = append(entries, folderPut("g-lf0", nid(0x15), Q, "Lose", 1), folderPut("g-lf1", nid(0x15), Q, "Lost", 2, "g-lf0"),
		folderPut("g-lf2", nid(0x15), Q, "Won", 3, "g-lf0"))
	entries = append(entries, file("g-t0", nid(0x2b), Q, "tie.txt", 1), tieLo, tieHi)
	entries = append(entries, file("g-n0", nid(0x2c), Q, "neg.txt", -5), file("g-n1", nid(0x2c), Q, "neg.txt", -1, "g-n0"),
		file("g-n2", nid(0x2c), Q, "neg.txt", 1, "g-n0"))
	entries = append(entries, file("g-cw0", nid(0x2d), Q, "copywaits.txt", 1), file("g-cw1", nid(0x2d), Q, "copywaits.txt", 3, "g-cw0"),
		file("g-cw2", nid(0x2d), nid(0x90), "copywaits.txt", 2, "g-cw0"))
	// F-202: a move whose content waits, its base an id no record has, and
	// a file whose parent is that node, an orphan root, since the node's
	// kind is not known; a move through a move to a put; a move whose base
	// is a refused version whose bases are two puts, which takes the
	// later's content; a move whose chain reaches a delete, which is no
	// version; a move whose base is another node's version; and a move
	// whose chain reaches no id, its base a refused version of its node
	// that names none (a move names one base, F-172's table, so the case
	// of a move with no base, which CodeVersion 7's set held, is this one
	// since CodeVersion 8).
	entries = append(entries, move("g-wm", nid(0x16), Q, "wait.txt", 2, "g-wm-absent"), file("g-wc", nid(0x17), nid(0x16), "child.txt", 1))
	entries = append(entries, sized("g-mc0", nid(0x21), "chain.txt", 1, 12), move("g-mc1", nid(0x21), Q, "chain1.txt", 2, "g-mc0"),
		move("g-mc2", nid(0x21), Q, "chain2.txt", 3, "g-mc1"))
	entries = append(entries, sized("g-ms0", nid(0x22), "several.txt", 1, 10), sized("g-ms1", nid(0x22), "several.txt", 2, 12),
		move("g-ms2", nid(0x22), Q, "several2.txt", 3, "g-msr"))
	entries = append(entries, file("g-mv0", nid(0x23), Q, "gone.txt", 1), del("g-mv1", nid(0x23), 2, "g-mv0"),
		move("g-mv2", nid(0x23), Q, "back.txt", 3, "g-mv1"))
	entries = append(entries, move("g-mo", nid(0x24), Q, "elsewhere.txt", 2, "g-ob0"), noBase)
	// F-199 and F-200: a record of a kind the merge ignores; a base
	// replaced through a refused version of its node; one that names a
	// refused version of another node, never replaced, so that it ends
	// nothing; one that names a refused version that is also present,
	// which is not replaced; one that names a loop of refused versions;
	// and one that names another node's version, which never counts.
	entries = append(entries, checkpoint)
	entries = append(entries, file("g-rr0", nid(0x18), Q, "refused.txt", 1), file("g-rr1", nid(0x18), Q, "refused.txt", 3, "g-rr"))
	entries = append(entries, file("g-xr0", nid(0x1b), Q, "cross.txt", 1), file("g-xr1", nid(0x1b), Q, "cross.txt", 2, "g-xr"))
	entries = append(entries, file("g-pr0", nid(0x1d), Q, "present.txt", 1), file("g-pr1", nid(0x1d), Q, "present.txt", 2, "g-pr0"),
		file("g-pr2", nid(0x1d), Q, "present.txt", 3, "g-pr1"))
	entries = append(entries, file("g-lp0", nid(0x1e), Q, "loop.txt", 1), file("g-lp3", nid(0x1e), Q, "loop.txt", 2, "g-lp1"))
	entries = append(entries, file("g-ob0", nid(0x1f), Q, "other.txt", 1), file("g-ob1", nid(0x20), Q, "base.txt", 2, "g-ob0"))
	refused[vid("g-rr")] = Refused{Node: nid(0x18), Base: vids("g-rr0")}
	refused[vid("g-xr")] = Refused{Node: nid(0x1c), Base: vids("g-xr0")}
	refused[vid("g-pr1")] = Refused{Node: nid(0x1d), Base: vids("g-pr0")}
	refused[vid("g-lp1")] = Refused{Node: nid(0x1e), Base: vids("g-lp2")}
	refused[vid("g-lp2")] = Refused{Node: nid(0x1e), Base: vids("g-lp1")}
	refused[vid("g-msr")] = Refused{Node: nid(0x22), Base: baseIDs("g-ms0", "g-ms1")}
	refused[vid("g-mn-r")] = Refused{Node: nid(0x25)}
	// F-201 and F-206: a deleted file that nothing keeps; a deleted folder
	// kept for a conflict head's copy in it; two deleted folders, one in
	// the other, kept for a file in the inner; a deleted folder kept with
	// no version to place it from, which waits under its own id, and one
	// released, shown in Recovered under its id; and a node whose versions
	// name each other, so it has no head, with a file placed in it.
	entries = append(entries, file("g-dl0", nid(0x19), Q, "deleted.txt", 1), del("g-dl1", nid(0x19), 2, "g-dl0"))
	entries = append(entries, folderPut("g-kf0", nid(0x2e), Q, "KeptByCopy", 1), del("g-kf1", nid(0x2e), 2, "g-kf0"),
		file("g-kc0", nid(0x2f), Q, "kc.txt", 1), file("g-kc1", nid(0x2f), Q, "kc.txt", 4, "g-kc0"),
		file("g-kc2", nid(0x2f), nid(0x2e), "kc.txt", 3, "g-kc0"))
	entries = append(entries, folderPut("g-ko0", nid(0x30), Q, "Outer", 1), del("g-ko1", nid(0x30), 2, "g-ko0"),
		folderPut("g-ki0", nid(0x31), nid(0x30), "Inner", 1), del("g-ki1", nid(0x31), 2, "g-ki0"),
		file("g-kd", nid(0x32), nid(0x31), "deep.txt", 3))
	for _, kc := range []struct {
		folder, child format.NodeID
		p, name       string
	}{{nid(0x33), nid(0x34), "g-kn", "NoPlace"}, {nid(0x35), nid(0x36), "g-kr", "Released"}} {
		entries = append(entries, folderPut(kc.p+"0", kc.folder, Q, kc.name, 1), del(kc.p+"1", kc.folder, 2, kc.p+"0"),
			del(kc.p+"2", kc.folder, 3, kc.p+"1"), file(kc.p+"c", kc.child, kc.folder, "in.txt", 4))
	}
	release[Root{Node: nid(0x35), Missing: nid(0x35)}] = true
	entries = append(entries, folderPut("g-u1", nid(0x3c), Q, "Unknown", 1, "g-u2"), folderPut("g-u2", nid(0x3c), Q, "Unknown", 2, "g-u1"),
		file("g-uc", nid(0x3d), nid(0x3c), "uc.txt", 3))
	// F-207: a file whose parent is a live file, and one whose parent is a
	// deleted file, both under Recovered at once; and a folder whose parent
	// has no version, an orphan root not released, with a file in it.
	entries = append(entries, file("g-pf", nid(0x37), nid(0x10), "underfile.txt", 1))
	entries = append(entries, file("g-df0", nid(0x38), Q, "deleted2.txt", 1), del("g-df1", nid(0x38), 2, "g-df0"),
		file("g-dfc", nid(0x39), nid(0x38), "underdeleted.txt", 3))
	entries = append(entries, folderPut("g-or", nid(0x3a), nid(0x91), "Orphan", 1), file("g-orc", nid(0x3b), nid(0x3a), "inside.txt", 2))
	// F-209 and F-210, in Names: a conflict head's copy whose name a node
	// in the folder has, which joins no collision group; a node that keeps
	// its name through an edit, by the placement-since of its base; names
	// with no extension, a leading dot and a trailing dot, suffixed at
	// their end; 8 and 16 hex characters of a suffix taken by stored
	// names, so 32 are used; and a copy in the root stored as "recovered",
	// which leaves Recovered its name.
	entries = append(entries, file("g-nt", nid(0x40), N, "Note.txt", 5),
		file("g-cc0", nid(0x41), N, "cc.txt", 1), file("g-cc1", nid(0x41), N, "cc.txt", 6, "g-cc0"),
		file("g-cc2", nid(0x41), N, "note.txt", 2, "g-cc0"))
	entries = append(entries, file("g-e1a", nid(0x42), N, "Edit.txt", 1), file("g-e1b", nid(0x42), N, "Edit.txt", 10, "g-e1a"),
		file("g-e2", nid(0x43), N, "EDIT.TXT", 5))
	for i, name := range []string{"Readme", "README", ".profile", ".PROFILE", "end.", "END."} {
		entries = append(entries, file(fmt.Sprint("g-sfx", i), nid(byte(0x44+i)), N, name, int64(1+i%2)))
	}
	entries = append(entries, file("g-dp1", nid(0x4a), N, "dup.txt", 1), file("g-dp2", nid(0x4b), N, "DUP.TXT", 2),
		file("g-dp3", nid(0x4c), N, "dup (4e4b0000).txt", 3), file("g-dp4", nid(0x4d), N, "dup (4e4b000000000000).txt", 4))
	entries = append(entries, file("g-rc0", nid(0x4e), N, "rc.txt", 1), file("g-rc1", nid(0x4e), N, "rc.txt", 3, "g-rc0"),
		file("g-rc2", nid(0x4e), root, "recovered", 2, "g-rc0"))
	// F-207 and F-209, for CodeVersion 7: node 0x50's winner waits for
	// node 0x93 and its conflict copy for node 0x92, and only the copy's
	// root is released, so the copy shows in Recovered and the winner
	// waits; and node 0x51's versions g-lw1 and g-lw2 name each other at
	// one place, g-lw1 also naming g-lw0, written at 50, so the loop and
	// its head have g-lw0's placement-since, and node 0x52's LOOP.TXT,
	// written at 40, keeps its name.
	entries = append(entries, file("g-ro0", nid(0x50), N, "roots.txt", 1), file("g-ro1", nid(0x50), nid(0x92), "roots.txt", 2, "g-ro0"),
		file("g-ro2", nid(0x50), nid(0x93), "roots.txt", 3, "g-ro0"))
	release[Root{Node: nid(0x50), Missing: nid(0x92)}] = true
	entries = append(entries, file("g-lw0", nid(0x51), N, "loop.txt", 50), file("g-lw1", nid(0x51), N, "loop.txt", 5, "g-lw0", "g-lw2"),
		file("g-lw2", nid(0x51), N, "loop.txt", 7, "g-lw1"), file("g-lw3", nid(0x51), N, "loop.txt", 60, "g-lw1"),
		file("g-lp", nid(0x52), N, "LOOP.TXT", 40))
	return entries, refused, release
}

// TestCodeVersionPinned pins CodeVersion (M2 design 6.2, condition
// M2R-53): the cache bytes and the tree listing of a fixed record set must
// equal the golden files of the current CodeVersion. A change to the
// cache's bytes, or to what the merge derives for the fixed set, therefore
// fails here until CodeVersion is raised and the new golden files are
// written with -update-tree-golden, which writes them only for a
// CodeVersion that has none, so a cache an older build wrote is rebuilt,
// never trusted. The set holds one case of each outcome of F-199 to F-210
// but the two goldenSet names (finding
// tests/codeversion-pin-claims-too-much), so a change to one of those
// rules fails here; a change whose effect no case of the set shows, such
// as one that only larger sets or other orders reach, does not. The two
// it names are TestCodeVersionPinnedNames's.
// Break it by: change the first entry of suffixLengths from 8 to 9,
// without raising CodeVersion.
func TestCodeVersionPinned(t *testing.T) {
	entries, refused, release := goldenSet()
	checkPinned(t, "", entries, refused, release)
}

// checkPinned builds the fresh merge of a fixed set and compares its cache
// bytes and its tree listing with the golden files of the current
// CodeVersion whose names begin with prefix, in testdata: prefix +
// "cache-v<N>.golden" and prefix + "canonical-v<N>.golden". With
// -update-tree-golden it writes them instead, only when neither exists.
func checkPinned(t *testing.T, prefix string, entries []Entry, refused map[format.VersionID]Refused, release map[Root]bool) {
	t.Helper()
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

	cachePath := filepath.Join("testdata", fmt.Sprintf("%scache-v%d.golden", prefix, CodeVersion))
	listingPath := filepath.Join("testdata", fmt.Sprintf("%scanonical-v%d.golden", prefix, CodeVersion))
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

// goldenNamesSet is the second fixed record set of the pinned tests, for
// the two outcomes goldenSet leaves out (open item open/pinned-set-gaps of
// slice 2's review), so that a change to either fails
// TestCodeVersionPinnedNames until CodeVersion is raised. In the root,
// "Recovered", "RECOVERED (cloudcrypt)" and "recovered (CLOUDCRYPT 3)" take
// Recovered's name and its first lengthened form but not its second, so
// Recovered shows as "Recovered (CloudCrypt 2)" (F-210): a count that
// starts elsewhere, or skips 2, gives another name. In folder Unicode,
// each group's names have equal collision keys by F-209's fold, each
// member written one unit after the one before, so the first keeps its
// name and the others take suffixes: NFC and NFD with letter case; the
// Kelvin sign, k and K; the sharp s and the capital sharp s, but not
// "STRASSE", which simple folding keeps apart; Greek words with tonos,
// one with a final sigma; U+1FB3 and alpha iota, through U+0345, whose
// fold class's representative is the capital iota, not the mark; a Hangul
// syllable and its two jamo; fullwidth A and a, apart from ASCII A; the
// Angstrom sign, A with ring and a with a combining ring; the long s and
// S; one name in letter cases of its extension; stray bytes, which stay
// in place; and 31 combining marks, before the last of which the key
// holds U+034F. Two names that collide directly in Recovered and a
// released orphan root are there too. Every character is one that folds
// and decomposes the same way under Unicode 15 and 17, as M2 design 3.5
// asks [judgement: each was assigned by Unicode 5.1, and Unicode keeps
// assigned characters' canonical decompositions]; the cache key's Unicode
// field is fixed, as for goldenSet.
func goldenNamesSet() ([]Entry, map[format.VersionID]Refused, map[Root]bool) {
	N, X := nid(0x0e), nid(0x9f)
	file := func(v string, n, p format.NodeID, name string, w int64) Entry {
		return filePut(v, n, p, name, w, inline(v, 10))
	}
	entries := []Entry{
		file("gn-r1", nid(0x01), root, "Recovered", 1),
		file("gn-r2", nid(0x02), root, "RECOVERED (cloudcrypt)", 2),
		file("gn-r3", nid(0x03), root, "recovered (CLOUDCRYPT 3)", 3),
		folderPut("gn-N", N, root, "Unicode", 1),
		// Directly in Recovered: under a file, two names that collide,
		// and an orphan root that the release set names.
		file("gn-u1", nid(0x04), nid(0x01), "\u00e9t\u00e9.txt", 1),
		file("gn-u2", nid(0x05), nid(0x02), "E\u0301TE\u0301.TXT", 2),
		file("gn-o", nid(0x06), X, "\u00dcn\u00efc\u00f6d\u00e9.txt", 3),
	}
	release := map[Root]bool{{Node: nid(0x06), Missing: X}: true}
	n := byte(0x10)
	for i, group := range [][]string{
		{"caf\u00e9.txt", "CAFE\u0301.TXT"},
		{"\u212aelvin", "kelvin", "KELVIN"},
		{"stra\u00dfe", "STRA\u1e9eE"},
		{"STRASSE"},
		{"\u03c3\u03bf\u03c6\u03af\u03b1", "\u03a3\u039f\u03a6\u038a\u0391"},
		{"\u03bb\u03cc\u03b3\u03bf\u03c2", "\u039b\u038c\u0393\u039f\u03a3"},
		{"\u1fb3", "\u03b1\u03b9"},
		{"\uac00", "\u1100\u1161"},
		{"\uff21", "\uff41"},
		{"A"},
		{"\u212b", "\u00c5", "a\u030a"},
		{"\u017ftar", "STAR"},
		{"\u65e5\u672c.txt", "\u65e5\u672c.TXT"},
		{"a\xffB", "A\xffb"},
		{"a" + strings.Repeat("\u0301", 31), "A" + strings.Repeat("\u0301", 31)},
	} {
		for j, name := range group {
			entries = append(entries, file(fmt.Sprintf("gn-%d-%d", i, j), nid(n), N, name, int64(1+j)))
			n++
		}
	}
	return entries, nil, release
}

// TestCodeVersionPinnedNames pins CodeVersion as TestCodeVersionPinned
// does, for goldenNamesSet, the second fixed set, with golden files of its
// own whose names begin "names-" (open item open/pinned-set-gaps of slice
// 2's review): Recovered's lengthened names (F-210), and collision keys of
// names that are not ASCII, among them names whose keys fold together
// (F-209). A change to Recovered's lengthening, or to one Unicode fold,
// such as the capital sharp s's, therefore fails here until CodeVersion is
// raised and new golden files are written with -update-tree-golden.
// Break it by: in Snapshot.recoveredName, number the lengthened names
// from 3, writing i+1 for i, without raising CodeVersion, so that
// Recovered shows as "Recovered (CloudCrypt 4)".
func TestCodeVersionPinnedNames(t *testing.T) {
	entries, refused, release := goldenNamesSet()
	checkPinned(t, "names-", entries, refused, release)
}

// TestGoldenNamesSetOutcomes checks that goldenNamesSet's cases give the
// outcomes its comment names, so that what TestCodeVersionPinnedNames
// pins stays what it says: Recovered's name, the members of each group
// that keep their names and those that take suffixes, and the names that
// fold apart.
// Break it by: in names.foldRune, return the capital sharp s U+1E9E as
// it is, so that "STRA\u1e9eE" keeps its name.
func TestGoldenNamesSetOutcomes(t *testing.T) {
	entries, refused, release := goldenNamesSet()
	s := fresh(t, entries, refused, release)
	if name, shown := s.RecoveredName(); name != "Recovered (CloudCrypt 2)" || !shown {
		t.Errorf("RecoveredName: %q, %v; want Recovered (CloudCrypt 2), shown", name, shown)
	}
	stored := make(map[format.NodeID]string)
	for _, e := range entries {
		stored[e.Node] = e.Name
	}
	suffixed := func(n format.NodeID) string { return ruleSuffixed(stored[n], hexN(n, 8)) }
	want := map[format.NodeID]string{
		nid(0x01): "/Recovered", nid(0x02): "/RECOVERED (cloudcrypt)", nid(0x03): "/recovered (CLOUDCRYPT 3)",
		nid(0x04): "/Recovered (CloudCrypt 2)/" + stored[nid(0x04)],
		nid(0x05): "/Recovered (CloudCrypt 2)/" + suffixed(nid(0x05)),
		nid(0x06): "/Recovered (CloudCrypt 2)/" + stored[nid(0x06)],
	}
	n := byte(0x10)
	for _, size := range []int{2, 3, 2, 1, 2, 2, 2, 2, 2, 1, 3, 2, 2, 2, 2} {
		for j := range size {
			want[nid(n)] = "/Unicode/" + stored[nid(n)]
			if j > 0 {
				want[nid(n)] = "/Unicode/" + suffixed(nid(n))
			}
			n++
		}
	}
	if len(want) != len(entries)-1 {
		t.Fatalf("%d paths for %d files: the groups' sizes do not match goldenNamesSet", len(want), len(entries)-1)
	}
	for nd, p := range want {
		wantPath(t, s, nd, p)
	}
}

// TestGoldenSetOutcomes checks that each case goldenSet holds for an
// outcome of F-199 to F-210 gives that outcome, so that what
// TestCodeVersionPinned says the fixed set covers stays true while the
// rules stay as they are (finding tests/codeversion-pin-claims-too-much);
// the cases of CodeVersion 7 too: a conflict copy whose root alone is
// released, and a loop's placement-since.
// Break it by: in deriving.step5, never set d.void, so that node 0x11's
// discards apply to both its heads.
func TestGoldenSetOutcomes(t *testing.T) {
	entries, refused, release := goldenSet()
	b := NewBuilder(newMemStore())
	if err := b.Add(entries); err != nil {
		t.Fatal(err)
	}
	s, err := b.Finish(refused, release)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		n     byte
		heads string
	}{
		{0x10, "g-ad1:winner g-ad2:discarded"}, // an applied discard
		{0x11, "g-vd1:conflict g-vd2:winner"},  // void discards
		{0x12, "g-gr1:winner-member g-gr2:winner"},
		{0x13, "g-ch1:conflict g-ch2:winner"},
		{0x14, "g-cp1:conflict g-cp2:winner"},
		{0x15, "g-lf1:losing g-lf2:winner"},
		{0x16, "g-wm:winner"},
		{0x18, "g-rr1:winner"}, // a base replaced through a refused version
		{0x19, "g-dl1:delete"},
		{0x1b, "g-xr0:conflict g-xr1:winner"},
		{0x1d, "g-pr2:winner"},
		{0x1e, "g-lp0:conflict g-lp3:winner"},
		{0x1f, "g-ob0:winner"},
		{0x21, "g-mc2:winner"},
		{0x22, "g-ms2:winner"},
		{0x23, "g-mv1:delete"},
		{0x26, "g-in1:winner g-in2:delete"},
		{0x27, "g-ve3:winner"},
		{0x28, "g-fg1:winner-member g-fg2:winner"},
		{0x29, "g-ff1:winner g-ff2:conflict"},
		{0x2a, "g-wg1:conflict g-wg2:winner"},
		{0x2b, "g-thi:winner g-tlo:conflict"},
		{0x2c, "g-n1:conflict g-n2:winner"},
		{0x2f, "g-kc1:winner g-kc2:conflict"},
		{0x4e, "g-rc1:winner g-rc2:conflict"},
	} {
		wantHeads(t, s, nid(tc.n), tc.heads)
	}
	if !node(t, s, nid(0x11)).DiscardsVoid || node(t, s, nid(0x27)).DiscardsVoid {
		t.Error("want node 0x11's discards void and node 0x27's not")
	}
	for _, n := range []byte{0x16, 0x24, 0x25, 0x2a} {
		if v := node(t, s, nid(n)); !v.ContentWaiting || v.Kind != 0 {
			t.Errorf("node %x: content waiting %v, kind %d; want waiting, kind not known", n, v.ContentWaiting, v.Kind)
		}
	}
	if v := version(t, s, nid(0x21), "g-mc2"); v.Size != 12 || v.ContentWaiting {
		t.Errorf("g-mc2: %+v; want g-mc0's content, through g-mc1", v)
	}
	if v := version(t, s, nid(0x22), "g-ms2"); v.Size != 12 || labels(v.Bases) != "g-ms0 g-ms1" {
		t.Errorf("g-ms2: %+v; want g-ms1's content and both puts as its counted bases", v)
	}
	if v := version(t, s, nid(0x20), "g-ob1"); len(v.Bases) != 0 {
		t.Errorf("g-ob1 counts %s, another node's version", labels(v.Bases))
	}
	present(t, s, nid(0x23), "g-mv2", false)
	for _, n := range []byte{0x19, 0x23, 0x38} {
		wantState(t, s, nid(n), StateDeleted)
	}
	for _, n := range []byte{0x2e, 0x30, 0x31, 0x33, 0x35} {
		wantState(t, s, nid(n), StateKept)
	}
	for _, n := range []byte{0x1a, 0x3c} {
		if v, ok := s.Node(nid(n)); ok {
			t.Errorf("Node answers for node %x, which has no head: %+v", n, v)
		}
	}
	for _, w := range [][2]byte{{0x17, 0x16}, {0x33, 0x33}, {0x34, 0x33}, {0x3a, 0x91}, {0x3b, 0x91}, {0x3d, 0x3c}} {
		wantWaits(t, s, nid(w[0]), nid(w[1]))
	}
	rec := "/Recovered/" + hexN(nid(0x35), 32)
	for n, p := range map[byte]string{
		0x15: "/Cases/Won", 0x32: "/Cases/Outer/Inner/deep.txt", 0x35: rec, 0x36: rec + "/in.txt",
		0x37: "/Recovered/underfile.txt", 0x39: "/Recovered/underdeleted.txt",
		0x40: "/Names/Note.txt", 0x42: "/Names/Edit.txt", 0x43: "/Names/EDIT (" + hexN(nid(0x43), 8) + ").TXT",
		0x45: "/Names/README (" + hexN(nid(0x45), 8) + ")", 0x47: "/Names/.PROFILE (" + hexN(nid(0x47), 8) + ")",
		0x49: "/Names/END. (" + hexN(nid(0x49), 8) + ")", 0x4b: "/Names/DUP (" + hexN(nid(0x4b), 32) + ").TXT",
		0x4c: "/Names/dup (4e4b0000).txt", 0x4d: "/Names/dup (4e4b000000000000).txt",
	} {
		wantPath(t, s, nid(n), p)
	}
	copies := func(n byte) []Copy {
		t.Helper()
		cs := conflictOf(t, s, nid(n)).Copies
		if len(cs) != 1 {
			t.Fatalf("node %x: %d copies, want 1", n, len(cs))
		}
		return cs
	}
	if c := copies(0x2d)[0]; c.Shown || !c.Waiting || c.Missing != nid(0x90) {
		t.Errorf("node 0x2d's copy: %+v; want it waiting for node 0x90", c)
	}
	if c := copies(0x2f)[0]; !c.Shown || c.Folder != nid(0x2e) {
		t.Errorf("node 0x2f's copy: %+v; want it shown in the folder it keeps", c)
	}
	if c := copies(0x41)[0]; !c.Shown || c.Folder != nid(0x0e) {
		t.Errorf("node 0x41's copy: %+v; want it shown in Names", c)
	}
	if c := copies(0x4e)[0]; !c.Shown || c.Folder != root || c.InRecovered {
		t.Errorf("node 0x4e's copy: %+v; want it shown in the root", c)
	}
	if name, shown := s.RecoveredName(); name != "Recovered" || !shown {
		t.Errorf("RecoveredName: %q, %v; want Recovered, shown", name, shown)
	}
	if c := copies(0x50)[0]; !c.Shown || !c.InRecovered || c.Why != WhyReleased {
		t.Errorf("node 0x50's copy: %+v; want it shown in Recovered, its root released", c)
	}
	wantWaits(t, s, nid(0x50), nid(0x93))
	wantPath(t, s, nid(0x51), "/Names/loop ("+hexN(nid(0x51), 8)+").txt")
	wantPath(t, s, nid(0x52), "/Names/LOOP.TXT")
	if v := version(t, s, nid(0x51), "g-lw3"); v.PlacementSince != 50 {
		t.Errorf("g-lw3's placement-since: %d, want g-lw0's 50", v.PlacementSince)
	}
}
