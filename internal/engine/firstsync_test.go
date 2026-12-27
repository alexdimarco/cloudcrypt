// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of a first sync's tree built in one pass (firstsync.go; the
// main Claude session's decision J80 of 2026-12-26): the tree is compact,
// equals the one the one-at-a-time merges build, and a failure of the
// history file, the end of the context or a crash during a first sync
// leaves state that the next refresh or Open completes. Each test skips the
// flushes of this device's state files (platform.TestOnlySkipFlushes), as
// the memory benchmark does: a first sync writes a durable facts file for
// each segment, about 30 ms a segment with flushes on this machine [the
// note of 2026-12-19 beside the plan's 6.11, measured], and the tests open
// hundreds of first syncs; what they check is what each write holds, which
// a flush does not change.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/platform"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// fsPassword opens the key file of every year of these tests.
const fsPassword = "the first sync's password"

// fsShape is what a random year of these tests holds: about records
// records, at most chunks chunks in a file's put, and, with extras, files
// that the listing refuses or holds back and copies of segments under other
// names.
type fsShape struct {
	records, chunks int
	extras          bool
	// chain makes every file a chain of puts, each naming the one before,
	// one record to a segment, so that a first sync, which merges them in
	// the order of their object ids, takes each file's versions out of
	// order.
	chain bool
}

// fsYear is a random year of one vault: its key file, the files of log/ in
// the order they were written, and every node its records name, the parent
// that no record puts among them.
type fsYear struct {
	tv    *testVault
	kf    []byte
	u     Unlocker
	files []fsFile
	nodes []format.NodeID
	segs  int
}

// fsFile is one file of log/, by its name relative to the vault folder.
type fsFile struct {
	rel string
	b   []byte
}

// fsNode is what the year's generator keeps of one node: its heads, which
// a new version names, its last version, which a move names, a concurrent
// twin a discard may name, and its placement.
type fsNode struct {
	id      format.NodeID
	folder  bool
	made    bool
	deleted bool
	heads   []format.VersionID
	last    format.VersionID
	twin    format.VersionID
	parent  format.NodeID
	name    string
}

// newFSYear returns the random year of seed with shape sh: folders, some
// under a parent that no record puts, so that they and what they hold are
// orphan roots (F-207); files put, edited, renamed and moved, deleted and
// put again, with concurrent twins, some resolved, some discarded (F-203)
// and some left as conflicts; each put of a file names one to sh.chunks
// chunks in packs, which the vault does not hold; and the records sealed
// one to three a segment, by three devices each with its own chain, so a
// first sync merges them out of order. With sh.extras, log/ also holds a
// segment sealed under a key the vault's key files do not give (F-187), a
// segment cut short at its own name (F-018), junk under a name that is no
// segment's (refused, F-161), and copies of two segments under other names
// (F-019, F-021).
func newFSYear(t *testing.T, seed uint64, sh fsShape) *fsYear {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 0x6669727374))
	tv := newTestVault(t, fmt.Sprintf("first sync year %d", seed))
	k := tv.newKey(0)
	y := &fsYear{tv: tv, kf: tv.keyFile(k, 0, fsPassword), u: Unlocker{Password: []byte(fsPassword), VaultID: tv.ID}}
	vid := func(rec *format.Record) format.VersionID {
		raw, err := format.EncodeRecord(rec)
		if err != nil {
			t.Fatalf("EncodeRecord: %v", err)
		}
		return format.VersionID(sha256.Sum256(raw))
	}
	written := int64(1_700_000_000_000_000_000)
	tick := func() int64 {
		written += 1_000_000_000 + r.Int64N(1_000_000_000)
		return written
	}
	names := []string{"Notes.txt", "notes.txt", "Report.docx", "Budget.xlsx", "Photo.jpg", "Plan.md", "Draft.txt", "Data.csv"}
	missing := format.NodeID{0x4d, 0x69, 0x73, 0x73, 0x69, 0x6e, 0x67}
	var packs []wire.ObjectID
	for i := range 6 {
		packs = append(packs, wire.ObjectID{0x50, byte(i), byte(seed)})
	}
	var folders, files []*fsNode
	nf := 3 + r.IntN(5)
	for i := range nf {
		folders = append(folders, &fsNode{id: format.NodeID{0x44, byte(i), byte(seed)}, folder: true})
	}
	nfiles := max(4, sh.records/8+r.IntN(max(1, sh.records/8)))
	if sh.chain {
		nfiles = max(2, sh.records/60)
	}
	for i := range nfiles {
		files = append(files, &fsNode{id: format.NodeID{0x46, byte(i >> 8), byte(i), byte(seed)}})
	}
	y.nodes = append(y.nodes, missing)
	for _, n := range append(slices.Clone(folders), files...) {
		y.nodes = append(y.nodes, n.id)
	}
	placeIn := func(n *fsNode) {
		switch p := r.IntN(10); {
		case p == 0:
			n.parent = missing
		case p < 4:
			n.parent = format.NodeID{}
		default:
			n.parent = folders[r.IntN(len(folders))].id
		}
		if n.parent == n.id {
			n.parent = format.NodeID{}
		}
		n.name = names[r.IntN(len(names))]
		if n.folder {
			n.name = "Folder " + n.name
		}
	}
	content := func(rec *format.Record) {
		c := 1 + r.IntN(max(1, sh.chunks))
		var size uint64
		for range c {
			var id format.ChunkID
			for j := range id {
				id[j] = byte(r.Uint32())
			}
			plain := uint32(1 + r.IntN(4096))
			rec.Chunks = append(rec.Chunks, format.ChunkRef{
				Location: format.InPack, ChunkID: id, Object: packs[r.IntN(len(packs))],
				Offset: format.ObjectHeaderSize + uint64(r.IntN(1<<20)), SealedLen: plain + seal.Overhead, PlainLen: plain,
			})
			size += uint64(plain)
		}
		rec.Size = size
	}
	sorted := func(ids ...format.VersionID) []format.VersionID {
		out := slices.Clone(ids)
		slices.SortFunc(out, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		return slices.Compact(out)
	}
	var recs []format.Record
	put := func(n *fsNode, bases []format.VersionID) format.Record {
		w := tick()
		rec := format.Record{Kind: format.KindPut, NodeID: n.id, ParentID: n.parent, Name: n.name, Modified: w, Written: w, Base: bases}
		if n.folder {
			rec.NodeKind = format.NodeFolder
		} else {
			rec.NodeKind = format.NodeFile
			content(&rec)
		}
		return rec
	}
	add := func(n *fsNode, rec format.Record) format.VersionID {
		id := vid(&rec)
		recs = append(recs, rec)
		n.last = id
		return id
	}
	for _, n := range folders {
		placeIn(n)
		n.made = true
		n.heads = []format.VersionID{add(n, put(n, nil))}
	}
	for len(recs) < sh.records {
		var n *fsNode
		if !sh.chain && r.IntN(8) == 0 {
			n = folders[r.IntN(len(folders))]
		} else {
			n = files[r.IntN(len(files))]
		}
		switch op := r.IntN(100); {
		case !n.made:
			placeIn(n)
			n.made = true
			n.heads = []format.VersionID{add(n, put(n, nil))}
		case sh.chain:
			n.heads = []format.VersionID{add(n, put(n, n.heads))}
		case n.deleted:
			if op < 40 {
				n.deleted = false
				placeIn(n)
				n.heads = []format.VersionID{add(n, put(n, n.heads))}
			}
		case op < 45:
			edit := put(n, n.heads)
			id := add(n, edit)
			n.heads = []format.VersionID{id}
			if r.IntN(6) == 0 {
				// A concurrent twin: the same bases, other content.
				twin := put(n, edit.Base)
				tid := vid(&twin)
				recs = append(recs, twin)
				n.twin, n.heads = tid, sorted(id, tid)
			}
		case op < 60:
			// A rename or a move names one base, the node's last version
			// (F-172); a twin it leaves stays a head.
			placeIn(n)
			mv := format.Record{Kind: format.KindMove, NodeID: n.id, ParentID: n.parent, Name: n.name, Base: []format.VersionID{n.last}, Written: tick()}
			old := n.last
			id := add(n, mv)
			n.heads = sorted(append(slices.DeleteFunc(slices.Clone(n.heads), func(h format.VersionID) bool { return h == old }), id)...)
		case op < 70 && !n.folder:
			del := format.Record{Kind: format.KindDelete, NodeID: n.id, Base: n.heads, Written: tick()}
			n.heads, n.deleted = []format.VersionID{add(n, del)}, true
		case op < 78 && n.twin != (format.VersionID{}):
			d := format.Record{Kind: format.KindDiscard, NodeID: n.id, Target: n.twin, Written: tick()}
			recs = append(recs, d)
			n.heads = slices.DeleteFunc(slices.Clone(n.heads), func(h format.VersionID) bool { return h == n.twin })
			n.twin = format.VersionID{}
		default:
			// An edit naming every head, which ends a conflict.
			n.heads = []format.VersionID{add(n, put(n, n.heads))}
			n.twin = format.VersionID{}
		}
	}
	// One to three records a segment, no node twice in one, by three
	// devices, each with its own chain (F-103, F-104).
	type chain struct {
		seq  uint64
		prev [32]byte
	}
	var chains [3]chain
	var segs [][]byte
	for i := 0; i < len(recs); {
		d := r.IntN(len(chains))
		want := 1 + r.IntN(3)
		if sh.chain {
			want = 1
		}
		var in []format.Record
		seen := map[format.NodeID]bool{}
		for ; i < len(recs) && len(in) < want && !seen[recs[i].NodeID]; i++ {
			seen[recs[i].NodeID] = true
			in = append(in, recs[i])
		}
		c := &chains[d]
		c.seq++
		b := tv.segmentOf(k, byte(0xd0+d), c.seq, c.prev, in...)
		c.prev = sha256.Sum256(b)
		segs = append(segs, b)
		y.files = append(y.files, fsFile{rel: format.SegmentPath(wire.ObjectIDOf(b)), b: b})
	}
	y.segs = len(segs)
	if sh.extras {
		other := tv.newKey(0)
		nokey := tv.segmentOf(other, 0xe0, 1, [32]byte{}, folderPut(0xe0, 1, tick()))
		cut := tv.segmentOf(k, 0xe1, 1, [32]byte{}, folderPut(0xe1, 1, tick()))
		junk := make([]byte, 300)
		for j := range junk {
			junk[j] = byte(r.Uint32())
		}
		y.files = append(y.files,
			fsFile{rel: format.SegmentPath(wire.ObjectIDOf(nokey)), b: nokey},
			fsFile{rel: format.SegmentPath(wire.ObjectIDOf(cut)), b: cut[:len(cut)/2]},
			fsFile{rel: fmt.Sprintf("log/%02x/junk %d.ccj", byte(r.Uint32()), seed), b: junk},
		)
		for c := range 2 {
			b := segs[r.IntN(len(segs))]
			y.files = append(y.files, fsFile{rel: fmt.Sprintf("log/%02x/copy %d (conflicted).ccj", byte(r.Uint32()), c), b: b})
		}
	}
	return y
}

// folder returns a new vault folder holding the year's key file and, with
// logToo, its files of log/.
func (y *fsYear) folder(t *testing.T, logToo bool) *store.Folder {
	t.Helper()
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, y.kf)
	if logToo {
		y.plant(t, f)
	}
	return f
}

// plant writes the year's files of log/ into f.
func (y *fsYear) plant(t *testing.T, f *store.Folder) {
	t.Helper()
	for _, file := range y.files {
		plantFile(t, f.Root(), file.rel, file.b)
	}
}

// fsDump renders what s holds, as every query of the tree gives it: the
// tree listing (F-211); for each node of nodes, its view, its heads with
// their digest, and its history with each version's chunk list; the
// objects the kept heads name; the orphans, the orphan roots and what shows
// under Recovered; and the conflicts, with their counts, the losing
// folders, the highest raise-min-writer level and Recovered's name. Its
// SHA-256 is the tree's fingerprint in the messages of these tests.
func fsDump(t *testing.T, s *tree.Snapshot, nodes []format.NodeID) string {
	t.Helper()
	var b strings.Builder
	if err := s.Canonical(&b); err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	for _, id := range nodes {
		nv, ok := s.Node(id)
		fmt.Fprintf(&b, "node %x %v %+v\n", id, ok, nv)
		heads, err := s.Heads(id)
		if err != nil {
			t.Fatalf("Heads of %x: %v", id, err)
		}
		for _, h := range heads {
			fmt.Fprintf(&b, "  head %+v\n", h)
		}
		dig, err := s.HeadSetDigest(id)
		if err != nil {
			t.Fatalf("HeadSetDigest of %x: %v", id, err)
		}
		fmt.Fprintf(&b, "  digest %x\n", dig)
		for v, err := range s.History(id, true) {
			if err != nil {
				t.Fatalf("History of %x: %v", id, err)
			}
			fmt.Fprintf(&b, "  version %+v\n", v)
		}
	}
	s.Objects(func(o tree.ObjectUse) bool {
		fmt.Fprintf(&b, "object %+v\n", o)
		return true
	})
	fmt.Fprintf(&b, "orphans %+v\n", s.Orphans())
	roots, more := s.OrphanRootsAfter(nil, 1<<20)
	fmt.Fprintf(&b, "roots %d %+v\n", more, roots)
	fmt.Fprintf(&b, "recovered %+v\n", s.ListRecovered())
	fmt.Fprintf(&b, "conflicts %+v\n", s.Conflicts())
	c, l := s.ConflictCounts()
	name, shown := s.RecoveredName()
	fmt.Fprintf(&b, "counts %d %d losing %x raise %d recovered %q %v\n", c, l, s.LosingFolders(), s.MaxRaiseLevel(), name, shown)
	return b.String()
}

// fsPrint returns the fingerprint of a dump, the first bytes of its SHA-256.
func fsPrint(dump string) string {
	sum := sha256.Sum256([]byte(dump))
	return fmt.Sprintf("%x", sum[:8])
}

// fsCalls counts the tree's calls at the places of its test hook
// (tree.TestOnlyPeakHook) while it is set: Finish, as it derives a
// Builder's largest node, and each Merge, as it returns.
type fsCalls struct{ finish, merge int }

// count sets the tree's hook to count into c, and returns what restores it.
func (c *fsCalls) count() (restore func()) {
	return tree.TestOnlyPeakHook(func(place string) {
		switch {
		case strings.HasPrefix(place, "Finish"):
			c.finish++
		case strings.HasPrefix(place, "Merge"):
			c.merge++
		}
	})
}

// firstSync opens a new session over a vault folder holding the whole year
// with a state folder of its own: a first sync. It returns the session and
// the tree's calls during its Open.
func (y *fsYear) firstSync(t *testing.T, name string, edit func(*Options)) (*Vault, *store.Folder, Options, fsCalls) {
	t.Helper()
	f := y.folder(t, true)
	o, _ := testOptions(t, name)
	if edit != nil {
		edit(&o)
	}
	var c fsCalls
	restore := c.count()
	v, err := Open(t.Context(), f, y.u, o)
	restore()
	if err != nil {
		t.Fatalf("%s: Open: %v", name, err)
	}
	return v, f, o, c
}

// oneAtATime opens a new session over a vault folder holding only the
// year's key file, then puts the year's files into log/ and refreshes,
// with a full listing, so the refresh merges every segment one batch at a
// time, in steps of at most 16 records, each published (Vault.merge): the
// path a first sync took before the main Claude session's decision J80,
// which merges at a refresh as it did at Open. It returns the session.
func (y *fsYear) oneAtATime(t *testing.T, name string) (*Vault, *store.Folder, Options) {
	t.Helper()
	f := y.folder(t, false)
	o, clock := testOptions(t, name)
	v := mustOpen(t, f, y.u, o)
	y.plant(t, f)
	clock.Advance(o.Limits.FullListing)
	if _, err := v.Refresh(t.Context()); err != nil {
		t.Fatalf("%s: Refresh: %v", name, err)
	}
	return v, f, o
}

// TestFirstSyncBuildsCompactTree checks that a first sync's tree holds no
// row a fresh merge of its records would not hold (the main Claude
// session's decision J80 of 2026-12-26; the analysis of the orphans case at
// 1.2 million versions, its cause A1): files whose versions, each naming
// the one before, arrive in the random order of their segments' object ids
// leave no head row or chunk row that no head uses, and no deleted node in
// the node table, after a first sync, which builds its tree with a
// tree.Builder; while the same year merged one segment at a time leaves
// many such head rows, so the year is out of order enough for the check to
// mean something, and the two trees are the same tree.
// Rules: F-199, F-211.
// Break it by: in Vault.merge, drop the branch that gives a first sync's
// segments to buildFirst, so that Open merges them one at a time.
func TestFirstSyncBuildsCompactTree(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	for _, seed := range []uint64{1, 2, 3} {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			y := newFSYear(t, seed, fsShape{records: 480, chunks: 3, chain: true})
			v, _, _, _ := y.firstSync(t, "compact first sync", nil)
			defer v.Close()
			heads, chunks, deleted := tree.TestOnlyRows(v.Snapshot().Snapshot)
			if heads != 0 || chunks != 0 || deleted != 0 {
				t.Errorf("after a first sync of %d segments, the tree holds %d head rows and %d chunk rows that no head uses, and %d deleted nodes in its node table; want none", y.segs, heads, chunks, deleted)
			}
			ref, _, _ := y.oneAtATime(t, "compact one at a time")
			defer ref.Close()
			rh, rc, rd := tree.TestOnlyRows(ref.Snapshot().Snapshot)
			if rh < y.segs/10 {
				t.Errorf("merged one segment at a time, the year leaves %d free head rows (and %d chunk rows, %d deleted nodes); want at least %d, so that it is out of order", rh, rc, rd, y.segs/10)
			}
			got, want := fsDump(t, v.Snapshot().Snapshot, y.nodes), fsDump(t, ref.Snapshot().Snapshot, y.nodes)
			if got != want {
				t.Errorf("the first sync's tree (fingerprint %s) is not the one-at-a-time tree (%s)", fsPrint(got), fsPrint(want))
			}
		})
	}
}

// TestFirstSyncEqualsOneAtATime checks that the tree a first sync builds in
// one pass, with a tree.Builder (the main Claude session's decision J80 of
// 2026-12-26), is the tree the one-at-a-time merges build, on 24 random
// years of orphan roots, renames and moves, deletes and puts again,
// conflicts resolved, discarded and left, out-of-order versions, and files
// the listing refuses or holds back, with copies under other names: the
// same tree listing (F-211), the same answers to every query of the tree
// (fsDump, whose SHA-256 is the fingerprint), and, after each session
// closes, the same tree again from the cache each wrote, which the next
// Open takes without a rebuild. The first sync's Open finishes one Builder
// and merges at most two steps, the release state's and its settling, not
// one for each segment, so the path is the Builder's.
// Rules: F-199, F-211, F-019, F-021.
// Break it by: in Vault.buildFirst, mark the row of a batch's last segment
// merged without giving its records to the Builder.
func TestFirstSyncEqualsOneAtATime(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	for seed := uint64(1); seed <= 24; seed++ {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			y := newFSYear(t, seed, fsShape{records: 120 + int(seed%5)*40, chunks: 4, extras: true})
			v, f, o, calls := y.firstSync(t, "first sync", nil)
			if calls.finish != 1 || calls.merge > 2 {
				t.Errorf("the first sync's Open of %d segments finished %d Builders and made %d merges; want one Builder and at most 2 merges", y.segs, calls.finish, calls.merge)
			}
			ref, rf, ro := y.oneAtATime(t, "one at a time")
			got, want := fsDump(t, v.Snapshot().Snapshot, y.nodes), fsDump(t, ref.Snapshot().Snapshot, y.nodes)
			if got != want {
				t.Fatalf("the first sync's tree (fingerprint %s) is not the one-at-a-time tree (%s):\n%s\nwant:\n%s", fsPrint(got), fsPrint(want), got, want)
			}
			if st, rst := v.Status(), ref.Status(); st.Merged != rst.Merged || st.Waiting.ForKey.Count != rst.Waiting.ForKey.Count {
				t.Errorf("Status gives Merged %v, %d waiting for a key; the one-at-a-time session %v, %d", st.Merged, st.Waiting.ForKey.Count, rst.Merged, rst.Waiting.ForKey.Count)
			}
			for _, s := range []*Vault{v, ref} {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			// The cache each session wrote, which its next Open takes.
			for _, again := range []struct {
				name string
				f    *store.Folder
				o    Options
			}{{"the first sync's cache", f, o}, {"the one-at-a-time cache", rf, ro}} {
				if _, ok := cacheKeyOf(t, again.o.StateRoot, y.tv.ID); !ok {
					t.Fatalf("%s: no cache loads", again.name)
				}
				var c fsCalls
				restore := c.count()
				w, err := Open(t.Context(), again.f, y.u, again.o)
				restore()
				if err != nil {
					t.Fatalf("%s: Open: %v", again.name, err)
				}
				if c.finish != 0 {
					t.Errorf("%s: the Open rebuilt the tree rather than take the cache", again.name)
				}
				if d := fsDump(t, w.Snapshot().Snapshot, y.nodes); d != want {
					t.Errorf("%s gives the tree of fingerprint %s; want %s", again.name, fsPrint(d), fsPrint(want))
				}
				w.Close()
			}
		})
	}
}

// fsFailing returns a seam of the history file (Options.histFault) that
// fails each append when write is set, and each read otherwise, counting
// the calls it failed and the batches of the listing saved before the
// first, which batches counts (Options.countBatch).
type fsFailing struct {
	write, off     bool
	failed         int
	batches, first int
}

func (ff *fsFailing) edit(o *Options) {
	o.countBatch = func(batchCounts) { ff.batches++ }
	o.histFault = func(_ [16]byte, write bool) error {
		if ff.off || write != ff.write {
			return nil
		}
		if ff.failed == 0 {
			ff.first = ff.batches
		}
		ff.failed++
		return fmt.Errorf("%w: the history file cannot be used", errInjected)
	}
}

// TestFirstSyncHistoryFailure checks what a failure of the history file
// during a first sync's Builder leaves (the main Claude session's decision
// J80 of 2026-12-26, as decision G7 does at Open): an append of an Add,
// which flushes the Builder's buffer of 16 MiB in the middle of the
// listing, an append of Finish, and a read of Finish. Open opens; the
// failure is recorded (Status.LastStateWriteFailure); the view holds none
// of the year, the tree the listing started from; and Status.Merged is
// false, every row of the seen set unmerged. The session's first refresh
// then rebuilds the tree from the seen set, with no wait, and its view is
// a clean first sync's, Merged; and a session closed before its first
// refresh writes no cache, and the next Open shows the whole year.
// Rules: F-211.
// Break it by: in Vault.finishFirst, leave out unmergeFirst, so that
// Status.Merged says the tree holds the rows its Builder took; or record
// nothing (leave out v.noteFailure).
func TestFirstSyncHistoryFailure(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	// No file of the years waits, so Status.Merged says whether the tree
	// holds every seen row.
	small := newFSYear(t, 101, fsShape{records: 160, chunks: 4})
	// About 7,000 chunks a put of a file, 336 KiB by the count of the
	// Builder's buffer (48 bytes a chunk entry): about 50 of them pass the
	// 16 MiB it holds, well before the year's 120 records end.
	heavy := newFSYear(t, 102, fsShape{records: 120, chunks: 14000})
	cases := []struct {
		name  string
		y     *fsYear
		write bool
		// inAdd: the failure comes before the listing's last batch.
		inAdd bool
	}{
		{"an append of an Add", heavy, true, true},
		{"an append of Finish", small, true, false},
		{"a read of Finish", small, false, false},
	}
	for _, c := range cases {
		clean, _, _, _ := c.y.firstSync(t, "a clean first sync", nil)
		want := fsDump(t, clean.Snapshot().Snapshot, c.y.nodes)
		if !clean.Status().Merged {
			t.Fatalf("%s: a clean first sync's Status does not give Merged", c.name)
		}
		clean.Close()
		for _, then := range []string{"the first refresh", "Close, then Open"} {
			t.Run(c.name+", "+then, func(t *testing.T) {
				ff := &fsFailing{write: c.write}
				v, f, o, calls := c.y.firstSync(t, "a failing first sync", ff.edit)
				defer v.Close()
				switch {
				case ff.failed == 0:
					t.Fatal("the first sync met no failure of the history file")
				case c.inAdd && ff.first >= ff.batches:
					t.Fatalf("the failure came after the listing's %d batches; want it inside an Add, before the last", ff.batches)
				case !c.inAdd && ff.first != ff.batches:
					t.Fatalf("the failure came after %d of the listing's %d batches; want it in Finish, after the last", ff.first, ff.batches)
				case c.inAdd && calls.finish != 0:
					t.Errorf("after a failed Add, the Builder was finished all the same")
				}
				st := v.Status()
				if st.LastStateWriteFailure == nil {
					t.Error("Status gives no LastStateWriteFailure for the failure of the history file")
				}
				if st.Merged {
					t.Error("Status gives Merged, though the tree holds none of the seen set's rows")
				}
				for _, id := range c.y.nodes {
					if _, ok := v.Snapshot().Node(id); ok {
						t.Fatalf("the view after the failed build shows node %x; want the tree the listing started from, which holds no segment", id)
					}
				}
				ff.off = true
				o.histFault, o.countBatch = nil, nil
				switch then {
				case "the first refresh":
					if _, err := v.Refresh(t.Context()); err != nil {
						t.Fatalf("the first refresh: %v", err)
					}
					if got := fsDump(t, v.Snapshot().Snapshot, c.y.nodes); got != want {
						t.Errorf("after the first refresh the view is the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
					}
					if !v.Status().Merged {
						t.Error("after the first refresh's rebuild, Status does not give Merged")
					}
				default:
					if err := v.Close(); err != nil {
						t.Fatal(err)
					}
					if key, ok := cacheKeyOf(t, o.StateRoot, c.y.tv.ID); ok {
						t.Fatalf("Close after the failed build wrote a cache whose key lists %d segments", len(key.Segments))
					}
					w := mustOpen(t, f, c.y.u, o)
					defer w.Close()
					if got := fsDump(t, w.Snapshot().Snapshot, c.y.nodes); got != want {
						t.Errorf("the next Open gives the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
					}
				}
			})
		}
	}
}

// fsCut cuts a first sync short as the cuts of TestFirstSyncCutShort ask:
// once it has cut, which ends the Open's context, every later write to
// this device's state and every later append to the history file fails
// when crash is set, as a process that ended there would write nothing
// more; a cut by the end of the context alone, crash not set, fails
// nothing.
type fsCut struct {
	crash  bool
	cut    bool
	cancel context.CancelFunc
}

// now cuts the first sync here.
func (c *fsCut) now() {
	c.cut = true
	c.cancel()
}

// fails returns the failure of a write once the process has ended, nil
// before it, and for a cut that is no crash.
func (c *fsCut) fails() error {
	if c.crash && c.cut {
		return fmt.Errorf("%w: the process ended before this write", errInjected)
	}
	return nil
}

// edit makes o cut by c: the state folder through a faultDir that cuts at
// its state write atWrite, when not 0, as isWrite counts the writes, and fails every write after a
// crash; the history file's seam, which cuts at its first append when
// atAppend is set, and fails every append after a crash; and the listing's
// seam of batches, which cuts as batch atBatch is saved, when not 0.
func (c *fsCut) edit(o *Options, atWrite, atBatch int, atAppend bool) {
	writes, batches := 0, 0
	o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd := newFaultDir(d)
		fd.failCalls(func(call string) error {
			if !isWrite(call) {
				return nil
			}
			if writes++; writes == atWrite {
				c.now()
			}
			return c.fails()
		})
		return fd, nil
	}
	o.histFault = func(_ [16]byte, write bool) error {
		if !write {
			return nil
		}
		if atAppend && !c.cut {
			c.now()
		}
		return c.fails()
	}
	o.countBatch = func(batchCounts) {
		if batches++; batches == atBatch {
			c.now()
		}
	}
}

// TestFirstSyncCutShort checks that a first sync cut short saves nothing
// that says a row is merged while the tree does not hold it, and that the
// next Open completes it (the main Claude session's decision J80 of
// 2026-12-26): no cache loads after the cut, the cache being the one file
// that says which rows the tree holds (heldSegments), and a new Open, with
// no fault, gives a clean first sync's tree, its state consistent (the
// plan's 3.5; wantConsistent). The cuts: the end of the Open's context as each batch of
// the listing is saved, which fails the Open; and a crash, after which no
// write reaches this device's state or the history file, at each write to
// the state (faultDir) and as Finish first appends to the history file. A
// crashed Open that opens all the same, as when only its removal of the old
// generations of the history file met the crash, is closed, which then
// writes nothing either. A Close cannot come during a first sync, which runs
// inside Open before the session is given out; TestFirstSyncHistoryFailure
// closes one whose build failed, before its first refresh. The control,
// with no cut, checks that the year's first sync takes the Builder's path:
// one Builder finished, at most two merges.
// Rules: F-211.
// Break it by: in Vault.merge, drop the branch that gives a first sync's
// segments to buildFirst (the control then merges every segment, and
// Finish's append never comes); or, in Vault.abandon, write the cache when
// cacheDue says so (each cut by the end of the context then leaves one).
func TestFirstSyncCutShort(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	y := newFSYear(t, 201, fsShape{records: 60, chunks: 3, extras: true})
	clean, _, _, calls := y.firstSync(t, "a clean first sync", nil)
	if calls.finish != 1 || calls.merge > 2 {
		t.Errorf("the control: the first sync's Open of %d segments finished %d Builders and made %d merges; want one Builder and at most 2 merges", y.segs, calls.finish, calls.merge)
	}
	want := fsDump(t, clean.Snapshot().Snapshot, y.nodes)
	clean.Close()
	// The batches and the state writes of a clean first sync.
	co, _ := testOptions(t, "counting")
	batches, opened := 0, 0
	co.countBatch = func(batchCounts) { batches++ }
	co.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd := newFaultDir(d)
		fd.failCalls(func(call string) error {
			if isWrite(call) {
				opened++
			}
			return nil
		})
		return fd, nil
	}
	cv := mustOpen(t, y.folder(t, true), y.u, co)
	// The writes of the Open alone: Close writes the cache after them.
	writes := opened
	cv.Close()
	if batches < 4 || writes < 8 {
		t.Fatalf("a clean first sync saved %d batches in %d writes; the year is too small for the test", batches, writes)
	}
	type cut struct {
		name              string
		crash             bool
		atWrite, atBatch  int
		atAppend, mayOpen bool
	}
	var cuts []cut
	for k := 1; k <= batches; k++ {
		cuts = append(cuts, cut{name: fmt.Sprintf("the end of the context as batch %d of %d is saved", k, batches), atBatch: k})
	}
	for n := 1; n <= writes; n++ {
		cuts = append(cuts, cut{name: fmt.Sprintf("a crash at state write %d of %d", n, writes), crash: true, atWrite: n, mayOpen: true})
	}
	cuts = append(cuts, cut{name: "a crash as Finish first appends to the history file", crash: true, atAppend: true, mayOpen: true})
	for _, c := range cuts {
		t.Run(c.name, func(t *testing.T) {
			f := y.folder(t, true)
			o, _ := testOptions(t, "a first sync cut short")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fc := &fsCut{crash: c.crash, cancel: cancel}
			co := o
			fc.edit(&co, c.atWrite, c.atBatch, c.atAppend)
			v, err := Open(ctx, f, y.u, co)
			switch {
			case !fc.cut:
				t.Fatalf("the first sync was not cut (Open: %v)", err)
			case err == nil && !c.mayOpen:
				v.Close()
				t.Fatal("the Open cut by the end of its context opened")
			case err == nil:
				v.Close()
			case !errors.Is(err, context.Canceled) && !errors.Is(err, errInjected):
				t.Fatalf("the cut Open: %v; want the end of the context or the crash", err)
			}
			if key, ok := cacheKeyOf(t, o.StateRoot, y.tv.ID); ok {
				t.Fatalf("the cut first sync left a cache whose key lists %d segments", len(key.Segments))
			}
			w := mustOpen(t, f, y.u, o)
			got := fsDump(t, w.Snapshot().Snapshot, y.nodes)
			w.Close()
			if got != want {
				t.Errorf("the next Open gives the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
			}
			wantConsistent(t, "after the next Open", readState(t, o.StateRoot, y.tv.ID), [][]byte{y.kf}, nil)
		})
	}
}
