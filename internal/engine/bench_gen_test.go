// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The workload of BenchmarkMemoryAt200k (the slice 4 plan's 6.11; layout
// condition LR-24): a year of one vault's records, written as vault files,
// segments sealed under the vault's key in log/ and packs in packs/,
// through a test-only writer that skips flushes, since the benchmark only
// reads them (M2 design 9.2). Its figures are those of internal/tree's
// BenchmarkTreeMemoryAt200k, stated in one table and derived from it, so
// that they agree with each other:
//
//   - The vault holds 20,000 folders and 200,000 files that stay live, put
//     by imports of 250 records per segment, so the inline chunks of one
//     segment stay under 1 MiB (F-110).
//   - Files put during the year and deleted later (D) are put and deleted
//     in segments of 50 records.
//   - One file is autosaved every minute (A versions); each version names
//     the one before, which its writer must already hold (design 4.2), so
//     no two of them share a segment.
//   - Office edits (E) and renames (M) fill the other segments. 80% of the
//     edits go to 2,000 files that are worked on, the others to any file;
//     one edit in 100 has a concurrent twin, a version with the same bases
//     in a later segment, so the file has a conflict head until its next
//     edit names both, and one such conflict in 4 also gets a discard of
//     the twin; half the renames move the file to another folder. A rename
//     names one base, the file's last version (F-172's table).
//   - The year runs at the design's segment rate, which M3's window keeps
//     by coalescing the saves of a few minutes into one segment (design
//     6.4, 9.3): the segments left after the imports and the temporary
//     files are segments of edits; the autosaves ride in them, one to a
//     segment, written on the device that runs the autosaving application;
//     and the edits and renames are shared evenly among them. After the
//     year, segments go on at the year's own rates.
//   - Contents: 60% of files hold one inline chunk of 200 to 3,999 bytes,
//     30% one chunk in a pack, 10% two to four; the packs are 20,000 real
//     packs of 4 small chunks each, so that every pack a kept head names is
//     present at its name and size (design 5.7) [judgement: the chunks'
//     plain lengths, 512 to 1,535 bytes, which the tree holds as numbers
//     only].
//   - Three devices, each with its own chain of sequence numbers and
//     previous-segment hashes (F-103, F-104); segment times spread over 365
//     days.
//
// Every share and size in this table is [judgement], chosen from design
// 9.3's mix and layout 2.3's counts, as internal/tree's table is.

// benchYear states one year of the workload.
type benchYear struct {
	name      string
	folders   int
	files     int
	deleted   int // D
	autosaves int // A
	edits     int // E
	renames   int // M
	// segments is the year's segment count at the design's rate, with M3's
	// window.
	segments int
	// packs is how many packs the year's pack chunks name.
	packs int
	// catchUp, session and history are what a case adds past the year:
	// the records of every case's catch-up at Open, those of the year
	// case's session, and the versions of decision J51's long history;
	// smallHistory the versions of each of the history case's 64 small
	// files, and chunky those of its file of large chunk lists (decision
	// J64).
	catchUp, session, history int
	smallHistory, chunky      int
	// checked: every case of the year fails when M2's memory passes the
	// limit; a year that is not checked is a point of LR-14's curve,
	// reported only (the slice 4 plan's 6.11).
	checked bool
	// scaled, set for the small years alone, lowers the engine's limits
	// that the cases are named for (benchScaled).
	scaled *benchScaled
}

// benchScaled is what a small year lowers of the engine's limits, so that
// each case reaches the path it is named for, which a year of 1,200
// segments would not reach at the defaults, and runs it at small scale
// before the main Claude session's full run does (finding
// small-run-misses-case-paths of the review of parts 12.4 and 12.5; the
// main Claude session's decision J67 of 2026-12-19) [judgement: the
// figures, the review's probe's]: orphanRoots, S4-10's share of orphan
// roots, 4,096 by default, so the orphans case's spell runs past it;
// logBytes, S4-11's budget of log/'s rows of files that cannot merge
// (tableCaps.segBytes), 2 MiB by default, so the copies flood passes it,
// the next full listing reads copies again, and the new segment waits;
// accept, the accepted list's budget, 32,768 versions and 8,192 segments
// by default, so the accept flood's list is incomplete; and cacheAfter,
// the segments merged after which a refresh writes the cache, 2,000 by
// default, so the refresh beside the history case's eight Histories
// writes it. A year of the design's scale lowers nothing.
type benchScaled struct {
	orphanRoots, logBytes int
	accept                acceptedBudget
	cacheAfter            int
}

// agrees returns why the year's figures disagree with each other, or nil
// (condition LR-24): the imports and the temporary files must leave a
// segment of edits for each autosave, and a record of edits or renames for
// each segment of edits that holds no autosave.
func (y benchYear) agrees() error {
	p := y.plan()
	if p.ordinarySegs < y.autosaves {
		return fmt.Errorf("its %d autosaves need a segment each, and its %d segments leave %d besides %d of imports and %d of temporary files",
			y.autosaves, y.segments, p.ordinarySegs, p.importSegs, p.tempSegs)
	}
	if bare := p.ordinarySegs - y.autosaves; p.ordinaryRecords < bare {
		return fmt.Errorf("%d segments of edits hold no autosave, and only %d records of edits and renames are left for them", bare, p.ordinaryRecords)
	}
	return nil
}

// The table's rates [judgement], internal/tree's.
const (
	benchImportPerSeg  = 250
	benchTempPerSeg    = 50
	benchHotFiles      = 2000
	benchHotPercent    = 80
	benchTwinEvery     = 100 // one edit in this many has a concurrent twin
	benchDiscardEvery  = 4   // one twin in this many is discarded
	benchDevices       = 3
	benchPackChunks    = 4
	benchYearSeconds   = 365 * 86400
	benchStartUnixNano = int64(1_767_225_600) * 1e9 // 2026-01-01
)

// benchYears are the benchmark's years, internal/tree's: a year of 100,000
// segments at about 0.5 and 1.2 million versions, whose cases fail above
// the limit, and the 1.2 million year's records over 120,000, 200,000 and
// 360,000 segments, LR-14's curve, reported only. Each takes 90,000
// autosaves, as many as a year of 100,000 segments leaves room for
// (LR-24).
var benchYears = []benchYear{
	{name: "versions=0.5M", folders: 20000, files: 200000, deleted: 50000, autosaves: 90000, edits: 85000, renames: 4000, segments: 100000, packs: 20000, catchUp: benchCatchUp, session: benchSession, history: benchHistory, smallHistory: benchSmallHistory, chunky: benchChunky, checked: true},
	{name: "versions=1.2M", folders: 20000, files: 200000, deleted: 120000, autosaves: 90000, edits: 628000, renames: 15000, segments: 100000, packs: 20000, catchUp: benchCatchUp, session: benchSession, history: benchHistory, smallHistory: benchSmallHistory, chunky: benchChunky, checked: true},
	{name: "segments=120k", folders: 20000, files: 200000, deleted: 120000, autosaves: 90000, edits: 628000, renames: 15000, segments: 120000, packs: 20000, catchUp: benchCatchUp, session: benchSession, history: benchHistory, smallHistory: benchSmallHistory, chunky: benchChunky},
	{name: "segments=200k", folders: 20000, files: 200000, deleted: 120000, autosaves: 90000, edits: 628000, renames: 15000, segments: 200000, packs: 20000, catchUp: benchCatchUp, session: benchSession, history: benchHistory, smallHistory: benchSmallHistory, chunky: benchChunky},
	{name: "segments=360k", folders: 20000, files: 200000, deleted: 120000, autosaves: 90000, edits: 628000, renames: 15000, segments: 360000, packs: 20000, catchUp: benchCatchUp, session: benchSession, history: benchHistory, smallHistory: benchSmallHistory, chunky: benchChunky},
}

// smallYears are the years a run with -short takes, to check that every
// case runs: internal/tree's small year, whose figures agree too, checked
// like the design's, and one point of the curve, with less added past the
// year [judgement: the sizes]. Each has 600 folders, internal/tree's 100
// raised so that the folders fill three import segments, and the orphans
// case's Open past a spell brings some home, as the design's year does,
// and lowers the engine's limits that the cases are named for
// (smallScaled; decision J67 of 2026-12-19).
var smallYears = []benchYear{
	{name: "small", folders: 600, files: 4000, deleted: 1000, autosaves: 900, edits: 2000, renames: 100, segments: 1200, packs: 200, catchUp: 500, session: 1500, history: 5000, smallHistory: 100, chunky: 100, checked: true, scaled: &smallScaled},
	{name: "small-curve", folders: 600, files: 4000, deleted: 1000, autosaves: 900, edits: 2000, renames: 100, segments: 1500, packs: 200, catchUp: 500, session: 1500, history: 5000, smallHistory: 100, chunky: 100, scaled: &smallScaled},
}

// smallScaled is what the small years lower (benchScaled).
var smallScaled = benchScaled{orphanRoots: 512, logBytes: 16 << 10, accept: acceptedBudget{versions: 1024, unknown: 64}, cacheAfter: 500}

// benchPlan is the year's arithmetic.
type benchPlan struct {
	importSegs, tempSegs int
	ordinarySegs         int // segments of edits, in which autosaves ride
	segments             int
	ordinaryRecords      int // edits, renames, twins and discards
	versions             int // puts, moves and deletes
}

// plan derives the year's segment and version counts from its table.
func (y benchYear) plan() benchPlan {
	var p benchPlan
	initial := y.folders + y.files
	p.importSegs = (initial + benchImportPerSeg - 1) / benchImportPerSeg
	p.tempSegs = 2 * ((y.deleted + benchTempPerSeg - 1) / benchTempPerSeg)
	twins := y.edits / benchTwinEvery
	discards := twins / benchDiscardEvery
	p.ordinaryRecords = y.edits + twins + discards + y.renames
	p.ordinarySegs = y.segments - p.importSegs - p.tempSegs
	p.segments = p.importSegs + p.tempSegs + p.ordinarySegs
	p.versions = initial + 2*y.deleted + y.autosaves + y.edits + twins + y.renames
	return p
}

// benchMix scrambles x, so the workload's choices are fixed functions of a
// node, a version count or a pack number.
func benchMix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

// benchNodeID returns the node id of the workload's node i: the folders
// first, then the files (the first is the autosaved one), then the files
// that are put and deleted, and past them the nodes a case adds.
func benchNodeID(i int) (n format.NodeID) {
	binary.BigEndian.PutUint64(n[0:], benchMix(uint64(i)^0x6e6f6465))
	binary.BigEndian.PutUint64(n[8:], benchMix(uint64(i)^0x4e4f4445))
	return n
}

// benchTwin marks the version count of a concurrent twin.
const benchTwin = 1 << 31

// benchPack is one pack the year wrote: its object id and its entries.
type benchPack struct {
	id      wire.ObjectID
	entries []format.PackEntry
}

// benchChain is one device's chain of segments (F-103, F-104).
type benchChain struct {
	tag  [16]byte
	seq  uint64
	prev [32]byte
}

// benchQueued is a twin or a discard waiting for a later segment, with the
// inline chunk a twin's content needs.
type benchQueued struct {
	node   int
	rec    format.Record
	inline []format.InlineChunk
	after  int // segments of edits to wait first
}

// yearGen writes a year's vault files: its packs, then its segments, each
// sealed under the vault's key as the writing device would seal it. It
// keeps, per node, the version count, the last version's id and the renames
// (about 40 bytes a node); the benchmark's measures start after it is
// gone.
type yearGen struct {
	tb   testing.TB
	y    benchYear
	plan benchPlan
	r    *rand.Rand
	tv   *testVault
	k    testKey
	idk  seal.Key
	root string // the vault folder

	packs   []benchPack
	count   []uint32
	last    []format.VersionID
	renamed []uint16
	twinOf  map[uint32]format.VersionID
	chains  []benchChain
	// tagged maps the last byte of the tag of each device chainFile writes
	// as to its chain in chains, which goes on across calls.
	tagged map[byte]int

	seg, imported, tempPut, tempDel, autosaved, ordinary int
	queued                                               []benchQueued
	afterYear                                            bool

	// What the writer wrote, for the report, and the import segments'
	// names, relative to the vault folder, the folders' first.
	segFiles, segBytes, inlineBytes int64
	largest                         int
	imports                         []string
}

// newYearGen returns the writer of y's vault into the vault folder root,
// under k, a key of tv.
func newYearGen(tb testing.TB, y benchYear, tv *testVault, k testKey, root string, seed uint64) *yearGen {
	tb.Helper()
	idk, err := seal.ChunkIDKey(&k.Key)
	if err != nil {
		tb.Fatal(err)
	}
	g := &yearGen{tb: tb, y: y, plan: y.plan(), r: rand.New(rand.NewPCG(seed, 0x5eed)), tv: tv, k: k, idk: idk, root: root}
	nodes := y.folders + y.files + y.deleted
	g.count = make([]uint32, nodes)
	g.last = make([]format.VersionID, nodes)
	g.renamed = make([]uint16, y.folders+y.files)
	g.twinOf = make(map[uint32]format.VersionID, 4096)
	g.tagged = map[byte]int{}
	for d := range benchDevices {
		g.chains = append(g.chains, benchChain{tag: [16]byte{0x54, byte(d + 1)}})
	}
	for _, kind := range []string{"log", "packs"} {
		for b := range 256 {
			if err := os.MkdirAll(filepath.Join(root, kind, fmt.Sprintf("%02x", b)), 0o755); err != nil {
				tb.Fatal(err)
			}
		}
	}
	return g
}

// writeFile writes b at rel under root with no flush: the benchmark only
// reads the vault folder, and a crash of the writer leaves nothing a run
// uses (M2 design 9.2's test-only writer).
func writeFile(tb testing.TB, root, rel string, b []byte) {
	tb.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.WriteFile(p, b, 0o644); err != nil {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			tb.Fatal(err)
		}
	}
}

// writePacks writes the year's packs: y.packs packs of benchPackChunks
// chunks each.
func (g *yearGen) writePacks() {
	g.tb.Helper()
	g.packs = make([]benchPack, g.y.packs)
	for p := range g.packs {
		pb, err := format.NewPackBuilder(g.tv.src, &g.k.Key, g.k.ID)
		if err != nil {
			g.tb.Fatal(err)
		}
		for c := range benchPackChunks {
			n := 512 + int(benchMix(uint64(p)<<8|uint64(c))%1024)
			e, err := pb.Add(benchBytes(uint64(p)<<8|uint64(c)|1<<62, n))
			if err != nil {
				g.tb.Fatal(err)
			}
			g.packs[p].entries = append(g.packs[p].entries, e)
		}
		b, err := pb.Finish()
		if err != nil {
			g.tb.Fatal(err)
		}
		g.packs[p].id = wire.ObjectIDOf(b)
		writeFile(g.tb, g.root, format.PackPath(g.packs[p].id), b)
	}
}

// benchBytes returns n bytes that are a fixed function of seed.
func benchBytes(seed uint64, n int) []byte {
	var s [32]byte
	binary.BigEndian.PutUint64(s[:], seed)
	binary.BigEndian.PutUint64(s[8:], benchMix(seed))
	b := make([]byte, n)
	r := rand.NewChaCha8(s)
	_, _ = r.Read(b)
	return b
}

// placement returns where node is: the parent id and the stored name, after
// its renames.
func (g *yearGen) placement(node int) (format.NodeID, string) {
	y := g.y
	switch {
	case node < y.folders:
		if node < 200 {
			return format.NodeID{}, fmt.Sprintf("Folder %05d", node)
		}
		return benchNodeID(node % 200), fmt.Sprintf("Folder %05d", node)
	case node < y.folders+y.files:
		f := node - y.folders
		r := int(g.renamed[f])
		folder := f % y.folders
		if r > 0 && benchMix(uint64(node)<<16|uint64(r))%2 == 0 {
			folder = int(benchMix(uint64(node)<<16|uint64(r)) % uint64(y.folders))
		}
		if r == 0 {
			return benchNodeID(folder), fmt.Sprintf("Document %06d.txt", f)
		}
		return benchNodeID(folder), fmt.Sprintf("Document %06d (%d).txt", f, r)
	}
	t := node - y.folders - y.files
	return benchNodeID(t % y.folders), fmt.Sprintf("Temp %06d.tmp", t)
}

// content returns the size and chunk list of version k of file node, with
// the inline chunk it adds to its segment's table, if any.
func (g *yearGen) content(node int, k uint32) (uint64, []format.ChunkRef, []format.InlineChunk) {
	switch c := benchMix(uint64(node)) % 10; {
	case c < 6:
		n := 200 + int(benchMix(uint64(node)<<32|uint64(k))%3800)
		data := benchBytes(uint64(node)<<32|uint64(k), n)
		raw, err := seal.ChunkID(&g.idk, data)
		if err != nil {
			g.tb.Fatal(err)
		}
		id := format.ChunkID(raw)
		return uint64(n), []format.ChunkRef{{Location: format.InlineHere, ChunkID: id, PlainLen: uint32(n)}}, []format.InlineChunk{{ID: id, Data: data}}
	default:
		parts := 1
		if c == 9 {
			parts = 2 + int(benchMix(uint64(node))>>8%3)
		}
		refs := make([]format.ChunkRef, parts)
		var size uint64
		for i := range refs {
			x := benchMix(uint64(node)<<20 ^ uint64(k)<<4 ^ uint64(i))
			p := g.packs[int(x%uint64(len(g.packs)))]
			e := p.entries[int(x>>32)%len(p.entries)]
			refs[i] = format.ChunkRef{Location: format.InPack, ChunkID: e.ChunkID, Object: p.id, Offset: e.Offset, SealedLen: e.SealedLen, PlainLen: e.PlainLen}
			size += uint64(e.PlainLen)
		}
		return size, refs, nil
	}
}

// timeOf returns segment n's written time: the year's segments spread over
// 365 days, and the segments after it one second apart.
func (g *yearGen) timeOf(n int) int64 {
	if n < g.plan.segments {
		return benchStartUnixNano + int64(float64(n)/float64(g.plan.segments)*benchYearSeconds*1e9)
	}
	return benchStartUnixNano + benchYearSeconds*1e9 + int64(n-g.plan.segments)*1e9
}

// versionOf returns the version id of rec (F-129).
func (g *yearGen) versionOf(rec *format.Record) format.VersionID {
	raw, err := format.EncodeRecord(rec)
	if err != nil {
		g.tb.Fatalf("EncodeRecord: %v", err)
	}
	return format.VersionID(sha256.Sum256(raw))
}

// heads returns node's current heads, which a new version names, in
// ascending order as a base list holds them (F-172), and ends its
// conflict.
func (g *yearGen) heads(node int) []format.VersionID {
	if g.count[node] == 0 {
		return nil
	}
	bases := []format.VersionID{g.last[node]}
	if t, ok := g.twinOf[uint32(node)]; ok {
		bases = append(bases, t)
		delete(g.twinOf, uint32(node))
		slices.SortFunc(bases, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
	}
	return bases
}

// put returns the next version of node, a put naming its heads, with the
// inline chunk its content adds, and counts it.
func (g *yearGen) put(node int, w int64) (format.Record, []format.InlineChunk) {
	k := g.count[node]
	parent, name := g.placement(node)
	rec := format.Record{Kind: format.KindPut, NodeID: benchNodeID(node), ParentID: parent, Name: name, Modified: w, Written: w}
	var inline []format.InlineChunk
	if node < g.y.folders {
		rec.NodeKind = format.NodeFolder
	} else {
		rec.NodeKind = format.NodeFile
		rec.Size, rec.Chunks, inline = g.content(node, k)
	}
	rec.Base = g.heads(node)
	g.last[node] = g.versionOf(&rec)
	g.count[node] = k + 1
	return rec, inline
}

// next returns the records and the inline table of the next segment, with
// the device that writes it and its number, and false once the year is
// done; once afterYear is set it goes on with segments of edits, renames
// and autosaves at the year's rates.
func (g *yearGen) next() (recs []format.Record, inline []format.InlineChunk, device, n int, ok bool) {
	y, p := g.y, g.plan
	n = g.seg
	if !g.afterYear && n >= p.segments {
		return nil, nil, 0, n, false
	}
	g.seg++
	w := g.timeOf(n)
	if g.imported < y.folders+y.files {
		for i := 0; i < benchImportPerSeg && g.imported < y.folders+y.files; i++ {
			rec, in := g.put(g.imported, w)
			recs, inline = append(recs, rec), append(inline, in...)
			g.imported++
		}
		return recs, inline, 0, n, true
	}
	// The year's other segments in a random order, weighted by what is
	// left of each kind; after the year, edits, renames and autosaves.
	per := benchTempPerSeg
	tempLeft := (y.deleted-g.tempPut+per-1)/per + (y.deleted-g.tempDel+per-1)/per
	ordLeft := p.ordinarySegs - g.ordinary
	if g.afterYear {
		tempLeft, ordLeft = 0, p.ordinarySegs
	}
	if k := g.r.IntN(max(1, tempLeft+ordLeft)); k < tempLeft {
		recs, inline = g.tempSegment(w)
		return recs, inline, 1, n, true
	}
	recs, inline, device = g.ordinarySegment(w)
	return recs, inline, device, n, true
}

// tempSegment returns puts of up to 50 new temporary files, or deletes of
// up to 50 of the oldest ones still there.
func (g *yearGen) tempSegment(w int64) (recs []format.Record, inline []format.InlineChunk) {
	y := g.y
	if g.tempDel < g.tempPut && (g.tempPut == y.deleted || g.r.IntN(2) == 0) {
		for i := 0; i < benchTempPerSeg && g.tempDel < g.tempPut; i++ {
			node := y.folders + y.files + g.tempDel
			rec := format.Record{Kind: format.KindDelete, NodeID: benchNodeID(node), Written: w, Base: g.heads(node)}
			g.last[node] = g.versionOf(&rec)
			g.count[node] = 2
			recs = append(recs, rec)
			g.tempDel++
		}
		return recs, nil
	}
	for i := 0; i < benchTempPerSeg && g.tempPut < y.deleted; i++ {
		rec, in := g.put(y.folders+y.files+g.tempPut, w)
		recs, inline = append(recs, rec), append(inline, in...)
		g.tempPut++
	}
	return recs, inline
}

// ordinarySegment returns a segment of edits and renames, led by the twins
// and discards that wait for it, which may also carry an autosave, with
// the device that writes it.
func (g *yearGen) ordinarySegment(w int64) (recs []format.Record, inline []format.InlineChunk, device int) {
	y, p := g.y, g.plan
	g.ordinary++
	device = g.r.IntN(benchDevices)
	// At the design's rate: the autosaves one to a segment, spread evenly;
	// an even share of the edits and renames, with one more in each segment
	// that carries no autosave; after the year, the same rates go on.
	k, o, a := g.ordinary, p.ordinarySegs, y.autosaves
	ride := a*k/o > a*(k-1)/o
	r := p.ordinaryRecords - (o - a)
	want := r*k/o - r*(k-1)/o
	if !ride {
		want++
	}
	used := make(map[int]bool)
	waiting := g.queued[:0:0]
	for _, q := range g.queued {
		if q.after > 0 || used[q.node] {
			q.after--
			waiting = append(waiting, q)
			continue
		}
		used[q.node] = true
		recs, inline = append(recs, q.rec), append(inline, q.inline...)
	}
	g.queued = waiting
	renames := y.renames * 1000 / max(1, y.edits+y.renames) // per mille
	hot := min(benchHotFiles, (y.files-1)/2)
	for len(recs) < want {
		rename := g.r.IntN(1000) < renames
		node := y.folders + 1 + hot + g.r.IntN(y.files-1-hot)
		if !rename && g.r.IntN(100) < benchHotPercent {
			node = y.folders + 1 + g.r.IntN(hot)
		}
		if used[node] {
			continue
		}
		used[node] = true
		if rename {
			// A move names one base (F-172's table): the file's last
			// version. A twin it leaves stays a head until the next edit
			// names both.
			g.renamed[node-y.folders]++
			parent, name := g.placement(node)
			rec := format.Record{Kind: format.KindMove, NodeID: benchNodeID(node), ParentID: parent, Name: name, Base: []format.VersionID{g.last[node]}, Written: w}
			g.last[node] = g.versionOf(&rec)
			g.count[node]++
			recs = append(recs, rec)
			continue
		}
		rec, in := g.put(node, w)
		recs, inline = append(recs, rec), append(inline, in...)
		if g.r.IntN(benchTwinEvery) != 0 {
			continue
		}
		// The twin: a concurrent edit of the same heads, in a later
		// segment, and for some a discard of it after that.
		kk := g.count[node] - 1
		twin := rec
		twin.Written = w + 1e9
		var tin []format.InlineChunk
		twin.Size, twin.Chunks, tin = g.content(node, kk|benchTwin)
		twinID := g.versionOf(&twin)
		g.twinOf[uint32(node)] = twinID
		g.queued = append(g.queued, benchQueued{node: node, rec: twin, inline: tin})
		if g.r.IntN(benchDiscardEvery) == 0 {
			d := format.Record{Kind: format.KindDiscard, NodeID: benchNodeID(node), Target: twinID, Written: w + 2e9}
			g.queued = append(g.queued, benchQueued{node: node, rec: d, after: 1})
		}
	}
	if ride {
		device = 0 // the device that runs the autosaving application
		rec, in := g.put(y.folders, w)
		recs, inline = append(recs, rec), append(inline, in...)
	}
	return recs, inline, device
}

// seal returns the segment of recs and inline written by device at time t,
// the next of its chain.
func (g *yearGen) seal(device int, t int64, recs []format.Record, inline []format.InlineChunk) []byte {
	g.tb.Helper()
	c := &g.chains[device]
	c.seq++
	s := &format.Segment{DeviceTag: c.tag, Seq: c.seq, Prev: c.prev, Time: t, Label: fmt.Sprintf("device %d", device+1), Inline: inline}
	b, err := format.EncodeSegment(g.tv.src, &g.k.Key, g.k.ID, s, recs)
	if err != nil {
		g.tb.Fatalf("EncodeSegment of device %d's segment %d: %v", device+1, c.seq, err)
	}
	c.prev = sha256.Sum256(b)
	g.segFiles++
	g.segBytes += int64(len(b))
	for _, ic := range inline {
		g.inlineBytes += int64(len(ic.Data))
	}
	g.largest = max(g.largest, len(b))
	return b
}

// writeYear writes the year's packs and segments into log/ and packs/.
func (g *yearGen) writeYear() {
	g.writePacks()
	for {
		recs, inline, device, n, ok := g.next()
		if !ok {
			return
		}
		b := g.seal(device, g.timeOf(n), recs, inline)
		rel := format.SegmentPath(wire.ObjectIDOf(b))
		if n < g.plan.importSegs {
			g.imports = append(g.imports, rel)
		}
		writeFile(g.tb, g.root, rel, b)
	}
}

// writeAfter writes, past the year, segments holding at least records
// records, into the folder dir as "<n>-<name>", n counting from from in
// the order they are to arrive, and returns how many it wrote.
func (g *yearGen) writeAfter(dir string, from, records int) int {
	g.tb.Helper()
	g.afterYear = true
	files := 0
	for got := 0; got < records; files++ {
		recs, inline, device, n, _ := g.next()
		b := g.seal(device, g.timeOf(n), recs, inline)
		writeSide(g.tb, dir, from+files, b)
		got += len(recs)
	}
	return files
}

// writeSide writes the segment b into the side folder dir as
// "<n>-<name>", where name is its correct name's base, so a case links
// the side's segments into log/ in order (sideSegments, sideOrder).
func writeSide(tb testing.TB, dir string, n int, b []byte) {
	tb.Helper()
	writeFile(tb, dir, sideName(n, wire.ObjectIDOf(b)), b)
}

// sideName returns the name writeSide gives, in a side folder, the segment
// of object id id that arrives n-th.
func sideName(n int, id wire.ObjectID) string {
	rel := format.SegmentPath(id)
	return fmt.Sprintf("%07d-%s", n, rel[strings.LastIndexByte(rel, '/')+1:])
}

// chainFile writes, past the year, segments holding versions versions of
// one new file, the workload's node nodeIndex, named name in the first
// folder, each naming the one before (F-172), by a device of its own whose
// tag ends in the byte tag and whose chain goes on across calls (F-103,
// F-104), at most per versions and about 15.5 MiB of records in a segment,
// each version naming chunks chunks of the year's packs; into the side
// folder dir as writeSide does, numbered on from from. It returns how many
// segments it wrote and the id of the file's first version, which a case
// asks for without deriving the chain to find it [judgement: chained
// versions share a segment, as F-172 lets a record name one written before
// it in the same segment]. Decision J51's history of 125,000 versions, the
// history case's 64 small files and its file of large chunk lists are
// written so.
func (g *yearGen) chainFile(dir string, from int, tag byte, nodeIndex int, name string, versions, per, chunks int) (files int, first format.VersionID) {
	g.tb.Helper()
	device, ok := g.tagged[tag]
	if !ok {
		g.chains = append(g.chains, benchChain{tag: [16]byte{0x54, tag}})
		device = len(g.chains) - 1
		g.tagged[tag] = device
	}
	// [judgement: 15.5 MiB of records, under F-117's 16 MiB, as
	// largestSegment.]
	const target = 31 << 19
	node := benchNodeID(nodeIndex)
	var base format.VersionID
	for v := 0; v < versions; files++ {
		w := g.timeOf(g.plan.segments) + int64(v)*1e9
		var recs []format.Record
		total := 0
		for len(recs) < per && v < versions {
			refs := make([]format.ChunkRef, chunks)
			var size uint64
			for i := range refs {
				x := benchMix(uint64(nodeIndex)<<32 | uint64(v)<<10 | uint64(i))
				p := g.packs[int(x%uint64(len(g.packs)))]
				e := p.entries[int(x>>32)%len(p.entries)]
				refs[i] = format.ChunkRef{Location: format.InPack, ChunkID: e.ChunkID, Object: p.id, Offset: e.Offset, SealedLen: e.SealedLen, PlainLen: e.PlainLen}
				size += uint64(e.PlainLen)
			}
			rec := format.Record{
				Kind: format.KindPut, NodeID: node, ParentID: benchNodeID(0), Name: name, NodeKind: format.NodeFile,
				Size: size, Modified: w + int64(len(recs)), Written: w + int64(len(recs)), Chunks: refs,
			}
			if v > 0 {
				rec.Base = []format.VersionID{base}
			}
			raw, err := format.EncodeRecord(&rec)
			if err != nil {
				g.tb.Fatalf("EncodeRecord: %v", err)
			}
			if len(recs) > 0 && total+len(raw) > target {
				break
			}
			total += len(raw)
			base = format.VersionID(sha256.Sum256(raw))
			if v == 0 {
				first = base
			}
			recs = append(recs, rec)
			v++
		}
		writeSide(g.tb, dir, from+files, g.seal(device, w, recs, nil))
	}
	return files, first
}

// largestSegment returns a segment, past the year, as large as F-117 lets
// one be, about 16 MiB: inline chunks of 4 KiB filling F-110's 1 MiB, each
// the content of a new file under the root, and files whose chunk lists of
// pack chunks fill the rest, written by the first device; and one of the
// new files whose content is inline (layout section 5: one largest segment
// read, up to 32 MiB of buffers) [judgement: the shape].
func (g *yearGen) largestSegment(firstNode int) ([]byte, format.NodeID) {
	g.tb.Helper()
	g.afterYear = true
	w := g.timeOf(g.plan.segments) + 1e9
	var recs []format.Record
	var inline []format.InlineChunk
	node := firstNode
	for i := range 255 {
		data := benchBytes(uint64(node)<<32|7, 4096)
		raw, err := seal.ChunkID(&g.idk, data)
		if err != nil {
			g.tb.Fatal(err)
		}
		id := format.ChunkID(raw)
		inline = append(inline, format.InlineChunk{ID: id, Data: data})
		recs = append(recs, format.Record{
			Kind: format.KindPut, NodeID: benchNodeID(node), ParentID: format.NodeID{}, Name: fmt.Sprintf("Large %03d.bin", i), NodeKind: format.NodeFile,
			Size: 4096, Modified: w, Written: w, Chunks: []format.ChunkRef{{Location: format.InlineHere, ChunkID: id, PlainLen: 4096}},
		})
		node++
	}
	read := benchNodeID(firstNode)
	// Records of under 1 MiB each (F-117's MaxRecordSize), each a file whose
	// chunk list names pack chunks, until the segment's body comes near
	// F-117's 16 MiB [judgement: 15.5 MiB of records and inline data].
	const perRecord, target = 13000, 31 << 19
	total := 0
	for _, ic := range inline {
		total += len(ic.Data) + 40
	}
	for _, rec := range recs {
		raw, err := format.EncodeRecord(&rec)
		if err != nil {
			g.tb.Fatal(err)
		}
		total += len(raw)
	}
	for {
		chunks := make([]format.ChunkRef, perRecord)
		var size uint64
		for i := range chunks {
			x := benchMix(uint64(node)<<24 | uint64(i))
			p := g.packs[int(x%uint64(len(g.packs)))]
			e := p.entries[int(x>>32)%len(p.entries)]
			chunks[i] = format.ChunkRef{Location: format.InPack, ChunkID: e.ChunkID, Object: p.id, Offset: e.Offset, SealedLen: e.SealedLen, PlainLen: e.PlainLen}
			size += uint64(e.PlainLen)
		}
		rec := format.Record{
			Kind: format.KindPut, NodeID: benchNodeID(node), ParentID: format.NodeID{}, Name: fmt.Sprintf("Large %03d.bin", node-firstNode), NodeKind: format.NodeFile,
			Size: size, Modified: w, Written: w, Chunks: chunks,
		}
		raw, err := format.EncodeRecord(&rec)
		if err != nil {
			g.tb.Fatal(err)
		}
		if total+len(raw) > target {
			break
		}
		total += len(raw)
		recs = append(recs, rec)
		node++
	}
	return g.seal(0, w, recs, inline), read
}

// sideSegments returns the files of the side folder dir in the order they
// are to arrive, each with the name it takes in log/.
func sideSegments(tb testing.TB, dir string) (files, names []string) {
	tb.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatal(err)
	}
	for _, e := range ents {
		n := e.Name()
		i := strings.IndexByte(n, '-')
		if i < 0 {
			continue
		}
		files = append(files, filepath.Join(dir, n))
		names = append(names, "log/"+n[i+1:i+3]+"/"+n[i+1:])
	}
	return files, names
}

// sideOrder is the order of a side folder's segments, as writeSide numbers
// them: their object ids, kept in a file of the case's own folder, which
// link reads a batch at a time, so that a case holds the paths and names
// of the batch it links and not those of the whole folder, which the
// benchmark would count as the engine's (cause C7 of the memory profile of
// 2026-12-19, which measured about 4 MiB at the session's peak for the
// 16,163 paths of the session of the year of 0.5 million versions; the
// main Claude session's decision J74).
type sideOrder struct {
	dir string   // the side folder
	ids *os.File // the object ids, wire.ObjectIDSize bytes each, in order
	n   int      // how many segments
}

// newSideOrder lists the side folder dir and writes the order of its
// segments into a new file in tmp. A case calls it before the phase that
// links them, so that the listing, which holds every name for a moment,
// is not sampled. The n-th file of dir, from 0, must be named as
// writeSide names the n-th.
func newSideOrder(tb testing.TB, dir, tmp string) *sideOrder {
	tb.Helper()
	files, names := sideSegments(tb, dir)
	f, err := os.CreateTemp(tmp, "side-order-")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { f.Close() })
	w := bufio.NewWriter(f)
	for i, name := range names {
		id, ok := wire.ParseHash32(strings.TrimSuffix(name[strings.LastIndexByte(name, '/')+1:], ".ccj"))
		if !ok || format.SegmentPath(id) != name || files[i] != filepath.Join(dir, sideName(i, id)) {
			tb.Fatalf("side folder %s: its file %d is %s; want it named as writeSide names the %d-th", dir, i, files[i], i)
		}
		w.Write(id[:])
	}
	if err := w.Flush(); err != nil {
		tb.Fatal(err)
	}
	return &sideOrder{dir: dir, ids: f, n: len(names)}
}

// link links the segments from to to of the order, or to its end, from
// the side folder into the vault folder root under their names in log/,
// in order, as caseRun.linkSide does, holding their ids alone.
func (s *sideOrder) link(tb testing.TB, root string, from, to int) {
	tb.Helper()
	to = min(to, s.n)
	if from >= to {
		return
	}
	buf := make([]byte, (to-from)*wire.ObjectIDSize)
	if _, err := s.ids.ReadAt(buf, int64(from*wire.ObjectIDSize)); err != nil {
		tb.Fatal(err)
	}
	for i := from; i < to; i++ {
		id := wire.ObjectID(buf[(i-from)*wire.ObjectIDSize:])
		dst := filepath.Join(root, filepath.FromSlash(format.SegmentPath(id)))
		if err := os.Link(filepath.Join(s.dir, sideName(i, id)), dst); err != nil {
			tb.Fatal(err)
		}
	}
}
