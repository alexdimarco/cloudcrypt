// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The workload of the memory benchmarks (layout section 8, condition
// LR-24): a year of one vault's records, generated as a stream of segments
// so the benchmark never holds the year at once. Its figures are stated in
// one table and derived from it, so that they agree with each other:
//
//   - The vault holds 20,000 folders and 200,000 files that stay live, put
//     by imports of 250 records per segment, so the inline chunks of one
//     segment stay under 1 MiB (F-110, MaxInlineSize).
//   - Files put during the year and deleted later (D) are put and deleted
//     in segments of 50 records.
//   - One file is autosaved every minute (A versions); each version names
//     the one before, which its writer must already hold (design 4.2), so
//     each is a segment of its own.
//   - Office edits (E) and renames (M) fill the other segments: 2.5
//     records each in the year's own mix ("one or a few", design 9.3), or
//     as many as a stated segment count leaves for them. 80% of the edits
//     go to 2,000 files that are worked on, the others to any file; one
//     edit in 100 has a concurrent twin, a version with the same base in a
//     later segment, so the file has a conflict head until its next edit
//     names both, and one such conflict in 4 also gets a discard of the
//     twin; half the renames move the file to another folder.
//   - Contents: 60% of files hold one inline chunk of at most 4 KiB, 30%
//     one chunk in a pack, 10% two to four; packs come from 20,000.
//   - Three devices; segment times spread over 365 days.
//
// Every share and size in this table is [judgement], chosen from design
// 9.3's mix and layout 2.3's counts (C/H about 1.13 chunk entries per
// head).

// benchYear states one year of the workload.
type benchYear struct {
	name      string
	folders   int
	files     int
	deleted   int // D
	autosaves int // A
	edits     int // E
	renames   int // M
	// segments is the year's segment count; 0 takes the mix's own, 2.5
	// records to each segment of edits and renames.
	segments int
	// full runs the whole sequence of section 8 after Open (catch-up,
	// session, spill, rebuild); a point of the segment curve only measures
	// the snapshot after Open.
	full bool
}

// The table's rates [judgement].
const (
	benchImportPerSeg  = 250
	benchTempPerSeg    = 50
	benchOrdinaryRate  = 2.5 // records per segment of edits and renames, in the mix
	benchHotFiles      = 2000
	benchHotPercent    = 80
	benchTwinEvery     = 100 // one edit in this many has a concurrent twin
	benchDiscardEvery  = 4   // one twin in this many is discarded
	benchPacks         = 20000
	benchDevices       = 3
	benchYearSeconds   = 365 * 86400
	benchStartUnixNano = int64(1_767_225_600) * 1e9 // 2026-01-01
)

// benchYears are the benchmark's cases: the two version counts of layout
// section 8, each with the segment count its mix gives (LR-24), and the
// segment curve of LR-14 at 200,000 and 360,000 segments, holding the
// records of the 1.2 million year and changing only how many segments
// carry its edits and renames.
var benchYears = []benchYear{
	{name: "versions=0.5M", folders: 20000, files: 200000, deleted: 50000, autosaves: 30000, edits: 146000, renames: 4000, full: true},
	{name: "versions=1.2M", folders: 20000, files: 200000, deleted: 120000, autosaves: 125000, edits: 600000, renames: 15000, full: true},
	{name: "segments=200k", folders: 20000, files: 200000, deleted: 120000, autosaves: 125000, edits: 600000, renames: 15000, segments: 200000},
	{name: "segments=360k", folders: 20000, files: 200000, deleted: 120000, autosaves: 125000, edits: 600000, renames: 15000, segments: 360000},
}

// benchPlan is the year's arithmetic.
type benchPlan struct {
	importSegs, tempSegs, ordinarySegs, segments int
	ordinaryRecords                              int // edits, renames, twins and discards
	versions                                     int // puts, moves and deletes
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
	if y.segments == 0 {
		p.ordinarySegs = int(float64(p.ordinaryRecords)/benchOrdinaryRate + 0.5)
	} else {
		p.ordinarySegs = y.segments - p.importSegs - p.tempSegs - y.autosaves
	}
	p.segments = p.importSegs + p.tempSegs + y.autosaves + p.ordinarySegs
	p.versions = initial + 2*y.deleted + y.autosaves + y.edits + twins + y.renames
	return p
}

// Node indexes: the folders first, then the files (the first is the
// autosaved one), then the files that are put and deleted.
type benchGen struct {
	y    benchYear
	plan benchPlan
	r    *rand.Rand

	// Per-node state, allocated before the benchmark's baseline: the
	// versions each node has, and the renames each file has had.
	count   []uint32
	renamed []uint16
	// twinOf holds the files with a conflict head: the version count at
	// the edit whose twin it is.
	twinOf map[uint32]uint32

	seg       int // segments generated
	imported  int // records of the imports generated
	tempPut   int // temporary files put
	tempDel   int // temporary files deleted
	autosaved int
	ordinary  int // segments of edits and renames generated
	queued    []benchQueued
	afterYear bool
}

// newBenchGen returns the generator of y's stream of segments.
func newBenchGen(y benchYear, seed uint64) *benchGen {
	g := &benchGen{y: y, plan: y.plan(), r: rand.New(rand.NewPCG(seed, 0x5eed))}
	nodes := y.folders + y.files + y.deleted
	g.count = make([]uint32, nodes)
	g.renamed = make([]uint16, y.folders+y.files)
	g.twinOf = make(map[uint32]uint32, 4096)
	return g
}

// The ids of the workload: fixed functions of a node, a version count, a
// segment or a pack number, so the generator keeps no id.
func benchNodeID(i int) (n format.NodeID) {
	binary.BigEndian.PutUint64(n[0:], mix64(uint64(i)^0x6e6f6465))
	binary.BigEndian.PutUint64(n[8:], mix64(uint64(i)^0x4e4f4445))
	return n
}

// benchTwin marks the version count of a concurrent twin.
const benchTwin = 1 << 31

func benchVersionID(node int, k uint32) (v format.VersionID) {
	x := uint64(node)<<32 | uint64(k)
	for i := range 4 {
		binary.BigEndian.PutUint64(v[8*i:], mix64(x^uint64(i+1)*0x9e3779b97f4a7c15))
	}
	return v
}

func benchSegmentID(n int) (id wire.ObjectID) {
	binary.BigEndian.PutUint64(id[0:], mix64(uint64(n)^0x736567))
	binary.BigEndian.PutUint64(id[8:], mix64(uint64(n)^0x534547))
	return id
}

func benchPackID(n int) (id wire.ObjectID) {
	binary.BigEndian.PutUint64(id[0:], mix64(uint64(n)^0x7061636b))
	binary.BigEndian.PutUint64(id[8:], mix64(uint64(n)^0x5041434b))
	return id
}

func benchChunkID(node int, k uint32, i int) (c format.ChunkID) {
	x := uint64(node)<<32 | uint64(k)
	for j := range 4 {
		binary.BigEndian.PutUint64(c[8*j:], mix64(x^uint64(i+1)<<40^uint64(j+1)*0xc2b2ae3d27d4eb4f))
	}
	return c
}

func (g *benchGen) isFolder(node int) bool { return node < g.y.folders }

// placement returns where node is: the parent id and the stored name, after
// its renames.
func (g *benchGen) placement(node int) (format.NodeID, string) {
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
		if r > 0 && mix64(uint64(node)<<16|uint64(r))%2 == 0 {
			folder = int(mix64(uint64(node)<<16|uint64(r)) % uint64(y.folders))
		}
		if r == 0 {
			return benchNodeID(folder), fmt.Sprintf("Document %06d.txt", f)
		}
		return benchNodeID(folder), fmt.Sprintf("Document %06d (%d).txt", f, r)
	}
	t := node - y.folders - y.files
	return benchNodeID(t % y.folders), fmt.Sprintf("Temp %06d.tmp", t)
}

// content returns the size and chunk list of version k of file node.
func (g *benchGen) content(node int, k uint32) (uint64, []format.ChunkRef) {
	switch c := mix64(uint64(node)) % 10; {
	case c < 6:
		n := uint32(200 + (mix64(uint64(node)<<32|uint64(k)) % 3800))
		return uint64(n), []format.ChunkRef{{Location: format.InlineHere, ChunkID: benchChunkID(node, k, 0), PlainLen: n}}
	default:
		parts := 1
		if c == 9 {
			parts = 2 + int(mix64(uint64(node))>>8%3)
		}
		refs := make([]format.ChunkRef, parts)
		var size uint64
		for i := range refs {
			plain := uint32(64<<10 + mix64(uint64(node)<<32|uint64(k)<<4|uint64(i))%(960<<10))
			pack := int(mix64(uint64(node)<<20^uint64(k)<<4^uint64(i)) % benchPacks)
			refs[i] = format.ChunkRef{
				Location: format.InPack, ChunkID: benchChunkID(node, k, i), Object: benchPackID(pack),
				Offset: uint64(i) << 20, SealedLen: plain + sealOverhead, PlainLen: plain,
			}
			size += uint64(plain)
		}
		return size, refs
	}
}

// home returns the Home of record index in segment n, written by device.
func (g *benchGen) home(n, index, device int) Home {
	return Home{
		Segment: benchSegmentID(n), Index: index, KeyID: [16]byte{0x4b, 0x01},
		Tag: [16]byte{0x54, byte(device)}, Label: fmt.Sprintf("device %d", device),
		Time: g.timeOf(n) / 1e9,
	}
}

// timeOf returns segment n's written time: the year's segments spread over
// 365 days, and the segments after it one second apart.
func (g *benchGen) timeOf(n int) int64 {
	if n < g.plan.segments {
		return benchStartUnixNano + int64(float64(n)/float64(g.plan.segments)*benchYearSeconds*1e9)
	}
	return benchStartUnixNano + benchYearSeconds*1e9 + int64(n-g.plan.segments)*1e9
}

// put returns the next version of node, a put naming its heads, and
// counts it.
func (g *benchGen) put(node int, w int64) Entry {
	k := g.count[node]
	parent, name := g.placement(node)
	e := Entry{Version: benchVersionID(node, k), Kind: format.KindPut, Node: benchNodeID(node), Parent: parent, Name: name, Modified: w, Written: w}
	if g.isFolder(node) {
		e.NodeKind = format.NodeFolder
	} else {
		e.NodeKind = format.NodeFile
		e.Size, e.Chunks = g.content(node, k)
	}
	e.Base = g.heads(node)
	g.count[node] = k + 1
	return e
}

// heads returns node's current heads, which a new version names, and ends
// its conflict.
func (g *benchGen) heads(node int) []format.VersionID {
	k := g.count[node]
	if k == 0 {
		return nil
	}
	bases := []format.VersionID{benchVersionID(node, k-1)}
	if t, ok := g.twinOf[uint32(node)]; ok {
		bases = append(bases, benchVersionID(node, t|benchTwin))
		delete(g.twinOf, uint32(node))
	}
	return bases
}

// next returns the entries of the next segment, freshly allocated, and
// false once the year is done; once afterYear is set it goes on with
// segments of edits, renames and autosaves at the year's rates.
func (g *benchGen) next() ([]Entry, bool) {
	y, p := g.y, g.plan
	n := g.seg
	if !g.afterYear && n >= p.segments {
		return nil, false
	}
	g.seg++
	if g.imported < y.folders+y.files {
		var out []Entry
		w := g.timeOf(n)
		for i := 0; i < benchImportPerSeg && g.imported < y.folders+y.files; i++ {
			e := g.put(g.imported, w)
			e.Home = g.home(n, i, 0)
			out = append(out, e)
			g.imported++
		}
		return out, true
	}
	// The year's other segments in a random order, weighted by what is
	// left of each kind; after the year, edits, renames and autosaves.
	per := benchTempPerSeg
	tempLeft := (y.deleted-g.tempPut+per-1)/per + (y.deleted-g.tempDel+per-1)/per
	autoLeft, ordLeft := y.autosaves-g.autosaved, p.ordinarySegs-g.ordinary
	if g.afterYear {
		tempLeft, autoLeft, ordLeft = 0, y.autosaves, p.ordinarySegs
	}
	switch k := g.r.IntN(max(1, tempLeft+autoLeft+ordLeft)); {
	case k < tempLeft:
		return g.tempSegment(n), true
	case k < tempLeft+autoLeft:
		g.autosaved++
		e := g.put(y.folders, g.timeOf(n))
		e.Home = g.home(n, 0, 0)
		return []Entry{e}, true
	}
	return g.ordinarySegment(n), true
}

// tempSegment returns puts of up to 50 new temporary files, or deletes of
// up to 50 of the oldest ones still there.
func (g *benchGen) tempSegment(n int) []Entry {
	y := g.y
	w := g.timeOf(n)
	var out []Entry
	if g.tempDel < g.tempPut && (g.tempPut == y.deleted || g.r.IntN(2) == 0) {
		for i := 0; i < benchTempPerSeg && g.tempDel < g.tempPut; i++ {
			node := y.folders + y.files + g.tempDel
			e := Entry{Version: benchVersionID(node, 1), Kind: format.KindDelete, Node: benchNodeID(node), Written: w, Base: g.heads(node)}
			g.count[node] = 2
			e.Home = g.home(n, i, 1)
			out = append(out, e)
			g.tempDel++
		}
		return out
	}
	for i := 0; i < benchTempPerSeg && g.tempPut < y.deleted; i++ {
		e := g.put(y.folders+y.files+g.tempPut, w)
		e.Home = g.home(n, i, 1)
		out = append(out, e)
		g.tempPut++
	}
	return out
}

// benchQueued is a twin or a discard waiting for a later segment.
type benchQueued struct {
	node  int
	e     Entry
	after int // segments of edits to wait first
}

// ordinarySegment returns a segment of edits and renames, led by the twins
// and discards that wait for it.
func (g *benchGen) ordinarySegment(n int) []Entry {
	y, p := g.y, g.plan
	g.ordinary++
	want := 2 + g.r.IntN(2) // the mix's 2.5
	if y.segments != 0 && !g.afterYear {
		// As many as a stated segment count leaves: an even share.
		want = p.ordinaryRecords*g.ordinary/p.ordinarySegs - p.ordinaryRecords*(g.ordinary-1)/p.ordinarySegs
	}
	device := g.r.IntN(benchDevices)
	w := g.timeOf(n)
	var out []Entry
	used := make(map[int]bool)
	waiting := g.queued[:0:0]
	for _, q := range g.queued {
		if q.after > 0 || used[q.node] {
			q.after--
			waiting = append(waiting, q)
			continue
		}
		used[q.node] = true
		out = append(out, q.e)
	}
	g.queued = waiting
	renames := y.renames * 1000 / max(1, y.edits+y.renames) // per mille
	hot := min(benchHotFiles, (y.files-1)/2)
	for len(out) < want {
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
			bases := g.heads(node)
			g.renamed[node-y.folders]++
			parent, name := g.placement(node)
			k := g.count[node]
			out = append(out, Entry{Version: benchVersionID(node, k), Kind: format.KindMove, Node: benchNodeID(node), Parent: parent, Name: name, Base: bases, Written: w})
			g.count[node] = k + 1
			continue
		}
		e := g.put(node, w)
		out = append(out, e)
		if g.r.IntN(benchTwinEvery) != 0 {
			continue
		}
		// The twin: a concurrent edit of the same heads, in a later
		// segment, and for some a discard of it after that.
		k := g.count[node] - 1
		twin := e
		twin.Version, twin.Written = benchVersionID(node, k|benchTwin), w+1e9
		twin.Size, twin.Chunks = g.content(node, k|benchTwin)
		g.twinOf[uint32(node)] = k
		g.queued = append(g.queued, benchQueued{node: node, e: twin})
		if g.r.IntN(benchDiscardEvery) == 0 {
			d := Entry{Version: benchVersionID(node, k|benchTwin|1<<30), Kind: format.KindDiscard, Node: benchNodeID(node), Target: twin.Version, Written: w + 2e9}
			g.queued = append(g.queued, benchQueued{node: node, e: d, after: 1})
		}
	}
	for i := range out {
		out[i].Home = g.home(n, i, device)
	}
	return out
}
