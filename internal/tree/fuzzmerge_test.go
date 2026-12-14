// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// FuzzMerge's input is a header of fuzzMergeHeader bytes and then
// fuzzMergeRecord bytes per record, at most fuzzMergeMaxRecords records.
//
// The header: the number of nodes (1 to 6, nodes 0x40 up); the release set,
// a bit per node, whose orphan roots it releases, those that each node of
// the set, the node itself (a kept folder with no version) and the parent
// with no version hold back, but for those the parent with no version
// holds back when bit 6 is set, and those another node holds back when bit
// 7 is set (finding rules/f207-release-keyed-by-node); the schedule, two
// bits per step (1: spill after it, 2: encode and decode after it); the
// removed segments, a bit per segment 1 to 8, removed in a step after the
// last; and a bit per step that merges it with no refused-version map.
//
// A record: byte 0 is the kind in bits 0 to 2 (a file put, a folder put, a
// move, a delete, a discard, a file put, a move, a raise-min-writer) and
// flags: 0x08 a refused version, 0x10 also merged, 0x20 a copy in another
// segment, 0x40 the same copy twice, 0x80 a second base. Byte 1 is the
// node (mod the count) and, above, the content and the executable bit;
// byte 2 the parent (the root, a node, a parent with no version, or the
// node itself); byte 3 the name; bytes 4 and 5 the bases or the discard's
// target, each by its bits 0 and 1: 0 one of the three records of the same
// node before it, as an edit names (bits 2 and up choose which), 1 any
// record by its index, 2 an id no record has, 3 none (the zero id for a
// target), a move taking the first only, and a move or a delete that names
// none naming an id no record has, since a record of either names one base
// at least (F-172's table); byte 6 the written time, a signed byte, or a
// raise's level;
// byte 7 the step (bits 0 and 1), the order within it (bits 2 to 4) and
// the segment (bits 5 to 7).
const (
	fuzzMergeHeader     = 5
	fuzzMergeRecord     = 8
	fuzzMergeMaxRecords = 64
	fuzzMergeSteps      = 4
)

// fuzzMergeNames are the stored names of FuzzMerge's records: names that
// fold alike, one that looks like node 0x40's suffixed name, Recovered's
// names, and names whose last "." starts no extension.
var fuzzMergeNames = []string{
	"a", "A", "a.txt", "A.TXT", "x (4e400000).txt", "Recovered", "recovered (cloudcrypt)",
	"e\u0301", "\u00e9", ".r", "end.", "b",
}

// fuzzMergeGhost is a parent id no record gives a version.
var fuzzMergeGhost = nid(0x4f)

// fuzzMergeSet is the record set and the plan FuzzMerge decodes.
type fuzzMergeSet struct {
	// steps are the permuted merge's steps, in order, the last removing
	// the removed segments; all is every entry merged, and kept those
	// whose segment is not removed: the set both merges must show.
	steps   []Input
	sched   []uint8
	all     []Entry
	kept    []Entry
	refused map[format.VersionID]Refused
	release map[Root]bool
	nodes   []format.NodeID
}

// fuzzMergeID is the version id of record i of a fuzzed set.
func fuzzMergeID(i int) format.VersionID { return vid(fmt.Sprint("fz", i)) }

// decodeFuzzMergeSet turns data into a record set and a plan; any input of
// at least a header gives one, and every entry is one a record can be.
func decodeFuzzMergeSet(data []byte) *fuzzMergeSet {
	return decodeFuzzMergeSetUpTo(data, fuzzMergeMaxRecords)
}

// decodeFuzzMergeSetUpTo is decodeFuzzMergeSet with at most most records,
// for the tests of merges larger than the fuzzer's.
func decodeFuzzMergeSetUpTo(data []byte, most int) *fuzzMergeSet {
	if len(data) < fuzzMergeHeader {
		return nil
	}
	h := data[:fuzzMergeHeader]
	fs := &fuzzMergeSet{refused: make(map[format.VersionID]Refused), release: make(map[Root]bool)}
	n := 1 + int(h[0])%6
	for i := range n {
		fs.nodes = append(fs.nodes, nid(0x40+byte(i)))
	}
	fs.nodes = append(fs.nodes, fuzzMergeGhost, root)
	for i, rn := range fs.nodes[:n] {
		if h[1]&(1<<i) == 0 {
			continue
		}
		for _, m := range fs.nodes[:n+1] {
			if h[1]&0x40 != 0 && m == fuzzMergeGhost || h[1]&0x80 != 0 && m != fuzzMergeGhost && m != rn {
				continue
			}
			fs.release[Root{Node: rn, Missing: m}] = true
		}
	}
	count := min((len(data)-fuzzMergeHeader)/fuzzMergeRecord, most)
	before := make(map[format.NodeID][]int) // each node's records so far
	ref := func(b byte, node format.NodeID) (format.VersionID, bool) {
		switch b & 3 {
		case 0:
			if prev := before[node]; len(prev) > 0 {
				return fuzzMergeID(prev[len(prev)-1-int(b>>2)%min(len(prev), 3)]), true
			}
		case 1:
			return fuzzMergeID(int(b>>2) % count), true
		case 2:
			return vid(fmt.Sprint("fz-absent", b>>2&1)), true
		}
		return format.VersionID{}, false
	}
	type planned struct {
		e           Entry
		step, order int
		at          int
	}
	var plan []planned
	index := make(map[byte]int)
	place := func(e Entry, seg byte, step, order int) {
		e.Home = home(seg, index[seg])
		index[seg]++
		plan = append(plan, planned{e, step, order, len(plan)})
	}
	for i := range count {
		b := data[fuzzMergeHeader+i*fuzzMergeRecord:]
		node := fs.nodes[int(b[1])%n]
		var parent format.NodeID
		switch p := int(b[2]) % (n + 3); {
		case p == 0:
		case p <= n:
			parent = fs.nodes[p-1]
		case p == n+1:
			parent = fuzzMergeGhost
		default:
			parent = node
		}
		name := fuzzMergeNames[int(b[3])%len(fuzzMergeNames)]
		var bases []format.VersionID
		if id, ok := ref(b[4], node); ok {
			bases = append(bases, id)
		}
		if id, ok := ref(b[5], node); ok && b[0]&0x80 != 0 {
			bases = append(bases, id)
		}
		w := int64(int8(b[6]))
		e := Entry{Version: fuzzMergeID(i), Node: node, Written: w}
		switch b[0] & 7 {
		case 0, 5:
			c := []content{inline("fz-c0", 3), inline("fz-c1", 3), {size: 20, chunks: []format.ChunkRef{
				{Location: format.InPack, ChunkID: cid("fz-p"), Object: sid(0x50), Offset: 42, SealedLen: 60, PlainLen: 20},
			}}, {size: 9, chunks: []format.ChunkRef{
				{Location: format.InlineHere, ChunkID: cid("fz-c0"), PlainLen: 3},
				{Location: format.InlineElsewhere, ChunkID: cid("fz-e"), Object: sid(0x51), PlainLen: 6},
			}}}[b[1]>>4&3]
			e.Kind, e.NodeKind, e.Parent, e.Name = format.KindPut, format.NodeFile, parent, name
			e.Size, e.Modified, e.Executable, e.Chunks, e.Base = c.size, w, b[1]&0x40 != 0, c.chunks, bases
		case 1:
			e.Kind, e.NodeKind, e.Parent, e.Name, e.Modified, e.Base = format.KindPut, format.NodeFolder, parent, name, w, bases
		case 2, 6:
			e.Kind, e.Parent, e.Name, e.Base = format.KindMove, parent, name, bases[:min(len(bases), 1)]
		case 3:
			e.Kind, e.Base = format.KindDelete, bases
		case 4:
			e.Kind = format.KindDiscard
			e.Target, _ = ref(b[5], node)
		case 7:
			e = Entry{Version: e.Version, Kind: format.KindRaiseMinWriter, Level: uint16(b[6])}
		}
		if len(e.Base) == 0 && (e.Kind == format.KindMove || e.Kind == format.KindDelete) {
			// A move or a delete names one base at least (F-172's table):
			// one that names none here names an id no record has.
			e.Base = vids("fz-absent0")
		}
		e.Base = slices.Compact(slices.SortedFunc(slices.Values(e.Base), func(x, y format.VersionID) int { return bytes.Compare(x[:], y[:]) }))
		if e.Kind != format.KindRaiseMinWriter {
			before[node] = append(before[node], i)
		}
		if b[0]&0x08 != 0 && isVersionKind(e.Kind) {
			fs.refused[e.Version] = Refused{Node: node, Base: e.Base}
			if b[0]&0x10 == 0 {
				continue
			}
		}
		seg, step, order := 1+b[7]>>5, int(b[7]&3), int(b[7]>>2&7)
		place(e, seg, step, order)
		if b[0]&0x20 != 0 {
			place(e, 1+seg%8, (step+1)%fuzzMergeSteps, order)
		}
		if b[0]&0x40 != 0 {
			e.Home = plan[len(plan)-1].e.Home
			plan = append(plan, planned{e, (step + 2) % fuzzMergeSteps, order, len(plan)})
		}
	}
	slices.SortFunc(plan, func(a, b planned) int {
		return cmp.Or(cmp.Compare(a.step, b.step), cmp.Compare(a.order, b.order), cmp.Compare(a.at, b.at))
	})
	var gone []wire.ObjectID
	removed := make(map[wire.ObjectID]bool)
	for k := range 8 {
		if h[3]&(1<<k) != 0 {
			gone = append(gone, sid(byte(1+k)))
			removed[sid(byte(1+k))] = true
		}
	}
	fs.steps = make([]Input, fuzzMergeSteps)
	for i := range fs.steps {
		fs.steps[i] = Input{Refused: fs.refused, Release: fs.release}
		if h[4]&(1<<i) != 0 {
			fs.steps[i].Refused = nil
		}
		fs.sched = append(fs.sched, h[2]>>(2*i)&3)
	}
	for _, p := range plan {
		fs.steps[p.step].Add = append(fs.steps[p.step].Add, p.e)
		fs.all = append(fs.all, p.e)
		if !removed[p.e.Home.Segment] {
			fs.kept = append(fs.kept, p.e)
		}
	}
	fs.steps = append(fs.steps, Input{Remove: gone, Refused: fs.refused, Release: fs.release})
	fs.sched = append(fs.sched, 0)
	return fs
}

// recordBytes is the size of the record e stands for, as format 0 encodes
// it (section 7): the kind byte, the body's length and the body, whose
// fields are a tag, a length and the value, for the fields e's kind
// carries.
func recordBytes(e *Entry) int {
	field := func(n int) int { return 1 + uvarintLen(uint64(n)) + n }
	body := 0
	switch e.Kind {
	case format.KindPut, format.KindMove, format.KindDelete:
		body += field(16) + field(8) // node id, written time
		if e.Kind != format.KindDelete {
			body += field(16) + field(len(e.Name)) // parent id, name
		}
		if len(e.Base) > 0 {
			body += field(32 * len(e.Base))
		}
		if e.Kind == format.KindPut {
			body += field(1) + field(8) // node kind, modified time
			if e.NodeKind == format.NodeFile {
				chunks := 0
				for _, c := range e.Chunks {
					chunks += 1 + 32 + uvarintLen(uint64(c.PlainLen))
					if c.Location != format.InlineHere {
						chunks += 16
					}
					if c.Location == format.InPack {
						chunks += uvarintLen(c.Offset) + uvarintLen(uint64(c.SealedLen))
					}
				}
				body += field(uvarintLen(e.Size)) + field(1) + field(chunks)
			}
		}
	case format.KindDiscard:
		body += field(16) + field(8) + field(32)
	case format.KindRaiseMinWriter:
		body += field(2)
	}
	return 1 + uvarintLen(uint64(body)) + body
}

// uvarintLen returns the length of x as a uvarint, allocating nothing.
func uvarintLen(x uint64) int {
	var b [binary.MaxVarintLen64]byte
	return binary.PutUvarint(b[:], x)
}

// fuzzMergeSlack is the fixed part of FuzzMerge's allocation bound (M2
// design 11.5: "a fixed amount for the first pages and indexes"): a merge
// into a snapshot that holds no page of its own yet allocates the first
// page of each table, about 0.3 MiB (nodes 32 KiB, their newest blocks 8
// KiB, heads 96 KiB, chunks 48 KiB, segments 40 KiB, objects 16 KiB, the
// folder index 16 KiB), the first 64 KiB pages of the name arena and of the
// overlay's log, and the first slot arrays of the hash indexes; a later
// merge copies the pages it changes instead [judgement: twice that,
// rounded up, leaves room for the working sets and the runtime's own
// allocations].
const fuzzMergeSlack = 2 << 20

// mergeAllocBound is FuzzMerge's bound on what one Merge call allocates
// when the record set it gives holds entries (M2 design 11.5, after F-160):
// 16 times the records' size plus fuzzMergeSlack. It counts the whole set,
// not only the call's new records, since a call may derive whole nodes
// again from their chains [judgement].
func mergeAllocBound(entries []Entry) uint64 {
	n := 0
	for i := range entries {
		n += recordBytes(&entries[i])
	}
	return 16*uint64(n) + fuzzMergeSlack
}

// mergeAllocated returns the bytes the heap allocated while fn ran.
func mergeAllocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// fuzzMergeSeeds returns FuzzMerge's seed inputs: histories as devices
// write them, delivered in one step (one file edited five times; two files
// edited, moved, deleted and discarded, in folders); random bytes of a few
// lengths, each a record set of some shape, made from a fixed generator; a
// plan whose last step, a removal, would erase what its second step could
// get wrong; fuzzMergeNonVersionSeed; and the seeds of fuzzMergeNearPlant.
// TestFuzzMergeSeedsAsDescribed checks the first two and
// fuzzMergeNonVersionSeed.
func fuzzMergeSeeds() [][]byte {
	edits := []byte{0, 0, 0, 0, 0}
	for i := range 5 {
		edits = append(edits, 0, 0, 0, 2, 0, 3, byte(10+i), 0)
	}
	// Folder A (node 0x41) in the root; file a.txt (node 0x40) put in A,
	// edited there on two devices, one edit moved to the root and that
	// move discarded, so the other edit shows in A; file b (node 0x42) put
	// in A, its put the last record, and deleted by the record before it,
	// which names the put by its index (finding
	// tests/fuzzmerge-seed-not-as-described).
	two := []byte{2, 0, 0x55, 0, 0}
	for i, r := range [][8]byte{
		{1, 1, 0, 1, 3, 3, 1, 0}, {0, 0, 2, 2, 3, 3, 2, 0x20}, {0, 0, 2, 2, 0, 3, 5, 0x20},
		{0, 0x30, 2, 2, 4, 3, 6, 0x40}, {2, 0, 0, 3, 0, 3, 7, 0x40}, {4, 0, 0, 0, 3, 0, 8, 0x60},
		{3, 2, 0, 0, 7<<2 | 1, 3, 9, 0x60}, {0, 2, 2, 11, 3, 3, 4, 0x80},
	} {
		r[6] += byte(i)
		two = append(two, r[:]...)
	}
	out := [][]byte{edits, two}
	r := rand.New(rand.NewPCG(11, 47))
	for _, records := range []int{0, 1, 3, 8, 20, 40, 64} {
		b := make([]byte, fuzzMergeHeader+records*fuzzMergeRecord)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		out = append(out, b)
	}
	// A refused version of node 0x40 that is also merged, in step 1, after
	// a version naming it in step 0, and a waiting discard in segment 3,
	// which the last step removes, so that the removal derives the node
	// again from its chain. A fast path that took the refused version
	// would leave a wrong state after step 1 that the removal then erases
	// (finding tests/fuzzmerge-final-removal-masks-steps).
	out = append(out, []byte{0, 0, 0, 4, 0,
		0, 0, 0, 0, 5, 3, 20, 0,
		0x18, 0, 0, 0, 2, 3, 10, 0x21,
		4, 0, 0, 0, 3, 2, 30, 0x44})
	out = append(out, fuzzMergeNonVersionSeed())
	for v := range fuzzMergeNearPlants {
		out = append(out, fuzzMergeNearPlant(v))
	}
	return out
}

// fuzzMergeNonVersionSeed returns the input of finding
// equivalence/nonversion-move-late-base, as its review wrote it, of one
// node, 0x40: in step 0, put fz0, written at 1; fz1, a delete of fz0,
// written at 3; and fz2, a put of fz0, written at 4; in step 1, move fz5,
// written at 6, whose base is fz4, a refused version that is not merged and
// whose bases are fz1 and fz3; and in step 2, fz3, a put of fz1, written
// at 5, which makes fz5 a version and the winner. Before the fix, the plan
// showed fz3 as the winner after step 2.
func fuzzMergeNonVersionSeed() []byte {
	return []byte{0, 0, 0, 0, 0,
		0, 0, 0, 0, 3, 3, 1, 0, // fz0: a put, in step 0
		3, 0, 0, 0, 1, 3, 3, 4, // fz1: a delete of fz0, in step 0
		0, 0x10, 0, 0, 1, 3, 4, 8, // fz2: a put of fz0, in step 0
		0, 0x20, 0, 0, 5, 3, 5, 2, // fz3: a put of fz1, in step 2
		0x88, 0, 0, 0, 5, 0x0d, 2, 0, // fz4: refused, bases fz1 and fz3, not merged
		2, 0, 0, 2, 0x11, 3, 6, 1} // fz5: a move of fz4 to a.txt, in step 1
}

// fuzzMergeNearPlants is how many seeds fuzzMergeNearPlant gives, the last
// seeds of fuzzMergeSeeds.
const fuzzMergeNearPlants = 4

// fuzzMergeNearPlant returns seed v of those one change from the bug that
// plant_tree_bug_test.go plants, none of which shows an effect of it
// itself (finding tests/fuzz-plant-signals-not-reliable). On each of six
// nodes a record of step 0 names, by its index, a version that arrives in
// step 1 with an edit of the node: as a base on three nodes, and as a
// discard's target on the other three, which nodes v chooses. Step 1 then
// derives each node by the slow path, since a new id is a pending name or
// a waiting discard's target. A change to bits 0 and 1 of the named
// version's byte 7 that moves it to step 2 or 3 leaves the edit alone in
// step 1, which the fast path takes, and the bug then forgets the name
// before the version arrives, so that the version becomes a head, or is
// not discarded. The seeds differ in which nodes have which case and in
// their names.
func fuzzMergeNearPlant(v int) []byte {
	b := []byte{5, 0, 0, 0, 0}
	for j := range byte(6) {
		at := byte((len(b) - fuzzMergeHeader) / fuzzMergeRecord)
		name := byte((2*int(j) + v) % len(fuzzMergeNames))
		// Byte 1 of the named version is 18+j: node j of six, content 1.
		if (int(j)+v)%2 == 0 {
			b = append(b,
				0, j, 0, name, (at+2)<<2|1, 3, 1, 0, // a put naming the third record
				0, j, 0, name, 0, 3, 2, 1, // an edit of the put, in step 1
				0, 18+j, 0, name, 3, 3, 3, 1) // the named version, in step 1
			continue
		}
		b = append(b,
			0, j, 0, name, 3, 3, 1, 0, // a put
			4, j, 0, 0, 3, (at+3)<<2|1, 1, 0, // a discard of the fourth record
			0, j, 0, name, 1<<2, 3, 2, 1, // an edit of the put, in step 1
			0, 18+j, 0, name, 3, 3, 3, 1) // the discard's target, in step 1
	}
	return b
}

// TestFuzzMergeSeedsAsDescribed checks that the seeds of FuzzMerge that
// stand for histories devices write hold what fuzzMergeSeeds says they
// hold (finding tests/fuzzmerge-seed-not-as-described): the first, one
// file edited five times, five versions in one chain and one head; the
// second, two files edited, moved, deleted and discarded, in folders, a
// file shown in a folder, a move that is a version, an applied discard and
// a deleted file; and fuzzMergeNonVersionSeed, which is among them, the
// sequence its comment gives, whose move is the winner (finding
// equivalence/nonversion-move-late-base).
// Break it by: in fuzzMergeSeeds, give the second seed's delete no base
// (byte 4 of the seed's seventh record 3), so that it ends no version.
func TestFuzzMergeSeedsAsDescribed(t *testing.T) {
	seeds := fuzzMergeSeeds()
	fs := decodeFuzzMergeSet(seeds[0])
	s := fresh(t, fs.kept, fs.refused, fs.release)
	wantHeads(t, s, nid(0x40), "fz4:winner")
	versions := 0
	for _, err := range s.History(nid(0x40), false) {
		if err != nil {
			t.Fatal(err)
		}
		versions++
	}
	if versions != 5 {
		t.Errorf("the first seed: %d versions of its file, want 5", versions)
	}

	fs = decodeFuzzMergeSet(seeds[1])
	s = fresh(t, fs.kept, fs.refused, fs.release)
	var inFolder, moved, discarded, deleted bool
	for _, n := range fs.nodes {
		v, ok := s.Node(n)
		if !ok {
			continue
		}
		inFolder = inFolder || v.Shown && v.Kind == format.NodeFile && v.RenderedParent != root && !v.InRecovered
		deleted = deleted || v.State == StateDeleted && v.Kind == format.NodeFile
		heads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range heads {
			discarded = discarded || h.Slot == SlotDiscarded
		}
		for v, err := range s.History(n, false) {
			if err != nil {
				t.Fatal(err)
			}
			moved = moved || v.Kind == format.KindMove
		}
	}
	if !inFolder || !moved || !discarded || !deleted {
		t.Errorf("the second seed: a file shown in a folder %v, a move %v, an applied discard %v, a deleted file %v; want all four", inFolder, moved, discarded, deleted)
	}

	nv := fuzzMergeNonVersionSeed()
	if !slices.ContainsFunc(seeds, func(b []byte) bool { return bytes.Equal(b, nv) }) {
		t.Error("fuzzMergeSeeds leaves out fuzzMergeNonVersionSeed")
	}
	fs = decodeFuzzMergeSet(nv)
	var plan []string
	for i, in := range fs.steps {
		for _, e := range in.Add {
			plan = append(plan, fmt.Sprintf("%d:%s", i, lbl(e.Version)))
		}
	}
	if got, want := strings.Join(plan, " "), "0:fz0 0:fz1 0:fz2 1:fz5 2:fz3"; got != want {
		t.Errorf("fuzzMergeNonVersionSeed's plan: %s, want %s", got, want)
	}
	r, ok := fs.refused[fuzzMergeID(4)]
	var bases []string
	for _, b := range r.Base {
		bases = append(bases, lbl(b))
	}
	slices.Sort(bases)
	if !ok || len(fs.refused) != 1 || strings.Join(bases, " ") != "fz1 fz3" {
		t.Errorf("fuzzMergeNonVersionSeed's refused versions: %d, fz4 %v with bases %v; want fz4 alone, with bases fz1 and fz3", len(fs.refused), ok, bases)
	}
	s = fresh(t, fs.kept, fs.refused, fs.release)
	wantHeads(t, s, nid(0x40), "fz2:conflict fz5:winner")
}

// fuzzMergeRoundTrip encodes s and decodes it over st, failing the test on
// any error.
func fuzzMergeRoundTrip(t *testing.T, s *Snapshot, st *memStore) *Snapshot {
	t.Helper()
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreGen: [16]byte{2}, StoreLen: st.size()}); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), st)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return d
}

// FuzzMerge turns the fuzzer's bytes into a record set and a permutation
// of it (M2 design 11.5; layout 3.5; M2-D39): records of every kind over a
// few nodes, with bases and discard targets that name each other, ids no
// record has and other nodes' records, refused versions, copies in other
// segments and the same copy twice, a release set, and a plan of four
// steps in an order of the fuzzer's choosing, with spills, encodes and
// decodes after any step, steps with no refused-version map, and segments
// removed in a last step. It requires that Merge never panics; that one
// Merge of the set allocates at most 16 times the records' size plus a
// fixed amount (mergeAllocBound), and each step of the plan likewise for
// the set it gives; that after each step but the last the plan's snapshot
// answers every query as one Merge of the records merged so far does,
// under that step's refused-version map, so that a later step, such as
// the removal, cannot hide what an earlier step got wrong (finding
// tests/fuzzmerge-final-removal-masks-steps); that the plan's result
// answers every query as the one Merge of the set does, and as the
// Builder's fresh merge does; and that after each step the incremental
// placement holds exactly what the full placement gives
// (wantPlacedAsFull). Its corpus, testdata/fuzz/FuzzMerge, holds
// one-chain-two-bases (oneChainInput(64)), one node of 64 versions with
// two bases each, copied and spilled: with an oracle that derived the
// node's chain again for each pair of versions it asked Descends of, it
// ran for seconds, and under the fuzzer, which ends an input that runs
// past 10 seconds, for longer than that (finding
// investigate/fuzzmerge-hangs-inside-its-cap). answers derives each chain
// once for its pairs (descender), and TestOracleDerivesChainsLinearly
// counts the derivations. Its signal (M2 design 11.5): built with the tag
// cloudcrypt_plant_tree_bug (plant_tree_bug_test.go), the fast path drops
// a node's pending names and waiting discards, which no seed
// shows and the seeds of fuzzMergeNearPlant show after one change, and a
// 30-second run of the fuzzer is to find an input that shows it; the
// rates measured are in plant_tree_bug_test.go.
// Break it by: in merger.run, skip findAffected, so a node that held a
// record of a removed segment is not derived again (a random seed removes
// segments).
func FuzzMerge(f *testing.F) {
	// The seeds one change from the planted bug go first: the fuzzer gives
	// the inputs of its corpus turns in order, and a short run has few
	// rounds of turns (finding tests/fuzz-plant-signals-not-reliable).
	seeds := fuzzMergeSeeds()
	near := len(seeds) - fuzzMergeNearPlants
	for _, seed := range append(seeds[near:len(seeds):len(seeds)], seeds[:near]...) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fs := decodeFuzzMergeSet(data)
		if fs == nil {
			return
		}
		var plain *Snapshot
		var err error
		empty := Empty(newMemStore())
		if got, bound := mergeAllocated(func() {
			plain, _, err = Merge(empty, Input{Add: fs.kept, Refused: fs.refused, Release: fs.release})
		}), mergeAllocBound(fs.kept); err != nil || got > bound {
			t.Fatalf("Merge of the %d records: %v, %d bytes allocated, bound %d", len(fs.kept), err, got, bound)
		}

		st := newMemStore()
		s := Empty(st)
		var merged []Entry
		for i, in := range fs.steps {
			merged = append(merged, in.Add...)
			var next *Snapshot
			if got, bound := mergeAllocated(func() { next, _, err = Merge(s, in) }), mergeAllocBound(merged); err != nil || got > bound {
				t.Fatalf("step %d: %v, %d bytes allocated, bound %d", i, err, got, bound)
			}
			wantPlacedAsFull(t, fmt.Sprintf("step %d", i), next)
			s = next
			if fs.sched[i]&1 != 0 {
				if s, err = s.Spill(); err != nil {
					t.Fatalf("Spill after step %d: %v", i, err)
				}
			}
			if fs.sched[i]&2 != 0 {
				s = fuzzMergeRoundTrip(t, s, st)
			}
			// After each step but the last, which the comparisons below
			// check, the plan's snapshot answers as one Merge of the
			// records merged so far does, under the step's refused-version
			// map: a later step that derives a node again from its chain,
			// as the removal does, would otherwise hide what an earlier
			// step got wrong (finding
			// tests/fuzzmerge-final-removal-masks-steps).
			if i < len(fs.steps)-1 {
				one, _, err := Merge(Empty(newMemStore()), Input{Add: merged, Refused: in.Refused, Release: in.Release})
				if err != nil {
					t.Fatalf("one Merge of the records of steps 0 to %d: %v", i, err)
				}
				if got, want := answers(t, s, fs.all, fs.refused, fs.nodes), answers(t, one, fs.all, fs.refused, fs.nodes); got != want {
					t.Fatalf("after step %d, the plan's merges answer otherwise than one Merge of the records merged so far: %s", i, firstDiff(got, want))
				}
			}
		}

		want := answers(t, plain, fs.all, fs.refused, fs.nodes)
		if got := answers(t, s, fs.all, fs.refused, fs.nodes); got != want {
			t.Fatalf("the plan's merges answer otherwise than one Merge of the set: %s", firstDiff(got, want))
		}
		if got := answers(t, fresh(t, fs.kept, fs.refused, fs.release), fs.all, fs.refused, fs.nodes); got != want {
			t.Fatalf("the Builder answers otherwise than one Merge of the set: %s", firstDiff(got, want))
		}
	})
}
