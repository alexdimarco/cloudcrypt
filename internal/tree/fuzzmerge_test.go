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
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// FuzzMerge's input is a header of fuzzMergeHeader bytes and then
// fuzzMergeRecord bytes per record, at most fuzzMergeMaxRecords records.
//
// The header: the number of nodes (1 to 6, nodes 0x40 up); the release set,
// a bit per node; the schedule, two bits per step (1: spill after it, 2:
// encode and decode after it); the removed segments, a bit per segment 1
// to 8, removed in a step after the last; and a bit per step that merges
// it with no refused-version map.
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
// target); byte 6 the written time, a signed byte, or a raise's level;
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
	release map[format.NodeID]bool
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
	fs := &fuzzMergeSet{refused: make(map[format.VersionID]Refused), release: make(map[format.NodeID]bool)}
	n := 1 + int(h[0])%6
	for i := range n {
		fs.nodes = append(fs.nodes, nid(0x40+byte(i)))
		if h[1]&(1<<i) != 0 {
			fs.release[fs.nodes[i]] = true
		}
	}
	fs.nodes = append(fs.nodes, fuzzMergeGhost, root)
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
				{Location: format.InPack, ChunkID: cid("fz-p"), Object: sid(0x50), Offset: 7, SealedLen: 60, PlainLen: 20},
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
// edited, moved, deleted and discarded, in folders), and random bytes of a
// few lengths, each a record set of some shape, made from a fixed
// generator.
func fuzzMergeSeeds() [][]byte {
	edits := []byte{0, 0, 0, 0, 0}
	for i := range 5 {
		edits = append(edits, 0, 0, 0, 2, 0, 3, byte(10+i), 0)
	}
	two := []byte{2, 0, 0x55, 0, 0}
	for i, r := range [][8]byte{
		{1, 1, 0, 1, 3, 3, 1, 0}, {0, 0, 2, 2, 3, 3, 2, 0x20}, {0, 0, 2, 2, 0, 3, 5, 0x20},
		{0x80, 0, 2, 2, 0, 4, 6, 0x40}, {2, 0, 0, 3, 0, 3, 7, 0x40}, {4, 0, 0, 0, 3, 0, 8, 0x60},
		{3, 0, 0, 0, 0, 3, 9, 0x60}, {0, 0x10, 0, 2, 0, 3, 4, 0x80},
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
	return out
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
// the set it gives; and that the plan's result answers every query as the
// one Merge of the set does, and as the Builder's fresh merge does; and
// that after each step the incremental placement holds exactly what the
// full placement gives (wantPlacedAsFull). Its signal (M2 design 11.5):
// built with the tag cloudcrypt_plant_tree_bug
// (plant_tree_bug_test.go), the fast path drops a node's pending names,
// waiting discards and holders, which no seed shows, and one 30-second run
// of the fuzzer must find an input that shows it.
// Break it by: in merger.run, skip findAffected, so a node that held a
// record of a removed segment is not derived again (a random seed removes
// segments).
func FuzzMerge(f *testing.F) {
	for _, seed := range fuzzMergeSeeds() {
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
