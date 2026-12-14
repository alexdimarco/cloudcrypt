// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The measuring tools of the memory and history benchmarks (layout section
// 8): a Store over a temporary file, the heap and process figures, samples
// of the live heap taken while a transient is alive, and an account of
// what each table of a snapshot holds.

// fileStore is a Store over a file, framed as state.Log frames it (layout
// 3.3): a 32-byte header, then frames of a u32 length, the block and a
// CRC-32C of both. It counts reads and the bytes they return, and the
// blocks appended, and calls its sampler, when it has one, inside Read,
// Append and Scan, so a sample sees what the tree holds in the middle of a
// call (condition LR-15). Read is safe for concurrent use; it reads
// through f, the one handle, unless pool holds handles (useHandles).
type fileStore struct {
	mu   sync.RWMutex
	path string
	f    *os.File
	size int64
	// pool, when not nil, holds the handles reads take, one read at a time
	// each, f among them. meet, when not nil, holds each read until
	// another is in flight (meeting); inFlight counts the reads in
	// progress.
	pool     chan *os.File
	meet     *meeting
	inFlight atomic.Int64

	reads, readBytes, blocks atomic.Int64
	samp                     *storeSampler // nil for none
}

// createFileStore creates the file at path with its header.
func createFileStore(tb testing.TB, path string) *fileStore {
	tb.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := f.Write(make([]byte, memHeader)); err != nil {
		tb.Fatal(err)
	}
	fs := &fileStore{path: path, f: f, size: memHeader}
	tb.Cleanup(func() { fs.f.Close() })
	return fs
}

func (fs *fileStore) Read(r Ref) ([]byte, error) {
	fs.mu.RLock()
	f, size, pool, meet := fs.f, fs.size, fs.pool, fs.meet
	fs.mu.RUnlock()
	if r.Off < memHeader || r.Off+8+int64(r.Len) > size {
		return nil, fmt.Errorf("fileStore: no frame of %d bytes at %d", r.Len, r.Off)
	}
	n := fs.inFlight.Add(1)
	defer fs.inFlight.Add(-1)
	if meet != nil {
		meet.arrive(n)
	}
	if pool != nil {
		f = <-pool
		defer func() { pool <- f }()
	}
	buf := make([]byte, 8+int(r.Len))
	if _, err := f.ReadAt(buf, r.Off); err != nil {
		return nil, err
	}
	fs.reads.Add(1)
	fs.readBytes.Add(int64(len(buf)))
	if binary.BigEndian.Uint32(buf) != r.Len {
		return nil, fmt.Errorf("fileStore: no frame of %d bytes at %d", r.Len, r.Off)
	}
	if crc32.Checksum(buf[:4+r.Len], castagnoli) != binary.BigEndian.Uint32(buf[4+r.Len:]) {
		return nil, fmt.Errorf("fileStore: frame at %d is damaged", r.Off)
	}
	block := buf[4 : 4+r.Len]
	if fs.samp != nil {
		fs.samp.read(block)
	}
	return block, nil
}

// Append writes every block in one write, as state.Log does.
func (fs *fileStore) Append(blocks [][]byte) ([]Ref, error) {
	fs.mu.Lock()
	n := 0
	for _, b := range blocks {
		n += 8 + len(b)
	}
	buf := make([]byte, 0, n)
	refs := make([]Ref, len(blocks))
	for i, b := range blocks {
		at := len(buf)
		refs[i] = Ref{Off: fs.size + int64(at), Len: uint32(len(b))}
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
		buf = binary.BigEndian.AppendUint32(buf, crc32.Checksum(buf[at:], castagnoli))
	}
	_, err := fs.f.WriteAt(buf, fs.size)
	if err == nil {
		fs.size += int64(len(buf))
		fs.blocks.Add(int64(len(blocks)))
	}
	fs.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if fs.samp != nil {
		fs.samp.append(len(blocks), n)
	}
	return refs, nil
}

func (fs *fileStore) Scan(fn func(r Ref, block []byte) error) error {
	fs.mu.RLock()
	f, size := fs.f, fs.size
	fs.mu.RUnlock()
	if fs.samp != nil {
		fs.samp.scan()
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, memHeader, size-memHeader), 1<<20)
	var head [4]byte
	for off := int64(memHeader); off < size; {
		if _, err := io.ReadFull(br, head[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(head[:])
		frame := make([]byte, 4+int(n)+4)
		copy(frame, head[:])
		if _, err := io.ReadFull(br, frame[4:]); err != nil {
			return err
		}
		fs.reads.Add(1)
		fs.readBytes.Add(int64(len(frame)))
		if crc32.Checksum(frame[:4+n], castagnoli) != binary.BigEndian.Uint32(frame[4+n:]) {
			return fmt.Errorf("fileStore: frame at %d is damaged", off)
		}
		if err := fn(Ref{Off: off, Len: n}, frame[4:4+n]); err != nil {
			return err
		}
		off += int64(len(frame))
	}
	return nil
}

// reopen closes the file and opens it again, for reads from a newly opened
// file (layout section 8's history benchmarks).
func (fs *fileStore) reopen(tb testing.TB) {
	tb.Helper()
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if err := fs.f.Close(); err != nil {
		tb.Fatal(err)
	}
	f, err := os.OpenFile(fs.path, os.O_RDWR, 0)
	if err != nil {
		tb.Fatal(err)
	}
	fs.f = f
}

// length returns the store's length, as a cache key's StoreLen records it.
func (fs *fileStore) length() int64 {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.size
}

// useHandles makes reads take turns over n handles of the file, f and n-1
// more opened to read, each read taking one that no other read holds (the
// engine's "few read handles", layout section 4); for n of 1, reads go
// through f at once, as before. It returns the function that closes the
// handles it opened and goes back to f alone. No read may be in progress
// across either call, and reopen may not run between them.
func (fs *fileStore) useHandles(tb testing.TB, n int) (undo func()) {
	tb.Helper()
	if n <= 1 {
		return func() {}
	}
	pool := make(chan *os.File, n)
	extra := make([]*os.File, n-1)
	for i := range extra {
		f, err := os.Open(fs.path)
		if err != nil {
			tb.Fatal(err)
		}
		extra[i] = f
		pool <- f
	}
	fs.mu.Lock()
	pool <- fs.f
	fs.pool = pool
	fs.mu.Unlock()
	return func() {
		fs.mu.Lock()
		fs.pool = nil
		fs.mu.Unlock()
		for _, f := range extra {
			if err := f.Close(); err != nil {
				tb.Error(err)
			}
		}
	}
}

// meetReads makes each read, until two have been in flight at once, wait
// for another to be in flight too, for up to meetWait (meeting); stop ends
// the meeting's hold on reads.
func (fs *fileStore) meetReads() (m *meeting, stop func()) {
	m = &meeting{done: make(chan struct{})}
	fs.mu.Lock()
	fs.meet = m
	fs.mu.Unlock()
	return m, func() {
		fs.mu.Lock()
		fs.meet = nil
		fs.mu.Unlock()
	}
}

// meetWait is how long a read waits, alone in flight, for another.
const meetWait = 10 * time.Second

// meeting holds Store reads until two are in flight at once, so that a
// benchmark of concurrent readers can check that their reads of the
// Store overlap (BenchmarkTreeHistory's Concurrent cases): met says two
// were. A read that waits meetWait alone ends the meeting unmet, so reads
// that never overlap fail the check without waiting each in turn.
type meeting struct {
	met  atomic.Bool
	once sync.Once
	done chan struct{}
}

// arrive is called by a read when inFlight reads, itself included, are in
// progress.
func (m *meeting) arrive(inFlight int64) {
	if inFlight >= 2 {
		m.met.Store(true)
		m.once.Do(func() { close(m.done) })
		return
	}
	t := time.NewTimer(meetWait)
	defer t.Stop()
	select {
	case <-m.done:
	case <-t.C:
		m.once.Do(func() { close(m.done) })
	}
}

// The runtime/metrics names the benchmarks read [checked: go doc
// runtime/metrics, Go 1.26.0].
const (
	metricLive     = "/gc/heap/live:bytes"
	metricTotal    = "/memory/classes/total:bytes"
	metricReleased = "/memory/classes/heap/released:bytes"
)

func readMetrics(names ...string) []uint64 {
	s := make([]metrics.Sample, len(names))
	for i, n := range names {
		s[i].Name = n
	}
	metrics.Read(s)
	out := make([]uint64, len(s))
	for i := range s {
		out[i] = s[i].Value.Uint64()
	}
	return out
}

// liveAfterGC collects and returns the live heap: what the collection just
// marked live.
func liveAfterGC() uint64 {
	runtime.GC()
	return readMetrics(metricLive)[0]
}

// memPoint is the memory of the process at one moment, after a collection
// and debug.FreeOSMemory (layout section 1 and condition LR-21): the live
// heap, and the process's memory, which is every class of memory the
// runtime has from the system less what it has given back; outside says
// where the difference is.
type memPoint struct {
	live, proc uint64
	outside    string
}

// The classes of memory outside the live heap that measure reports
// [checked: go doc runtime/metrics, Go 1.26.0].
var outsideClasses = []struct{ name, metric string }{
	{"heap objects not live", "/memory/classes/heap/objects:bytes"},
	{"heap unused", "/memory/classes/heap/unused:bytes"},
	{"heap free", "/memory/classes/heap/free:bytes"},
	{"stacks", "/memory/classes/heap/stacks:bytes"},
	{"OS stacks", "/memory/classes/os-stacks:bytes"},
	{"metadata", "/memory/classes/metadata/other:bytes"},
	{"mcache", "/memory/classes/metadata/mcache/inuse:bytes"},
	{"mspan", "/memory/classes/metadata/mspan/inuse:bytes"},
	{"profiling", "/memory/classes/profiling/buckets:bytes"},
	{"other", "/memory/classes/other:bytes"},
}

func measure() memPoint {
	runtime.GC()
	debug.FreeOSMemory()
	names := []string{metricLive, metricTotal, metricReleased}
	for _, c := range outsideClasses {
		names = append(names, c.metric)
	}
	m := readMetrics(names...)
	p := memPoint{live: m[0], proc: m[1] - m[2]}
	var parts []string
	for i, c := range outsideClasses {
		v := m[3+i]
		if i == 0 {
			v -= min(v, p.live)
		}
		parts = append(parts, fmt.Sprintf("%s %.2f", c.name, float64(v)/(1<<20)))
	}
	p.outside = strings.Join(parts, ", ") + " MiB"
	return p
}

// peakValues is what some samples of one phase saw. A sample collects,
// then reads the heap's objects (/memory/classes/heap/objects:bytes): once
// runtime.GC returns, its sweep is done, so they are the objects the
// collection marked and those allocated since. The live heap the
// collection reports (/gc/heap/live:bytes) is no measure here: while the
// tree allocated during a collection, it read up to 20 MiB above the heap's
// objects [measured on this machine with Go 1.26.0; gctrace showed lines
// such as "67->67->89 MB", a marked heap above the whole heap]. What the
// tree allocates while the collection runs counts too, though some of it
// is garbage by then, so the heap's objects less what was allocated while
// the collection ran is a floor under what was live when it began: a
// sample brackets the live heap [judgement: the bracket a sample taken
// beside the tree, by another goroutine, can give]. A sample taken inside a
// Store call, or by the tree's own hook (peakHook), runs while the tree
// waits for it, so its two values agree. A recorder that releases also
// reads, after debug.FreeOSMemory, the process's memory as memPoint's proc
// counts it, bracketed the same way by what was allocated during the
// sample: the memory benchmark fails on procFloor (M2 design 13.2, question
// 6) and reports the heap's objects beside it.
type peakValues struct {
	proc, procFloor           uint64 // the process's memory, when the recorder releases
	procLabel, procFloorLabel string
	live, floor               uint64 // the heap's objects
	liveLabel, floorLabel     string
	samples                   int
}

// add counts one sample, labelled label, in v.
func (v *peakValues) add(label string, live, floor, proc, procFloor uint64, release bool) {
	v.samples++
	if live > v.live {
		v.live, v.liveLabel = live, label
	}
	if floor > v.floor {
		v.floor, v.floorLabel = floor, label
	}
	if release {
		if proc > v.proc {
			v.proc, v.procLabel = proc, label
		}
		if procFloor > v.procFloor {
			v.procFloor, v.procFloorLabel = procFloor, label
		}
	}
}

// peak is what one phase's samples saw: all of them, and apart, those the
// tree's hook took (condition LR-15) and the others, so a report can say
// whether the hook raised the phase's peak.
type peak struct {
	peakValues
	hook, other peakValues
	calls       [peakPoints]int // the hook's calls at each of its places
	points      [peakPoints]int // the hook's samples at each of its places
}

// String names a place where the tree calls peakHook, as a sample's label.
func (at peakPoint) String() string {
	switch at {
	case peakSlowPath:
		return "the slow path, a chain decoded and derived from"
	case peakFinish:
		return "Finish, the largest node derived"
	case peakMerge:
		return "Merge, before it returns"
	case peakSpill:
		return "Spill, blocks built for the Store"
	}
	return fmt.Sprintf("peakPoint(%d)", int(at))
}

// peakRecorder keeps, per phase, the largest heap's objects sampled, and
// the largest process's memory when it releases: by the Store's calls
// inside the tree's calls, by the benchmark between calls while the
// previous snapshot and the input stay reachable, by a goroutine that
// samples every few milliseconds, which catches what no Store call sees,
// such as a node's derivation or the placement steps, and by the tree
// itself through peakHook, while its own transients are alive (condition
// LR-15).
type peakRecorder struct {
	release bool
	mu      sync.Mutex
	phase   string
	order   []string
	peaks   map[string]*peak
	// mergeEvery: the hook samples at Merge's place only at every
	// mergeEvery-th call of the phase (hookMergesEvery).
	mergeEvery int
}

func newPeakRecorder(release bool) *peakRecorder {
	return &peakRecorder{release: release, peaks: make(map[string]*peak)}
}

// setPhase names the phase the next samples count for.
func (p *peakRecorder) setPhase(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase, p.mergeEvery = name, 1
	if p.peaks[name] == nil {
		p.peaks[name] = &peak{}
		p.order = append(p.order, name)
	}
}

// metricAllocs is the heap allocated since the process began, and
// metricObjects the heap's objects, live or not yet swept [checked: go doc
// runtime/metrics, Go 1.26.0].
const (
	metricAllocs  = "/gc/heap/allocs:bytes"
	metricObjects = "/memory/classes/heap/objects:bytes"
)

// sample collects and records for the phase the heap's objects, with the
// floor under them; a recorder that releases first hands back to the system
// every page it can (debug.FreeOSMemory, which collects too) and also
// records the process's memory, with the floor under it.
func (p *peakRecorder) sample(label string) { p.record(label, -1) }

// hookSample counts a call of the tree's hook at place at and samples as
// sample does, at Merge's place only at every mergeEvery-th call of the
// phase.
func (p *peakRecorder) hookSample(at peakPoint) {
	p.mu.Lock()
	pk := p.peaks[p.phase]
	skip := pk == nil
	if pk != nil {
		pk.calls[at]++
		skip = at == peakMerge && p.mergeEvery > 1 && pk.calls[at]%p.mergeEvery != 0
	}
	p.mu.Unlock()
	if !skip {
		p.record("inside the tree: "+at.String(), at)
	}
}

// hookTree sets peakHook to sample on p at each place the tree calls it
// (condition LR-15), and returns the function that unsets it. The tree
// calls it on the goroutine that called the tree, which waits while the
// sample is taken, with the transient of that place alive.
func (p *peakRecorder) hookTree() (stop func()) {
	peakHook = p.hookSample
	return func() { peakHook = nil }
}

// hookMergesEvery makes the hook sample at Merge's place only at every n-th
// call of the phase, until the next setPhase, which samples every call
// again. A sample collects and hands memory back to the system, and one at
// each of thousands of merges leaves the process with fewer free pages than
// one that collects as the agent does, which lowers the steady points and,
// through the margin, raises the limit (BenchmarkTreeMemoryAt200k).
func (p *peakRecorder) hookMergesEvery(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mergeEvery = n
}

// record takes one sample, the hook's at place at, or another's when at is
// negative.
func (p *peakRecorder) record(label string, at peakPoint) {
	a0 := readMetrics(metricAllocs)[0]
	if p.release {
		debug.FreeOSMemory()
	} else {
		runtime.GC()
	}
	m := readMetrics(metricObjects, metricAllocs, metricTotal, metricReleased)
	live, during, proc := m[0], m[1]-a0, m[2]-m[3]
	floor := live - min(live, during)
	procFloor := proc - min(proc, during)
	p.mu.Lock()
	defer p.mu.Unlock()
	pk := p.peaks[p.phase]
	if pk == nil {
		return
	}
	pk.add(label, live, floor, proc, procFloor, p.release)
	if at >= 0 {
		pk.hook.add(label, live, floor, proc, procFloor, p.release)
		pk.points[at]++
	} else {
		pk.other.add(label, live, floor, proc, procFloor, p.release)
	}
}

// every samples on its own goroutine every d until the returned function
// is called.
func (p *peakRecorder) every(d time.Duration) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p.sample("between Store calls (sampler goroutine)")
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// storeSampler samples inside the Store's calls (condition LR-15): at each
// Append (the Builder's flush, Spill's batches), at each Scan, at the end
// of a chain of at least longChain blocks (the slow path, once the chain is
// read), and at the first read of every chain whose number is a multiple of
// chainEvery, and of the second chain (Finish, after the largest node).
type storeSampler struct {
	rec        *peakRecorder
	longChain  int
	chainEvery int

	mu     sync.Mutex
	last   format.NodeID
	blocks int // blocks of the chain being read
	chains int // chains begun
}

func (ss *storeSampler) read(block []byte) {
	if len(block) < blockPrevAt+8 {
		return
	}
	node := format.NodeID(block[blockPrevAt-16 : blockPrevAt])
	ss.mu.Lock()
	label := ""
	if ss.chains == 0 || node != ss.last {
		ss.chains++
		ss.blocks = 0
		if ss.chains == 2 || ss.chainEvery > 0 && ss.chains%ss.chainEvery == 0 {
			label = fmt.Sprintf("first read of chain %d", ss.chains)
		}
	}
	ss.last = node
	ss.blocks++
	if binary.BigEndian.Uint64(block[blockPrevAt:]) == 0 && ss.longChain > 0 && ss.blocks >= ss.longChain {
		label = fmt.Sprintf("last block of a chain of %d blocks", ss.blocks)
	}
	ss.mu.Unlock()
	if label != "" {
		ss.rec.sample("inside a Store read: " + label)
	}
}

func (ss *storeSampler) append(blocks, bytes int) {
	ss.rec.sample(fmt.Sprintf("inside a Store append of %d blocks, %d bytes", blocks, bytes))
}

func (ss *storeSampler) scan() { ss.rec.sample("inside a Store scan") }

// tableBytes is what one table of a snapshot holds.
type tableBytes struct {
	name  string
	bytes uint64
}

// snapshotTables returns what each table of s holds, from its pages, its
// index slots and, for the small tables, the live heap that a deep copy of
// them takes. It counts every page s points at, so pages that another
// snapshot shares count here too.
func snapshotTables(s *Snapshot) []tableBytes {
	pages := func(n int, row reflect.Type) uint64 { return uint64(n) * pageRows * uint64(row.Size()) }
	idx := func(xs ...*hashIndex) uint64 {
		var n uint64
		for _, x := range xs {
			for _, pg := range x.pages {
				if pg != nil {
					n += uint64(cap(pg.slots))*4 + uint64(reflect.TypeFor[idxPage]().Size())
				}
			}
		}
		return n
	}
	var bloomBytes uint64
	for _, pg := range s.bloom.pages {
		bloomBytes += uint64(cap(pg)) * 8
	}
	out := []tableBytes{
		{"node rows", pages(len(s.nodes.raw.pages), reflect.TypeFor[nodeRow]())},
		{"hist", pages(len(s.hist.pages), reflect.TypeFor[uint64]())},
		{"head rows", pages(len(s.heads.pages), reflect.TypeFor[headRow]())},
		{"content blocks", pages(len(s.crefs.pages), reflect.TypeFor[uint64]())},
		{"chunk rows", pages(len(s.chunks.pages), reflect.TypeFor[chunkRow]())},
		{"chunk places", pages(s.cplace.made(), reflect.TypeFor[uint32]())},
		{"object rows", pages(len(s.objects.pages), reflect.TypeFor[[16]byte]())},
		{"segment rows", pages(len(s.segs.pages), reflect.TypeFor[segRow]())},
		{"name arena", uint64(len(s.names.pages)) * uint64(reflect.TypeFor[arenaPage]().Size())},
		{"folder index", uint64(len(s.folders.pages)) * uint64(reflect.TypeFor[folderPage]().Size())},
		{"deleted nodes out of memory", uint64(len(s.deleted.pages)) * uint64(reflect.TypeFor[deletedPage]().Size())},
		{"hash indexes", idx(&s.nodeIdx, &s.headIdx, &s.chunkIdx, &s.segIdx, &s.objIdx)},
		{"Bloom filter", bloomBytes},
		{"overlay", uint64(len(s.ov.log.pages))*uint64(reflect.TypeFor[logPage]().Size()) + pages(len(s.ov.blocks.pages), reflect.TypeFor[ovBlock]())},
		{"small tables", smallTablesBytes(s.small)},
	}
	return out
}

// smallTablesBytes returns the live heap a deep copy of t takes: its Go
// maps and slices, which no page count gives.
func smallTablesBytes(t *smallTables) uint64 {
	before := liveAfterGC()
	c := &smallTables{
		tags: slices.Clone(t.tags), tagAt: maps.Clone(t.tagAt), labels: slices.Clone(t.labels),
		labelAt: maps.Clone(t.labelAt), keys: slices.Clone(t.keys), keyAt: maps.Clone(t.keyAt),
		kept: maps.Clone(t.kept), moveSrc: maps.Clone(t.moveSrc), release: maps.Clone(t.release),
		freeHeads: slices.Clone(t.freeHeads), freeLens: slices.Clone(t.freeLens), freeTail: t.freeTail,
	}
	for i, l := range c.labels {
		c.labels[i] = string([]byte(l))
	}
	deep := func(m map[uint32][]namedID) map[uint32][]namedID {
		out := make(map[uint32][]namedID, len(m))
		for k, v := range m {
			out[k] = slices.Clone(v)
		}
		return out
	}
	c.pending, c.waiting = deep(t.pending), deep(t.waiting)
	c.freeChunks = make(map[uint32][]uint32, len(t.freeChunks))
	for k, v := range t.freeChunks {
		c.freeChunks[k] = slices.Clone(v)
	}
	c.refused = cloneRefused(t.refused)
	c.refusedBy, c.refusedNames = refusedByNode(c.refused)
	after := liveAfterGC()
	runtime.KeepAlive(c)
	if after < before {
		return 0
	}
	return after - before
}

// TestMemoryMeasureCountsTheProcess checks that the memory benchmark fails
// on the measure the owner chose (M2 design 13.2, question 6): the memory
// the operating system shows for the process after it hands back what it
// no longer uses, not only the live heap. A goroutine's stack is memory of
// the process outside the live heap, so a stack of about 30 MiB, alive
// while the benchmark measures, must raise the quantity it checks, at a
// steady point and in a peak sample, by at least 24 MiB, while the live
// heap rises by less than 4 MiB.
// Break it by: make memRun.m2 count the live heap above its baseline, as
// the benchmark did before the owner's answer; or make peakRecorder.record
// keep the heap's objects as the value the run fails on.
func TestMemoryMeasureCountsTheProcess(t *testing.T) {
	r := &memRun{base: measure()}
	rec := newPeakRecorder(true)
	rec.setPhase("a deep stack")
	ready, done, finished := make(chan struct{}), make(chan struct{}), make(chan byte)
	go func() { finished <- deepStack(480, ready, done) }()
	<-ready
	p := measure()
	rec.sample("the stack alive")
	close(done)
	<-finished
	const atLeast, under = 24 << 20, 4 << 20
	if rise := r.m2(p) - r.m2(r.base); rise < atLeast {
		t.Errorf("at a steady point the checked quantity rose %s with a 30 MiB stack alive, want at least %s", smib(rise), mib(atLeast))
	}
	pk := rec.peaks["a deep stack"]
	if rise := int64(pk.procFloor) - int64(r.base.proc); rise < atLeast {
		t.Errorf("in a peak sample the checked floor rose %s above the baseline with a 30 MiB stack alive, want at least %s", smib(rise), mib(atLeast))
	}
	if rise := int64(p.live) - int64(r.base.live); rise >= under {
		t.Errorf("the live heap rose %s, want less than %s: a stack is not live heap", smib(rise), mib(under))
	}
}

// TestMemoryPeakHookIsChecked checks that the memory benchmark samples
// inside the tree's own calls through peakHook, on the measure it fails on,
// and checks those samples as it checks its other peaks (condition LR-15).
// With a file's 260,000 versions in the Store, a version that arrives late
// sends the node down the slow path, whose rows, in their working form
// (condition LR-17), and what is derived from them, about 16 MiB, are alive
// only inside Merge, where no sample taken between calls can see them: the
// phase's peak must stand at least 8 MiB above the process's memory once
// Merge has returned, and with the seen set's arithmetic set so that a
// peak 4 MiB above that point is over the limit, the run's check must fail
// on the phase.
// The file held 100,000 versions until commit 935eb3e grew it to 260,000,
// after the working form of LR-17 shrank the slow path's memory: with
// 100,000 the phase's peak stands only 6.3 to 6.8 MiB above the process's
// memory once Merge has returned, under the bar of 8 MiB, which did not
// change. With 260,000 the bar still tells a working hook from a broken
// one: the peak stands 15.8 to 16.4 MiB above it with the hook in place,
// 0.36 MiB with the slow path's call moved after its working set is let
// go, and the phase has no sample with peakHook left nil [measured on
// 2026-12-12 at commit d77e245, Apple M4 Max, without the race detector].
// Break it by: in peakRecorder.hookTree, leave peakHook nil.
func TestMemoryPeakHookIsChecked(t *testing.T) {
	// The file's versions go to the Builder a part at a time, so that the
	// test holds no more of them than a part.
	const versions, part = 260000, 10000
	st := createFileStore(t, filepath.Join(t.TempDir(), "tree.store-1"))
	bld := NewBuilder(st)
	var late Entry
	for lo := 0; lo < versions; lo += part {
		year, l := autosavedRange(nid(0x61), lo, min(lo+part, versions), 10)
		if lo == 0 {
			late = l
		}
		if err := bld.Add(year); err != nil {
			t.Fatal(err)
		}
	}
	s, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const phase = "a late version of a file of 260,000 versions"
	r := &memRun{y: benchYear{name: "hook", checked: true}, rec: newPeakRecorder(true), failing: map[string]bool{phase: true}}
	stop := r.rec.hookTree()
	t.Cleanup(stop)
	r.rec.setPhase(phase)
	next, _, err := Merge(s, Input{Add: []Entry{late}})
	if err != nil {
		t.Fatal(err)
	}
	stop()
	r.base = measure()
	runtime.KeepAlive(s)
	runtime.KeepAlive(next)
	pk := r.rec.peaks[phase]
	const atLeast, over = 8 << 20, 4 << 20
	rise := int64(pk.procFloor) - int64(r.base.proc)
	t.Logf("the phase's peak stands %s above the process's memory once Merge has returned, at %s; the hook's samples by place: %v", smib(rise), pk.procFloorLabel, pk.points)
	if rise < atLeast {
		t.Fatalf("the phase's peak, from %d samples, stands %s above the process's memory once Merge has returned, want at least %s", pk.samples, smib(rise), mib(atLeast))
	}
	r.seen = benchShare - benchItem11 - over
	r.report(st)
	if !slices.ContainsFunc(r.rep.Failures, func(f string) bool { return strings.HasPrefix(f, "peak of "+phase+":") }) {
		t.Fatalf("the run's check did not fail on the phase's peak, over its limit; it failed on %q", r.rep.Failures)
	}
}

// deepStack recurses through n frames of 64 KiB each, then closes ready and
// waits for done, so that its goroutine's stack holds about n times 64 KiB.
//
//go:noinline
func deepStack(n int, ready, done chan struct{}) byte {
	var pad [64 << 10]byte
	pad[n%len(pad)] = byte(n)
	if n == 0 {
		close(ready)
		<-done
		return pad[0]
	}
	return deepStack(n-1, ready, done) + pad[len(pad)-1-n%len(pad)]
}
