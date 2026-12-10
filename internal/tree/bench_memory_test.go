// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// What the memory benchmark counts and checks (layout sections 1, 2.3 and
// 8, conditions LR-14, LR-16, LR-21 and LR-23; design 9.5 and its notes).
const (
	// benchShare is M2's share of the agent's 150 MiB: 150 less M3's 44
	// MiB and the inline-table cache's 8 MiB [judgement there].
	benchShare = 98 << 20
	// benchSeenRow is the seen set's row and index entry per merged
	// segment, counted as arithmetic until slice 4 measures it: the 88-byte
	// row LR-16 asks of slice 4 and 8 bytes of index.
	benchSeenRow = 96
	// benchItem11 is item 11 of layout 2.3 (refused facts, anchors, key
	// files, timers, own segment ids), counted as arithmetic (LR-23).
	benchItem11 = 3 << 19 // 1.5 MiB
	// benchOverlayCap is the overlay's cap, above which the engine spills
	// (layout 2.2).
	benchOverlayCap = 4 << 20
	// benchCatchUp is Open's catch-up and the held snapshot's arrival, in
	// records; benchStep is a catch-up step (layout 5 and section 8).
	benchCatchUp = 10000
	benchStep    = 16
	// benchLateEvery: one segment in this many arrives after the one that
	// follows it, in the session [judgement].
	benchLateEvery = 50
	// benchSampleEvery is the sampler goroutine's period [judgement].
	benchSampleEvery = 10 * time.Millisecond
)

// memRun is one run of BenchmarkTreeMemoryAt200k: what it measured, and
// the checks that failed.
type memRun struct {
	b        *testing.B
	y        benchYear
	plan     benchPlan
	base     memPoint
	seen     uint64 // the seen set's arithmetic
	rec      *peakRecorder
	steady   []steadyPoint
	failing  map[string]bool // the phases whose peaks the run fails on
	lines    []string        // the report
	failures []string
}

// steadyPoint is the memory at a moment with one snapshot alive.
type steadyPoint struct {
	label  string
	m      memPoint
	tables []tableBytes
	check  bool // the run fails when it is over the share
}

func (r *memRun) logf(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

// mib writes n bytes in MiB.
func mib(n uint64) string { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }

// smib writes a signed number of bytes in MiB.
func smib(n int64) string { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }

// steadyAt measures the process with s the only snapshot alive.
func (r *memRun) steadyAt(label string, s *Snapshot, check bool) {
	p := steadyPoint{label: label, m: measure(), check: check}
	if s != nil {
		p.tables = snapshotTables(s)
	}
	runtime.KeepAlive(s)
	r.steady = append(r.steady, p)
}

// m2 returns M2's memory for a live heap: the heap less the baseline, plus
// the seen set and item 11 as arithmetic.
func (r *memRun) m2(live uint64) int64 {
	return int64(live) - int64(r.base.live) + int64(r.seen) + benchItem11
}

// BenchmarkTreeMemoryAt200k is the tree's part of design 9.5's memory
// benchmark (layout section 8, decision L-14, with conditions LR-4,
// LR-13 to LR-15 and LR-21 to LR-24). For each case of benchYears it
// streams a year of records from the workload generator into a Builder
// over a temporary-file store (Open without a cache), encodes the snapshot
// and decodes it again (Open with the cache), and reports the live heap
// less a baseline taken before the build, with the seen set and item 11
// of layout 2.3 added as arithmetic, beside the sum over the snapshot's
// tables and the process's memory after debug.FreeOSMemory. A full case
// then runs Open's catch-up of 10,000 records in steps of 16; one older
// snapshot held through a 10,000-record arrival merged in one call; a
// session of merges, with late arrivals, until the overlay reaches its 4
// MiB cap; a spill while the published snapshot is held; and a rebuild
// while the published snapshot is held. Peaks are sampled while their
// transients are alive: inside the Store's calls, between the tree's calls
// with the snapshot before them and their input held, and every 10 ms by a
// goroutine; a sample brackets the live heap between a floor and its
// highest value (see peak). It fails when M2 after either Open, after the
// catch-up, after the session or after the spill, or the floor of the peak
// of the Builder, the catch-up, the session or the spill, passes 98 MiB
// less the margin it measures outside the live heap; the held snapshot and
// the rebuild in a session are reported only. Run it with -run '^$' -bench
// BenchmarkTreeMemoryAt200k -benchtime 1x -timeout 0 -v.
// Break it by: in runMemory, keep every segment the generator gives in a
// slice that lives to the end of the case; the case of 0.5 million
// versions then passes the share at every measure.
func BenchmarkTreeMemoryAt200k(b *testing.B) {
	for _, y := range benchYears {
		b.Run(y.name, func(b *testing.B) {
			for range b.N {
				runMemory(b, y)
			}
		})
	}
}

// runMemory runs one case once.
func runMemory(b *testing.B, y benchYear) {
	dir := b.TempDir()
	rec := newPeakRecorder()
	r := &memRun{b: b, y: y, plan: y.plan(), rec: rec, failing: make(map[string]bool)}
	st := createFileStore(b, filepath.Join(dir, "tree.store-1"))
	st.samp = &storeSampler{rec: rec, longChain: 16}
	gen := newBenchGen(y, 1)
	r.base = measure()
	r.seen = uint64(r.plan.segments) * benchSeenRow
	r.logf("case %s: %d folders, %d live files, %d deleted, %d autosaves, %d edits, %d renames; %d segments (%d imports, %d of temporary files, %d autosaves, %d of edits and renames); %d versions",
		y.name, y.folders, y.files, y.deleted, y.autosaves, y.edits, y.renames, r.plan.segments, r.plan.importSegs, r.plan.tempSegs, y.autosaves, r.plan.ordinarySegs, r.plan.versions)
	r.logf("baseline before the build, the generator's state allocated: live heap %s, process %s", mib(r.base.live), mib(r.base.proc))

	// Open without a cache: the Builder (layout section 5).
	start := time.Now()
	r.failing["Builder: Add"], r.failing["Builder: Finish"] = true, true
	rec.setPhase("Builder: Add")
	stop := rec.every(benchSampleEvery)
	bld := NewBuilder(st)
	records, segments := 0, 0
	for seg, ok := gen.next(); ok; seg, ok = gen.next() {
		if err := bld.Add(seg); err != nil {
			b.Fatalf("Add: %v", err)
		}
		records += len(seg)
		segments++
	}
	rec.sample("after the last Add, the buffer alive")
	addTime := time.Since(start)
	rec.setPhase("Builder: Finish")
	st.samp.chainEvery = 10000
	s, err := bld.Finish(nil, nil)
	stop()
	st.samp.chainEvery = 0
	if err != nil {
		b.Fatalf("Finish: %v", err)
	}
	bld = nil
	buildTime := time.Since(start)
	r.logf("built: %d records in %d segments; Add %v, Finish %v; store %d bytes", records, segments, addTime.Round(time.Millisecond), (buildTime - addTime).Round(time.Millisecond), st.length())
	r.steadyAt("after Open without a cache (the Builder's snapshot)", s, true)

	// Open with the cache: encode, drop the snapshot, decode.
	key := CacheKey{StoreGen: [16]byte{0x47, 3}, StoreLen: st.length(), Profile: 1, Unicode: "bench"}
	for n := range segments {
		key.Segments = append(key.Segments, benchSegmentID(n))
	}
	slices.SortFunc(key.Segments, func(a, c wire.ObjectID) int { return bytes.Compare(a[:], c[:]) })
	cachePath := filepath.Join(dir, "tree.cache")
	start = time.Now()
	cacheSize := writeCache(b, cachePath, s, key)
	encodeTime := time.Since(start)
	s, key.Segments = nil, nil
	start = time.Now()
	s = readCache(b, cachePath, cacheSize, st)
	decodeTime := time.Since(start)
	r.logf("cache: %d bytes; Encode %v, Decode %v", cacheSize, encodeTime.Round(time.Millisecond), decodeTime.Round(time.Millisecond))
	r.steadyAt("after Open with the cache (decoded)", s, true)

	if y.full {
		s = r.session(gen, st, s)
	}
	r.report(st)
	runtime.KeepAlive(s)
	runtime.KeepAlive(gen)
}

// writeCache encodes s under key to path and returns its size.
func writeCache(b *testing.B, path string, s *Snapshot, key CacheKey) int64 {
	b.Helper()
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if err := s.Encode(w, key); err != nil {
		b.Fatalf("Encode: %v", err)
	}
	if err := w.Flush(); err != nil {
		b.Fatal(err)
	}
	fi, err := f.Stat()
	if err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return fi.Size()
}

// readCache decodes the cache at path over st.
func readCache(b *testing.B, path string, size int64, st Store) *Snapshot {
	b.Helper()
	f, err := os.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	s, _, err := Decode(f, size, st)
	if err != nil {
		b.Fatalf("Decode: %v", err)
	}
	return s
}

// records returns at least n records of whole segments from gen, after
// the year.
func records(gen *benchGen, n int) [][]Entry {
	var segs [][]Entry
	for got := 0; got < n; {
		seg, _ := gen.next()
		segs = append(segs, seg)
		got += len(seg)
	}
	return segs
}

// session runs the full sequence after Open and returns the snapshot it
// ends with.
func (r *memRun) session(gen *benchGen, st *fileStore, s *Snapshot) *Snapshot {
	b, rec := r.b, r.rec
	gen.afterYear = true
	merge := func(prev *Snapshot, add []Entry) *Snapshot {
		next, _, err := Merge(prev, Input{Add: add})
		if err != nil {
			b.Fatalf("Merge: %v", err)
		}
		return next
	}

	// Open's catch-up: 10,000 records in steps of 16, each sampled with
	// the snapshot before it and its input alive (LR-15).
	start := time.Now()
	r.failing["Open's catch-up, steps of 16"] = true
	rec.setPhase("Open's catch-up, steps of 16")
	stop := rec.every(benchSampleEvery)
	// The records come a segment at a time, as Open reads them, so only
	// the segment being merged is held besides the step.
	var pending []Entry
	steps := 0
	for merged := 0; merged < benchCatchUp || len(pending) > 0; {
		for len(pending) < benchStep && merged+len(pending) < benchCatchUp {
			seg, _ := gen.next()
			pending = append(pending, seg...)
		}
		k := min(benchStep, len(pending))
		step := pending[:k:k]
		pending = slices.Clone(pending[k:])
		prev := s
		s = merge(prev, step)
		merged += k
		if steps%25 == 0 {
			rec.sample("after a step, the snapshot before it and its input alive")
		}
		steps++
		runtime.KeepAlive(prev)
		runtime.KeepAlive(step)
	}
	stop()
	r.logf("Open's catch-up: %d steps of at most %d records in %v", steps, benchStep, time.Since(start).Round(time.Millisecond))
	r.steadyAt("after Open's catch-up of 10,000 records", s, true)

	// One older snapshot held through a 10,000-record arrival merged in
	// one call (section 8; condition LR-22), reported only.
	rec.setPhase("held: a 10,000-record arrival in one call")
	var arrival []Entry
	for _, seg := range records(gen, benchCatchUp) {
		arrival = append(arrival, seg...)
	}
	held := s
	s = merge(held, arrival)
	rec.sample("both snapshots alive")
	both := measure()
	runtime.KeepAlive(held)
	held, arrival = nil, nil
	alone := measure()
	r.logf("an older snapshot held through a 10,000-record arrival merged in one call adds %s (live heap %s with both, %s without the older one; reported only)",
		smib(int64(both.live)-int64(alone.live)), mib(both.live), mib(alone.live))

	// A session: merges, with late arrivals, until the overlay is at its
	// cap (LR-4, LR-23), sampled every 200 merges and by the sampler.
	start = time.Now()
	r.failing["session merges"] = true
	rec.setPhase("session merges")
	stop = rec.every(benchSampleEvery)
	reads0 := st.reads.Load()
	merges, late := 0, 0
	deliver := func(seg []Entry) {
		prev := s
		s = merge(prev, seg)
		merges++
		if merges%200 == 0 {
			rec.sample("after a merge, the snapshot before it and its input alive")
		}
		runtime.KeepAlive(prev)
		runtime.KeepAlive(seg)
	}
	var heldSeg, heldAuto []Entry
	autoLate := false
	for s.OverlayBytes() < benchOverlayCap {
		seg, _ := gen.next()
		isAuto := len(seg) == 1 && seg[0].Node == benchNodeID(r.y.folders)
		switch {
		case isAuto && !autoLate && s.OverlayBytes() > benchOverlayCap/2:
			// One version of the autosaved file arrives after the next one,
			// which names it: when it arrives, its node takes the slow path
			// and reads its whole chain (layout 3.1, 3.2).
			heldAuto, autoLate = seg, true
		case isAuto && heldAuto != nil:
			deliver(seg)
			deliver(heldAuto)
			heldAuto = nil
		case heldSeg == nil && gen.seg%benchLateEvery == 0:
			heldSeg = seg
		case heldSeg != nil:
			deliver(seg)
			deliver(heldSeg)
			heldSeg = nil
			late++
		default:
			deliver(seg)
		}
	}
	for _, rest := range [][]Entry{heldSeg, heldAuto} {
		if rest != nil {
			deliver(rest)
		}
	}
	stop()
	reads := st.reads.Load() - reads0
	r.logf("session: %d merges (%d late segments and one late version of the autosaved file) in %v; overlay %d bytes; %d Store reads, %.2f per merge",
		merges, late, time.Since(start).Round(time.Millisecond), s.OverlayBytes(), reads, float64(reads)/float64(merges))
	r.steadyAt("after a long session, the overlay at its cap, no decode since Open", s, true)

	// A spill while the published snapshot is held (LR-4), sampled inside
	// the Store's Append.
	start = time.Now()
	r.failing["Spill, the published snapshot held"] = true
	rec.setPhase("Spill, the published snapshot held")
	stop = rec.every(benchSampleEvery / 2)
	published := s
	s, err := published.Spill()
	stop()
	if err != nil {
		b.Fatalf("Spill: %v", err)
	}
	rec.sample("after Spill, the published snapshot still alive")
	runtime.KeepAlive(published)
	published = nil
	r.logf("spill: %v; store %d bytes", time.Since(start).Round(time.Millisecond), st.length())
	r.steadyAt("after the spill", s, true)

	// A rebuild while the published snapshot is held (LR-13), reported
	// only: a Builder of the same records over a new store generation.
	start = time.Now()
	rec.setPhase("rebuild while the published snapshot is held")
	stop = rec.every(benchSampleEvery)
	st2 := createFileStore(b, filepath.Join(filepath.Dir(st.path), "tree.store-2"))
	st2.samp = &storeSampler{rec: rec, chainEvery: 10000}
	again := newBenchGen(r.y, 1)
	bld := NewBuilder(st2)
	for n := 0; n < gen.seg; n++ {
		if n == r.plan.segments {
			again.afterYear = true
		}
		seg, _ := again.next()
		if err := bld.Add(seg); err != nil {
			b.Fatalf("Add: %v", err)
		}
	}
	rebuilt, err := bld.Finish(nil, nil)
	stop()
	if err != nil {
		b.Fatalf("Finish: %v", err)
	}
	if canonicalDigest(b, rebuilt) != canonicalDigest(b, s) {
		b.Fatal("the rebuild's tree listing differs from the merged snapshot's")
	}
	r.logf("rebuild while held: %v", time.Since(start).Round(time.Millisecond))
	runtime.KeepAlive(s)
	return s
}

// canonicalDigest returns the SHA-256 of s's tree listing, which at the
// year scale is tens of MB.
func canonicalDigest(b *testing.B, s *Snapshot) [32]byte {
	b.Helper()
	h := sha256.New()
	if err := s.Canonical(h); err != nil {
		b.Fatal(err)
	}
	return [32]byte(h.Sum(nil))
}

// report writes what the run measured and fails it where a check is over.
func (r *memRun) report(st *fileStore) {
	b := r.b
	// The margin: the most memory measured outside the live heap at a
	// steady point (LR-21) [judgement: the largest].
	var margin uint64
	for _, p := range r.steady {
		if p.m.proc > p.m.live && p.m.proc-p.m.live > margin {
			margin = p.m.proc - p.m.live
		}
	}
	limit := int64(benchShare) - int64(margin)
	r.logf("seen set as arithmetic: %d segments x %d bytes = %s; item 11: %s", r.plan.segments, benchSeenRow, mib(r.seen), mib(benchItem11))
	r.logf("margin, the process's memory outside the live heap at its largest: %s; limit 98 MiB less it: %s", mib(margin), smib(limit))
	var worst int64
	for _, p := range r.steady {
		m := r.m2(p.m.live)
		var sum uint64
		var parts []string
		for _, t := range p.tables {
			sum += t.bytes
			parts = append(parts, fmt.Sprintf("%s %s", t.name, mib(t.bytes)))
		}
		r.logf("%s: M2 %s (live heap %s, %s above the baseline); process %s, %s above its baseline; outside the live heap: %s",
			p.label, smib(m), mib(p.m.live), smib(int64(p.m.live)-int64(r.base.live)), mib(p.m.proc), smib(int64(p.m.proc)-int64(r.base.proc)), p.m.outside)
		if len(p.tables) > 0 {
			gap := int64(p.m.live) - int64(r.base.live) - int64(sum)
			r.logf("    tables %s, gap %s that no table holds: %s", mib(sum), smib(gap), strings.Join(parts, ", "))
		}
		if p.check {
			worst = max(worst, m)
			if m > limit {
				r.failures = append(r.failures, fmt.Sprintf("%s: M2 %s is over %s", p.label, smib(m), smib(limit)))
			}
		}
	}
	var worstPeak int64
	for _, name := range r.rec.order {
		pk := r.rec.peaks[name]
		high, low := r.m2(pk.live), r.m2(pk.floor)
		check := "reported only"
		if r.failing[name] {
			check = "checked"
			worstPeak = max(worstPeak, low)
			switch {
			case low > limit:
				r.failures = append(r.failures, fmt.Sprintf("peak of %s: M2 at least %s, over %s", name, smib(low), smib(limit)))
			case high > limit:
				check = "checked; the floor is under the limit, the highest sample over it"
			}
		}
		r.logf("peak of %s: M2 between %s and %s (heap objects after a collection: floor %s, at %s; highest %s, at %s; %d samples; %s)",
			name, smib(low), smib(high), mib(pk.floor), pk.floorLabel, mib(pk.live), pk.liveLabel, pk.samples, check)
	}
	b.ReportMetric(float64(worst)/(1<<20), "M2-MiB")
	b.ReportMetric(float64(worstPeak)/(1<<20), "M2peak-MiB")
	b.ReportMetric(float64(limit)/(1<<20), "limit-MiB")
	b.ReportMetric(float64(st.length())/1e6, "store-MB")
	b.ReportMetric(float64(r.plan.segments), "segments")
	b.Log("\n" + strings.Join(r.lines, "\n"))
	if len(r.failures) > 0 {
		b.Errorf("over M2's share:\n%s", strings.Join(r.failures, "\n"))
	}
}
