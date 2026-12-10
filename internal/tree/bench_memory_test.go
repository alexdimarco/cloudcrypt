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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// What the memory benchmark counts and checks (layout sections 1, 2.3 and
// 8, conditions LR-14, LR-16, LR-21 and LR-23; design 9.5 and its notes).
const (
	// benchShare is M2's share of the agent's 150 MiB: 150 less M3's 44
	// MiB and the inline-table cache's 8 MiB [judgement there].
	benchShare = 98 << 20
	// benchSeenRow is the seen set's row and index entry per merged
	// segment, counted as arithmetic until slice 4 builds and measures it:
	// 40 bytes of row and 8 of index [judgement]. The main Claude session's
	// decision D2 of 2026-12-10, answering LR-14's question, makes cut 2 of
	// layout section 8 slice 4's plan, so a seen row keeps in memory the
	// object id (the SHA-256's first 16 bytes, F-012) and the rest of LR-16's
	// 88-byte row without the other 16 bytes of the SHA-256 and the 32-byte
	// previous hash, which walks and the fork rule read from the seen/xx
	// files.
	benchSeenRow = 48
	// benchSeenRowLR16 is the row and index entry before decision D2: the
	// whole 88-byte row LR-16 asks of slice 4 and 8 bytes of index. The
	// report says what it would add.
	benchSeenRowLR16 = 96
	// benchItem11 is item 11 of layout 2.3 (refused facts, anchors, key
	// files, timers, own segment ids), counted as arithmetic (LR-23).
	benchItem11 = 3 << 19 // 1.5 MiB
	// benchOverlayCap is the overlay's cap, which the engine spills at once
	// a merge reaches it (layout 2.2; 1 MiB since cut 4 of layout section
	// 8).
	benchOverlayCap = OverlayCap
	// benchSessionBytes ends the session: Open's catch-up and the session
	// merge until the rows merged since Open, spilled or not, come to 4
	// MiB, the overlay's cap before cut 4, so that they merge the records
	// they merged before it, and the spills are the difference [judgement].
	benchSessionBytes = 4 << 20
	// benchCatchUp is Open's catch-up and the held snapshot's arrival, in
	// records; benchStep is a catch-up step (layout 5 and section 8).
	benchCatchUp = 10000
	benchStep    = 16
	// benchLateEvery: one segment in this many arrives after the one that
	// follows it, in the session [judgement].
	benchLateEvery = 50
	// benchSampleEvery is the sampler goroutine's period [judgement].
	benchSampleEvery = 10 * time.Millisecond
	// benchStepEvery and benchMergeEvery: the run samples between calls
	// once every benchStepEvery steps of the catch-up and once every
	// benchMergeEvery merges of the session, and the tree's hook samples
	// inside Merge at the same rate [judgement].
	benchStepEvery  = 25
	benchMergeEvery = 200
)

// The environment variables with which BenchmarkTreeMemoryAt200k runs one
// case in a process of its own: the case's name, and the file that process
// writes its report to.
const (
	memCaseEnv   = "CLOUDCRYPT_TREE_MEMORY_CASE"
	memReportEnv = "CLOUDCRYPT_TREE_MEMORY_REPORT"
)

// memRun is one run of BenchmarkTreeMemoryAt200k: what it measured, and
// the checks that failed.
type memRun struct {
	b       *testing.B
	y       benchYear
	plan    benchPlan
	base    memPoint
	seen    uint64 // the seen set's arithmetic
	rec     *peakRecorder
	steady  []steadyPoint
	failing map[string]bool // the phases of the kind whose peaks a checked case fails on
	rep     memReport
}

// memReport is what one case reports: its lines, its metrics and the
// checks that failed. A case run in a process of its own hands it to the
// process that started it as JSON.
type memReport struct {
	Lines    []string
	Metrics  []memMetric
	Failures []string
}

// memMetric is one of b.ReportMetric's pairs.
type memMetric struct {
	Value float64
	Unit  string
}

// finish reports rep through b, and fails b when a check failed.
func (rep *memReport) finish(b *testing.B) {
	for _, m := range rep.Metrics {
		b.ReportMetric(m.Value, m.Unit)
	}
	b.Log("\n" + strings.Join(rep.Lines, "\n"))
	if len(rep.Failures) > 0 {
		b.Errorf("over M2's share:\n%s", strings.Join(rep.Failures, "\n"))
	}
}

// steadyPoint is the memory at a moment with one snapshot alive.
type steadyPoint struct {
	label  string
	m      memPoint
	tables []tableBytes
	check  bool // of the kind a checked case fails on when it is over the share
}

func (r *memRun) logf(format string, args ...any) {
	r.rep.Lines = append(r.rep.Lines, fmt.Sprintf(format, args...))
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

// m2 returns M2's memory at p, the quantity the run fails on (M2 design
// 13.2, question 6): the process's memory less the baseline's, plus the
// seen set and item 11 as arithmetic.
func (r *memRun) m2(p memPoint) int64 {
	return int64(p.proc) - int64(r.base.proc) + int64(r.seen) + benchItem11
}

// m2live returns M2's memory at p by the live heap, which the run reports
// beside m2: the live heap less the baseline's, plus the same arithmetic.
func (r *memRun) m2live(p memPoint) int64 {
	return int64(p.live) - int64(r.base.live) + int64(r.seen) + benchItem11
}

// BenchmarkTreeMemoryAt200k is the tree's part of design 9.5's memory
// benchmark (layout section 8, decision L-14, with conditions LR-4, LR-13
// to LR-15 and LR-21 to LR-24).
//
// What it fails on is the owner's answer to question 6 (M2 design 13.2):
// the memory the operating system shows for the process after it hands
// back what it no longer uses, with its live data also reported. The run
// reads it as the runtime's own count after debug.FreeOSMemory: every byte
// the runtime has mapped read-write from the system less what it has handed
// back (/memory/classes/total:bytes less /memory/classes/heap/released:bytes
// [checked: go doc runtime/metrics, Go 1.26.0]). That count is read inside
// the process in microseconds, the same way on Linux, macOS and Windows, so
// a peak can be sampled while its transient is alive (LR-15); on macOS the
// system's own figure needs cgo, which decision 4 forbids, or another
// program. It leaves out the program's code and the system's libraries,
// which stay at the baseline, and it can read low on macOS: in one run of
// each failing case on an Apple M4 Max with macOS 26.7.3 [measured], the
// physical footprint that Activity Monitor shows, read with footprint(1),
// rose 0 to 15 MiB more than this count from the baseline to a steady
// point, most after Open's catch-up, while the resident size ps(1) shows
// rose 12 to 71 MiB more. In a scratch program, macOS went on counting
// pages the runtime handed back for the first time, and stopped once they
// had been used and handed back again [measured once].
//
// M2's memory is that count less the same count of a baseline taken before
// the tree is built, with the generator's state allocated, plus the seen
// set at 48 bytes per segment and item 11's 1.5 MiB (LR-23). The seen set
// is item 10 of layout 2.3 as the main Claude session's decision D2 of
// 2026-12-10 shrinks it: answering LR-14, D2 makes cut 2 of layout section
// 8 slice 4's plan, which keeps the seen rows' hashes in the seen/xx files
// (benchSeenRow). It stays arithmetic until slice 4 builds and measures it,
// and the report says what the 96 bytes before D2 would add. The live heap
// less its baseline, with the same arithmetic, is reported beside it, as is
// the sum over the snapshot's tables. The limit is M2's share of 98 MiB
// less the margin LR-21 asks for: the most memory measured outside the
// live heap at a steady point of the case.
//
// The cases it fails on are the design's own scale: 200,000 files in
// 20,000 folders (design 11.4; layout section 1) with one year of 100,000
// segments from three devices (the main design's 6.4, "one year of heavy
// use"; M2 design 9.2 and M2-D48, the target point), at 0.5 and at 1.2
// million versions, 3 and 10 records to a segment (M2 design 3.7, as
// corrected by M2R-11). Their workload agrees with itself (LR-24): at that
// segment rate M3's quiet window coalesces saves (design 6.4, 9.3), so each
// of the year's 90,000 autosaves rides in a segment of edits. The segment
// curve holds the 1.2 million year's records over 120,000 segments (one
// device at its budget, design 9.2), 200,000 and 360,000 (three devices at
// budget, M2-D48), runs the whole sequence at 360,000, and is reported
// only (LR-14). bench_gen_test.go states the workload.
//
// Each case runs in a process of its own, this test binary started again
// for it alone, since a process keeps what an earlier case left (the
// runtime's bookkeeping for its largest heap, free pages it could not hand
// back), which a baseline taken in the same process would hide. A case
// streams its year into a Builder over a temporary-file store (Open
// without a cache), encodes the snapshot and decodes it again (Open with
// the cache). A full case then runs Open's catch-up of 10,000 records in
// steps of 16; a session of merges, with late arrivals, until the rows
// merged since Open come to 4 MiB, the overlay's cap before cut 4 of
// layout section 8; a spill while the published snapshot is held; one
// older snapshot held through a 10,000-record arrival merged in one call;
// and a rebuild while the published snapshot is held. Whenever a step of
// the catch-up or a merge of the session brings the overlay to its cap of
// 1 MiB (OverlayCap), the run spills, as the engine does: in the session
// with the published snapshot held, at Open with nothing published, each
// spill sampled in the phase it falls in; the session ends just short of
// its fourth fill, so the spill that follows it empties an overlay at its
// cap. The last two are reported only, and run last, so that what they
// leave in the process counts against no check.
//
// Peaks are sampled while their transients are alive (LR-15): inside the
// tree's own calls, through its test-only hook (peakHook: in the slow path
// once a chain is decoded and derived from, in Finish once the largest node
// is derived, in Merge before it returns, and in Spill whenever blocks it
// built are about to go to the Store); inside the Store's calls; between
// the tree's calls with the snapshot before them and their input held; and
// every 10 ms by a goroutine. The hook samples at every call but Merge's,
// which it samples only in the 25th, 50th, ... step of the catch-up and the
// 200th, 400th, ... merge of the session, the rate at which the run
// samples between calls: in one run that sampled inside every merge
// [measured once, against one run without the hook, Apple M4 Max], the
// heap's free and unused pages at the steady points after the catch-up,
// the session and the spill fell by 4.1 to 8.5 MiB, and the margin by 6.1
// to 7.0 MiB, which raised the limit as much: a process that collects
// after every merge does not keep the memory one that collects as the
// agent does keeps. A sample hands memory back first and brackets the
// process's memory between a floor and its highest value (see
// peakValues). A checked case fails when M2 after either Open, after the
// catch-up, after the session or after the spill, or the floor of the peak
// of the Builder, the catch-up, the session or the spill, the hook's
// samples among the others, passes the limit; the report says what the
// hook's samples saw in each phase, and whether they raised its peak. Run
// it with -run '^$' -bench BenchmarkTreeMemoryAt200k -benchtime 1x
// -timeout 0 -v.
// Break it by: in runMemory, keep every segment the generator gives in a
// slice that lives to the end of the case; the case of 0.5 million versions
// then passes the share at every measure.
func BenchmarkTreeMemoryAt200k(b *testing.B) {
	for _, y := range benchYears {
		b.Run(y.name, func(b *testing.B) {
			for range b.N {
				var rep *memReport
				if os.Getenv(memCaseEnv) == y.name {
					rep = runMemory(b, y)
					saveReport(b, rep)
				} else {
					rep = runAlone(b, y)
				}
				rep.finish(b)
			}
		})
	}
}

// runAlone runs case y in a new process of this test binary and returns
// what it reported.
func runAlone(b *testing.B, y benchYear) *memReport {
	b.Helper()
	path := filepath.Join(b.TempDir(), "report.json")
	cmd := exec.Command(os.Args[0], "-test.run=^$",
		"-test.bench=^BenchmarkTreeMemoryAt200k$/^"+regexp.QuoteMeta(y.name)+"$",
		"-test.benchtime=1x", "-test.timeout=0")
	cmd.Env = append(os.Environ(), memCaseEnv+"="+y.name, memReportEnv+"="+path)
	out, err := cmd.CombinedOutput()
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		b.Fatalf("case %s ended without a report (%v):\n%s", y.name, err, out)
	}
	rep := new(memReport)
	if err := json.Unmarshal(data, rep); err != nil {
		b.Fatalf("case %s: its report does not decode: %v", y.name, err)
	}
	return rep
}

// saveReport writes rep where the process that started this one asked, if
// one did.
func saveReport(b *testing.B, rep *memReport) {
	b.Helper()
	path := os.Getenv(memReportEnv)
	if path == "" {
		return
	}
	data, err := json.Marshal(rep)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.Fatal(err)
	}
}

// runMemory runs one case once, in this process, and returns its report.
func runMemory(b *testing.B, y benchYear) *memReport {
	if err := y.agrees(); err != nil {
		b.Fatalf("case %s: %v", y.name, err)
	}
	dir := b.TempDir()
	rec := newPeakRecorder(true)
	stopHook := rec.hookTree()
	defer stopHook()
	r := &memRun{b: b, y: y, plan: y.plan(), rec: rec, failing: make(map[string]bool)}
	st := createFileStore(b, filepath.Join(dir, "tree.store-1"))
	st.samp = &storeSampler{rec: rec, longChain: 16}
	gen := newBenchGen(y, 1)
	r.base = measure()
	r.seen = uint64(r.plan.segments) * benchSeenRow
	role := "checked"
	if !y.checked {
		role = "reported only"
	}
	r.logf("case %s (%s): %d folders, %d live files, %d deleted, %d autosaves, %d edits, %d renames; %d segments (%d imports, %d of temporary files, %d of an autosave alone, %d of edits and renames, %d of them carrying an autosave); %d versions",
		y.name, role, y.folders, y.files, y.deleted, y.autosaves, y.edits, y.renames, r.plan.segments, r.plan.importSegs, r.plan.tempSegs, r.plan.autoSegs, r.plan.ordinarySegs, y.autosaves-r.plan.autoSegs, r.plan.versions)
	r.logf("baseline before the build, the generator's state allocated: process %s, live heap %s; outside the live heap: %s", mib(r.base.proc), mib(r.base.live), r.base.outside)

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
	return &r.rep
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

// holds reports whether seg has a record of node n.
func holds(seg []Entry, n format.NodeID) bool {
	return slices.ContainsFunc(seg, func(e Entry) bool { return e.Node == n })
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
	// The engine spills once a merge brings the overlay to its cap (layout
	// 2.2, cut 4 of layout section 8). spilled counts the rows each spill
	// took out of the overlay, so that merged gives every row merged since
	// Open, spilled or not.
	spilled, spillTime := 0, time.Duration(0)
	var spills [2]int // in Open's catch-up, in the session
	spill := func(phase int) {
		published := s
		n := published.OverlayBytes()
		t0 := time.Now()
		next, err := published.Spill()
		spillTime += time.Since(t0)
		if err != nil {
			b.Fatalf("Spill: %v", err)
		}
		s = next
		runtime.KeepAlive(published)
		spilled += n
		spills[phase]++
	}
	merged := func() int { return spilled + s.OverlayBytes() }

	// Open's catch-up: 10,000 records in steps of 16, each sampled with
	// the snapshot before it and its input alive (LR-15), and by the tree's
	// hook inside those steps' Merge; a spill when a step brings the
	// overlay to its cap, with nothing published yet.
	start := time.Now()
	r.failing["Open's catch-up, steps of 16"] = true
	rec.setPhase("Open's catch-up, steps of 16")
	rec.hookMergesEvery(benchStepEvery)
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
		if steps%benchStepEvery == 0 {
			rec.sample("after a step, the snapshot before it and its input alive")
		}
		steps++
		runtime.KeepAlive(prev)
		runtime.KeepAlive(step)
		if s.OverlayBytes() >= benchOverlayCap {
			spill(0)
		}
	}
	stop()
	r.logf("Open's catch-up: %d steps of at most %d records in %v", steps, benchStep, time.Since(start).Round(time.Millisecond))
	r.steadyAt("after Open's catch-up of 10,000 records", s, true)

	// A session: merges, with late arrivals, until the rows merged since
	// Open come to 4 MiB (benchSessionBytes; LR-4, LR-23), so that the
	// overlay ends at its cap, sampled every 200 merges, by the tree's hook
	// inside those merges and inside every slow path, and by the sampler;
	// a spill, with the published snapshot held, when a merge before the
	// end brings the overlay to its cap. A late segment that holds a
	// version of the autosaved file sends that node down the slow path,
	// which reads its whole chain (layout 3.1, 3.2).
	start = time.Now()
	r.failing["session merges"] = true
	rec.setPhase("session merges")
	rec.hookMergesEvery(benchMergeEvery)
	stop = rec.every(benchSampleEvery)
	reads0 := st.reads.Load()
	auto := benchNodeID(r.y.folders)
	merges, late, lateAuto := 0, 0, 0
	deliver := func(seg []Entry) {
		prev := s
		s = merge(prev, seg)
		merges++
		if merges%benchMergeEvery == 0 {
			rec.sample("after a merge, the snapshot before it and its input alive")
		}
		runtime.KeepAlive(prev)
		runtime.KeepAlive(seg)
		if s.OverlayBytes() >= benchOverlayCap && merged() < benchSessionBytes {
			spill(1)
		}
	}
	var heldSeg, heldAuto []Entry
	autoLate := false
	for merged() < benchSessionBytes {
		seg, _ := gen.next()
		isAuto := holds(seg, auto)
		switch {
		case isAuto && !autoLate && merged() > benchSessionBytes/2:
			// One version of the autosaved file arrives after the next one,
			// which names it, once half the session's rows are merged.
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
			if holds(heldSeg, auto) && isAuto {
				lateAuto++
			}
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
	r.logf("session: %d merges (%d late segments, %d of them after a newer version of the autosaved file, and one late version of the autosaved file held on purpose) in %v; overlay %d bytes; %d Store reads, %.2f per merge",
		merges, late, lateAuto, time.Since(start).Round(time.Millisecond), s.OverlayBytes(), reads, float64(reads)/float64(merges))
	r.logf("spills at the overlay's cap of %d bytes before the last: %d in Open's catch-up and %d in the session, %v in all, of %d bytes of rows; rows merged since Open %d bytes",
		benchOverlayCap, spills[0], spills[1], spillTime.Round(time.Microsecond), spilled, merged())
	r.steadyAt("after a long session, the overlay at its cap, no decode since Open", s, true)

	// A spill while the published snapshot is held (LR-4), sampled inside
	// the Store's Append.
	start = time.Now()
	r.failing["Spill, the published snapshot held"] = true
	rec.setPhase("Spill, the published snapshot held")
	stop = rec.every(benchSampleEvery / 2)
	published := s
	rows := published.OverlayBytes()
	s, err := published.Spill()
	call := time.Since(start)
	stop()
	if err != nil {
		b.Fatalf("Spill: %v", err)
	}
	rec.sample("after Spill, the published snapshot still alive")
	runtime.KeepAlive(published)
	published = nil
	r.logf("spill: %v (the call %v), of %d bytes of rows; store %d bytes in %d blocks; %d spills since Open, their calls %v in all",
		time.Since(start).Round(time.Millisecond), call.Round(time.Microsecond), rows, st.length(), st.blocks.Load(),
		spills[0]+spills[1]+1, (spillTime + call).Round(time.Microsecond))
	r.steadyAt("after the spill", s, true)

	// Reported only, from here on. One older snapshot held through a
	// 10,000-record arrival merged in one call (section 8; condition
	// LR-22).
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
	r.logf("an older snapshot held through a 10,000-record arrival merged in one call adds %s of the process's memory (%s with both, %s without the older one) and %s of live heap (%s, %s); reported only",
		smib(int64(both.proc)-int64(alone.proc)), mib(both.proc), mib(alone.proc), smib(int64(both.live)-int64(alone.live)), mib(both.live), mib(alone.live))

	// A rebuild while the published snapshot is held (LR-13): a Builder of
	// the same records over a new store generation.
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

// report writes what the run measured into its report, with the checks
// that failed.
func (r *memRun) report(st *fileStore) {
	// The margin: the most memory measured outside the live heap at a
	// steady point (LR-21) [judgement: the largest].
	var margin uint64
	for _, p := range r.steady {
		if p.m.proc > p.m.live && p.m.proc-p.m.live > margin {
			margin = p.m.proc - p.m.live
		}
	}
	limit := int64(benchShare) - int64(margin)
	r.logf("seen set as arithmetic: %d segments x %d bytes = %s (decision D2: its hashes in the seen/xx files, cut 2 as slice 4's plan); item 11: %s", r.plan.segments, benchSeenRow, mib(r.seen), mib(benchItem11))
	seen96 := uint64(r.plan.segments) * benchSeenRowLR16
	r.logf("    at the %d bytes a segment before D2 (LR-16's whole row and its index), the seen set would be %s, adding %s to every figure of M2 below", benchSeenRowLR16, mib(seen96), smib(int64(seen96)-int64(r.seen)))
	r.logf("margin, the process's memory outside the live heap at its largest at a steady point: %s; limit 98 MiB less it: %s", mib(margin), smib(limit))
	checked := func(kind bool) string {
		if kind && r.y.checked {
			return "checked"
		}
		return "reported only"
	}
	var worst, worstLive int64
	for _, p := range r.steady {
		m, ml := r.m2(p.m), r.m2live(p.m)
		r.logf("%s: M2 %s by the process's memory (%s, %s above its baseline); %s by the live heap (%s, %s above its baseline); outside the live heap: %s; %s",
			p.label, smib(m), mib(p.m.proc), smib(int64(p.m.proc)-int64(r.base.proc)), smib(ml), mib(p.m.live), smib(int64(p.m.live)-int64(r.base.live)), p.m.outside, checked(p.check))
		if len(p.tables) > 0 {
			var sum uint64
			var parts []string
			for _, t := range p.tables {
				sum += t.bytes
				parts = append(parts, fmt.Sprintf("%s %s", t.name, mib(t.bytes)))
			}
			gap := int64(p.m.live) - int64(r.base.live) - int64(sum)
			r.logf("    tables %s, gap %s of live heap that no table holds: %s", mib(sum), smib(gap), strings.Join(parts, ", "))
		}
		if p.check {
			worst, worstLive = max(worst, m), max(worstLive, ml)
			if r.y.checked && m > limit {
				r.rep.Failures = append(r.rep.Failures, fmt.Sprintf("%s: M2 %s is over %s", p.label, smib(m), smib(limit)))
			}
		}
	}
	var worstPeak int64
	for _, name := range r.rec.order {
		pk := r.rec.peaks[name]
		high, low := int64(pk.proc)-int64(r.base.proc), int64(pk.procFloor)-int64(r.base.proc)
		liveHigh, liveLow := int64(pk.live)-int64(r.base.live), int64(pk.floor)-int64(r.base.live)
		add := int64(r.seen) + benchItem11
		check := checked(r.failing[name])
		if r.failing[name] {
			worstPeak = max(worstPeak, low+add)
			if r.y.checked {
				switch {
				case low+add > limit:
					r.rep.Failures = append(r.rep.Failures, fmt.Sprintf("peak of %s: M2 at least %s, over %s", name, smib(low+add), smib(limit)))
				case high+add > limit:
					check = "checked; the floor is under the limit, the highest sample over it"
				}
			}
		}
		r.logf("peak of %s: M2 between %s and %s by the process's memory (floor %s, at %s; highest %s, at %s); between %s and %s by the live heap (heap objects after a collection: floor %s; highest %s); %d samples; %s",
			name, smib(low+add), smib(high+add), mib(pk.procFloor), pk.procFloorLabel, mib(pk.proc), pk.procLabel,
			smib(liveLow+add), smib(liveHigh+add), mib(pk.floor), mib(pk.live), pk.samples, check)
		if h := &pk.hook; h.samples > 0 {
			hookLow := int64(h.procFloor) - int64(r.base.proc) + add
			verdict := "the phase's only samples"
			if pk.other.samples > 0 {
				otherLow := int64(pk.other.procFloor) - int64(r.base.proc) + add
				switch {
				case h.procFloor > pk.other.procFloor:
					verdict = fmt.Sprintf("raising the floor by %s above the other samples' (M2 at least %s)", smib(hookLow-otherLow), smib(otherLow))
				case h.procFloor == pk.other.procFloor:
					verdict = "level with the other samples' floor"
				default:
					verdict = fmt.Sprintf("%s under the other samples' floor (M2 at least %s)", smib(otherLow-hookLow), smib(otherLow))
				}
			}
			var places []string
			for at := range peakPoints {
				if pk.calls[at] > 0 {
					places = append(places, fmt.Sprintf("%s: %d of %d calls", at, pk.points[at], pk.calls[at]))
				}
			}
			r.logf("    the tree's hook (LR-15): %d of the samples (%s); their floor M2 at least %s, at %s; %s",
				h.samples, strings.Join(places, "; "), smib(hookLow), h.procFloorLabel, verdict)
		}
	}
	r.rep.Metrics = []memMetric{
		{float64(worst) / (1 << 20), "M2-MiB"},
		{float64(worstPeak) / (1 << 20), "M2peak-MiB"},
		{float64(worstLive) / (1 << 20), "M2live-MiB"},
		{float64(limit) / (1 << 20), "limit-MiB"},
		{float64(st.length()) / 1e6, "store-MB"},
		{float64(r.plan.segments), "segments"},
	}
}
