// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/platform"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// What BenchmarkMemoryAt200k counts and checks (the slice 4 plan's 6.11 and
// its notes; the main Claude session's decisions Q3, J27 and its section
// "Builder bench-docs" of 2026-12-15, J64 of 2026-12-19, and J78 of
// 2026-12-26).
const (
	// benchLimit is question Q3's limit: 106 MiB of the memory the
	// operating system shows, with the inline-table cache full, M2's 98 MiB
	// share and that cache's 8 MiB (the plan's decision Q3 under "Decisions
	// by the main session"). Every case fails above it (decision J27),
	// except at the two phases that benchLimitLargest names.
	benchLimit = 106 << 20
	// benchLimitLargest is the limit of the two phases of the year case
	// that take one maximum-size segment, its merge and its read
	// (caseRun.largestStep): Q3's 106 MiB and the layout's "up to 32 MiB
	// for a maximum-size segment (file and plaintext)", the engine's
	// buffers for one segment, which come on top in every refresh
	// (docs/design-m2-tree-layout.md, section 5, the paragraph that begins
	// "So the rebuild peaks at about the steady state."). It is the owner's
	// answer of 2026-12-26 to the main Claude session's question on that
	// moment, "Allow up to 138 MiB (Recommended)" (decision J78). The steady
	// points after those phases, and every other phase, keep benchLimit.
	benchLimitLargest = 138 << 20
	// benchSampleEvery is the sampler goroutine's period, internal/tree's,
	// and benchPassEvery its period while a key-file pass runs (decision
	// J27: no hook in keys.go, so the pass is sampled every 1 ms).
	benchSampleEvery = 10 * time.Millisecond
	benchPassEvery   = time.Millisecond
	// benchSlowPathEvery: the tree's hook samples at the slow path's place
	// at every benchSlowPathEvery-th call of a phase, and at its other
	// places at every call (caseRun.treeHook) [judgement, the review's
	// probe's rate: the slow path runs for each node whose chain a merge
	// reads, and a sample collects].
	benchSlowPathEvery = 8
	// benchCatchUp is the records the catch-up of every case's Open merges,
	// written after the cache, and benchSession those a year's session
	// merges, internal/tree's 10,000 and about the 4 MiB of rows of its
	// session [judgement: 30,000 records], arriving benchSessionBatch
	// segments to a refresh [judgement].
	benchCatchUp      = 10000
	benchSession      = 30000
	benchSessionBatch = 200
	// benchHistory is decision J51's history of 125,000 versions, chained
	// benchHistoryPer to a segment; benchSmallHistories small files of
	// benchSmallHistory versions each, the files of the history-limit
	// check's case of 64 History iterations (the note of 2026-12-15 under
	// the plan's 2.2, item (5)); and a file of benchChunky versions of
	// benchChunkyChunks chunks each, benchChunkyPer to a segment, the
	// review's case of finding chunk-heavy-derivation-past-q3 (decision
	// J61 of 2026-12-19, item (c)) [judgement: the segments' size].
	benchHistory        = 125000
	benchHistoryPer     = 1000
	benchSmallHistories = 64
	benchSmallHistory   = 2000
	benchChunky         = 2000
	benchChunkyChunks   = 500
	benchChunkyPer      = 100
	// benchSaveAccepted is the most one SaveAccepted of a full accepted
	// list may allocate, the smallest of benchSaveRuns runs (decision J55,
	// which measured 198,288 bytes for a first save and 186,112 for a
	// second; decision J64) [judgement: about a third over those, so that
	// a save that held the list's encoding whole again, about 12 MiB, or
	// pieces of another size, fails; the 12 MiB the main Claude session
	// took as its threshold for one save stays the outer bound].
	benchSaveAccepted = 256 << 10
	benchSaveRuns     = 8
	// benchPassword opens the year's key file.
	benchPassword = "the memory benchmark's password"
)

// benchEpoch is the fake clock's time when the year's vault is prepared: a
// week past the year and the segments that follow it, so every segment
// time is in the past. A case's session starts an hour later.
var benchEpoch = time.Date(2027, time.January, 10, 0, 0, 0, 0, time.UTC)

// The environment variables with which BenchmarkMemoryAt200k runs one case
// in a process of its own: the case's name, the file that process writes
// its report to, and the folder of the year's prepared vault.
const (
	memCaseEnv   = "CLOUDCRYPT_ENGINE_MEMORY_CASE"
	memReportEnv = "CLOUDCRYPT_ENGINE_MEMORY_REPORT"
	memYearEnv   = "CLOUDCRYPT_ENGINE_MEMORY_YEAR"
)

// memCase is one case: its name, what it runs, and whether it runs on the
// points of LR-14's curve too.
type memCase struct {
	name  string
	run   func(r *caseRun)
	curve bool
}

// memCases are the cases of decision J27, as the section "Builder
// bench-docs" of the main Claude session's decisions of 2026-12-15 lists
// them, the year's first sync of its decision J80 of 2026-12-26, and the
// cases of its decision J83 of 2026-12-27: a refused cache and a rebuild
// during the session over renamed shard folders, beside copies-flood, the
// second reported only (caseRebuildCopies), and the first sync cut short
// of its decision J82, beside first-sync; each runs on both checked years,
// and the year case on the curve's points too.
var memCases = []memCase{
	{"year", caseYear, true},
	{"keys-flood", caseKeysFlood, false},
	{"sentinel-flood", caseSentinelFlood, false},
	{"copies-flood", caseCopiesFlood, false},
	{"refused-copies", caseRefusedCopies, false},
	{"rebuild-copies", caseRebuildCopies, false},
	{"accept-flood", caseAcceptFlood, false},
	{"orphans", caseOrphans, false},
	{"rebuild", caseRebuild, false},
	{"history", caseHistory, false},
	{"save-accepted", caseSaveAccepted, false},
	{"refused-cache", caseRefusedCache, false},
	{"first-sync", caseFirstSync, false},
	{"first-sync-cut", caseFirstSyncCut, false},
}

// BenchmarkMemoryAt200k is the engine's memory benchmark (M2 design 9.5;
// layout decision L-14 and conditions LR-14 to LR-16, LR-18, LR-21, LR-23
// and LR-24; the slice 4 plan's 6.11 with its notes and its section 7 item
// 12; the main Claude session's decision J27 of 2026-12-15 and its section
// "Builder bench-docs", its decision J64 of 2026-12-19, and its decision
// J78 of 2026-12-26). Benchmarks cite no rule (TestRuleCoverage checks
// Test and Fuzz functions).
//
// What it fails on is question Q3's limit, 106 MiB of M2's memory with the
// inline-table cache full (the plan's decision Q3): the memory the
// operating system shows for the process after it hands back what it no
// longer uses, read as the runtime's own count after debug.FreeOSMemory,
// every byte mapped read-write from the system less what it has handed back
// (/memory/classes/total:bytes less /memory/classes/heap/released:bytes;
// internal/tree's BenchmarkTreeMemoryAt200k says how that count reads
// against the system's own on macOS), less the same count of a baseline
// taken in the case's process before its Open, with the live heap
// (/gc/heap/live:bytes) reported beside it. The seen set, anchors, timers
// and the other state the tree benchmark counted as arithmetic are real
// here, so nothing is added to the measure: the seen set's bytes per
// segment are reported (decision D2's 40 + 8). Every case of a checked
// year fails when M2 passes the limit at any of its steady points, or when
// the floor of any of its phases' sampled peaks does (decision J27, finding
// flood-cases-only-reported). The floors of the year case's two phases
// that take one maximum-size segment, its merge and its read, fail above
// 138 MiB instead: Q3's 106 and the layout's "up to 32 MiB for a
// maximum-size segment (file and plaintext)", by the owner's answer of
// 2026-12-26 (benchLimitLargest; decision J78); the steady points after
// them keep 106 MiB. The points of LR-14's curve are reported
// only, as 6.11 has them, and so are the history case's steps that measure
// the known limits of the bound on history queries that decision J61
// records, batches beside holds and a derivation of large chunk lists,
// with the steady points after them: decision J64 has them measured and
// reported, not asserted under the limit, since this slice keeps them open
// until the bound's redesign before M3, the first milestone that calls
// History (knownLimit; the note of 2026-12-19 beside the plan's 6.11). So
// is every point of the rebuild-copies case, which the main Claude
// session's decision J83 of 2026-12-27 has reported until the owner
// decides its root cause (caseRebuildCopies).
//
// The years are internal/tree's (bench_gen_test.go): 200,000 files in
// 20,000 folders with a year of 100,000 segments from three devices at 0.5
// and 1.2 million versions, checked, and the 1.2 million year's records
// over 120,000, 200,000 and 360,000 segments, reported only. For each year
// the process that runs the benchmark writes the vault once, packs and
// segments sealed under the vault's key, opens it without a cache, a first
// sync, which builds the tree in one pass (decision J80 of 2026-12-26) and
// writes the cache at Close, and then writes past the
// year the catch-up of every case's Open, 10,000 records, into log/, and
// beside the vault the segments the cases add: a session of 30,000
// records, one largest segment of about 16 MiB, a history of 125,000
// versions of one file, 64 small files of 2,000 versions each, and a file
// of 2,000 versions of 500 chunks each. Each case then runs in a process
// of its own, this test binary started again for it alone, as
// internal/tree's benchmark does, on its own copy of the state folder and
// its own folder of hard links to the vault's files, which the engine
// never changes in place; so what one case changes in the vault folder no
// other case sees. The small years of -short have 600 folders and lower
// the engine's limits that the orphans, copies-flood, accept-flood and
// history cases are named for, so that each case reaches its path at small
// scale (benchScaled; decision J67); the design's years keep every default.
//
// No state file is flushed while the benchmark runs, the full run
// included: it sets platform.TestOnlySkipFlushes for its own process and
// each case's, so WriteFileAtomic and WriteFileAtomicFunc, through which
// the state package writes every state file but the history file, write
// and rename as always but flush nothing (decision J67). That moves no
// memory the benchmark measures: a flush is a system call that allocates
// nothing in the process and holds none of its memory, and the measure is
// the runtime's own count of the memory it has from the system, of which
// the system's file cache is no part [judgement]. It moves time: run with
// -short, the benchmark took 25.6 s with the seam and 304.4 s without it,
// the small year's first Open 0.78 s against 35.6 s, and each case's
// steady and peak figures differed by at most 1.37 MiB between the two
// runs, as two runs with the seam differ [measured, darwin/arm64, Go
// 1.26.0, the note of 2026-12-19 beside the plan's 6.11].
//
// Each case opens the vault with the cache and catches up (its first
// phase, sampled), fills the inline-table cache to 8 MiB by reading inline
// content (Read), and then runs its own phases, each followed by a steady
// point:
//   - year: a full listing one shard at a time (LR-18); a session of
//     merges; one largest segment merged and read (layout section 5: up to
//     32 MiB of buffers), the two phases whose floors fail above
//     benchLimitLargest; and one Status() call, which counts the conflicts
//     of the view at its first call (decision J24), sampled every 1 ms;
//   - keys-flood (6.11; the notes beside section 7 item 12): key
//     replacements that fill Rule D's 2 MiB with a superseded key's 16
//     newest key files, Rule C's 1,024 files and 4 MiB with the current
//     key's, and 10,000 junk files in keys/, then four key files of the
//     current key of about 1 MiB each with large cutoff blocks, past Rule
//     C, held whole by the pass until plan decides; every pass sampled
//     every 1 ms, Open's included after a restart, which holds the current
//     keys' readings in anchors and in the session's authenticated files;
//     each step's key files made and written before its phase, with
//     sampling off, and not kept, so a phase counts the pass alone;
//   - sentinel-flood: every segment of log/ replaced by an empty file, not
//     delivered (F-018), and 20,000 more files not delivered at unknown
//     names past S4-10's share, so one judge gives every seen row a
//     first-missing time and saves every sentinel/xx file and timers, then
//     again past the grace, report-only;
//   - copies-flood (the note of 2026-12-14 beside 6.11): shard folders of
//     log/ renamed as by sync conflicts, so their segments' identifications
//     fill S4-11's 2 MiB; what each full listing reads again; and how long
//     a new segment of another device waits in a shard folder in which one
//     file cannot merge;
//   - refused-copies (decision J83 of 2026-12-27): copies-flood's renames
//     of 24 shard folders, the session closed, then an Open whose cache is
//     refused, whose listing finds the segments step 7 could not read at
//     their correct names and gives them to step 7's Builder, kept open
//     through it (decision J82); the inline-table cache is not filled
//     after it, content homes in the renamed folders waiting (F-023);
//   - rebuild-copies (decision J83), reported only, every point of it: the
//     same renames, then a rebuild during the session after a failed read
//     of the history file, whose refresh's listing merges the renamed
//     folders' segments one batch at a time into the rebuilt tree;
//   - accept-flood (decisions J14 and J27): every segment of the year but
//     the imports removed, then PlanAcceptFolder and AcceptFolder, which
//     drop about 99% of the seen rows, list their versions within the
//     owner's cap and rebuild the tree during the session, the saves of
//     accepted that carry and clear the mark of the rows the acceptance
//     held among them (decisions J78 and J79), each sampled;
//   - orphans (decisions G1, G20 and G29; the note of 2026-12-15 beside
//     6.11): a first sync whose folders arrive late, so the year's 200,000
//     files are orphan roots, past S4-10's share of 4,096; the release
//     merge as the spell falls due; a step adding roots past the share to
//     Recovered; a step bringing parents home while a new root takes room
//     in the share; and an Open whose listing brings the rest home while
//     timers holds a spell;
//   - rebuild (decision G19; LR-13): a rebuild during the session after a
//     failed read of the history file, the old tree let go before the
//     Builder first appends, checked through a weak pointer;
//   - history (decisions J26, J27, J61 and J64; the note of 2026-12-15
//     beside 6.11): the bound on history queries as built, with its own
//     counts (tree.DeriveFacts) after each step: eight History iterations
//     of the autosaved file stopped after their first version while a
//     refresh saves, merges and writes the cache; 64 iterations of the
//     small files in progress beside a refresh's holds, and decision J50's
//     mixed order, the 64 begun before the autosaved file's, both reported
//     only; the eight and the 64 following the M2 design's rule for M3
//     (decision J80): each stopped as the refresh publishes its first
//     view, and begun again on the newest view once it returns; the
//     history of 125,000 versions, read whole (decision J51's case); the
//     churn of two files' iterations read in turn, and of one beside a
//     lookup that derives another file's chain every 64 versions;
//     and one Version of the first version of the file of 500 chunks a
//     version, which derives its chain, reported only;
//   - save-accepted (decisions J48, J55 and J64): what one SaveAccepted of
//     a full accepted list at the owner's cap, 32,768 versions and 8,192
//     segments, allocates, the smallest of 8 runs, each measured alone,
//     which fails above 256 KiB [judgement], and one more save, sampled;
//     then, at that cap, the listing that clears the mark of the rows an
//     acceptance held, one load and one save of the full list beside the
//     session's tree, the Close before the Open that finds the mark set
//     (closeAs), and that Open, which lists each row its tree does not
//     hold and clears it, one load and one save beside Open's tree, each
//     of the three a phase checked against 106 MiB (decisions J78 and J79;
//     finding mark-cost-not-measured-beside-tree of the check of the
//     mark);
//   - refused-cache (decision G8): an Open whose cache was written under
//     other Unicode tables, refused from its key before the tree is
//     decoded, and the rebuild at Open that follows;
//   - first-sync (decision J80 of 2026-12-26): the year's own first sync,
//     its folders present, as every new device runs it: an Open with a
//     state folder of its own and no cache, which builds the tree in one
//     pass from what its listing admits, then the inline-table cache
//     filled; its Open's time is reported;
//   - first-sync-cut (decision J82 of 2026-12-27): the year's first sync
//     cut by the end of its context as its first batch is saved, then the
//     next Open, which keeps step 7's Builder open through its listing and
//     builds the tree in one pass, and the inline-table cache filled; its
//     Open's time is reported.
//
// Peaks are sampled while their transients are alive (LR-15): by a
// goroutine every 10 ms, and every 1 ms during key-file passes and the
// Status() call; inside the engine's calls through its test seams, which
// call back on the goroutine that does the work: each view published
// (Options.published), each listing's batch as it is saved (countBatch),
// each listing of a shard folder as it ends (countFolders), each read and
// append of the history file (histFault), and inside the state folder's
// cache read and write, the saves of seen/xx, sentinel/xx and timers, each
// save and each load of accepted, and each save of keyfiles and of anchors
// (openDir, a wrapping state folder);
// and inside the tree's own calls at the places LR-15 names, through
// tree.TestOnlyPeakHook: the slow path at every 8th call of a phase, and
// Finish, Merge before it returns and Spill at every call
// (caseRun.treeHook; decision J67). A sample hands
// memory back first and brackets the process's memory between a floor,
// what the benchmark fails on, and its highest value, as internal/tree's
// benchmark's samples do. What runs between two phases is sampled under a
// checked name of its own ("work between phases, after ..."), so no sample
// counts under a known limit's name, and a Close is a checked phase of its
// own, the case's last one included, whose error fails the case. Timings
// are reported, not checked.
//
// Run it alone, with -run '^$' -bench BenchmarkMemoryAt200k -benchtime 1x
// -timeout 0 -v; with -short it runs every case on a small year, to check
// that it runs (sub-step 12.4: the main Claude session runs it in full,
// alone on the machine). One case runs alone by its name: -bench
// '^BenchmarkMemoryAt200k$/^versions=/^year$' runs the year case of the
// two checked years, each year prepared first, as the main Claude session
// runs it before the rest (decision J68: arithmetic predicts that the
// largest segment's steps pass Q3 at a year's scale).
// Break it by: in caseRun.hooked, keep every view the session publishes in
// a slice that lives to the end of the case (Options.published); the year
// case then passes the limit [measured: with -short, the small year's
// steady point after its session of merges is 294.20 MiB, darwin/arm64, Go
// 1.26.0]. Or, for benchLimitLargest, in caseYear hold a buffer of 100 MiB,
// every page written, through the largest segment's merge: that phase's
// floor then passes 138 MiB [measured: with -short, 150.70 MiB, where a
// buffer of 70 MiB gives 120.89 MiB, which passes; darwin/arm64, Go
// 1.26.0].
func BenchmarkMemoryAt200k(b *testing.B) {
	// No state file is flushed while the benchmark runs, in this process
	// and in each case's (platform.TestOnlySkipFlushes; decision J67).
	defer platform.TestOnlySkipFlushes()()
	years := benchYears
	if testing.Short() {
		years = smallYears
	}
	for _, y := range years {
		b.Run(y.name, func(b *testing.B) {
			// The year's folder lives until every case of the year has
			// run, each in a sub-benchmark of its own, whose own temporary
			// folders go as it ends.
			dir := b.TempDir()
			var prepared string
			for _, c := range memCases {
				if !y.checked && !c.curve {
					continue
				}
				b.Run(c.name, func(b *testing.B) {
					for range b.N {
						var rep *memReport
						if os.Getenv(memCaseEnv) == y.name+"/"+c.name {
							rep = runCase(b, y, c, os.Getenv(memYearEnv))
							saveReport(b, rep)
						} else {
							if prepared == "" {
								prepared = prepareYear(b, y, dir)
							}
							rep = runAlone(b, y, c, prepared)
						}
						rep.finish(b)
					}
				})
			}
		})
	}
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
		b.Errorf("over question Q3's limit of 106 MiB, or over 138 MiB at the merge or the read of one maximum-size segment (decision J78), or a check failed:\n%s", strings.Join(rep.Failures, "\n"))
	}
}

// runAlone runs case c of year y in a new process of this test binary,
// on the year prepared in dir, and returns what it reported.
func runAlone(b *testing.B, y benchYear, c memCase, dir string) *memReport {
	b.Helper()
	path := filepath.Join(b.TempDir(), "report.json")
	args := []string{"-test.run=^$",
		"-test.bench=^BenchmarkMemoryAt200k$/^" + regexp.QuoteMeta(y.name) + "$/^" + regexp.QuoteMeta(c.name) + "$",
		"-test.benchtime=1x", "-test.timeout=0"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), memCaseEnv+"="+y.name+"/"+c.name, memReportEnv+"="+path, memYearEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		b.Fatalf("case %s/%s ended without a report (%v):\n%s", y.name, c.name, err, out)
	}
	rep := new(memReport)
	if err := json.Unmarshal(data, rep); err != nil {
		b.Fatalf("case %s/%s: its report does not decode: %v", y.name, c.name, err)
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

// yearFacts is what the preparation of a year leaves beside its vault for
// the cases.
type yearFacts struct {
	// Imports are the import segments' names, relative to the vault
	// folder, in the order they were written: the folders' first.
	Imports                             []string
	Segments, CatchUp, Session, History int
	SegBytes, InlineBytes               int64
	Largest, LargestRead                int
	ReadNode                            format.NodeID
	HistoryNode                         int
	// Small and Chunky are the segments of the history case's 64 small
	// files, nodes SmallNode to SmallNode+63, and of its file of large
	// chunk lists, node ChunkyNode; SmallFirst and ChunkyFirst the first
	// versions of small file 0 and of that file.
	Small, SmallNode, Chunky, ChunkyNode int
	SmallFirst, ChunkyFirst              format.VersionID
	FirstOpen                            time.Duration
	Write                                time.Duration
}

// The folders of a prepared year.
const (
	yearVault   = "vault"     // the vault folder
	yearState   = "state"     // the state root, the cache written
	yearSession = "session"   // the session's segments, in order
	yearLargest = "largest"   // one largest segment
	yearHistory = "history"   // J51's history of 125,000 versions
	yearSmall   = "small"     // the history case's 64 small files
	yearChunky  = "chunky"    // its file of large chunk lists
	yearFile    = "year.json" // the year's facts
)

// benchVault returns the year's vault, the same in every process: its ids
// and keys come from the deterministic source of its name (F-151).
func benchVault(tb testing.TB, y benchYear) (*testVault, testKey, Unlocker) {
	tv := newTestVault(tb, "memory benchmark "+y.name)
	k1 := tv.newKey(0)
	return tv, k1, Unlocker{Password: []byte(benchPassword), VaultID: tv.ID}
}

// benchOptions returns the Options of a session of the benchmark over the
// state root root at clock, its source named apart from the vault's.
func benchOptions(root, name string, clock *fakeClock) Options {
	return Options{
		StateRoot: root,
		Floor:     testFloor,
		Source:    seal.TestOnlySource("engine memory benchmark session " + name),
		Clock:     clock,
		Label:     "memory benchmark",
		Chunking:  DefaultChunkParams(),
		Limits:    DefaultLimits(),
	}
}

// prepareYear writes year y's vault and its first state into dir, an
// empty folder, and returns it.
func prepareYear(b *testing.B, y benchYear, dir string) string {
	b.Helper()
	if err := y.agrees(); err != nil {
		b.Fatalf("year %s: %v", y.name, err)
	}
	root := filepath.Join(dir, yearVault)
	tv, k1, u := benchVault(b, y)
	kf := tv.keyFile(k1, 0, benchPassword)
	writeFile(b, root, format.KeyFilePath(0, wire.ObjectIDOf(kf)), kf)
	start := time.Now()
	g := newYearGen(b, y, tv, k1, root, 1)
	g.writeYear()
	facts := yearFacts{Imports: g.imports, Segments: int(g.segFiles), SegBytes: g.segBytes, InlineBytes: g.inlineBytes, Largest: g.largest, Write: time.Since(start)}

	// The first Open, with no cache, is a first sync, which builds the tree
	// in one pass (decision J80); Close writes the cache, which the Open's
	// rebuild of an empty seen set forces (LR-10).
	clock := newFakeClock()
	clock.Set(benchEpoch)
	o := benchOptions(filepath.Join(dir, yearState), y.name+" preparation", clock)
	f, err := store.OpenFolder(root)
	if err != nil {
		b.Fatal(err)
	}
	start = time.Now()
	v := mustOpen(b, f, u, o)
	if err := v.Close(); err != nil {
		b.Fatal(err)
	}
	facts.FirstOpen = time.Since(start)

	// The catch-up of every case's Open, into log/; then the segments the
	// cases add, beside the vault.
	catchUp := filepath.Join(dir, "catch-up")
	facts.CatchUp = g.writeAfter(catchUp, 0, y.catchUp)
	files, names := sideSegments(b, catchUp)
	for i, p := range files {
		if err := os.Rename(p, filepath.Join(root, filepath.FromSlash(names[i]))); err != nil {
			b.Fatal(err)
		}
	}
	facts.Session = g.writeAfter(filepath.Join(dir, yearSession), 0, y.session)
	largest, read := g.largestSegment(y.folders + y.files + y.deleted)
	writeSide(b, filepath.Join(dir, yearLargest), 0, largest)
	facts.LargestRead, facts.ReadNode = len(largest), read
	extra := y.folders + y.files + y.deleted
	facts.HistoryNode = extra + 300
	facts.History, _ = g.chainFile(filepath.Join(dir, yearHistory), 0, 0x09, facts.HistoryNode, "History 125k.txt", y.history, benchHistoryPer, 1)
	facts.SmallNode = extra + 1000
	for i := range benchSmallHistories {
		n, first := g.chainFile(filepath.Join(dir, yearSmall), facts.Small, 0x0a, facts.SmallNode+i, fmt.Sprintf("Small history %02d.txt", i), y.smallHistory, benchHistoryPer, 1)
		if i == 0 {
			facts.SmallFirst = first
		}
		facts.Small += n
	}
	facts.ChunkyNode = extra + 1100
	facts.Chunky, facts.ChunkyFirst = g.chainFile(filepath.Join(dir, yearChunky), 0, 0x0b, facts.ChunkyNode, "Chunk-heavy.bin", y.chunky, benchChunkyPer, benchChunkyChunks)
	data, err := json.Marshal(facts)
	if err != nil {
		b.Fatal(err)
	}
	writeFile(b, dir, yearFile, data)
	b.Logf("year %s prepared: %d segments, %d bytes (%d of inline data, the largest %d bytes), written in %v; the first Open, a first sync, which builds the tree in one pass and writes the cache at Close, %v",
		y.name, facts.Segments, facts.SegBytes, facts.InlineBytes, facts.Largest, facts.Write.Round(time.Millisecond), facts.FirstOpen.Round(time.Millisecond))
	return dir
}

// linkTree makes dst a folder of hard links to the files of the folder
// src, with its folders, so a case changes its own vault folder alone: the
// engine and the benchmark never write a vault file in place, only add,
// rename and remove files.
func linkTree(tb testing.TB, src, dst string) {
	tb.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		return os.Link(p, to)
	})
	if err != nil {
		tb.Fatal(err)
	}
}

// copyTree copies the folder src to dst, file by file: the state folder,
// whose history file the engine appends to.
func copyTree(tb testing.TB, src, dst string) {
	tb.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		tb.Fatal(err)
	}
}

// benchFolder is the vault folder's store, counting the reads of its
// files, so a case reports what a listing reads again (caseCopiesFlood);
// it has the Folder's optional interfaces, as the Folder itself.
type benchFolder struct {
	*store.Folder
	n atomic.Int64
}

func (c *benchFolder) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	c.n.Add(1)
	return c.Folder.Get(ctx, kind, name)
}

func (c *benchFolder) GetRange(ctx context.Context, kind store.Kind, name string, off, n int64) (io.ReadCloser, error) {
	c.n.Add(1)
	return c.Folder.GetRange(ctx, kind, name, off, n)
}

// reads returns the reads of files counted so far.
func (c *benchFolder) reads() int64 { return c.n.Load() }

// The runtime/metrics names the benchmark reads [checked: go doc
// runtime/metrics, Go 1.26.0].
const (
	metricLive     = "/gc/heap/live:bytes"
	metricTotal    = "/memory/classes/total:bytes"
	metricReleased = "/memory/classes/heap/released:bytes"
	metricAllocs   = "/gc/heap/allocs:bytes"
	metricObjects  = "/memory/classes/heap/objects:bytes"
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

// memPoint is the memory of the process at one moment, after a collection
// and debug.FreeOSMemory: the live heap, and the process's memory, every
// class of memory the runtime has from the system less what it has given
// back.
type memPoint struct {
	live, proc uint64
}

func measure() memPoint {
	runtime.GC()
	debug.FreeOSMemory()
	m := readMetrics(metricLive, metricTotal, metricReleased)
	return memPoint{live: m[0], proc: m[1] - m[2]}
}

// mib writes n bytes in MiB, and smib a signed number.
func mib(n uint64) string  { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }
func smib(n int64) string  { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }
func mibf(n int64) float64 { return float64(n) / (1 << 20) }

// peak is what one phase's samples saw: the heap's objects and the
// process's memory, each the highest sample and the highest floor, as
// internal/tree's benchmark brackets them: a sample collects and hands
// memory back, then reads them, and what was allocated while it ran is
// taken off for the floor.
type peak struct {
	proc, procFloor           uint64
	procLabel, procFloorLabel string
	live, floor               uint64
	samples                   int
}

// peakRecorder keeps, per phase, the peak its samples saw. It is safe for
// concurrent use.
type peakRecorder struct {
	mu    sync.Mutex
	phase string
	order []string
	peaks map[string]*peak
	hits  map[string]int
	off   atomic.Bool // no sampling, as while a case prepares
}

func newPeakRecorder() *peakRecorder {
	return &peakRecorder{peaks: map[string]*peak{}, hits: map[string]int{}}
}

// setPhase names the phase the next samples count for.
func (p *peakRecorder) setPhase(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase = name
	if p.peaks[name] == nil {
		p.peaks[name] = &peak{}
		p.order = append(p.order, name)
	}
	clear(p.hits)
}

// sample takes one sample, labelled label, for the phase.
func (p *peakRecorder) sample(label string) {
	if p.off.Load() {
		return
	}
	a0 := readMetrics(metricAllocs)[0]
	debug.FreeOSMemory()
	m := readMetrics(metricObjects, metricAllocs, metricTotal, metricReleased)
	live, during, proc := m[0], m[1]-a0, m[2]-m[3]
	floor, procFloor := live-min(live, during), proc-min(proc, during)
	p.mu.Lock()
	defer p.mu.Unlock()
	pk := p.peaks[p.phase]
	if pk == nil {
		return
	}
	pk.samples++
	if proc > pk.proc {
		pk.proc, pk.procLabel = proc, label
	}
	if procFloor > pk.procFloor {
		pk.procFloor, pk.procFloorLabel = procFloor, label
	}
	pk.live, pk.floor = max(pk.live, live), max(pk.floor, floor)
}

// hit samples at the first call of a place inside the engine in the
// phase, and then at every n-th, as rate does.
func (p *peakRecorder) hit(place string, n int) { p.rate("inside the engine: "+place, n) }

// rate samples, labelled label, at the first call of label in the phase,
// and then at every n-th, so places called thousands of times sample at a
// rate [judgement: a sample collects, and one at each call would leave the
// process with fewer free pages than one that collects as the agent does,
// as internal/tree's benchmark found].
func (p *peakRecorder) rate(label string, n int) {
	p.mu.Lock()
	k := p.hits[label]
	p.hits[label] = k + 1
	p.mu.Unlock()
	if k%n == 0 {
		p.sample(label)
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
				p.sample(fmt.Sprintf("by the sampler goroutine, every %v", d))
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// steadyPoint is the memory at a moment between the case's calls; known,
// when it is not "", says why it is reported only (knownLimit).
type steadyPoint struct {
	label string
	m     memPoint
	known string
}

// caseRun is one case running in its own process.
type caseRun struct {
	b     *testing.B
	y     benchYear
	c     memCase
	dir   string // the prepared year
	facts yearFacts
	cdir  string // the case's own folder
	root  string // its vault folder
	f     *benchFolder
	tv    *testVault
	k1    testKey
	u     Unlocker
	clock *fakeClock
	o     Options
	v     *Vault
	rec   *peakRecorder
	// fault, when set, is asked at each read and append of the history
	// file, after the sample, as Options.histFault is (caseRebuild).
	fault   func(gen [16]byte, write bool) error
	base    memPoint
	based   bool
	steady  []steadyPoint
	started time.Time
	rep     memReport
	// known maps the phases reported only to why (knownLimit).
	known map[string]string
	// largest names the phases checked against benchLimitLargest, not
	// benchLimit (largestStep): a set, since that is the one other limit
	// (the review of the build of decision J78, its NOTE
	// limits-map-generality-unused; decision J79).
	largest map[string]bool
	// cacheWrites counts the session's writes of the cache, and
	// acceptedSaves and acceptedLoads its saves and loads of accepted.
	cacheWrites, acceptedSaves, acceptedLoads atomic.Int64
	// onPublish, when set, is called as each view is published, under the
	// gate, on the goroutine that publishes it, before the sample there
	// (hooked): the history case stops its History iterations through it
	// as a refresh publishes its first view (caseHistory, restartAtView).
	onPublish func()
}

// runCase runs case c of year y, prepared in dir, in this process.
func runCase(b *testing.B, y benchYear, c memCase, dir string) *memReport {
	b.Helper()
	if dir == "" {
		b.Fatalf("case %s/%s: no prepared year (%s)", y.name, c.name, memYearEnv)
	}
	r := &caseRun{b: b, y: y, c: c, dir: dir, rec: newPeakRecorder(), started: time.Now()}
	data, err := os.ReadFile(filepath.Join(dir, yearFile))
	if err != nil {
		b.Fatal(err)
	}
	if err := json.Unmarshal(data, &r.facts); err != nil {
		b.Fatal(err)
	}
	r.cdir = b.TempDir()
	r.root = filepath.Join(r.cdir, yearVault)
	linkTree(b, filepath.Join(dir, yearVault), r.root)
	copyTree(b, filepath.Join(dir, yearState), filepath.Join(r.cdir, yearState))
	r.tv, r.k1, r.u = benchVault(b, y)
	r.clock = newFakeClock()
	r.clock.Set(benchEpoch.Add(time.Hour))
	r.o = r.hooked(benchOptions(filepath.Join(r.cdir, yearState), y.name+" "+c.name, r.clock))
	folder, err := store.OpenFolder(r.root)
	if err != nil {
		b.Fatal(err)
	}
	r.f = &benchFolder{Folder: folder}
	role := "checked: it fails above the limit"
	if !y.checked {
		role = "a point of LR-14's curve, reported only"
	}
	r.logf("case %s/%s (%s); the year: %d segments of %d bytes, %d of them inline data, the largest %d bytes; its catch-up %d segments",
		y.name, c.name, role, r.facts.Segments, r.facts.SegBytes, r.facts.InlineBytes, r.facts.Largest, r.facts.CatchUp)
	// The tree's own places of LR-15 are sampled from the case's first
	// Open to its last Close (decision J67).
	defer tree.TestOnlyPeakHook(r.treeHook)()
	c.run(r)
	if r.v != nil {
		// The case's last Close, which writes the cache when the write
		// policy asks, is a checked phase of its own, and its error fails
		// the case (finding close-samples-land-in-last-phase; decision
		// J67). The session is let go in the phase, so the steady point
		// after it holds what a caller that let go of it keeps.
		r.phase("the last Close", benchSampleEvery, func() {
			if err := r.v.Close(); err != nil {
				r.fail("the last Close: %v", err)
			}
			r.v = nil
		})
	}
	r.report()
	return &r.rep
}

// treeHook samples inside the tree's own calls at each place of layout
// condition LR-15 (tree.TestOnlyPeakHook): at the slow path's place at
// every benchSlowPathEvery-th call of the phase, at the others at every
// call (finding lr15-tree-hook-not-sampled of the review of parts 12.4 and
// 12.5; the main Claude session's decision J67 of 2026-12-19). The tree
// calls it on the goroutine that called it, which waits for the sample
// with the transient of that place alive.
func (r *caseRun) treeHook(place string) {
	n := 1
	if strings.HasPrefix(place, "the slow path") {
		n = benchSlowPathEvery
	}
	r.rec.rate("inside the tree: "+place, n)
}

func (r *caseRun) logf(format string, args ...any) {
	r.rep.Lines = append(r.rep.Lines, fmt.Sprintf(format, args...))
}

// fail records a failed check that is not one of memory.
func (r *caseRun) fail(format string, args ...any) {
	r.rep.Failures = append(r.rep.Failures, fmt.Sprintf(format, args...))
}

// hooked returns o with the engine's test seams sampling on r's recorder.
func (r *caseRun) hooked(o Options) Options {
	o.published = func(*Snapshot) {
		if f := r.onPublish; f != nil {
			f()
		}
		r.rec.hit("a view published", 4)
	}
	o.countBatch = func(batchCounts) { r.rec.hit("a listing's batch, as it is saved", 4) }
	o.countFolders = func(folderCounts) { r.rec.hit("a listing of the shard folders, as it ends", 1) }
	o.histFault = func(gen [16]byte, write bool) error {
		if write {
			r.rec.hit("an append to the history file", 16)
		} else {
			r.rec.hit("a read of the history file", 256)
		}
		if r.fault != nil {
			return r.fault(gen, write)
		}
		return nil
	}
	o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		return &sampleDir{stateDir: d, rec: r.rec, cacheWrites: &r.cacheWrites, acceptedSaves: &r.acceptedSaves, acceptedLoads: &r.acceptedLoads}, nil
	}
	return o
}

// sampleDir is a state folder that samples inside the cache's read and
// write, at every 4 MiB, as each save of seen/xx, sentinel/xx and timers
// begins and ends, and as each save of accepted, of keyfiles and of
// anchors begins and ends and each load of accepted ends; and counts the
// cache's writes and accepted's saves and loads.
type sampleDir struct {
	stateDir
	rec                          *peakRecorder
	cacheWrites                  *atomic.Int64
	acceptedSaves, acceptedLoads *atomic.Int64
}

// sampleIO samples at the first call and at every 4 MiB through it.
type sampleIO struct {
	r     io.Reader
	w     io.Writer
	n     int64
	next  int64
	label string
	rec   *peakRecorder
}

func (s *sampleIO) count(n int) {
	if s.n >= s.next {
		s.rec.sample(fmt.Sprintf("inside the state folder: %s, at %s", s.label, mib(uint64(s.n))))
		s.next = s.n + 4<<20
	}
	s.n += int64(n)
}

func (s *sampleIO) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.count(n)
	return n, err
}

func (s *sampleIO) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.count(n)
	return n, err
}

func (d *sampleDir) LoadCache(read func(io.Reader) error) error {
	return d.stateDir.LoadCache(func(rd io.Reader) error {
		return read(&sampleIO{r: rd, label: "the cache's read", rec: d.rec})
	})
}

func (d *sampleDir) SaveCache(write func(io.Writer) error) error {
	d.cacheWrites.Add(1)
	return d.stateDir.SaveCache(func(w io.Writer) error {
		return write(&sampleIO{w: w, label: "the cache's write", rec: d.rec})
	})
}

func (d *sampleDir) around(name string, save func() error) error {
	d.rec.hit("a save of "+name+" begins", 32)
	err := save()
	d.rec.hit("a save of "+name+" ends", 32)
	return err
}

func (d *sampleDir) SaveSeenShard(b byte, s *state.SeenShard) error {
	return d.around("seen/xx", func() error { return d.stateDir.SaveSeenShard(b, s) })
}

func (d *sampleDir) SaveSentinelShard(b byte, s *state.SentinelShard) error {
	return d.around("sentinel/xx", func() error { return d.stateDir.SaveSentinelShard(b, s) })
}

func (d *sampleDir) SaveTimers(t *state.Timers) error {
	return d.around("timers", func() error { return d.stateDir.SaveTimers(t) })
}

// SaveAccepted samples as each save of accepted begins and ends, every one
// and not at a rate: an acceptance makes a few, among them those that carry
// and clear the mark of the rows it held, and an Open that finds the mark
// one, each of the whole list (decision J78), whose cost is measured beside
// the tree so (finding mark-cost-not-measured-beside-tree of the check of
// the mark; decision J79).
func (d *sampleDir) SaveAccepted(a *state.Accepted) error {
	d.acceptedSaves.Add(1)
	d.rec.hit("a save of accepted begins", 1)
	err := d.stateDir.SaveAccepted(a)
	d.rec.hit("a save of accepted ends", 1)
	return err
}

// LoadAccepted samples as each load of accepted ends, every one, the list
// it gives alive: the listing that clears the mark, and an Open that finds
// it set, load the whole list (Vault.listUnread, Vault.relistAtOpen).
func (d *sampleDir) LoadAccepted() (*state.Accepted, error) {
	d.acceptedLoads.Add(1)
	a, err := d.stateDir.LoadAccepted()
	d.rec.hit("a load of accepted ends", 1)
	return a, err
}

// SaveKeyFiles and SaveAnchors sample as each save of keyfiles and of
// anchors begins and ends, every one and not at a rate: a key-file pass
// makes at most three, keyfiles with its new copies, anchors, then
// keyfiles trimmed (sessionState.saveKeys), and the highest point of a
// pass that records key files lies inside them, which the sampler
// goroutine alone can miss (cause C3 of round 2's analysis of the keys/
// flood: at 0.5 million versions its floors were 104.4 to 105.63 MiB
// where checkpoints inside the saves read 106.10; the main Claude
// session's decision J80 of 2026-12-26).
func (d *sampleDir) SaveKeyFiles(k *state.KeyFiles) error {
	d.rec.hit("a save of keyfiles begins", 1)
	err := d.stateDir.SaveKeyFiles(k)
	d.rec.hit("a save of keyfiles ends", 1)
	return err
}

func (d *sampleDir) SaveAnchors(a *state.Anchors) error {
	d.rec.hit("a save of anchors begins", 1)
	err := d.stateDir.SaveAnchors(a)
	d.rec.hit("a save of anchors ends", 1)
	return err
}

// knownLimit makes the phase name, and the steady point after it, reported
// only, not checked against the limit, why naming what it measures: one of
// the known limits of the bound on history queries that the main Claude
// session's decision J61 of 2026-12-19 records, batches beside holds or a
// derivation of large chunk lists, which decision J64 has this benchmark
// measure and report but not assert under 106 MiB, since this slice keeps
// them open until the bound's redesign before M3, the first milestone that
// calls History (the note of 2026-12-19 beside the plan's 6.11); or a
// phase of the rebuild-copies case, every one of whose points, the samples
// between its phases included, the main Claude session's decision J83 of
// 2026-12-27 has reported only (caseRebuildCopies).
func (r *caseRun) knownLimit(name, why string) {
	if r.known == nil {
		r.known = map[string]string{}
	}
	r.known[name] = why
}

// largestStep makes the floor of the phase name checked against
// benchLimitLargest, not benchLimit: one of the year case's two phases that
// take one maximum-size segment, its merge and its read, which the owner's
// answer of 2026-12-26 lets reach 138 MiB (decision J78). The steady point
// after the phase, and what runs between it and the next phase, keep
// benchLimit. No other case takes that segment: the other cases' merges
// and reads, the history case's of its own segments and the orphans case's
// release merge among them, keep benchLimit too.
func (r *caseRun) largestStep(name string) {
	if r.largest == nil {
		r.largest = map[string]bool{}
	}
	r.largest[name] = true
}

// baseline measures the process before the case's first Open, once.
func (r *caseRun) baseline() {
	if r.based {
		return
	}
	r.base, r.based = measure(), true
	r.logf("baseline, before the first Open of the case: process %s, live heap %s", mib(r.base.proc), mib(r.base.live))
}

// phase runs fn as the phase name, sampled every d by the sampler
// goroutine and inside the engine's calls, and then takes a steady point.
func (r *caseRun) phase(name string, d time.Duration, fn func()) {
	r.b.Helper()
	r.baseline()
	r.rec.setPhase(name)
	stop := r.rec.every(d)
	start := time.Now()
	fn()
	took := time.Since(start)
	stop()
	r.rec.sample("as the phase ends, before its garbage is collected")
	// What runs between this phase and the next, as a Close before a
	// restart or a refresh between two phases, is sampled apart and
	// checked, so no sample counts under a known limit's name (finding
	// close-samples-land-in-last-phase; decision J67).
	r.rec.setPhase(benchBetween + name)
	r.steadyAt("after "+name, took, r.known[name])
}

// benchBetween begins the name under which the samples taken between a
// phase and the next count (caseRun.phase); report lists one only when it
// sampled.
const benchBetween = "work between phases, after "

// steadyAt measures the process between the case's calls; known is why the
// point is reported only, or "".
func (r *caseRun) steadyAt(label string, took time.Duration, known string) {
	p := steadyPoint{label: label, m: measure(), known: known}
	r.steady = append(r.steady, p)
	if took > 0 {
		r.logf("%s: %v", label, took.Round(time.Millisecond))
	}
}

// m2 returns M2's memory at proc, the process's memory less the
// baseline's.
func (r *caseRun) m2(proc uint64) int64 { return int64(proc) - int64(r.base.proc) }

// report writes what the case measured into its report, with the checks
// that failed.
func (r *caseRun) report() {
	// check checks m against benchLimit, or against benchLimitLargest when
	// big, a phase of largestStep, unless the year is a point of the curve
	// or the point is one of the known limits (knownLimit), which are
	// reported only. worst keeps the highest of every point but the known
	// limits, the phases of benchLimitLargest among them, as it did before
	// decision J78, whose answer has those phases "Reported as before"
	// (M2peak-MiB); largest keeps the highest of those phases alone
	// (M2largest-MiB), beside it; and known that of the known limits
	// (decision J79, after the NOTE m2peak-metric-changed-beyond-j78 of the
	// review of the build of J78). A phase checked against benchLimitLargest
	// names it in its line.
	var worst, largest, known int64
	check := func(label string, m int64, why string, big bool) string {
		if big {
			largest = max(largest, m)
		}
		switch {
		case !r.y.checked:
			worst = max(worst, m)
			return "reported only"
		case why != "":
			known = max(known, m)
			if m > benchLimit {
				return "over the limit, reported only, a known limit: " + why
			}
			return "reported only, a known limit: " + why
		}
		worst = max(worst, m)
		limit, over, pass := int64(benchLimit), "OVER THE LIMIT", "checked"
		if big {
			limit = benchLimitLargest
			of := fmt.Sprintf(" of %s for the merge and the read of one maximum-size segment (decision J78)", smib(limit))
			over, pass = over+of, "checked against the limit"+of
		}
		if m > limit {
			r.rep.Failures = append(r.rep.Failures, fmt.Sprintf("%s: M2 %s is over %s", label, smib(m), smib(limit)))
			return over
		}
		return pass
	}
	var steady, worstLive int64
	for _, p := range r.steady {
		m, ml := r.m2(p.m.proc), int64(p.m.live)-int64(r.base.live)
		worstLive = max(worstLive, ml)
		if p.known == "" {
			steady = max(steady, m)
		}
		r.logf("steady, %s: M2 %s by the process's memory (%s); %s by the live heap (%s); %s",
			p.label, smib(m), mib(p.m.proc), smib(ml), mib(p.m.live), check("steady, "+p.label, m, p.known, false))
	}
	for _, name := range r.rec.order {
		pk := r.rec.peaks[name]
		if pk.samples == 0 {
			if !strings.HasPrefix(name, benchBetween) {
				r.logf("peak of %s: no sample", name)
			}
			continue
		}
		low, high := r.m2(pk.procFloor), r.m2(pk.proc)
		r.logf("peak of %s: M2 between %s and %s by the process's memory (floor at %s; highest at %s); heap objects between %s and %s; %d samples; %s",
			name, smib(low), smib(high), pk.procFloorLabel, pk.procLabel, mib(pk.floor), mib(pk.live), pk.samples, check("peak of "+name, low, r.known[name], r.largest[name]))
	}
	r.logf("the case took %v", time.Since(r.started).Round(time.Millisecond))
	r.rep.Metrics = append(r.rep.Metrics,
		memMetric{mibf(steady), "M2-MiB"},
		memMetric{mibf(worst), "M2peak-MiB"},
		memMetric{mibf(worstLive), "M2live-MiB"},
		memMetric{mibf(benchLimit), "limit-MiB"},
	)
	if len(r.largest) > 0 {
		r.rep.Metrics = append(r.rep.Metrics,
			memMetric{mibf(largest), "M2largest-MiB"},
			memMetric{mibf(benchLimitLargest), "limit-largest-MiB"},
		)
	}
	if len(r.known) > 0 {
		r.rep.Metrics = append(r.rep.Metrics, memMetric{mibf(known), "M2known-MiB"})
	}
}

// open opens the case's session on its vault folder, with the cache, as
// the case's first phase, and returns it.
func (r *caseRun) open(name string) *Vault {
	r.b.Helper()
	var v *Vault
	r.phase(name, benchSampleEvery, func() {
		var err error
		if v, err = Open(r.b.Context(), r.f, r.u, r.o); err != nil {
			r.b.Fatalf("%s: Open: %v", name, err)
		}
	})
	r.v = v
	return v
}

// closeAs closes the session in the middle of a case as the phase name,
// sampled and checked as any phase, Close writing the cache when the write
// policy asks, and lets go of it; it stops the case on an error of Close,
// which it cannot go on after.
func (r *caseRun) closeAs(name string) {
	r.b.Helper()
	r.phase(name, benchSampleEvery, func() {
		if err := r.v.Close(); err != nil {
			r.b.Fatalf("%s: %v", name, err)
		}
		r.v = nil
	})
}

// refresh refreshes the session, failing the case on an error.
func (r *caseRun) refresh(when string) {
	r.b.Helper()
	if _, err := r.v.Refresh(r.b.Context()); err != nil {
		r.b.Fatalf("%s: Refresh: %v", when, err)
	}
}

// fullListing moves the clock past Limits.FullListing and refreshes, so the
// refresh lists every shard folder (the plan's 3.2).
func (r *caseRun) fullListing(when string) {
	r.clock.Advance(r.o.Limits.FullListing)
	r.refresh(when)
}

// readWhole reads the content of version e through Read, and returns its
// length.
func (r *caseRun) readWhole(e Entry) int {
	r.b.Helper()
	ra, n, err := r.v.Read(r.b.Context(), e)
	if err != nil {
		r.b.Fatalf("Read: %v", err)
	}
	buf := make([]byte, n)
	if _, err := ra.ReadAt(buf, 0); err != nil && err != io.EOF {
		r.b.Fatalf("Read's ReadAt: %v", err)
	}
	return len(buf)
}

// headEntry returns Read's Entry of the one head of node in the session's
// view, and false when the node has none, or more than one.
func (r *caseRun) headEntry(node format.NodeID) (Entry, bool) {
	s := r.v.Snapshot()
	heads, err := s.Heads(node)
	if err != nil || len(heads) != 1 {
		return Entry{}, false
	}
	e, ok, err := s.Entry(node, heads[0].ID)
	if err != nil || !ok {
		return Entry{}, false
	}
	return e, true
}

// fillInline reads the inline content of files of the year until the
// session's cache of inline tables holds all but 64 KiB of its 8 MiB
// (design 5.7; the plan's 6.11: "fills the inline-table cache to 8 MiB"):
// files of the imports, one to a segment, whose content homes are the
// import segments, each read caching its segment's whole table
// [judgement: the files read].
func (r *caseRun) fillInline() { r.fillInlineAs("filling the inline-table cache to 8 MiB") }

// fillInlineAs is fillInline as the phase name, so a case that fills the
// cache again keeps each fill's peak apart.
func (r *caseRun) fillInlineAs(name string) {
	r.b.Helper()
	y := r.y
	reads, bytes := 0, 0
	r.phase(name, benchSampleEvery, func() {
		for f := y.files - 1; f > 0 && r.inlineHeld() < inlineBudget-64<<10; f-- {
			node := y.folders + f
			if benchMix(uint64(node))%10 >= 6 {
				continue
			}
			e, ok := r.headEntry(benchNodeID(node))
			if !ok || len(e.Chunks) != 1 || e.Chunks[0].Location != format.InlineHere {
				continue
			}
			bytes += r.readWhole(e)
			reads++
			// The next file of another import segment.
			f -= benchImportPerSeg / 2
		}
	})
	r.logf("the inline-table cache holds %s of its %s, after %d reads of %d bytes", mib(uint64(r.inlineHeld())), mib(inlineBudget), reads, bytes)
	if held := r.inlineHeld(); held < inlineBudget/2 && y.checked && y.segments >= 100000 {
		r.fail("the inline-table cache holds %s, not near its 8 MiB", mib(uint64(held)))
	}
}

// inlineHeld returns what the session's cache of inline tables counts.
func (r *caseRun) inlineHeld() int {
	r.v.inline.mu.Lock()
	defer r.v.inline.mu.Unlock()
	return r.v.inline.bytes
}

// openAndFill is every case's start: the Open with the cache and the
// catch-up, then the inline-table cache filled, so each case runs at the
// steady state Q3 counts.
func (r *caseRun) openAndFill() *Vault {
	v := r.open("Open with the cache, and its catch-up")
	r.fillInline()
	return v
}

// linkSide links the side folder's segments from..to-1 into log/, as
// their writers' sync clients would deliver them.
func (r *caseRun) linkSide(files, names []string, from, to int) {
	r.b.Helper()
	for i := from; i < to && i < len(files); i++ {
		p := filepath.Join(r.root, filepath.FromSlash(names[i]))
		if err := os.Link(files[i], p); err != nil {
			r.b.Fatal(err)
		}
	}
}

// seenBytes returns the bytes the seen set's rows and indexes hold, and
// its rows.
func (r *caseRun) seenBytes() (bytes, rows int) {
	for b := range r.v.seen.shards {
		sh := &r.v.seen.shards[b]
		bytes += cap(sh.rows)*int(unsafeSizeofRow) + 4*cap(sh.idx)
		rows += len(sh.rows)
	}
	return bytes, rows
}
