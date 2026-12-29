// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The cases of BenchmarkMemoryAt200k, whose doc comment says what each
// runs; each starts from the year's prepared vault in a process of its own
// (runCase).

// unsafeSizeofRow is the size of one row of the seen set in memory.
var unsafeSizeofRow = reflect.TypeFor[seenRow]().Size()

// caseYear is the year itself: Open with the cache and its catch-up, the
// inline-table cache filled, a full listing, a session of merges, one
// largest segment merged and read, the floors of those two phases checked
// against benchLimitLargest (largestStep; decision J78), and one Status()
// call.
func caseYear(r *caseRun) {
	r.openAndFill()
	bytes, rows := r.seenBytes()
	r.logf("the seen set holds %d rows in %d bytes of rows and indexes, %.1f bytes a segment (decision D2's 40 + 8; a row is %d bytes)",
		rows, bytes, float64(bytes)/float64(max(rows, 1)), unsafeSizeofRow)

	r.phase("a full listing, one shard folder at a time (LR-18)", benchSampleEvery, func() { r.fullListing("the full listing") })

	// The session's segments, and the largest, are linked a batch at a
	// time from their order on disk, so the case holds the paths of one
	// batch only (sideOrder; decision J74).
	session := newSideOrder(r.b, filepath.Join(r.dir, yearSession), r.cdir)
	refreshes := 0
	r.phase(fmt.Sprintf("a session of merges: %d segments, %d to a refresh a minute apart", session.n, benchSessionBatch), benchSampleEvery, func() {
		for i := 0; i < session.n; i += benchSessionBatch {
			session.link(r.b, r.root, i, i+benchSessionBatch)
			r.clock.Advance(time.Minute)
			r.refresh("the session")
			refreshes++
		}
	})
	r.logf("the session: %d refreshes; the view's overlay holds %d bytes of rows", refreshes, r.v.Snapshot().OverlayBytes())

	// The merge and the read of one maximum-size segment may reach 138 MiB,
	// the layout's "up to 32 MiB for a maximum-size segment (file and
	// plaintext)" on top of Q3's 106 (benchLimitLargest; decision J78); the
	// steady points after them keep 106.
	largest := newSideOrder(r.b, filepath.Join(r.dir, yearLargest), r.cdir)
	merged := fmt.Sprintf("one largest segment, %d bytes, merged", r.facts.LargestRead)
	r.largestStep(merged)
	r.phase(merged, benchSampleEvery, func() {
		largest.link(r.b, r.root, 0, 1)
		r.clock.Advance(time.Minute)
		r.refresh("the largest segment")
	})
	var n int
	read := "one largest segment read (layout section 5: up to 32 MiB of buffers)"
	r.largestStep(read)
	r.phase(read, benchPassEvery, func() {
		e, ok := r.headEntry(r.facts.ReadNode)
		if !ok {
			r.b.Fatal("the largest segment's file has no one head to read")
		}
		n = r.readWhole(e)
	})
	r.logf("the largest segment's file read: %d bytes", n)

	var st Status
	r.phase("one Status() call, which counts the view's conflicts at its first call (decision J24)", benchPassEvery, func() { st = r.v.Status() })
	r.logf("Status: %d conflicts, %d losing folders, the view report-only %v, merged %v, %d stops",
		st.Conflicts, st.LosingFolders, r.v.Snapshot().ReportOnly(), st.Merged, len(st.Stops))
}

// caseKeysFlood is the keys/ flood (the plan's 6.11 and 5.5, and the notes
// beside its section 7 item 12): a holder of the current key fills Rule D
// and Rule C of the plan's 5.4 and puts 10,000 junk files in keys/, then
// key files of the current key past Rule C, each pass sampled every 1 ms;
// then a restart.
func caseKeysFlood(r *caseRun) {
	var mu sync.Mutex
	var passes []passCounts
	r.o.countPass = func(c passCounts) {
		mu.Lock()
		passes = append(passes, c)
		mu.Unlock()
	}
	lastPass := func() passCounts {
		mu.Lock()
		defer mu.Unlock()
		if len(passes) == 0 {
			return passCounts{}
		}
		return passes[len(passes)-1]
	}
	r.openAndFill()
	tv, k1 := r.tv, r.k1
	k0, k2 := tv.newKey(0), tv.newKey(1)
	const p2 = "the replacement's password"
	// put writes the key file b into keys/, and returns its length. Each
	// step's files are made and written before its phase, with sampling
	// off, and not kept, so a phase counts the session's pass alone, not
	// the benchmark's own copies of the files (finding
	// keys-flood-test-bytes-counted of the review of parts 12.4 and 12.5;
	// the main Claude session's decision J67 of 2026-12-19).
	put := func(gen uint64, b []byte) int {
		writeFile(r.b, r.root, format.KeyFilePath(gen, wire.ObjectIDOf(b)), b)
		return len(b)
	}

	// Rule D: K1's 16 newest key files stay recorded once K2 replaces K1,
	// filling Rule D's 2 MiB with key files of about 128 KiB, large cutoff
	// blocks retiring K0, which their history lists (F-168).
	r.rec.off.Store(true)
	n := 0
	for gen := uint64(1); gen < 16; gen++ {
		n += put(gen, tv.keyFile(k1, gen, benchPassword, withHistory(k0), bigCutoffs(k1, k0, 1, 2150, int(gen))))
	}
	r.rec.off.Store(false)
	r.phase(fmt.Sprintf("a pass recording 15 more key files of the current key K1, %d bytes, sampled every 1 ms", n), benchPassEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("K1's key files")
	})
	r.logf("that pass held %+v", lastPass())
	r.rec.off.Store(true)
	put(16, tv.keyFile(k2, 16, p2, withHistory(k1, k0)))
	r.rec.off.Store(false)
	r.phase("the key replacement K2, unlocked, K1's 16 newest key files kept by Rule D, sampled every 1 ms", benchPassEvery, func() {
		if err := r.v.Unlock(r.b.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
			r.b.Fatalf("Unlock with the replacement's password: %v", err)
		}
	})
	r.logf("that pass held %+v; anchors records %d entries", lastPass(), len(r.v.anchors.Entries))

	// Rule C: 1,023 more key files of the current key K2, about 4 KiB each,
	// within its 1,024 files and 4 MiB; and 10,000 junk files at key-file
	// names, which do not hash to them [judgement: 1 KiB each].
	r.rec.off.Store(true)
	files, n := 0, 0
	for gen := uint64(17); gen < 17+1023; gen++ {
		n += put(gen, tv.keyFile(k2, gen, p2, withHistory(k1, k0), bigCutoffs(k2, k0, 1, 56, int(gen))))
		files++
	}
	for i := range 10000 {
		junk := benchBytes(uint64(i)|1<<61, 1024)
		id := wire.ObjectIDOf(benchBytes(uint64(i)|1<<60, 32))
		writeFile(r.b, r.root, format.KeyFilePath(uint64(2000+i), id), junk)
	}
	r.rec.off.Store(false)
	r.phase(fmt.Sprintf("a pass recording Rule C's files, %d key files of K2 in %d bytes, beside 10,000 junk files, sampled every 1 ms", files, n), benchPassEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("Rule C's files and the junk")
	})
	st := r.v.Status()
	r.logf("that pass held %+v; anchors records %d entries; Status: %d superseded key files, %d over the budget, overflow %+v, %d stops",
		lastPass(), len(r.v.anchors.Entries), st.SupersededKeyFiles, st.KeyFilesOverBudget, st.Overflow, len(st.Stops))

	// Past Rule C (item (2) of the note of 2026-12-12 beside section 7 item
	// 12): four key files of K2 of about 1 MiB each, which a pass holds
	// whole from their authentication until plan leaves them unrecorded.
	r.rec.off.Store(true)
	n = 0
	for i := range 4 {
		n += put(uint64(1100+i), tv.keyFile(k2, uint64(1100+i), p2, withHistory(k1, k0), bigCutoffs(k2, k0, 4, 4300, 100+i)))
	}
	r.rec.off.Store(false)
	r.phase(fmt.Sprintf("a pass authenticating 4 key files of K2 past Rule C, %d bytes, sampled every 1 ms", n), benchPassEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("the key files past Rule C")
	})
	st = r.v.Status()
	r.logf("that pass held %+v; Status: %d key files over the budget, stopped by StopKeyFilesOverBudget %v", lastPass(), st.KeyFilesOverBudget, hasStop(st, StopKeyFilesOverBudget))
	if st.KeyFilesOverBudget == 0 {
		r.fail("the four key files past Rule C were not counted over the budget")
	}

	// A restart: Open's pass authenticates every file again, and the
	// session holds the current keys' readings in anchors as loaded and in
	// its authenticated files (item (1) of that note).
	r.closeAs("Close before the restart")
	u := Unlocker{Password: []byte(p2), VaultID: tv.ID}
	r.phase("Open after a restart, its key-file pass sampled every 1 ms", benchPassEvery, func() {
		v, err := Open(r.b.Context(), r.f, u, r.o)
		if err != nil {
			r.b.Fatalf("Open after the restart: %v", err)
		}
		r.v = v
	})
	r.logf("Open's pass held %+v; anchors records %d entries; %d passes in all", lastPass(), len(r.v.anchors.Entries), len(passes))
}

// caseSentinelFlood is the sentinel flood: every seen segment not
// delivered, and files not delivered at unknown names past S4-10's share.
func caseSentinelFlood(r *caseRun) {
	r.openAndFill()
	r.rec.off.Store(true)
	empty := 0
	err := filepath.WalkDir(filepath.Join(r.root, "log"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		empty++
		return os.WriteFile(p, nil, 0o644)
	})
	if err != nil {
		r.b.Fatal(err)
	}
	const unknown = 20000
	for i := range unknown {
		id := wire.ObjectIDOf(benchBytes(uint64(i)|1<<59, 32))
		writeFile(r.b, r.root, format.SegmentPath(id), benchBytes(uint64(i)|1<<58, 64))
	}
	r.rec.off.Store(false)
	r.logf("every one of the %d files of log/ replaced by an empty file, and %d files at unknown segment names that do not hash to them", empty, unknown)
	r.phase("a full listing finding every seen segment not delivered: one judge, and saves of every sentinel/xx file and of timers", benchSampleEvery, func() {
		r.fullListing("the flood's first listing")
	})
	st := r.v.Status()
	r.logf("Status: report-only %v, %d segments listed, %d more; not delivered %+v; overflow %+v", r.v.Snapshot().ReportOnly(), len(st.ReportOnly.Segments), st.ReportOnly.More, st.Waiting.NotDelivered, st.Overflow)
	r.phase("a full listing past the grace: every seen segment counts, report-only", benchSampleEvery, func() {
		r.clock.Advance(r.o.Limits.Grace)
		r.refresh("the flood's listing past the grace")
	})
	st = r.v.Status()
	r.logf("Status: report-only %v, %d segments listed, %d more", r.v.Snapshot().ReportOnly(), len(st.ReportOnly.Segments), st.ReportOnly.More)
	if !r.v.Snapshot().ReportOnly() {
		r.fail("past the grace, with every seen segment not delivered, the view is not report-only")
	}
}

// caseCopiesFlood is the copies flood (the note of 2026-12-14 beside the
// plan's 6.11, after questions Q28 and Q29): shard folders of log/ renamed
// as sync conflicts rename them, so the identifications of their segments
// fill S4-11's 2 MiB of log/.
func caseCopiesFlood(r *caseRun) {
	if sc := r.y.scaled; sc != nil {
		caps := defaultTableCaps()
		caps.segBytes = sc.logBytes
		r.o.caps = &caps
		r.logf("the small year lowers S4-11's budget of log/'s rows of files that cannot merge to %d bytes (benchScaled)", caps.segBytes)
	}
	r.openAndFill()
	const renamed = 24 // [judgement: about 9,400 copies at 100,000 segments, past the budget's 5,600 or so]
	copies := 0
	for b := range renamed {
		from := filepath.Join(r.root, "log", fmt.Sprintf("%02x", b))
		ents, err := os.ReadDir(from)
		if err != nil {
			r.b.Fatal(err)
		}
		copies += len(ents)
		if err := os.Rename(from, from+" (1)"); err != nil {
			r.b.Fatal(err)
		}
	}
	r.logf("%d shard folders of log/ renamed \"<xx> (1)\", holding %d segments", renamed, copies)
	listing := func(name string) {
		before := r.f.reads()
		r.phase(name, benchSampleEvery, func() { r.fullListing(name) })
		st := r.v.Status()
		r.logf("%s read %d files of the vault folder; report-only %v; overflow %+v", name, r.f.reads()-before, r.v.Snapshot().ReportOnly(), st.Overflow)
	}
	listing("the first full listing after the renames, identifying the copies")
	listing("the next full listing, reading again the copies past the budget")

	// A shard folder in which one file cannot merge, and a new segment of
	// another device that lands in it: how long it waits (the note of
	// 2026-12-14 beside 5.7's S4-11 bullet).
	shard := fmt.Sprintf("%02x", renamed)
	junkID := wire.ObjectIDOf(benchBytes(1<<57, 32))
	junk := "log/" + shard + "/" + junkID.String() + ".ccj"
	writeFile(r.b, r.root, junk, benchBytes(1<<56, 512))
	r.phase("a refresh finding a file that cannot merge", benchSampleEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("the file that cannot merge")
	})
	node := benchNodeID(r.y.folders + r.y.files + r.y.deleted + 600)
	var seg []byte
	for i := uint64(1); ; i++ {
		rec := format.Record{Kind: format.KindPut, NodeID: node, Name: fmt.Sprintf("Late %d", i), NodeKind: format.NodeFolder, Modified: 1, Written: 1}
		seg = r.tv.segmentOf(r.k1, 0x77, 1, [32]byte{}, rec)
		if wire.ObjectIDOf(seg).Shard() == shard {
			break
		}
	}
	writeFile(r.b, r.root, format.SegmentPath(wire.ObjectIDOf(seg)), seg)
	waited := -1
	r.phase("refreshes a minute apart until a new segment in that shard folder merges", benchSampleEvery, func() {
		for m := 1; m <= 30; m++ {
			r.clock.Advance(time.Minute)
			r.refresh("the wait")
			if _, ok := r.v.Snapshot().Node(node); ok {
				waited = m
				return
			}
		}
	})
	r.logf("a new segment of another device in a shard folder of log/ in which one file cannot merge merged after %d minutes (Limits.FullListing is %v; -1: not within 30)", waited, r.o.Limits.FullListing)
	if waited < 0 {
		r.fail("the new segment did not merge within 30 minutes")
	}
}

// renamedCopies is the start of the two cases of renamed shard folders
// after copies-flood (caseRefusedCopies, caseRebuildCopies): the small
// year's budget of S4-11 lowered as copies-flood lowers it (benchScaled),
// every case's start (openAndFill), then the first 24 shard folders of
// log/ renamed "<xx> (1)", as copies-flood renames them, about 9,400 of the
// year's segments sitting under them.
func renamedCopies(r *caseRun) {
	if sc := r.y.scaled; sc != nil {
		caps := defaultTableCaps()
		caps.segBytes = sc.logBytes
		r.o.caps = &caps
		r.logf("the small year lowers S4-11's budget of log/'s rows of files that cannot merge to %d bytes (benchScaled)", caps.segBytes)
	}
	r.openAndFill()
	const renamed = 24
	copies := 0
	for b := range renamed {
		from := filepath.Join(r.root, "log", fmt.Sprintf("%02x", b))
		ents, err := os.ReadDir(from)
		if err != nil {
			r.b.Fatal(err)
		}
		copies += len(ents)
		if err := os.Rename(from, from+" (1)"); err != nil {
			r.b.Fatal(err)
		}
	}
	r.logf("%d shard folders of log/ renamed \"<xx> (1)\", holding %d segments", renamed, copies)
}

// logTree logs, after the phase when, what shows the path the session's
// tree took: the seen set's rows and those unmerged, Status.Merged, the
// stops, the view's overlay and whether it is report-only, and the tree's
// rows that no head uses and deleted nodes kept (tree.TestOnlyRows; the
// main Claude session's decision J80 of 2026-12-26), which one-at-a-time
// merges of out-of-order versions leave and a Builder does not.
func (r *caseRun) logTree(when string) {
	st := r.v.Status()
	_, rows := r.seenBytes()
	unmerged := 0
	r.v.seen.each(func(rw *seenRow) {
		if rw.unmerged() {
			unmerged++
		}
	})
	snap := r.v.Snapshot()
	h, c, d := tree.TestOnlyRows(snap.Snapshot)
	r.logf("%s: %d rows in the seen set, %d unmerged, merged %v, %d stops, the view's overlay %d bytes, report-only %v, rebuilding %v; free head rows %d, free chunk rows %d, deleted nodes kept %d",
		when, rows, unmerged, st.Merged, len(st.Stops), snap.OverlayBytes(), snap.ReportOnly(), snap.Rebuilding(), h, c, d)
}

// caseRefusedCopies is an Open whose cache is refused while 24 shard
// folders of log/ sit renamed "<xx> (1)" (renamedCopies; finding
// j82-cures-refused-cache-over-renamed-folders of the adversarial check of
// the design of the main Claude session's decision J82 of 2026-12-27, which
// its decision J83 has checked here): the session closed, writing the
// cache, then an Open whose cache is refused for its key (forceRebuild).
// Its step 7 cannot read the renamed folders' segments at their correct
// names, so Open's listing, full after a rebuild (decision G5), finds them
// in the renamed folders and merges them (LR-10): since decision J82 into
// step 7's Builder, kept open through the listing (buildAtOpen;
// firstsync.go), before it one batch at a time into step 7's finished
// tree, which went over Q3's 106 MiB at 1.2 million versions [the check's
// run on 6423297: 118.77 MiB]. The Close and the Open are phases checked
// against benchLimit, as every phase is, and the Open's time is reported.
// No fill of the inline-table cache follows the Open, as the check's case
// has it: content homes in the renamed folders past S4-11's budget of
// identified copies wait (F-023), Read giving an error of class waiting
// that readWhole takes as a failure, on the builds before and after J82
// alike, as copies-flood's residual has it; so the steady point after the
// Open holds no inline table, up to 8 MiB below Q3's steady state.
func caseRefusedCopies(r *caseRun) {
	renamedCopies(r)
	r.closeAs("Close after the renames, writing the cache")
	r.o = forceRebuild(r.o)
	r.open("an Open whose cache is refused, 24 shard folders of log/ renamed \"<xx> (1)\"")
	r.logTree("after that Open")
}

// caseRebuildCopies is a rebuild during the session over the same renamed
// shard folders, reported only: every point of the case is reported and
// none fails the run (knownLimit), by the main Claude session's decision
// J83 of 2026-12-27 on finding in-session-rebuild-merges-renamed-one-at-a-time
// (MAJOR) of the adversarial check of the design of its decision J82. After
// the renames (renamedCopies), a failed read of the history file, made as
// the rebuild case makes one, asks for a rebuild, which the next refresh
// makes before its listing (rebuildInSession): the rebuild cannot read the
// renamed folders' segments at their correct names, and the same refresh's
// listing, full after a rebuild (decision G5), finds them and merges them
// one batch at a time into the rebuilt tree, which decision J82 leaves as
// it is. The check measured that refresh over Q3's 106 MiB at 1.2 million
// versions, on 6423297 and on J82's design alike [127.06 and 127.83 MiB].
// The root cause, many one-batch merges into a tree of the year's scale,
// of which the long session's leftovers (cause S1 of round 2's analysis)
// are another case, was put to the owner (decision J83): asked whether
// slice 4 should ship with this path and the others of that cause listed
// as known gaps past Q3, their root cause left to the design round before
// M3, the owner answered "ship" on 2026-12-27 (the main Claude session's
// decision J85). A later change that removes the root cause makes the case
// checked, by taking out the marks below.
func caseRebuildCopies(r *caseRun) {
	why := "the rebuild-copies case, reported only: a known gap past Q3 that the owner accepted for slice 4, the root cause of finding in-session-rebuild-merges-renamed-one-at-a-time left to the design round before M3 (decisions J83 and J85)"
	for _, name := range []string{
		"Open with the cache, and its catch-up",
		"filling the inline-table cache to 8 MiB",
		rebuildCopiesPhase,
		"the last Close",
	} {
		r.knownLimit(name, why)
		r.knownLimit(benchBetween+name, why)
	}
	renamedCopies(r)
	failing := false
	r.fault = func(gen [16]byte, write bool) error {
		if failing && !write {
			return fmt.Errorf("%w: a block of the history file cannot be read", errInjected)
		}
		return nil
	}
	node := benchNodeID(r.y.folders + 1)
	s := r.v.Snapshot()
	heads, err := s.Heads(node)
	if err != nil || len(heads) == 0 {
		r.b.Fatalf("the file to read has no head: %v", err)
	}
	failing = true
	_, _, err = s.Version(node, heads[0].ID)
	failing = false
	s = nil
	r.logf("the read with the history file failing gave %v", err)
	r.phase(rebuildCopiesPhase, benchSampleEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("the rebuild")
	})
	r.logTree("after that refresh")
}

// rebuildCopiesPhase is the phase of caseRebuildCopies that the check
// measured over Q3.
const rebuildCopiesPhase = "a refresh that rebuilds the tree, then lists the renamed folders' segments and merges them"

// caseAcceptFlood is the accept flood (decisions J14 and J27; the findings
// per-row-maps-break-q3 and accept-holds-every-dropped-seen-entry of the
// checks of the revision of sub-steps 11 and 12): every segment of the
// year but the imports leaves log/, and the person accepts the folder.
func caseAcceptFlood(r *caseRun) {
	if sc := r.y.scaled; sc != nil {
		budget := sc.accept
		r.o.acceptCaps = &budget
		r.logf("the small year lowers the accepted list's budget to %d versions and %d segments (benchScaled)", budget.versions, budget.unknown)
	}
	r.openAndFill()
	keep := map[string]bool{}
	for _, n := range r.facts.Imports {
		keep[n] = true
	}
	removed := 0
	r.rec.off.Store(true)
	err := filepath.WalkDir(filepath.Join(r.root, "log"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(r.root, p)
		if err != nil {
			return err
		}
		if keep[filepath.ToSlash(rel)] {
			return nil
		}
		removed++
		return os.Remove(p)
	})
	r.rec.off.Store(false)
	if err != nil {
		r.b.Fatal(err)
	}
	r.logf("%d segments removed from log/, the %d import segments kept", removed, len(r.facts.Imports))
	r.phase("a full listing finding them missing, report-only", benchSampleEvery, func() { r.fullListing("the missing segments' listing") })
	var p AcceptPlan
	r.phase("PlanAcceptFolder", benchSampleEvery, func() {
		var err error
		if p, err = r.v.PlanAcceptFolder(r.b.Context()); err != nil {
			r.b.Fatalf("PlanAcceptFolder: %v", err)
		}
	})
	r.logf("the plan drops %d segments listed and %d more, %d nodes listed and %d more versions, %d still arriving",
		len(p.Missing), p.MissingMore, len(p.Nodes), p.NodesMore, p.StillArriving)
	var res AcceptResult
	loads, saves := r.acceptedLoads.Load(), r.acceptedSaves.Load()
	r.phase("AcceptFolder: the seen reset, the accepted list within the owner's cap, the rebuild during the session", benchSampleEvery, func() {
		var err error
		if res, err = r.v.AcceptFolder(r.b.Context(), r.u, p); err != nil {
			r.b.Fatalf("AcceptFolder: %v", err)
		}
	})
	r.logf("AcceptResult: %d versions, %d segments of unknown versions, incomplete %v; the view report-only %v",
		len(res.Versions), len(res.Unknown), res.Incomplete, r.v.Snapshot().ReportOnly())
	// The acceptance's saves of accepted carry the mark of the rows it held
	// and clear it (decisions J78 and J79), each sampled (sampleDir).
	r.logf("the acceptance loaded accepted %d times and saved it %d times, each sampled; the mark of the rows it held set %v after it",
		r.acceptedLoads.Load()-loads, r.acceptedSaves.Load()-saves, r.v.ss.heldUnlisted)
	r.phase("a refresh after the acceptance", benchSampleEvery, func() { r.fullListing("the refresh after the acceptance") })
	if r.v.Snapshot().ReportOnly() {
		r.fail("after the acceptance and a full listing, the view is report-only")
	}
}

// caseOrphans is the orphaned vault (decisions G1, G20 and G29; the note of
// 2026-12-15 beside the plan's 6.11): a first sync of the year, whose
// folders arrive late, so its 200,000 files are orphan roots, past S4-10's
// share of 4,096 (timerShares.orphanRoots); the spell past the share falls
// due an hour later, at a whole full listing.
func caseOrphans(r *caseRun) {
	folderSegs := (r.y.folders + benchImportPerSeg - 1) / benchImportPerSeg
	late := filepath.Join(r.cdir, "late")
	if err := os.MkdirAll(late, 0o755); err != nil {
		r.b.Fatal(err)
	}
	var lateFiles, lateNames []string
	for i, n := range r.facts.Imports[:folderSegs] {
		p := filepath.Join(late, fmt.Sprintf("%07d-%s", i, n[strings.LastIndexByte(n, '/')+1:]))
		if err := os.Rename(filepath.Join(r.root, filepath.FromSlash(n)), p); err != nil {
			r.b.Fatal(err)
		}
		lateFiles, lateNames = append(lateFiles, p), append(lateNames, n)
	}
	// A first sync: a state folder of its own, no cache.
	r.o.StateRoot = filepath.Join(r.cdir, "first sync")
	if sc := r.y.scaled; sc != nil {
		shares := defaultTimerShares(r.o.tableCaps())
		shares.orphanRoots = sc.orphanRoots
		r.o.shares = &shares
		r.logf("the small year lowers S4-10's share of orphan roots to %d (benchScaled)", shares.orphanRoots)
	}
	r.logf("the %d import segments that hold the year's %d folders arrive late", folderSegs, r.y.folders)
	r.open("a first sync's Open, the folders not arrived: the tree rebuilt, every file an orphan root")
	roots := func(when string) {
		s := r.v.Snapshot()
		_, more := s.OrphanRootsAfter(nil, 1)
		st := r.v.Status()
		r.logf("%s: about %d orphan roots; %d under Recovered; overflow %+v; released unread %d", when, more+1, len(s.ListRecovered()), st.Overflow, st.OrphansReleasedUnread)
	}
	roots("after the first sync's Open")
	r.fillInline()
	r.phase("the release merge, the spell past the share due at a whole full listing an hour on", benchSampleEvery, func() {
		r.clock.Advance(r.o.Limits.OrphanHold + time.Minute)
		r.refresh("the release")
	})
	roots("after the release")

	// A step adding 16 new roots past the share, released into Recovered
	// at once while the spell is due.
	missing := benchNodeID(r.y.folders + r.y.files + r.y.deleted + 700)
	var recs []format.Record
	for i := range 16 {
		recs = append(recs, format.Record{Kind: format.KindPut, NodeID: benchNodeID(r.y.folders + r.y.files + r.y.deleted + 800 + i), ParentID: missing,
			Name: fmt.Sprintf("New orphan %02d.txt", i), NodeKind: format.NodeFile, Modified: 1, Written: 1})
	}
	s1 := r.tv.segmentOf(r.k1, 0x78, 1, [32]byte{}, recs...)
	r.phase("a step adding 16 roots past the share to Recovered", benchSampleEvery, func() {
		writeFile(r.b, r.root, format.SegmentPath(wire.ObjectIDOf(s1)), s1)
		r.clock.Advance(time.Minute)
		r.refresh("the new roots")
	})
	roots("after the new roots")

	// A step bringing one import segment's folders home, with a new root of
	// the least node id, which takes room in the share (decision G2).
	least := format.NodeID{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	s2 := r.tv.segmentOf(r.k1, 0x78, 2, sha256.Sum256(s1), format.Record{Kind: format.KindPut, NodeID: least, ParentID: missing,
		Name: "The least orphan.txt", NodeKind: format.NodeFile, Modified: 2, Written: 2})
	r.phase(fmt.Sprintf("a step bringing %d folders home while a new root takes room in the share", min(r.y.folders, benchImportPerSeg)), benchSampleEvery, func() {
		r.linkSide(lateFiles, lateNames, 0, 1)
		writeFile(r.b, r.root, format.SegmentPath(wire.ObjectIDOf(s2)), s2)
		r.clock.Advance(time.Minute)
		r.refresh("the parents home")
	})
	roots("after the parents came home")

	// An Open whose listing brings the rest home while timers holds a
	// spell, the orphan clock keeping the record of the roots the tree it
	// started from reported, not that tree, until its first run (decision
	// G20, as the main Claude session's decision J80 changes it).
	r.closeAs("Close before the last Open")
	r.linkSide(lateFiles, lateNames, 1, len(lateFiles))
	r.clock.Advance(time.Minute)
	r.open("an Open whose listing brings every other root home while timers holds the spell (decision G20)")
	roots("after that Open")
}

// caseRebuild is a rebuild during the session (decision G19; layout LR-13;
// the plan's 3.4, "Unpublish first"): after a failed read of the history
// file, the next refresh publishes the placeholder and rebuilds, the old
// tree let go before the Builder first appends.
func caseRebuild(r *caseRun) {
	r.openAndFill()
	var (
		failing   bool
		oldGen    [16]byte
		old       weak.Pointer[tree.Snapshot]
		armed     bool
		appended  bool
		reachable bool
	)
	r.fault = func(gen [16]byte, write bool) error {
		if failing && !write {
			return fmt.Errorf("%w: a block of the history file cannot be read", errInjected)
		}
		if armed && write && !appended && gen != oldGen {
			appended = true
			runtime.GC()
			runtime.GC()
			reachable = old.Value() != nil
		}
		return nil
	}
	node := benchNodeID(r.y.folders + 1)
	s := r.v.Snapshot()
	heads, err := s.Heads(node)
	if err != nil || len(heads) == 0 {
		r.b.Fatalf("the file to read has no head: %v", err)
	}
	failing = true
	_, _, err = s.Version(node, heads[0].ID)
	failing = false
	if !errors.Is(err, tree.ErrStore) {
		r.b.Fatalf("with the history file failing, Version gives %v, want an error wrapping tree.ErrStore", err)
	}
	s = nil
	oldGen, _ = r.v.hist.made()
	old, armed = weak.Make(r.v.tree), true
	r.phase("a rebuild during the session, the placeholder published first (LR-13)", benchSampleEvery, func() {
		r.clock.Advance(time.Minute)
		r.refresh("the rebuild")
	})
	r.logf("the rebuild's Builder appended: %v; the old tree reachable then: %v; the view is the placeholder: %v", appended, reachable, r.v.Snapshot().Rebuilding())
	if !appended || reachable {
		r.fail("as the rebuild's Builder first appended (%v), the tree it replaces was reachable: %v; want it let go (decision G19)", appended, reachable)
	}
	r.fillInlineAs("filling the inline-table cache to 8 MiB again, after the rebuild")
}

// caseHistory is the history queries' case (decisions J26, J27 and J64;
// the note of 2026-12-15 beside the plan's 6.11): the bound on history
// queries as built, with its own counts (tree.DeriveFacts) after each step.
// The steps that measure the known limits decision J61 records, batches
// beside holds and the derivation of large chunk lists, are reported only
// (knownLimit); every other step is checked. Its two steps that hold
// History iterations through a refresh follow the M2 design's rule for M3,
// which takes the snapshot again whenever a newer one is published (the
// design's 1.4; the layout's LR-22): the iterations are stopped as the
// refresh publishes its first view and begun again on the newest view once
// it returns (restartAtView; the main Claude session's decision J80 of
// 2026-12-26, on cause H1 of the analysis of this case at 1.2 million
// versions: held through the refresh, the view the eight began on kept
// 43.80 MiB of pages the refresh had copied [measured there]).
func caseHistory(r *caseRun) {
	if sc := r.y.scaled; sc != nil {
		pol := defaultCachePolicy()
		pol.afterRefresh = sc.cacheAfter
		r.o.cachePol = &pol
		r.logf("the small year lowers the segments merged after which a refresh writes the cache to %d (benchScaled)", pol.afterRefresh)
	}
	r.openAndFill()
	ctx := r.b.Context()
	facts := func(when string) tree.DeriveFacts {
		f := r.v.bound.Facts()
		r.logf("the bound, %s: %+v", when, f)
		return f
	}
	type pulled struct {
		next func() (tree.VersionView, error, bool)
		stop func()
	}
	start := func(s *Snapshot, node format.NodeID) pulled {
		next, stop := iter.Pull2(s.HistoryContext(ctx, node, false))
		if _, err, ok := next(); !ok || err != nil {
			r.b.Fatalf("a History of node %x: its first version: %v, %v", node[:4], err, ok)
		}
		return pulled{next, stop}
	}
	drain := func(p pulled) int {
		n := 1
		for {
			_, err, ok := p.next()
			if !ok {
				break
			}
			if err != nil {
				r.b.Fatalf("a History: %v", err)
			}
			n++
		}
		p.stop()
		return n
	}
	// restartAtView has the History iterations *ps follow the M2 design's
	// rule for M3 through the next refresh: it stops each as the refresh
	// publishes its first view (onPublish), which comes after the
	// refresh's first holds; the func it returns, called once the refresh
	// has returned, begins them again on the newest view, as begin makes
	// them, and reports whether a view was published. A refresh that
	// publishes no view leaves them on the view they began on, still the
	// newest. Each begun again starts at its first version: History cannot
	// go on from a version on a newer view [repo: its API].
	restartAtView := func(ps *[]pulled, begin func(s *Snapshot) []pulled) func() bool {
		stopped := false
		r.onPublish = func() {
			r.onPublish = nil
			r.logf("the bound as the refresh publishes its first view, before %d History iterations stop: %+v", len(*ps), r.v.bound.Facts())
			for _, p := range *ps {
				p.stop()
			}
			*ps, stopped = nil, true
		}
		return func() bool {
			r.onPublish = nil
			if stopped {
				*ps = begin(r.v.Snapshot())
			}
			return stopped
		}
	}
	merge := func(folder, what string) {
		files, names := sideSegments(r.b, filepath.Join(r.dir, folder))
		r.phase(fmt.Sprintf("merging %s, %d segments", what, len(files)), benchSampleEvery, func() {
			r.linkSide(files, names, 0, len(files))
			r.clock.Advance(time.Minute)
			r.refresh("merging " + what)
		})
	}
	auto := benchNodeID(r.y.folders)
	small := func(i int) format.NodeID { return benchNodeID(r.facts.SmallNode + i) }
	// The session's segments arrive a batch at a time from their order on
	// disk, as in the year case (sideOrder; decision J74).
	session := newSideOrder(r.b, filepath.Join(r.dir, yearSession), r.cdir)
	next := 0
	arrive := func(n int, advance time.Duration) {
		session.link(r.b, r.root, next, next+n)
		next += n
		r.clock.Advance(advance)
		r.refresh("the history case's arrivals")
	}
	facts("after Open")

	// Eight History iterations of the autosaved file, each stopped after
	// its first version, while a refresh saves a batch, merges its steps
	// and writes the cache (more than an hour since the session began, and
	// 2,000 segments merged since the cache was written), a batch of the
	// session left for the refresh beside the small files' iterations. The
	// eight follow the M2 design's rule for M3 through the refresh: stopped
	// as it publishes its first view, eight begun again on the newest view
	// once it returns, within the phase (restartAtView).
	first := min(2000, max(session.n-benchSessionBatch, 0))
	var eight []pulled
	beginEight := func(s *Snapshot) []pulled {
		var ps []pulled
		for range 8 {
			ps = append(ps, start(s, auto))
		}
		return ps
	}
	r.phase("eight History iterations of the autosaved file begun", benchSampleEvery, func() {
		eight = beginEight(r.v.Snapshot())
	})
	facts("eight Histories begun")
	written := r.cacheWrites.Load()
	r.phase(fmt.Sprintf("a refresh merging %d segments an hour on, beside the eight", first), benchSampleEvery, func() {
		again := restartAtView(&eight, beginEight)
		arrive(first, 61*time.Minute)
		if again() {
			r.logf("the eight begun again on the newest view: %+v", r.v.bound.Facts())
		} else {
			r.logf("that refresh published no view: the eight kept the view they began on")
		}
	})
	pol := r.o.cachePolicy()
	r.logf("that refresh wrote the cache: %v (the write policy: %d segments merged since the last write, not within %v of it)", r.cacheWrites.Load() > written, pol.afterRefresh, pol.within)
	facts("after that refresh")
	for _, p := range eight {
		p.stop()
	}
	eight = nil

	// 64 History iterations of small files in progress beside a refresh's
	// holds, each then read to its end: their batches stand beside the
	// holds the refresh makes before it publishes its first view, up to
	// the whole limit (decision J61 (a)); then, by the M2 design's rule for
	// M3, they are stopped and begun again on the newest view
	// (restartAtView).
	merge(yearSmall, fmt.Sprintf("%d small files of %d versions each", benchSmallHistories, r.y.smallHistory))
	beside := fmt.Sprintf("%d History iterations of small files begun, then a refresh's holds beside their batches, then each read whole", benchSmallHistories)
	r.knownLimit(beside, "batches beside holds (decision J61 (a))")
	beginSmall := func(s *Snapshot) []pulled {
		var ps []pulled
		for i := range benchSmallHistories {
			ps = append(ps, start(s, small(i)))
		}
		return ps
	}
	r.phase(beside, benchSampleEvery, func() {
		ps := beginSmall(r.v.Snapshot())
		r.logf("the bound, the %d begun: %+v", benchSmallHistories, r.v.bound.Facts())
		again := restartAtView(&ps, beginSmall)
		arrive(benchSessionBatch, time.Minute)
		r.logf("the bound, after the refresh beside them: %+v", r.v.bound.Facts())
		if again() {
			r.logf("the bound, the %d begun again on the newest view: %+v", benchSmallHistories, r.v.bound.Facts())
		}
		total := 0
		for _, p := range ps {
			total += drain(p)
		}
		r.logf("the %d small Histories gave %d versions", benchSmallHistories, total)
	})
	facts("after the small Histories")

	// Decision J50's mixed order: small iterations first, then one whose
	// set nears the limit, which the bound as built keeps beside their
	// batches (decision J61 (a)).
	mixed := fmt.Sprintf("J50's mixed order: %d History iterations of small files begun, then the autosaved file's", benchSmallHistories)
	r.knownLimit(mixed, "a set kept beside batches (decision J61 (a))")
	r.phase(mixed, benchSampleEvery, func() {
		s := r.v.Snapshot()
		var ps []pulled
		for i := range benchSmallHistories {
			ps = append(ps, start(s, small(i)))
		}
		big := start(s, auto)
		r.logf("the bound, the autosaved file's begun beside them: %+v", r.v.bound.Facts())
		for _, p := range ps {
			drain(p)
		}
		r.logf("the autosaved file's History gave %d versions", drain(big))
	})
	facts("after the mixed order")

	// Decision J51's history of 125,000 versions, merged, then read whole:
	// its set larger than the limit runs alone.
	merge(yearHistory, fmt.Sprintf("a history of %d versions of one file", r.y.history))
	long := benchNodeID(r.facts.HistoryNode)
	f0 := facts("before the long history is read")
	var got int
	r.phase(fmt.Sprintf("a History of %d versions read whole (decision J51)", r.y.history), benchSampleEvery, func() {
		got = drain(start(r.v.Snapshot(), long))
	})
	f1 := facts("after it")
	r.logf("the long History gave %d versions with %d derivations", got, f1.Derives-f0.Derives)
	if got != r.y.history {
		r.fail("the long History gave %d versions, want %d", got, r.y.history)
	}

	// The churn (item (5) of the note of 2026-12-15 under the plan's 2.2):
	// the iterations of two files whose sets do not fit together, read in
	// turn; and the autosaved file's beside a lookup that derives another
	// file's chain, the oldest version of small file 0, every 64 versions
	// [judgement: every 64].
	r.phase("the churn: two files' History iterations in turn, and one beside lookups", benchSampleEvery, func() {
		s := r.v.Snapshot()
		before := r.v.bound.Facts().Derives
		a, b := start(s, auto), start(s, long)
		for aok, bok := true, true; aok || bok; {
			if aok {
				_, _, aok = a.next()
			}
			if bok {
				_, _, bok = b.next()
			}
		}
		a.stop()
		b.stop()
		mid := r.v.bound.Facts().Derives
		c := start(s, auto)
		lookups := 0
		for i := 1; ; i++ {
			if _, _, ok := c.next(); !ok {
				break
			}
			if i%64 == 0 {
				if _, ok, err := s.VersionContext(ctx, small(0), r.facts.SmallFirst); err != nil || !ok {
					r.b.Fatalf("a lookup of small file 0's first version: %v, %v", ok, err)
				}
				lookups++
			}
		}
		c.stop()
		r.logf("the churn: %d derivations for two files' Histories in turn; %d for one beside %d lookups", mid-before, r.v.bound.Facts().Derives-mid, lookups)
	})
	facts("after the churn")

	// One derivation of a file with large chunk lists (decision J61 (c)):
	// a Version of its first version, which derives its chain, whose
	// newest rows the set keeps whole, chunk lists included, while they
	// hold fewer than the tree's cap of 65,536 chunk-list entries (cause
	// H4 of the analysis of the history case at 1.2 million versions of
	// 2026-12-26; decision J80).
	merge(yearChunky, fmt.Sprintf("a file of %d versions of %d chunks each", r.y.chunky, benchChunkyChunks))
	chunky := fmt.Sprintf("one Version of the first version of a file of %d versions of %d chunks each, which derives its chain", r.y.chunky, benchChunkyChunks)
	r.knownLimit(chunky, "a derivation of large chunk lists (decision J61 (c))")
	r.phase(chunky, benchSampleEvery, func() {
		if _, ok, err := r.v.Snapshot().VersionContext(ctx, benchNodeID(r.facts.ChunkyNode), r.facts.ChunkyFirst); err != nil || !ok {
			r.b.Fatalf("the chunk-heavy file's first version: %v, %v", ok, err)
		}
	})
	facts("at the end")
}

// caseSaveAccepted pins one SaveAccepted of a full accepted list at the
// owner's cap (decisions J48, J55 and J64; the notes of 2026-12-15 beside
// the plan's 6.11): what one save allocates, the smallest of
// benchSaveRuns runs, each measured alone, with no sampler running, on the
// state folder itself (the engine starts no goroutine), which fails above
// benchSaveAccepted; then one more save, sampled. Then the mark of the rows
// an acceptance held at that cap (decisions J78 and J79; finding
// mark-cost-not-measured-beside-tree of the check of the mark), each a
// phase checked against benchLimit, as every phase but the two of
// largestStep: the listing that clears the mark, as a rebuild during the
// session makes it once it has read every row an acceptance held, one load
// and one save of the full list beside the session's tree (Vault.listUnread,
// called as rebuildInSession calls it, under the gate); then the Close
// before the Open that finds the mark set (closeAs); then that Open, which
// lists each row its tree does not hold, none here, the list holding all
// the segments of unknown versions it may, and clears it, one load and one
// save of the full list beside Open's tree (Vault.relistAtOpen).
func caseSaveAccepted(r *caseRun) {
	r.openAndFill()
	b := r.v.o.acceptBudget()
	a := &state.Accepted{Versions: make([]state.AcceptedVersion, b.versions), Unknown: make([]state.AcceptedSegment, b.unknown), Incomplete: true}
	for i := range a.Versions {
		a.Versions[i] = state.AcceptedVersion{Version: sha256.Sum256(fmt.Appendf(nil, "version %d", i)), Node: benchNodeID(i), Kind: uint8(format.KindPut), Own: i < 100}
	}
	for i := range a.Unknown {
		a.Unknown[i] = state.AcceptedSegment{ObjectID: benchNodeID(1<<20 + i), Tag: [16]byte{0x54, 1}, Seq: uint64(i + 1)}
	}
	dir := r.rawDir()
	var runs []uint64
	for range benchSaveRuns {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		err := dir.SaveAccepted(a)
		runtime.ReadMemStats(&m1)
		if err != nil {
			r.b.Fatalf("SaveAccepted: %v", err)
		}
		runs = append(runs, m1.TotalAlloc-m0.TotalAlloc)
	}
	least := slices.Min(runs)
	r.logf("one SaveAccepted of a full accepted list, %d versions and %d segments, allocates %d bytes, the smallest of %d runs %v; it fails above %d [judgement]",
		len(a.Versions), len(a.Unknown), least, len(runs), runs, benchSaveAccepted)
	r.rep.Metrics = append(r.rep.Metrics, memMetric{float64(least), "save-accepted-B"})
	if least > benchSaveAccepted {
		r.fail("one SaveAccepted at the owner's cap allocates %d bytes, the smallest of %d runs, over %d", least, len(runs), benchSaveAccepted)
	}
	r.phase("one more save of the full accepted list, sampled", benchPassEvery, func() {
		if err := dir.SaveAccepted(a); err != nil {
			r.b.Fatalf("SaveAccepted: %v", err)
		}
	})
	// cleared fails the case unless accepted on disk, and the session,
	// hold the mark cleared.
	cleared := func(when string) {
		acc, err := r.rawDir().LoadAccepted()
		if err != nil {
			r.b.Fatalf("%s: LoadAccepted: %v", when, err)
		}
		r.logf("%s: accepted holds %d versions and %d segments of unknown versions, incomplete %v, the mark set %v",
			when, len(acc.Versions), len(acc.Unknown), acc.Incomplete, acc.HeldUnlisted)
		if acc.HeldUnlisted || r.v.ss.heldUnlisted {
			r.fail("%s: the mark of the rows an acceptance held is still set", when)
		}
	}
	marked := *a
	marked.HeldUnlisted = true
	if err := dir.SaveAccepted(&marked); err != nil {
		r.b.Fatalf("SaveAccepted: %v", err)
	}
	r.v.ss.heldUnlisted = true
	loads, saves := r.acceptedLoads.Load(), r.acceptedSaves.Load()
	r.phase("the listing that clears the mark of the rows an acceptance held, at the owner's cap: one load and one save of the full list", benchPassEvery, func() {
		r.v.gate.Lock()
		defer r.v.gate.Unlock()
		res, err := r.v.listUnread()
		if err != nil {
			r.b.Fatalf("the listing that clears the mark: %v", err)
		}
		if len(res.Unknown) > 0 {
			r.fail("the listing that clears the mark listed %d segments; want none, every row being merged", len(res.Unknown))
		}
	})
	r.logf("the listing that clears the mark loaded accepted %d times and saved it %d times", r.acceptedLoads.Load()-loads, r.acceptedSaves.Load()-saves)
	cleared("after the listing that clears the mark")
	if err := dir.SaveAccepted(&marked); err != nil {
		r.b.Fatalf("SaveAccepted: %v", err)
	}
	r.closeAs("a Close before the Open that finds the mark set")
	loads, saves = r.acceptedLoads.Load(), r.acceptedSaves.Load()
	r.open("an Open that finds the mark of the rows an acceptance held set, at the owner's cap of 32,768 versions and 8,192 segments of unknown versions, and clears it")
	r.logf("that Open loaded accepted %d times and saved it %d times", r.acceptedLoads.Load()-loads, r.acceptedSaves.Load()-saves)
	cleared("after the Open that finds the mark set")
}

// rawDir returns the state package's own folder of the session: its state
// folder is the engine's heldDir over the benchmark's sampleDir over it.
func (r *caseRun) rawDir() stateDir {
	dir := r.v.ss.dir
	if hd, ok := dir.(heldDir); ok {
		dir = hd.stateDir
	}
	if sd, ok := dir.(*sampleDir); ok {
		dir = sd.stateDir
	}
	if _, ok := dir.(*state.Dir); !ok {
		r.b.Fatalf("the session's state folder is %T, not the state package's", dir)
	}
	return dir
}

// caseRefusedCache is an Open whose cache is refused (decision G8): written
// under other Unicode tables, it is refused from its key, decoded first,
// before the tree, and the Open rebuilds the tree.
func caseRefusedCache(r *caseRun) {
	r.o = forceRebuild(r.o)
	r.open("an Open whose cache is refused from its key, and the rebuild at Open that follows")
	r.fillInline()
}

// caseFirstSync is the year's own first sync, its folders present: the path
// every new device runs, which no other case checks (the main Claude
// session's decision J80 of 2026-12-26; the analysis of the orphans case
// at 1.2 million versions of that date, its cause B1). An Open with a state
// folder of its own and no cache, whose full listing admits every segment of
// the year and of its catch-up, saves each batch and gives it to the
// Builder, which it finishes once the listing of log/ ends (firstsync.go);
// then the inline-table cache filled, so the steady point after it is
// Q3's; and the last Close, which writes the cache that the Open's rebuild
// of an empty seen set forces (LR-10). Each phase, and the steady point
// after it, is checked against benchLimit, as every phase but the two of
// decision J78 is; the Open's time is reported.
func caseFirstSync(r *caseRun) {
	r.o.StateRoot = filepath.Join(r.cdir, "first sync")
	r.open("the year's first sync, its folders present: a state folder of its own, no cache, the tree built in one pass (decision J80)")
	st := r.v.Status()
	_, rows := r.seenBytes()
	r.logf("after the first sync: %d rows in the seen set, merged %v, the view report-only %v, %d stops; the view's overlay holds %d bytes of rows",
		rows, st.Merged, r.v.Snapshot().ReportOnly(), len(st.Stops), r.v.Snapshot().OverlayBytes())
	if rows < r.facts.Segments {
		r.fail("the first sync's seen set holds %d rows; want the year's %d segments and its catch-up", rows, r.facts.Segments)
	}
	r.fillInline()
}

// caseFirstSyncCut is the year's first sync cut short, then the next Open
// (the main Claude session's decision J82 of 2026-12-27, finding
// cut-first-sync-resumes-one-at-a-time of the review of the build of its
// decision J80): a first sync with a state folder of its own, cut by the end
// of its context as its listing's first batch is saved, as a quit cuts it,
// so that the seen set holds that batch's rows; then the next Open, whose
// step 7 finds no cache and keeps its rebuild's Builder open through the
// listing, which admits the rest of the year (buildAtOpen; firstsync.go).
// Before decision J82 that Open merged the rest one batch at a time, and at
// 1.2 million versions it took more than an hour and went over Q3's 106 MiB
// at five points [the adversarial check of J82's design, on 6423297:
// 1h20m15s, its floor 152.35 MiB]. The cut first sync is the case's
// preparation, unsampled, after the baseline, so whatever it leaves counts
// in M2; the case fails unless it ended with the end of its context and
// the seen set in its state folder, read back from there (readState),
// holds a row, as the seam that cuts it counts a batch as its save begins,
// before its rows are written (finding cut-premise-counted-before-save of
// the review of the build of decision J82). The next Open, the inline-table
// cache filled, and the last Close are phases checked against benchLimit,
// as every phase but the two of decision J78 is, and the Open's time is
// reported.
func caseFirstSyncCut(r *caseRun) {
	r.o.StateRoot = filepath.Join(r.cdir, "first sync cut")
	r.baseline()
	o := r.o
	ctx, cancel := context.WithCancel(r.b.Context())
	batches, saved := 0, 0
	o.countBatch = func(c batchCounts) {
		batches++
		saved += c.segments
		if batches == 1 {
			cancel()
		}
	}
	r.rec.off.Store(true)
	cut, err := Open(ctx, r.f, r.u, o)
	rows := 0
	if err != nil && errors.Is(err, context.Canceled) {
		rows = len(readState(r.b, o.StateRoot, r.tv.ID).seen)
	}
	r.rec.off.Store(false)
	cancel()
	switch {
	case err == nil:
		cut.Close()
		r.b.Fatalf("the first sync was not cut (%d batches, %d segments saved)", batches, saved)
	case !errors.Is(err, context.Canceled):
		r.b.Fatalf("the cut first sync: %v; want the end of its context", err)
	case rows == 0:
		r.b.Fatalf("the cut first sync left no row in the seen set of its state folder (%d batches, %d segments counted as their saves began), so the next Open would be a clean first sync", batches, saved)
	}
	r.logf("the year's first sync cut by the end of its context as its first batch was saved (%d batches, %d segments saved, %d rows in its state folder's seen set): Open gave %v", batches, saved, rows, err)
	r.open("the next Open after the year's first sync was cut as its first batch was saved")
	r.logTree("after that Open")
	r.fillInline()
}
