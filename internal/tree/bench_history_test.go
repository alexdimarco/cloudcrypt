// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// benchGapVersion is the version of the autosaved file that the history
// fixture leaves out of its year, so that it can arrive late: the version
// after it names it, so it is a pending name, and its arrival sends the
// node down the slow path. It is old enough that every Descends of the
// benchmark walks above it.
const benchGapVersion = 10

// historyYear is the year the history benchmarks read: 1.2 million
// versions in design 9.3's mix without M3's window (379,680 segments), so
// that the autosaved file has the layout's 125,000 versions (section 1)
// and a Descends can reach 100,000 versions back (section 8). The memory
// benchmark's year at the design's rate leaves room for only 90,000.
var historyYear = benchYear{name: "history", folders: 20000, files: 200000, deleted: 120000, autosaves: 125000, edits: 600000, renames: 15000}

// historyFixture is the year of 1.2 million versions that the history
// benchmarks read, built once.
type historyFixture struct {
	y       benchYear
	st      *fileStore
	store   *Snapshot // every row in the store
	overlay *Snapshot // the newest versions of the autosaved file in the overlay
	full    *Snapshot // the overlay at its cap, OverlayCap
	cache   []byte    // store, encoded
	key     CacheKey
	auto    format.NodeID
	// storeTop and overlayTop are the autosaved file's newest version
	// counts in store and in overlay.
	storeTop, overlayTop uint32
	late                 Entry // the autosaved file's version benchGapVersion
	remove               []wire.ObjectID
}

// newHistoryFixture builds the year with the Builder over a file in dir,
// leaving out one version of the autosaved file; then merges 300 more
// autosaves and ordinary segments into the overlay; then merges on until
// the overlay is at its cap.
func newHistoryFixture(b *testing.B, dir string) *historyFixture {
	b.Helper()
	start := time.Now()
	y := historyYear
	fx := &historyFixture{y: y, st: createFileStore(b, filepath.Join(dir, "tree.store-1")), auto: benchNodeID(y.folders)}
	gen := newBenchGen(y, 2)
	bld := NewBuilder(fx.st)
	var ordinary []int
	for n := 0; ; n++ {
		seg, ok := gen.next()
		if !ok {
			break
		}
		if e := &seg[0]; len(seg) == 1 && e.Node == fx.auto && e.Version == benchVersionID(y.folders, benchGapVersion) {
			fx.late = *e
			continue
		}
		if seg[0].Kind != format.KindDelete && len(seg) < benchTempPerSeg && seg[0].Node != fx.auto {
			ordinary = append(ordinary, n)
		}
		if err := bld.Add(seg); err != nil {
			b.Fatal(err)
		}
	}
	s, err := bld.Finish(nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	fx.store, fx.storeTop = s, gen.count[y.folders]-1
	for i := range 1000 {
		fx.remove = append(fx.remove, benchSegmentID(ordinary[i*len(ordinary)/1000]))
	}
	fx.key = CacheKey{StoreGen: [16]byte{0x47, 4}, StoreLen: fx.st.length()}
	var buf bytes.Buffer
	if err := s.Encode(&buf, fx.key); err != nil {
		b.Fatal(err)
	}
	fx.cache = buf.Bytes()

	gen.afterYear = true
	autos := 0
	for autos < 300 {
		seg, _ := gen.next()
		if seg[0].Node == fx.auto {
			autos++
		}
		if s, _, err = Merge(s, Input{Add: seg}); err != nil {
			b.Fatal(err)
		}
	}
	fx.overlay, fx.overlayTop = s, gen.count[y.folders]-1
	for s.OverlayBytes() < benchOverlayCap {
		seg, _ := gen.next()
		if s, _, err = Merge(s, Input{Add: seg}); err != nil {
			b.Fatal(err)
		}
	}
	fx.full = s
	b.Logf("history fixture: %d versions in %d segments, store %d bytes, cache %d bytes, autosaved file at version %d (%d in the overlay's snapshot); built in %v",
		fx.y.plan().versions, fx.y.plan().segments, fx.st.length(), len(fx.cache), fx.storeTop, fx.overlayTop, time.Since(start).Round(time.Millisecond))
	return fx
}

// workingSet returns how far the live heap rose above where it was while
// fn ran, sampled every millisecond by another goroutine (condition
// LR-17): the highest sample, and the highest floor (peak).
func workingSet(fn func()) (high, floor uint64) {
	base := liveAfterGC()
	rec := newPeakRecorder(false)
	rec.setPhase("call")
	stop := rec.every(time.Millisecond)
	fn()
	stop()
	pk := rec.peaks["call"]
	return pk.live - min(pk.live, base), pk.floor - min(pk.floor, base)
}

// runReaders measures fn called on readers goroutines at once, b.N calls in
// all, shared out among them, with the fixture's Store reading through
// handles handles of its file (fileStore.useHandles). It reports per call
// the time by the wall clock (ns/op), the mean time a reader spent on its
// call (ns/call), so a reader that waits for another's reads shows there,
// and the Store's reads and the bytes they returned; and the working set
// of one call by each reader at once (condition LR-17). Before the timed
// calls each reader makes one call, and with two readers or more the Store
// holds each read until another reader's is in flight (fileStore.meetReads):
// the benchmark fails unless two were, since its figures would then not be
// of concurrent reads. Reads come from the page cache.
func runReaders(b *testing.B, fx *historyFixture, readers, handles int, fn func(b *testing.B)) {
	b.ReportAllocs()
	defer fx.st.useHandles(b, handles)()
	// each makes calls(i) calls on reader i's goroutine, every reader at
	// once, and returns the time the readers spent, summed.
	each := func(calls func(i int) int) time.Duration {
		var spent atomic.Int64
		var wg sync.WaitGroup
		for i := range readers {
			wg.Go(func() {
				t0 := time.Now()
				for range calls(i) {
					fn(b)
				}
				spent.Add(int64(time.Since(t0)))
			})
		}
		wg.Wait()
		return time.Duration(spent.Load())
	}
	met := true
	work, floor := workingSet(func() {
		if readers < 2 {
			each(func(int) int { return 1 })
			return
		}
		m, stop := fx.st.meetReads()
		each(func(int) int { return 1 })
		stop()
		met = m.met.Load()
	})
	if !met {
		b.Fatalf("no two of the %d readers' reads of the Store were in flight at once, so the figures would not be of concurrent reads", readers)
	}
	share := func(i int) int {
		if i < b.N%readers {
			return b.N/readers + 1
		}
		return b.N / readers
	}
	r0, rb0 := fx.st.reads.Load(), fx.st.readBytes.Load()
	b.ResetTimer()
	spent := each(share)
	b.StopTimer()
	b.ReportMetric(float64(spent.Nanoseconds())/float64(b.N), "ns/call")
	b.ReportMetric(float64(work)/(1<<20), "work-MiB")
	b.ReportMetric(float64(floor)/(1<<20), "workfloor-MiB")
	b.ReportMetric(float64(fx.st.reads.Load()-r0)/float64(b.N), "reads/op")
	b.ReportMetric(float64(fx.st.readBytes.Load()-rb0)/float64(b.N), "read-B/op")
}

// BenchmarkTreeHistory is layout section 8's history benchmarks, over the
// year of 1.2 million versions with its file autosaved every minute (about
// 125,000 versions): Descends from the autosaved file's head to a version
// 1, 10, 1,000 and 100,000 versions back and to one it does not descend
// from; Version of a non-head; History; the slow path on the autosaved
// file, a version of it arriving late; Chunk, the dedup lookup, of a chunk
// the autosaved file's head names, of one an ordinary file's head names,
// and of one no head names, and Heads of the autosaved file, each of which
// reads the block that holds a head's chunk list, one for each head
// (layout section 8, cut 1); Heads of a folder, whose head has no chunk
// list, which since cut 5 of layout section 8 reads the block that holds
// the folder's put, for its modified time; Node, Heads and a late edit, a
// put whose base is the put the delete names, of one of the year's
// temporary files, put and then deleted, which since cut 3 of layout
// section 8 is a deleted node out of memory, and Node of a node the
// snapshot does not hold, a lookup
// that misses the node table and the directory of deleted nodes; Spill of
// an overlay at its cap; Encode and Decode; and the removal
// of 1,000 segments. Each reading one is
// run with every row in the store, with the newest rows in the overlay, and
// from a newly opened file, and reports, beside its time, the Store's
// reads and the bytes they returned per call and the working set of one
// call (condition LR-17). Reads come from the page cache: a cold cache was
// not measured. The Concurrent cases run Descends 1,000 versions back and
// History of the store's snapshot from 1, 4 and 8 readers at once, over
// the file's one handle and over a handle each, and report per call the
// wall-clock time, the time a reader spent, the reads and the bytes read
// (runReaders; layout section 4, and section 8's run on Windows of
// "concurrent readers on one handle"). It fails on any error, when an
// answer is wrong, and when no two concurrent readers' reads of the Store
// are in flight at once. Run it with -run '^$' -bench BenchmarkTreeHistory
// -timeout 0.
// Break it by: set benchGapVersion to 124500, inside the versions a
// Descends of 1,000 versions back walks; it then answers false. Or make
// Snapshot.Descends hold a mutex of the package until it returns: the
// readers' reads in Concurrent/Descends then never overlap.
func BenchmarkTreeHistory(b *testing.B) {
	fx := newHistoryFixture(b, b.TempDir())
	n := fx.auto
	variants := []struct {
		name   string
		s      *Snapshot
		top    uint32
		reopen bool
	}{
		{"store", fx.store, fx.storeTop, false},
		{"overlay", fx.overlay, fx.overlayTop, false},
		{"reopened", fx.store, fx.storeTop, true},
	}
	// run measures fn as one call per iteration, with the Store's reads
	// per call and one call's working set.
	run := func(b *testing.B, reopen bool, fn func(b *testing.B)) {
		b.ReportAllocs()
		work, floor := workingSet(func() { fn(b) })
		r0, rb0 := fx.st.reads.Load(), fx.st.readBytes.Load()
		b.ResetTimer()
		for range b.N {
			if reopen {
				b.StopTimer()
				fx.st.reopen(b)
				b.StartTimer()
			}
			fn(b)
		}
		b.StopTimer()
		b.ReportMetric(float64(work)/(1<<20), "work-MiB")
		b.ReportMetric(float64(floor)/(1<<20), "workfloor-MiB")
		b.ReportMetric(float64(fx.st.reads.Load()-r0)/float64(b.N), "reads/op")
		b.ReportMetric(float64(fx.st.readBytes.Load()-rb0)/float64(b.N), "read-B/op")
	}

	for _, back := range []string{"1", "10", "1000", "100000", "false"} {
		for _, v := range variants {
			b.Run(fmt.Sprintf("Descends/back=%s/%s", back, v.name), func(b *testing.B) {
				s, h := v.s, benchVersionID(fx.y.folders, v.top)
				to, want := format.VersionID{0xab}, false
				if back != "false" {
					var k uint32
					fmt.Sscan(back, &k)
					to, want = benchVersionID(fx.y.folders, v.top-k), true
				}
				run(b, v.reopen, func(b *testing.B) {
					if ok, err := s.Descends(n, h, to); err != nil || ok != want {
						b.Fatalf("Descends: %v, %v; want %v", ok, err, want)
					}
				})
			})
		}
	}
	for _, v := range variants {
		b.Run("Version/non-head/"+v.name, func(b *testing.B) {
			s, old := v.s, benchVersionID(fx.y.folders, 1000)
			run(b, v.reopen, func(b *testing.B) {
				if _, ok, err := s.Version(n, old); err != nil || !ok {
					b.Fatalf("Version: %v, %v", ok, err)
				}
			})
		})
		b.Run("History/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				count := 0
				for _, err := range s.History(n, false) {
					if err != nil {
						b.Fatal(err)
					}
					count++
				}
				if count < 100000 {
					b.Fatalf("History gave %d versions", count)
				}
			})
		})
		b.Run("SlowPath/autosave/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				next, _, err := Merge(s, Input{Add: []Entry{fx.late}})
				if err != nil {
					b.Fatal(err)
				}
				if heads, err := next.Heads(n); err != nil || len(heads) != 1 {
					b.Fatalf("after the late version, %d heads, %v", len(heads), err)
				}
			})
		})
	}
	// A file put in the year's imports whose head, in the store, names a
	// chunk in a pack.
	var file format.NodeID
	for f := 0; f < fx.y.files && file == (format.NodeID{}); f++ {
		hs, err := fx.store.Heads(benchNodeID(fx.y.folders + f))
		if err == nil && len(hs) == 1 && len(hs[0].Chunks) > 0 && hs[0].Chunks[0].Location == format.InPack {
			file = benchNodeID(fx.y.folders + f)
		}
	}
	if file == (format.NodeID{}) {
		b.Fatal("no file of the year's imports has a head that names a chunk in a pack")
	}
	// The year's first folder, put in its first segment and never changed.
	folder, folderTime := benchNodeID(0), newBenchGen(fx.y, 2).timeOf(0)
	for _, v := range variants {
		// The autosaved file's winner; the store's and the reopened
		// variants also hold, as a head, the version that the one left
		// out names.
		hs, err := v.s.Heads(n)
		var auto format.ChunkID
		for _, h := range hs {
			if h.Slot == SlotWinner && len(h.Chunks) > 0 {
				auto = h.Chunks[0].ChunkID
			}
		}
		if err != nil || auto == (format.ChunkID{}) {
			b.Fatalf("the autosaved file's heads: %d, %v; want a winner with a chunk list", len(hs), err)
		}
		// The file's head in this snapshot, which may be an edit after the
		// year.
		fh, err := v.s.Heads(file)
		if err != nil || len(fh) == 0 || len(fh[0].Chunks) == 0 {
			b.Fatalf("the file's heads: %d, %v", len(fh), err)
		}
		cases := []struct {
			name  string
			id    format.ChunkID
			found bool
		}{{"hit/autosaved", auto, true}, {"hit/file", fh[0].Chunks[0].ChunkID, true}}
		if !v.reopen {
			// A miss reads nothing, so a newly opened file changes nothing.
			cases = append(cases, struct {
				name  string
				id    format.ChunkID
				found bool
			}{"miss", format.ChunkID{0xab, 0xcd}, false})
		}
		for _, c := range cases {
			b.Run("Chunk/"+c.name+"/"+v.name, func(b *testing.B) {
				s := v.s
				run(b, v.reopen, func(b *testing.B) {
					if _, ok, err := s.Chunk(c.id); err != nil || ok != c.found {
						b.Fatalf("Chunk: %v, %v; want %v", ok, err, c.found)
					}
				})
			})
		}
		b.Run("Heads/live/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				if hs, err := s.Heads(n); err != nil || len(hs) == 0 || len(hs[0].Chunks) == 0 {
					b.Fatalf("Heads: %d heads, %v", len(hs), err)
				}
			})
		})
		b.Run("Heads/folder/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				if hs, err := s.Heads(folder); err != nil || len(hs) != 1 || hs[0].NodeKind != format.NodeFolder || hs[0].Modified != folderTime {
					b.Fatalf("Heads of a folder: %+v, %v; want its put, modified at %d", hs, err, folderTime)
				}
			})
		})
	}
	// The year's first temporary file, put and then deleted, which no
	// record names: a deleted node out of memory since cut 3 of layout
	// section 8. Its late edit is a put whose base is the put its delete
	// names, so the merge makes it live again, reading its chain.
	g := newBenchGen(fx.y, 2)
	tmp := fx.y.folders + fx.y.files
	gone := benchNodeID(tmp)
	parent, name := g.placement(tmp)
	size, chunks := g.content(tmp, 2)
	seg := fx.y.plan().segments + 1_000_000
	lateEdit := Entry{
		Version: benchVersionID(tmp, 2), Kind: format.KindPut, Node: gone, Parent: parent, Name: name,
		NodeKind: format.NodeFile, Size: size, Chunks: chunks, Base: []format.VersionID{benchVersionID(tmp, 0)},
		Written: g.timeOf(seg), Modified: g.timeOf(seg), Home: g.home(seg, 0, 1),
	}
	for _, v := range variants {
		if !v.reopen {
			// Node reads nothing, so a newly opened file changes nothing.
			b.Run("Deleted/Node/"+v.name, func(b *testing.B) {
				s := v.s
				run(b, false, func(b *testing.B) {
					if nv, ok := s.Node(gone); !ok || nv.State != StateDeleted || nv.Kind != format.NodeFile {
						b.Fatalf("Node of a deleted file: %+v, %v", nv, ok)
					}
				})
			})
		}
		b.Run("Deleted/Heads/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				if hs, err := s.Heads(gone); err != nil || len(hs) != 1 || hs[0].Slot != SlotDeleteHead {
					b.Fatalf("Heads of a deleted file: %d heads, %v", len(hs), err)
				}
			})
		})
		b.Run("Deleted/late-edit/"+v.name, func(b *testing.B) {
			s := v.s
			run(b, v.reopen, func(b *testing.B) {
				next, _, err := Merge(s, Input{Add: []Entry{lateEdit}})
				if err != nil {
					b.Fatal(err)
				}
				if nv, ok := next.Node(gone); !ok || nv.State != StateLive {
					b.Fatalf("after the late edit, the file is %+v, %v", nv, ok)
				}
			})
		})
	}
	b.Run("Node/absent", func(b *testing.B) {
		run(b, false, func(b *testing.B) {
			if _, ok := fx.store.Node(format.NodeID{0xab, 0xcd}); ok {
				b.Fatal("Node found a node no record names")
			}
		})
	})
	// Concurrent readers of the store's snapshot, over the one handle of
	// its file and over a handle each (layout section 4: "Concurrent
	// history reads may wait on each other; slice 2 measures it, and the
	// engine can open a few read handles if it matters"). Finding
	// concurrency/no-concurrent-history-read-benchmark: every case ran one
	// call at a time. A reader runs on a goroutine of its own, so a failed
	// answer is an error there, not b.Fatal.
	autoTop := benchVersionID(fx.y.folders, fx.storeTop)
	autoBack := benchVersionID(fx.y.folders, fx.storeTop-1000)
	concurrent := []struct {
		name string
		fn   func(b *testing.B)
	}{
		{"Descends/back=1000", func(b *testing.B) {
			if ok, err := fx.store.Descends(n, autoTop, autoBack); err != nil || !ok {
				b.Errorf("Descends: %v, %v; want true", ok, err)
			}
		}},
		{"History", func(b *testing.B) {
			count := 0
			for _, err := range fx.store.History(n, false) {
				if err != nil {
					b.Error(err)
					return
				}
				count++
			}
			if count < 100000 {
				b.Errorf("History gave %d versions", count)
			}
		}},
	}
	for _, q := range concurrent {
		for _, readers := range []int{1, 4, 8} {
			for _, handles := range slices.Compact([]int{1, readers}) {
				b.Run(fmt.Sprintf("Concurrent/%s/readers=%d/handles=%d", q.name, readers, handles), func(b *testing.B) {
					runReaders(b, fx, readers, handles, q.fn)
				})
			}
		}
	}
	// Removal reads the whole store, so it runs before Spill appends to it.
	b.Run("Remove/1000-segments", func(b *testing.B) {
		run(b, false, func(b *testing.B) {
			if _, _, err := Merge(fx.store, Input{Remove: fx.remove}); err != nil {
				b.Fatal(err)
			}
		})
	})
	b.Run("Encode", func(b *testing.B) {
		run(b, false, func(b *testing.B) {
			var w countingWriter
			if err := fx.store.Encode(&w, fx.key); err != nil || w.n != int64(len(fx.cache)) {
				b.Fatalf("Encode wrote %d bytes, %v; want %d", w.n, err, len(fx.cache))
			}
		})
		b.ReportMetric(float64(len(fx.cache)), "cache-B")
	})
	b.Run("Decode", func(b *testing.B) {
		run(b, false, func(b *testing.B) {
			if _, _, err := Decode(bytes.NewReader(fx.cache), int64(len(fx.cache)), fx.st); err != nil {
				b.Fatal(err)
			}
		})
	})
	b.Run("Spill", func(b *testing.B) {
		run(b, false, func(b *testing.B) {
			s, err := fx.full.Spill()
			if err != nil || s.OverlayBytes() != 0 {
				b.Fatalf("Spill: %v", err)
			}
		})
		b.ReportMetric(float64(fx.full.OverlayBytes()), "rows-B")
	})
	runtime.KeepAlive(fx)
}

// countingWriter counts what is written to it and keeps nothing, so that
// Encode's working set is its own.
type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}
