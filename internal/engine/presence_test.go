// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// tagP is the device tag of the segment that names the presence test's
// packs.
const tagP byte = 0x0c

// packFix is a vault folder whose one segment puts four files, each of one
// chunk in a pack of its own, the four packs in four shard folders of
// packs/, each at its correct name (F-013) and longer than the end of its
// frame, with a session of it, through a store whose listing of the shard
// folders of packs/ marked closed fails.
type packFix struct {
	t         *testing.T
	lv        *listingVault
	o         Options
	clock     *fakeClock
	root      string
	s         *recordingFolder
	v         *Vault
	packs     []wire.ObjectID
	nodes     []format.NodeID
	seg       string // the shard folder of log/ of the segment
	mu        sync.Mutex
	closed    map[string]bool // shard folders of packs/
	logClosed bool
	n         int
}

// packWhole is the length of a pack the fixture plants whole: more than the
// end of its one frame, 42 bytes of header and 40 of seal past its 1,000
// plain bytes; packShort is the length of one cut short.
const (
	packWhole = 4096
	packShort = 50
)

// packPut returns a put of a file node of its own, {tag, n} under the root,
// of 1,000 plain bytes in one chunk of the pack pack, its frame the first
// after the pack's header.
func packPut(tag, n byte, pack wire.ObjectID) format.Record {
	return format.Record{
		Kind: format.KindPut, NodeID: format.NodeID{tag, n}, Name: fmt.Sprintf("file %d", n),
		NodeKind: format.NodeFile, Size: 1000, Modified: 1, Written: 1,
		Chunks: []format.ChunkRef{{Location: format.InPack, ChunkID: format.ChunkID{tag, n}, Object: pack, Offset: format.ObjectHeaderSize, SealedLen: 1040, PlainLen: 1000}},
	}
}

// newPackFix returns the fixture, its session opened at the clock's epoch.
// The store fails every call of the shard folder of log/ that holds the
// fixture's segment, its listing and the reading of its files, while
// logClosed is set.
func newPackFix(t *testing.T, name string) *packFix {
	x := &packFix{t: t, lv: newListingVault(t, name), closed: map[string]bool{}}
	x.o, x.clock = testOptions(t, name)
	f := newVaultFolder(t)
	x.root = f.Root()
	putKeyFile(t, f, 0, x.lv.kf0)
	shards := map[byte]bool{}
	var recs []format.Record
	for i := 0; len(x.packs) < 4; i++ {
		id := junkID(fmt.Sprintf("%s: pack %d", name, i))
		if shards[id[0]] {
			continue
		}
		shards[id[0]] = true
		n := byte(len(x.packs) + 1)
		x.packs, x.nodes = append(x.packs, id), append(x.nodes, format.NodeID{tagP, n})
		recs = append(recs, packPut(tagP, n, id))
		x.plantPack(len(x.packs)-1, packWhole)
	}
	b := x.lv.tv.segmentOf(x.lv.k1, tagP, 1, [32]byte{}, recs...)
	plantFile(t, x.root, "log/"+segName(b), b)
	x.seg = wire.ObjectIDOf(b).Shard()
	x.s = newRecordingFolder(f)
	x.s.failCalls(func(c storeCall) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		switch {
		case c.Kind == store.KindPack && (c.Method == "List" || c.Method == "ListEach") && x.closed[c.Name]:
			return errUnlistable
		case c.Kind == store.KindSegment && x.logClosed && (c.Name == x.seg || strings.HasPrefix(c.Name, x.seg+"/")):
			return errUnlistable
		}
		return nil
	})
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	t.Cleanup(func() { x.v.Close() })
	for i, n := range x.nodes {
		if _, ok := x.v.Snapshot().Node(n); !ok {
			t.Fatalf("Open does not show file %d", i+1)
		}
	}
	return x
}

// pack returns the name of pack i at its correct name, relative to the
// vault folder.
func (x *packFix) pack(i int) string { return format.PackPath(x.packs[i]) }

// plantPack writes pack i at its correct name, size bytes long, and gives
// its shard folder a new time, so a listing lists it.
func (x *packFix) plantPack(i, size int) {
	plantFile(x.t, x.root, x.pack(i), make([]byte, size))
	x.bump(x.packs[i].Shard())
}

// bump gives the shard folder folder of packs/ a new time, so a listing
// lists it.
func (x *packFix) bump(folder string) {
	x.n++
	setModTime(x.t, x.root, "packs/"+folder, fakeEpoch.Add(time.Duration(3000+x.n)*time.Second))
}

// move moves pack i from its correct name to rel, relative to the vault
// folder.
func (x *packFix) move(i int, rel string) {
	x.t.Helper()
	to := filepath.Join(x.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		x.t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(x.root, filepath.FromSlash(x.pack(i))), to); err != nil {
		x.t.Fatal(err)
	}
	x.bump(x.packs[i].Shard())
}

// at sets the clock to the epoch and d, and refreshes.
func (x *packFix) at(d time.Duration) {
	x.t.Helper()
	x.clock.Set(fakeEpoch.Add(d))
	mustRefresh(x.t, x.v)
}

// missing fails unless Status counts the packs of want missing or short,
// the oldest first seen at oldest, past of them past the grace, and lists
// those past the grace, given by want's index and first-seen time, oldest
// first, each with the version of its file; unless timers keeps the
// first-seen time of each pack of want; and unless the view is not
// report-only and shows each file (F-023: "not here yet", never damage).
func (x *packFix) missing(when string, want map[int]time.Time) {
	x.t.Helper()
	st := x.v.Status()
	w := st.Waiting.DataMissing
	now := x.clock.Now()
	var oldest time.Time
	var past []int
	for i, first := range want {
		if oldest.IsZero() || first.Before(oldest) {
			oldest = first
		}
		if now.Sub(first) >= x.o.Limits.Grace {
			past = append(past, i)
		}
	}
	slices.SortFunc(past, func(a, b int) int {
		if c := want[a].Compare(want[b]); c != 0 {
			return c
		}
		return strings.Compare(string(x.packs[a][:]), string(x.packs[b][:]))
	})
	x.t.Logf("%s: Status counts %d missing, %d past the grace, the oldest first seen at %v, and lists %d", when, w.Count, w.PastGrace, w.Oldest.UTC(), len(st.MissingData))
	if w.Count != len(want) || w.PastGrace != len(past) || len(want) > 0 && !w.Oldest.Equal(oldest) {
		x.t.Errorf("%s: Status counts %d missing, %d past the grace, the oldest first seen at %v; want %d, %d, at %v", when, w.Count, w.PastGrace, w.Oldest.UTC(), len(want), len(past), oldest)
	}
	if len(st.MissingData) != len(past) {
		x.t.Errorf("%s: Status lists %d missing packs past the grace; want %d", when, len(st.MissingData), len(past))
	} else {
		for k, i := range past {
			m := st.MissingData[k]
			view, _ := x.v.Snapshot().Node(x.nodes[i])
			wantRef := []tree.VersionRef{{Node: x.nodes[i], Version: view.Winner.Representative}}
			if m.Object != x.packs[i] || !m.Since.Equal(want[i]) || !slices.Equal(m.Versions, wantRef) || m.More != 0 {
				x.t.Errorf("%s: Status lists %x first seen at %v with versions %v and %d more; want pack %d, %x, at %v with %v", when, m.Object, m.Since.UTC(), m.Versions, m.More, i, x.packs[i], want[i], wantRef)
			}
		}
	}
	tm := loadTimers(x.t, x.o.StateRoot, x.lv.tv.ID)
	got := map[wire.ObjectID]int64{}
	for _, m := range tm.DataMissing {
		got[m.ObjectID] = m.FirstSeen
	}
	for i, first := range want {
		if t, ok := got[x.packs[i]]; !ok || t != first.UnixNano() {
			x.t.Errorf("%s: timers gives pack %d the first-seen time %v (%v); want %v", when, i, time.Unix(0, t).UTC(), ok, first)
		}
	}
	if len(got) != len(want) {
		x.t.Errorf("%s: timers keeps %d first-seen times of missing data; want %d", when, len(got), len(want))
	}
	if x.v.Snapshot().ReportOnly() {
		x.t.Errorf("%s: the view is report-only; missing data is waiting (F-023), never report-only", when)
	}
	for i, n := range x.nodes {
		if _, ok := x.v.Snapshot().Node(n); !ok {
			x.t.Errorf("%s: the view does not show file %d", when, i+1)
		}
	}
}

// kept fails unless Status counts the packs of want missing or short, the
// oldest first seen at oldest, and timers keeps the first-seen time of each
// pack of want and no other: what a session keeps while the tree does not
// hold the versions that name them, so that the view does not show them.
func (x *packFix) kept(when string, want map[int]time.Time) {
	x.t.Helper()
	w := x.v.Status().Waiting.DataMissing
	var oldest time.Time
	for _, first := range want {
		if oldest.IsZero() || first.Before(oldest) {
			oldest = first
		}
	}
	x.t.Logf("%s: Status counts %d missing, the oldest first seen at %v", when, w.Count, w.Oldest.UTC())
	if w.Count != len(want) || !w.Oldest.Equal(oldest) {
		x.t.Errorf("%s: Status counts %d missing, the oldest first seen at %v; want %d, at %v", when, w.Count, w.Oldest.UTC(), len(want), oldest)
	}
	tm := loadTimers(x.t, x.o.StateRoot, x.lv.tv.ID)
	got := map[wire.ObjectID]int64{}
	for _, m := range tm.DataMissing {
		got[m.ObjectID] = m.FirstSeen
	}
	for i, first := range want {
		if at, ok := got[x.packs[i]]; !ok || at != first.UnixNano() {
			x.t.Errorf("%s: timers gives pack %d the first-seen time %v (%v); want %v", when, i, time.Unix(0, at).UTC(), ok, first)
		}
	}
	if len(got) != len(want) {
		x.t.Errorf("%s: timers keeps %d first-seen times of missing data; want %d", when, len(got), len(want))
	}
}

// TestMissingPackReportedAfter24h checks the presence of packs (design
// 5.7, "Missing data over time"; 11.6; the slice 4 plan's 3.2 step 8,
// built in its sub-step 8): each pack that a kept head names
// (tree.Snapshot.Objects) is checked, as its shard folder of packs/ is
// listed (layout condition LR-18), at every full listing and whenever the
// folder's time changes, by name and size only (design 5.4.1): present at
// its correct name (F-013) and at least as long as the end of the last
// frame its entries name, or it gets a first-seen time, kept in timers
// across a restart; Status counts it at once and, once it has been missing
// or short for 24 hours, lists it with the versions whose content it holds
// (tree.Snapshot.Using), so M3 can heal them; the view stays writable and
// shows those files, the data being "not here yet" (F-023); and a pack
// that comes back clears its time. No device reads the packs here: nothing
// calls Read. Its cases:
//   - a pack dropped, found once its shard folder's time changes, and a
//     pack cut short, found at the next full listing, each reported 24 hours
//     after it was first found so and not a minute before, across a restart;
//     a restart while the shard folder of log/ that holds the segment naming
//     them cannot be read keeps their times, though the tree then holds no
//     version that names them (finding
//     pack-time-dropped-at-open-without-its-segment), that restart's Open
//     made to rebuild the tree, the cache written under other Unicode tables
//     (forceRebuild; the main Claude session's decision C7 of 2026-12-14),
//     since an Open that takes the cache keeps the segment's versions and
//     this case's Break-it-by part would not turn it red; and both clear
//     once they are back whole;
//   - a pack whose shard folder of packs/ cannot be listed gets a first-seen
//     time too, and is reported 24 hours on, until the folder can be listed;
//   - a pack under another name in its shard folder, as a sync client's
//     conflict copy, one in a renamed shard folder "<xx> (1)", and one at
//     its correct file name in a shard folder that sorts before its own
//     (finding renamed-folder-subcase-unpinned), are not read by content
//     (F-019): each counts as missing, and is reported after 24 hours (the
//     slice 4 plan's question Q23, a residual against F-019);
//   - 66 packs missing for 24 hours, one of them named by 4,096 versions:
//     Status lists the oldest 64, by first-seen time and then object id,
//     each with at most 64 versions and More counting the rest, and the
//     facts the listing keeps hold no more of them (findings
//     missing-data-caps-unpinned and missing-data-versions-keep-using-array).
//
// Not yet: a pack that Read finds missing, of a version that is not a kept
// head, which the next refresh is to give a first-seen time too (6.6's
// row); Read is the plan's sub-step 10.
//
// Rules: F-023, F-188.
// Break it by: check packs only when Read finds one missing (every missing
// step fails); or count a pack present at any length (the cut-short pack's
// steps fail); or keep the time of a pack that comes back (the steps after
// it returns fail); or give a missing pack the time of each Open (the
// steps from the first restart on fail); or give the packs of a shard
// folder that cannot be listed no time (the unlistable case fails); or
// count a pack present by an object id its file name holds, whatever folder
// holds it (the renamed case fails); or count a pack present at its correct
// file name in any shard folder (the renamed case fails at packs/00/); or
// let a pack that no kept head names lose its time while a seen segment is
// not merged (the restart that cannot read the segment fails); or list
// every pack missing past the grace, or every version of each (the 66
// packs' case fails); or keep every version the tree gives of a listed pack
// (the 66 packs' case fails: the facts keep over 128 KiB alive).
func TestMissingPackReportedAfter24h(t *testing.T) {
	t.Run("dropped and cut short, then back", missingPackDroppedAndShort)
	t.Run("a shard folder of packs/ that cannot be listed", missingPackUnlistableFolder)
	t.Run("renamed, Q23", missingPackRenamed)
	t.Run("64 packs listed, 64 versions of each", missingPackCaps)
}

func missingPackDroppedAndShort(t *testing.T) {
	x := newPackFix(t, "missing packs dropped")
	x.missing("at Open, every pack whole", nil)
	if err := os.Remove(filepath.Join(x.root, filepath.FromSlash(x.pack(0)))); err != nil {
		t.Fatal(err)
	}
	x.bump(x.packs[0].Shard())
	t1 := fakeEpoch.Add(time.Minute)
	x.at(time.Minute)
	x.missing("a minute on, pack 0 dropped, its folder's time changed", map[int]time.Time{0: t1})
	plantFile(t, x.root, x.pack(1), make([]byte, packShort))
	t2 := fakeEpoch.Add(x.o.Limits.FullListing)
	x.at(x.o.Limits.FullListing)
	x.missing("at the next full listing, pack 1 cut short", map[int]time.Time{0: t1, 1: t2})
	// A restart while the shard folder of log/ that holds the segment
	// naming the packs cannot be read, its Open made to rebuild the tree
	// (forceRebuild): the rebuild cannot read the segment, so the tree
	// holds no version that names them, and they keep their times; once
	// the folder is read again, a minute on, the segment merges and the
	// packs are missing as before.
	x.v.Close()
	x.mu.Lock()
	x.logClosed = true
	x.mu.Unlock()
	x.clock.Set(fakeEpoch.Add(12 * time.Hour))
	x.v = mustOpen(t, x.s, x.lv.u, forceRebuild(x.o))
	x.kept("at an Open that cannot read the segment naming the packs", map[int]time.Time{0: t1, 1: t2})
	x.mu.Lock()
	x.logClosed = false
	x.mu.Unlock()
	x.at(12*time.Hour + time.Minute)
	x.missing("the segment read again, a minute on", map[int]time.Time{0: t1, 1: t2})
	x.clock.Set(t1.Add(x.o.Limits.Grace - time.Minute))
	mustRefresh(t, x.v)
	x.missing("a minute before 24 hours after pack 0 was first found missing", map[int]time.Time{0: t1, 1: t2})
	x.clock.Set(t1.Add(x.o.Limits.Grace))
	mustRefresh(t, x.v)
	x.missing("24 hours after pack 0 was first found missing", map[int]time.Time{0: t1, 1: t2})
	x.clock.Set(t2.Add(x.o.Limits.Grace - time.Minute))
	mustRefresh(t, x.v)
	x.missing("a minute before 24 hours after pack 1 was first found short", map[int]time.Time{0: t1, 1: t2})
	x.clock.Set(t2.Add(x.o.Limits.Grace))
	mustRefresh(t, x.v)
	x.missing("24 hours after pack 1 was first found short", map[int]time.Time{0: t1, 1: t2})
	x.clock.Set(t2.Add(x.o.Limits.Grace + time.Hour))
	x.v.Close()
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	x.missing("at the Open after a restart", map[int]time.Time{0: t1, 1: t2})
	x.plantPack(0, packWhole)
	x.plantPack(1, packWhole)
	x.at(t2.Sub(fakeEpoch) + x.o.Limits.Grace + time.Hour + x.o.Limits.FullListing)
	x.missing("both back whole, at the next full listing", nil)
}

func missingPackUnlistableFolder(t *testing.T) {
	x := newPackFix(t, "missing packs unlistable")
	shard := x.packs[2].Shard()
	x.mu.Lock()
	x.closed[shard] = true
	x.mu.Unlock()
	t1 := fakeEpoch.Add(x.o.Limits.FullListing)
	x.at(x.o.Limits.FullListing)
	x.missing("pack 2's shard folder cannot be listed", map[int]time.Time{2: t1})
	x.clock.Set(t1.Add(x.o.Limits.Grace))
	mustRefresh(t, x.v)
	x.missing("24 hours on, the folder still cannot be listed", map[int]time.Time{2: t1})
	x.mu.Lock()
	x.closed[shard] = false
	x.mu.Unlock()
	x.bump(shard)
	x.at(t1.Sub(fakeEpoch) + x.o.Limits.Grace + x.o.Limits.FullListing)
	x.missing("the folder listed again, pack 2 whole", nil)
}

// missingPackCaps is the case of Status.MissingData's bounds, the main
// Claude session's decision E4 (finding missing-data-caps-unpinned): 65
// packs of one file each, and the pack P that 4,096 files name, are missing
// from Open, P's object id the least; 24 hours on, Status counts all 66
// past the grace and lists 64 of them, P first, with the first 64 of its
// versions (tree.Snapshot.Using) and the 4,032 others counted in More, then
// the next 63 by object id, each with its one version. The facts the
// listing keeps hold those 64 versions of P, not every version the tree
// gave (finding missing-data-versions-keep-using-array): what they keep
// alive is under 128 KiB, measured as the live heap that dropping them
// frees (runtime.MemStats.HeapAlloc after a collection).
func missingPackCaps(t *testing.T) {
	const singles, shared = 65, 4096
	lv := newListingVault(t, "missing packs caps")
	o, clock := testOptions(t, "missing packs caps")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	p := wire.ObjectID{0x00, 0x00, 0x01}
	put := func(kind byte, i int, pack wire.ObjectID) format.Record {
		r := packPut(tagP, 0, pack)
		r.NodeID, r.Name = format.NodeID{tagP, kind, byte(i >> 8), byte(i)}, fmt.Sprintf("file %d-%d", kind, i)
		r.Chunks[0].ChunkID = format.ChunkID{tagP, kind, byte(i >> 8), byte(i)}
		return r
	}
	var recs []format.Record
	var others []wire.ObjectID
	for i := 0; len(others) < singles; i++ {
		id := junkID(fmt.Sprintf("missing packs caps: pack %d", i))
		if bytes.Compare(id[:], p[:]) <= 0 {
			continue
		}
		recs = append(recs, put(1, len(others), id))
		others = append(others, id)
	}
	for i := range shared {
		recs = append(recs, put(2, i, p))
	}
	seg := lv.tv.segmentOf(lv.k1, tagP, 1, [32]byte{}, recs...)
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	v := mustOpen(t, f, lv.u, o)
	t.Cleanup(func() { v.Close() })
	clock.Set(fakeEpoch.Add(o.Limits.Grace))
	mustRefresh(t, v)
	st := v.Status()
	w := st.Waiting.DataMissing
	t.Logf("24 hours on: Status counts %d missing, %d past the grace, and lists %d", w.Count, w.PastGrace, len(st.MissingData))
	if w.Count != singles+1 || w.PastGrace != singles+1 || len(st.MissingData) != missingDataList {
		t.Fatalf("24 hours on, Status counts %d missing, %d past the grace, and lists %d; want %d, %d and %d", w.Count, w.PastGrace, len(st.MissingData), singles+1, singles+1, missingDataList)
	}
	slices.SortFunc(others, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	using := v.Snapshot().Using(p)
	if m := st.MissingData[0]; m.Object != p || !m.Since.Equal(fakeEpoch) || !slices.Equal(m.Versions, using[:missingVersions]) || m.More != shared-missingVersions {
		t.Errorf("Status lists first %x since %v with %d versions and %d more; want P, since %v, with the first %d of its %d versions and %d more", m.Object, m.Since.UTC(), len(m.Versions), m.More, fakeEpoch, missingVersions, len(using), shared-missingVersions)
	}
	for k, m := range st.MissingData[1:] {
		if m.Object != others[k] || len(m.Versions) != 1 || m.More != 0 {
			t.Errorf("Status lists %x with %d versions and %d more at %d; want %x, the %dth pack of one file by object id, with its one version", m.Object, len(m.Versions), m.More, k+1, others[k], k+1)
		}
	}
	st = Status{}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	v.lfacts.Store(&listFacts{})
	runtime.GC()
	runtime.ReadMemStats(&m1)
	held := int64(m0.HeapAlloc) - int64(m1.HeapAlloc)
	t.Logf("the listing's facts kept %d bytes alive", held)
	if held > 128<<10 {
		t.Errorf("the listing's facts kept %d bytes alive; want under 128 KiB, %d versions of P at most", held, missingVersions)
	}
}

func missingPackRenamed(t *testing.T) {
	x := newPackFix(t, "missing packs renamed")
	shard := x.packs[3].Shard()
	x.move(3, "packs/"+shard+"/"+x.packs[3].String()+" (1).ccp")
	x.move(2, "packs/"+x.packs[2].Shard()+" (1)/"+x.packs[2].String()+".ccp")
	// A pack at its correct file name in a shard folder that sorts before
	// its own, listed before it: the pack of 0 and 1 whose folder is not
	// "00".
	early := 0
	if x.packs[0].Shard() == "00" {
		early = 1
	}
	x.move(early, "packs/00/"+x.packs[early].String()+".ccp")
	t1 := fakeEpoch.Add(x.o.Limits.FullListing)
	x.at(x.o.Limits.FullListing)
	x.missing("pack 3 under a conflict name, pack 2 in a renamed shard folder, another in packs/00/", map[int]time.Time{2: t1, 3: t1, early: t1})
	x.clock.Set(t1.Add(x.o.Limits.Grace))
	mustRefresh(t, x.v)
	x.missing("24 hours on", map[int]time.Time{2: t1, 3: t1, early: t1})
}
