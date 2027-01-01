// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The sentinel's two tests of the slice 4 plan's 6.6 (its sub-step 8):
// TestSentinelMissingSeenSegment and TestSentinelGraceForUndeliveredSeenSegment,
// with the cases that the notes beside sub-step 8 and beside 6.6 list for
// the first-missing time kept per seen row (the owner's choice (a) on the
// plan's question Q31), and the cases of the narrow rule of the main Claude
// session's decision D1.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// sentinelTimeOf returns the first-missing time that this device's state of
// vault under root holds for the seen row id (its sentinel/xx file), and
// whether it holds one.
func sentinelTimeOf(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) (time.Time, bool) {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	sh, err := d.LoadSentinelShard(id[0])
	if err != nil {
		tb.Fatal(err)
	}
	for _, m := range sh.Rows {
		if m.ObjectID == id {
			return time.Unix(0, m.Since).UTC(), true
		}
	}
	return time.Time{}, false
}

// sentinelTimes returns how many first-missing times this device's state of
// vault under root holds, over every shard of the seen set.
func sentinelTimes(tb testing.TB, root string, vault [16]byte) int {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	n := 0
	for b := range 256 {
		sh, err := d.LoadSentinelShard(byte(b))
		if err != nil {
			tb.Fatal(err)
		}
		n += len(sh.Rows)
	}
	return n
}

// removeFile removes the file rel of the vault folder root.
func removeFile(tb testing.TB, root, rel string) {
	tb.Helper()
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
		tb.Fatal(err)
	}
}

// wantReportOnly fails t unless v's view is report-only as want says and
// Status lists n seen segments behind it, with StopReportOnly among its
// stops exactly while it lists one or says the folder holds another vault
// (the main Claude session's decision E5 of 2026-12-14).
func wantReportOnly(t *testing.T, v *Vault, when string, want bool, n int) {
	t.Helper()
	st := v.Status()
	got, segs := v.Snapshot().ReportOnly(), st.ReportOnly.Segments
	stop, wantStop := hasStop(st, StopReportOnly), n > 0 || st.ReportOnly.OtherVault
	if got != want || len(segs) != n || stop != wantStop {
		t.Errorf("%s: report-only %v with %d segments listed, StopReportOnly listed %v; want %v, %d and %v", when, got, len(segs), stop, want, n, wantStop)
	}
}

// errPacksOut is the error the sentinel's fixture gives while packs/ itself
// cannot be listed (sentFix.packsOut).
var errPacksOut = errors.New("engine test: packs/ cannot be listed now")

// sentFix is a vault folder whose three segments, of one shard, merged from
// their shard folder, each at its correct name, as a sync client's folder
// holds them, and a session of it, with a store whose calls the test fails:
// Get of the files marked offline, the listing of the shard folders marked
// closed, or, for a folder marked partial, a listing that hands one file
// over and fails; and the shard times of packs/ while packsOut is set, so
// that a refresh fails once log/ is listed.
type sentFix struct {
	t        *testing.T
	lv       *listingVault
	o        Options
	clock    *fakeClock
	root     string
	s        *recordingFolder
	segs     [][]byte
	ids      []wire.ObjectID
	tags     []byte
	shard    string
	v        *Vault
	mu       sync.Mutex
	offline  map[string]bool // file names relative to log/
	closed   map[string]bool // shard folders of log/
	partial  map[string]bool // shard folders whose ListEach hands one file over and fails
	packsOut bool
	n        int
	// rebuild makes each restart's Open rebuild the tree (forceRebuild).
	rebuild bool
	// reached counts, by shard folder, the listings that partialStore cut
	// short since its partial listing was last ended (endPartial).
	reached map[string]int
}

// newSentFix returns the fixture, its session opened; edit, when set, is
// given the options and the shard's name before the first Open.
func newSentFix(t *testing.T, name string, edit func(*Options, string)) *sentFix {
	x := &sentFix{t: t, lv: newListingVault(t, name), offline: map[string]bool{}, closed: map[string]bool{}, partial: map[string]bool{}, reached: map[string]int{}}
	x.o, x.clock = testOptions(t, name)
	f := newVaultFolder(t)
	x.root = f.Root()
	putKeyFile(t, f, 0, x.lv.kf0)
	byShard := map[byte][]int{}
	var all [][]byte
	for tag := byte(1); len(x.segs) == 0; tag++ {
		if tag == 0 {
			t.Fatal("no three segments of one shard among 255")
		}
		b := x.lv.tv.segmentOf(x.lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		all = append(all, b)
		first := wire.ObjectIDOf(b)[0]
		byShard[first] = append(byShard[first], len(all)-1)
		if len(byShard[first]) == 3 {
			for _, i := range byShard[first] {
				x.segs, x.ids, x.tags = append(x.segs, all[i]), append(x.ids, wire.ObjectIDOf(all[i])), append(x.tags, byte(i+1))
			}
		}
	}
	x.shard = x.ids[0].Shard()
	for i, id := range x.ids {
		plantFile(t, x.root, "log/"+x.shard+"/"+id.String()+".ccj", x.segs[i])
	}
	if edit != nil {
		edit(&x.o, x.shard)
	}
	x.s = newRecordingFolder(f)
	x.s.failCalls(func(c storeCall) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		if c.Kind == store.KindPack && c.Method == "ShardTimes" && x.packsOut {
			return errPacksOut
		}
		if c.Kind != store.KindSegment {
			return nil
		}
		switch {
		case c.Method == "Get" && x.offline[c.Name]:
			return errOffline
		case (c.Method == "List" || c.Method == "ListEach") && x.closed[c.Name]:
			return errUnlistable
		}
		return nil
	})
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	t.Cleanup(func() { x.v.Close() })
	if n := x.shows(); n != 3 {
		t.Fatalf("Open shows %d of the 3 folders, want 3", n)
	}
	return x
}

// partialStore hands one file of a shard folder marked partial over and
// then fails, as a store whose listing breaks part way does, counting each
// listing that does so (sentFix.reached). Its ListEach is its
// ListEachHidden with no hidden, so that a listing that names hidden files
// too does what ListEach does, the partial listing handing over no hidden
// name (the main Claude session's decision J99, point 4).
type partialStore struct {
	*recordingFolder
	x *sentFix
}

func (p *partialStore) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return p.ListEachHidden(ctx, kind, shard, fn, nil)
}

func (p *partialStore) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	p.x.mu.Lock()
	part := kind == store.KindSegment && p.x.partial[shard]
	if part {
		p.x.reached[shard]++
	}
	p.x.mu.Unlock()
	if !part {
		return p.recordingFolder.ListEachHidden(ctx, kind, shard, fn, hidden)
	}
	var first []store.Item
	_ = p.recordingFolder.folder.ListEach(ctx, kind, shard, func(items []store.Item) error {
		if len(first) == 0 && len(items) > 0 {
			first = items[:1]
		}
		return nil
	})
	if len(first) > 0 {
		if err := fn(first); err != nil {
			return err
		}
	}
	return errUnlistable
}

func (x *sentFix) wrap() store.Store { return &partialStore{recordingFolder: x.s, x: x} }

func (x *sentFix) set(m map[string]bool, name string, on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	m[name] = on
}

// endPartial ends the partial listing of the shard folder shard and wants
// a listing to have reached it while it was set, partialStore having cut
// that listing short, so that a case of a listing that fails part way
// cannot pass without one, as when a store method that the engine calls
// goes past partialStore's own (the main Claude session's decision J99 of
// 2026-12-31, point 4, on finding H-2 of the adversarial check of the
// owner's answer to the slice 5 plan's question P-35, its addition).
func (x *sentFix) endPartial(shard string) {
	x.t.Helper()
	x.mu.Lock()
	n := x.reached[shard]
	x.partial[shard], x.reached[shard] = false, 0
	x.mu.Unlock()
	if n == 0 {
		x.t.Errorf("setup: no listing of the shard folder %q was cut short while its partial listing was set; want the case's partial listing reached", shard)
	}
}

// file returns the name, relative to log/, of segment i's file at its
// correct name.
func (x *sentFix) file(i int) string { return x.shard + "/" + x.ids[i].String() + ".ccj" }

// touch gives the three files in folder, and folder, new times, so a
// listing reads them, as a provider's placeholder that replaces a file does.
func (x *sentFix) touch(folder string) {
	x.n++
	for _, id := range x.ids {
		setModTime(x.t, x.root, "log/"+folder+"/"+id.String()+".ccj", fakeEpoch.Add(time.Duration(1000+10*x.n)*time.Second))
	}
	setModTime(x.t, x.root, "log/"+folder, fakeEpoch.Add(time.Duration(1000+10*x.n+9)*time.Second))
}

// touchFiles gives the files of log/ named new times, so a listing reads
// them again.
func (x *sentFix) touchFiles(names ...string) {
	for _, name := range names {
		x.n++
		setModTime(x.t, x.root, "log/"+name, fakeEpoch.Add(time.Duration(7000+x.n)*time.Second))
	}
}

// bumpFolder gives the folder of log/ a new time, so a listing lists it.
func (x *sentFix) bumpFolder(folder string) {
	x.n++
	setModTime(x.t, x.root, "log/"+folder, fakeEpoch.Add(time.Duration(5000+x.n)*time.Second))
}

// offlineIn marks the three files in folder offline, or not.
func (x *sentFix) offlineIn(folder string, on bool) {
	for _, id := range x.ids {
		x.set(x.offline, folder+"/"+id.String()+".ccj", on)
	}
}

// packsDown makes packs/ itself unlistable, or listable again.
func (x *sentFix) packsDown(on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.packsOut = on
}

// failingRefresh refreshes once the clock is at t0 and d, and fails t
// unless the refresh gives want.
func (x *sentFix) failingRefresh(t0 time.Time, d time.Duration, want error) {
	x.t.Helper()
	x.clock.Set(t0.Add(d))
	if _, err := x.v.Refresh(x.t.Context()); !errors.Is(err, want) {
		x.t.Fatalf("%v after t0, the refresh gives %v, want %v", d, err, want)
	}
}

// shows returns how many of the three segments' folders the view shows.
func (x *sentFix) shows() int {
	n := 0
	for _, tag := range x.tags {
		if _, ok := x.v.Snapshot().Node(format.NodeID{tag, 1}); ok {
			n++
		}
	}
	return n
}

// restart closes the session and opens the vault folder again, the Open
// made to rebuild the tree when x.rebuild is set (forceRebuild).
func (x *sentFix) restart() {
	x.v.Close()
	o := x.o
	if x.rebuild {
		o = forceRebuild(o)
	}
	x.v = mustOpen(x.t, x.wrap(), x.lv.u, o)
}

// at sets the clock to t0 and d, and refreshes.
func (x *sentFix) at(t0 time.Time, d time.Duration) {
	x.clock.Set(t0.Add(d))
	mustRefresh(x.t, x.v)
}

// report checks report-only as wantReportOnly does, logging F-188's count.
func (x *sentFix) report(when string, want bool, n int) {
	x.t.Helper()
	w := x.v.Status().Waiting.NotDelivered
	x.t.Logf("%s: view shows %d of 3; report-only %v (%d listed); F-188's count %d, past grace %d", when, x.shows(), x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments), w.Count, w.PastGrace)
	wantReportOnly(x.t, x.v, when, want, n)
}

// rowTime fails unless this device's state gives row i the first-missing
// time want.
func (x *sentFix) rowTime(i int, want time.Time) {
	x.t.Helper()
	if got, ok := sentinelTimeOf(x.t, x.o.StateRoot, x.lv.tv.ID, x.ids[i]); !ok || !got.Equal(want) {
		x.t.Errorf("state gives row %d the first-missing time %v (%v), want %v", i, got, ok, want)
	}
}

// rowTimes fails unless this device's state gives each of the three rows
// the first-missing time want.
func (x *sentFix) rowTimes(want time.Time) {
	x.t.Helper()
	for i := range x.ids {
		x.rowTime(i, want)
	}
}

// outcome checks the outcome of a case whose event happened at event, the
// refresh after it having run: the view is report-only at once when atOnce,
// and otherwise not until 24 hours (Limits.Grace) after event, the rows'
// first-missing time, a minute before which it is as at once; at 24 hours
// it is, with n segments listed; and Status lists StopReportOnly exactly
// when the view is report-only (the main Claude session's decision E5 of
// 2026-12-14).
func (x *sentFix) outcome(name string, event time.Time, atOnce bool, n int) {
	x.t.Helper()
	stops := func() bool { return hasStop(x.v.Status(), StopReportOnly) }
	now, listedNow, stopNow := x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments), stops()
	x.clock.Set(event.Add(x.o.Limits.Grace - time.Minute))
	mustRefresh(x.t, x.v)
	before, stopBefore := x.v.Snapshot().ReportOnly(), stops()
	x.clock.Set(event.Add(x.o.Limits.Grace))
	mustRefresh(x.t, x.v)
	at, listed, stopAt := x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments), stops()
	x.t.Logf("%s: report-only at once %v (%d listed); a minute before 24 h %v; at 24 h %v (%d listed)", name, now, listedNow, before, at, listed)
	if now != atOnce || before != atOnce || !at || listed != n {
		x.t.Errorf("%s: report-only at once %v, a minute before 24 h %v, at 24 h %v with %d listed; want %v, %v, true with %d", name, now, before, at, listed, atOnce, atOnce, n)
	}
	if stopNow != now || stopBefore != before || stopAt != at {
		x.t.Errorf("%s: Status lists StopReportOnly at once %v, a minute before 24 h %v, at 24 h %v; want it exactly while the view is report-only: %v, %v and %v", name, stopNow, stopBefore, stopAt, now, before, at)
	}
}

// newSegmentElsewhere returns a segment of the vault, of a node no other
// case uses, whose shard is not the fixture's.
func (x *sentFix) newSegmentElsewhere(tag byte) ([]byte, wire.ObjectID) {
	for ; ; tag++ {
		b := x.lv.tv.segmentOf(x.lv.k1, tag, 1, [32]byte{}, folderPut(tag, 2, 1))
		if id := wire.ObjectIDOf(b); id.Shard() != x.shard {
			return b, id
		}
	}
}

// arrival plants, in shard folders other than the fixture's whose first
// byte keep says to keep, three segments of 12 folder puts each, of fresh
// tags from tag on, so the refresh that merges them publishes a view for
// each.
func (x *sentFix) arrival(tag byte, keep func(b byte) bool) {
	x.t.Helper()
	used := map[byte]bool{}
	for _, t := range x.tags {
		used[t] = true
	}
	for n := 0; n < 3; tag++ {
		if used[tag] {
			continue
		}
		var recs []format.Record
		for k := byte(1); k <= 12; k++ {
			recs = append(recs, folderPut(tag, k, 1))
		}
		b := x.lv.tv.segmentOf(x.lv.k1, tag, 1, [32]byte{}, recs...)
		if id := wire.ObjectIDOf(b); id.Shard() != x.shard && keep(id[0]) {
			plantFile(x.t, x.root, "log/"+segName(b), b)
			n++
		}
	}
}

// watched reopens the fixture's session with the views it publishes
// recorded in the returned views.
func (x *sentFix) watched() *views {
	vs := &views{}
	x.v.Close()
	x.o = vs.watch(x.o)
	x.v = mustOpen(x.t, x.wrap(), x.lv.u, x.o)
	vs.take()
	return vs
}

// viewsReportOnly returns whether each view of got is report-only, and how
// many of them disagree with end.
func viewsReportOnly(got []*Snapshot, end bool) (ro []bool, disagree int) {
	for _, s := range got {
		ro = append(ro, s.ReportOnly())
		if s.ReportOnly() != end {
			disagree++
		}
	}
	return ro, disagree
}

// sentinelIDs returns n object ids, spread over the shards as hashes are.
func sentinelIDs(n int) []wire.ObjectID {
	ids := make([]wire.ObjectID, n)
	for i := range ids {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(i))
		sum := sha256.Sum256(b[:])
		copy(ids[i][:], sum[:16])
	}
	return ids
}

// TestSentinelMissingSeenSegment checks the sentinel's "missing" (F-222;
// design 5.6; the slice 4 plan's 3.2 steps 3 and 8): a merged segment's
// file removed gives report-only at once, with its tag and sequence number
// in Status, StopReportOnly among its stops (the main Claude session's
// decision E5 of 2026-12-14, checked with each report-only of the
// sentinel's tests), and its first-missing time in this device's state; a
// renamed copy in its shard folder keeps it present; a second copy keeps it
// present after the first goes; report-only ends when it returns; and a
// refresh that finds it missing and merges an arrival of several steps in
// shard folders it lists after the missing segment's publishes no view that
// is not report-only (6.6's row). Its cases:
//   - a seen segment whose key the session does not hold, merged by an
//     earlier session, is present while its file is at its correct name at
//     its recorded size, across listings of its folder, full listings and a
//     restart, within S4-11's budget and past it (its folder's files left
//     unread between full listings), and report-only at once when removed
//     (the revision's blocker); each Open of a session without the key is
//     made to rebuild the tree (forceRebuild; the main Claude session's
//     decision C7 of 2026-12-14), so that the row stays unmerged, as this
//     case asks, since an Open that takes the cache keeps the segment's
//     records (TestCacheKeepsMergedSegments);
//   - a seen segment's whole shard folder gone, with an arrival in folders
//     listed before it: every view the refresh publishes is report-only,
//     the folder being folded before the first batch;
//   - a sync client's rename of a seen segment's shard folder to
//     "<xx> (1)", listable or not, with an arrival elsewhere: no view the
//     refresh publishes is report-only, the gone folder being folded once
//     every folder is listed (the main Claude session's decision D4, the
//     check's probe);
//   - Status lists at most the list's cap, the oldest first-missing first,
//     and counts the rest in More (decision D5, the cap lowered to 2), and
//     at its default, 1,024, of 1,025 rows missing (finding
//     report-only-list-default-unpinned);
//   - one rule for the views within a refresh and its end: a conflict
//     rename while the file downloads publishes no report-only view, and a
//     deletion while a junk unreadable file sits in another folder publishes
//     report-only views from the missing row's folder on, each agreeing with
//     the refresh's end;
//   - a row that accepting the folder dropped (M2R-8) never counts: its
//     file removed, and its folder unlistable for 25 hours (the check's
//     finding gone-rows-unpinned);
//   - by the narrow rule (decision D1), a deletion while a junk unreadable
//     file sits elsewhere, and one while another row's copy in the same
//     folder downloads, are report-only at once; and so are its two costs, a
//     copy renamed by hand to a name without its object id while it
//     downloads, and a seen segment whose only file sat in another shard's
//     folder, that folder then renamed and unlistable; and so is the cost
//     that decision E2 of 2026-12-14 adds, a seen segment's file replaced by
//     a sync client's visible placeholder of its name that the listing
//     refuses past S4-11's budget, which marks no seen row (the main Claude
//     session's decision J96 of 2026-12-30, point 3; finding C-C-3 of the
//     reviews of its build); and so is a seen segment's file replaced by
//     iCloud's hidden stub of its name, which the listing names
//     (store.HiddenLister) and counts as a place of this device's own
//     segments alone (decision E2, kept by the main Claude session's
//     decision J99 of 2026-12-31, point 5);
//   - a segment admitted from a copy whose identification the listing
//     keeps, the copy then removed, is report-only at once (the check's
//     finding copy-admission-delays-deletion);
//   - a segment admitted from its shard folder's listing that handed its
//     file over and then failed, its file then removed, is report-only at
//     once when the folder is next listed whole: what a listing that failed
//     part way found counts for no later listing; the case wants that
//     partial listing reached (sentFix.endPartial), so that it cannot pass
//     through a store method that goes past partialStore's (the main
//     Claude session's decision J99 of 2026-12-31, point 4);
//   - a refresh that fails once the verdict is judged, packs/ being
//     unlistable or the save of a sentinel/xx file failing, shows the
//     verdict in its view and in Status at once, not one refresh late, and
//     state keeps the row's first-missing time, at once or once saves work
//     again (findings verdict-unsaved-when-refresh-fails-after-judge and
//     packs-failure-hides-verdict of the reviews of the sub-step's parts 1
//     to 4);
//   - refreshes that stop between the provisional verdict and the judged
//     one, a batch's save failing in a shard folder listed after the
//     missing row's: Status lists StopReportOnly from the first of them on,
//     and with every report-only view they publish (finding
//     e5-stop-lags-provisional-verdict of the review of the fixes of the
//     sub-step's parts 1 to 4).
//
// The rules it cites frame the cases above without being them: F-222, the
// sentinel's own rule, stays in ci/rules-later.txt until slice 5 shows that
// Commit writes nothing while report-only (M2R-15), so by decision Q7 the
// test cites the rules of presence the sentinel applies, F-019 (a misnamed
// file read by content) and F-021 (copies are one object), the closest it
// can.
//
// Scenario: SC-28 (partial).
// Rules: F-019, F-021.
// Break it by: count a seen segment present only when its file is at its
// correct name, never through an identified copy (the 6.6 table's "key the
// seen set by the name read", which since question Q29's (b) is the same
// thing; the copy steps fail); or count a seen row present at its correct
// name only while its records are merged (the key cases fail); or fold the
// shard folders found gone once every folder is listed (the gone-folder
// case fails); or fold every one of them before the first batch (the
// renamed-folder cases fail); or set the provisional verdict for each row of
// a folder listed whole that the listing found nowhere, whatever could hold
// it (the conflict-rename case of one rule fails); or list every seen
// segment behind report-only (the list cases fail); or list 1 << 16 at the
// default, not 1,024 (the default list case fails); or count a gone row in
// judge (the gone-row cases fail); or count any place of log/ the listing
// could not read as one that could hold every seen segment (the narrow
// rule's cases fail); or give a row admitted from a copy rowCopy whatever
// became of the copy's identification (the admission case fails); or keep
// what a listing that failed part way found at a row's correct name for the
// next listing (the partial-listing case fails); or show the verdict, and
// save its first-missing times, only once the refresh has listed packs/
// and saved timers (the cases of a refresh that fails once the verdict is
// judged fail); or list no StopReportOnly in Status.Stops while the
// sentinel's verdict holds the view report-only (every case that wants
// report-only fails on Status.Stops); or list it from the judged verdict
// alone, not the provisional one (the case of refreshes that stop between
// the two fails); or let a placeholder that the listing refuses past S4-11's
// budget mark the seen row of its name, as passOver marks one for a file it
// passes over (the case of a placeholder past the budget fails); or let a
// hidden placeholder of a seen segment's name mark its row (the case of its
// hidden stub fails).
func TestSentinelMissingSeenSegment(t *testing.T) {
	t.Run("removal, copies, return and an arrival", missingRemovalCopiesArrival)
	for _, past := range []bool{false, true} {
		name := "a seen segment whose key the session does not hold, within S4-11's budget"
		if past {
			name = "a seen segment whose key the session does not hold, past S4-11's budget"
		}
		t.Run(name, func(t *testing.T) { missingKeyNotHeld(t, past) })
	}
	t.Run("a shard folder gone before an arrival", missingGoneFolderBeforeArrival)
	for _, unlistable := range []bool{false, true} {
		t.Run(fmt.Sprintf("a shard folder renamed beside an arrival, unlistable %v", unlistable), func(t *testing.T) {
			missingRenamedFolderBesideArrival(t, unlistable)
		})
	}
	t.Run("the Status list capped", missingListCapped)
	t.Run("the Status list at its default cap", missingListDefault)
	t.Run("one rule: a conflict rename while the file downloads", func(t *testing.T) { missingOneRule(t, false) })
	t.Run("one rule: a deletion with junk elsewhere", func(t *testing.T) { missingOneRule(t, true) })
	t.Run("a gone row's file removed", func(t *testing.T) { missingGoneRow(t, false) })
	t.Run("a gone row's folder unlistable for 25 hours", func(t *testing.T) { missingGoneRow(t, true) })
	t.Run("a deletion while one junk unreadable file sits elsewhere", missingDeletionJunkElsewhere)
	t.Run("a deletion while another row's copy downloads", missingDeletionOtherCopyDownloading)
	t.Run("a copy renamed without its object id (a cost)", missingCopyWithoutID)
	t.Run("a file in another shard's folder, that folder renamed (a cost)", missingMisplacedInRenamedFolder)
	t.Run("a placeholder of its name past S4-11's budget (a cost)", missingPlaceholderPastBudget)
	t.Run("its hidden stub, which marks no seen row (a cost)", missingHiddenStub)
	t.Run("a segment admitted from a copy, the copy removed", missingAdmittedFromCopy)
	t.Run("a segment admitted from a listing that failed part way, its file removed", missingAdmittedInPartialListing)
	t.Run("a refresh whose listing of packs fails once the verdict is judged", func(t *testing.T) { missingVerdictBeforeFailure(t, false) })
	t.Run("a refresh whose save of the sentinel file fails", func(t *testing.T) { missingVerdictBeforeFailure(t, true) })
	t.Run("refreshes that stop between the provisional verdict and the verdict", missingProvisionalStop)
}

// missingProvisionalStop is the case of TestSentinelMissingSeenSegment of
// refreshes that stop between the provisional verdict and the judged one
// (finding e5-stop-lags-provisional-verdict of the review of the fixes of
// the sub-step's parts 1 to 4): a seen segment's file removed, and an
// arrival in shard folders listed after its own whose batch's save of
// seen/xx fails, so each refresh marks the row missing and stops before
// judging. Status lists StopReportOnly from the first such refresh on,
// before the verdict lists the segment, and with every report-only view a
// refresh publishes meanwhile; once saves work again, the verdict lists it.
func missingProvisionalStop(t *testing.T) {
	var last func() *faultDir
	var x *sentFix
	for i := 0; ; i++ {
		x = newSentFix(t, fmt.Sprint("provisional stop ", i), func(o *Options, _ string) { *o, last = withFaultDir(*o) })
		if x.ids[0][0] < 0x60 {
			break
		}
		x.v.Close()
	}
	type during struct{ view, stop bool }
	var mu sync.Mutex
	var seen []during
	x.v.Close()
	x.o.published = func(s *Snapshot) {
		st := x.v.Status()
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, during{s.ReportOnly(), hasStop(st, StopReportOnly)})
	}
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	removeFile(t, x.root, "log/"+x.file(0))
	x.bumpFolder(x.shard)
	x.arrival(150, func(b byte) bool { return b > x.ids[0][0] })
	last().failCalls(func(call string) error {
		if call == "SaveSeenShard" {
			return errInjected
		}
		return nil
	})
	for i := 1; i <= 2; i++ {
		mu.Lock()
		seen = nil
		mu.Unlock()
		x.clock.Advance(time.Minute)
		if _, err := x.v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("refresh %d gives %v; want the injected failure of the batch's save", i, err)
		}
		st := x.v.Status()
		mu.Lock()
		t.Logf("refresh %d: views during it (report-only, StopReportOnly listed) %+v; after it the view report-only %v, Status lists %d segments, StopReportOnly %v", i, seen, x.v.Snapshot().ReportOnly(), len(st.ReportOnly.Segments), hasStop(st, StopReportOnly))
		for _, d := range seen {
			if d.view && !d.stop {
				t.Errorf("refresh %d published a report-only view while Status listed no StopReportOnly", i)
			}
		}
		mu.Unlock()
		if !hasStop(st, StopReportOnly) {
			t.Errorf("after refresh %d, which stopped once it marked the row missing, Status lists the stops %+v; want StopReportOnly", i, st.Stops)
		}
	}
	if !x.v.Snapshot().ReportOnly() {
		t.Error("after the second refresh, the view is not report-only")
	}
	last().failCalls(nil)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	x.report("once saves work again", true, 1)
}

// missingRemovalCopiesArrival is 6.6's row of TestSentinelMissingSeenSegment.
func missingRemovalCopiesArrival(t *testing.T) {
	lv := newListingVault(t, "sentinel missing")
	o, clock := testOptions(t, "sentinel missing")
	var vs views
	o = vs.watch(o)
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	// a's shard sorts in the first half, so the arrival can sort after it.
	var a []byte
	for tag := byte(1); ; tag++ {
		a = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		if wire.ObjectIDOf(a)[0] < 0x80 {
			break
		}
	}
	ida := wire.ObjectIDOf(a)
	plantFile(t, root, "log/"+segName(a), a)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	wantReportOnly(t, v, "at Open, every seen segment present", false, 0)
	tagA := v.seen.tag(v.seen.row(ida))

	removeFile(t, root, "log/"+segName(a))
	clock.Advance(time.Minute)
	removedAt := clock.Now()
	mustRefresh(t, v)
	wantReportOnly(t, v, "the seen segment's file removed", true, 1)
	if got := v.Status().ReportOnly.Segments; len(got) == 1 && !reflect.DeepEqual(got[0], SegmentRef{Tag: tagA, Seq: 1, ObjectID: ida}) {
		t.Errorf("Status lists %+v, want its tag, sequence number 1 and object id", got[0])
	}
	if got, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, ida); !ok || !got.Equal(removedAt) {
		t.Errorf("state gives the missing segment's row the first-missing time %v (%v), want the refresh's, %v", got, ok, removedAt)
	}

	plantFile(t, root, "log/"+conflictCopyName(a), a)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantReportOnly(t, v, "a renamed copy in its shard folder", false, 0)
	if _, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, ida); ok {
		t.Error("state still holds a first-missing time once the segment is present")
	}

	plantFile(t, root, "log/zz/"+ida.String()+".ccj", a)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	removeFile(t, root, "log/"+conflictCopyName(a))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantReportOnly(t, v, "the first copy gone, a second copy in another folder", false, 0)

	plantFile(t, root, "log/"+segName(a), a)
	removeFile(t, root, "log/zz/"+ida.String()+".ccj")
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantReportOnly(t, v, "back at its name, the copies gone", false, 0)

	// The arrival: three segments of 12 folder puts each, in shard folders
	// after a's, so each is a step of its own.
	var arrival [][]byte
	for tag := byte(40); len(arrival) < 3; tag++ {
		var recs []format.Record
		for n := byte(1); n <= 12; n++ {
			recs = append(recs, folderPut(tag, n, 1))
		}
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
		if wire.ObjectIDOf(b)[0] > ida[0] {
			arrival = append(arrival, b)
		}
	}
	for _, b := range arrival {
		plantFile(t, root, "log/"+segName(b), b)
	}
	removeFile(t, root, "log/"+segName(a))
	vs.take()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	got := vs.take()
	if len(got) < 3 {
		t.Fatalf("the refresh published %d views, want at least 3 (one a segment)", len(got))
	}
	for i, view := range got {
		if !view.ReportOnly() {
			t.Errorf("view %d of %d that the refresh published is not report-only, while it knew a seen segment missing", i+1, len(got))
		}
	}
	wantReportOnly(t, v, "after the refresh with the arrival", true, 1)
}

// missingKeyNotHeld is the key case of TestSentinelMissingSeenSegment: a
// seen segment merged under K2, in a session that holds only K1's key
// (segSeenWaiting), its file whole at its correct name with its recorded
// size, within S4-11's budget (its table entry settled) or past it (its
// folder's files left unread between full listings) when past.
func missingKeyNotHeld(t *testing.T, past bool) {
	lv := newListingVault(t, "seen row without its key")
	k2 := lv.tv.newKey(0)
	o, clock := testOptions(t, "seen row without its key")
	if past {
		o.caps = &tableCaps{keyRows: 4096, segBytes: 1, folderBytes: 128 << 10}
	}
	f := newVaultFolder(t)
	root := f.Root()
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	putKeyFile(t, f, 0, lv.tv.keyFileAt(lowFloor, 1, lv.k1, 0, "a weak password", below))
	putKeyFile(t, f, 1, lv.tv.keyFile(k2, 1, "the second password"))
	b := lv.tv.segmentOf(k2, 7, 1, [32]byte{}, folderPut(7, 1, 1))
	id := wire.ObjectIDOf(b)
	rel := "log/" + segName(b)
	plantFile(t, root, rel, b)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, Unlocker{RecoveryKey: lv.tv.recoveryKey(), VaultID: lv.tv.ID}, o)
	if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
		t.Fatal("setup: the segment under K2 did not merge in the session that holds K2's key")
	}
	v.Close()
	k1 := Unlocker{VaultKey: &lv.k1.Key, KeyID: lv.k1.ID, VaultID: lv.tv.ID}
	v = mustOpen(t, s, k1, forceRebuild(o))
	defer func() { v.Close() }()
	if r := v.seen.row(id); r == nil || !r.unmerged() {
		t.Fatal("setup: the row is not an unmerged seen row")
	}
	wantReportOnly(t, v, "Open with K1's key alone", false, 0)
	n := 0
	between := func(when string) {
		t.Helper()
		n++
		setModTime(t, root, "log/"+id.Shard(), fakeEpoch.Add(time.Duration(40+n)*time.Second))
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		wantReportOnly(t, v, when, false, 0)
	}
	between("a listing of its folder between full listings")
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	wantReportOnly(t, v, "a full listing", false, 0)
	between("again between full listings")
	v.Close()
	v = mustOpen(t, s, k1, forceRebuild(o))
	wantReportOnly(t, v, "after a restart", false, 0)
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	wantReportOnly(t, v, "after a restart, a full listing", false, 0)
	between("after a restart, between full listings")

	removeFile(t, root, rel)
	setModTime(t, root, "log/"+id.Shard(), fakeEpoch.Add(99*time.Second))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantReportOnly(t, v, "its file removed", true, 1)
}

// missingGoneFolderBeforeArrival is the gone-folder case of
// TestSentinelMissingSeenSegment: a seen segment's whole shard folder gone,
// with three 12-record arrivals in shard folders listed before it.
func missingGoneFolderBeforeArrival(t *testing.T) {
	lv := newListingVault(t, "gone folder first")
	o, clock := testOptions(t, "gone folder first")
	var vs views
	o = vs.watch(o)
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var a []byte
	for tag := byte(1); ; tag++ {
		a = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		if wire.ObjectIDOf(a)[0] >= 0xc0 {
			break
		}
	}
	ida := wire.ObjectIDOf(a)
	plantFile(t, root, "log/"+segName(a), a)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	var arrival [][]byte
	for tag := byte(40); len(arrival) < 3; tag++ {
		var recs []format.Record
		for n := byte(1); n <= 12; n++ {
			recs = append(recs, folderPut(tag, n, 1))
		}
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
		if wire.ObjectIDOf(b)[0] < ida[0] {
			arrival = append(arrival, b)
		}
	}
	for _, b := range arrival {
		plantFile(t, root, "log/"+segName(b), b)
	}
	removeFile(t, root, "log/"+segName(a))
	removeFile(t, root, "log/"+ida.Shard())
	vs.take()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	got := vs.take()
	if len(got) < 3 {
		t.Fatalf("the refresh published %d views, want at least 3", len(got))
	}
	ro, not := viewsReportOnly(got, true)
	t.Logf("views published %v", ro)
	if not > 0 {
		t.Errorf("%d of the %d views the refresh published are not report-only, though the seen segment's shard folder was gone before the refresh began", not, len(got))
	}
	wantReportOnly(t, v, "after the refresh", true, 1)
}

// missingRenamedFolderBesideArrival is the renamed-folder case of
// TestSentinelMissingSeenSegment, the check's probe of decision D4: a sync
// client renames the fixture's shard folder to "<xx> (1)", its files whole,
// or the folder not downloaded yet (unlistable), while an arrival lands in
// other shard folders.
func missingRenamedFolderBesideArrival(t *testing.T, unlistable bool) {
	x := newSentFix(t, "renamed folder beside an arrival", nil)
	vs := x.watched()
	x.clock.Advance(x.o.Limits.FullListing)
	mustRefresh(t, x.v)
	renamed := x.shard + " (1)"
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	if unlistable {
		x.set(x.closed, renamed, true)
	}
	x.arrival(150, func(byte) bool { return true })
	vs.take()
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	got := vs.take()
	end := x.v.Snapshot().ReportOnly()
	ro, disagree := viewsReportOnly(got, end)
	t.Logf("views published %v; at the end report-only %v (%d listed)", ro, end, len(x.v.Status().ReportOnly.Segments))
	if end || len(got) < 3 || disagree > 0 || hasStop(x.v.Status(), StopReportOnly) {
		t.Errorf("the refresh published %d views, %d of them disagreeing with its end, report-only %v, StopReportOnly listed %v; want at least 3, none, false and false: a renamed folder could hold the rows", len(got), disagree, end, hasStop(x.v.Status(), StopReportOnly))
	}
}

// missingListCapped is the list case of TestSentinelMissingSeenSegment:
// with the list lowered to 2 and the fixture's three seen segments missing,
// Status lists the 2 whose first-missing times are oldest, then by object
// id, and counts 1 more.
func missingListCapped(t *testing.T) {
	x := newSentFix(t, "list capped", func(o *Options, _ string) { o.sentCaps = &sentinelCaps{list: 2} })
	removeFile(t, x.root, "log/"+x.file(0))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	st := x.v.Status()
	if len(st.ReportOnly.Segments) != 1 || st.ReportOnly.More != 0 {
		t.Errorf("one missing: %d listed and %d more, want 1 and 0", len(st.ReportOnly.Segments), st.ReportOnly.More)
	}
	removeFile(t, x.root, "log/"+x.file(1))
	removeFile(t, x.root, "log/"+x.file(2))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	st = x.v.Status()
	t.Logf("three missing, the list capped at 2: %d listed, %d more", len(st.ReportOnly.Segments), st.ReportOnly.More)
	if len(st.ReportOnly.Segments) != 2 || st.ReportOnly.More != 1 {
		t.Fatalf("three missing: %d listed and %d more, want 2 and 1", len(st.ReportOnly.Segments), st.ReportOnly.More)
	}
	later := []wire.ObjectID{x.ids[1], x.ids[2]}
	if bytes.Compare(later[1][:], later[0][:]) < 0 {
		later[0], later[1] = later[1], later[0]
	}
	if got := st.ReportOnly.Segments; got[0].ObjectID != x.ids[0] || got[1].ObjectID != later[0] {
		t.Errorf("the list holds %v and %v, want the oldest first-missing, %v, then the lower object id of the two found missing later, %v", got[0].ObjectID, got[1].ObjectID, x.ids[0], later[0])
	}
	if !x.v.Snapshot().ReportOnly() || !hasStop(st, StopReportOnly) {
		t.Errorf("the view is report-only %v and Status lists StopReportOnly %v; want both", x.v.Snapshot().ReportOnly(), hasStop(st, StopReportOnly))
	}
}

// missingListDefault is the case of TestSentinelMissingSeenSegment of the
// list's cap at its default, 1,024 (decision D5): 1,025 rows of segments
// that are nowhere in the folder, added to the session's seen set as an
// earlier session could have merged them, are found missing, so Status
// lists the 1,024 whose first-missing times are oldest, then by object id,
// and counts 1 more (finding report-only-list-default-unpinned of the
// reviews of the sub-step's parts 1 to 4).
func missingListDefault(t *testing.T) {
	x := newSentFix(t, "list default", nil)
	ids := sentinelIDs(1025)
	for _, id := range ids {
		e := state.SeenEntry{Tag: [16]byte{9}, Seq: 1}
		copy(e.SHA256[:16], id[:])
		x.v.seen.add(&e, 0)
	}
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	st := x.v.Status()
	t.Logf("%d missing, the list at its default: %d listed, %d more", len(ids), len(st.ReportOnly.Segments), st.ReportOnly.More)
	if len(st.ReportOnly.Segments) != 1024 || st.ReportOnly.More != 1 {
		t.Fatalf("1,025 missing: %d listed and %d more, want 1,024 and 1", len(st.ReportOnly.Segments), st.ReportOnly.More)
	}
	slices.SortFunc(ids, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	for i, s := range st.ReportOnly.Segments {
		if s.ObjectID != ids[i] {
			t.Fatalf("the list's entry %d is %v, want %v: the 1,024 lowest object ids, every first-missing time being the same", i, s.ObjectID, ids[i])
		}
	}
	wantReportOnly(t, x.v, "1,025 missing", true, 1024)
}

// missingOneRule is the one-rule case of TestSentinelMissingSeenSegment:
// the provisional verdict, which makes the views a refresh publishes
// report-only from a missing row's folder on, follows the rule of the
// refresh's end. A seen file renamed into a conflict name while it still
// downloads (deletion false), or removed while a junk unreadable file sits
// in a folder listed after it (deletion true), with an arrival listed after
// the row's folder.
func missingOneRule(t *testing.T, deletion bool) {
	lv := newListingVault(t, "one rule")
	o, clock := testOptions(t, "one rule")
	var vs views
	o = vs.watch(o)
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var a []byte
	for tag := byte(1); ; tag++ {
		a = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		if wire.ObjectIDOf(a)[0] < 0x40 {
			break
		}
	}
	ida := wire.ObjectIDOf(a)
	plantFile(t, root, "log/"+segName(a), a)
	s := newRecordingFolder(f)
	var mu sync.Mutex
	offline := map[string]bool{}
	s.failCalls(func(c storeCall) error {
		mu.Lock()
		defer mu.Unlock()
		if c.Method == "Get" && c.Kind == store.KindSegment && offline[c.Name] {
			return errOffline
		}
		return nil
	})
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	mu.Lock()
	if deletion {
		plantFolder(t, root, "log/zz")
		plantFile(t, root, "log/zz/junk of a writer.ccj", []byte("junk"))
		offline["zz/junk of a writer.ccj"] = true
	} else {
		to := ida.Shard() + "/" + ida.String() + " (conflicted copy).ccj"
		offline[to] = true
		renameFile(t, root, "log/"+segName(a), "log/"+to)
	}
	mu.Unlock()
	if deletion {
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		removeFile(t, root, "log/"+segName(a))
	}
	var arrival [][]byte
	for tag := byte(40); len(arrival) < 3; tag++ {
		var recs []format.Record
		for n := byte(1); n <= 12; n++ {
			recs = append(recs, folderPut(tag, n, 1))
		}
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
		if id := wire.ObjectIDOf(b); id[0] > ida[0] && id[0] < 0xf0 {
			arrival = append(arrival, b)
		}
	}
	for _, b := range arrival {
		plantFile(t, root, "log/"+segName(b), b)
	}
	vs.take()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	got := vs.take()
	end := v.Snapshot().ReportOnly()
	ro, disagree := viewsReportOnly(got, end)
	t.Logf("views published %v; at the end report-only %v (%d listed)", ro, end, len(v.Status().ReportOnly.Segments))
	if stop := hasStop(v.Status(), StopReportOnly); end != deletion || stop != deletion {
		t.Errorf("at the end, report-only %v and StopReportOnly listed %v, want %v and %v", end, stop, deletion, deletion)
	}
	if len(got) < 3 || disagree > 0 {
		t.Errorf("of the %d views the refresh published, %d disagree with the verdict at its end, want at least 3 views and none", len(got), disagree)
	}
}

// missingGoneRow is the gone-row case of TestSentinelMissingSeenSegment: a
// segment of the vault merges from its shard folder, and accepting the
// folder then drops it, its row kept gone (M2R-8), which the test writes
// into this device's state. Its file is removed before the vault is opened
// with the row gone, as a segment accepting drops has left the folder
// (folder false), or its shard folder cannot be listed nor its file read
// (folder true); neither ever gives report-only, 25 hours on included, nor
// a first-missing time. A file of the row present when the vault is opened
// with the row gone would be the segment coming back, which merges again,
// its row no longer gone (the main Claude session's decision J2 of
// 2026-12-15; TestDroppedSegmentMergesAgain), so the file is removed first.
func missingGoneRow(t *testing.T, folder bool) {
	lv := newListingVault(t, "gone row")
	o, clock := testOptions(t, "gone row")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	b := lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	id := wire.ObjectIDOf(b)
	plantFile(t, root, "log/"+segName(b), b)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	v.Close()
	markSeenGone(t, o.StateRoot, lv.tv.ID, id)
	if !folder {
		removeFile(t, root, "log/"+segName(b))
	}
	if folder {
		s.failCalls(func(c storeCall) error {
			switch {
			case c.Kind != store.KindSegment:
			case (c.Method == "List" || c.Method == "ListEach") && c.Name == id.Shard(),
				c.Method == "Get" && c.Name == segName(b):
				return errUnlistable
			}
			return nil
		})
	}
	v = mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	wantReportOnly(t, v, "at Open, the row gone", false, 0)
	clock.Advance(time.Minute)
	t0 := clock.Now()
	mustRefresh(t, v)
	wantReportOnly(t, v, "a minute on", false, 0)
	clock.Set(t0.Add(25 * time.Hour))
	mustRefresh(t, v)
	wantReportOnly(t, v, "25 hours on", false, 0)
	if _, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, id); ok {
		t.Error("state gives the gone row a first-missing time")
	}
}

// missingDeletionJunkElsewhere is a case of the narrow rule: a seen
// segment's file deleted while one junk unreadable file sits in another
// folder, which could not hold it.
func missingDeletionJunkElsewhere(t *testing.T) {
	x := newSentFix(t, "deletion junk elsewhere", nil)
	plantFolder(t, x.root, "log/zz")
	plantFile(t, x.root, "log/zz/junk of a writer.ccj", []byte("junk"))
	x.set(x.offline, "zz/junk of a writer.ccj", true)
	x.bumpFolder("zz")
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	removeFile(t, x.root, "log/"+x.file(0))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("a deletion while one junk unreadable file sits elsewhere", event, true, 1)
}

// missingDeletionOtherCopyDownloading is a case of the narrow rule: a seen
// segment's file deleted while another row's file, renamed in the same
// folder, still downloads, which can hold that other row only.
func missingDeletionOtherCopyDownloading(t *testing.T) {
	x := newSentFix(t, "deletion other copy", nil)
	to := x.shard + "/" + x.ids[1].String() + " (1).ccj"
	renameFile(t, x.root, "log/"+x.file(1), "log/"+to)
	x.set(x.offline, to, true)
	removeFile(t, x.root, "log/"+x.file(0))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("a deletion while a renamed copy of another row, in the same folder, is still downloading", event, true, 2)
}

// missingCopyWithoutID is the narrow rule's first cost: a copy renamed by
// hand to a name without its object id, still downloading, holds no hint
// of its segment, so the segment is missing at once.
func missingCopyWithoutID(t *testing.T) {
	x := newSentFix(t, "copy without id", nil)
	to := x.shard + "/copy of a seen segment.ccj"
	renameFile(t, x.root, "log/"+x.file(0), "log/"+to)
	x.set(x.offline, to, true)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("a copy renamed to a name without its object id, still downloading", event, true, 1)
}

// missingMisplacedInRenamedFolder is the narrow rule's second cost: a seen
// segment Z whose only file sat in another shard's folder, that folder then
// renamed and unlistable, which can hold its own shard's rows only.
func missingMisplacedInRenamedFolder(t *testing.T) {
	x := newSentFix(t, "misplaced", nil)
	z, idz := x.newSegmentElsewhere(220)
	x.v.Close()
	plantFile(t, x.root, "log/"+x.shard+"/"+idz.String()+".ccj", z)
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	if r := x.v.seen.row(idz); r == nil {
		t.Fatal("setup: Z did not merge from its file in another shard's folder")
	}
	x.v.Close()
	renamed := x.shard + " (1)"
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.set(x.closed, renamed, true)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	x.outcome("a seen segment whose only file sat in another shard's folder, that folder renamed and unlistable", event, true, 4)
}

// missingPlaceholderPastBudget is the cost that the main Claude session's
// decision E2 of 2026-12-14 adds to the narrow rule's: a sync client
// replaces a seen segment's file with a visible placeholder of its name,
// as in gracePlaceholder, while S4-11's budget of the rows of log/ has no
// room (noRoom), so that the listing refuses the placeholder and keeps
// nothing of it, and the segment is missing at once. For a placeholder it
// refuses past the budget, the listing marks only a pending own line of
// its name, never the seen row, where passOver marks the seen row of a
// file it passes over past S4-10's share (the main Claude session's
// decision J96 of 2026-12-30, point 3, and finding J95-9 of the
// adversarial check of its decision J95).
func missingPlaceholderPastBudget(t *testing.T) {
	x := newSentFix(t, "placeholder past the budget", func(o *Options, _ string) { noRoom(o) })
	removeFile(t, x.root, "log/"+x.file(0))
	plantFile(t, x.root, "log/"+x.file(0)+".icloud", []byte("a placeholder's few bytes"))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.v.gate.Lock()
	rows := x.v.list.rows()
	x.v.gate.Unlock()
	if over := x.v.Status().Overflow.Segments; over == 0 || rows != 0 {
		t.Fatalf("setup: the refresh counts %d files past S4-11's budget and keeps %d rows; want the placeholder past it, no row kept", over, rows)
	}
	x.outcome("a seen segment's file replaced by a placeholder of its name past S4-11's budget", event, true, 1)
}

// missingHiddenStub is the case of a seen segment whose file is replaced
// by iCloud's hidden stub of its name, ".<name>.icloud": the listing names
// it (store.HiddenLister), but a hidden placeholder is a place only of this
// device's own segments, a pending line or a segment of the session that
// the view does not hold (the owner's answer to the slice 5 plan's question
// P-35, its addition, decision J98), never of a seen row, so the segment is
// missing at once, as decision E2 of 2026-12-14 reads it, which the main
// Claude session's decision J99 of 2026-12-31, point 5, keeps (finding H-7
// of the adversarial check of that answer).
func missingHiddenStub(t *testing.T) {
	x := newSentFix(t, "hidden stub", nil)
	removeFile(t, x.root, "log/"+x.file(0))
	plantFile(t, x.root, "log/"+x.shard+"/."+x.ids[0].String()+".ccj.icloud", []byte("iCloud's stub, a small property list"))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("a seen segment's file replaced by its hidden stub", event, true, 1)
}

// missingAdmittedFromCopy: a segment Y of another device arrives as a sync
// client's conflict copy only, in its shard folder, and the listing admits
// it from that copy, whose identification it keeps; the copy is then
// removed, and the next listing, a minute later and no full listing, finds
// Y missing.
func missingAdmittedFromCopy(t *testing.T) {
	x := newSentFix(t, "admitted from a copy", nil)
	y, idy := x.newSegmentElsewhere(230)
	copyName := idy.Shard() + "/" + idy.String() + " (1).ccj"
	plantFile(t, x.root, "log/"+copyName, y)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	if x.v.seen.row(idy) == nil {
		t.Fatal("setup: Y did not merge from its copy")
	}
	x.report("Y admitted from its copy", false, 0)
	removeFile(t, x.root, "log/"+copyName)
	x.bumpFolder(idy.Shard())
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	x.report("a minute later, its copy removed", true, 1)
}

// missingAdmittedInPartialListing: a segment Y of another device lands in
// its shard folder, whose listing hands Y's file over and then fails, so Y
// is admitted from it and the folder is not ready; then the folder is
// listed whole, Y's file gone.
func missingAdmittedInPartialListing(t *testing.T) {
	x := newSentFix(t, "admitted in a partial listing", nil)
	y, idy := x.newSegmentElsewhere(240)
	sh := idy.Shard()
	rel := "log/" + sh + "/" + idy.String() + ".ccj"
	plantFile(t, x.root, rel, y)
	x.set(x.partial, sh, true)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	if x.v.seen.row(idy) == nil {
		t.Fatal("setup: Y was not admitted from the listing that failed part way")
	}
	x.report("Y admitted, its folder's listing failed part way", false, 0)
	x.endPartial(sh)
	removeFile(t, x.root, rel)
	x.bumpFolder(sh)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	x.report("its folder listed whole, Y's file gone", true, 1)
}

// missingVerdictBeforeFailure is the case of TestSentinelMissingSeenSegment
// of a refresh that fails once the sentinel judged: packs/ cannot be listed
// (save false), or the save of the sentinel/xx file fails (save true). The
// refresh that finds a seen segment's file removed gives its error, and its
// view and Status show the verdict at once, not one refresh late; with
// packs/ unlistable, state keeps the row's first-missing time, and with the
// save failing, Status gives the failure and state keeps the time once
// saves work again (findings verdict-unsaved-when-refresh-fails-after-judge
// and packs-failure-hides-verdict of the reviews of the sub-step's parts 1
// to 4).
func missingVerdictBeforeFailure(t *testing.T, save bool) {
	var last func() *faultDir
	x := newSentFix(t, "verdict before a failure", func(o *Options, _ string) {
		if save {
			*o, last = withFaultDir(*o)
		}
	})
	want := error(errPacksOut)
	if save {
		want = errInjected
		last().failCalls(func(call string) error {
			if call == "SaveSentinelShard" {
				return errInjected
			}
			return nil
		})
	} else {
		x.packsDown(true)
	}
	removeFile(t, x.root, "log/"+x.file(0))
	x.bumpFolder(x.shard)
	t0 := x.clock.Now().Add(time.Minute)
	x.failingRefresh(t0, 0, want)
	x.report("the refresh that failed once the verdict was judged", true, 1)
	if !save {
		x.rowTime(0, t0)
		return
	}
	if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(t0) || f.Class != StateWriteFailed {
		t.Errorf("Status gives the last failure %+v, want a write that failed at %v", f, t0)
	}
	last().failCalls(nil)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	x.report("once saves work again", true, 1)
	x.rowTime(0, t0)
}

// TestSentinelGraceForUndeliveredSeenSegment checks the sentinel's "present
// but not delivered" (F-222, the grace the owner accepted on 2026-12-09;
// design 5.6; F-018, F-188): a merged segment cut short at its name is not
// report-only at 23 hours and is at 24, ending when it is whole again
// (M2R-19; 6.6's row). Its 24 hours run from the first-missing time that the
// sentinel keeps for its row in this device's state (the owner's choice (a)
// on the plan's question Q31), which no rename, shard folder that cannot be
// listed, or restart starts again; the cases of the notes beside sub-step 8
// and beside 6.6, each not report-only a minute before 24 hours after the
// rows' first-missing time and report-only at 24:
//   - a seen segment's unreadable file renamed at 20 hours; a restart at 22
//     hours while its file is not ready;
//   - its shard folder renamed "<xx> (1)" past the budget of folders and
//     unlistable, also after a restart, and present again once listable;
//     and renamed so while the device is off and never identified, the
//     rows waiting by decision D1's clause for a shard folder past that
//     budget that the last full listing could not list (finding
//     far-prefix-clause-untested);
//   - a shard folder renamed while the device is off, unlistable from the
//     next Open, listable with its files not ready at 23 hours 11 minutes;
//   - its shard folder renamed away and back each day: report-only at 24
//     hours on each day;
//   - an Open after a restart that lists the folder at once, its files not
//     ready; a file renamed after the folder's first listing;
//   - copies past S4-11's budget, their folder unlistable, then listable
//     with its files not ready, from the full listing that first missed
//     them;
//   - a file never seen before at a seen row's correct name, or at a name
//     where the session identified the segment, landing in a folder that
//     could not be listed for 30 hours, report-only from the rows' times;
//   - a seen row merged from a copy elsewhere while its shard folder could
//     not be listed, that copy then gone, its own file not ready;
//   - a copy under another name in its shard folder, and its file in a
//     renamed shard folder, handed over by the listing of an Open after a
//     restart that then fails, that Open made to rebuild the tree
//     (forceRebuild; decision C7), so that its rows are unmerged and their
//     files read, as before the cache; a whole listing of that folder
//     within the minute after such an Open;
//   - a file first seen in a listing that failed part way, or at a restart's
//     Open, that later counts as a seen segment's file;
//   - each of the cases above of a listing that fails part way wants that
//     partial listing reached (sentFix.endPartial), so that none can pass
//     through a store method that goes past partialStore's (the main
//     Claude session's decision J99 of 2026-12-31, point 4);
//   - a folder that cannot be listed while its files can be read by name, a
//     file then deleted: report-only 24 hours after the folder's first
//     failed listing, a restart no longer starting the clock (the main
//     Claude session's decision D3: no "read by name" presence);
//   - by the narrow rule (decision D1), a sync client renaming a seen file
//     into a conflict name while it downloads, which publishes no view
//     report-only, and a shard folder renamed and unlistable while the device
//     runs; and the decision's addition, a seen file replaced by a sync
//     client's placeholder whose name wraps the file's ("<name>.icloud"),
//     which reads as no segment;
//   - with the first-missing times of a shard lowered to 2, three rows not
//     delivered: two keep times and the third counts as past the grace (the
//     plan's 5.7), so no save passes state's cap;
//   - with 200,000 rows waiting, a save after one row's time changed writes
//     one shard's sentinel/xx file and allocates under 1 MiB, and a save
//     with no change writes none (the note of 2026-12-14 beside the plan's
//     question Q31);
//   - packs/ unlistable at every refresh, each failing once the verdict is
//     judged: the row's first-missing time is kept from the first, the
//     refresh at 24 hours shows report-only in its view and in Status, and
//     a restart once packs/ is listable keeps the time (findings
//     verdict-unsaved-when-refresh-fails-after-judge and
//     packs-failure-hides-verdict);
//   - the refresh at 24 hours that also merges an arrival of several steps
//     in shard folders listed after the row's, the row's file cut short at
//     its name, or its shard folder unlistable and tried again, or not
//     tried, its next try not come: every view it publishes is report-only,
//     as its end is (finding grace-expiry-views-not-report-only).
//
// The rules it cites frame the cases above without being them: F-222, the
// sentinel's own rule, whose 24 hours the test checks, stays in
// ci/rules-later.txt until slice 5 shows that Commit writes nothing while
// report-only (M2R-15), so by decision Q7 the test cites F-018, the file
// present but not delivered that the 24 hours wait for, and F-188, whose
// 24 hours they take, the closest it can. The 24 hours run from each row's
// first-missing time, not from F-188's time of a file, which Status counts
// and the test logs without checking.
//
// Scenario: SC-17 (partial).
// Rules: F-018, F-188.
// Break it by: treat a seen segment that is present but not delivered as
// missing (the 6.6 table's break; the cases fail at once); or start a row's
// first-missing time again at each Open, its sentinel/xx file not loaded
// (the restart cases fail); or give a row that waits the listing's time at
// each refresh (the cases fail at 24 hours); or drop the placeholder clause
// of placeholderOf (the placeholder case fails at once); or keep a
// first-missing time past a shard's cap (the cap case fails); or save every
// shard's file when one shard's times changed (the save case fails); or
// count no shard folder that cannot be listed, whose name begins with a
// row's shard name, as a place that could hold the row (the cases of a
// shard folder renamed while the device is off, renamed and unlistable, and
// renamed past the budget of folders and never identified fail at once); or
// count such a folder only within the budget of folders, not one past it
// that the last full listing could not list (the case of the folder never
// identified fails at once); or count no file under another name, not ready,
// whose name begins with a row's object id (the renamed-file cases fail at
// once); or show the verdict, and save its first-missing times, only once
// the refresh has listed packs/ and saved timers (the packs case fails); or
// set the provisional verdict only for a row found missing, not for one not
// delivered past its grace (the cases of the refresh at 24 hours fail); or
// mark no shard folder of seen rows that a listing passes without listing
// it (the case of the folder not tried fails).
func TestSentinelGraceForUndeliveredSeenSegment(t *testing.T) {
	t.Run("cut short at its name, then whole again", graceCutShort)
	for _, c := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"its unreadable file renamed at 20 hours", graceRenamedAt20h},
		{"a restart at 22 hours", graceRestartAt22h},
		{"a renamed shard folder past the budget of folders, unlistable", graceFarFolder},
		{"a shard folder renamed while the device is off", graceRenamedWhileOff},
		{"a renamed shard folder past the budget of folders, unlistable, never identified", graceFarNeverIdentified},
		{"its shard folder renamed away and back each day", graceDailyRename},
		{"an Open that lists the folder at once, its files not ready", graceOpenListsAtOnce},
		{"a file renamed after the folder's first listing", graceFileRenamedAfterFirstListing},
		{"copies past S4-11's budget", graceCopiesPastBudget},
		{"a file never seen before at a seen row's correct name", graceNeverSeenAtCorrectName},
		{"a file never seen before at a name where the segment was identified", graceNeverSeenAtIdentifiedName},
		{"a seen row merged from a copy elsewhere", graceMergedFromCopyElsewhere},
		{"a copy handed over by an Open whose listing fails", graceCopyHandedOverAtOpen},
		{"a renamed folder handed over by an Open whose listing fails", graceRenamedFolderHandedOverAtOpen},
		{"a whole listing within the minute after such an Open", graceWholeListingBeforeRetry},
		{"a file first seen in a listing that failed part way", func(t *testing.T) { graceFirstSeenThenSeen(t, false) }},
		{"a file first seen at a restart's Open", func(t *testing.T) { graceFirstSeenThenSeen(t, true) }},
		{"a folder unlistable, its files read by name, a file then deleted", graceReadByName},
		{"a conflict rename while the file downloads", graceConflictRenameDownloading},
		{"a shard folder renamed and unlistable", graceFolderRenamedUnlistable},
		{"a placeholder in place of its file", gracePlaceholder},
		{"the first-missing times of a shard at their cap", graceRowsCapped},
		{"a save after one row's time changed, 200,000 rows waiting", graceSaveCost},
		{"packs unlistable at every refresh", gracePacksUnlistable},
		{"the refresh at 24 hours, its file cut short", func(t *testing.T) { graceExpiryViews(t, "cut short") }},
		{"the refresh at 24 hours, its folder unlistable and tried", func(t *testing.T) { graceExpiryViews(t, "tried") }},
		{"the refresh at 24 hours, its folder unlistable and not tried", func(t *testing.T) { graceExpiryViews(t, "not tried") }},
	} {
		t.Run(c.name, c.run)
	}
}

// graceCutShort is 6.6's row of TestSentinelGraceForUndeliveredSeenSegment.
func graceCutShort(t *testing.T) {
	x := newSentFix(t, "cut short", nil)
	plantFile(t, x.root, "log/"+x.file(0), x.segs[0][:len(x.segs[0])/2])
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.report("cut short at its name", false, 0)
	x.rowTime(0, t0)
	x.at(t0, x.o.Limits.Grace-time.Hour)
	x.report("cut short, at 23 hours", false, 0)
	x.at(t0, x.o.Limits.Grace)
	x.report("cut short, at 24 hours", true, 1)
	plantFile(t, x.root, "log/"+x.file(0), x.segs[0])
	x.touch(x.shard)
	x.at(t0, x.o.Limits.Grace+time.Minute)
	x.report("whole again", false, 0)
	if _, ok := sentinelTimeOf(t, x.o.StateRoot, x.lv.tv.ID, x.ids[0]); ok {
		t.Error("state still holds a first-missing time once the segment is whole")
	}
}

// gracePacksUnlistable is the case of
// TestSentinelGraceForUndeliveredSeenSegment of refreshes that fail once
// the sentinel judged: a seen segment cut short at its name while packs/
// cannot be listed, every refresh then failing. State keeps the row's
// first-missing time from the first of them, the refresh at 24 hours shows
// report-only in its view and in Status, not one refresh late, and once
// packs/ can be listed a restart keeps the time (findings
// verdict-unsaved-when-refresh-fails-after-judge and
// packs-failure-hides-verdict of the reviews of the sub-step's parts 1 to
// 4).
func gracePacksUnlistable(t *testing.T) {
	x := newSentFix(t, "packs unlistable", nil)
	plantFile(t, x.root, "log/"+x.file(0), x.segs[0][:len(x.segs[0])/2])
	x.touch(x.shard)
	x.packsDown(true)
	t0 := x.clock.Now().Add(time.Minute)
	x.failingRefresh(t0, 0, errPacksOut)
	x.report("cut short at its name, packs/ unlistable", false, 0)
	x.rowTime(0, t0)
	x.failingRefresh(t0, x.o.Limits.Grace-time.Minute, errPacksOut)
	x.report("a minute before 24 hours, packs/ unlistable", false, 0)
	x.failingRefresh(t0, x.o.Limits.Grace, errPacksOut)
	x.report("at 24 hours, packs/ unlistable", true, 1)
	x.packsDown(false)
	x.clock.Set(t0.Add(x.o.Limits.Grace + time.Hour))
	x.restart()
	x.report("packs/ listable again, after a restart", true, 1)
	x.rowTime(0, t0)
}

// graceExpiryViews is the case of TestSentinelGraceForUndeliveredSeenSegment
// of the refresh at 24 hours that also merges an arrival of several steps in
// shard folders listed after the row's: a seen segment cut short at its
// name, whose folder that refresh lists whole (how "cut short"); its shard
// folder unlistable, tried again and failing at that refresh ("tried"); or
// its shard folder unlistable and not tried at that refresh, its time
// unchanged and its next try not come ("not tried"). Every view the refresh
// publishes is report-only, as its end is, the row's folder being passed
// before the arrival's (finding grace-expiry-views-not-report-only of the
// reviews of the sub-step's parts 1 to 4).
func graceExpiryViews(t *testing.T, how string) {
	lv := newListingVault(t, "grace expiry views")
	o, clock := testOptions(t, "grace expiry views")
	var vs views
	o = vs.watch(o)
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var a []byte
	for tag := byte(1); ; tag++ {
		a = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		if wire.ObjectIDOf(a)[0] < 0x40 {
			break
		}
	}
	ida := wire.ObjectIDOf(a)
	rel := "log/" + segName(a)
	plantFile(t, root, rel, a)
	s := newRecordingFolder(f)
	var closed atomic.Bool
	s.failCalls(func(c storeCall) error {
		if closed.Load() && c.Kind == store.KindSegment && c.Method == "ListEach" && c.Name == ida.Shard() {
			return errUnlistable
		}
		return nil
	})
	tries := func() int {
		n := 0
		for _, c := range s.Calls() {
			if c.Kind == store.KindSegment && c.Method == "ListEach" && c.Name == ida.Shard() {
				n++
			}
		}
		return n
	}
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	if how == "cut short" {
		plantFile(t, root, rel, a[:len(a)/2])
	} else {
		closed.Store(true)
	}
	setModTime(t, root, "log/"+ida.Shard(), fakeEpoch.Add(77*time.Second))
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	t0 := clock.Now()
	wantReportOnly(t, v, how+": the row waits", false, 0)
	if how == "not tried" {
		// A full listing a minute before 24 hours tries the folder again,
		// its wait doubling to 2 minutes (design 5.4), so the refresh at 24
		// hours, a minute later and not a full listing, does not try it.
		clock.Set(t0.Add(o.Limits.Grace - time.Minute))
		mustRefresh(t, v)
		wantReportOnly(t, v, how+": a minute before 24 hours", false, 0)
	}
	var arrival [][]byte
	for tag := byte(40); len(arrival) < 3; tag++ {
		var recs []format.Record
		for n := byte(1); n <= 12; n++ {
			recs = append(recs, folderPut(tag, n, 1))
		}
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
		if id := wire.ObjectIDOf(b); id[0] > ida[0] && id[0] < 0xf0 {
			arrival = append(arrival, b)
		}
	}
	for _, b := range arrival {
		plantFile(t, root, "log/"+segName(b), b)
	}
	vs.take()
	before := tries()
	clock.Set(t0.Add(o.Limits.Grace))
	mustRefresh(t, v)
	got := vs.take()
	end := v.Snapshot().ReportOnly()
	ro, disagree := viewsReportOnly(got, end)
	tried := tries() > before
	t.Logf("%s, at 24 hours with an arrival listed after the row's folder (tried %v): views published %v; at the end report-only %v (%d listed)", how, tried, ro, end, len(v.Status().ReportOnly.Segments))
	if tried != (how != "not tried") {
		t.Fatalf("%s: the refresh at 24 hours tried the row's folder: %v", how, tried)
	}
	if !end || len(got) < 3 || disagree > 0 {
		t.Errorf("%s: the refresh at 24 hours published %d views, %d of them not report-only, and ends report-only %v; want at least 3, none and true", how, len(got), disagree, end)
	}
	wantReportOnly(t, v, how+": at 24 hours", true, 1)
}

func graceRenamedAt20h(t *testing.T) {
	x := newSentFix(t, "renamed at 20h", nil)
	to := x.shard + "/" + x.ids[0].String() + " (1).ccj"
	x.set(x.offline, x.file(0), true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.clock.Set(t0.Add(20 * time.Hour))
	renameFile(t, x.root, "log/"+x.file(0), "log/"+to)
	x.set(x.offline, to, true)
	x.bumpFolder(x.shard)
	mustRefresh(t, x.v)
	x.outcome("its unreadable file renamed at 20 h", t0, false, 1)
}

func graceRestartAt22h(t *testing.T) {
	x := newSentFix(t, "restart at 22h", nil)
	x.set(x.offline, x.file(0), true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTime(0, t0)
	x.clock.Set(t0.Add(22 * time.Hour))
	x.restart()
	x.outcome("a restart at 22 h", t0, false, 1)
}

func graceFarFolder(t *testing.T) {
	var renamed string
	x := newSentFix(t, "far", func(o *Options, shard string) {
		renamed = shard + " (1)"
		o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: folderCost(renamed) + 4}
	})
	x.v.Close()
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	if n := x.shows(); n != 3 {
		t.Fatalf("after the rename, Open shows %d of 3", n)
	}
	x.v.Close()
	plantFolder(t, x.root, "log/!junk")
	x.set(x.closed, renamed, true)
	x.offlineIn(renamed, true)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	x.rowTimes(t0)
	x.outcome("a renamed shard folder past the budget of folders, unlistable", t0, false, 3)
	x.restart()
	x.report("after a restart", true, 3)
	x.set(x.closed, renamed, false)
	x.offlineIn(renamed, false)
	x.at(t0, x.o.Limits.Grace+x.o.Limits.FullListing+time.Minute)
	x.report("once listable and readable, at the next full listing", false, 0)
	if n := sentinelTimes(t, x.o.StateRoot, x.lv.tv.ID); n != 0 {
		t.Errorf("state keeps %d first-missing times once every row is present, want 0", n)
	}
}

func graceRenamedWhileOff(t *testing.T) {
	x := newSentFix(t, "renamed off", nil)
	renamed := x.shard + " (1)"
	x.v.Close()
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.set(x.closed, renamed, true)
	x.offlineIn(renamed, true)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	x.report("the next Open, the renamed folder unlistable", false, 0)
	x.rowTimes(t0)
	x.set(x.closed, renamed, false)
	x.bumpFolder(renamed)
	x.at(t0, 23*time.Hour+11*time.Minute)
	x.outcome("a shard folder renamed while the device is off, unlistable from the next Open, listable at 23 h 11 min", t0, false, 3)
}

// graceFarNeverIdentified is the case of
// TestSentinelGraceForUndeliveredSeenSegment of a seen segment's shard
// folder renamed "<xx> (1)" while the device is off, past the budget of
// folders, which a writer's folder "!junk" takes, and unlistable from the
// next Open, so that no listing ever identified its files there: the rows
// wait their 24 hours only by decision D1's clause for a shard folder past
// that budget that the last full listing could not list, whose name begins
// with their shard name (listSession.farFailedPrefix; finding
// far-prefix-clause-untested of the reviews of the sub-step's parts 1 to
// 4).
func graceFarNeverIdentified(t *testing.T) {
	var renamed string
	x := newSentFix(t, "far never identified", func(o *Options, shard string) {
		renamed = shard + " (1)"
		o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: folderCost(renamed) + 4}
	})
	x.v.Close()
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	plantFolder(t, x.root, "log/!junk")
	x.set(x.closed, renamed, true)
	x.offlineIn(renamed, true)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	if n := x.v.Status().Overflow.ShardFolders; n != 1 {
		t.Fatalf("Open counts %d shard folders past the budget of folders, want 1, the renamed one", n)
	}
	x.rowTimes(t0)
	x.outcome("a renamed shard folder past the budget of folders, unlistable, never identified", t0, false, 3)
}

func graceDailyRename(t *testing.T) {
	x := newSentFix(t, "daily", nil)
	away := x.shard + " (1)"
	x.offlineIn(x.shard, true)
	x.offlineIn(away, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	var days []bool
	for day := 0; day < 3; day++ {
		base := time.Duration(day) * 24 * time.Hour
		renameFile(t, x.root, "log/"+x.shard, "log/"+away)
		x.at(t0, base+20*time.Hour)
		renameFile(t, x.root, "log/"+away, "log/"+x.shard)
		x.at(t0, base+21*time.Hour)
		if day == 0 {
			x.at(t0, base+24*time.Hour-time.Minute)
			days = append(days, x.v.Snapshot().ReportOnly())
		}
		x.at(t0, base+24*time.Hour)
		days = append(days, x.v.Snapshot().ReportOnly())
	}
	t.Logf("a minute before 24 h %v; at 24 h on days 0, 1, 2: %v", days[0], days[1:])
	if days[0] || !days[1] || !days[2] || !days[3] {
		t.Errorf("daily rename: a minute before 24 h %v, then %v; want false, then true each day", days[0], days[1:])
	}
	x.rowTimes(t0)
}

func graceOpenListsAtOnce(t *testing.T) {
	x := newSentFix(t, "open lists at once", nil)
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.clock.Set(t0.Add(10 * time.Hour))
	x.set(x.closed, x.shard, false)
	x.restart()
	x.outcome("an Open after a restart that lists the folder at once, its files not ready", t0, false, 3)
}

func graceFileRenamedAfterFirstListing(t *testing.T) {
	x := newSentFix(t, "renamed file", nil)
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.set(x.closed, x.shard, false)
	x.at(t0, 20*time.Hour)
	to := x.shard + "/" + x.ids[1].String() + " (1).ccj"
	x.set(x.offline, to, true)
	renameFile(t, x.root, "log/"+x.file(1), "log/"+to)
	x.bumpFolder(x.shard)
	x.at(t0, 23*time.Hour+22*time.Minute)
	x.outcome("a file renamed after the folder's first listing", t0, false, 3)
}

func graceCopiesPastBudget(t *testing.T) {
	var renamed string
	x := newSentFix(t, "copies past s4-11", func(o *Options, shard string) {
		renamed = shard + " (1)"
		o.caps = &tableCaps{keyRows: 4096, segBytes: 1, folderBytes: 128 << 10}
	})
	x.v.Close()
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	if n := len(loadTimers(t, x.o.StateRoot, x.lv.tv.ID).Misnamed); n != 0 || x.shows() != 3 {
		t.Fatalf("setup: timers keeps %d identifications, the view shows %d of 3; want 0 and 3", n, x.shows())
	}
	x.set(x.closed, renamed, true)
	x.offlineIn(renamed, true)
	x.touch(renamed)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.report("the folder cannot be listed, between full listings", false, 0)
	full := t0.Add(x.o.Limits.FullListing)
	x.at(t0, x.o.Limits.FullListing)
	x.rowTimes(full)
	x.set(x.closed, renamed, false)
	x.at(t0, 23*time.Hour+11*time.Minute)
	x.outcome("copies past S4-11's budget, their folder unlistable, then listable with its files not ready", full, false, 3)
}

func graceNeverSeenAtCorrectName(t *testing.T) {
	x := newSentFix(t, "never seen at correct name", nil)
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.at(t0, x.o.Limits.Grace-time.Minute)
	before := x.v.Snapshot().ReportOnly()
	x.at(t0, x.o.Limits.Grace)
	at := x.v.Snapshot().ReportOnly()
	x.clock.Set(t0.Add(30 * time.Hour))
	x.restart()
	removeFile(t, x.root, "log/"+x.file(0))
	plantFile(t, x.root, "log/"+x.file(0), x.segs[0][:10])
	x.offlineIn(x.shard, false)
	x.set(x.offline, x.file(0), true)
	x.set(x.closed, x.shard, false)
	x.touch(x.shard)
	x.at(t0, 30*time.Hour+2*time.Minute)
	later, listed := x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments)
	t.Logf("a minute before 24 h %v; at 24 h %v; at 30 h 2 min, a file never seen before at its correct name, %v (%d listed)", before, at, later, listed)
	if before || !at || !later || listed != 1 {
		t.Errorf("never seen: %v, %v, %v with %d listed; want false, true, true with 1", before, at, later, listed)
	}
	x.rowTime(0, t0)
}

func graceNeverSeenAtIdentifiedName(t *testing.T) {
	x := newSentFix(t, "never seen at identified name", nil)
	copyName := x.shard + "/" + x.ids[0].String() + " (1).ccj"
	renameFile(t, x.root, "log/"+x.file(0), "log/"+copyName)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	if _, ok := misnamedIn(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), "log/"+copyName); !ok || x.v.Snapshot().ReportOnly() {
		t.Fatalf("setup: the copy is identified %v, report-only %v; want true and false", ok, x.v.Snapshot().ReportOnly())
	}
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.set(x.offline, copyName, true)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.at(t0, x.o.Limits.Grace-time.Minute)
	before := x.v.Snapshot().ReportOnly()
	x.at(t0, x.o.Limits.Grace)
	at := x.v.Snapshot().ReportOnly()
	x.clock.Set(t0.Add(30 * time.Hour))
	x.restart()
	removeFile(t, x.root, "log/"+copyName)
	plantFile(t, x.root, "log/"+copyName, x.segs[0][:10])
	x.offlineIn(x.shard, false)
	x.set(x.closed, x.shard, false)
	x.touchFiles(x.file(1), x.file(2), copyName)
	x.bumpFolder(x.shard)
	x.at(t0, 30*time.Hour+2*time.Minute)
	later, listed := x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments)
	t.Logf("a minute before 24 h %v; at 24 h %v; at 30 h 2 min, a file never seen before at the identified name, not ready, %v (%d listed)", before, at, later, listed)
	if before || !at || !later || listed != 1 {
		t.Errorf("never seen at an identified name: %v, %v, %v with %d listed; want false, true, true with 1", before, at, later, listed)
	}
	x.rowTime(0, t0)
}

func graceMergedFromCopyElsewhere(t *testing.T) {
	x := newSentFix(t, "merged from a copy", nil)
	y, idy := x.newSegmentElsewhere(200)
	sh := idy.Shard()
	plantFolder(t, x.root, "log/"+sh)
	x.set(x.closed, sh, true)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	plantFile(t, x.root, "log/zz/"+idy.String()+".ccj", y)
	x.at(t0, 25*time.Hour)
	if x.v.seen.row(idy) == nil {
		t.Fatal("Y did not merge from its copy")
	}
	yname := sh + "/" + idy.String() + ".ccj"
	x.set(x.offline, yname, true)
	plantFile(t, x.root, "log/"+yname, y)
	x.set(x.closed, sh, false)
	x.at(t0, 25*time.Hour+2*time.Minute)
	x.report("25 h 2 min: Y's folder listed, Y's file never seen before, not ready, its copy present", false, 0)
	// The copy goes while Y's file still cannot be read: Y's row takes its
	// first-missing time from this listing.
	removeFile(t, x.root, "log/zz/"+idy.String()+".ccj")
	x.bumpFolder("zz")
	x.clock.Set(t0.Add(25*time.Hour + 4*time.Minute))
	event := x.clock.Now()
	mustRefresh(t, x.v)
	if got, ok := sentinelTimeOf(t, x.o.StateRoot, x.lv.tv.ID, idy); !ok || !got.Equal(event) {
		t.Errorf("state gives Y's row the first-missing time %v (%v), want %v, the listing that found its copy gone", got, ok, event)
	}
	x.outcome("a seen row merged from a copy elsewhere while its shard folder could not be listed, the copy then gone", event, false, 1)
}

func graceCopyHandedOverAtOpen(t *testing.T) {
	x := newSentFix(t, "copy handed over", nil)
	x.rebuild = true
	copyName := x.shard + "/" + x.ids[0].String() + " (1).ccj"
	renameFile(t, x.root, "log/"+x.file(0), "log/"+copyName)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.set(x.offline, copyName, true)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.set(x.closed, x.shard, false)
	x.set(x.partial, x.shard, true)
	x.clock.Set(t0.Add(20 * time.Hour))
	x.restart()
	x.endPartial(x.shard)
	x.at(t0, 21*time.Hour)
	x.outcome("a seen segment's copy under another name in its shard folder, handed over by an Open's listing that fails", t0, false, 3)
}

func graceRenamedFolderHandedOverAtOpen(t *testing.T) {
	x := newSentFix(t, "renamed folder handed over", nil)
	x.rebuild = true
	renamed := x.shard + " (1)"
	x.v.Close()
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.v = mustOpen(t, x.wrap(), x.lv.u, x.o)
	x.set(x.closed, renamed, true)
	x.offlineIn(renamed, true)
	x.bumpFolder(renamed)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.set(x.closed, renamed, false)
	x.set(x.partial, renamed, true)
	x.clock.Set(t0.Add(20 * time.Hour))
	x.restart()
	x.endPartial(renamed)
	x.at(t0, 21*time.Hour)
	x.outcome("its file in a renamed shard folder, handed over by an Open's listing that fails", t0, false, 3)
}

func graceWholeListingBeforeRetry(t *testing.T) {
	x := newSentFix(t, "whole before retry", nil)
	x.set(x.closed, x.shard, true)
	x.offlineIn(x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.set(x.closed, x.shard, false)
	x.set(x.partial, x.shard, true)
	x.clock.Set(t0.Add(20 * time.Hour))
	x.restart()
	x.endPartial(x.shard)
	x.bumpFolder(x.shard)
	x.at(t0, 20*time.Hour+30*time.Second)
	x.outcome("a whole listing within the minute after an Open whose listing handed a file over and failed", t0, false, 3)
}

// graceFirstSeenThenSeen is the note's "a file first seen in a listing that
// failed part way, or at a restart's Open, that later counts as a seen
// segment's file" (atOpen picks the second).
func graceFirstSeenThenSeen(t *testing.T, atOpen bool) {
	name := "a file first seen in a listing that failed part way, later a seen segment's file"
	if atOpen {
		name = "a file first seen at a restart's Open, later a seen segment's file"
	}
	x := newSentFix(t, "first seen", nil)
	y, idy := x.newSegmentElsewhere(210)
	sh := idy.Shard()
	yname := sh + "/" + idy.String() + ".ccj"
	plantFile(t, x.root, "log/"+yname, y)
	x.set(x.offline, yname, true)
	x.set(x.closed, sh, true)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	if atOpen {
		x.set(x.closed, sh, false)
		x.clock.Set(t0.Add(23 * time.Hour))
		x.restart()
	} else {
		x.set(x.closed, sh, false)
		x.set(x.partial, sh, true)
		x.bumpFolder(sh)
		x.at(t0, 23*time.Hour)
		x.endPartial(sh)
	}
	if _, ok := firstSeenOf(loadTimers(t, x.o.StateRoot, x.lv.tv.ID), "log/"+yname); !ok {
		t.Fatal("setup: Y's file has no first-seen time of its own")
	}
	plantFile(t, x.root, "log/zz/"+idy.String()+".ccj", y)
	x.at(t0, 24*time.Hour)
	if x.v.seen.row(idy) == nil {
		t.Fatal("Y did not merge from its copy")
	}
	x.bumpFolder(sh)
	x.at(t0, 25*time.Hour)
	x.report("Y's file at its correct name not ready, its copy present", false, 0)
	removeFile(t, x.root, "log/zz/"+idy.String()+".ccj")
	x.bumpFolder("zz")
	x.clock.Set(t0.Add(26 * time.Hour))
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome(name, event, false, 1)
}

// graceReadByName is the case of decision D3: a shard folder that cannot be
// listed while its files can be read by name, as permissions can give, and
// a restart an hour on, whose rebuild reads the three files; a file then
// deleted. No presence rests on that read, so the rows keep the
// first-missing time of the folder's first failed listing across the
// restart, and the view turns report-only 24 hours after it.
func graceReadByName(t *testing.T) {
	x := newSentFix(t, "read by name", nil)
	x.set(x.closed, x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	t0 := x.clock.Now()
	mustRefresh(t, x.v)
	x.rowTimes(t0)
	x.clock.Set(t0.Add(time.Hour))
	x.restart()
	if n := x.shows(); n != 3 {
		t.Fatalf("setup: the restart's rebuild shows %d of 3 folders, want 3, its files read by name", n)
	}
	x.report("restart, the folder unlistable, its files read by name", false, 0)
	removeFile(t, x.root, "log/"+x.file(0))
	x.at(t0, time.Hour+x.o.Limits.FullListing)
	x.rowTimes(t0)
	x.outcome("a folder that cannot be listed while its files can be read by name, a file then deleted", t0, false, 3)
}

func graceConflictRenameDownloading(t *testing.T) {
	x := newSentFix(t, "conflict rename", nil)
	vs := x.watched()
	to := x.shard + "/" + x.ids[0].String() + " (conflicted copy).ccj"
	renameFile(t, x.root, "log/"+x.file(0), "log/"+to)
	x.set(x.offline, to, true)
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	if ro, _ := viewsReportOnly(vs.take(), false); slices.Contains(ro, true) {
		t.Errorf("the refresh published views %v, some report-only, its end finding the row not delivered", ro)
	}
	x.outcome("a sync client renaming a seen file into a conflict name while it is still downloading", event, false, 1)
}

func graceFolderRenamedUnlistable(t *testing.T) {
	x := newSentFix(t, "folder renamed", nil)
	renamed := x.shard + " (1)"
	renameFile(t, x.root, "log/"+x.shard, "log/"+renamed)
	x.set(x.closed, renamed, true)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("a folder renamed and unlistable", event, false, 3)
}

// gracePlaceholder is the addition of decision D1: a sync client replaces a
// seen segment's file with a visible placeholder whose name wraps the
// file's, "<name>.icloud" (not known to be iCloud's own form, whose stub
// ".<name>.icloud" begins with "." and is never listed, F-017: the main
// Claude session's decision E2 of 2026-12-14), holding a few bytes of its
// own, which the listing reads by content and refuses (F-019): it counts as
// a renamed copy of the segment.
func gracePlaceholder(t *testing.T) {
	x := newSentFix(t, "placeholder", nil)
	removeFile(t, x.root, "log/"+x.file(0))
	plantFile(t, x.root, "log/"+x.file(0)+".icloud", []byte("a placeholder's few bytes"))
	x.bumpFolder(x.shard)
	x.clock.Advance(time.Minute)
	event := x.clock.Now()
	mustRefresh(t, x.v)
	x.outcome("its file replaced by a placeholder that wraps its name", event, false, 1)
}

// graceRowsCapped is the cap case: with the first-missing times kept for a
// shard lowered to 2 (state's cap, seen/xx's 2^18, outside tests), the
// fixture's three rows not delivered: two keep times and the third counts
// as past the grace (the plan's 5.7).
func graceRowsCapped(t *testing.T) {
	x := newSentFix(t, "rows capped", func(o *Options, _ string) { o.sentCaps = &sentinelCaps{rows: 2} })
	x.offlineIn(x.shard, true)
	x.touch(x.shard)
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	n := sentinelTimes(t, x.o.StateRoot, x.lv.tv.ID)
	t.Logf("three not delivered, the cap at 2: state keeps %d first-missing times; report-only %v with %d listed", n, x.v.Snapshot().ReportOnly(), len(x.v.Status().ReportOnly.Segments))
	if n != 2 {
		t.Errorf("state keeps %d first-missing times, want 2", n)
	}
	x.report("the third without a time counts as past the grace", true, 1)
}

// graceSaveCost is the save case: 200,000 rows, as many as the plan's
// benchmark holds, each with a first-missing time, saved once; then a save
// after one row's time changed, and one with no change, each measured by
// the bytes it allocates (runtime.MemStats.TotalAlloc), which do not depend
// on the machine's load.
func graceSaveCost(t *testing.T) {
	x := newSentFix(t, "save cost", nil)
	for _, id := range sentinelIDs(200_000) {
		e := state.SeenEntry{Tag: [16]byte{9}, Seq: 1}
		copy(e.SHA256[:16], id[:])
		x.v.seen.add(&e, 0)
	}
	s, at := x.v.sent, fakeEpoch.UnixNano()
	for b := range x.v.seen.shards {
		for i := range x.v.seen.shards[b].rows {
			s.set(byte(b), i, at, len(x.v.seen.shards[b].rows))
		}
	}
	if err := x.v.saveTimers(); err != nil {
		t.Fatal(err)
	}
	if n := sentinelTimes(t, x.o.StateRoot, x.lv.tv.ID); n != 200_003 {
		t.Fatalf("state keeps %d first-missing times, want 200,003", n)
	}
	saved := func(change bool) uint64 {
		t.Helper()
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		if change {
			s.set(x.ids[0][0], 0, at+1, len(x.v.seen.shards[x.ids[0][0]].rows))
		}
		if err := x.v.saveTimers(); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc
	}
	changed, unchanged := saved(true), saved(false)
	t.Logf("200,003 first-missing times: a save after one changed allocated %d bytes, one with no change %d", changed, unchanged)
	if changed > 1<<20 || unchanged > 64<<10 {
		t.Errorf("a save after one first-missing time changed allocated %d bytes, one with no change %d; want under 1 MiB and 64 KiB", changed, unchanged)
	}
	if got, ok := sentinelTimeOf(t, x.o.StateRoot, x.lv.tv.ID, x.v.seen.shards[x.ids[0][0]].rows[0].id); !ok || got.UnixNano() != at+1 {
		t.Errorf("state gives the changed row %v (%v), want the new time", got, ok)
	}
}

// TestPlacesIndexNamesEachFileOnce checks the index of the places of log/
// that a listing could not read (lister.places), which the sentinel's
// verdict reads, so that a seen segment waits its 24 hours while a file not
// delivered under another name could hold it (F-018; the main Claude
// session's decision D1 of 2026-12-14): built once the verdict first needs
// it, the index names each such file once, the files the session held then
// and those that arrive after, also when a later folder's listing reads a
// file again while it stays not delivered (finding
// places-index-built-early-duplicates of the review of the fixes of the
// plan's sub-step 8, parts 1 to 4).
//
// Rules: F-018.
// Break it by: in lister.arrive, add the file to the index whether or not
// the session already held it (the file read again is named twice).
func TestPlacesIndexNamesEachFileOnce(t *testing.T) {
	o, _ := testOptions(t, "places index")
	ls := newListSession(&state.Timers{}, o.tableCaps().segBytes, o.timerShares(), shareUse{})
	held, fresh := junkID("places index: held"), junkID("places index: new")
	name := func(id wire.ObjectID) string { return "log/" + id.Shard() + "/" + id.String() + " (1).ccj" }
	ls.putArriving(name(held), &arrival{firstSeen: fakeEpoch.UnixNano()})
	l := &lister{v: &Vault{o: o}, ls: ls, ss: &sessionState{}, now: fakeEpoch, fullEvery: o.Limits.FullListing}
	p := l.places()
	for _, id := range []wire.ObjectID{held, fresh, held} {
		l.arrive(name(id), fileSig{size: 10, mtime: 1}, wire.ObjectID{}, false)
	}
	for _, id := range []wire.ObjectID{held, fresh} {
		if got := p.named[id]; !slices.Equal(got, []string{name(id)}) {
			t.Errorf("the index names %q for %x; want %q once", got, id, name(id))
		}
	}
}

// TestSentinelOtherVault checks the other-vault fact (M2R-26; design 5.6's
// note beside "The vault id"; the slice 4 plan's 3.2 step 8, built in its
// sub-step 8): while no key file of keys/ carries the vault id this device
// records, by its unverified header, and at least one carries another,
// Status says so (Status.ReportOnly.OtherVault, with StopReportOnly among
// its stops: the main Claude session's decision E5 of 2026-12-14) and
// every view is report-only; both end once a key file of the vault is
// back. Its cases:
//   - another vault's key file beside the vault's gives neither, and does not
//     Lock the vault though its unverified fileGen, 9, is above the recorded
//     mark (F-171: such a file is ignored for F-082);
//   - keys/ holding only another vault's key file gives both, in a refresh
//     and at the Open after a restart, which opens from this device's stored
//     copy of the vault's key file (the plan's 3.1 step 5);
//   - the vault's key file cut short at its name, not delivered, beside
//     another vault's gives both: only a header that was read counts, so a
//     file whose header cannot be read carries no vault id [judgement: fail
//     closed];
//   - another vault's key file past the cap of S4-11 on the rows of keys/,
//     here lowered to 1, whose row a junk file takes, refused (F-161) at the
//     well-formed name of its own bytes with a higher fileGen, still counts:
//     the reading keeps, of the files past its cap, whether one carries
//     another vault id (keyOverflow).
//
// That PlanAcceptFolder then refuses with ErrOtherVault is
// TestAcceptNeedsFreshUnlock's, in the plan's sub-step 11 (its 6.6 row).
// The rule it cites frames the fact without being all of it: F-222, whose
// clause the fact is, stays in ci/rules-later.txt until slice 5 shows that
// Commit writes nothing while report-only (M2R-15), so by decision Q7 the
// test cites F-171, the vault id this device records and its ignoring of
// key files of any other vault, which it checks for F-082, the closest it
// can.
//
// Rules: F-171.
// Break it by: judge another vault only from authenticated key files (every
// case that wants the fact fails); or leave the fact out of the views'
// report-only (every case that wants the fact fails on the view); or count
// a key file whose header was not read as one of the vault (the cut-short
// case fails); or keep no vault id of the key files past the cap of S4-11
// (the cap case fails); or list StopReportOnly in Status.Stops for the
// sentinel's verdict only, not while the fact holds (every case that wants
// the fact fails on Status.Stops).
func TestSentinelOtherVault(t *testing.T) {
	lv := newListingVault(t, "other vault")
	nb := newTestVault(t, "other vault, a neighbour")
	if nb.ID == lv.tv.ID {
		t.Fatal("the two vaults have the same vault id")
	}
	kn := nb.newKey(0)
	kfN := nb.keyFile(kn, 9, "the neighbour's password")
	o, clock := testOptions(t, "other vault")
	f := newVaultFolder(t)
	root := f.Root()
	own := putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	t.Cleanup(func() { v.Close() })
	check := func(when string, want bool) {
		t.Helper()
		st := v.Status()
		got, stop, view := st.ReportOnly.OtherVault, hasStop(st, StopReportOnly), v.Snapshot().ReportOnly()
		t.Logf("%s: Status.ReportOnly.OtherVault %v, StopReportOnly listed %v, the view report-only %v", when, got, stop, view)
		if got != want || stop != want || view != want {
			t.Errorf("%s: Status.ReportOnly.OtherVault %v, StopReportOnly listed %v, the view report-only %v; want %v, %v and %v", when, got, stop, view, want, want, want)
		}
	}
	refresh := func() {
		t.Helper()
		clock.Advance(time.Minute)
		mustRefresh(t, v)
	}
	reopen := func(o Options) {
		t.Helper()
		v.Close()
		v = mustOpen(t, f, lv.u, o)
	}
	check("at Open, keys/ holding the vault's key file alone", false)

	putKeyFile(t, f, 9, kfN)
	refresh()
	check("another vault's key file beside the vault's", false)
	if l := v.Status().Locked; len(l) != 0 {
		t.Errorf("another vault's key file of fileGen 9 Locks the vault: %+v; want no Locked fact (F-171)", l)
	}

	removeFile(t, root, "keys/"+own)
	refresh()
	check("keys/ holding only another vault's key file", true)
	reopen(o)
	check("at the Open after a restart, keys/ holding only another vault's key file", true)

	plantFile(t, root, "keys/"+own, lv.kf0[:len(lv.kf0)/2])
	refresh()
	check("the vault's key file cut short at its name, beside another vault's", true)
	plantFile(t, root, "keys/"+own, lv.kf0)
	refresh()
	check("the vault's key file whole again", false)

	removeFile(t, root, "keys/"+own)
	junk := []byte("junk at the well-formed name of fileGen 20 of its own bytes")
	plantFile(t, root, format.KeyFilePath(20, wire.ObjectIDOf(junk)), junk)
	capped := o
	capped.caps = &tableCaps{keyRows: 1, segBytes: 2 << 20, folderBytes: 128 << 10}
	reopen(capped)
	if n := v.Status().Overflow.KeyFiles; n != 1 {
		t.Fatalf("with room for one row of keys/, %d files of keys/ are past the cap, want 1, the neighbour's", n)
	}
	check("at an Open with another vault's key file past the cap of S4-11", true)
	refresh()
	check("a refresh with another vault's key file past the cap of S4-11", true)
	plantFile(t, root, "keys/"+own, lv.kf0)
	refresh()
	check("the vault's key file back, the cap lowered", false)
}
