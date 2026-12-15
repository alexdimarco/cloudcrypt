// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of a refresh's crash order (the slice 4 plan's 3.5 and 6.5,
// sub-step 7): what a refresh saves before it publishes, what a failed
// access to this device's state leaves, and the repairs Open makes.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// segmentSeen returns a segment of the vault sealed under k that holds
// recs, by the device of tag {tag, 0, ...} at sequence number seq after the
// segment of SHA-256 prev, whose seen list is seen (F-108).
func segmentSeen(tv *testVault, k testKey, tag byte, seq uint64, prev [32]byte, seen []format.SeenEntry, recs ...format.Record) []byte {
	tv.tb.Helper()
	s := &format.Segment{DeviceTag: [16]byte{tag}, Seq: seq, Prev: prev, Time: int64(seq), Label: "engine test", Seen: seen}
	b, err := format.EncodeSegment(tv.src, &k.Key, k.ID, s, recs)
	if err != nil {
		tv.tb.Fatalf("EncodeSegment: %v", err)
	}
	return b
}

// stateView is what a test reads of this device's state of a vault, read
// without writing: anchors, the SHA-256 of each keyfiles copy, the entries
// of the 256 seen/xx files, seen/tags, and the object ids of the facts
// files.
type stateView struct {
	anchors *state.Anchors
	copies  [][32]byte
	seen    []state.SeenEntry
	tags    []state.SeenTag
	facts   [][16]byte
}

// readState returns this device's state of vault under root.
func readState(tb testing.TB, root string, vault [16]byte) stateView {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	var sv stateView
	if sv.anchors, err = d.LoadAnchors(); err != nil {
		tb.Fatal(err)
	}
	kf, err := d.LoadKeyFiles()
	if err != nil {
		tb.Fatal(err)
	}
	for _, c := range kf.Files {
		sv.copies = append(sv.copies, sha256.Sum256(c))
	}
	for b := range 256 {
		sh, err := d.LoadSeenShard(byte(b))
		if err != nil {
			tb.Fatal(err)
		}
		sv.seen = append(sv.seen, sh.Entries...)
	}
	tags, err := d.LoadSeenTags()
	if err != nil {
		tb.Fatal(err)
	}
	sv.tags = tags.Tags
	err = d.FactsIDs(func(id [16]byte, _ bool) error {
		sv.facts = append(sv.facts, id)
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return sv
}

// wantConsistent fails tb unless sv holds what the plan's 3.5 asks of the
// pairs a crash can leave apart, after an Open repaired them: a keyfiles
// copy for each anchors entry and none other, anchors recording each key
// file of want; for each tag of the seen set, seen/tags' highest sequence
// number and its SHA-256 as the seen set's newest segment of that tag gives
// them, and the highest sequence number of each tag that named says its
// segments' seen lists name; and a facts file for each segment of the seen
// set and none other (M2R-9; the plan's 3.1 step 8).
func wantConsistent(tb testing.TB, when string, sv stateView, want [][]byte, named map[[16]byte]uint64) {
	tb.Helper()
	entries := map[[32]byte]bool{}
	for _, e := range sv.anchors.Entries {
		entries[e.SHA256] = true
	}
	copies := map[[32]byte]bool{}
	for _, c := range sv.copies {
		copies[c] = true
	}
	if !maps.Equal(entries, copies) || len(sv.copies) != len(copies) {
		tb.Errorf("%s: keyfiles holds the copies %x for the anchors entries %x; want one copy per entry and none other", when, sv.copies, slices.Collect(maps.Keys(entries)))
	}
	for _, b := range want {
		if !entries[sha256.Sum256(b)] {
			tb.Errorf("%s: anchors does not record the key file %x", when, wire.ObjectIDOf(b))
		}
	}
	type top struct {
		seq uint64
		sha [32]byte
	}
	tops := map[[16]byte]top{}
	ids := map[[16]byte]bool{}
	for _, e := range sv.seen {
		ids[e.ObjectID()] = true
		if t, ok := tops[e.Tag]; !ok || e.Seq > t.seq {
			tops[e.Tag] = top{e.Seq, e.SHA256}
		}
	}
	tags := map[[16]byte]state.SeenTag{}
	for _, t := range sv.tags {
		tags[t.Tag] = t
	}
	for tag, t := range tops {
		if st := tags[tag]; st.HighestSeq != t.seq || st.HighestHash != t.sha {
			tb.Errorf("%s: seen/tags gives tag %x the highest sequence number %d, of SHA-256 %x; want %d, of %x, the seen set's", when, tag[:1], st.HighestSeq, st.HighestHash[:4], t.seq, t.sha[:4])
		}
	}
	for tag, n := range named {
		if st := tags[tag]; st.HighestNamed != n {
			tb.Errorf("%s: seen/tags gives tag %x the highest named sequence number %d, want %d", when, tag[:1], st.HighestNamed, n)
		}
	}
	facts := map[[16]byte]bool{}
	for _, id := range sv.facts {
		facts[id] = true
	}
	if !maps.Equal(facts, ids) {
		tb.Errorf("%s: facts files hold %d segments and the seen set %d; want a facts file for each segment of the seen set and none other", when, len(facts), len(ids))
	}
}

// listing returns the tree listing (F-211) of v's view.
func listing(t *testing.T, v *Vault) string {
	t.Helper()
	return tsListing(t, v.Snapshot().Snapshot)
}

// TestRefreshCrashOrder checks what a refresh saves before it publishes,
// and what a failed access to this device's state leaves (the slice 4
// plan's 3.5; design 5.3 step 9 and 6.3). Between Open and a refresh, the
// vault folder gains a password change of the key K1, a key file cut short
// at its own name, two segments, s3, after s1 of the same tag, whose seen
// list names another tag's sequence number 7, and s4, and two segments cut
// short at their own names, s6 in a shard folder listed before those of s3
// and s4, and s5 in one listed after them. The refresh then saves, in this
// order: timers, with the first-seen time of the key file cut short; the
// password change's keyfiles copy, then its anchors entry; then, for each
// shard folder of log/ that holds s3 or s4, in the order the listing lists
// them, the batch of what it admitted there: each segment's facts file, the
// seen/xx file of the shard, then seen/tags, then timers when the listing
// changed them, as the first-seen time of a segment cut short does, and
// only then the view of the batch's published step, which shows the
// segments of the batches saved so far and no other; timers once the
// listing ends, when it changed them since; and last the tree's cache,
// after the history file is flushed, which this refresh writes since the
// Open before it rebuilt the tree (the plan's 3.4 and 3.5; LR-10). So no
// view is published before state holds every segment it shows (design 5.3
// step 9, the reason of which, "so a planner never acts on a view that
// state does not remember", holds for every published view).
//
// The first version of this test, from the second half of sub-step 7, asked
// every save of the refresh to come before the first view it publishes, one
// order across the whole refresh: since the main Claude session's decision
// on finding pending-holds-whole-arrival of the review of slice 4's part
// B1, which the owner will confirm, a listing saves and merges what it
// admits in batches as it goes (the plan's 3.2 step 2: each shard
// "processed and dropped before the next"), so the order is asked of each
// published view instead. Sub-step 9 added the cache's write, the last
// save (the main Claude session's decision C7 of 2026-12-14, the owner
// told; the plan's note of that date beside its 6.7).
//
// Each of those saves but the cache's is then failed in turn, through the plan's wrapper of
// the state folder (faultDir, Options.openDir), each in a session of its
// own, as a crash there would leave state, and so are the load of keyfiles
// and of a seen/xx file that the refresh makes, and the save of seen/tags
// with a value over a cap of its kind (state.ErrOverCap). Each time:
//   - the refresh fails, and publishes only the views of the batches whose
//     saves all came before the failure, each showing only their segments,
//     so no view shows a segment whose save failed or did not come; with no
//     such view, the session's view is the one before;
//   - Status.LastStateWriteFailure gives the time of the failure and its
//     class: a write that failed, a read that failed, or a value over a cap
//     (M2R-55);
//   - the cache the session's Close writes lists only segments whose rows
//     the seen set holds; and after s4 leaves the folder, a reopen gives the
//     tree listing of a fresh merge, that of another device's Open of the
//     folder, the reopen made to rebuild the tree, its cache written under
//     other Unicode tables (forceRebuild; the main Claude session's
//     decision C7 of 2026-12-14), since with the cache it keeps s4, which
//     state remembers, shown, as the sentinel reports it missing;
//   - the reopen repairs what the crash left apart (the plan's 3.5, "The
//     pairs, and the repairs at Open"): a keyfiles copy saved without its
//     anchors entry gets its entry, its key file being in keys/; seen/xx
//     files saved without seen/tags have seen/tags brought up to the seen
//     set, the highest sequence number of each tag and its SHA-256, and the
//     highest that s3's seen list names; and a facts file written for a
//     segment whose seen row was not saved, s4's, which left the folder, is
//     removed (the plan's 3.1 step 8), so there is a facts file for each
//     segment of the seen set and none other.
//
// Each of those failures is also made once in a session that goes on, and
// so is a store error on packs/ after log/ was listed (finding
// failed-save-delays-merge-until-full-listing of the same review): the
// next refresh, a minute later and long before the next full listing,
// shows s3 and s4, and state then holds what the plan's 3.5 asks, since a
// shard folder's time is kept only once the saves of its batch succeed (the
// plan's 3.5: "Every step can be repeated, so the next refresh repairs a
// crash between two writes").
//
// A failed write of the cache is made only in a session that goes on, since
// it stops nothing (the main Claude session's decision C2 of 2026-12-14):
// the refresh gives no error and publishes every view, Status gives the
// time and class of the failure, and the next refresh and Close go on as
// above, Close writing the cache.
//
// The two crashes of the plan's 3.5 that its repairs at Open answer are then
// made apart, each in a session of its own: a keyfiles copy with no anchors
// entry whose key file has left keys/ is dropped, and an anchors entry whose
// copy is missing gets one from its key file in keys/.
//
// Rules: F-211.
// Break it by: publish the snapshot before saving the seen shards.
func TestRefreshCrashOrder(t *testing.T) {
	lv := newListingVault(t, "crash order")
	tv, k1 := lv.tv, lv.k1
	const pw = "a password"
	s1 := tv.segmentOf(k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	s2 := tv.segmentOf(k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	kf1 := tv.keyFile(k1, 1, pw)
	cut := tv.keyFile(k1, 5, pw)
	s3 := segmentSeen(tv, k1, 1, 2, sha256.Sum256(s1), []format.SeenEntry{{Tag: [16]byte{3}, Seq: 7}}, folderPut(1, 2, 2))
	s4 := tv.segmentOf(k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
	s5 := tv.segmentOf(k1, 5, 1, [32]byte{}, folderPut(5, 1, 1))
	named := map[[16]byte]uint64{{3}: 7}
	// arrival holds the segments a refresh admits, with the folder each puts.
	arrival := []struct {
		b    []byte
		node format.NodeID
	}{{s3, format.NodeID{1, 2}}, {s4, format.NodeID{4, 1}}}
	shardOf := func(b []byte) string { return wire.ObjectIDOf(b).Shard() }
	// s6, cut short at its own name too, lies in a shard folder listed before
	// those of s3 and s4, so that the first batch saves timers before its
	// view: each segment drawn has a salt of its own, and the test's source
	// is deterministic, so this picks the same s6 on every run.
	var s6 []byte
	for n := 1; s6 == nil; n++ {
		if n > 1<<12 {
			t.Fatal("no segment of the test vault falls in a shard folder before those of s3 and s4")
		}
		b := tv.segmentOf(k1, 6, 1, [32]byte{}, folderPut(6, 1, 1))
		if shardOf(b) < min(shardOf(s3), shardOf(s4)) {
			s6 = b
		}
	}
	cutShort := map[string]bool{shardOf(s5): true, shardOf(s6): true}

	// The order of a refresh with no fault (want), the saves among calls of
	// faultDir and "publish" for each view: the key-file pass's saves, then
	// the batch of each shard folder that holds a segment of the arrival, in
	// the order of the shard folders' names, which is the listing's, with
	// timers when the shard folder of s5 or s6, cut short, came before, then
	// timers once the listing ends if such a shard folder came after the
	// last batch. shown holds, for each view in turn, the segments of the
	// arrival it shows: those of the batches saved before it.
	want := []string{"SaveTimers", "SaveKeyFiles", "SaveAnchors"}
	var shown [][]bool
	have := make([]bool, len(arrival))
	timersDue := false
	shardNames := []string{shardOf(s5), shardOf(s6)}
	for _, a := range arrival {
		shardNames = append(shardNames, shardOf(a.b))
	}
	slices.Sort(shardNames)
	for _, sh := range slices.Compact(shardNames) {
		timersDue = timersDue || cutShort[sh]
		in := 0
		for i, a := range arrival {
			if shardOf(a.b) == sh {
				in++
				have[i] = true
				want = append(want, "SaveFacts")
			}
		}
		if in == 0 {
			continue
		}
		want = append(want, "SaveSeenShard", "SaveSeenTags")
		if timersDue {
			want = append(want, "SaveTimers")
			timersDue = false
		}
		want = append(want, "publish")
		shown = append(shown, slices.Clone(have))
	}
	if timersDue {
		want = append(want, "SaveTimers")
	}
	// The cache last, after the history file is flushed (the plan's 3.5):
	// the refresh after an Open that rebuilt the tree writes it (LR-10).
	want = append(want, "SaveCache")

	// session is one session of a vault folder holding K1's key file, s1 and
	// s2, opened through a recordingFolder s and a faultDir, to which the
	// arrival is then added; marks holds, for each view published, how many
	// calls of the faultDir came before it.
	type session struct {
		f     *store.Folder
		s     *recordingFolder
		o     Options
		clock *fakeClock
		dir   func() *faultDir
		vs    *views
		marks *[]int
		v     *Vault
	}
	open := func(t *testing.T, name string) *session {
		t.Helper()
		o, clock := testOptions(t, name)
		o, dir := withFaultDir(o)
		vs := &views{}
		o = vs.watch(o)
		marks := &[]int{}
		watch := o.published
		o.published = func(s *Snapshot) {
			*marks = append(*marks, len(dir().Calls()))
			watch(s)
		}
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		for _, s := range [][]byte{s1, s2} {
			plantFile(t, f.Root(), "log/"+segName(s), s)
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		t.Cleanup(func() { v.Close() })
		vs.take()
		putKeyFile(t, f, 1, kf1)
		plantFile(t, f.Root(), "keys/"+keyFileName(cut, 5), cut[:len(cut)/2])
		for _, a := range arrival {
			plantFile(t, f.Root(), "log/"+segName(a.b), a.b)
		}
		plantFile(t, f.Root(), "log/"+segName(s5), s5[:60])
		plantFile(t, f.Root(), "log/"+segName(s6), s6[:60])
		return &session{f: f, s: s, o: o, clock: clock, dir: dir, vs: vs, marks: marks, v: v}
	}
	// events returns the saves among the faultDir's calls from start, with
	// "publish" where each view after start was published.
	events := func(ss *session, start int) []string {
		calls := ss.dir().Calls()
		var out []string
		m := 0
		for i := start; i <= len(calls); i++ {
			for ; m < len(*ss.marks) && (*ss.marks)[m] <= i; m++ {
				if (*ss.marks)[m] == i {
					out = append(out, "publish")
				}
			}
			if i < len(calls) && strings.HasPrefix(calls[i], "Save") {
				out = append(out, calls[i])
			}
		}
		return out
	}
	// wantViews fails t unless views are the first len(views) views of
	// shown, each showing exactly the segments of the arrival shown says.
	wantViews := func(t *testing.T, views []*Snapshot) {
		t.Helper()
		for i, view := range views {
			for j, a := range arrival {
				if _, ok := view.Node(a.node); ok != shown[i][j] {
					t.Errorf("view %d of the refresh shows the folder of the arrival's segment %d: %v, want %v", i+1, j+1, ok, shown[i][j])
				}
			}
		}
	}
	// cacheOfSeen fails t unless the cache that the session's Close left
	// lists only segments whose rows the seen set holds (layout LR-2; the
	// plan's 3.4 and 3.5).
	cacheOfSeen := func(t *testing.T, when string, ss *session) {
		t.Helper()
		key, ok := cacheKeyOf(t, ss.o.StateRoot, tv.ID)
		if !ok {
			t.Fatalf("%s: no cache loads after Close", when)
		}
		rows := map[[16]byte]bool{}
		for _, e := range readState(t, ss.o.StateRoot, tv.ID).seen {
			rows[e.ObjectID()] = true
		}
		for _, id := range key.Segments {
			if !rows[id] {
				t.Errorf("%s: the cache's key lists the segment %x, which the seen set does not hold", when, id)
			}
		}
	}
	// reopen closes the session, takes s4 out of the folder, and opens it
	// again with no fault, made to rebuild the tree (forceRebuild), then
	// opens it on another device: both views give the same tree listing.
	reopen := func(t *testing.T, ss *session, when string) {
		t.Helper()
		if err := ss.v.Close(); err != nil {
			t.Fatal(err)
		}
		cacheOfSeen(t, when, ss)
		if err := os.Remove(filepath.Join(ss.f.Root(), "log", filepath.FromSlash(segName(s4)))); err != nil {
			t.Fatal(err)
		}
		o := forceRebuild(ss.o)
		o.openDir, o.published = nil, nil
		v := mustOpen(t, ss.f, lv.u, o)
		got := listing(t, v)
		v.Close()
		fo, _ := testOptions(t, "crash order fresh")
		fresh := mustOpen(t, ss.f, lv.u, fo)
		want := listing(t, fresh)
		fresh.Close()
		if got != want {
			t.Errorf("%s: the reopen's tree listing is\n%s\nwant a fresh merge's\n%s", when, got, want)
		}
		wantConsistent(t, when, readState(t, o.StateRoot, tv.ID), [][]byte{lv.kf0, kf1}, named)
	}
	// goOn refreshes the session a minute after a refresh that failed, long
	// before the next full listing, and checks that its view shows the whole
	// arrival, and that state, once the session is closed, holds what the
	// plan's 3.5 asks.
	goOn := func(t *testing.T, ss *session, when string) {
		t.Helper()
		ss.clock.Advance(time.Minute)
		mustRefresh(t, ss.v)
		for j, a := range arrival {
			if _, ok := ss.v.Snapshot().Node(a.node); !ok {
				t.Errorf("%s: the refresh a minute later does not show the folder of the arrival's segment %d; want the next refresh to repair it (the plan's 3.5)", when, j+1)
			}
		}
		if err := ss.v.Close(); err != nil {
			t.Fatal(err)
		}
		cacheOfSeen(t, when, ss)
		wantConsistent(t, when, readState(t, ss.o.StateRoot, tv.ID), [][]byte{lv.kf0, kf1}, named)
	}

	// The refresh with no fault: every save, in the order of the plan's 3.5,
	// each batch's before the view that shows it.
	t.Run("with no fault", func(t *testing.T) {
		ss := open(t, "crash order saves")
		start := len(ss.dir().Calls())
		*ss.marks = nil
		mustRefresh(t, ss.v)
		if got := events(ss, start); !slices.Equal(got, want) {
			t.Fatalf("the refresh saves and publishes %v, want %v", got, want)
		}
		wantViews(t, ss.vs.take())
		reopen(t, ss, "with no fault")
	})

	// writes lists the saves of want, in order; the cache's, the last, is
	// failed apart, since its failure stops nothing.
	writes := saves(want)
	// failure checks a refresh whose state access fails as arm arms it, at
	// the save of writes at place at or just before it, and then, when
	// goesOn is set, that the session goes on, and otherwise what a reopen
	// finds.
	failure := func(t *testing.T, name string, class StateFailureClass, at int, goesOn bool, arm func(d *faultDir)) {
		ss := open(t, name)
		before := ss.v.Snapshot()
		arm(ss.dir())
		_, err := ss.v.Refresh(t.Context())
		if !errors.Is(err, errInjected) {
			t.Fatalf("the refresh gives %v, want the injected failure", err)
		}
		// The views of the batches whose saves all came before the failure.
		n, seen := 0, 0
		for _, e := range want {
			if e != "publish" {
				if seen++; seen > at {
					break
				}
				continue
			}
			n++
		}
		got := ss.vs.take()
		if len(got) != n {
			t.Errorf("the failed refresh published %d views, want %d: those of the batches saved before the failure", len(got), n)
		}
		wantViews(t, got[:min(n, len(got))])
		wantView := before
		if len(got) > 0 {
			wantView = got[len(got)-1]
		}
		if ss.v.Snapshot() != wantView {
			t.Error("the session's view is not the last view the failed refresh published, or, with none, the one before")
		}
		fail := ss.v.Status().LastStateWriteFailure
		if want := (StateWriteFailure{Time: ss.clock.Now(), Class: class}); fail == nil || !fail.Time.Equal(want.Time) || fail.Class != want.Class {
			t.Errorf("Status.LastStateWriteFailure is %+v, want %+v", fail, want)
		}
		ss.dir().failNthWrite(0)
		ss.dir().failCalls(nil)
		if goesOn {
			goOn(t, ss, name)
			return
		}
		reopen(t, ss, name)
	}
	// once returns a failCalls function that fails the first call named
	// call with err, and no other.
	once := func(call string, err error) func(string) error {
		done := false
		return func(c string) error {
			if c != call || done {
				return nil
			}
			done = true
			return err
		}
	}
	for _, goesOn := range []bool{false, true} {
		suffix := ""
		if goesOn {
			suffix = ", the session goes on"
		}
		for i, call := range writes {
			if call == "SaveCache" {
				continue
			}
			name := fmt.Sprintf("write %d, %s%s", i+1, call, suffix)
			t.Run(name, func(t *testing.T) {
				failure(t, name, StateWriteFailed, i, goesOn, func(d *faultDir) { d.failNthWrite(i + 1) })
			})
		}
		for _, c := range []struct {
			call  string
			class StateFailureClass
			err   error
			at    int
		}{
			{"LoadKeyFiles", StateReadFailed, errInjected, 1},
			{"LoadSeenShard", StateReadFailed, errInjected, slices.Index(writes, "SaveSeenShard")},
			{"SaveSeenTags", StateOverCap, fmt.Errorf("%w: %w", errInjected, state.ErrOverCap), slices.Index(writes, "SaveSeenTags")},
		} {
			name := c.call + " fails" + suffix
			t.Run(name, func(t *testing.T) {
				failure(t, name, c.class, c.at, goesOn, func(d *faultDir) { d.failCalls(once(c.call, c.err)) })
			})
		}
	}
	// A failed write of the cache, the refresh's last, stops nothing (the
	// main Claude session's decision C2 of 2026-12-14): the refresh gives
	// no error and publishes every view, Status gives the failure, and the
	// session goes on, Close writing the cache.
	cacheName := fmt.Sprintf("write %d, SaveCache, the session goes on", len(writes))
	t.Run(cacheName, func(t *testing.T) {
		ss := open(t, cacheName)
		start := len(ss.dir().Calls())
		*ss.marks = nil
		ss.dir().failCalls(once("SaveCache", errInjected))
		if _, err := ss.v.Refresh(t.Context()); err != nil {
			t.Fatalf("the refresh whose write of the cache fails gives %v, want no error", err)
		}
		if got := events(ss, start); !slices.Equal(got, want) {
			t.Errorf("the refresh saves and publishes %v, want %v", got, want)
		}
		views := ss.vs.take()
		if len(views) != len(shown) {
			t.Errorf("the refresh published %d views, want %d", len(views), len(shown))
		}
		wantViews(t, views[:min(len(views), len(shown))])
		fail := ss.v.Status().LastStateWriteFailure
		if want := (StateWriteFailure{Time: ss.clock.Now(), Class: StateWriteFailed}); fail == nil || !fail.Time.Equal(want.Time) || fail.Class != want.Class {
			t.Errorf("Status.LastStateWriteFailure is %+v, want %+v", fail, want)
		}
		ss.dir().failCalls(nil)
		goOn(t, ss, cacheName)
	})
	t.Run("packs/ cannot be listed once, the session goes on", func(t *testing.T) {
		ss := open(t, "crash order packs")
		ss.s.failCalls(func(c storeCall) error {
			if c.Method == "ShardTimes" && c.Kind == store.KindPack {
				return errOffline
			}
			return nil
		})
		if _, err := ss.v.Refresh(t.Context()); !errors.Is(err, errOffline) {
			t.Fatalf("the refresh whose listing of packs/ fails gives %v, want the store's error", err)
		}
		ss.s.failCalls(nil)
		goOn(t, ss, "packs/ failed once")
	})

	// The two crashes of the plan's 3.5 made apart.
	t.Run("a copy with no entry, its key file gone", func(t *testing.T) {
		ss := open(t, "crash order copy alone")
		ss.dir().failCalls(func(call string) error {
			if call == "SaveAnchors" {
				return errInjected
			}
			return nil
		})
		if _, err := ss.v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the refresh gives %v, want the injected failure", err)
		}
		ss.v.Close()
		if sv := readState(t, ss.o.StateRoot, tv.ID); !slices.Contains(sv.copies, sha256.Sum256(kf1)) {
			t.Fatal("the failed save of anchors left no copy of the password change in keyfiles")
		}
		if err := os.Remove(filepath.Join(ss.f.Root(), "keys", keyFileName(kf1, 1))); err != nil {
			t.Fatal(err)
		}
		o := ss.o
		o.openDir, o.published = nil, nil
		mustOpen(t, ss.f, lv.u, o).Close()
		sv := readState(t, o.StateRoot, tv.ID)
		if slices.Contains(sv.copies, sha256.Sum256(kf1)) || slices.ContainsFunc(sv.anchors.Entries, func(e state.KeyFileEntry) bool { return e.SHA256 == sha256.Sum256(kf1) }) {
			t.Error("Open kept the copy of a key file anchors never recorded, which left keys/")
		}
		wantConsistent(t, "a copy with no entry", sv, [][]byte{lv.kf0}, nil)
	})
	t.Run("an entry with no copy, its key file present", func(t *testing.T) {
		ss := open(t, "crash order entry alone")
		mustRefresh(t, ss.v)
		ss.v.Close()
		dropKeyFileCopy(t, ss.o.StateRoot, tv.ID, kf1)
		o := ss.o
		o.openDir, o.published = nil, nil
		v := mustOpen(t, ss.f, lv.u, o)
		st := v.Status()
		v.Close()
		sv := readState(t, o.StateRoot, tv.ID)
		if !slices.Contains(sv.copies, sha256.Sum256(kf1)) {
			t.Error("Open did not copy again into keyfiles a recorded key file present in keys/")
		}
		if st.KeyFileCopiesMissing != 0 {
			t.Errorf("Status counts %d key file copies missing, want 0", st.KeyFileCopiesMissing)
		}
		wantConsistent(t, "an entry with no copy", sv, [][]byte{lv.kf0, kf1}, named)
	})
}
