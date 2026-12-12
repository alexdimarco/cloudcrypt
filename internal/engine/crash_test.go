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
	"testing"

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
// list names another tag's sequence number 7, and s4, and a segment cut
// short at its own name. The refresh then saves, in this order: timers,
// with the first-seen time of the key file cut short; the password change's
// keyfiles copy, then its anchors entry; each segment's facts file; the
// seen/xx files of their shards, then seen/tags; then timers, with the
// first-seen time of the segment cut short; and only then publishes a view,
// so every save of the refresh comes before the first view it publishes.
//
// Each of those saves is then failed in turn, through the plan's wrapper of
// the state folder (faultDir, Options.openDir), each in a session of its
// own, as a crash there would leave state, and so are the load of keyfiles
// and of a seen/xx file that the refresh makes, and the save of seen/tags
// with a value over a cap of its kind (state.ErrOverCap). Each time:
//   - the refresh fails and publishes nothing new: no view through the seam
//     Options.published, and the session's view is the one before;
//   - Status.LastStateWriteFailure gives the time of the failure and its
//     class: a write that failed, a read that failed, or a value over a cap
//     (M2R-55);
//   - after s4 leaves the folder, a reopen gives the tree listing of a fresh
//     merge, that of another device's Open of the folder;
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

	// session is one session of a vault folder holding K1's key file, s1 and
	// s2, opened through a faultDir, to which the arrival is then added.
	type session struct {
		f     *store.Folder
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
		v := mustOpen(t, f, lv.u, o)
		t.Cleanup(func() { v.Close() })
		vs.take()
		putKeyFile(t, f, 1, kf1)
		plantFile(t, f.Root(), "keys/"+keyFileName(cut, 5), cut[:len(cut)/2])
		for _, s := range [][]byte{s3, s4} {
			plantFile(t, f.Root(), "log/"+segName(s), s)
		}
		plantFile(t, f.Root(), "log/"+segName(s5), s5[:60])
		return &session{f: f, o: o, clock: clock, dir: dir, vs: vs, marks: marks, v: v}
	}
	// reopen closes the session, takes s4 out of the folder, and opens it
	// again with no fault, then opens it on another device: both views give
	// the same tree listing.
	reopen := func(t *testing.T, ss *session, when string) {
		t.Helper()
		if err := ss.v.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(ss.f.Root(), "log", filepath.FromSlash(segName(s4)))); err != nil {
			t.Fatal(err)
		}
		o := ss.o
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

	// The refresh with no fault: every save, in the order of the plan's 3.5,
	// before the first view it publishes.
	ss := open(t, "crash order saves")
	start := len(ss.dir().Calls())
	*ss.marks = nil
	mustRefresh(t, ss.v)
	calls := ss.dir().Calls()[start:]
	shards := map[byte]bool{wire.ObjectIDOf(s3)[0]: true, wire.ObjectIDOf(s4)[0]: true}
	want := []string{"SaveTimers", "SaveKeyFiles", "SaveAnchors", "SaveFacts", "SaveFacts"}
	for range shards {
		want = append(want, "SaveSeenShard")
	}
	want = append(want, "SaveSeenTags", "SaveTimers")
	if got := saves(calls); !slices.Equal(got, want) {
		t.Fatalf("the refresh saves %v, want %v", got, want)
	}
	if len(*ss.marks) == 0 {
		t.Fatal("the refresh published no view")
	}
	if first := (*ss.marks)[0] - start; slices.ContainsFunc(calls[first:], func(c string) bool { return slices.Contains(want, c) }) {
		t.Errorf("the refresh publishes a view before it saves %v", saves(calls[first:]))
	}
	reopen(t, ss, "with no fault")

	// failure checks a refresh whose state access fails as fail arms it.
	failure := func(t *testing.T, name string, class StateFailureClass, arm func(d *faultDir)) {
		ss := open(t, name)
		before := ss.v.Snapshot()
		arm(ss.dir())
		_, err := ss.v.Refresh(t.Context())
		if !errors.Is(err, errInjected) {
			t.Fatalf("the refresh gives %v, want the injected failure", err)
		}
		if n := len(ss.vs.take()); n != 0 || ss.v.Snapshot() != before {
			t.Errorf("the failed refresh published %d views, the session's view changed: %v; want none", n, ss.v.Snapshot() != before)
		}
		got := ss.v.Status().LastStateWriteFailure
		if want := (StateWriteFailure{Time: ss.clock.Now(), Class: class}); got == nil || !got.Time.Equal(want.Time) || got.Class != want.Class {
			t.Errorf("Status.LastStateWriteFailure is %+v, want %+v", got, want)
		}
		reopen(t, ss, name)
	}
	for i, call := range want {
		name := fmt.Sprintf("write %d, %s", i+1, call)
		t.Run(name, func(t *testing.T) {
			failure(t, name, StateWriteFailed, func(d *faultDir) { d.failNthWrite(i + 1) })
		})
	}
	for _, c := range []struct {
		call  string
		class StateFailureClass
		err   error
	}{
		{"LoadKeyFiles", StateReadFailed, errInjected},
		{"LoadSeenShard", StateReadFailed, errInjected},
		{"SaveSeenTags", StateOverCap, fmt.Errorf("%w: %w", errInjected, state.ErrOverCap)},
	} {
		t.Run(c.call+" fails", func(t *testing.T) {
			failure(t, c.call+" fails", c.class, func(d *faultDir) {
				d.failCalls(func(call string) error {
					if call == c.call {
						return c.err
					}
					return nil
				})
			})
		})
	}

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
