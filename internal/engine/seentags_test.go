// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of the budget of seen/tags (the slice 4 plan's 5.7), which a
// holder of the current key fills through the seen lists of the segments it
// writes.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"unsafe"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestSeenTagsWithinBudget checks the budget of seen/tags (the slice 4
// plan's 5.7, as the main Claude session decided on finding
// seen-tags-over-cap-bricks-open, adversarial, MAJOR, of the review of
// slice 4's part B1, which the owner will confirm), lowered through Options
// to 9 tags. In that finding a holder of the current key planted 513
// segments whose seen lists (F-108) each named 1,024 fresh tags, which took
// seen/tags past state's cap of 2^19 tags, so that the refresh, and then
// every Open, failed with state.ErrOverCap. Here a holder of the current key
// K1 plants segments whose seen lists name fresh tags, in a vault folder
// that holds K1's key file and a segment of the tag 01, merged at Open.
//   - Two refreshes merge a segment of the tag 40 whose seen list names six
//     fresh tags, then one of the tag 41 naming six others: seen/tags keeps
//     the 3 tags of merged segments and the six tags named last, and
//     Status.Overflow counts the six named first as dropped, since a tag
//     that seen lists only name ranks below every tag of a merged segment.
//   - A reopen succeeds, and saves no seen/tags, since no row of the seen
//     set is above it. A segment of the tag 42 then names one of the six
//     tags again, which makes it the most recently named, so the refresh,
//     with 4 merged tags, drops the one named least recently. Six segments
//     of the tags 43 to 48 with no seen list then make 10 merged tags:
//     seen/tags keeps the 9 merged most recently, dropping the tag 01 and
//     the five tags only named.
//   - A second reopen succeeds and saves no seen/tags: the row of the tag
//     01, whose tag the budget dropped, is neither read again nor added back
//     to seen/tags, so no reopen pushes out another tag for it. The view
//     still holds that segment's folder.
//   - In a vault folder of its own, the segments of the tags 40 and 41
//     arrive together, and the refresh's save of seen/tags fails after their
//     seen/xx files were saved, as a crash between the two leaves state; the
//     session lists through a store that lists every shard at once, so one
//     batch of its listing holds both segments, which lie in two shard
//     folders (a listing saves what it admits in batches, one or more for
//     each shard folder, as the main Claude session decided on finding
//     pending-holds-whole-arrival of the review of slice 4's part B1, which
//     the owner will confirm). The reopen's repair reads both segments
//     again, keeps the 3 merged tags and the six tags of the segment it
//     merges last, by object id, and counts the six others. A reopen under a budget of 5 then saves seen/tags
//     within it, as for a seen/tags that an earlier build saved past the
//     budget: the 3 merged tags and the last 2 of those six, counting 4.
//
// Each save of seen/tags holds at most the budget, and the owner's budget of
// 2^16 tags (the plan's question Q27, decided on 2026-12-13;
// TestSeenTagsDefaultBudget) is below state's cap, so no save of seen/tags
// fails with state.ErrOverCap.
//
// Rules: F-108.
// Break it by: rank a tag that seen lists only name with the tags of merged
// segments, by when it was last named.
func TestSeenTagsWithinBudget(t *testing.T) {
	if defaultSeenTagsBudget >= state.MaxSeenTags {
		t.Fatalf("the budget of seen/tags is %d tags, at or past state's cap of %d", defaultSeenTagsBudget, state.MaxSeenTags)
	}
	const budget = 9
	lv := newListingVault(t, "seen tags budget")
	tv, k1 := lv.tv, lv.k1
	tag := func(b ...byte) (t [16]byte) {
		copy(t[:], b)
		return t
	}
	// names returns the six fresh tags EE n j, for j from 0 to 5, each named
	// at sequence number 3, in the order of their bytes (F-108).
	names := func(n byte) []format.SeenEntry {
		var out []format.SeenEntry
		for j := range 6 {
			out = append(out, format.SeenEntry{Tag: tag(0xEE, n, byte(j)), Seq: 3})
		}
		return out
	}
	// named returns the tags of es with the sequence numbers they name.
	named := func(es []format.SeenEntry) map[[16]byte]uint64 {
		m := map[[16]byte]uint64{}
		for _, e := range es {
			m[e.Tag] = e.Seq
		}
		return m
	}
	tags := func(devs ...byte) [][16]byte {
		var out [][16]byte
		for _, d := range devs {
			out = append(out, tag(d))
		}
		return out
	}
	// seg returns a segment under K1 of the device tag dev, at sequence
	// number 1, whose seen list is seen and which puts the folder dev-1.
	seg := func(dev byte, seen []format.SeenEntry) []byte {
		return segmentSeen(tv, k1, dev, 1, [32]byte{}, seen, folderPut(dev, 1, 1))
	}
	n0, n1 := names(0), names(1)
	s01, s40, s41 := seg(1, nil), seg(0x40, n0), seg(0x41, n1)

	// want fails t unless seen/tags, as saved under root, holds at most the
	// budget, and exactly the tags of merged, each with a merged sequence
	// number, and those of only, which no merged segment carries, each at
	// the sequence number only gives.
	want := func(t *testing.T, when, root string, merged [][16]byte, only map[[16]byte]uint64) {
		t.Helper()
		got := readState(t, root, tv.ID).tags
		if len(got) > budget {
			t.Errorf("%s: seen/tags holds %d tags, past the budget of %d", when, len(got), budget)
		}
		have := map[[16]byte]state.SeenTag{}
		for _, st := range got {
			have[st.Tag] = st
		}
		for _, m := range merged {
			switch st, ok := have[m]; {
			case !ok:
				t.Errorf("%s: seen/tags lacks the merged tag %x", when, m[:1])
			case st.HighestSeq == 0:
				t.Errorf("%s: seen/tags holds the tag %x as only named, not merged", when, m[:1])
			}
		}
		for n, seq := range only {
			switch st, ok := have[n]; {
			case !ok:
				t.Errorf("%s: seen/tags lacks the named tag %x", when, n[:3])
			case st.HighestSeq != 0 || st.HighestNamed != seq:
				t.Errorf("%s: seen/tags holds the named tag %x merged at %d and named at %d; want only named, at %d", when, n[:3], st.HighestSeq, st.HighestNamed, seq)
			}
		}
		if len(have) != len(merged)+len(only) {
			var all [][]byte
			for _, st := range got {
				all = append(all, st.Tag[:3])
			}
			t.Errorf("%s: seen/tags holds the %d tags %x; want the %d merged and the %d only named", when, len(got), all, len(merged), len(only))
		}
	}
	overflow := func(t *testing.T, when string, v *Vault, n int) {
		t.Helper()
		if got := v.Status().Overflow.SeenTags; got != n {
			t.Errorf("%s: Status.Overflow counts %d tags dropped from seen/tags, want %d", when, got, n)
		}
	}
	savedTags := func(d *faultDir) bool { return slices.Contains(d.Calls(), "SaveSeenTags") }

	o, clock := testOptions(t, "seen tags budget")
	o.tagBudget = budget
	o, dir := withFaultDir(o)
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	plantFile(t, root, "log/"+segName(s01), s01)
	refresh := func(v *Vault, segs ...[]byte) {
		t.Helper()
		for _, s := range segs {
			plantFile(t, root, "log/"+segName(s), s)
		}
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
	}

	v := mustOpen(t, f, lv.u, o)
	refresh(v, s40)
	want(t, "after the segment of the tag 40", o.StateRoot, tags(1, 0x40), named(n0))
	overflow(t, "after the segment of the tag 40", v, 0)
	refresh(v, s41)
	want(t, "after the segment of the tag 41", o.StateRoot, tags(1, 0x40, 0x41), named(n1))
	overflow(t, "after the segment of the tag 41", v, 6)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	v = mustOpen(t, f, lv.u, o)
	if savedTags(dir()) {
		t.Error("the reopen saved seen/tags, which no row of the seen set is above")
	}
	overflow(t, "after the reopen", v, 0)
	for _, d := range []byte{1, 0x40, 0x41} {
		if _, ok := v.Snapshot().Node(format.NodeID{d, 1}); !ok {
			t.Errorf("after the reopen, the view lacks the folder %x-1", d)
		}
	}
	again := []format.SeenEntry{{Tag: n1[0].Tag, Seq: 4}}
	refresh(v, seg(0x42, again))
	left := named(n1)
	left[n1[0].Tag] = 4
	delete(left, n1[1].Tag)
	want(t, "after the segment of the tag 42", o.StateRoot, tags(1, 0x40, 0x41, 0x42), left)
	overflow(t, "after the segment of the tag 42", v, 1)
	var flood [][]byte
	for d := byte(0x43); d <= 0x48; d++ {
		flood = append(flood, seg(d, nil))
	}
	refresh(v, flood...)
	kept := tags(0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48)
	want(t, "after the segments of the tags 43 to 48", o.StateRoot, kept, nil)
	overflow(t, "after the segments of the tags 43 to 48", v, 7)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	v = mustOpen(t, f, lv.u, o)
	if savedTags(dir()) {
		t.Error("the second reopen saved seen/tags: it added back a tag that the budget dropped")
	}
	overflow(t, "after the second reopen", v, 0)
	want(t, "after the second reopen", o.StateRoot, kept, nil)
	if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
		t.Error("after the second reopen, the view lacks the folder of the segment of the tag 01, whose tag seen/tags dropped")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	// The crash between the seen/xx files and seen/tags, in a vault folder
	// and a state of its own.
	oc, clockc := testOptions(t, "seen tags budget crash")
	oc.tagBudget = budget
	oc, dirc := withFaultDir(oc)
	fc := newVaultFolder(t)
	putKeyFile(t, fc, 0, lv.kf0)
	plantFile(t, fc.Root(), "log/"+segName(s01), s01)
	v = mustOpen(t, newRecordingStore(fc), lv.u, oc)
	for _, s := range [][]byte{s40, s41} {
		plantFile(t, fc.Root(), "log/"+segName(s), s)
	}
	clockc.Advance(oc.Limits.FullListing)
	dirc().failCalls(func(call string) error {
		if call == "SaveSeenTags" {
			return errInjected
		}
		return nil
	})
	if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
		t.Fatalf("the refresh whose save of seen/tags fails gives %v, want the injected failure", err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v = mustOpen(t, fc, lv.u, oc)
	last := n0
	if id40, id41 := wire.ObjectIDOf(s40), wire.ObjectIDOf(s41); bytes.Compare(id41[:], id40[:]) > 0 {
		last = n1
	}
	want(t, "after the reopen's repair", oc.StateRoot, tags(1, 0x40, 0x41), named(last))
	overflow(t, "after the reopen's repair", v, 6)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	// seen/tags as a larger budget saved it, opened under a budget of 5.
	oc.tagBudget = 5
	v = mustOpen(t, fc, lv.u, oc)
	want(t, "after a reopen under a budget of 5", oc.StateRoot, tags(1, 0x40, 0x41), named(last[4:]))
	overflow(t, "after a reopen under a budget of 5", v, 4)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestSeenTagsForkTie checks which SHA-256 seen/tags keeps for a tag of
// which two merged segments carry the highest sequence number, as a fork
// makes (design 6.2, seen/tags; tagTouch): that of the segment of the
// smaller object id, whatever batches of a listing admit the two in, as
// when one batch admits both, and as the repair at Open keeps it, which
// folds the rows it reads again in ascending order of object id
// (repairSeenTags). seen/tags keeps a segment's SHA-256, whose first 16
// bytes are the segment's object id (F-012), so a later batch compares
// those with the object id of the segment its fold holds (tagFold.apply).
// A holder of the current key K1 plants two segments of the tag 09 at
// sequence number 1, each putting a folder of its own, in a vault folder of
// its own for each case:
//   - the segment of the larger object id at its correct name, and that of
//     the smaller, misnamed, in the folder "zz other", which sorts after
//     every shard name, so the refresh admits them in two batches, the
//     smaller's last (lister.saveBatch, counted through
//     Options.countBatch);
//   - the same with the two swapped, the smaller's admitted first;
//   - both at their correct names, through a store that lists every shard
//     at once, so one batch admits both;
//   - the same, with the refresh's save of seen/tags failing after the
//     seen/xx files were saved, as a crash between the two leaves state,
//     and then a reopen, whose repair folds both rows;
//   - as in the first case, two batches, the smaller's last, with the save
//     of seen/tags of the second batch failing after its seen/xx file was
//     saved, as a crash between the two leaves state: seen/tags then holds
//     the larger object id's SHA-256 at the tag's highest sequence number,
//     and the reopen's repair reads again the row of the smaller, at that
//     number, since its object id is smaller than the first 16 bytes of
//     that SHA-256 (repairSeenTags).
//
// In each, seen/tags keeps for the tag 09 the sequence number 1 and the
// SHA-256 of the segment of the smaller object id. Finding
// fork-tie-across-batches (fitness, NOTE) of the second fix round of the
// review of slice 4's part B1: a later batch let the SHA-256 that seen/tags
// held win the tie, so the first case kept the larger object id's. Its
// residual, the second fix round's open item on a crash between batches,
// with the main Claude session's decision on it, which the owner will
// confirm: the repair read again only the rows above a tag's highest
// sequence number, so the last case kept the larger object id's.
//
// Rules: F-012.
// Break it by: in tagFold.apply, let the SHA-256 that seen/tags holds win a
// tie at one sequence number; or let the fold's win it; or, in
// repairSeenTags, read again only the rows above their tag's highest
// sequence number (the case of a crash between batches fails).
func TestSeenTagsForkTie(t *testing.T) {
	lv := newListingVault(t, "seen tags fork tie")
	tv, k1 := lv.tv, lv.k1
	a := tv.segmentOf(k1, 9, 1, [32]byte{}, folderPut(9, 1, 1))
	b := tv.segmentOf(k1, 9, 1, [32]byte{}, folderPut(9, 2, 1))
	small, large := a, b
	if ia, ib := wire.ObjectIDOf(a), wire.ObjectIDOf(b); bytes.Compare(ia[:], ib[:]) > 0 {
		small, large = b, a
	}
	// kept fails t unless seen/tags, as saved under root, holds for the tag
	// 09 the sequence number 1 and the SHA-256 of small.
	kept := func(t *testing.T, when, root string) {
		t.Helper()
		want, other := sha256.Sum256(small), sha256.Sum256(large)
		for _, st := range readState(t, root, tv.ID).tags {
			if st.Tag != [16]byte{9} {
				continue
			}
			if st.HighestSeq != 1 || st.HighestHash != want {
				t.Errorf("%s: seen/tags keeps for the tag 09 the sequence number %d and the SHA-256 %x; want 1 and %x, the smaller object id's segment's (the larger's is %x)", when, st.HighestSeq, st.HighestHash[:4], want[:4], other[:4])
			}
			return
		}
		t.Errorf("%s: seen/tags lacks the tag 09", when)
	}
	// session opens a new vault folder holding K1's key file through the
	// store that wrap makes of it, with the options o, and returns the
	// session, the vault folder and the clock.
	session := func(t *testing.T, o Options, clock *fakeClock, wrap func(*store.Folder) store.Store) (*Vault, *store.Folder) {
		t.Helper()
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		v := mustOpen(t, wrap(f), lv.u, o)
		clock.Advance(o.Limits.FullListing)
		return v, f
	}
	folder := func(f *store.Folder) store.Store { return f }
	whole := func(f *store.Folder) store.Store { return newRecordingStore(f) }

	for _, c := range []struct {
		name          string
		first, second []byte
	}{
		{"smaller id in the second batch", large, small},
		{"smaller id in the first batch", small, large},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, clock := testOptions(t, "seen tags fork tie "+c.name)
			var bl batchLog
			o = bl.watch(o)
			v, f := session(t, o, clock, folder)
			defer v.Close()
			plantFile(t, f.Root(), "log/"+segName(c.first), c.first)
			plantFile(t, f.Root(), "log/zz other/"+wire.ObjectIDOf(c.second).String()+".ccj", c.second)
			bl.most()
			mustRefresh(t, v)
			if n, most, _ := bl.most(); n != 2 || most != 1 {
				t.Fatalf("the refresh saved %d batches of at most %d segments; want 2 of 1 each", n, most)
			}
			kept(t, "after the refresh", o.StateRoot)
		})
	}

	t.Run("one batch", func(t *testing.T) {
		o, clock := testOptions(t, "seen tags fork tie one batch")
		var bl batchLog
		o = bl.watch(o)
		v, f := session(t, o, clock, whole)
		defer v.Close()
		for _, s := range [][]byte{large, small} {
			plantFile(t, f.Root(), "log/"+segName(s), s)
		}
		bl.most()
		mustRefresh(t, v)
		if n, most, _ := bl.most(); n != 1 || most != 2 {
			t.Fatalf("the refresh saved %d batches of at most %d segments; want 1 of 2", n, most)
		}
		kept(t, "after the refresh", o.StateRoot)
	})

	t.Run("repair at Open", func(t *testing.T) {
		o, clock := testOptions(t, "seen tags fork tie repair")
		o, dir := withFaultDir(o)
		v, f := session(t, o, clock, whole)
		for _, s := range [][]byte{large, small} {
			plantFile(t, f.Root(), "log/"+segName(s), s)
		}
		dir().failCalls(func(call string) error {
			if call == "SaveSeenTags" {
				return errInjected
			}
			return nil
		})
		if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the refresh whose save of seen/tags fails gives %v, want the injected failure", err)
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		v = mustOpen(t, f, lv.u, o)
		defer v.Close()
		if !slices.Contains(dir().Calls(), "SaveSeenTags") {
			t.Fatal("the reopen did not repair seen/tags")
		}
		kept(t, "after the reopen's repair", o.StateRoot)
	})

	// The crash residual of finding fork-tie-across-batches (the main Claude
	// session's decision on it).
	t.Run("crash between batches", func(t *testing.T) {
		o, clock := testOptions(t, "seen tags fork tie crash between batches")
		o, dir := withFaultDir(o)
		var bl batchLog
		o = bl.watch(o)
		v, f := session(t, o, clock, folder)
		plantFile(t, f.Root(), "log/"+segName(large), large)
		plantFile(t, f.Root(), "log/zz other/"+wire.ObjectIDOf(small).String()+".ccj", small)
		tagSaves := 0
		dir().failCalls(func(call string) error {
			if call != "SaveSeenTags" {
				return nil
			}
			if tagSaves++; tagSaves == 2 {
				return errInjected
			}
			return nil
		})
		bl.most()
		if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the refresh whose second save of seen/tags fails gives %v, want the injected failure", err)
		}
		if n, most, _ := bl.most(); n != 2 || most != 1 {
			t.Fatalf("the refresh saved %d batches of at most %d segments; want 2 of 1 each", n, most)
		}
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		sv := readState(t, o.StateRoot, tv.ID)
		for _, b := range [][]byte{small, large} {
			sum := sha256.Sum256(b)
			if !slices.ContainsFunc(sv.seen, func(e state.SeenEntry) bool { return e.SHA256 == sum }) {
				t.Fatalf("after the crash, the seen set lacks the row of the segment of SHA-256 %x", sum[:4])
			}
		}
		for _, st := range sv.tags {
			if st.Tag == [16]byte{9} && st.HighestHash != sha256.Sum256(large) {
				t.Fatalf("after the crash, seen/tags holds for the tag 09 the SHA-256 %x; want the larger object id's, which the first batch saved", st.HighestHash[:4])
			}
		}
		v = mustOpen(t, f, lv.u, o)
		if !slices.Contains(dir().Calls(), "SaveSeenTags") {
			t.Error("the reopen did not repair seen/tags")
		}
		kept(t, "after the reopen's repair", o.StateRoot)
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		v = mustOpen(t, f, lv.u, o)
		defer v.Close()
		if slices.Contains(dir().Calls(), "SaveSeenTags") {
			t.Error("a second reopen saved seen/tags again: the repair read the row of the smaller object id once more")
		}
		kept(t, "after a second reopen", o.StateRoot)
	})
}

// TestSeenTagsDefaultBudget checks the budget of seen/tags that the owner
// chose on the slice 4 plan's question Q27 on 2026-12-13, "cutting it to
// 4 MB", its option (a): 2^16 tags, so that a session, which holds seen/tags
// whole, holds at most 4 MiB of its tags, below state's cap
// (state.MaxSeenTags), where the 2^18 tags of the plan's 5.7 held 16 MiB,
// more than the margin that decision Q3's limit leaves (the note of
// 2026-12-12 beside the plan's 5.7). A session given no budget of its own
// keeps the owner's. F-108, which lets each seen list name up to 1,024
// tags, is why seen/tags needs a budget; no rule of the specification gives
// the number, so the test cites F-108, as TestSeenTagsWithinBudget does.
//
// Rules: F-108.
// Break it by: set defaultSeenTagsBudget back to 1 << 18.
func TestSeenTagsDefaultBudget(t *testing.T) {
	if defaultSeenTagsBudget != 1<<16 {
		t.Errorf("the default budget of seen/tags is %d tags, want the owner's %d (question Q27)", defaultSeenTagsBudget, 1<<16)
	}
	if held := defaultSeenTagsBudget * int(unsafe.Sizeof(state.SeenTag{})); held > 4<<20 {
		t.Errorf("seen/tags at its default budget holds %d bytes of tags, want at most 4 MiB", held)
	}
	if defaultSeenTagsBudget >= state.MaxSeenTags {
		t.Errorf("the default budget of seen/tags is %d tags, at or past state's cap of %d", defaultSeenTagsBudget, state.MaxSeenTags)
	}
	var o Options
	if got := o.seenTagsBudget(); got != defaultSeenTagsBudget {
		t.Errorf("a session given no budget of seen/tags keeps %d tags, want the default %d", got, defaultSeenTagsBudget)
	}
}
