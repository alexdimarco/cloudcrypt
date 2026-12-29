// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of classifying, merging and publishing (the slice 4 plan's 6.5,
// sub-step 7): segments a refresh classes as of another build or held for a
// newer format, and the steps in which it publishes what it merges.

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// views records every view a session publishes, through the seam
// Options.published.
type views struct {
	mu   sync.Mutex
	list []*Snapshot
}

// watch returns o with each view its sessions publish recorded in vs.
func (vs *views) watch(o Options) Options {
	o.published = func(s *Snapshot) {
		vs.mu.Lock()
		defer vs.mu.Unlock()
		vs.list = append(vs.list, s)
	}
	return o
}

// take returns the views recorded since the last take.
func (vs *views) take() []*Snapshot {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	out := vs.list
	vs.list = nil
	return out
}

// TestMergeStepsEndAtSegmentBoundaries checks that a refresh merges a large
// arrival in published steps that each end at a segment boundary (layout
// L-12 and condition LR-2; the slice 4 plan's 3.3): a step holds the next
// segments of the listing's batch, in ascending order of object id, up to
// 16 records, and always at least one whole segment, so every view the
// session publishes holds each segment's records all or none (F-116), and a
// segment of more records than a step, as an import, is a step of its own
// (LR-2's residual). An arrival of ten segments of 5 records and one of 20,
// each record a put of a folder of its own, so a version of its node
// (F-199), is merged by one refresh in more than one published view; in
// every view the session publishes, which the test sees through the seam
// Options.published, each segment's folders show all or none; and the last
// view shows them all.
//
// Since the main Claude session's decision on finding
// pending-holds-whole-arrival of the review of slice 4's part B1, which the
// owner will confirm, a listing saves and merges what it admits in batches,
// one or more for each shard folder, so the arrival is merged twice: from a
// store that lists shard folder by shard folder, as the vault folder's own
// does, where each batch holds the segments of one shard folder; and from a
// store without store.ShardTimer, which lists every shard at once, so that
// one batch, far below its bound, holds the whole arrival, and its steps
// cut across several segments, as the first version of this test had them.
// A cut at 16 records whatever the boundaries falls inside a segment
// either way: inside the import, and, in the one batch, inside the fourth
// segment of 5 too, whatever order the segments take.
//
// Rules: F-116, F-199.
// Break it by: cut published steps at 16 records whatever the segment
// boundaries.
func TestMergeStepsEndAtSegmentBoundaries(t *testing.T) {
	lv := newListingVault(t, "merge steps")
	for _, c := range []struct {
		name string
		wrap func(*store.Folder) store.Store
	}{
		{"shard folder by shard folder", func(f *store.Folder) store.Store { return f }},
		{"in one batch", func(f *store.Folder) store.Store { return newRecordingStore(f) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := testOptions(t, "merge steps "+c.name)
			var vs views
			o = vs.watch(o)
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, lv.kf0)
			v := mustOpen(t, c.wrap(f), lv.u, o)
			defer v.Close()
			if n := len(vs.take()); n != 1 {
				t.Fatalf("Open published %d views, want 1", n)
			}

			// arrival holds, for each segment, its records' nodes.
			type arrival struct {
				id    wire.ObjectID
				nodes []format.NodeID
			}
			var segs []arrival
			for i, n := range []int{5, 5, 5, 5, 20, 5, 5, 5, 5, 5, 5} {
				tag := byte(10 + i)
				var recs []format.Record
				var nodes []format.NodeID
				for j := range n {
					recs = append(recs, folderPut(tag, byte(j+1), 1))
					nodes = append(nodes, format.NodeID{tag, byte(j + 1)})
				}
				b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
				plantFile(t, f.Root(), "log/"+segName(b), b)
				segs = append(segs, arrival{id: wire.ObjectIDOf(b), nodes: nodes})
			}

			mustRefresh(t, v)
			published := vs.take()
			if len(published) < 2 {
				t.Fatalf("the refresh published %d views; want the arrival of 70 records in steps", len(published))
			}
			for i, s := range published {
				for _, a := range segs {
					shown := 0
					for _, n := range a.nodes {
						if _, ok := s.Node(n); ok {
							shown++
						}
					}
					if shown != 0 && shown != len(a.nodes) {
						t.Errorf("view %d of %d shows %d of the %d folders of segment %v; want all or none", i+1, len(published), shown, len(a.nodes), a.id)
					}
				}
			}
			last := published[len(published)-1]
			if last != v.Snapshot() {
				t.Error("the last view the refresh published is not the session's view")
			}
			for _, a := range segs {
				for _, n := range a.nodes {
					if _, ok := last.Node(n); !ok {
						t.Fatalf("the last view does not show folder %x of segment %v", n, a.id)
					}
				}
			}
		})
	}
}

// TestNewerFormatSegmentHeld checks how a refresh classes segments this
// build cannot merge for their format (design 5.5 step 1 and 5.5.1; M2-D51):
//   - a segment of another format minor (F-028), and one whose minReader is
//     above this build's level (F-030), are refused per file: Status counts
//     both in NewerFiles, a warn-only line, and lists no stop, and the view
//     is not report-only;
//   - a segment under the current key that holds a put of a folder and then
//     an intent record, a kind format 0 reserves, with the must-understand
//     bit set (F-123), is held whole (F-036, F-116): none of its records is
//     merged, so its folder is unknown, and Status counts it in
//     NeedsNewer.NewerFormat with the stop StopNewerFormat, while the files
//     of another build still stop nothing;
//   - a later segment of the same device tag, whose put of that folder names
//     the held version as its base, is merged: its version is the folder's
//     winner, and the held version is not present, so the later version has
//     no counted base (F-200): it sees the held version missing, as F-036's
//     bracket says (F-023).
//
// The plan's 6.5 gives this test the line "merge the records of a segment
// OpenSegmentChain holds", but format.OpenSegmentChain gives a held segment
// no records, so the line here admits the held segment, which merges the
// records it gives, none: its version stays missing, and the stop goes.
//
// Rules: F-036, F-116, F-028, F-030.
// Break it by: treat a segment that format.OpenSegmentChain holds as
// admitted, merging what it gives.
func TestNewerFormatSegmentHeld(t *testing.T) {
	lv := newListingVault(t, "newer format")
	o, _ := testOptions(t, "newer format")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	root := f.Root()
	plant := func(b []byte) { plantFile(t, root, "log/"+segName(b), b) }

	// The header's format minor is at offset 6 and minReader at 8
	// (section 6's layout, F-087's common bytes): minor 2 with minReader 1
	// is of another build (F-028); minReader 2 is for a newer reader
	// (F-030), checked first.
	otherMinor := patchU16(lv.tv.segment(lv.k1, 3), 6, 2)
	newerReader := patchU16(patchU16(lv.tv.segment(lv.k1, 4), 6, 2), 8, 2)
	plant(otherMinor)
	plant(newerReader)
	mustRefresh(t, v)
	st := v.Status()
	if st.NewerFiles != 2 || len(st.Stops) != 0 || st.NeedsNewer != (NeedsNewerFact{}) {
		t.Fatalf("with a segment of another minor and one for a newer reader, Status counts %d newer files, stops %+v and needs newer %+v; want 2, no stop and nothing", st.NewerFiles, st.Stops, st.NeedsNewer)
	}
	if v.Snapshot().ReportOnly() {
		t.Error("the files of another build make the view report-only")
	}
	for _, tag := range []byte{3, 4} {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
			t.Errorf("the folder of a segment of another build, tag %d, is merged", tag)
		}
	}

	// S1, held: a put of folder N, then an intent record.
	put1 := folderPut(7, 1, 1)
	plain := lv.tv.segmentOf(lv.k1, 7, 1, [32]byte{}, put1)
	opened, err := format.OpenSegment(plain, &lv.k1.Key)
	if err != nil {
		t.Fatal(err)
	}
	var v1 format.VersionID
	for _, rec := range opened.Records() {
		v1 = rec.VersionID
	}
	// The fixture seals the held segment through format's test-only writer
	// (finding held-fixture-seals-segment-in-engine-tests of the review of
	// slice 4's part B1), with put1's bytes as plain holds them.
	s1 := lv.tv.held(lv.k1, 7, 1, [32]byte{}, put1)
	plant(s1)
	mustRefresh(t, v)
	st = v.Status()
	node := format.NodeID{7, 1}
	if st.NeedsNewer.NewerFormat != 1 || !hasStop(st, StopNewerFormat) || len(st.Stops) != 1 || st.NewerFiles != 2 {
		t.Fatalf("with a held segment, Status needs newer %+v, stops %+v and counts %d newer files; want NewerFormat 1, StopNewerFormat alone and 2", st.NeedsNewer, st.Stops, st.NewerFiles)
	}
	if _, ok := v.Snapshot().Node(node); ok {
		t.Error("a record of the held segment is merged")
	}
	if v.Snapshot().ReportOnly() {
		t.Error("the held segment makes the view report-only")
	}

	// S2: a later segment of the tag, whose put names the held version.
	put2 := folderPut(7, 1, 2)
	put2.Base = []format.VersionID{v1}
	s2 := lv.tv.segmentOf(lv.k1, 7, 2, sha256.Sum256(s1), put2)
	plant(s2)
	mustRefresh(t, v)
	snap := v.Snapshot()
	nv, ok := snap.Node(node)
	if !ok {
		t.Fatal("the later segment's folder is not merged")
	}
	present, err := snap.Present(node, v1)
	if err != nil {
		t.Fatal(err)
	}
	if present {
		t.Error("the held version is present")
	}
	v2 := nv.Winner.Representative
	ver, ok, err := snap.Version(node, v2)
	if err != nil || !ok {
		t.Fatalf("Version of the winner: %v, %v", ok, err)
	}
	if ver.Written != 2 || len(ver.Bases) != 0 {
		t.Errorf("the folder's winner is written at %d with counted bases %x; want the later version, written at 2, with none: the held version it names is missing", ver.Written, ver.Bases)
	}
	if st := v.Status(); st.NeedsNewer.NewerFormat != 1 || !slices.ContainsFunc(st.Stops, func(w WriteStop) bool { return w.Reason == StopNewerFormat }) {
		t.Errorf("after the later segment, Status needs newer %+v with stops %+v; want the held segment still counted and stopping writes", st.NeedsNewer, st.Stops)
	}
}

// batchLog records what each batch of a session's listings held, through the
// seam Options.countBatch.
type batchLog struct {
	mu      sync.Mutex
	batches []batchCounts
}

// watch returns o with each batch its sessions save recorded in bl.
func (bl *batchLog) watch(o Options) Options {
	o.countBatch = func(c batchCounts) {
		bl.mu.Lock()
		defer bl.mu.Unlock()
		bl.batches = append(bl.batches, c)
	}
	return o
}

// most returns how many batches were recorded since the last call, and the
// most segments and the most tags of seen lists that one of them held.
func (bl *batchLog) most() (batches, segments, tags int) {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	for _, c := range bl.batches {
		segments, tags = max(segments, c.segments), max(tags, c.tags)
	}
	batches = len(bl.batches)
	bl.batches = nil
	return batches, segments, tags
}

// TestAdmittedSegmentsHeldInBatches checks that what a refresh, or Open,
// holds of the segments it admits does not grow with their number (layout
// condition LR-18; the slice 4 plan's 3.2 step 2, each shard "processed and
// dropped before the next"), as the main Claude session decided on finding
// pending-holds-whole-arrival of the review of slice 4's part B1, which the
// owner will confirm: a listing saves and merges what it admits in batches
// as it goes, a batch ending at the end of its shard folder or once it holds
// its bound, here lowered through Options to 4 KiB, and folds each admitted
// segment's seen list (F-108) into the batch's tags for seen/tags, keeping
// no seen list. The stores here list every shard at once (no
// store.ShardTimer), so the bound alone ends the batches. Through the seam
// Options.countBatch, which each batch's save is given:
//   - a refresh admits 24 segments whose seen lists each name the same 1,024
//     tags, at sequence numbers 1 to 24, as the review's arrival of 1,000
//     did: no batch holds more segments than the bound allows at their
//     least cost (pendingCost), nor more tags than one seen list and the
//     batch's segments' own tags; the view shows every segment; and seen/tags
//     holds each of the 1,024 tags at the highest sequence number named, 24,
//     and each segment's tag as merged, as one fold of the whole arrival
//     would give them;
//   - a device that joins a vault folder of 40 segments: its Open holds no
//     batch of more segments than the bound allows either, and its view
//     shows every segment.
//
// Rules: F-108.
// Break it by: save and merge a batch only at the end of its shard folder,
// not once it holds its bound.
func TestAdmittedSegmentsHeldInBatches(t *testing.T) {
	const bound = 4 << 10
	// most is the most segments a batch can hold at their least cost, and
	// one more, which a batch may take past its bound.
	most := bound/pendingCost("") + 1
	lv := newListingVault(t, "batches")
	var bl batchLog
	// segment returns a segment under K1 of the device tag {0xFF, n}, at
	// sequence number 1, whose seen list is seen, putting the folder
	// {0xFF, n}.
	segment := func(n int, seen []format.SeenEntry) []byte {
		rec := format.Record{Kind: format.KindPut, NodeID: format.NodeID{0xFF, byte(n)}, Name: fmt.Sprintf("folder %d", n), NodeKind: format.NodeFolder, Modified: 1, Written: 1}
		b, err := format.EncodeSegment(lv.tv.src, &lv.k1.Key, lv.k1.ID, &format.Segment{DeviceTag: [16]byte{0xFF, byte(n)}, Seq: 1, Time: 1, Label: "engine test", Seen: seen}, []format.Record{rec})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// shows fails t unless v's view shows the folder of each of n segments.
	shows := func(t *testing.T, when string, v *Vault, n int) {
		t.Helper()
		for i := range n {
			if _, ok := v.Snapshot().Node(format.NodeID{0xFF, byte(i)}); !ok {
				t.Fatalf("%s, the view does not show the folder of segment %d", when, i)
			}
		}
	}

	t.Run("a refresh, seen lists of 1,024 tags", func(t *testing.T) {
		const n = 24
		o, clock := testOptions(t, "batches refresh")
		o.batchBytes = bound
		o = bl.watch(o)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		v := mustOpen(t, newBatchStore(f), lv.u, o)
		defer v.Close()
		bl.most()
		tag := func(j int) (t [16]byte) {
			t[0], t[1], t[2] = 0x10, byte(j>>8), byte(j)
			return t
		}
		for i := range n {
			seen := make([]format.SeenEntry, 1024)
			for j := range seen {
				seen[j] = format.SeenEntry{Tag: tag(j), Seq: uint64(i + 1)}
			}
			b := segment(i, seen)
			plantFile(t, f.Root(), "log/"+segName(b), b)
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		batches, segs, tags := bl.most()
		t.Logf("the refresh's %d batches held at most %d segments and %d tags of seen lists", batches, segs, tags)
		if segs > most || tags > 1024+segs || batches < 2 {
			t.Errorf("the refresh's %d batches held at most %d segments and %d tags of seen lists; want at most %d segments, and at most 1,024 tags and the segments' own", batches, segs, tags, most)
		}
		shows(t, "after the refresh", v, n)
		st := readState(t, o.StateRoot, lv.tv.ID).tags
		byTag := map[[16]byte]state.SeenTag{}
		for _, s := range st {
			byTag[s.Tag] = s
		}
		for j := range 1024 {
			if got := byTag[tag(j)].HighestNamed; got != n {
				t.Fatalf("seen/tags gives the tag named %d the highest named sequence number %d, want %d", j, got, n)
			}
		}
		for i := range n {
			if got := byTag[[16]byte{0xFF, byte(i)}].HighestSeq; got != 1 {
				t.Fatalf("seen/tags gives segment %d's tag the highest merged sequence number %d, want 1", i, got)
			}
		}
	})

	t.Run("a device joins", func(t *testing.T) {
		const n = 40
		o, _ := testOptions(t, "batches join")
		o.batchBytes = bound
		o = bl.watch(o)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		for i := range n {
			b := segment(i, nil)
			plantFile(t, f.Root(), "log/"+segName(b), b)
		}
		v := mustOpen(t, newBatchStore(f), lv.u, o)
		defer v.Close()
		batches, segs, _ := bl.most()
		t.Logf("the joining device's Open had %d batches of at most %d segments", batches, segs)
		if segs > most || batches < 2 {
			t.Errorf("the joining device's Open had %d batches of at most %d segments; want at most %d", batches, segs, most)
		}
		shows(t, "after the joining device's Open", v, n)
	})
}
