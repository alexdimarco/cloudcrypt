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
	"slices"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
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
// segments, in ascending order of object id, up to 16 records, and always at
// least one whole segment, so every view the session publishes holds each
// segment's records all or none (F-116), and a segment of more records than
// a step, as an import, is a step of its own (LR-2's residual). An arrival
// of ten segments of 5 records and one of 20, each record a put of a folder
// of its own, so a version of its node (F-199), is merged by one refresh in
// more than one published view; in every view the session publishes, which
// the test sees through the seam Options.published, each segment's folders
// show all or none; and the last view shows them all. A cut at 16 records
// whatever the boundaries falls inside a segment, whatever order the
// segments take: inside the import, or inside the fourth segment of 5.
//
// Rules: F-116, F-199.
// Break it by: cut published steps at 16 records whatever the segment
// boundaries.
func TestMergeStepsEndAtSegmentBoundaries(t *testing.T) {
	lv := newListingVault(t, "merge steps")
	o, _ := testOptions(t, "merge steps")
	var vs views
	o = vs.watch(o)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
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
	s1 := lv.tv.held(lv.k1, plain)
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
