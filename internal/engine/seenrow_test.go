// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the seen set's rows and the files of their segments (the
// slice 4 plan's 3.2 to 3.4; design 5.4 and 5.6; layout condition LR-10),
// from the fix round of the review of slice 4's part B1: a merged segment
// whose file a sync client renames, a seen segment whose records the tree
// does not hold, and what the seen set's index costs; and from its second
// fix round: which files are a row's copies, what a listing holds of them,
// a row's correctly named file, and the check of a recorded name's bytes.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// conflictCopyName returns the name, relative to log/, that a sync
// client's conflict copy of the segment b takes in b's own shard folder:
// "<xx>/<hash32> (1).ccj", which does not fit F-014.
func conflictCopyName(b []byte) string { return strings.TrimSuffix(segName(b), ".ccj") + " (1).ccj" }

// renameFile renames the file or folder from to to, both relative to root
// with "/" separating their parts, as a sync client does.
func renameFile(tb testing.TB, root, from, to string) {
	tb.Helper()
	if err := os.Rename(filepath.Join(root, filepath.FromSlash(from)), filepath.Join(root, filepath.FromSlash(to))); err != nil {
		tb.Fatal(err)
	}
}

// recordedEntry returns the entry that the seen/xx files of this device's
// state of vault under root hold for the object id id, and whether they
// hold one.
func recordedEntry(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) (state.SeenEntry, bool) {
	tb.Helper()
	for _, e := range readState(tb, root, vault).seen {
		if wire.ObjectID(e.ObjectID()) == id {
			return e, true
		}
	}
	return state.SeenEntry{}, false
}

// modTimeOf returns the modification time of the file at rel under root,
// in nanoseconds since the Unix epoch, as a listing gives it.
func modTimeOf(tb testing.TB, root, rel string) int64 {
	tb.Helper()
	fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		tb.Fatal(err)
	}
	return fi.ModTime().UnixNano()
}

// TestRenamedSeenSegmentStaysMerged checks that a merged segment whose file
// a sync client renames stays in the view across restarts: the seen set is
// keyed by object id, not by name, so a merged segment renamed to a
// conflict-copy name is still present (design 5.6; M2-D17), and a misnamed
// file is used exactly as if it were correctly named (F-019), any copy of
// an object being that object (F-021). In each case, a segment merged at
// its correct name, then after the rename and two restarts, each Open's
// view, and the view after a full listing that follows it, shows the folder
// the segment puts, and each Open's tree listing is that of a fresh
// device's Open of the folder:
//   - the file renamed, during a session, to a conflict-copy name in its
//     shard folder;
//   - the same while the device is off;
//   - a conflict copy of the file arrives during a session, which its
//     listing identifies (timers.Misnamed), and the correctly named file
//     then leaves while the device is off, so the next Open's rebuild cannot
//     read the segment by the name its row records, and its listing, which
//     the copy's identification would otherwise spare, reads the copy and
//     merges it;
//   - each shard folder of log/ holding three segments renamed, during a
//     session, to "<xx> (1)", which F-017 still makes a shard folder, so
//     every file in it is misnamed (F-014's shard folder) and read by
//     content.
//
// Once a listing finds a delivered copy while no file is listed at the
// name a row records, the row records the copy's name, size and time, in
// its seen/xx file too, so the Opens after it rebuild the tree from the
// copy and never read the old name: in a session, the refresh that lists
// the rename records it, and after a rename while the device was off, the
// next Open does. And a merged segment's file read again under its own name
// at a new modification time, its bytes unchanged, gives its row that time
// in seen/xx too, so the next Open reads it once, to rebuild the tree, and
// its listing does not read it again (design 5.4's change signal).
//
// Findings renamed-seen-segment-dropped-after-restart (fitness) and
// renamed-merged-segment-never-merged-after-restart (adversarial) of the
// review of slice 4's part B1, with the open item of sub-step 7's first
// half on a seen row's new size or time.
//
// A further case, from finding renamed-rows-past-budget-reread-and-overflow
// (fitness, MAJOR) of the second fix round of that review: eight merged
// segments, each in a shard folder of its own, whose folders are renamed
// during a session, with the budget of S4-11 lowered to room for two rows
// by name, fewer than the rows that take the renamed files' names. A file
// at the name a merged row records, at the size and time it records, is the
// row's file whatever room that budget has (the seen set's index of names,
// seenSet.byName; the main Claude session's decision, which the owner will
// confirm): after the refresh that lists the rename, and at each of two
// restarts and the two full listings after each, Status.Overflow.Segments
// is 0, each Open reads each renamed file once, to rebuild the tree, and
// each full listing reads none. So for a device that then joins the folder
// as renamed with the same budget, whose rows are first read under those
// names: its Open reads each file once and counts none past the budget, and
// its full listing reads none.
//
// Rules: F-019, F-021, F-017.
// Break it by: count a file whose object id is a row of the seen set as
// settled whether or not the row's records are in the tree; or, for the
// case past the budget of S4-11, look a misnamed file up only in that
// budget, not among the names the seen set's rows record (lister.rowFile).
func TestRenamedSeenSegmentStaysMerged(t *testing.T) {
	lv := newListingVault(t, "renamed seen")

	// restarts opens the folder of s twice with o, as this device after two
	// restarts. Each Open shows the folders of nodes, and its tree listing
	// is a fresh device's; from the restart numbered from on, no Open reads
	// a name of gone, which no row records any more; then a full listing
	// still shows them.
	restarts := func(t *testing.T, s *recordingFolder, o Options, clock *fakeClock, nodes []format.NodeID, gone []string, from int) {
		t.Helper()
		for i := 1; i <= 2; i++ {
			when := fmt.Sprintf("restart %d", i)
			before := readsOf(s.Calls(), store.KindSegment, gone)
			v := mustOpen(t, s, lv.u, o)
			for _, n := range nodes {
				if _, ok := v.Snapshot().Node(n); !ok {
					t.Errorf("%s: the view does not show the folder %x of a merged segment still in the folder under another name", when, n)
				}
			}
			fo, _ := testOptions(t, "renamed seen fresh")
			fresh := mustOpen(t, s.folder, lv.u, fo)
			if got, want := listing(t, v), listing(t, fresh); got != want {
				t.Errorf("%s: the view's tree listing is\n%s\nwant a fresh device's\n%s", when, got, want)
			}
			fresh.Close()
			if i >= from {
				for j, n := range readsOf(s.Calls(), store.KindSegment, gone) {
					if n != before[j] {
						t.Errorf("%s: Open read log/%s %d times, a name gone that the row should no longer record", when, gone[j], n-before[j])
					}
				}
			}
			clock.Advance(o.Limits.FullListing + time.Minute)
			mustRefresh(t, v)
			for _, n := range nodes {
				if _, ok := v.Snapshot().Node(n); !ok {
					t.Errorf("%s, after a full listing: the view does not show the folder %x", when, n)
				}
			}
			v.Close()
		}
	}
	// wantRecorded fails t unless the seen/xx entry of b records the name
	// rel, relative to the vault folder, with b's size and rel's time.
	wantRecorded := func(t *testing.T, when string, o Options, root string, b []byte, rel string) {
		t.Helper()
		e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b))
		if mt := modTimeOf(t, root, rel); !ok || e.Name != rel || e.Size != uint64(len(b)) || e.ModTime != mt {
			t.Errorf("%s: seen/xx records the segment under %q, %d bytes, time %d (%v); want %q, %d bytes, time %d", when, e.Name, e.Size, e.ModTime, ok, rel, len(b), mt)
		}
	}
	// session returns a session of a new vault folder holding K1's key file
	// and, at its correct name, the segment of the device tag {tag} that
	// puts the folder {tag, 1}, which its Open merges.
	session := func(t *testing.T, name string, tag byte) ([]byte, *Vault, *recordingFolder, Options, *fakeClock) {
		t.Helper()
		o, clock := testOptions(t, name)
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(b), b)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Fatal("the first Open did not merge the segment")
		}
		return b, v, s, o, clock
	}

	t.Run("renamed during a session", func(t *testing.T) {
		b, v, s, o, clock := session(t, "renamed in a session", 7)
		root := s.folder.Root()
		renameFile(t, root, "log/"+segName(b), "log/"+conflictCopyName(b))
		setModTime(t, root, "log/"+wire.ObjectIDOf(b).Shard(), fakeEpoch.Add(2*time.Second))
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Error("after the rename, the session's view does not show the segment's folder")
		}
		wantRecorded(t, "after the refresh that lists the rename", o, root, b, "log/"+conflictCopyName(b))
		v.Close()
		restarts(t, s, o, clock, []format.NodeID{{7, 1}}, []string{segName(b)}, 1)
	})

	t.Run("renamed while the device is off", func(t *testing.T) {
		b, v, s, o, clock := session(t, "renamed while off", 8)
		v.Close()
		root := s.folder.Root()
		renameFile(t, root, "log/"+segName(b), "log/"+conflictCopyName(b))
		restarts(t, s, o, clock, []format.NodeID{{8, 1}}, []string{segName(b)}, 2)
		wantRecorded(t, "after the restarts", o, root, b, "log/"+conflictCopyName(b))
	})

	t.Run("a copy stays when the file leaves", func(t *testing.T) {
		b, v, s, o, clock := session(t, "a copy stays", 9)
		root := s.folder.Root()
		plantFile(t, root, "log/"+conflictCopyName(b), b)
		setModTime(t, root, "log/"+wire.ObjectIDOf(b).Shard(), fakeEpoch.Add(2*time.Second))
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if _, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+conflictCopyName(b)); !ok {
			t.Fatal("the session's listing did not identify the conflict copy (timers.Misnamed)")
		}
		wantRecorded(t, "while both files are there", o, root, b, "log/"+segName(b))
		v.Close()
		if err := os.Remove(filepath.Join(root, "log", filepath.FromSlash(segName(b)))); err != nil {
			t.Fatal(err)
		}
		restarts(t, s, o, clock, []format.NodeID{{9, 1}}, []string{segName(b)}, 2)
		wantRecorded(t, "after the restarts", o, root, b, "log/"+conflictCopyName(b))
	})

	t.Run("shard folders renamed", func(t *testing.T) {
		o, clock := testOptions(t, "shard folders renamed")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var nodes []format.NodeID
		var names []string
		shards := map[string]bool{}
		for i := range 3 {
			tag := byte(30 + i)
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			plantFile(t, root, "log/"+segName(b), b)
			segs = append(segs, b)
			nodes = append(nodes, format.NodeID{tag, 1})
			names = append(names, segName(b))
			shards[wire.ObjectIDOf(b).Shard()] = true
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		for sh := range shards {
			renameFile(t, root, "log/"+sh, "log/"+sh+" (1)")
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		for i, b := range segs {
			if _, ok := v.Snapshot().Node(nodes[i]); !ok {
				t.Errorf("after the shard folders were renamed, the session's view does not show the folder %x", nodes[i])
			}
			sh := wire.ObjectIDOf(b).Shard()
			wantRecorded(t, "after the refresh that lists the renamed shard folders", o, root, b, "log/"+sh+" (1)/"+strings.TrimPrefix(segName(b), sh+"/"))
		}
		v.Close()
		restarts(t, s, o, clock, nodes, names, 1)
	})

	// renamed-rows-past-budget-reread-and-overflow: renamed rows past the
	// budget of S4-11 are neither read again nor counted past it.
	t.Run("shard folders renamed, past the budget of S4-11", func(t *testing.T) {
		const n = 8
		o, clock := testOptions(t, "renamed past budget")
		o.caps = &tableCaps{keyRows: 4096, segBytes: 2 * nameRowCost("log/ab (1)/"+strings.Repeat("0", 32)+".ccj"), folderBytes: 128 << 10}
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var nodes []format.NodeID
		var renamed []string
		shards := map[string]bool{}
		for len(segs) < n {
			tag := byte(40 + len(segs))
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			sh := wire.ObjectIDOf(b).Shard()
			if shards[sh] {
				continue
			}
			shards[sh] = true
			plantFile(t, root, "log/"+segName(b), b)
			segs = append(segs, b)
			nodes = append(nodes, format.NodeID{tag, 1})
			renamed = append(renamed, sh+" (1)/"+strings.TrimPrefix(segName(b), sh+"/"))
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		for sh := range shards {
			renameFile(t, root, "log/"+sh, "log/"+sh+" (1)")
		}
		// check fails t unless the view of w shows every segment's folder
		// and Status counts no segment past the budget of S4-11.
		check := func(when string, w *Vault) {
			t.Helper()
			for _, node := range nodes {
				if _, ok := w.Snapshot().Node(node); !ok {
					t.Errorf("%s, the view does not show the folder %x", when, node)
				}
			}
			if got := w.Status().Overflow.Segments; got != 0 {
				t.Errorf("%s, Status.Overflow counts %d segments, want 0: the renamed files are the rows' own", when, got)
			}
		}
		reads := func() int {
			sum := 0
			for _, r := range readsOf(s.Calls(), store.KindSegment, renamed) {
				sum += r
			}
			return sum
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		check("after the refresh that lists the renamed shard folders", v)
		for i, b := range segs {
			wantRecorded(t, "after the refresh that lists the renamed shard folders", o, root, b, "log/"+renamed[i])
		}
		v.Close()
		for i := 1; i <= 2; i++ {
			before := reads()
			v = mustOpen(t, s, lv.u, o)
			if got := reads() - before; got != n {
				t.Errorf("restart %d: Open read the %d renamed files %d times, want %d: once each, to rebuild the tree", i, n, got, n)
			}
			check(fmt.Sprintf("restart %d", i), v)
			for k := 1; k <= 2; k++ {
				before = reads()
				clock.Advance(o.Limits.FullListing + time.Minute)
				mustRefresh(t, v)
				if got := reads() - before; got != 0 {
					t.Errorf("restart %d, full listing %d: the renamed files were read %d times, want 0", i, k, got)
				}
				check(fmt.Sprintf("restart %d, full listing %d", i, k), v)
			}
			v.Close()
		}

		// A device that joins the folder as renamed, with the same budget.
		jo, jclock := testOptions(t, "renamed past budget joining")
		jo.caps = o.caps
		before := reads()
		j := mustOpen(t, s, lv.u, jo)
		defer j.Close()
		if got := reads() - before; got != n {
			t.Errorf("a joining device's Open read the %d renamed files %d times, want %d: once each", n, got, n)
		}
		check("a joining device's Open", j)
		before = reads()
		jclock.Advance(jo.Limits.FullListing + time.Minute)
		mustRefresh(t, j)
		if got := reads() - before; got != 0 {
			t.Errorf("a joining device's full listing read the renamed files %d times, want 0", got)
		}
		check("a joining device's full listing", j)
	})

	t.Run("read again at a new time", func(t *testing.T) {
		b, v, s, o, clock := session(t, "new time", 10)
		root := s.folder.Root()
		rel := "log/" + segName(b)
		setModTime(t, root, rel, fakeEpoch.Add(time.Hour))
		setModTime(t, root, "log/"+wire.ObjectIDOf(b).Shard(), fakeEpoch.Add(2*time.Second))
		clock.Advance(time.Minute)
		before := gets(s.Calls(), store.KindSegment, segName(b))
		mustRefresh(t, v)
		if n := gets(s.Calls(), store.KindSegment, segName(b)) - before; n != 1 {
			t.Errorf("the refresh after the file's time changed read it %d times, want 1", n)
		}
		wantRecorded(t, "after the refresh that read it again", o, root, b, rel)
		v.Close()
		before = gets(s.Calls(), store.KindSegment, segName(b))
		v = mustOpen(t, s, lv.u, o)
		defer v.Close()
		if n := gets(s.Calls(), store.KindSegment, segName(b)) - before; n != 1 {
			t.Errorf("the next Open read the segment %d times, want 1: to rebuild the tree, its listing finding it at the time its row records", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{10, 1}); !ok {
			t.Error("the next Open's view does not show the segment's folder")
		}
	})
}

// TestUnmergedSeenRowWaitsForItsFile checks when a session reads again a
// segment of the seen set whose records the tree does not hold (layout
// condition LR-10: merged when it is delivered again; design 5.4's
// back-off, after 1, 2, 4 and so on minutes; the slice 4 plan's 3.2 step 3,
// 3.3 and 3.4):
//   - a merged segment cut short at its own name while the device is off,
//     so present but not delivered (F-018): the next Open reads it twice,
//     once to rebuild the tree, which cannot, and once in its listing,
//     which gives it its first-seen time; five refreshes within its first
//     minute read it none of those times, the refresh at its first minute
//     reads it once, the one a minute later not, and the one at its third
//     minute once more (F-188); once it is whole again, the refresh that
//     lists its shard folder reads it once and merges it, and the refreshes
//     after it, a full listing among them, do not read it;
//   - a refresh whose context ends at its first published step, while it
//     merges an arrival of three segments of ten records, so of three
//     steps, merges one; the next refresh, with nothing changed in the
//     folder, merges the other two, reading each once (the plan's 3.3), and
//     the refresh after it reads none;
//   - the same, but the two segments not merged cannot be read for a while
//     (an online-only file whose provider has not fetched it): the next
//     refresh's merge tries each once and cannot read it, so the refresh
//     after it lists their shard folders, reads each once more, and counts
//     them as not delivered, with their first-seen times (design 5.4, "Read
//     errors"); the refresh within their first minute reads neither; once
//     they can be read, the refresh at their first minute reads and merges
//     both, and the refresh after it reads none;
//   - a segment merged under a second key K2 after Unlock with K2's
//     password, in a session of its own: the next session, opened with
//     K1's password, does not hold K2's key, so its Open reads the segment
//     twice and cannot open it, its refreshes, a full listing among them,
//     do not read it, and once Unlock gives K2's key the next refresh reads
//     it once and merges it (F-023: a key id not held means "not here
//     yet").
//
// Finding unmerged-seen-rows-reread-every-refresh (both lenses) of the
// review of slice 4's part B1.
//
// Rules: F-018, F-188, F-023.
// Break it by: read in each refresh's merge every row of the seen set whose
// records the tree does not hold.
func TestUnmergedSeenRowWaitsForItsFile(t *testing.T) {
	lv := newListingVault(t, "unmerged seen")

	t.Run("cut short at its name", func(t *testing.T) {
		o, clock := testOptions(t, "unmerged cut short")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		b := lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
		name := segName(b)
		plantFile(t, root, "log/"+name, b)
		s := newRecordingFolder(f)
		mustOpen(t, s, lv.u, o).Close()
		plantFile(t, root, "log/"+name, b[:len(b)-1])
		reads := func() int { return gets(s.Calls(), store.KindSegment, name) }
		before := reads()
		open := clock.Now()
		v := mustOpen(t, s, lv.u, o)
		defer v.Close()
		if n := reads() - before; n != 2 {
			t.Errorf("Open read the seen segment cut short at its name %d times, want 2: once to rebuild the tree, once by its listing", n)
		}
		before = reads()
		for _, step := range []struct {
			at    time.Duration
			reads int
		}{
			{10 * time.Second, 0}, {20 * time.Second, 0}, {30 * time.Second, 0}, {40 * time.Second, 0}, {50 * time.Second, 0},
			{time.Minute, 1}, {2 * time.Minute, 1}, {3 * time.Minute, 2},
		} {
			clock.Set(open.Add(step.at))
			mustRefresh(t, v)
			if n := reads() - before; n != step.reads {
				t.Fatalf("%v after Open, the refreshes read the seen segment cut short %d times, want %d (design 5.4's back-off)", step.at, n, step.reads)
			}
		}
		if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); ok {
			t.Fatal("the view shows the folder of a segment the session never read whole")
		}

		plantFile(t, root, "log/"+name, b)
		setModTime(t, root, "log/"+wire.ObjectIDOf(b).Shard(), fakeEpoch.Add(2*time.Second))
		before = reads()
		clock.Set(open.Add(3*time.Minute + 10*time.Second))
		mustRefresh(t, v)
		if n := reads() - before; n != 1 {
			t.Errorf("the refresh after the segment was whole again read it %d times, want 1", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
			t.Error("once the segment is whole again, the view does not show its folder (LR-10)")
		}
		before = reads()
		clock.Set(open.Add(3*time.Minute + 20*time.Second))
		mustRefresh(t, v)
		clock.Set(open.Add(o.Limits.FullListing + 4*time.Minute))
		mustRefresh(t, v)
		if n := reads() - before; n != 0 {
			t.Errorf("once it merged, two refreshes, a full listing among them, read the segment %d times, want 0", n)
		}
	})

	// stopped returns a session whose refresh, stopped at its first
	// published step as its context ends, merged one of an arrival of three
	// segments of ten records, three steps, through the recording store s:
	// the names of the arrival's segments, relative to log/, and how many
	// of them its view shows. The three lie in one shard folder, so one batch
	// of the listing holds them, saved before its first published step, and
	// the stop leaves two rows of the seen set unmerged (the main Claude
	// session's decision on finding pending-holds-whole-arrival of the
	// review of slice 4's part B1, which the owner will confirm: a listing
	// saves and merges what it admits in batches, one or more for each shard
	// folder, so an arrival spread over three shard folders would be three
	// batches, and the stop at the first published step would leave the
	// other two shard folders to the next refresh's listing, unread).
	stopped := func(t *testing.T, name string) (v *Vault, s *recordingFolder, clock *fakeClock, names []string, shown func() int) {
		t.Helper()
		o, clock := testOptions(t, name)
		var stop context.CancelFunc
		o.published = func(*Snapshot) {
			if stop != nil {
				stop()
				stop = nil
			}
		}
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		s = newRecordingFolder(f)
		v = mustOpen(t, s, lv.u, o)
		t.Cleanup(func() { v.Close() })
		var segs [][]byte
		var tags []byte
		for i := range 3 {
			tag := byte(20 + i)
			var recs []format.Record
			for j := range 10 {
				recs = append(recs, folderPut(tag, byte(j+1), 1))
			}
			// Each segment drawn has a salt of its own, so another object id;
			// the test's source is deterministic, so this draws the same
			// segments, in the first one's shard folder, on every run.
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
			for n := 0; i > 0 && wire.ObjectIDOf(b)[0] != wire.ObjectIDOf(segs[0])[0]; n++ {
				if n > 1<<14 {
					t.Fatal("no segment of the test vault falls in the shard folder of the arrival's first")
				}
				b = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
			}
			segs = append(segs, b)
			plantFile(t, f.Root(), "log/"+segName(b), b)
			names = append(names, segName(b))
			tags = append(tags, tag)
		}
		shown = func() int {
			n := 0
			for _, tag := range tags {
				if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
					n++
				}
			}
			return n
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop = cancel
		clock.Advance(time.Minute)
		if _, err := v.Refresh(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("the refresh whose context ends at its first published step gives %v, want context.Canceled", err)
		}
		if n := shown(); n != 1 {
			t.Fatalf("the stopped refresh merged %d of the 3 segments, want 1: one step", n)
		}
		return v, s, clock, names, shown
	}
	// readsSince returns how many times calls read the files of names in
	// all since before, readsOf's counts.
	readsSince := func(calls []storeCall, names []string, before []int) int {
		n := 0
		for i, r := range readsOf(calls, store.KindSegment, names) {
			n += r - before[i]
		}
		return n
	}

	t.Run("a merge stopped between steps", func(t *testing.T) {
		v, s, clock, names, shown := stopped(t, "unmerged stopped")
		before := readsOf(s.Calls(), store.KindSegment, names)
		clock.Advance(10 * time.Second)
		mustRefresh(t, v)
		if n := shown(); n != 3 {
			t.Errorf("the refresh after the stopped one shows %d of the 3 segments, want 3 (the plan's 3.3)", n)
		}
		if n := readsSince(s.Calls(), names, before); n != 2 {
			t.Errorf("the refresh after the stopped one read the arrival's segments %d times, want 2: the two not merged, once each", n)
		}
		before = readsOf(s.Calls(), store.KindSegment, names)
		clock.Advance(10 * time.Second)
		mustRefresh(t, v)
		if n := readsSince(s.Calls(), names, before); n != 0 {
			t.Errorf("the refresh after that read the arrival's segments %d times, want 0", n)
		}
	})

	t.Run("a stopped merge's segments not readable", func(t *testing.T) {
		v, s, clock, names, shown := stopped(t, "unmerged stopped unreadable")
		s.failCalls(func(call storeCall) error {
			if call.Method == "Get" && call.Kind == store.KindSegment && slices.Contains(names, call.Name) {
				return errOffline
			}
			return nil
		})
		// step reads the refresh at, after the stopped one, and checks how
		// many times it read the arrival's segments, and how many of them
		// Status counts as not delivered.
		at := clock.Now()
		step := func(when string, after time.Duration, reads, waiting int) {
			t.Helper()
			before := readsOf(s.Calls(), store.KindSegment, names)
			clock.Set(at.Add(after))
			mustRefresh(t, v)
			if n := readsSince(s.Calls(), names, before); n != reads {
				t.Errorf("%s, the refresh read the arrival's segments %d times, want %d", when, n, reads)
			}
			if w := v.Status().Waiting.NotDelivered; w.Count != waiting {
				t.Errorf("%s, Status counts %d files not delivered, want %d", when, w.Count, waiting)
			}
		}
		step("while they cannot be read, the merge's try", 10*time.Second, 2, 0)
		step("the listing's try of their shard folders", 20*time.Second, 2, 2)
		step("within their first minute", 30*time.Second, 0, 2)
		s.failCalls(nil)
		step("once they can be read and their minute has passed", 20*time.Second+time.Minute, 2, 0)
		if n := shown(); n != 3 {
			t.Errorf("once they can be read, the view shows %d of the 3 segments, want 3", n)
		}
		step("after that", 30*time.Second+time.Minute, 0, 0)
	})

	t.Run("under a key the session does not hold", func(t *testing.T) {
		k2 := lv.tv.newKey(0)
		const p2 = "the second password"
		o, clock := testOptions(t, "unmerged key not held")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		putKeyFile(t, f, 1, lv.tv.keyFile(k2, 1, p2))
		b := lv.tv.segmentOf(k2, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(b), b)
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: lv.tv.ID}); err != nil {
			t.Fatalf("Unlock with K2's password: %v", err)
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Fatal("the segment under K2 did not merge after Unlock with K2's password")
		}
		v.Close()

		reads := func() int { return gets(s.Calls(), store.KindSegment, segName(b)) }
		before := reads()
		v = mustOpen(t, s, lv.u, o)
		defer v.Close()
		if n := reads() - before; n != 2 {
			t.Errorf("Open with K1's password read the seen segment under K2 %d times, want 2: once to rebuild the tree, once by its listing", n)
		}
		if r := v.seen.row(wire.ObjectIDOf(b)); r == nil || r.flags&rowUnmerged == 0 {
			t.Fatal("the session that does not hold K2's key holds the records of a segment under K2")
		}
		before = reads()
		clock.Advance(10 * time.Second)
		mustRefresh(t, v)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		if n := reads() - before; n != 0 {
			t.Errorf("with the keys held unchanged, two refreshes, a full listing among them, read the seen segment under K2 %d times, want 0", n)
		}
		if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: lv.tv.ID}); err != nil {
			t.Fatalf("Unlock with K2's password: %v", err)
		}
		before = reads()
		clock.Advance(10 * time.Second)
		mustRefresh(t, v)
		if n := reads() - before; n != 1 {
			t.Errorf("once Unlock gave K2's key, the next refresh read the seen segment under K2 %d times, want 1", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Error("once Unlock gave K2's key, the next refresh did not merge the seen segment under K2")
		}
	})
}

// TestSeenSetIndexBytes checks what the seen set's index costs in memory, as
// finding seen-set-bytes-above-d2 of the review of slice 4's part B1 asked
// against decision D2 of 2026-12-10 (a row of 40 bytes and an index of about
// 8 bytes a row; the slice 4 plan's 2.3). The index of each shard holds
// slots of 4 bytes, at most half of them used:
//   - as rows are added one at a time, over four shards, each shard of 8 or
//     more rows holds 2 to 4 slots a row in its index, 8 to 16 bytes, at
//     every size; a shard of fewer has the smallest index, 16 slots. And
//     each shard's rows hold room for at most an eighth more rows and 16,
//     where growing by append's rule leaves up to as many rows again;
//   - Open sizes each shard's rows and index from the number of entries its
//     seen/xx file holds, so the rows hold no spare capacity, and each index
//     of 8 or more rows holds 2 to 4 slots a row.
//
// Every row is found by its object id, the first 16 bytes of the SHA-256 of
// its segment's bytes (F-012), and an object id the set does not hold is
// not found. No rule of the specification covers what the seen set costs in
// memory, so the test cites F-012, by which the set finds a row, as the
// closest rule (decision Q7).
//
// Rules: F-012.
// Break it by: rebuild a shard's index at four times its rows.
func TestSeenSetIndexBytes(t *testing.T) {
	entry := func(b byte, i int) *state.SeenEntry {
		e := &state.SeenEntry{Size: 1000, Seq: uint64(i + 1), Tag: [16]byte{1}, KeyID: [16]byte{2}}
		e.SHA256[0], e.SHA256[1], e.SHA256[2], e.SHA256[3] = b, byte(i>>16), byte(i>>8), byte(i)
		e.Name = format.SegmentPath(wire.ObjectID(e.ObjectID()))
		return e
	}
	slots := func(when string, b byte, sh *seenShard) {
		t.Helper()
		if n := len(sh.rows); n >= 8 && (len(sh.idx) < 2*n || len(sh.idx) > 4*n) {
			t.Fatalf("%s, shard %02x holds %d rows and %d slots, %.1f bytes a row; want 8 to 16", when, b, n, len(sh.idx), 4*float64(len(sh.idx))/float64(n))
		}
		if n := len(sh.rows); cap(sh.rows) > n+n/8+16 {
			t.Fatalf("%s, shard %02x holds %d rows in room for %d; want room for at most an eighth more and 16", when, b, n, cap(sh.rows))
		}
	}
	found := func(when string, s *seenSet, want map[byte]int) {
		t.Helper()
		for b, n := range want {
			for i := range n {
				e := entry(b, i)
				if r := s.row(wire.ObjectID(e.ObjectID())); r == nil || r.seq != e.Seq {
					t.Fatalf("%s, the row %d of shard %02x is not found by its object id", when, i, b)
				}
			}
			if e := entry(b, n); s.row(wire.ObjectID(e.ObjectID())) != nil {
				t.Fatalf("%s, shard %02x finds an object id it does not hold", when, b)
			}
		}
	}

	s := newSeenSet()
	added := map[byte]int{}
	for i := range 6000 {
		b := byte(i % 4)
		s.add(entry(b, added[b]), 0)
		added[b]++
		slots("as rows are added", b, &s.shards[b])
	}
	found("as rows are added", s, added)

	counts := map[byte]int{0x00: 1, 0x01: 7, 0x10: 100, 0xab: 1000, 0xff: 4097}
	root := t.TempDir()
	d, err := state.Open(root, [16]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for b, n := range counts {
		sh := &state.SeenShard{}
		for i := range n {
			sh.Entries = append(sh.Entries, *entry(b, i))
		}
		if err := d.SaveSeenShard(b, sh); err != nil {
			t.Fatal(err)
		}
	}
	ss, err := loadState(d)
	if err != nil {
		t.Fatal(err)
	}
	for b, n := range counts {
		sh := &ss.seen.shards[b]
		if len(sh.rows) != n || cap(sh.rows) != n {
			t.Errorf("after Open, shard %02x holds %d rows in room for %d; want %d, with no spare capacity", b, len(sh.rows), cap(sh.rows), n)
		}
		slots("after Open", b, sh)
	}
	found("after Open", ss.seen, counts)
}

// TestRefusedFileIsNoCopy checks that a file is taken for a seen row's
// segment under another name only when a listing identified its bytes as
// the row's object, their hash being the row's object id (F-019, F-021), as
// the main Claude session decided on finding
// junk-at-correct-name-taken-as-copy (adversarial, MAJOR) of the second fix
// round of the review of slice 4's part B1, which the owner will confirm. A
// segment arrives under a conflict-copy name only, so its row records that
// name; a writer of the folder with no key then puts, at the segment's
// correct name, a file past the segment cap (F-117), which is refused
// before its bytes are hashed (F-161 step 1), and a second, real conflict
// copy; then the file the row records leaves. The row then records the real
// copy, its name, size and time, not the refused file, though F-021's order
// puts a correctly named file first; the view shows the segment's folder;
// and the refused file is never read, by a listing in the session or by the
// Opens of two restarts after it, since a listing refuses a file listed at
// a size past the cap before reading it (F-007) and no row records it for a
// rebuild to read.
//
// Rules: F-019, F-021, F-007, F-117.
// Break it by: note a refused file at a seen row's correct name as a copy
// of the row (lister.handle), or read a file of log/ listed at a size past
// the segment cap.
func TestRefusedFileIsNoCopy(t *testing.T) {
	lv := newListingVault(t, "refused no copy")
	o, clock := testOptions(t, "refused no copy")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	root := f.Root()
	b := lv.tv.segmentOf(lv.k1, 7, 1, [32]byte{}, folderPut(7, 1, 1))
	id := wire.ObjectIDOf(b)
	shard := id.Shard()
	first := "log/" + conflictCopyName(b)
	second := "log/" + strings.TrimSuffix(segName(b), ".ccj") + " (2).ccj"
	plantFile(t, root, first, b)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
		t.Fatal("Open did not merge the segment under its conflict-copy name")
	}
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != first {
		t.Fatalf("seen/xx records the segment under %q (%v), want %q", e.Name, ok, first)
	}

	plantFile(t, root, "log/"+segName(b), bytes.Repeat([]byte{0xAB}, format.SegmentMaxSize+100))
	plantFile(t, root, second, b)
	setModTime(t, root, "log/"+shard, fakeEpoch.Add(2*time.Second))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(first))); err != nil {
		t.Fatal(err)
	}
	setModTime(t, root, "log/"+shard, fakeEpoch.Add(4*time.Second))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	// shown fails t unless the view of w shows the segment's folder and its
	// row records the real copy.
	shown := func(when string, w *Vault) {
		t.Helper()
		if _, ok := w.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Errorf("%s, the view does not show the segment's folder", when)
		}
		e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id)
		if mt := modTimeOf(t, root, second); !ok || e.Name != second || e.Size != uint64(len(b)) || e.ModTime != mt {
			t.Errorf("%s, seen/xx records the segment under %q, %d bytes, time %d (%v); want the delivered copy %q, %d bytes, time %d: the refused file at the correct name is no copy (F-021)",
				when, e.Name, e.Size, e.ModTime, ok, second, len(b), mt)
		}
	}
	shown("once the recorded file left", v)
	v.Close()
	for i := 1; i <= 2; i++ {
		w := mustOpen(t, s, lv.u, o)
		shown(fmt.Sprintf("restart %d", i), w)
		w.Close()
	}
	if n := gets(s.Calls(), store.KindSegment, segName(b)); n != 0 {
		t.Errorf("the file past the segment cap at the correct name was read %d times, want 0: a listing refuses it by its listed size (F-007), and no row records it", n)
	}
}

// TestCopiesTableBounded checks what a listing holds of the copies it finds
// of the seen set's segments under other names, for the rows whose
// recorded files it does not find (lister.copies), as the main Claude
// session decided on finding listing-copies-table-outside-budget
// (adversarial, MINOR) of the second fix round of the review of slice 4's
// part B1, which the owner will confirm, with the table's budget lowered to
// room for 3 entries (Options.copyBytes) and counted through
// Options.countCopies:
//   - a copy of each of 24 merged segments in the shard folder 00 of log/,
//     which a listing lists before the folders of the segments' own files
//     (F-017, F-019): the next full listing holds at most 3 entries at once,
//     none as it ends, since an entry goes once the listing finds its row's
//     file, and every row keeps its correct name, the view showing every
//     segment, with no row counted in Status.Overflow.Copies;
//   - eight merged segments, each in a shard folder of its own, whose
//     folders are renamed, so no row's recorded file is listed (F-017): each
//     full listing holds at most 3 entries, and gives 3 rows their copies'
//     names, the others keeping theirs, counted in Status.Overflow.Copies,
//     5, then 2, then 0 after the third, while the view shows every
//     segment; a restart then reads each renamed file once, to rebuild the
//     tree, and no old name.
//
// Rules: F-019, F-021, F-017.
// Break it by: keep a copy in the table of copies whatever its budget
// (lister.noteCopy), or leave a row's entry there once the listing finds
// the row's recorded file (lister.markFound).
func TestCopiesTableBounded(t *testing.T) {
	lv := newListingVault(t, "copies bounded")
	// room is the budget of 3 entries of names of copies of len bytes.
	room := func(len int) int { return 3 * copyCost(strings.Repeat("x", len)) }

	t.Run("copies listed before the rows' files", func(t *testing.T) {
		o, clock := testOptions(t, "copies before files")
		var counts []copyCounts
		o.countCopies = func(c copyCounts) { counts = append(counts, c) }
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var tags []byte
		for tag := byte(1); len(segs) < 24; tag++ {
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			if wire.ObjectIDOf(b).Shard() == "00" {
				continue
			}
			plantFile(t, root, "log/"+segName(b), b)
			segs = append(segs, b)
			tags = append(tags, tag)
		}
		name := func(b []byte) string { return "log/00/" + wire.ObjectIDOf(b).String() + " (1).ccj" }
		o.copyBytes = room(len(name(segs[0])))
		v := mustOpen(t, newRecordingFolder(f), lv.u, o)
		defer v.Close()
		for _, b := range segs {
			plantFile(t, root, name(b), b)
		}
		counts = nil
		clock.Advance(o.Limits.FullListing + time.Minute)
		mustRefresh(t, v)
		if len(counts) != 1 {
			t.Fatalf("the refresh gave %d counts of its table of copies, want 1", len(counts))
		}
		if c := counts[0]; c.peak != 3 || c.peakBytes > o.copyBytes || c.left != 0 || c.over != 0 {
			t.Errorf("the full listing held at most %d copies, %d bytes, and %d as it ended, with %d rows left out; want 3, the table full, within %d bytes, none left and none out: a copy of a row whose file the listing finds is held no longer",
				c.peak, c.peakBytes, c.left, c.over, o.copyBytes)
		}
		for i, b := range segs {
			if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); !ok || e.Name != format.SegmentPath(wire.ObjectIDOf(b)) {
				t.Errorf("seen/xx records a segment whose file is listed under %q (%v), want its correct name", e.Name, ok)
			}
			if _, ok := v.Snapshot().Node(format.NodeID{tags[i], 1}); !ok {
				t.Errorf("the view does not show the folder of segment %d", tags[i])
			}
		}
		if got := v.Status().Overflow.Copies; got != 0 {
			t.Errorf("Status.Overflow counts %d rows whose copies were left out, want 0", got)
		}
	})

	t.Run("shard folders renamed", func(t *testing.T) {
		const n = 8
		o, clock := testOptions(t, "copies renamed")
		var counts []copyCounts
		o.countCopies = func(c copyCounts) { counts = append(counts, c) }
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var olds, renamed []string
		shards := map[string]bool{}
		for len(segs) < n {
			tag := byte(60 + len(segs))
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			sh := wire.ObjectIDOf(b).Shard()
			if shards[sh] {
				continue
			}
			shards[sh] = true
			plantFile(t, root, "log/"+segName(b), b)
			segs = append(segs, b)
			olds = append(olds, segName(b))
			renamed = append(renamed, sh+" (1)/"+strings.TrimPrefix(segName(b), sh+"/"))
		}
		o.copyBytes = room(len("log/" + renamed[0]))
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		for sh := range shards {
			renameFile(t, root, "log/"+sh, "log/"+sh+" (1)")
		}
		// moved returns how many rows record their renamed file's name.
		moved := func() int {
			m := 0
			for i, b := range segs {
				if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); ok && e.Name == "log/"+renamed[i] {
					m++
				}
			}
			return m
		}
		for k, want := range []struct{ peak, moved, over int }{{3, 3, 5}, {3, 6, 2}, {2, 8, 0}} {
			counts = nil
			clock.Advance(o.Limits.FullListing + time.Minute)
			mustRefresh(t, v)
			if len(counts) != 1 || counts[0].peak != want.peak || counts[0].peakBytes > o.copyBytes {
				t.Errorf("full listing %d: the table of copies held %+v; want one listing, %d entries at most, within %d bytes", k+1, counts, want.peak, o.copyBytes)
			}
			if got := moved(); got != want.moved {
				t.Errorf("full listing %d: %d rows record their copies' names, want %d", k+1, got, want.moved)
			}
			if got := v.Status().Overflow.Copies; got != want.over {
				t.Errorf("full listing %d: Status.Overflow counts %d rows whose copies were left out, want %d", k+1, got, want.over)
			}
			for i := range segs {
				if _, ok := v.Snapshot().Node(format.NodeID{byte(60 + i), 1}); !ok {
					t.Errorf("full listing %d: the view does not show the folder of segment %d", k+1, i)
				}
			}
		}
		v.Close()
		before, beforeOld := readsOf(s.Calls(), store.KindSegment, renamed), readsOf(s.Calls(), store.KindSegment, olds)
		v = mustOpen(t, s, lv.u, o)
		defer v.Close()
		for i, r := range readsOf(s.Calls(), store.KindSegment, renamed) {
			if r-before[i] != 1 {
				t.Errorf("the restart's Open read log/%s %d times, want 1, to rebuild the tree", renamed[i], r-before[i])
			}
		}
		if got := readsOf(s.Calls(), store.KindSegment, olds); !slices.Equal(got, beforeOld) {
			t.Errorf("the restart's Open read the old names %v times more, want none", got)
		}
	})
}

// TestRowTakesCorrectName checks that a row of the seen set that records a
// name other than its segment's correct one takes the correctly named file
// once a listing finds that file delivered, its bytes hashing to the row's
// object id, whatever other copy is listed (F-021's order: "the file named
// as its content says"), as the main Claude session decided on finding
// joining-device-records-copy-names (adversarial, NOTE) of the second fix
// round of the review of slice 4's part B1, which the owner will confirm:
//   - a device joins a vault folder in which a conflict copy lies beside
//     each of 24 segments' files: after its Open, which reads each file
//     once, no row records a copy's name, and a full listing reads none of
//     the 48 files again;
//   - a segment arrives under a conflict-copy name only, so its row records
//     that name, and then its correctly named file arrives too while the
//     copy stays: the refresh that lists it reads it once and the row
//     records its name, size and time, in its seen/xx file too; the next
//     full listing reads the copy once, as no row keeps it any longer, the
//     one read this adds, and the full listing after it reads neither; a
//     restart's Open reads the correctly named file once, to rebuild the
//     tree, and the copy not at all.
//
// Rules: F-021, F-019.
// Break it by: give a seen row its segment's correctly named file only once
// no file is listed at the name it records, as for any copy
// (lister.foundCopy and lister.classify).
func TestRowTakesCorrectName(t *testing.T) {
	lv := newListingVault(t, "correct name")

	t.Run("a joining device", func(t *testing.T) {
		o, clock := testOptions(t, "correct name joining")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var names []string
		for tag := byte(1); tag <= 24; tag++ {
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			plantFile(t, root, "log/"+segName(b), b)
			plantFile(t, root, "log/"+conflictCopyName(b), b)
			names = append(names, segName(b), conflictCopyName(b))
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		defer v.Close()
		for i, r := range readsOf(s.Calls(), store.KindSegment, names) {
			if r != 1 {
				t.Errorf("Open read log/%s %d times, want 1", names[i], r)
			}
		}
		for _, e := range readState(t, o.StateRoot, lv.tv.ID).seen {
			if id := wire.ObjectID(e.ObjectID()); e.Name != format.SegmentPath(id) {
				t.Errorf("after the joining device's Open, seen/xx records the segment %v under %q, while its correctly named file is delivered", id, e.Name)
			}
		}
		for tag := byte(1); tag <= 24; tag++ {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
				t.Errorf("the view does not show the folder of segment %d", tag)
			}
		}
		before := readsOf(s.Calls(), store.KindSegment, names)
		clock.Advance(o.Limits.FullListing + time.Minute)
		mustRefresh(t, v)
		if got := readsOf(s.Calls(), store.KindSegment, names); !slices.Equal(got, before) {
			t.Errorf("the full listing after the joining device's Open read files again: %v, then %v", before, got)
		}
	})

	t.Run("the correctly named file arrives", func(t *testing.T) {
		o, clock := testOptions(t, "correct name arrives")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		b := lv.tv.segmentOf(lv.k1, 9, 1, [32]byte{}, folderPut(9, 1, 1))
		shard := wire.ObjectIDOf(b).Shard()
		plantFile(t, root, "log/"+conflictCopyName(b), b)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); !ok || e.Name != "log/"+conflictCopyName(b) {
			t.Fatalf("seen/xx records the segment under %q (%v), want its conflict-copy name", e.Name, ok)
		}
		correct, copied := func() int { return gets(s.Calls(), store.KindSegment, segName(b)) }, func() int { return gets(s.Calls(), store.KindSegment, conflictCopyName(b)) }
		// step refreshes at after and checks how many times it read each
		// file.
		step := func(when string, after time.Duration, wantCorrect, wantCopied int) {
			t.Helper()
			c0, m0 := correct(), copied()
			clock.Advance(after)
			mustRefresh(t, v)
			if c, m := correct()-c0, copied()-m0; c != wantCorrect || m != wantCopied {
				t.Errorf("%s, the refresh read the correctly named file %d times and the copy %d times, want %d and %d", when, c, m, wantCorrect, wantCopied)
			}
		}
		plantFile(t, root, "log/"+segName(b), b)
		setModTime(t, root, "log/"+shard, fakeEpoch.Add(2*time.Second))
		step("once the correctly named file arrived", time.Minute, 1, 0)
		e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b))
		if mt := modTimeOf(t, root, "log/"+segName(b)); !ok || e.Name != "log/"+segName(b) || e.Size != uint64(len(b)) || e.ModTime != mt {
			t.Errorf("once the correctly named file arrived, seen/xx records the segment under %q, %d bytes, time %d (%v); want its correct name, %d bytes, time %d", e.Name, e.Size, e.ModTime, ok, len(b), mt)
		}
		step("at the next full listing", o.Limits.FullListing, 0, 1)
		step("at the full listing after it", o.Limits.FullListing, 0, 0)
		if _, ok := v.Snapshot().Node(format.NodeID{9, 1}); !ok {
			t.Error("the view does not show the segment's folder")
		}
		v.Close()
		c0, m0 := correct(), copied()
		v = mustOpen(t, s, lv.u, o)
		defer v.Close()
		if c, m := correct()-c0, copied()-m0; c != 1 || m != 0 {
			t.Errorf("the restart's Open read the correctly named file %d times and the copy %d times, want 1, to rebuild the tree, and 0", c, m)
		}
	})
}

// TestRecordedNameHoldsOtherBytes checks that a rebuild reads a seen
// segment at the name its row records only when the bytes there have the
// row's object id (F-012), as finding
// loadsegment-id-check-untested-now-reachable (fitness, MINOR) of the
// second fix round of the review of slice 4's part B1 asked: since the
// first fix round, a row can record a sync client's conflict-copy name, at
// which a writer of the folder can later put another segment of the same
// key. Two segments X and Y merge; X's file is renamed to a conflict-copy
// name, which a full listing gives X's row; while the device is off, Y's
// bytes are written at that name and X's file is back at its correct name.
// The reopen's rebuild does not take Y's bytes for X, so X stays out of the
// tree until the listing finds its file delivered, at its correct name,
// and merges it (layout LR-10; F-019, F-021): the view after the reopen and
// after a full listing shows the folders of both.
//
// Rules: F-012, F-019, F-021.
// Break it by: in loadSegment, drop the check of the object id.
func TestRecordedNameHoldsOtherBytes(t *testing.T) {
	lv := newListingVault(t, "recorded name other bytes")
	o, clock := testOptions(t, "recorded name other bytes")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	x := lv.tv.segmentOf(lv.k1, 7, 1, [32]byte{}, folderPut(7, 1, 1))
	y := lv.tv.segmentOf(lv.k1, 8, 1, [32]byte{}, folderPut(8, 1, 1))
	plantFile(t, root, "log/"+segName(x), x)
	plantFile(t, root, "log/"+segName(y), y)
	v := mustOpen(t, f, lv.u, o)
	renameFile(t, root, "log/"+segName(x), "log/"+conflictCopyName(x))
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	v.Close()
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(x)); !ok || e.Name != "log/"+conflictCopyName(x) {
		t.Fatalf("the row of X records %q (%v), want the copy's name", e.Name, ok)
	}
	if err := os.WriteFile(filepath.Join(root, "log", filepath.FromSlash(conflictCopyName(x))), y, 0o644); err != nil {
		t.Fatal(err)
	}
	plantFile(t, root, "log/"+segName(x), x)
	v = mustOpen(t, f, lv.u, o)
	defer v.Close()
	for _, tag := range []byte{7, 8} {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Errorf("after the reopen, the view lacks the folder of segment %d", tag)
		}
	}
	clock.Advance(o.Limits.FullListing + time.Minute)
	mustRefresh(t, v)
	for _, tag := range []byte{7, 8} {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Errorf("after a full listing, the view lacks the folder of segment %d", tag)
		}
	}
}
