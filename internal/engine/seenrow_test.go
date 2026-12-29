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
// fix round: which files are a row's copies, a row's correctly named file,
// and the check of a recorded name's bytes; and from the owner's decision of
// 2026-12-13 on the slice 4 plan's question Q29, that a row records its
// segment's correct name and no other.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
//     then leaves while the device is off;
//   - each shard folder of log/ holding three segments renamed, during a
//     session, to "<xx> (1)", which F-017 still makes a shard folder, so
//     every file in it is misnamed (F-014's shard folder) and read by
//     content.
//
// A row records its segment's correct name and no other, in its seen/xx file
// too, whatever name its file has (the slice 4 plan's question Q29, (b), as
// the owner decided on 2026-12-13): so each Open's rebuild tries the correct
// name once and finds no file there, and its listing, which is full, reads
// the renamed file once and merges it, the view of each Open being whole;
// and a full listing within a session reads neither, the renamed file's
// identification being kept (timers.Misnamed). Each restart's Open here is
// made to rebuild the tree, the cache written under other Unicode tables
// (forceRebuild; the main Claude session's decision C7 of 2026-12-14), the
// rebuild's reads being what these checks count; in the first case, an Open
// that then takes the cache reads neither file, its tree holding the
// segment, and still shows its folder (the plan's 3.4). And a merged
// segment's file read again under its own name at a new modification time,
// its bytes unchanged, gives its row that time in seen/xx too, so the next
// Open, made to rebuild the tree, reads it once, to rebuild it, and its
// listing does not read it again (design 5.4's change signal).
//
// Findings renamed-seen-segment-dropped-after-restart (fitness) and
// renamed-merged-segment-never-merged-after-restart (adversarial) of the
// review of slice 4's part B1, with the open item of sub-step 7's first
// half on a seen row's new size or time.
//
// A further case, from finding renamed-rows-past-budget-reread-and-overflow
// (fitness, MAJOR) of the second fix round of that review, as the owner's
// decision on question Q29 changes it: eight merged segments, each in a
// shard folder of its own, whose folders are renamed during a session, with
// the budget of S4-11 lowered to room for two rows by name. The renamed
// files are misnamed files like any other: the budget keeps the
// identifications of two and counts six past it (Status.Overflow.Segments)
// from the refresh that lists the rename on, each Open reads each renamed
// file once, in its listing, after its rebuild tried each correct name once,
// and each full listing reads the six past the budget again (S4-11); a
// device that then joins the folder as renamed, with the same budget, reads
// each renamed file once at its Open, counts six past the budget, and reads
// those six again at its full listing.
//
// Rules: F-019, F-021, F-017.
// Break it by: count a file whose object id is a row of the seen set as
// settled whether or not the row's records are in the tree (lister.settled).
func TestRenamedSeenSegmentStaysMerged(t *testing.T) {
	lv := newListingVault(t, "renamed seen")

	// restarts opens the folder of s twice with o, as this device after two
	// restarts, each Open made to rebuild the tree (forceRebuild), and
	// returns the Options of the second, whose session wrote the cache.
	// Each Open shows the folders of nodes, its tree listing is a fresh
	// device's, its rebuild tries each name of correct once, which no file
	// holds, and its listing reads each name of renamed once; then a full
	// listing still shows them, reading neither.
	restarts := func(t *testing.T, s *recordingFolder, o Options, clock *fakeClock, nodes []format.NodeID, correct, renamed []string) Options {
		t.Helper()
		for i := 1; i <= 2; i++ {
			when := fmt.Sprintf("restart %d", i)
			beforeCorrect, beforeRenamed := readsOf(s.Calls(), store.KindSegment, correct), readsOf(s.Calls(), store.KindSegment, renamed)
			o = forceRebuild(o)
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
			for j, n := range readsOf(s.Calls(), store.KindSegment, correct) {
				if n-beforeCorrect[j] != 1 {
					t.Errorf("%s: Open read log/%s %d times, want 1: its rebuild's try of the correct name the row records", when, correct[j], n-beforeCorrect[j])
				}
			}
			for j, n := range readsOf(s.Calls(), store.KindSegment, renamed) {
				if n-beforeRenamed[j] != 1 {
					t.Errorf("%s: Open read log/%s %d times, want 1: its listing's read, which merges it", when, renamed[j], n-beforeRenamed[j])
				}
			}
			beforeCorrect, beforeRenamed = readsOf(s.Calls(), store.KindSegment, correct), readsOf(s.Calls(), store.KindSegment, renamed)
			clock.Advance(o.Limits.FullListing + time.Minute)
			mustRefresh(t, v)
			for _, n := range nodes {
				if _, ok := v.Snapshot().Node(n); !ok {
					t.Errorf("%s, after a full listing: the view does not show the folder %x", when, n)
				}
			}
			if got := readsOf(s.Calls(), store.KindSegment, slices.Concat(correct, renamed)); !slices.Equal(got, slices.Concat(beforeCorrect, beforeRenamed)) {
				t.Errorf("%s, the full listing read files again: %v, then %v", when, slices.Concat(beforeCorrect, beforeRenamed), got)
			}
			v.Close()
		}
		return o
	}
	// wantRecorded fails t unless the seen/xx entry of b records b's
	// correct name and size.
	wantRecorded := func(t *testing.T, when string, o Options, b []byte) {
		t.Helper()
		id := wire.ObjectIDOf(b)
		if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) || e.Size != uint64(len(b)) {
			t.Errorf("%s: seen/xx records the segment under %q, %d bytes (%v); want its correct name %q, %d bytes", when, e.Name, e.Size, ok, format.SegmentPath(id), len(b))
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
		wantRecorded(t, "after the refresh that lists the rename", o, b)
		v.Close()
		oc := restarts(t, s, o, clock, []format.NodeID{{7, 1}}, []string{segName(b)}, []string{conflictCopyName(b)})
		// An Open that takes the cache the last restart's session wrote.
		names := []string{segName(b), conflictCopyName(b)}
		before := readsOf(s.Calls(), store.KindSegment, names)
		v = mustOpen(t, s, lv.u, oc)
		defer v.Close()
		if got := readsOf(s.Calls(), store.KindSegment, names); !slices.Equal(got, before) {
			t.Errorf("the Open with the cache read the correct name and the renamed file %v times, then %v; want neither read", before, got)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Error("the Open with the cache does not show the folder of the merged segment")
		}
	})

	t.Run("renamed while the device is off", func(t *testing.T) {
		b, v, s, o, clock := session(t, "renamed while off", 8)
		v.Close()
		root := s.folder.Root()
		renameFile(t, root, "log/"+segName(b), "log/"+conflictCopyName(b))
		restarts(t, s, o, clock, []format.NodeID{{8, 1}}, []string{segName(b)}, []string{conflictCopyName(b)})
		wantRecorded(t, "after the restarts", o, b)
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
		wantRecorded(t, "while both files are there", o, b)
		v.Close()
		if err := os.Remove(filepath.Join(root, "log", filepath.FromSlash(segName(b)))); err != nil {
			t.Fatal(err)
		}
		restarts(t, s, o, clock, []format.NodeID{{9, 1}}, []string{segName(b)}, []string{conflictCopyName(b)})
		wantRecorded(t, "after the restarts", o, b)
	})

	t.Run("shard folders renamed", func(t *testing.T) {
		o, clock := testOptions(t, "shard folders renamed")
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var nodes []format.NodeID
		var names, renamed []string
		shards := map[string]bool{}
		for i := range 3 {
			tag := byte(30 + i)
			b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			plantFile(t, root, "log/"+segName(b), b)
			segs = append(segs, b)
			nodes = append(nodes, format.NodeID{tag, 1})
			names = append(names, segName(b))
			sh := wire.ObjectIDOf(b).Shard()
			renamed = append(renamed, sh+" (1)/"+strings.TrimPrefix(segName(b), sh+"/"))
			shards[sh] = true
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
			wantRecorded(t, "after the refresh that lists the renamed shard folders", o, b)
		}
		v.Close()
		restarts(t, s, o, clock, nodes, names, renamed)
	})

	// renamed-rows-past-budget-reread-and-overflow, as the owner's decision
	// on question Q29 changes it: the renamed files are misnamed files like
	// any other, within the budget of S4-11 or past it.
	t.Run("shard folders renamed, past the budget of S4-11", func(t *testing.T) {
		const n, past = 8, 6
		o, clock := testOptions(t, "renamed past budget")
		o.caps = &tableCaps{keyRows: 4096, segBytes: 2 * nameRowCost("log/ab (1)/"+strings.Repeat("0", 32)+".ccj"), folderBytes: 128 << 10}
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		var segs [][]byte
		var nodes []format.NodeID
		var correct, renamed []string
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
			correct = append(correct, segName(b))
			renamed = append(renamed, sh+" (1)/"+strings.TrimPrefix(segName(b), sh+"/"))
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		for sh := range shards {
			renameFile(t, root, "log/"+sh, "log/"+sh+" (1)")
		}
		// check fails t unless the view of w shows every segment's folder
		// and Status counts the six renamed files past the budget of S4-11.
		check := func(when string, w *Vault) {
			t.Helper()
			for _, node := range nodes {
				if _, ok := w.Snapshot().Node(node); !ok {
					t.Errorf("%s, the view does not show the folder %x", when, node)
				}
			}
			if got := w.Status().Overflow.Segments; got != past {
				t.Errorf("%s, Status.Overflow counts %d segments, want %d: the renamed files past the budget", when, got, past)
			}
		}
		reads := func(names []string) int {
			sum := 0
			for _, r := range readsOf(s.Calls(), store.KindSegment, names) {
				sum += r
			}
			return sum
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		check("after the refresh that lists the renamed shard folders", v)
		for _, b := range segs {
			wantRecorded(t, "after the refresh that lists the renamed shard folders", o, b)
		}
		v.Close()
		for i := 1; i <= 2; i++ {
			beforeRenamed, beforeCorrect := reads(renamed), reads(correct)
			v = mustOpen(t, s, lv.u, forceRebuild(o))
			if got := reads(renamed) - beforeRenamed; got != n {
				t.Errorf("restart %d: Open read the %d renamed files %d times, want %d: once each, by its listing", i, n, got, n)
			}
			if got := reads(correct) - beforeCorrect; got != n {
				t.Errorf("restart %d: Open tried the %d correct names %d times, want %d: once each, by its rebuild", i, n, got, n)
			}
			check(fmt.Sprintf("restart %d", i), v)
			for k := 1; k <= 2; k++ {
				before := reads(renamed)
				clock.Advance(o.Limits.FullListing + time.Minute)
				mustRefresh(t, v)
				if got := reads(renamed) - before; got != past {
					t.Errorf("restart %d, full listing %d: the renamed files were read %d times, want %d: those past the budget", i, k, got, past)
				}
				check(fmt.Sprintf("restart %d, full listing %d", i, k), v)
			}
			v.Close()
		}

		// A device that joins the folder as renamed, with the same budget.
		jo, jclock := testOptions(t, "renamed past budget joining")
		jo.caps = o.caps
		before := reads(renamed)
		j := mustOpen(t, s, lv.u, jo)
		defer j.Close()
		if got := reads(renamed) - before; got != n {
			t.Errorf("a joining device's Open read the %d renamed files %d times, want %d: once each", n, got, n)
		}
		check("a joining device's Open", j)
		before = reads(renamed)
		jclock.Advance(jo.Limits.FullListing + time.Minute)
		mustRefresh(t, j)
		if got := reads(renamed) - before; got != past {
			t.Errorf("a joining device's full listing read the renamed files %d times, want %d", got, past)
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
		e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b))
		if mt := modTimeOf(t, root, rel); !ok || e.Name != rel || e.Size != uint64(len(b)) || e.ModTime != mt {
			t.Errorf("after the refresh that read it again: seen/xx records the segment under %q, %d bytes, time %d (%v); want %q, %d bytes, time %d", e.Name, e.Size, e.ModTime, ok, rel, len(b), mt)
		}
		v.Close()
		before = gets(s.Calls(), store.KindSegment, segName(b))
		v = mustOpen(t, s, lv.u, forceRebuild(o))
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
//     so present but not delivered (F-018): the next Open, made to rebuild
//     the tree, its cache written under other Unicode tables (forceRebuild;
//     the main Claude session's decision C7 of 2026-12-14), reads it twice,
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
//   - a segment merged under a second key K2 in a session of its own, a
//     first Open with the recovery key that met K1's and K2's key files in
//     one pass, F-076 refusing the password slot of K1's (F-083): the next
//     session, opened with K1's keychain key, does not hold K2's key, so its
//     Open reads the segment twice and cannot open it, its refreshes, a full
//     listing among them, do not read it, and once Unlock gives K2's key the
//     next refresh reads it once and merges it (F-023: a key id not held
//     means "not here yet"). Before the binding of a key id to its key (the
//     owner's decision on question Q24 of the slice 4 plan), the first
//     session was opened with K1's password and made K2, which listed no
//     key, current through Unlock with K2's password, which the binding
//     refuses, and the next session was opened with K1's password. The next
//     session's Open is made to rebuild the tree (forceRebuild), as in the
//     first case.
//
// With the cache, an Open keeps each of these two segments in its tree,
// which TestCacheKeepsMergedSegments checks.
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
		v := mustOpen(t, s, lv.u, forceRebuild(o))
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
		below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
		putKeyFile(t, f, 0, lv.tv.keyFileAt(lowFloor, 1, lv.k1, 0, "a weak password", below))
		putKeyFile(t, f, 1, lv.tv.keyFile(k2, 1, p2))
		b := lv.tv.segmentOf(k2, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(b), b)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, Unlocker{RecoveryKey: lv.tv.recoveryKey(), VaultID: lv.tv.ID}, o)
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Fatal("the segment under K2 did not merge in the session that holds K2's key")
		}
		v.Close()

		reads := func() int { return gets(s.Calls(), store.KindSegment, segName(b)) }
		before := reads()
		v = mustOpen(t, s, Unlocker{VaultKey: &lv.k1.Key, KeyID: lv.k1.ID, VaultID: lv.tv.ID}, forceRebuild(o))
		defer v.Close()
		if n := reads() - before; n != 2 {
			t.Errorf("Open with K1's keychain key read the seen segment under K2 %d times, want 2: once to rebuild the tree, once by its listing", n)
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

// TestRefusedFileIsNoCopy checks that a file past the segment cap at a seen
// segment's correct name, which a listing refuses before its bytes are
// hashed (F-161 step 1), keeps neither the segment's view nor a listing
// busy (finding junk-at-correct-name-taken-as-copy of the second fix round
// of the review of slice 4's part B1). A segment arrives under a
// conflict-copy name only; its row records its correct name (the slice 4
// plan's question Q29, (b), as the owner decided on 2026-12-13). A writer
// of the folder with no key then puts, at that correct name, a file past
// the segment cap (F-117), and a second, real conflict copy; then the first
// copy leaves. The view still shows the segment's folder, in the session
// and at the Opens of two restarts after it, each made to rebuild the tree,
// the cache written under other Unicode tables (forceRebuild; the main
// Claude session's decision C7 of 2026-12-14), since this test bounds what
// a rebuild reads, whose listings merge it from the second copy; the row
// keeps its correct name and the segment's size;
// and no listing reads the refused file, since a listing refuses a file
// listed at a size past the cap before reading it (F-007), while each Open's
// rebuild, which reads the row's correct name, opens it once and takes at
// most the segment's length, which the row records, and one byte, where
// the segment cap and one byte, 16,777,259 bytes, were taken before (the
// main Claude session's decision on finding rebuild-reads-junk-at-row-name
// of the third fix round of that review, built with the owner's decision
// on Q29, which met its condition, that a row's size is the length of its
// segment's bytes).
//
// Rules: F-019, F-021, F-007, F-117, F-012.
// Break it by: read a file of log/ listed at a size past the segment cap
// (the check of it.Size in lister.read); or read a seen row's file at a
// rebuild up to the segment cap, not its recorded length (loadSegment).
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
	s := newCountingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
		t.Fatal("Open did not merge the segment under its conflict-copy name")
	}
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) {
		t.Fatalf("seen/xx records the segment under %q (%v), want its correct name %q", e.Name, ok, format.SegmentPath(id))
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
	// row records its correct name and the segment's size.
	shown := func(when string, w *Vault) {
		t.Helper()
		if _, ok := w.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Errorf("%s, the view does not show the segment's folder", when)
		}
		if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) || e.Size != uint64(len(b)) {
			t.Errorf("%s, seen/xx records the segment under %q, %d bytes (%v); want its correct name %q, %d bytes: the refused file there gives the row nothing",
				when, e.Name, e.Size, ok, format.SegmentPath(id), len(b))
		}
	}
	shown("once the first copy left", v)
	if n := gets(s.Calls(), store.KindSegment, segName(b)); n != 0 {
		t.Errorf("in the session, the file past the segment cap at the correct name was read %d times, want 0: a listing refuses it by its listed size (F-007)", n)
	}
	v.Close()
	for i := 1; i <= 2; i++ {
		before, took := gets(s.Calls(), store.KindSegment, segName(b)), s.taken(segName(b))
		w := mustOpen(t, s, lv.u, forceRebuild(o))
		shown(fmt.Sprintf("restart %d", i), w)
		if n := gets(s.Calls(), store.KindSegment, segName(b)) - before; n != 1 {
			t.Errorf("restart %d: the Open read the file past the segment cap at the correct name %d times, want 1: its rebuild's read of the row's name, and no read by its listing (F-007)", i, n)
		}
		n := s.taken(segName(b)) - took
		t.Logf("restart %d: the Open took %d bytes of the file past the segment cap at the correct name; the segment is %d bytes", i, n, len(b))
		if n > int64(len(b))+1 {
			t.Errorf("restart %d: the Open took %d bytes of the file past the segment cap at the correct name, want at most %d: the segment's length, which its row records, and one byte (loadSegment)", i, n, len(b)+1)
		}
		w.Close()
	}
}

// countingFolder is a recordingFolder that also counts the bytes that
// readers take, through Get, from each file of log/, by its name relative
// to log/.
type countingFolder struct {
	*recordingFolder
	mu  sync.Mutex
	got map[string]int64
}

func newCountingFolder(f *store.Folder) *countingFolder {
	return &countingFolder{recordingFolder: newRecordingFolder(f), got: map[string]int64{}}
}

func (c *countingFolder) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	rc, err := c.recordingFolder.Get(ctx, kind, name)
	if err != nil || kind != store.KindSegment {
		return rc, err
	}
	return &takenReader{ReadCloser: rc, took: func(n int) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.got[name] += int64(n)
	}}, nil
}

// taken returns how many bytes readers took from the file name of log/ so
// far.
func (c *countingFolder) taken(name string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.got[name]
}

// takenReader gives took the number of bytes each of its reads returns.
type takenReader struct {
	io.ReadCloser
	took func(int)
}

func (r *takenReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.took(n)
	return n, err
}

// TestRowTakesCorrectName checks that a row of the seen set records its
// segment's correct name (F-014), whatever name a listing read the segment
// under, and the size and time of the correctly named file once a listing
// reads it delivered, its bytes hashing to the row's object id (F-021's
// order: "the file named as its content says"), as the owner decided on the
// slice 4 plan's question Q29 on 2026-12-13, its option (b):
//   - a device joins a vault folder in which a conflict copy lies beside
//     each of 24 segments' files: after its Open, which reads each file
//     once, every row records its correct name, and a full listing reads
//     none of the 48 files again, the row of a segment that the Open read
//     from its copy first having taken the correctly named file's size and
//     time in the same batch (lister.correctPending);
//   - a segment arrives under a conflict-copy name only, so its row records
//     its correct name, where no file is yet, and then its correctly named
//     file arrives too while the copy stays: the refresh that lists it reads
//     it once and the row records its size and time, in its seen/xx file
//     too; the copy, identified since the Open (timers.Misnamed), is read by
//     neither of the next two full listings; a restart's Open, made to
//     rebuild the tree (forceRebuild; the main Claude session's decision C7
//     of 2026-12-14), reads the correctly named file once, to rebuild the
//     tree, and the copy not at all.
//
// Rules: F-021, F-019, F-014.
// Break it by: record in a seen row the name of the file a listing read its
// segment from (seenEntryOf), as before the owner's decision.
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
				t.Errorf("after the joining device's Open, seen/xx records the segment %v under %q, want its correct name", id, e.Name)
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
		if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); !ok || e.Name != "log/"+segName(b) {
			t.Fatalf("seen/xx records the segment under %q (%v), want its correct name, where no file is yet", e.Name, ok)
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
		step("at the next full listing", o.Limits.FullListing, 0, 0)
		step("at the full listing after it", o.Limits.FullListing, 0, 0)
		if _, ok := v.Snapshot().Node(format.NodeID{9, 1}); !ok {
			t.Error("the view does not show the segment's folder")
		}
		v.Close()
		c0, m0 := correct(), copied()
		v = mustOpen(t, s, lv.u, forceRebuild(o))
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
// second fix round of the review of slice 4's part B1 asked. A row records
// its segment's correct name (the slice 4 plan's question Q29, (b), as the
// owner decided on 2026-12-13), at which a writer of the folder can put
// another segment of the same key. Two segments X and Y merge at their
// correct names; while the device is off, Y's bytes are written at X's
// correct name and X's bytes under a conflict-copy name. The reopen's
// rebuild does not take Y's bytes for X, so X stays out of the tree until
// the listing finds its file delivered, under the copy's name, and merges
// it (layout LR-10; F-019, F-021), the file at X's correct name being not
// delivered (F-018): the view after the reopen and after a full listing
// shows the folders of both. The reopen is made to rebuild the tree, the
// cache written under other Unicode tables (forceRebuild; the main Claude
// session's decision C7 of 2026-12-14), since an Open that takes the cache
// reads no seen segment, and loadSegment's check is what this test checks
// (finding break-line-masked-by-cache of the check of the design of
// sub-steps 9 and 10); a further reopen that takes the cache, which holds
// both segments, shows both folders too.
//
// Rules: F-012, F-019, F-021, F-018.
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
	v.Close()
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(x)); !ok || e.Name != "log/"+segName(x) {
		t.Fatalf("the row of X records %q (%v), want its correct name", e.Name, ok)
	}
	plantFile(t, root, "log/"+conflictCopyName(x), x)
	if err := os.WriteFile(filepath.Join(root, "log", filepath.FromSlash(segName(x))), y, 0o644); err != nil {
		t.Fatal(err)
	}
	o = forceRebuild(o)
	v = mustOpen(t, f, lv.u, o)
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
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v = mustOpen(t, f, lv.u, o)
	defer v.Close()
	for _, tag := range []byte{7, 8} {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Errorf("after a reopen that takes the cache, the view lacks the folder of segment %d", tag)
		}
	}
}

// TestSeenRowsKeepNoOtherNames checks the owner's decision of 2026-12-13 on
// the slice 4 plan's question Q29, its option (b): a row of the seen set
// records its segment's correct name (F-014) and no other, whatever name a
// listing found its file under, and the session keeps no folder for the
// rows, so a writer of the folder with no key who moves merged segments'
// files under names of its choosing, in folders of its own, adds nothing to
// what the session holds of the rows (finding
// seen-row-folders-cost-beyond-names of the third fix round of the review
// of slice 4's part B1); each Open reads such a file again, by content, to
// merge it (F-019, F-021). With the budget of folders lowered through
// Options to one folder whose name is not a shard name:
//   - a segment that arrives only under a conflict-copy name merges, and its
//     row records its correct name, where no file is;
//   - six merged segments' files are moved during a session, each into a
//     folder of its own whose name of 200 bytes is no shard folder's name
//     (F-017): from the refresh that lists them on, every row records its
//     correct name, and the next refresh keeps the time of one of those
//     folders, within the budget, and counts five past it
//     (Status.Overflow.ShardFolders);
//   - at each of two restarts, whose Open is made to rebuild the tree
//     (forceRebuild; the main Claude session's decision C7 of 2026-12-14),
//     the Open's rebuild tries each moved segment's correct name once and
//     finds no file there, and its listing, which is full, reads each moved
//     file once and merges it, so the view shows every segment and its tree
//     listing is a fresh device's; a full listing after it reads none of
//     them, their identifications being kept (timers.Misnamed).
//
// Rules: F-014, F-019, F-021, F-017.
// Break it by: record in a seen row the name of the file a listing read its
// segment from (seenEntryOf), as before the owner's decision.
func TestSeenRowsKeepNoOtherNames(t *testing.T) {
	lv := newListingVault(t, "no other names")
	o, clock := testOptions(t, "no other names")
	folder := func(i int) string { return fmt.Sprintf("%02d ", i) + strings.Repeat("m", 197) }
	o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: folderCost(folder(0))}
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var segs [][]byte
	var nodes []format.NodeID
	var correct, moved []string
	for i := range 6 {
		tag := byte(1 + i)
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		plantFile(t, root, "log/"+segName(b), b)
		segs = append(segs, b)
		nodes = append(nodes, format.NodeID{tag, 1})
		correct = append(correct, segName(b))
		moved = append(moved, folder(i)+"/"+wire.ObjectIDOf(b).String()+".ccj")
	}
	only := lv.tv.segmentOf(lv.k1, 20, 1, [32]byte{}, folderPut(20, 1, 1))
	plantFile(t, root, "log/"+conflictCopyName(only), only)
	nodes = append(nodes, format.NodeID{20, 1})
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	// names fails t unless every row records its segment's correct name.
	names := func(when string) {
		t.Helper()
		for _, b := range append(slices.Clone(segs), only) {
			id := wire.ObjectIDOf(b)
			if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) {
				t.Errorf("%s, seen/xx records the segment under %q (%v), want its correct name %q", when, e.Name, ok, format.SegmentPath(id))
			}
		}
	}
	shows := func(when string, w *Vault) {
		t.Helper()
		for _, n := range nodes {
			if _, ok := w.Snapshot().Node(n); !ok {
				t.Errorf("%s, the view does not show the folder %x", when, n)
			}
		}
	}
	shows("after Open", v)
	names("after Open")

	for i := range segs {
		plantFolder(t, root, "log/"+folder(i))
		renameFile(t, root, "log/"+correct[i], "log/"+moved[i])
	}
	clock.Advance(o.Limits.FullListing + time.Minute)
	mustRefresh(t, v)
	shows("after the refresh that lists the moved files", v)
	names("after the refresh that lists the moved files")
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if _, others := keptFolders(v, store.KindSegment); len(others) != 1 {
		t.Errorf("the session keeps the times of %d folders of log/ whose names are no shard names, want 1, within the budget: none is kept for the seen set's rows", len(others))
	}
	if n := v.Status().Overflow.ShardFolders; n != len(segs)-1 {
		t.Errorf("Status.Overflow counts %d shard folders, want %d past the budget of folders", n, len(segs)-1)
	}
	v.Close()

	all := slices.Concat(correct, moved)
	for i := 1; i <= 2; i++ {
		when := fmt.Sprintf("restart %d", i)
		before := readsOf(s.Calls(), store.KindSegment, all)
		w := mustOpen(t, s, lv.u, forceRebuild(o))
		for j, n := range readsOf(s.Calls(), store.KindSegment, all) {
			if n-before[j] != 1 {
				t.Errorf("%s: Open read log/%s %d times, want 1: its rebuild's try of each correct name, its listing's read of each moved file", when, all[j], n-before[j])
			}
		}
		shows(when, w)
		fo, _ := testOptions(t, "no other names fresh")
		fresh := mustOpen(t, s.folder, lv.u, fo)
		if got, want := listing(t, w), listing(t, fresh); got != want {
			t.Errorf("%s: the view's tree listing is\n%s\nwant a fresh device's\n%s", when, got, want)
		}
		fresh.Close()
		before = readsOf(s.Calls(), store.KindSegment, all)
		clock.Advance(o.Limits.FullListing + time.Minute)
		mustRefresh(t, w)
		if got := readsOf(s.Calls(), store.KindSegment, all); !slices.Equal(got, before) {
			t.Errorf("%s, the full listing read files again: %v, then %v", when, before, got)
		}
		shows(when+", after a full listing", w)
		w.Close()
	}
	names("after the restarts")
}

// TestStoppedMergeOfCopiesAtNextRefresh checks that the segments a refresh
// admitted from files under other names, and whose merge it stopped before
// their step, are merged by the next refresh, as the slice 4 plan's 3.3 has
// it for every row a refresh stopped (Vault.stopped), now that their rows
// record their correct names, where no file is (F-014; the owner's decision
// of 2026-12-13 on the plan's question Q29, (b)): until then the session
// keeps, for each such row, the name the stopped merge read it from, which
// no row records (the main Claude session's decision on finding
// stopped-merge-copy-waits-full-listing of the adversarial check of the
// design of that decision). Three segments of ten records each arrive only
// as conflict copies in the folder log/zz/, whose name is no shard name
// (F-017), so one batch of the listing holds them: the refresh whose context
// ends at its first published step merges one of them, one step, and seen/xx
// records each segment's correct name. The next refresh, ten seconds later,
// before the next full listing and with nothing changed in the folder,
// shows all three, having read each of the two not merged once more under
// its copy's name (F-019, F-021) and tried no correct name; the refresh
// after it reads none of the six names.
//
// Rules: F-019, F-021, F-014.
// Break it by: merge a row that a refresh stopped from its correct name,
// not from the name the stopped merge read it from (refreshFolder, which
// reads Vault.stopped).
func TestStoppedMergeOfCopiesAtNextRefresh(t *testing.T) {
	lv := newListingVault(t, "stopped copies")
	o, clock := testOptions(t, "stopped copies")
	var stop context.CancelFunc
	o.published = func(*Snapshot) {
		if stop != nil {
			stop()
			stop = nil
		}
	}
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	var segs [][]byte
	var tags []byte
	var copies, correct []string
	for i := range 3 {
		tag := byte(20 + i)
		var recs []format.Record
		for j := range 10 {
			recs = append(recs, folderPut(tag, byte(j+1), 1))
		}
		b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, recs...)
		name := "zz/" + wire.ObjectIDOf(b).String() + " (1).ccj"
		plantFile(t, f.Root(), "log/"+name, b)
		segs = append(segs, b)
		copies = append(copies, name)
		correct = append(correct, segName(b))
		tags = append(tags, tag)
	}
	shown := func() int {
		n := 0
		for _, tag := range tags {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
				n++
			}
		}
		return n
	}
	// readsSince returns how many times the store's calls read the files of
	// names since before, readsOf's counts.
	readsSince := func(names []string, before []int) int {
		n := 0
		for i, r := range readsOf(s.Calls(), store.KindSegment, names) {
			n += r - before[i]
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
	for _, b := range segs {
		id := wire.ObjectIDOf(b)
		if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) {
			t.Errorf("after the stopped refresh, seen/xx records the segment under %q (%v), want its correct name %q", e.Name, ok, format.SegmentPath(id))
		}
	}

	beforeCopies, beforeCorrect := readsOf(s.Calls(), store.KindSegment, copies), readsOf(s.Calls(), store.KindSegment, correct)
	clock.Advance(10 * time.Second)
	mustRefresh(t, v)
	if n := shown(); n != 3 {
		t.Errorf("the refresh after the stopped one shows %d of the 3 segments, want 3 (the plan's 3.3)", n)
	}
	if n := readsSince(copies, beforeCopies); n != 2 {
		t.Errorf("the refresh after the stopped one read the copies %d times, want 2: the two not merged, once each, where the stopped merge found them", n)
	}
	if n := readsSince(correct, beforeCorrect); n != 0 {
		t.Errorf("the refresh after the stopped one tried the segments' correct names %d times, want 0: no file is there", n)
	}
	all := slices.Concat(copies, correct)
	before := readsOf(s.Calls(), store.KindSegment, all)
	clock.Advance(10 * time.Second)
	mustRefresh(t, v)
	if n := readsSince(all, before); n != 0 {
		t.Errorf("the refresh after that read the six names %d times, want 0", n)
	}
}
