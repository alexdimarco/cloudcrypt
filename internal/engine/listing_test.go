// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of listing and identification (the slice 4 plan's 6.4, sub-step
// 6): the files of log/ and packs/ listed one shard at a time, change
// signals and the full listing, files not delivered with their back-off and
// their 24-hour report, misnamed files read by content and refused by object
// id only, and reads that fail for a while; each with its key-file case,
// which part A's reading of keys/ (refresh.go, keys.go) answers.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// errOffline is the error a test's store gives for a file whose provider
// has not fetched it yet, as an online-only file: not "not found".
var errOffline = errors.New("engine test: the provider has not fetched this file yet")

// loadTimers returns timers as this device's state of vault under root
// holds it, read without writing.
func loadTimers(tb testing.TB, root string, vault [16]byte) *state.Timers {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	t, err := d.LoadTimers()
	if err != nil {
		tb.Fatal(err)
	}
	return t
}

// firstSeenOf returns the first-seen time that t holds for the file rel of
// the vault folder, not delivered or not ready, and whether it holds one.
func firstSeenOf(t *state.Timers, rel string) (time.Time, bool) {
	for _, nd := range t.NotDelivered {
		if nd.Name == rel {
			return time.Unix(0, nd.FirstSeen).UTC(), true
		}
	}
	return time.Time{}, false
}

// misnamedIn returns t's identification of the misnamed file rel of the
// vault folder, and whether it holds one.
func misnamedIn(t *state.Timers, rel string) (state.MisnamedFile, bool) {
	for _, m := range t.Misnamed {
		if m.Name == rel {
			return m, true
		}
	}
	return state.MisnamedFile{}, false
}

// gets returns how many of calls are a Get of the file name of kind.
func gets(calls []storeCall, kind store.Kind, name string) int {
	n := 0
	for _, c := range calls {
		if c.Method == "Get" && c.Kind == kind && c.Name == name {
			n++
		}
	}
	return n
}

// shardsListed returns, sorted, the shard that each List or ListEach call
// among calls names for kind: "" for a listing of every shard at once.
func shardsListed(calls []storeCall, kind store.Kind) []string {
	var out []string
	for _, c := range calls {
		if (c.Method == "List" || c.Method == "ListEach") && c.Kind == kind {
			out = append(out, c.Name)
		}
	}
	slices.Sort(out)
	return out
}

// wantWait fails tb unless w counts count files, past of them first seen at
// least Limits.Grace ago, the oldest first seen at oldest (zero when count
// is 0).
func wantWait(tb testing.TB, when string, w WaitCount, count, past int, oldest time.Time) {
	tb.Helper()
	if w.Count != count || w.PastGrace != past || !w.Oldest.Equal(oldest) {
		tb.Fatalf("%s: Status counts %d not delivered, %d past the grace, the oldest first seen at %v; want %d, %d, at %v",
			when, w.Count, w.PastGrace, w.Oldest, count, past, oldest)
	}
}

// listingVault is the vault of a test of this file: a vault folder whose
// keys/ holds the key file of its key K1, and the password that opens it.
type listingVault struct {
	tv  *testVault
	k1  testKey
	kf0 []byte
	u   Unlocker
}

func newListingVault(t *testing.T, name string) *listingVault {
	tv := newTestVault(t, name)
	k1 := tv.newKey(0)
	const pw = "a password"
	return &listingVault{tv: tv, k1: k1, kf0: tv.keyFile(k1, 0, pw), u: Unlocker{Password: []byte(pw), VaultID: tv.ID}}
}

// open returns a session of a new vault folder whose keys/ holds the key
// file of K1 alone, opened through a recordingFolder at the fake clock's
// epoch, with the options and the clock of the session.
func (lv *listingVault) open(t *testing.T, name string) (*Vault, *recordingFolder, Options, *fakeClock) {
	t.Helper()
	o, clock := testOptions(t, name)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	t.Cleanup(func() { v.Close() })
	return v, s, o, clock
}

// TestNotDeliveredReportedAfter24h checks F-188 for the files of log/ and
// keys/ (design 5.4 and 11.3; M2-D44): a file whose name fits its pattern
// and whose bytes do not hash to it is not delivered (F-018); the device
// keeps the time it first saw it in its local state (timers), retries it
// with back-off, and reports it only once 24 hours (Limits.Grace) have
// passed since then. With the fake clock:
//   - a segment cut short at its own name is counted as not delivered from
//     its first sight (Status.Waiting.NotDelivered) and reported as past the
//     grace not at 23 hours, and at 24, also after a restart, whose Open
//     finds its first-seen time in timers. At an unchanged size and time it
//     is read again 1, 2, 4 and 8 minutes after each read, then every
//     Limits.FullListing (10 minutes), the full listing itself reading it no
//     sooner, and it is read at each refresh that finds its size or time
//     changed, which sets its wait back to 1 minute. Its first-seen time
//     goes once the file hashes to its name, and a cut-short segment's goes
//     once its name leaves log/;
//   - after the clock went back, a first-seen time ahead of it is reset to
//     now (design 6.4), and the next try, more than its wait ahead, comes at
//     once;
//   - a key file cut short at its own name is counted and reported the same
//     way, and read again when its back-off runs out although its size and
//     time stay the same (the plan's 3.2 step 1); once whole it is recorded
//     (anchors' fileGen mark), and a cut-short key file's first-seen time
//     goes once its name leaves keys/.
//
// Rules: F-188, F-018.
// Break it by: report a not-delivered file from its first sight.
func TestNotDeliveredReportedAfter24h(t *testing.T) {
	lv := newListingVault(t, "not delivered")
	backOff := []struct {
		at    time.Duration // since first sight
		reads int
	}{
		{0, 1}, {30 * time.Second, 1}, {time.Minute, 2}, {2 * time.Minute, 2}, {3 * time.Minute, 3},
		{7 * time.Minute, 4}, {10 * time.Minute, 4}, {14 * time.Minute, 4}, {15 * time.Minute, 5},
		{24 * time.Minute, 5}, {25 * time.Minute, 6},
	}

	t.Run("a segment", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "not delivered segment")
		root := s.folder.Root()
		// touch gives the shard folder a time it has not had, as a sync
		// client's rename of a temporary file into it does.
		ticks := 0
		touch := func(shard string) {
			ticks++
			setModTime(t, root, "log/"+shard, fakeEpoch.Add(time.Duration(2*ticks)*time.Second))
		}
		b := lv.tv.segment(lv.k1, 1)
		name := segName(b)
		rel, shard := "log/"+name, wire.ObjectIDOf(b).Shard()
		plantFile(t, root, rel, b[:len(b)/2])
		first := clock.Now()
		for _, step := range backOff {
			clock.Set(first.Add(step.at))
			mustRefresh(t, v)
			when := fmt.Sprintf("%v after first sight", step.at)
			wantWait(t, when, v.Status().Waiting.NotDelivered, 1, 0, first)
			if got := gets(s.Calls(), store.KindSegment, name); got != step.reads {
				t.Fatalf("%s, the segment was read %d times, want %d", when, got, step.reads)
			}
		}
		// The file grows twice, as a sync client writes into it, and its
		// shard's time changes each time, as the client's rename of a
		// temporary file changes it: each refresh reads it, though its wait
		// has not run out, and its wait is 1 minute again.
		for i, cut := range []int{len(b) * 3 / 4, len(b) - 1} {
			plantFile(t, root, rel, b[:cut])
			touch(shard)
			clock.Set(first.Add(26*time.Minute + time.Duration(i)*30*time.Second))
			mustRefresh(t, v)
			if got := gets(s.Calls(), store.KindSegment, name); got != 7+i {
				t.Fatalf("after the file grew (%d bytes), it was read %d times, want %d", cut, got, 7+i)
			}
		}
		for _, step := range []struct {
			at    time.Duration
			reads int
		}{{27 * time.Minute, 8}, {27*time.Minute + 30*time.Second, 9}} {
			clock.Set(first.Add(step.at))
			mustRefresh(t, v)
			if got := gets(s.Calls(), store.KindSegment, name); got != step.reads {
				t.Fatalf("%v after first sight, unchanged since it grew, the segment was read %d times, want %d", step.at, got, step.reads)
			}
		}

		clock.Set(first.Add(23 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "at 23 hours", v.Status().Waiting.NotDelivered, 1, 0, first)
		clock.Set(first.Add(24 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "at 24 hours", v.Status().Waiting.NotDelivered, 1, 1, first)

		v.Close()
		clock.Set(first.Add(24*time.Hour + time.Minute))
		v = mustOpen(t, s, lv.u, o)
		t.Cleanup(func() { v.Close() })
		wantWait(t, "after a restart", v.Status().Waiting.NotDelivered, 1, 1, first)
		if at, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), rel); !ok || !at.Equal(first) {
			t.Fatalf("after a restart, timers holds the first-seen time %v (%v); want %v", at, ok, first)
		}

		plantFile(t, root, rel, b)
		touch(shard)
		mustRefresh(t, v)
		wantWait(t, "once the segment hashes to its name", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), rel); ok {
			t.Error("once the segment hashes to its name, timers still holds its first-seen time")
		}

		c := lv.tv.segment(lv.k1, 2)
		cname := segName(c)
		crel, cshard := "log/"+cname, wire.ObjectIDOf(c).Shard()
		plantFile(t, root, crel, c[:10])
		touch(cshard)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		wantWait(t, "a second segment cut short", v.Status().Waiting.NotDelivered, 1, 0, clock.Now())
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(crel))); err != nil {
			t.Fatal(err)
		}
		touch(cshard)
		mustRefresh(t, v)
		wantWait(t, "once its name left log/", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), crel); ok {
			t.Error("once its name left log/, timers still holds the second segment's first-seen time")
		}
	})

	t.Run("the clock goes back", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "not delivered clock back")
		root := s.folder.Root()
		b := lv.tv.segment(lv.k1, 3)
		name := segName(b)
		rel := "log/" + name
		plantFile(t, root, rel, b[:len(b)/2])
		mustRefresh(t, v)
		wantWait(t, "at first sight", v.Status().Waiting.NotDelivered, 1, 0, fakeEpoch)
		back := fakeEpoch.Add(-time.Hour)
		clock.Set(back)
		mustRefresh(t, v)
		if got := gets(s.Calls(), store.KindSegment, name); got != 2 {
			t.Errorf("after the clock went back an hour, the segment was read %d times, want 2: its next try was more than its wait ahead", got)
		}
		wantWait(t, "after the clock went back", v.Status().Waiting.NotDelivered, 1, 0, back)
		if at, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), rel); !ok || !at.Equal(back) {
			t.Fatalf("after the clock went back, timers holds the first-seen time %v (%v); want %v", at, ok, back)
		}
		clock.Set(back.Add(23 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "23 hours after the reset", v.Status().Waiting.NotDelivered, 1, 0, back)
		clock.Set(back.Add(24 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "24 hours after the reset", v.Status().Waiting.NotDelivered, 1, 1, back)
	})

	t.Run("a key file", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "not delivered key file")
		root := s.folder.Root()
		kb := lv.tv.keyFile(lv.k1, 1, "a new password")
		kname := keyFileName(kb, 1)
		plantFile(t, root, "keys/"+kname, kb[:len(kb)/2])
		first := clock.Now()
		for _, step := range backOff {
			clock.Set(first.Add(step.at))
			mustRefresh(t, v)
			when := fmt.Sprintf("%v after first sight", step.at)
			wantWait(t, when, v.Status().Waiting.NotDelivered, 1, 0, first)
			if got := gets(s.Calls(), store.KindKey, kname); got != step.reads {
				t.Fatalf("%s, the key file was read %d times, want %d", when, got, step.reads)
			}
		}
		clock.Set(first.Add(23 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "at 23 hours", v.Status().Waiting.NotDelivered, 1, 0, first)
		clock.Set(first.Add(24 * time.Hour))
		mustRefresh(t, v)
		wantWait(t, "at 24 hours", v.Status().Waiting.NotDelivered, 1, 1, first)

		plantFile(t, root, "keys/"+kname, kb)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		wantWait(t, "once the key file hashes to its name", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		if a := loadAnchors(t, o.StateRoot, lv.tv.ID); a.MarkFileGen != 1 || len(a.Entries) != 2 {
			t.Errorf("once whole, the key file is not recorded: anchors holds the mark %d and %d entries; want 1 and 2", a.MarkFileGen, len(a.Entries))
		}

		kc := lv.tv.keyFile(lv.k1, 2, "another password")
		cname := keyFileName(kc, 2)
		plantFile(t, root, "keys/"+cname, kc[:10])
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		wantWait(t, "a second key file cut short", v.Status().Waiting.NotDelivered, 1, 0, clock.Now())
		if err := os.Remove(filepath.Join(root, "keys", cname)); err != nil {
			t.Fatal(err)
		}
		mustRefresh(t, v)
		wantWait(t, "once its name left keys/", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "keys/"+cname); ok {
			t.Error("once its name left keys/, timers still holds the second key file's first-seen time")
		}
	})
}

// TestMisnamedRefusalByObjectID checks F-162 for the files of log/ and
// keys/ (design 5.4 and 11.3; M2-D45): a file whose name does not fit its
// pattern is read by content (F-019), and a reader never remembers its
// refusal by its name, only by its object id, so it reads every refused
// misnamed file again at each full listing (Limits.FullListing), whatever
// its size and time.
//   - A conflict copy of a segment, cut short, is refused, not counted as
//     not delivered (F-018 is for names that fit), and not identified. It is
//     read again once its bytes change: at another size, when its shard is
//     listed again; and at the same size and time, not before the next full
//     listing, but at it, where its bytes, now the whole segment, are
//     identified by content (timers.Misnamed: its name, size, time and the
//     segment's object id).
//   - A copy of a key file under a conflict name, cut short, the same: its
//     bytes, at last a password change of the vault's key at the same size
//     and time as the refused bytes before them, are read at the full
//     listing and recorded (anchors' fileGen mark).
//
// Rules: F-162, F-019.
// Break it by: remember a refused misnamed file by (name, size,
// modification time).
func TestMisnamedRefusalByObjectID(t *testing.T) {
	lv := newListingVault(t, "misnamed")
	// at is each copy's modification time, set again at each change.
	at := fakeEpoch.Add(-24 * time.Hour)

	t.Run("a conflict copy of a segment", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "misnamed segment")
		root := s.folder.Root()
		b := lv.tv.segment(lv.k1, 1)
		id := wire.ObjectIDOf(b)
		cp := id.Shard() + "/" + id.String() + " (conflicted copy).ccj"
		rel, shard := "log/"+cp, "log/"+id.Shard()
		// reads refreshes the session at d past Open, and returns how often
		// the copy was read since Open.
		reads := func(d time.Duration) int {
			clock.Set(fakeEpoch.Add(d))
			mustRefresh(t, v)
			if w := v.Status().Waiting.NotDelivered; w.Count != 0 {
				t.Fatalf("%v past Open, Status counts %d files not delivered; want none, since a misnamed file is refused, never not delivered", d, w.Count)
			}
			return gets(s.Calls(), store.KindSegment, cp)
		}
		identified := func() bool {
			_, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), rel)
			return ok
		}

		plantFile(t, root, rel, b[:50])
		setModTime(t, root, rel, at)
		if got := reads(0); got != 1 || identified() {
			t.Fatalf("the cut-short copy was read %d times and identified: %v; want 1 read and a refusal", got, identified())
		}
		for i, step := range []struct {
			bytes []byte
			at    time.Duration
		}{{b[:70], time.Minute}, {make([]byte, len(b)), 2 * time.Minute}} {
			plantFile(t, root, rel, step.bytes)
			setModTime(t, root, rel, at)
			setModTime(t, root, shard, fakeEpoch.Add(time.Duration(2*(i+1))*time.Second))
			if got := reads(step.at); got != 2+i || identified() {
				t.Fatalf("at %d bytes, the copy was read %d times and identified: %v; want %d reads and a refusal", len(step.bytes), got, identified(), 2+i)
			}
		}
		// A sync client fills in the copy it made at its full size: the
		// same size and time, and its shard's time does not change.
		plantFile(t, root, rel, b)
		setModTime(t, root, rel, at)
		if got := reads(3 * time.Minute); got != 3 {
			t.Fatalf("before the full listing, the copy was read %d times, want 3: neither its size and time nor its shard's changed", got)
		}
		if got := reads(o.Limits.FullListing); got != 4 {
			t.Fatalf("at the full listing, the copy was read %d times, want 4: a refusal is never remembered by name", got)
		}
		m, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), rel)
		if !ok || m.ObjectID != id || m.Size != uint64(len(b)) || m.ModTime != at.UnixNano() {
			t.Errorf("at the full listing, timers identifies the copy as %+v (%v); want its size %d, its time %v and the segment's object id %x", m, ok, len(b), at, id)
		}
	})

	t.Run("a copy of a key file", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "misnamed key file")
		root := s.folder.Root()
		kb := lv.tv.keyFile(lv.k1, 1, "a new password")
		cp := strings.TrimSuffix(keyFileName(kb, 1), ".cck") + " (1).cck"
		rel := "keys/" + cp
		reads := func(d time.Duration) int {
			clock.Set(fakeEpoch.Add(d))
			mustRefresh(t, v)
			return gets(s.Calls(), store.KindKey, cp)
		}
		mark := func() uint64 { return loadAnchors(t, o.StateRoot, lv.tv.ID).MarkFileGen }

		plantFile(t, root, rel, kb[:40])
		setModTime(t, root, rel, at)
		if got := reads(0); got != 1 || mark() != 0 {
			t.Fatalf("the cut-short copy was read %d times and the mark is %d; want 1 read and the mark 0", got, mark())
		}
		for i, step := range []struct {
			bytes []byte
			at    time.Duration
		}{{kb[:80], time.Minute}, {make([]byte, len(kb)), 2 * time.Minute}} {
			plantFile(t, root, rel, step.bytes)
			setModTime(t, root, rel, at)
			if got := reads(step.at); got != 2+i || mark() != 0 {
				t.Fatalf("at %d bytes, the copy was read %d times and the mark is %d; want %d reads and the mark 0", len(step.bytes), got, mark(), 2+i)
			}
		}
		plantFile(t, root, rel, kb)
		setModTime(t, root, rel, at)
		if got := reads(3 * time.Minute); got != 3 {
			t.Fatalf("before the full listing, the copy was read %d times, want 3: its size and time did not change", got)
		}
		if got := reads(o.Limits.FullListing); got <= 3 || mark() != 1 {
			t.Fatalf("at the full listing, the copy was read %d times and the mark is %d; want it read again and recorded, the mark 1: a refusal is never remembered by name", got, mark())
		}
	})
}

// TestKeyFileRetriesAfterClockGoesBack checks that a clock that goes back
// puts off neither the retries of key files nor the full listing of keys/
// (design 6.4), as the listing of log/ has it (TestNotDeliveredReportedAfter24h,
// TestListingOneShardAtATime): part A's reading of keys/ (keySession) had no
// such guard for its retries and its full listing, only for first-seen times
// (sub-step 6's builder's open item, which the slice 4 plan's note of
// 2026-12-12 beside sub-step 6 records). At Open, keys/ holds the vault's
// key file, a key file cut short at its own name, which is not delivered
// (F-018), and a copy of another key file under a conflict name, cut short,
// which is refused (F-162). The clock then goes back an hour, and:
//   - the next refresh reads the cut-short key file again, its next try being
//     more than its wait ahead of now (F-188), and its first-seen time, ahead
//     of now, is reset to now, in timers and in Status, which reports it 24
//     hours after the reset and not at 23;
//   - the same refresh is a full listing of keys/, the last one being ahead of
//     now, so it reads the refused copy again, at the same size and time
//     (F-162); the next full listing comes Limits.FullListing after it, not
//     before.
//
// Both guards are in keySession.read, which keySession.reread calls, since
// the third fix round of the review of slice 4's part B1; the Break-it-by
// line named reread until finding clock-back-break-line-names-reread of
// that round's review.
//
// Rules: F-188, F-162, F-018.
// Break it by: in keySession.read, leave a next try more than its wait
// ahead of now as it is (the cut-short key file is not read again), or
// leave a last full listing ahead of now as it is (the refused copy is not
// read again).
func TestKeyFileRetriesAfterClockGoesBack(t *testing.T) {
	lv := newListingVault(t, "key file clock back")
	o, clock := testOptions(t, "key file clock back")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	cut := lv.tv.keyFile(lv.k1, 1, "a new password")
	cname := keyFileName(cut, 1)
	plantFile(t, root, "keys/"+cname, cut[:len(cut)/2])
	other := lv.tv.keyFile(lv.k1, 2, "another password")
	cp := strings.TrimSuffix(keyFileName(other, 2), ".cck") + " (1).cck"
	plantFile(t, root, "keys/"+cp, other[:40])
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	reads := func(name string) int { return gets(s.Calls(), store.KindKey, name) }
	if reads(cname) != 1 || reads(cp) != 1 {
		t.Fatalf("Open read the cut-short key file %d times and the refused copy %d times, want once each", reads(cname), reads(cp))
	}
	wantWait(t, "at Open", v.Status().Waiting.NotDelivered, 1, 0, fakeEpoch)

	back := fakeEpoch.Add(-time.Hour)
	clock.Set(back)
	mustRefresh(t, v)
	if got := reads(cname); got != 2 {
		t.Errorf("after the clock went back an hour, the cut-short key file was read %d times, want 2: its next try was more than its wait ahead of now", got)
	}
	if got := reads(cp); got != 2 {
		t.Errorf("after the clock went back an hour, the refused copy was read %d times, want 2: the last full listing of keys/ was ahead of now", got)
	}
	wantWait(t, "after the clock went back", v.Status().Waiting.NotDelivered, 1, 0, back)
	if at, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "keys/"+cname); !ok || !at.Equal(back) {
		t.Errorf("after the clock went back, timers holds the first-seen time %v (%v) of the cut-short key file; want %v", at, ok, back)
	}

	clock.Set(back.Add(o.Limits.FullListing - time.Second))
	mustRefresh(t, v)
	if got := reads(cp); got != 2 {
		t.Errorf("before the next full listing, the refused copy was read %d times, want 2", got)
	}
	clock.Set(back.Add(o.Limits.FullListing))
	mustRefresh(t, v)
	if got := reads(cp); got != 3 {
		t.Errorf("at the next full listing, the refused copy was read %d times, want 3", got)
	}

	clock.Set(back.Add(23 * time.Hour))
	mustRefresh(t, v)
	wantWait(t, "23 hours after the reset", v.Status().Waiting.NotDelivered, 1, 0, back)
	clock.Set(back.Add(24 * time.Hour))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the reset", v.Status().Waiting.NotDelivered, 1, 1, back)
}

// TestReadErrorIsNotReady checks that a file that cannot be read now, as an
// online-only file whose provider has not fetched it yet, is "not ready":
// treated as a file not delivered, retried, and never refused as damaged
// (design 5.4, "Read errors", and 7.3; F-018, F-023). The test's store fails
// each Get of the files for a while with an error other than "not found":
//   - a segment at its own name and a conflict copy of another segment are
//     each counted as not delivered while the error lasts, with first-seen
//     times in timers, and read again when their back-off runs out; once the
//     error has ended, their next reads deliver them: neither is counted any
//     more, timers holds no first-seen time for either, and the copy is
//     identified by content (timers.Misnamed);
//   - a key file at its own name, a password change of the vault's key, is
//     counted the same way while the error lasts, and once it has ended the
//     key file is read and recorded (anchors' fileGen mark).
//
// Rules: F-018, F-023.
// Break it by: class a Get error other than "not found" as malformed.
func TestReadErrorIsNotReady(t *testing.T) {
	lv := newListingVault(t, "not ready")

	t.Run("a segment and a conflict copy", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "not ready segments")
		root := s.folder.Root()
		b, c := lv.tv.segment(lv.k1, 1), lv.tv.segment(lv.k1, 2)
		cid := wire.ObjectIDOf(c)
		names := []string{segName(b), cid.Shard() + "/" + cid.String() + " (1).ccj"}
		plantFile(t, root, "log/"+names[0], b)
		plantFile(t, root, "log/"+names[1], c)
		s.failCalls(func(call storeCall) error {
			if call.Method == "Get" && call.Kind == store.KindSegment && slices.Contains(names, call.Name) {
				return errOffline
			}
			return nil
		})
		mustRefresh(t, v)
		first := clock.Now()
		wantWait(t, "while the reads fail", v.Status().Waiting.NotDelivered, 2, 0, first)
		tm := loadTimers(t, o.StateRoot, lv.tv.ID)
		for _, n := range names {
			if _, ok := firstSeenOf(tm, "log/"+n); !ok {
				t.Errorf("while the reads fail, timers holds no first-seen time for %s", n)
			}
		}
		if _, ok := misnamedIn(tm, "log/"+names[1]); ok {
			t.Error("the copy is identified though no read of it succeeded")
		}
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		wantWait(t, "a minute later", v.Status().Waiting.NotDelivered, 2, 0, first)
		for _, n := range names {
			if got := gets(s.Calls(), store.KindSegment, n); got != 2 {
				t.Errorf("a minute later, %s was read %d times, want 2", n, got)
			}
		}

		s.failCalls(nil)
		clock.Advance(2 * time.Minute)
		mustRefresh(t, v)
		wantWait(t, "once the error ended", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		tm = loadTimers(t, o.StateRoot, lv.tv.ID)
		for _, n := range names {
			if got := gets(s.Calls(), store.KindSegment, n); got != 3 {
				t.Errorf("once the error ended, %s was read %d times, want 3", n, got)
			}
			if _, ok := firstSeenOf(tm, "log/"+n); ok {
				t.Errorf("once the error ended, timers still holds a first-seen time for %s", n)
			}
		}
		if m, ok := misnamedIn(tm, "log/"+names[1]); !ok || m.ObjectID != cid {
			t.Errorf("once the error ended, timers identifies the copy as %x (%v); want %x", m.ObjectID, ok, cid)
		}
	})

	t.Run("a key file", func(t *testing.T) {
		v, s, o, clock := lv.open(t, "not ready key file")
		root := s.folder.Root()
		kb := lv.tv.keyFile(lv.k1, 1, "a new password")
		kname := keyFileName(kb, 1)
		plantFile(t, root, "keys/"+kname, kb)
		s.failCalls(func(call storeCall) error {
			if call.Method == "Get" && call.Kind == store.KindKey && call.Name == kname {
				return errOffline
			}
			return nil
		})
		mustRefresh(t, v)
		first := clock.Now()
		wantWait(t, "while the reads fail", v.Status().Waiting.NotDelivered, 1, 0, first)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		wantWait(t, "a minute later", v.Status().Waiting.NotDelivered, 1, 0, first)
		if got := gets(s.Calls(), store.KindKey, kname); got != 2 {
			t.Errorf("a minute later, the key file was read %d times, want 2", got)
		}
		if a := loadAnchors(t, o.StateRoot, lv.tv.ID); a.MarkFileGen != 0 {
			t.Errorf("while its reads fail, the key file is recorded: the mark is %d, want 0", a.MarkFileGen)
		}

		s.failCalls(nil)
		clock.Advance(2 * time.Minute)
		mustRefresh(t, v)
		wantWait(t, "once the error ended", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
		if a := loadAnchors(t, o.StateRoot, lv.tv.ID); a.MarkFileGen != 1 || len(a.Entries) != 2 {
			t.Errorf("once the error ended, anchors holds the mark %d and %d entries; want the key file recorded, the mark 1 and 2 entries", a.MarkFileGen, len(a.Entries))
		}
	})
}

// TestListingOneShardAtATime checks how a session lists log/ and packs/
// (design 5.4; layout condition LR-18; the slice 4 plan's 3.2 step 2): one
// shard folder at a time, each by its name, never the whole folder at once,
// so a listing holds about one shard's files. The shard names are the ones
// store.ShardTimer gives at each listing, so every folder that F-017 makes a
// shard folder is listed, and a file in a shard folder named AB, which no
// correct name has, is read by content and identified (F-019;
// timers.Misnamed), as is a conflict copy new in a shard of log/; the
// listing does not read either again while its name, size and time stay
// the same within a session (design 5.4). Across a restart, the second Open
// takes the tree from the cache that the first refresh after the first
// Open wrote, that Open having rebuilt the tree (the plan's 3.4; LR-10): the
// file of AB/, whose segment the cache holds, is not read again, its
// identification kept (timers.Misnamed), so after the restart it has been
// read once; the conflict copy, which arrived after that write, its merge
// writing no cache (the policy's 2,000 segments after a refresh and 200 at
// Close not reached), is read once more by the second Open's listing, since
// its segment's row is not in the cache and no file is at the correct name
// it records (the plan's question Q29, (b)), so after the restart it has
// been read twice; the tree holds both (the main Claude session's decision
// C7 of 2026-12-14, the owner told: before the cache, each was read twice,
// the second Open's rebuild finding no file at the correct name its row
// records and its listing reading the misnamed file again). Open
// lists every shard of both; a refresh lists
// only the shards whose time changed; every Limits.FullListing, and after
// the clock went back, every shard again. A store that lists in batches
// (store.BatchLister) is asked with ListEach, one that does not with List.
// A store without ShardTimer, which cannot name its shards, gets one listing
// of every shard of each kind at each refresh.
//
// Rules: F-017, F-019.
// Break it by: make the full listing one List(kind, "") call.
func TestListingOneShardAtATime(t *testing.T) {
	lv := newListingVault(t, "listing")
	segs := [][]byte{lv.tv.segment(lv.k1, 1), lv.tv.segment(lv.k1, 2)}
	odd, late := lv.tv.segment(lv.k1, 3), lv.tv.segment(lv.k1, 4)
	oddName := "AB/" + wire.ObjectIDOf(odd).String() + ".ccj"
	// Packs are listed by name and size only (design 5.4.1), so any bytes
	// stand for one.
	packs := [][]byte{[]byte("the first pack's bytes"), []byte("the second pack's bytes")}
	latePack := []byte("a later pack's bytes")
	shardOf := func(b []byte) string { return wire.ObjectIDOf(b).Shard() }
	segShards := []string{shardOf(segs[0]), shardOf(segs[1])}
	packShards := []string{shardOf(packs[0]), shardOf(packs[1])}
	if slices.ContainsFunc(segShards, func(s string) bool { return strings.EqualFold(s, "ab") }) ||
		segShards[0] == segShards[1] || packShards[0] == packShards[1] {
		t.Fatalf("the test's files fall in the shards %q of log/ and %q of packs/; it needs two of each, none ab, beside AB", segShards, packShards)
	}
	segShards = append(segShards, "AB")
	slices.Sort(segShards)
	slices.Sort(packShards)
	lateName := shardOf(segs[0]) + "/" + wire.ObjectIDOf(late).String() + " (1).ccj"
	latePackName := shardOf(packs[1]) + "/" + wire.ObjectIDOf(latePack).String() + ".ccp"

	// folder returns a new vault folder with K1's key file, the two
	// segments at their names, the third in AB/, and the two packs.
	folder := func(t *testing.T) *store.Folder {
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		for _, b := range segs {
			plantFile(t, f.Root(), "log/"+segName(b), b)
		}
		plantFile(t, f.Root(), "log/"+oddName, odd)
		for _, p := range packs {
			plantFile(t, f.Root(), "packs/"+shardOf(p)+"/"+wire.ObjectIDOf(p).String()+".ccp", p)
		}
		return f
	}
	identified := func(t *testing.T, o Options, name string, b []byte) {
		t.Helper()
		if m, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+name); !ok || m.ObjectID != wire.ObjectIDOf(b) {
			t.Errorf("timers identifies log/%s as %x (%v); want %x, read by content", name, m.ObjectID, ok, wire.ObjectIDOf(b))
		}
	}

	for _, c := range []struct {
		name, method string
		wrap         func(*store.Folder) recorder
	}{
		{"in batches", "ListEach", func(f *store.Folder) recorder { return newRecordingFolder(f) }},
		{"with List", "List", func(f *store.Folder) recorder { return newShardStore(f) }},
	} {
		t.Run("shard by shard, "+c.name, func(t *testing.T) {
			o, clock := testOptions(t, "listing shards "+c.name)
			f := folder(t)
			root := f.Root()
			s := c.wrap(f)
			seen := 0
			// listed returns the shards of log/ and of packs/ that the calls
			// since the last call of listed listed, checking that each call
			// was of the store's way of listing.
			listed := func() (segShards, packShards []string) {
				t.Helper()
				calls := s.Calls()
				since := calls[seen:]
				seen = len(calls)
				for _, call := range since {
					if (call.Method == "List" || call.Method == "ListEach") && call.Kind != store.KindKey && call.Method != c.method {
						t.Errorf("the store was asked %s(%v, %q); want %s", call.Method, call.Kind, call.Name, c.method)
					}
				}
				return shardsListed(since, store.KindSegment), shardsListed(since, store.KindPack)
			}
			want := func(when string, segs, packs []string) {
				t.Helper()
				gotSegs, gotPacks := listed()
				if !slices.Equal(gotSegs, segs) || !slices.Equal(gotPacks, packs) {
					t.Fatalf("%s, the shards listed are %q of log/ and %q of packs/; want %q and %q", when, gotSegs, gotPacks, segs, packs)
				}
			}

			v := mustOpen(t, s, lv.u, o)
			t.Cleanup(func() { v.Close() })
			want("at Open", segShards, packShards)
			if got := gets(s.Calls(), store.KindSegment, oddName); got != 1 {
				t.Errorf("at Open, the file of AB/ was read %d times, want 1", got)
			}
			identified(t, o, oddName, odd)

			clock.Advance(time.Minute)
			mustRefresh(t, v)
			want("with no shard's time changed", nil, nil)

			plantFile(t, root, "log/"+lateName, late)
			setModTime(t, root, "log/"+shardOf(segs[0]), fakeEpoch.Add(2*time.Second))
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			want("with a file new in one shard of log/", []string{shardOf(segs[0])}, nil)
			identified(t, o, lateName, late)

			plantFile(t, root, "packs/"+latePackName, latePack)
			setModTime(t, root, "packs/"+shardOf(packs[1]), fakeEpoch.Add(4*time.Second))
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			want("with a file new in one shard of packs/", nil, []string{shardOf(packs[1])})

			clock.Set(fakeEpoch.Add(o.Limits.FullListing))
			mustRefresh(t, v)
			want("at the full listing", segShards, packShards)
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			want("a minute after the full listing", nil, nil)

			clock.Set(fakeEpoch.Add(o.Limits.FullListing - time.Hour))
			mustRefresh(t, v)
			want("after the clock went back", segShards, packShards)

			// The misnamed files' identifications are kept by name, size and
			// time, across a restart too. The second Open takes the tree from
			// the cache, which holds the segment of AB/'s file, not read
			// again, and not the conflict copy's, which merged after the
			// cache was written: the catch-up finds no file at its correct
			// name, and the listing reads the copy again to merge it. The
			// tree holds the folder each segment puts (testVault.segment).
			v.Close()
			v = mustOpen(t, s, lv.u, o)
			want("at a second Open", segShards, packShards)
			for _, c := range []struct {
				name  string
				tag   byte
				reads int
				why   string
			}{
				{oddName, 3, 1, "by the first Open's listing, the second Open taking its segment from the cache"},
				{lateName, 4, 2, "by the listing it arrived in, and by the second Open's listing, the cache predating its merge"},
			} {
				if got := gets(s.Calls(), store.KindSegment, c.name); got != c.reads {
					t.Errorf("after three full listings and a restart, log/%s was read %d times, want %d: %s", c.name, got, c.reads, c.why)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{c.tag, 1}); !ok {
					t.Errorf("after a restart, the tree does not hold the folder that log/%s puts", c.name)
				}
			}
		})
	}

	for _, c := range []struct {
		name, method string
		wrap         func(*store.Folder) recorder
	}{
		{"with List", "List", func(f *store.Folder) recorder { return newRecordingStore(f) }},
		{"in batches", "ListEach", func(f *store.Folder) recorder { return newBatchStore(f) }},
	} {
		t.Run("without shard times, "+c.name, func(t *testing.T) {
			o, clock := testOptions(t, "listing whole "+c.name)
			s := c.wrap(folder(t))
			seen := 0
			// check checks the listings of the calls since its last call.
			check := func(when string) {
				t.Helper()
				all := s.Calls()
				calls := all[seen:]
				seen = len(all)
				if gs, ps := shardsListed(calls, store.KindSegment), shardsListed(calls, store.KindPack); !slices.Equal(gs, []string{""}) || !slices.Equal(ps, []string{""}) {
					t.Fatalf("%s, the listings were of %q of log/ and %q of packs/; want one listing of every shard of each", when, gs, ps)
				}
				for _, call := range calls {
					if (call.Method == "List" || call.Method == "ListEach") && call.Method != c.method {
						t.Errorf("%s, the store was asked %s(%v, %q); want %s", when, call.Method, call.Kind, call.Name, c.method)
					}
				}
			}
			v := mustOpen(t, s, lv.u, o)
			defer v.Close()
			check("at Open")
			identified(t, o, oddName, odd)
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			check("at a refresh")
			if got := gets(s.Calls(), store.KindSegment, oddName); got != 1 {
				t.Errorf("after two listings, the file of AB/ was read %d times, want 1", got)
			}
		})
	}
}

// errUnlistable is the error a test's store gives for a shard folder it
// cannot list now, as one whose permissions deny reading for a while.
var errUnlistable = errors.New("engine test: the shard folder cannot be listed now")

// TestUnlistableShardFolderNotReady checks that a shard folder of log/ or
// packs/ that the store cannot list now is not ready, as a file that cannot
// be read now is, and never stops Open or a refresh (design 5.4, "Read
// errors", with its note of 2026-12-12; F-023), as the main Claude session
// decided on finding unlistable-shard-folder-stops-open of the review of
// slice 4's part B1, which the owner will confirm. A store wrapper fails
// the listing of the shard folders log/zz and packs/zz (F-017 makes any
// folder directly inside log/ or packs/ a shard folder); the review made
// such a folder with permissions that deny reading, which differ by system
// and which root ignores.
//   - log/zz holds a segment of the vault under a name that does not fit it,
//     read by content (F-019), merged and identified while zz could be
//     listed; its row records its correct name (F-014; the plan's question
//     Q29, (b), as the owner decided on 2026-12-13). Once zz cannot be
//     listed, a full listing succeeds and the view still shows the segment's
//     folder; and nothing in zz counts as gone: timers keeps the file's
//     identification. A conflict copy of the segment beside its correct name
//     is listed too, which the Open after a restart, whose rebuild finds no
//     file at the correct name, merges, so that Open's view shows the
//     segment while zz cannot be listed; that Open is made to rebuild the
//     tree (forceRebuild; decision C7), since an Open that takes the cache
//     keeps the segment from it.
//   - Status.Waiting.NotDelivered counts each of the two folders from the
//     first listing that could not list it, and timers keeps that first-seen
//     time: a restart, whose Open succeeds, keeps it, and F-188's report
//     comes 24 hours after it, not at 23.
//   - Each folder is tried again 1, 2, 4 and 8 minutes after each try at
//     the same folder time, a full listing not trying it sooner, and at
//     once when its time changes, after which its wait is 1 minute again.
//   - Once the folder can be listed, its next try lists it, and the count
//     and the first-seen times go.
//   - A failure of store.ShardTimer.ShardTimes, the listing of log/ itself,
//     still fails the refresh.
//   - The far case (unlistableFarFolder; finding
//     far-unlistable-folder-hides-seen-rows of the second fix round of the
//     review of slice 4's part B1, as the owner's decision on question Q29,
//     its option (b), changes it): a renamed shard folder that holds the
//     files of seen segments, behind a folder that takes the whole budget of
//     folders, is past that budget, since no folder is kept for the seen
//     set's rows: Open succeeds, Status counts the folder past the budget,
//     it is tried again only at full listings, and once it can be listed and
//     its files read, the next full listing lists it and the segments merge.
//     While it cannot be listed, the view lacks the segments and nothing
//     counts them as not delivered, which the test asserts: the residual
//     that Q29 records, which sub-step 8's per-row clock (the owner's answer
//     (a) to question Q31) is to cover, so that the change that covers it
//     changes these checks by name. That clock covers it for the sentinel's
//     24 hours, which the far case of TestSentinelGraceForUndeliveredSeenSegment
//     checks; these checks, of what Status counts per file and folder, are
//     unchanged, no decision naming their change.
//   - The hand-off case (unlistableFolderHandOff; finding
//     not-ready-folder-clock-restarts-at-its-files of the third fix round of
//     the review of slice 4's part B1, whose hand-off the main Claude
//     session's decision D2 of 2026-12-14 removed under the owner's choice
//     (a) on question Q31 of the slice 4 plan's section 8): a shard folder
//     that holds the files of seen segments under names that do not fit
//     them, a sync client's renamed copy of their shard folder, whose files
//     this device read and identified (timers.Misnamed), cannot be listed nor
//     its files read, and later can be listed while its files still cannot
//     be read, a file that no row records and this device never saw having
//     landed in it just before. Each file keeps the first-seen time of the
//     listing that first found it not ready, 23 hours 11 minutes after the
//     folder's, as F-188 says, so Status counts none of them past the grace
//     24 hours after the folder's first-seen time, and each 24 hours after
//     that listing; the seen segments' rows keep the first-missing time of
//     the folder's first failed listing (sentinel/xx), so the view is not
//     report-only at that listing and is report-only, listing the three seen
//     segments, 24 hours after the folder's first-seen time (F-222's grace);
//     the files keep their times once the folder cannot be listed again, and
//     once they can be read the segments merge and the count goes.
//   - The restart case (unlistableFolderRestart; finding
//     clock-restarts-at-restart-while-folder-unlisted, and the owner's
//     decision on question Q31): the files of three seen segments in one
//     shard folder cannot be read, each counted from the listing that first
//     found it not ready; 20 hours on the folder cannot be listed either, and
//     the device restarts while it cannot. timers keeps each file's
//     first-seen time across the restart, the local state F-188 names, and
//     once the folder can be listed while the files still cannot be read,
//     each keeps its own time, the earlier, not the folder's, so Status
//     counts them past the grace 24 hours after they were first seen.
//   - The new-file case (unlistableFolderNewFile; finding
//     handoff-reports-new-file-at-once, and the owner's decision on question
//     Q31): a shard folder holding three seen segments' files cannot be
//     listed nor its files read for 30 hours, across a restart, after which
//     the view is report-only, listing the three, their rows' first-missing
//     times kept from the folder's first failed listing; then it can, two of
//     those files are read and merge, and the third, at its segment's
//     correct name, cannot be read, nor a file that this device never saw,
//     which landed in the folder, nor a copy of a segment under a key it does
//     not hold, which it identified there before (F-187). Each of the three
//     files takes the first-seen time of the listing that first found it not
//     ready, not the folder's, so Status counts them past the grace only 24
//     hours after that listing; the third seen segment's row keeps its
//     first-missing time, so the view stays report-only, listing it alone.
//   - The partial-listing case (unlistableFolderPartial; finding
//     own-time-choice-unpinned-partial-listing of the adversarial check of
//     the design of the owner's decision on question Q31): the store's
//     listing of a shard folder that was not ready hands over a file that
//     this device never saw, not ready, and then fails; the file takes a
//     first-seen time of its own, and keeps it, not the folder's earlier one,
//     once the folder is listed whole, so Status counts it past the grace
//     only 24 hours after it was first seen.
//   - The gone-row case (unlistableFolderGoneRow; finding
//     prototype-wording-and-gone-rows of the same check): the files of a
//     segment that accepting the folder dropped, whose row is kept gone
//     (M2R-8) and never counts for the sentinel, at its correct name and a
//     conflict copy that this device identified, are found not ready once
//     their shard folder can be listed again after 30 hours; each takes a
//     first-seen time of its own, not the folder's, as every file does.
//   - The partial-listing-at-Open case (unlistableFolderPartialAtOpen;
//     finding partial-listing-at-open-keeps-open-time-for-seen-file of the
//     review of the build of the owner's decision on question Q31): a seen
//     segment's file at its correct name cannot be read nor its shard folder
//     listed, and the device restarts 20 hours on; the Open's listing of the
//     folder hands the file over and then fails. The file takes the Open's
//     time and keeps it once the folder is listed whole, so Status counts it
//     past the grace 24 hours after the Open; its row keeps the
//     first-missing time of the folder's first failed listing, so the view
//     is not report-only an hour after the Open and is report-only, listing
//     the segment, 24 hours after the folder's first-seen time; once the
//     file can be read, its segment merges and the count goes.
//
// So each file keeps its own F-188 time, and a seen segment's 24 hours run
// from its row's first-missing time (F-222; the plan's sub-step 8).
//
// In the far, hand-off, restart, new-file and partial-listing-at-Open
// cases, each Open after the first is made to rebuild the tree, the cache
// written under other Unicode tables (forceRebuild), every assertion
// unchanged (the main Claude session's decision C7 of 2026-12-14, the cases
// designed on sub-step 8 as built, finding unlistable-folder-test-undesigned
// of the check of the design of sub-steps 9 and 10): their checks rest on
// the rebuild, which cannot read a seen segment whose file or shard folder
// cannot be read now, so that its row is unmerged, its view lacks the
// segment, and its listing reads the file, which F-188 then counts. An
// Open that takes the cache keeps such a segment in its tree, shown, and
// does not read a file listed at the size and time its row records, which
// TestCacheKeepsMergedSegments checks for a shard folder that cannot be
// listed.
//
// Rules: F-188, F-023, F-017, F-014.
// Break it by: stop the listing with the store's error when a shard folder
// cannot be listed; or list a shard folder past the budget of folders at no
// listing (the far case fails); or give a seen segment's file found in a
// shard folder that was not ready the folder's first-seen time when that is
// earlier (lister.arrive; the hand-off, new-file and partial-listing-at-Open
// cases fail); or give every file found in such a folder the folder's time
// when that is earlier (lister.arrive; the hand-off, new-file,
// partial-listing, gone-row and partial-listing-at-Open cases fail); or keep
// in a new session only the first-seen times of the files its listings
// reach (newListSession; the restart case fails); or give a file that has a
// first-seen time the folder's in its place (lister.arrive; the restart,
// partial-listing and partial-listing-at-Open cases fail); or start a seen
// row's first-missing time again at each Open (newSentinel; the new-file and
// partial-listing-at-Open cases fail).
func TestUnlistableShardFolderNotReady(t *testing.T) {
	lv := newListingVault(t, "unlistable shard")
	o, clock := testOptions(t, "unlistable shard")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	b := lv.tv.segmentOf(lv.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	id := wire.ObjectIDOf(b)
	odd := "log/zz/" + id.String() + ".ccj"
	plantFile(t, root, odd, b)
	plantFile(t, root, "packs/zz/"+wire.ObjectIDOf([]byte("a pack")).String()+".ccp", []byte("a pack"))
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	if _, ok := v.Snapshot().Node(format.NodeID{3, 1}); !ok {
		t.Fatal("while zz could be listed, the segment in it did not merge")
	}
	if _, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), odd); !ok {
		t.Fatal("while zz could be listed, timers does not identify the segment in it")
	}

	folders := []string{"log/zz/", "packs/zz/"}
	s.failCalls(func(c storeCall) error {
		if (c.Method == "List" || c.Method == "ListEach") && c.Kind != store.KindKey && c.Name == "zz" {
			return errUnlistable
		}
		return nil
	})
	// tries returns how many times the store was asked to list a folder zz,
	// of either kind, since the last call of tries.
	seen := len(s.Calls())
	tries := func() int {
		calls := s.Calls()
		n := 0
		for _, c := range calls[seen:] {
			if (c.Method == "List" || c.Method == "ListEach") && c.Name == "zz" {
				n++
			}
		}
		seen = len(calls)
		return n
	}
	plantFile(t, root, "log/"+conflictCopyName(b), b)
	clock.Advance(o.Limits.FullListing)
	first := clock.Now()
	mustRefresh(t, v)
	if n := tries(); n != 2 {
		t.Fatalf("the full listing tried to list the folders zz %d times, want 2", n)
	}
	wantWait(t, "once zz cannot be listed", v.Status().Waiting.NotDelivered, 2, 0, first)
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, name := range folders {
		if got, ok := firstSeenOf(tm, name); !ok || !got.Equal(first) {
			t.Errorf("timers gives %s the first-seen time %v (%v), want %v", name, got, ok, first)
		}
	}
	if _, ok := misnamedIn(tm, odd); !ok {
		t.Error("timers dropped the identification of a file in a shard folder that was not listed")
	}
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) {
		t.Errorf("the segment's row records the name %q (%v), want its correct name %q", e.Name, ok, format.SegmentPath(id))
	}
	if _, ok := v.Snapshot().Node(format.NodeID{3, 1}); !ok {
		t.Error("once zz cannot be listed, the view lacks the folder of the segment in it")
	}

	// The back-off of design 5.4, from the first failed listing: tries at 1,
	// 3, 7 and 15 minutes, the full listing at 10 minutes not trying sooner.
	for _, step := range []struct {
		at    time.Duration
		tries int
	}{
		{30 * time.Second, 0}, {time.Minute, 2}, {2 * time.Minute, 0}, {3 * time.Minute, 2},
		{5 * time.Minute, 0}, {7 * time.Minute, 2}, {o.Limits.FullListing, 0}, {15 * time.Minute, 2},
	} {
		clock.Set(first.Add(step.at))
		mustRefresh(t, v)
		if n := tries(); n != step.tries {
			t.Fatalf("%v after the first failed listing, the refresh tried to list the folders zz %d times, want %d (design 5.4's back-off)", step.at, n, step.tries)
		}
	}
	// A time that changes is tried at once, and the wait is 1 minute again.
	setModTime(t, root, "log/zz", fakeEpoch.Add(2*time.Second))
	clock.Set(first.Add(16 * time.Minute))
	mustRefresh(t, v)
	if n := tries(); n != 1 {
		t.Errorf("once log/zz's time changed, the refresh tried to list it %d times, want 1", n)
	}
	clock.Set(first.Add(17 * time.Minute))
	mustRefresh(t, v)
	if n := tries(); n != 1 {
		t.Errorf("a minute after log/zz's time changed, the refresh tried to list it %d times, want 1", n)
	}

	// A restart while zz cannot be listed, its Open made to rebuild the
	// tree (forceRebuild), whose rebuild finds no file at the segment's
	// correct name: Open succeeds, merges the conflict copy, and keeps the
	// first-seen times, and F-188's report comes 24 hours after them.
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	wantWait(t, "after a restart", v.Status().Waiting.NotDelivered, 2, 0, first)
	if _, ok := v.Snapshot().Node(format.NodeID{3, 1}); !ok {
		t.Error("after a restart, the view lacks the folder of the segment in zz")
	}
	clock.Set(first.Add(o.Limits.Grace - time.Hour))
	mustRefresh(t, v)
	wantWait(t, "at 23 hours", v.Status().Waiting.NotDelivered, 2, 0, first)
	clock.Set(first.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "at 24 hours", v.Status().Waiting.NotDelivered, 2, 2, first)

	// A failure to list log/ itself still fails the refresh.
	s.failCalls(func(c storeCall) error {
		if c.Method == "ShardTimes" && c.Kind == store.KindSegment {
			return errUnlistable
		}
		return nil
	})
	clock.Set(first.Add(o.Limits.Grace + time.Minute))
	if _, err := v.Refresh(t.Context()); !errors.Is(err, errUnlistable) {
		t.Errorf("a refresh whose listing of log/ itself fails gives %v, want the store's error", err)
	}

	// Once zz can be listed, its next try lists it.
	s.failCalls(nil)
	tries()
	clock.Set(first.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if n := tries(); n != 2 {
		t.Errorf("once zz can be listed, the refresh at its next try listed the folders zz %d times, want 2", n)
	}
	wantWait(t, "once zz can be listed", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
	tm = loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, name := range folders {
		if _, ok := firstSeenOf(tm, name); ok {
			t.Errorf("once zz can be listed, timers still holds a first-seen time for %s", name)
		}
	}

	// The far case, ported from the scratch test of finding
	// far-unlistable-folder-hides-seen-rows of the second fix round of the
	// review of slice 4's part B1: a renamed folder that holds seen
	// segments' files, behind a folder that takes the whole budget of
	// folders.
	t.Run("a folder past the budget of folders that holds seen segments' files", func(t *testing.T) {
		unlistableFarFolder(t, lv)
	})
	// The hand-off case, ported from the scratch test of finding
	// not-ready-folder-clock-restarts-at-its-files of the third fix round of
	// the review of slice 4's part B1.
	t.Run("a folder listed again while its files cannot be read", func(t *testing.T) {
		unlistableFolderHandOff(t, lv)
	})
	// The restart and new-file cases, ported from the scratch tests of
	// findings clock-restarts-at-restart-while-folder-unlisted and
	// handoff-reports-new-file-at-once of the review of the third fix round
	// of the review of slice 4's part B1; the partial-listing and gone-row
	// cases, from the adversarial check of the design of the owner's
	// decision on question Q31.
	t.Run("a restart while a folder cannot be listed", func(t *testing.T) {
		unlistableFolderRestart(t, lv)
	})
	t.Run("a file new to the device in a folder listed again", func(t *testing.T) {
		unlistableFolderNewFile(t, lv)
	})
	t.Run("a listing of a folder that was not ready failing part way", func(t *testing.T) {
		unlistableFolderPartial(t, lv)
	})
	t.Run("a gone row's files in a folder listed again", func(t *testing.T) {
		unlistableFolderGoneRow(t, lv)
	})
	// The partial-listing-at-Open case, from the review of the build of the
	// owner's decision on question Q31.
	t.Run("a seen segment's file handed over by an Open whose listing fails part way", func(t *testing.T) {
		unlistableFolderPartialAtOpen(t, lv)
	})
}

// unlistableFolderHandOff is the hand-off case of
// TestUnlistableShardFolderNotReady (finding
// not-ready-folder-clock-restarts-at-its-files): three segments of the
// vault merge from one shard folder, two of them under names that do not fit
// it (F-019); a sync client renames the folder "<xx> (1)" while the device
// is off, and the next Open reads its files by content and merges them
// (F-021), each row recording its segment's correct name (the slice 4
// plan's question Q29, (b)) and timers identifying each file there
// (timers.Misnamed). The folder then can no longer be listed nor its files
// read; 23 hours on, a file that no row records and this device never saw
// lands in it, and the folder can be listed again while its files still
// cannot be read, as online-only placeholders or a writer's permissions
// give.
func unlistableFolderHandOff(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard hand-off")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var segs [][]byte
	for tag := byte(1); tag <= 3; tag++ {
		segs = append(segs, lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)))
	}
	shard := wire.ObjectIDOf(segs[0]).Shard()
	for _, b := range segs {
		plantFile(t, root, "log/"+shard+"/"+wire.ObjectIDOf(b).String()+".ccj", b)
	}
	renamed := shard + " (1)"
	s := newRecordingFolder(f)
	// shows returns how many of the folders of tags 1 to n the view of v
	// shows.
	shows := func(v *Vault, n byte) int {
		k := 0
		for tag := byte(1); tag <= n; tag++ {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
				k++
			}
		}
		return k
	}
	v := mustOpen(t, s, lv.u, o)
	v.Close()
	renameFile(t, root, "log/"+shard, "log/"+renamed)
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	if n := shows(v, 3); n != 3 {
		t.Fatalf("after %s/ was renamed, Open shows %d of the 3 folders, want 3", shard, n)
	}
	v.Close()
	var files []string
	for _, b := range segs {
		id := wire.ObjectIDOf(b)
		if e, _ := recordedEntry(t, o.StateRoot, lv.tv.ID, id); e.Name != format.SegmentPath(id) {
			t.Fatalf("a row records %q, want its correct name %q", e.Name, format.SegmentPath(id))
		}
		files = append(files, "log/"+renamed+"/"+id.String()+".ccj")
	}

	var unlistable, unreadable atomic.Bool
	unlistable.Store(true)
	unreadable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == renamed,
			unreadable.Load() && c.Method == "Get" && strings.HasPrefix(c.Name, renamed+"/"):
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer func() { v.Close() }()
	wantWait(t, "once the renamed folder cannot be listed", v.Status().Waiting.NotDelivered, 1, 0, first)
	clock.Set(first.Add(o.Limits.Grace - time.Hour))
	mustRefresh(t, v)
	wantWait(t, "at 23 hours", v.Status().Waiting.NotDelivered, 1, 0, first)

	// A file that no row records and this device never saw, a segment of the
	// vault, lands in the folder, which can then be listed while its files
	// still cannot be read.
	b4 := lv.tv.segmentOf(lv.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
	late := "log/" + renamed + "/" + wire.ObjectIDOf(b4).String() + ".ccj"
	plantFile(t, root, late, b4)
	unlistable.Store(false)
	listed := first.Add(o.Limits.Grace - time.Hour + o.Limits.FullListing + time.Minute)
	clock.Set(listed)
	mustRefresh(t, v)
	if n := shows(v, 4); n != 0 {
		t.Errorf("while the files of log/%s/ cannot be read, the view shows %d of their 4 folders, want none: a rebuild cannot read them", renamed, n)
	}
	wantWait(t, "once the folder can be listed and its files cannot be read", v.Status().Waiting.NotDelivered, len(files)+1, 0, listed)
	wantReportOnly(t, v, "once the folder can be listed and its files cannot be read", false, 0)
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, name := range files {
		if got, ok := firstSeenOf(tm, name); !ok || !got.Equal(listed) {
			t.Errorf("timers gives %s the first-seen time %v (%v), want the one of the listing that first found it not ready, %v: F-188 counts from when the device first saw the file, the seen segments' 24 hours running from their rows' first-missing times", name, got, ok, listed)
		}
	}
	for _, b := range segs {
		if got, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); !ok || !got.Equal(first) {
			t.Errorf("state gives the row of %v the first-missing time %v (%v), want the folder's first failed listing, %v", wire.ObjectIDOf(b), got, ok, first)
		}
	}
	if got, ok := firstSeenOf(tm, late); !ok || !got.Equal(listed) {
		t.Errorf("timers gives %s, which this device never saw before, the first-seen time %v (%v), want the one of the listing that first listed it, %v, not the folder's: F-188 counts from when the device first saw the file", late, got, ok, listed)
	}
	if _, ok := firstSeenOf(tm, "log/"+renamed+"/"); ok {
		t.Errorf("once log/%s/ can be listed, timers still holds a first-seen time for it", renamed)
	}
	clock.Set(first.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the folder could not be listed", v.Status().Waiting.NotDelivered, len(files)+1, 0, listed)
	wantReportOnly(t, v, "24 hours after the folder could not be listed", true, len(files))

	// The folder cannot be listed again: its files keep their times, and the
	// folder has one of its own from now.
	unlistable.Store(true)
	again := first.Add(2*o.Limits.Grace - 2*time.Hour)
	clock.Set(again)
	mustRefresh(t, v)
	wantWait(t, "once the folder cannot be listed again", v.Status().Waiting.NotDelivered, len(files)+2, 0, listed)
	clock.Set(listed.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the files were first listed", v.Status().Waiting.NotDelivered, len(files)+2, len(files)+1, listed)

	// Once the folder can be listed and its files read, the segments merge
	// and the count goes.
	unlistable.Store(false)
	unreadable.Store(false)
	clock.Set(listed.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if n := shows(v, 4); n != 4 {
		t.Errorf("once log/%s/ can be listed and read, the view shows %d of the 4 folders, want 4", renamed, n)
	}
	wantWait(t, "once the files can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// unlistableFolderRestart is the restart case of
// TestUnlistableShardFolderNotReady (finding
// clock-restarts-at-restart-while-folder-unlisted): three segments of the
// vault merge from one shard folder, two of them under names that do not fit
// it (F-019); then their files cannot be read, as online-only placeholders
// give, and 20 hours on the folder cannot be listed either; the device
// restarts while it cannot, and an hour later it can be listed again while
// its files still cannot be read.
func unlistableFolderRestart(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard restart")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	var segs [][]byte
	for tag := byte(1); tag <= 3; tag++ {
		segs = append(segs, lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)))
	}
	shard := wire.ObjectIDOf(segs[0]).Shard()
	var files []string
	for _, b := range segs {
		name := "log/" + shard + "/" + wire.ObjectIDOf(b).String() + ".ccj"
		plantFile(t, f.Root(), name, b)
		files = append(files, name)
	}
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	v.Close()

	var unlistable, unreadable atomic.Bool
	unreadable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == shard,
			unreadable.Load() && c.Method == "Get" && strings.HasPrefix(c.Name, shard+"/"):
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer func() { v.Close() }()
	wantWait(t, "once the files cannot be read", v.Status().Waiting.NotDelivered, len(files), 0, first)
	unlistable.Store(true)
	clock.Set(first.Add(20 * time.Hour))
	mustRefresh(t, v)
	wantWait(t, "once their folder cannot be listed", v.Status().Waiting.NotDelivered, len(files)+1, 0, first)

	// A restart while the folder cannot be listed: timers keeps the files'
	// first-seen times, which the new session counts from its Open.
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	clock.Set(first.Add(21 * time.Hour))
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, name := range files {
		if got, ok := firstSeenOf(tm, name); !ok || !got.Equal(first) {
			t.Errorf("after a restart while its folder cannot be listed, timers gives %s the first-seen time %v (%v), want %v: F-188 has the device keep it in its local state", name, got, ok, first)
		}
	}
	wantWait(t, "after a restart while the folder cannot be listed", v.Status().Waiting.NotDelivered, len(files)+1, 0, first)

	// The folder can be listed again while its files cannot be read: each
	// keeps its own first-seen time, the earlier, not the folder's.
	unlistable.Store(false)
	clock.Set(first.Add(22 * time.Hour))
	mustRefresh(t, v)
	wantWait(t, "once the folder can be listed and its files cannot be read", v.Status().Waiting.NotDelivered, len(files), 0, first)
	clock.Set(first.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the files were first seen not ready", v.Status().Waiting.NotDelivered, len(files), len(files), first)

	// Once the files can be read, the segments merge and the count goes.
	unreadable.Store(false)
	clock.Set(first.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	for tag := byte(1); tag <= 3; tag++ {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Errorf("once the files of log/%s/ can be read, the view lacks the folder of tag %d", shard, tag)
		}
	}
	wantWait(t, "once the files can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// unlistableFolderNewFile is the new-file case of
// TestUnlistableShardFolderNotReady (finding
// handoff-reports-new-file-at-once): three segments of the vault merge from
// one shard folder, the first at its correct name and two under names that
// do not fit it (F-019), beside a copy of a segment under a key this device
// does not hold, which it identifies and keeps waiting for its key (F-187);
// the folder then cannot be listed nor its files read for 30 hours, across
// a restart, and then it can, and the two misnamed files of the seen
// segments can be read, but not the first, nor the copy, nor a fourth
// segment of the vault that landed in the folder under a name that does not
// fit, which no row records and this device never saw, as placeholders the
// provider has not fetched yet give.
func unlistableFolderNewFile(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard new file")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	var segs [][]byte
	for tag := byte(1); tag <= 4; tag++ {
		segs = append(segs, lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)))
	}
	shard := wire.ObjectIDOf(segs[0]).Shard()
	for _, b := range segs[:3] {
		plantFile(t, f.Root(), "log/"+shard+"/"+wire.ObjectIDOf(b).String()+".ccj", b)
	}
	own := shard + "/" + wire.ObjectIDOf(segs[0]).String() + ".ccj"
	late := shard + "/" + wire.ObjectIDOf(segs[3]).String() + " (1).ccj"
	other := lv.tv.segmentOf(lv.tv.newKey(0), 5, 1, [32]byte{}, folderPut(5, 1, 1))
	waiting := shard + "/" + wire.ObjectIDOf(other).String() + " (1).ccj"
	plantFile(t, f.Root(), "log/"+waiting, other)
	s := newRecordingFolder(f)
	// shows returns how many of the folders of tags 1 to n the view of v
	// shows.
	shows := func(v *Vault, n byte) int {
		k := 0
		for tag := byte(1); tag <= n; tag++ {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
				k++
			}
		}
		return k
	}
	v := mustOpen(t, s, lv.u, o)
	v.Close()
	if _, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+waiting); !ok {
		t.Fatalf("timers does not identify log/%s, the copy of a segment under a key this device does not hold", waiting)
	}

	var unlistable, unreadable, lateReady atomic.Bool
	unlistable.Store(true)
	unreadable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == shard,
			unreadable.Load() && c.Method == "Get" && strings.HasPrefix(c.Name, shard+"/"),
			!lateReady.Load() && c.Method == "Get" && (c.Name == late || c.Name == own || c.Name == waiting):
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer func() { v.Close() }()
	wantWait(t, "once the folder cannot be listed", v.Status().Waiting.NotDelivered, 1, 0, first)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	clock.Set(first.Add(30 * time.Hour))
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	wantWait(t, "after a restart 30 hours on", v.Status().Waiting.NotDelivered, 1, 1, first)
	wantReportOnly(t, v, "after a restart 30 hours on", true, 3)

	// The new file lands; the folder can be listed and the misnamed seen
	// files read.
	plantFile(t, f.Root(), "log/"+late, segs[3])
	unlistable.Store(false)
	unreadable.Store(false)
	listed := first.Add(30*time.Hour + 2*time.Minute)
	clock.Set(listed)
	mustRefresh(t, v)
	if n := shows(v, 3); n != 2 {
		t.Errorf("once log/%s/ can be listed and two of its three seen files read, the view shows %d of their 3 folders, want 2", shard, n)
	}
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	if got, ok := firstSeenOf(tm, "log/"+own); !ok || !got.Equal(listed) {
		t.Errorf("timers gives log/%s, a seen segment's file at its correct name, the first-seen time %v (%v), want the one of the listing that first found it not ready, %v: F-188 counts from when the device first saw the file", own, got, ok, listed)
	}
	if got, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(segs[0])); !ok || !got.Equal(first) {
		t.Errorf("state gives the row of log/%s the first-missing time %v (%v), want the folder's first failed listing, %v", own, got, ok, first)
	}
	wantReportOnly(t, v, "once the folder can be listed and log/"+own+" cannot be read", true, 1)
	if got, ok := firstSeenOf(tm, "log/"+late); !ok || !got.Equal(listed) {
		t.Errorf("timers gives log/%s, which this device never saw before, the first-seen time %v (%v), want the one of the listing that first listed it, %v, not the folder's: F-188 counts from when the device first saw the file", late, got, ok, listed)
	}
	if got, ok := firstSeenOf(tm, "log/"+waiting); !ok || !got.Equal(listed) {
		t.Errorf("timers gives log/%s, the copy of a segment under a key this device does not hold, the first-seen time %v (%v), want the one of the listing that first found it not ready, %v: each file keeps its own first-seen time", waiting, got, ok, listed)
	}
	wantWait(t, "once the folder can be listed and three of its files cannot be read", v.Status().Waiting.NotDelivered, 3, 0, listed)
	clock.Set(listed.Add(o.Limits.Grace - time.Minute))
	mustRefresh(t, v)
	wantWait(t, "a minute before 24 hours after the files were first listed", v.Status().Waiting.NotDelivered, 3, 0, listed)
	clock.Set(listed.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the files were first listed", v.Status().Waiting.NotDelivered, 3, 3, listed)

	// Once they can be read, their segments merge and the count goes.
	lateReady.Store(true)
	clock.Set(listed.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if n := shows(v, 4); n != 4 {
		t.Errorf("once the files can be read, the view shows %d of the 4 folders, want 4", n)
	}
	wantWait(t, "once the files can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// partialFolder is a recordingFolder whose listing of the shard folder
// shard of log/, while partial is set, hands over only the file named only
// in it, when it is there, and then fails as a folder that cannot be listed
// does, as a listing cut short by a folder whose permissions change during
// it gives. As every recording store, it can also hide one file from its
// listings (recordingStore.hide; the slice 5 plan's 2.1). Its ListEach is
// its ListEachHidden with no hidden, so that a listing that names hidden
// files too does what ListEach does, the partial listing handing over no
// hidden name (the main Claude session's decision J99, point 4).
type partialFolder struct {
	*recordingFolder
	shard, only string
	partial     atomic.Bool
}

func (p *partialFolder) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return p.ListEachHidden(ctx, kind, shard, fn, nil)
}

func (p *partialFolder) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	if !p.partial.Load() || kind != store.KindSegment || shard != p.shard {
		return p.recordingFolder.ListEachHidden(ctx, kind, shard, fn, hidden)
	}
	if err := p.recordingFolder.ListEach(ctx, kind, shard, func(items []store.Item) error {
		for _, it := range items {
			if it.Name != p.only {
				continue
			}
			if err := fn([]store.Item{it}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return errUnlistable
}

// unlistableFolderPartial is the partial-listing case of
// TestUnlistableShardFolderNotReady (finding
// own-time-choice-unpinned-partial-listing of the adversarial check of the
// design of the owner's decision on question Q31): a segment of the vault
// merges from its shard folder, which then cannot be listed; 23 hours on, a
// segment that this device never saw lands in the folder under a name that
// does not fit it, not ready, and the store's listing of the folder hands
// that file over and then fails; two hours later the folder is listed whole,
// the new file still not ready, and later it can be read.
func unlistableFolderPartial(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard partial")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	b := lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	shard := wire.ObjectIDOf(b).Shard()
	plantFile(t, root, "log/"+segName(b), b)
	b2 := lv.tv.segmentOf(lv.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	late := shard + "/" + wire.ObjectIDOf(b2).String() + " (1).ccj"
	s := &partialFolder{recordingFolder: newRecordingFolder(f), shard: shard, only: late}
	v := mustOpen(t, s, lv.u, o)
	v.Close()

	var unlistable, lateReady atomic.Bool
	unlistable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == shard,
			!lateReady.Load() && c.Method == "Get" && c.Name == late:
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	wantWait(t, "once the folder cannot be listed", v.Status().Waiting.NotDelivered, 1, 0, first)

	// The new file lands, and the folder's listing hands it over and fails.
	plantFile(t, root, "log/"+late, b2)
	unlistable.Store(false)
	s.partial.Store(true)
	landed := first.Add(o.Limits.Grace - time.Hour)
	clock.Set(landed)
	mustRefresh(t, v)
	if got, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+late); !ok || !got.Equal(landed) {
		t.Errorf("once a listing of a folder that was not ready failed after handing over log/%s, which this device never saw before, timers gives it the first-seen time %v (%v), want %v, when the device first saw it", late, got, ok, landed)
	}
	wantWait(t, "once the folder's listing failed part way", v.Status().Waiting.NotDelivered, 2, 0, first)

	// The folder is listed whole: the new file keeps the first-seen time it
	// has, not the folder's earlier one.
	s.partial.Store(false)
	clock.Set(landed.Add(2 * time.Hour))
	mustRefresh(t, v)
	if got, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+late); !ok || !got.Equal(landed) {
		t.Errorf("once the folder was listed whole, timers gives log/%s the first-seen time %v (%v), want the one it had, %v, not the folder's: F-188 counts from when the device first saw the file", late, got, ok, landed)
	}
	wantWait(t, "once the folder is listed whole and the new file cannot be read", v.Status().Waiting.NotDelivered, 1, 0, landed)
	clock.Set(landed.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the new file was first seen", v.Status().Waiting.NotDelivered, 1, 1, landed)

	// Once it can be read, its segment merges and the count goes.
	lateReady.Store(true)
	clock.Set(landed.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); !ok {
		t.Errorf("once log/%s can be read, the view lacks its folder", late)
	}
	wantWait(t, "once the new file can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// unlistableFolderPartialAtOpen is the partial-listing-at-Open case of
// TestUnlistableShardFolderNotReady (finding
// partial-listing-at-open-keeps-open-time-for-seen-file of the review of
// the build of the owner's decision on question Q31): a segment of the
// vault merges from its shard folder, its file at its correct name; then the
// folder cannot be listed nor the file read, and the device restarts 20
// hours on, the folder's first-seen time kept in timers. The Open's listing
// of the folder hands the seen segment's file over, not ready, and then
// fails; an hour later the folder is listed whole, the file still not
// ready, and later it can be read.
func unlistableFolderPartialAtOpen(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard partial at open")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	b := lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	shard := wire.ObjectIDOf(b).Shard()
	own := segName(b)
	plantFile(t, f.Root(), "log/"+own, b)
	s := &partialFolder{recordingFolder: newRecordingFolder(f), shard: shard, only: own}
	v := mustOpen(t, s, lv.u, o)
	v.Close()

	var unlistable, unreadable atomic.Bool
	unlistable.Store(true)
	unreadable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == shard,
			unreadable.Load() && c.Method == "Get" && strings.HasPrefix(c.Name, shard+"/"):
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer func() { v.Close() }()
	wantWait(t, "once the folder cannot be listed", v.Status().Waiting.NotDelivered, 1, 0, first)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	// A restart 20 hours on, whose listing of the folder hands the seen
	// segment's file over, not ready, and then fails.
	unlistable.Store(false)
	s.partial.Store(true)
	clock.Set(first.Add(20 * time.Hour))
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	wantWait(t, "after a restart whose listing of the folder failed part way", v.Status().Waiting.NotDelivered, 2, 0, first)

	// The folder is listed whole: the seen segment's file keeps the time of
	// the Open's listing that first found it not ready (F-188), and its row
	// the first-missing time of the folder's first failed listing.
	s.partial.Store(false)
	opened := first.Add(20 * time.Hour)
	clock.Set(first.Add(21 * time.Hour))
	mustRefresh(t, v)
	if got, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+own); !ok || !got.Equal(opened) {
		t.Errorf("once the folder was listed whole, timers gives log/%s, a seen segment's file that the Open's failed listing handed over, the first-seen time %v (%v), want the Open's, %v: F-188 counts from when the device first saw the file", own, got, ok, opened)
	}
	if got, ok := sentinelTimeOf(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(b)); !ok || !got.Equal(first) {
		t.Errorf("state gives the row of log/%s the first-missing time %v (%v), want the folder's first failed listing, %v", own, got, ok, first)
	}
	wantWait(t, "once the folder is listed whole and the seen segment's file cannot be read", v.Status().Waiting.NotDelivered, 1, 0, opened)
	wantReportOnly(t, v, "once the folder is listed whole and the seen segment's file cannot be read", false, 0)
	clock.Set(first.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the folder's first-seen time", v.Status().Waiting.NotDelivered, 1, 0, opened)
	wantReportOnly(t, v, "24 hours after the row's first-missing time", true, 1)
	clock.Set(opened.Add(o.Limits.Grace))
	mustRefresh(t, v)
	wantWait(t, "24 hours after the Open first found the file not ready", v.Status().Waiting.NotDelivered, 1, 1, opened)

	// Once it can be read, its segment merges and the count goes.
	unreadable.Store(false)
	clock.Set(opened.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
		t.Errorf("once log/%s can be read, the view lacks its folder", own)
	}
	wantWait(t, "once the file can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// markSeenGone marks the entry of the object id id in the seen/xx files of
// this device's state of vault under root gone (state.SeenEntry.Gone), as
// accepting the folder does to a segment it drops (M2R-8), which slice 4's
// part B1 does not build.
func markSeenGone(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) {
	tb.Helper()
	d, err := state.Open(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	defer d.Close()
	sh, err := d.LoadSeenShard(id[0])
	if err != nil {
		tb.Fatal(err)
	}
	i := slices.IndexFunc(sh.Entries, func(e state.SeenEntry) bool { return wire.ObjectID(e.ObjectID()) == id })
	if i < 0 {
		tb.Fatalf("the seen/xx files hold no entry of %v", id)
	}
	sh.Entries[i].Gone = true
	if err := d.SaveSeenShard(id[0], sh); err != nil {
		tb.Fatal(err)
	}
}

// unlistableFolderGoneRow is the gone-row case of
// TestUnlistableShardFolderNotReady (finding prototype-wording-and-gone-rows
// of the adversarial check of the design of the owner's decision on
// question Q31): a segment of the vault merges from its shard folder, which
// holds its file at its correct name and a sync client's conflict copy of
// it, which this device identifies (timers.Misnamed); accepting the folder
// then drops the segment, its row kept gone (M2R-8), which the test writes
// into this device's state. The folder then cannot be listed nor its files
// read for 30 hours, and then it can be listed, both files back at another
// time and still not ready, and later they can be read.
func unlistableFolderGoneRow(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard gone row")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	b := lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	id := wire.ObjectIDOf(b)
	shard := id.Shard()
	files := []string{segName(b), conflictCopyName(b)}
	for _, name := range files {
		plantFile(t, root, "log/"+name, b)
	}
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	v.Close()
	if _, ok := misnamedIn(loadTimers(t, o.StateRoot, lv.tv.ID), "log/"+files[1]); !ok {
		t.Fatalf("timers does not identify log/%s, the conflict copy of a merged segment", files[1])
	}
	markSeenGone(t, o.StateRoot, lv.tv.ID, id)

	var unlistable, unreadable atomic.Bool
	unlistable.Store(true)
	unreadable.Store(true)
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case unlistable.Load() && (c.Method == "List" || c.Method == "ListEach") && c.Name == shard,
			unreadable.Load() && c.Method == "Get" && strings.HasPrefix(c.Name, shard+"/"):
			return errUnlistable
		}
		return nil
	})
	clock.Advance(time.Minute)
	first := clock.Now()
	v = mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	wantWait(t, "once the folder cannot be listed", v.Status().Waiting.NotDelivered, 1, 0, first)

	// The folder can be listed 30 hours on, both files back at another time
	// and still not ready: each takes a first-seen time of its own.
	back := first.Add(30*time.Hour + 2*time.Minute)
	for _, name := range files {
		setModTime(t, root, "log/"+name, back)
	}
	unlistable.Store(false)
	clock.Set(back)
	mustRefresh(t, v)
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, name := range files {
		if got, ok := firstSeenOf(tm, "log/"+name); !ok || !got.Equal(back) {
			t.Errorf("timers gives log/%s, a file of a segment that accepting the folder dropped, the first-seen time %v (%v), want the one of the listing that first found it not ready, %v, not the folder's: a gone row never counts for the sentinel (M2R-8)", name, got, ok, back)
		}
	}
	wantWait(t, "once the folder can be listed and the gone segment's files cannot be read", v.Status().Waiting.NotDelivered, len(files), 0, back)

	// Once they can be read, nothing counts them.
	unreadable.Store(false)
	clock.Set(back.Add(o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	wantWait(t, "once the files can be read", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// unlistableFarFolder is the far case of TestUnlistableShardFolderNotReady
// (finding far-unlistable-folder-hides-seen-rows, as the owner's decision
// on the slice 4 plan's question Q29, its option (b), changes it): the
// budget of folders, lowered through Options, holds one folder whose name
// is not a shard name. Three segments of the vault merge from one shard
// folder, two of them under names that do not fit it (F-019); a sync
// client renames the folder "<xx> (1)" while the device is off, and the
// next Open, whose rebuild finds no file at the rows' correct names, reads
// the files in it by content and merges them (F-021). A writer with no key
// then makes an empty folder "!junk", which comes first in name order and
// takes the budget, and the renamed folder can no longer be listed nor its
// files read. No folder is kept for the seen set's rows, so the renamed one
// is past the budget of folders: it keeps nothing, is tried only at full
// listings, and is counted in Status.Overflow.ShardFolders; while it cannot
// be listed, at Open, 24 hours on and after a restart, the view lacks the
// three segments and Status counts nothing not delivered or past the grace,
// which the test asserts: the residual that question Q29 records (finding
// far-unlistable-folder-hides-seen-rows again), which sub-step 8's per-row
// clock, the owner's answer (a) to question Q31, is to cover, so that the
// change that covers it changes these checks by name. Once the folder can
// be listed and its files read, the next full listing merges them.
func unlistableFarFolder(t *testing.T, lv *listingVault) {
	o, clock := testOptions(t, "unlistable shard far")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var segs [][]byte
	for tag := byte(1); tag <= 3; tag++ {
		segs = append(segs, lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)))
	}
	shard := wire.ObjectIDOf(segs[0]).Shard()
	for _, b := range segs {
		plantFile(t, root, "log/"+shard+"/"+wire.ObjectIDOf(b).String()+".ccj", b)
	}
	renamed := shard + " (1)"
	o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: folderCost(renamed) + 4}
	s := newRecordingFolder(f)
	shows := func(v *Vault) int {
		n := 0
		for tag := byte(1); tag <= 3; tag++ {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); ok {
				n++
			}
		}
		return n
	}
	v := mustOpen(t, s, lv.u, o)
	if n := shows(v); n != 3 {
		t.Fatalf("Open shows %d of the 3 folders merged from %s/, want 3", n, shard)
	}
	v.Close()
	renameFile(t, root, "log/"+shard, "log/"+renamed)
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	if n := shows(v); n != 3 {
		t.Fatalf("after %s/ was renamed, Open shows %d of the 3 folders, want 3", shard, n)
	}
	v.Close()
	for _, b := range segs {
		id := wire.ObjectIDOf(b)
		if e, _ := recordedEntry(t, o.StateRoot, lv.tv.ID, id); e.Name != format.SegmentPath(id) {
			t.Fatalf("a row records %q, want its correct name %q", e.Name, format.SegmentPath(id))
		}
	}

	plantFolder(t, root, "log/!junk")
	s.failCalls(func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case (c.Method == "List" || c.Method == "ListEach") && c.Name == renamed,
			c.Method == "Get" && strings.HasPrefix(c.Name, renamed+"/"):
			return errUnlistable
		}
		return nil
	})
	seen := len(s.Calls())
	tries := func() int {
		calls := s.Calls()
		n := 0
		for _, c := range calls[seen:] {
			if (c.Method == "List" || c.Method == "ListEach") && c.Name == renamed {
				n++
			}
		}
		seen = len(calls)
		return n
	}
	clock.Advance(time.Minute)
	first := clock.Now()
	folder := "log/" + renamed + "/"
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	defer func() { v.Close() }()
	// residual fails t unless the view lacks the three folders and Status
	// counts nothing not delivered: question Q29's residual, until sub-step
	// 8's per-row clock covers it.
	residual := func(when string) {
		t.Helper()
		w := v.Status().Waiting.NotDelivered
		if n := shows(v); n != 0 || w.Count != 0 || w.PastGrace != 0 {
			t.Errorf("%s, with log/%s/ unlistable behind log/!junk: the view shows %d of the 3 folders, and Status counts %d not delivered, %d past the grace; want 0, 0 and 0, question Q29's residual until sub-step 8's per-row clock covers it", when, renamed, n, w.Count, w.PastGrace)
		}
	}
	residual("at Open")
	if _, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), folder); ok {
		t.Errorf("timers gives %s a first-seen time; want none, a folder past the budget of folders keeping nothing", folder)
	}
	if _, others := keptFolders(v, store.KindSegment); !slices.Equal(others, []string{"!junk"}) {
		t.Errorf("the session keeps the times of the other folders %q of log/, want \"!junk\" only", others)
	}
	if n := v.Status().Overflow.ShardFolders; n != 1 {
		t.Errorf("Status.Overflow counts %d shard folders, want 1: the renamed folder past the budget of folders", n)
	}
	// Tried again only at full listings, not after design 5.4's back-off.
	tries()
	for _, step := range []struct {
		at    time.Duration
		tries int
	}{{30 * time.Second, 0}, {time.Minute, 0}, {3 * time.Minute, 0}, {o.Limits.FullListing, 1}} {
		clock.Set(first.Add(step.at))
		mustRefresh(t, v)
		if n := tries(); n != step.tries {
			t.Fatalf("%v after Open, the refresh tried to list log/%s/ %d times, want %d: a folder past the budget of folders is listed at full listings only", step.at, renamed, n, step.tries)
		}
	}
	clock.Set(first.Add(o.Limits.Grace))
	mustRefresh(t, v)
	residual("at 24 hours")
	v.Close()
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	residual("after a restart")

	s.failCalls(nil)
	clock.Set(first.Add(o.Limits.Grace + o.Limits.FullListing + time.Minute))
	mustRefresh(t, v)
	if n := shows(v); n != 3 {
		t.Errorf("once log/%s/ can be listed and read, the next full listing shows %d of the 3 folders, want 3", renamed, n)
	}
	wantWait(t, "once the renamed folder can be listed", v.Status().Waiting.NotDelivered, 0, 0, time.Time{})
}

// keptFolders returns, sorted, the names of the shard folders of kind whose
// time v keeps: those of a shard folder's name (F-013, F-014), two
// lower-case hexadecimal digits, and the others.
func keptFolders(v *Vault, kind store.Kind) (shards, others []string) {
	for name := range v.list.shardTimes[kind] {
		if len(name) == 2 && strings.Trim(name, "0123456789abcdef") == "" {
			shards = append(shards, name)
		} else {
			others = append(others, name)
		}
	}
	slices.Sort(shards)
	slices.Sort(others)
	return shards, others
}

// TestShardFoldersBounded checks the budget on what a session keeps of the
// shard folders of log/ and packs/ between listings, as the main Claude
// session decided on finding shard-folder-flood-unbounded of the review of
// slice 4's part B1, which the owner will confirm, with the budget lowered
// through Options to 3 folders' worth (folderCost) for each kind. Any folder
// directly inside log/ or packs/ is a shard folder (F-017), so a writer of
// the folder with no key can make any number of them: here 10 empty folders
// in each of log/ and packs/ whose names are no shard folder's name (F-013,
// F-014), and in log/ the folder "zz other", which sorts after them, holding
// a segment of the vault under a name that does not fit (F-019).
//   - Open lists every folder, and the segment in "zz other" merges. The
//     session keeps the time of the shard folder of a correct name, whatever
//     the budget, and of the 3 others of each kind that come first in name
//     order; Status.Overflow.ShardFolders counts the 15 others, "zz other"
//     among them, at Open and after: the merged segment's row records its
//     correct name, and no folder is kept for the seen set's rows (the slice
//     4 plan's question Q29, (b), as the owner decided on 2026-12-13).
//   - A refresh before the next full listing lists the folders kept whose
//     time changed and none of the others, whose times changed too, so a
//     segment copied into the last planted folder of log/, past the budget,
//     does not merge; the full listing lists every folder again, still a
//     shard folder whose files are read by content, and merges it.
//   - Once the 3 folders of log/ kept within the budget have gone, the next
//     refresh keeps the next 3 in name order, and lists them.
//
// (Before the owner's decision on Q29, the session kept "zz other" from the
// listing after Open, and the folder of the second segment's row once it
// merged, whatever the budget, as the main Claude session had decided on
// finding far-unlistable-folder-hides-seen-rows of the second fix round of
// that review; the counts here are the decision's.)
//
// Rules: F-017, F-019.
// Break it by: keep the time of every shard folder the store gives.
func TestShardFoldersBounded(t *testing.T) {
	lv := newListingVault(t, "shard folders")
	o, clock := testOptions(t, "shard folders")
	const planted, kept = 10, 3
	name := func(i int) string { return fmt.Sprintf("planted %02d", i) }
	names := func(from, to int) []string {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, name(i))
		}
		return out
	}
	o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: kept * folderCost(name(0))}
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	real := lv.tv.segment(lv.k1, 1)
	plantFile(t, root, "log/"+segName(real), real)
	realShard := wire.ObjectIDOf(real).Shard()
	for _, kind := range []string{"log", "packs"} {
		for i := range planted {
			plantFolder(t, root, kind+"/"+name(i))
		}
	}
	const other = "zz other"
	in := func(folder string, b []byte) string { return folder + "/" + wire.ObjectIDOf(b).String() + ".ccj" }
	first, second := lv.tv.segment(lv.k1, 2), lv.tv.segment(lv.k1, 3)
	plantFile(t, root, "log/"+in(other, first), first)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()

	check := func(when string, logKept []string, past int) {
		t.Helper()
		for _, c := range []struct {
			kind   store.Kind
			shards []string
			others []string
		}{{store.KindSegment, []string{realShard}, logKept}, {store.KindPack, nil, names(0, kept)}} {
			shards, others := keptFolders(v, c.kind)
			if !slices.Equal(shards, c.shards) || !slices.Equal(others, c.others) {
				t.Errorf("%s, the session keeps the times of the shard folders %q and of the other folders %q of %v/; want %q and %q", when, shards, others, c.kind, c.shards, c.others)
			}
		}
		if n := v.Status().Overflow.ShardFolders; n != past {
			t.Errorf("%s, Status.Overflow counts %d shard folders, want %d", when, n, past)
		}
	}
	shows := func(tag byte) bool {
		_, ok := v.Snapshot().Node(format.NodeID{tag, 1})
		return ok
	}
	check("after Open", names(0, kept), 15)
	if !shows(1) || !shows(2) {
		t.Fatal("Open, which lists every folder, did not merge both segments")
	}

	before := len(s.Calls())
	for i := range planted {
		for _, kind := range []string{"log", "packs"} {
			setModTime(t, root, kind+"/"+name(i), fakeEpoch.Add(time.Duration(i+1)*time.Second))
		}
	}
	setModTime(t, root, "log/"+realShard, fakeEpoch.Add(time.Hour))
	lastPlanted := name(planted - 1)
	plantFile(t, root, "log/"+in(lastPlanted, second), second)
	setModTime(t, root, "log/"+lastPlanted, fakeEpoch.Add(time.Hour))
	setModTime(t, root, "log/"+other, fakeEpoch.Add(time.Hour))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	calls := s.Calls()[before:]
	wantLog := append([]string{realShard}, names(0, kept)...)
	if got := shardsListed(calls, store.KindSegment); !slices.Equal(got, wantLog) {
		t.Errorf("a refresh before the full listing listed %q of log/, want %q: the folders kept whose time changed", got, wantLog)
	}
	if got := shardsListed(calls, store.KindPack); !slices.Equal(got, names(0, kept)) {
		t.Errorf("a refresh before the full listing listed %q of packs/, want %q", got, names(0, kept))
	}
	if shows(3) {
		t.Error("a segment new in a folder past the budget merged before the full listing")
	}
	check("after a refresh", names(0, kept), 15)

	before = len(s.Calls())
	clock.Set(fakeEpoch.Add(o.Limits.FullListing))
	mustRefresh(t, v)
	calls = s.Calls()[before:]
	allLog := append(append([]string{realShard}, names(0, planted)...), other)
	if got := shardsListed(calls, store.KindSegment); !slices.Equal(got, allLog) {
		t.Errorf("the full listing listed %q of log/, want every folder %q", got, allLog)
	}
	if !shows(3) {
		t.Error("the full listing did not merge the segment new in a folder past the budget")
	}
	check("after the full listing", names(0, kept), 15)

	for i := range kept {
		if err := os.Remove(filepath.Join(root, "log", name(i))); err != nil {
			t.Fatal(err)
		}
	}
	before = len(s.Calls())
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantLog = names(kept, 2*kept)
	if got := shardsListed(s.Calls()[before:], store.KindSegment); !slices.Equal(got, wantLog) {
		t.Errorf("once the folders kept have gone, the refresh listed %q of log/, want the next ones in name order %q", got, wantLog)
	}
	check("once the folders kept have gone", names(kept, 2*kept), 12)
}

// TestFolderTimesHeldWithinBudget checks that a listing never holds every
// shard folder's time at once (the main Claude session's decision on the
// open item listing-bounds/open-18 of the first fix round of the review of
// slice 4's part B1, which the owner will confirm): any folder directly
// inside log/ or packs/ is a shard folder (F-017), so a writer of the folder
// with no key can make any number of them, and the shard times came as one
// map of them all, held by the listing while it ran. With 20,000 empty
// folders planted in each of log/ and packs/, whose names are no shard
// folder's name (F-013, F-014), and the default budget of folders, Open and
// three refreshes each hold at most the times of the folders the budget
// keeps, one more that its choice weighs, and the shard folders of correct
// names present, counted through a test hook (Options.countFolders) for each
// kind: the store hands each folder's time over one at a time
// (store.ShardTimer.ShardTimesEach), and the listing keeps of the others a
// count, which Status gives (Status.Overflow.ShardFolders), and a
// fingerprint, the same while they stay the same and another once one of
// their times changes. They are still listed at full listings: a segment
// planted in the last of them in name order merges at Open, and since its
// row records its correct name, no listing keeps that folder past the
// budget, the view keeping the segment (the slice 4 plan's question Q29,
// (b), as the owner decided on 2026-12-13, in place of the main Claude
// session's decision on finding far-unlistable-folder-hides-seen-rows of the
// second fix round of that review, which kept it).
//
// Rules: F-017.
// Break it by: in folderListing.note, keep the time of every folder that
// ShardTimesEach hands over, as the one map of shard times did.
func TestFolderTimesHeldWithinBudget(t *testing.T) {
	lv := newListingVault(t, "folder times")
	o, clock := testOptions(t, "folder times")
	counts := map[store.Kind][]folderCounts{}
	o.countFolders = func(c folderCounts) { counts[c.kind] = append(counts[c.kind], c) }
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	const planted = 20000
	name := func(i int) string { return fmt.Sprintf("planted %05d", i) }
	for _, kind := range []string{"log", "packs"} {
		for i := range planted {
			plantFolder(t, root, kind+"/"+name(i))
		}
	}
	real := lv.tv.segment(lv.k1, 1)
	plantFile(t, root, "log/"+segName(real), real)
	last := lv.tv.segment(lv.k1, 2)
	plantFile(t, root, "log/"+name(planted-1)+"/"+wire.ObjectIDOf(last).String()+".ccj", last)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	for tag := byte(1); tag <= 2; tag++ {
		if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
			t.Errorf("Open does not show the folder of segment %d", tag)
		}
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if _, others := keptFolders(v, store.KindSegment); slices.Contains(others, name(planted-1)) {
		t.Errorf("after the refresh, the session keeps the time of %q, past the budget of folders, in which a seen segment's file lies", name(planted-1))
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	setModTime(t, root, "packs/"+name(planted/2), fakeEpoch.Add(time.Hour))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(format.NodeID{2, 1}); !ok {
		t.Error("after three refreshes, the view does not show the folder of the segment in the last planted folder")
	}

	keep := defaultTableCaps().folderBytes / folderCost(name(0))
	for _, c := range []struct {
		kind store.Kind
		// shards counts the shard folders of correct names present.
		shards int
	}{{store.KindSegment, 1}, {store.KindPack, 0}} {
		got := counts[c.kind]
		if len(got) != 4 {
			t.Fatalf("the listings of %v/ gave %d counts, want 4, Open's and three refreshes'", c.kind, len(got))
		}
		for i, when := range []string{"Open", "the first refresh", "the second refresh", "the third refresh"} {
			n := got[i]
			t.Logf("%s, %v/: held at most %d folder times at once; kept %d folders, %d past the budget", when, c.kind, n.peak, n.kept, n.far)
			if limit := keep + 1 + c.shards; n.peak > limit {
				t.Errorf("%s held at most %d times of the folders of %v/ at once, want at most %d: the %d the budget keeps, one it weighs and %d of correct names", when, n.peak, c.kind, limit, keep, c.shards)
			}
			if n.kept != keep+c.shards || n.far != planted-keep {
				t.Errorf("%s kept %d folders of %v/ and counted %d past the budget, want %d and %d", when, n.kept, c.kind, n.far, keep+c.shards, planted-keep)
			}
		}
		if got[1].print != got[2].print {
			t.Errorf("the fingerprint of the folders of %v/ past the budget changed between two refreshes that found them unchanged", c.kind)
		}
		if changed := got[3].print != got[2].print; changed != (c.kind == store.KindPack) {
			t.Errorf("the fingerprint of the folders of %v/ past the budget changed: %v, once the time of one in packs/ changed; want changed only for packs/", c.kind, changed)
		}
	}
	if got, want := v.Status().Overflow.ShardFolders, 2*(planted-keep); got != want {
		t.Errorf("Status.Overflow counts %d shard folders, want %d", got, want)
	}
}

// longShard and longPrefix make the long names of longPathStore: 200 and
// 140 characters of 3 bytes of UTF-8 each.
var (
	longShard  = strings.Repeat("一", 200)
	longPrefix = strings.Repeat("二", 140)
)

// longPathStore is a store over a vault folder that presents the shard
// folder zz of log/ under the name longShard, and each file name in it after
// longPrefix, as a file system whose names may hold 255 characters of up to 3
// bytes of UTF-8 each lists them [recall: the review of slice 4's part B1
// made such a folder name on macOS]: the name of each such file relative to
// the vault folder is then longer than the 1,024 bytes that this device's
// state keeps of a name (state.MaxName). Each Get of a file of zz whose short
// name offline holds fails with errOffline, as an online-only file's does.
// after is how many bytes of each file name come before longPrefix: 0,
// longPrefix first, or 32, after a name's hash32, so that the long name
// still begins with the object id it names (TestOwnSegmentUnreadPlaces).
type longPathStore struct {
	*store.Folder
	offline map[string]bool
	after   int
}

// long returns the name, relative to log/, under which s presents the file
// name of log/, and short the name it stands for.
func (s *longPathStore) long(name string) string {
	if rest, ok := strings.CutPrefix(name, "zz/"); ok {
		n := min(s.after, len(rest))
		return longShard + "/" + rest[:n] + longPrefix + rest[n:]
	}
	return name
}

func (s *longPathStore) short(name string) string {
	if rest, ok := strings.CutPrefix(name, longShard+"/"); ok {
		n := min(s.after, len(rest))
		if tail, ok := strings.CutPrefix(rest[n:], longPrefix); ok {
			return "zz/" + rest[:n] + tail
		}
	}
	return name
}

func (s *longPathStore) shard(kind store.Kind, shard string) string {
	if kind == store.KindSegment && shard == longShard {
		return "zz"
	}
	return shard
}

func (s *longPathStore) List(ctx context.Context, kind store.Kind, shard string) ([]store.Item, error) {
	items, err := s.Folder.List(ctx, kind, s.shard(kind, shard))
	for i := range items {
		if kind == store.KindSegment {
			items[i].Name = s.long(items[i].Name)
		}
	}
	return items, err
}

func (s *longPathStore) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return s.ListEachHidden(ctx, kind, shard, fn, nil)
}

// ListEachHidden is what ListEach does, the names of hidden files
// presented as the files' are (the main Claude session's decision J99,
// point 4).
func (s *longPathStore) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	var named func(string) error
	if hidden != nil {
		named = func(name string) error {
			if kind == store.KindSegment {
				name = s.long(name)
			}
			return hidden(name)
		}
	}
	return innerListEach(ctx, s.Folder, kind, s.shard(kind, shard), func(items []store.Item) error {
		for i := range items {
			if kind == store.KindSegment {
				items[i].Name = s.long(items[i].Name)
			}
		}
		return fn(items)
	}, named)
}

func (s *longPathStore) ShardTimes(ctx context.Context, kind store.Kind) (map[string]time.Time, error) {
	m, err := s.Folder.ShardTimes(ctx, kind)
	if t, ok := m["zz"]; ok && kind == store.KindSegment {
		delete(m, "zz")
		m[longShard] = t
	}
	return m, err
}

func (s *longPathStore) ShardTimesEach(ctx context.Context, kind store.Kind, fn func(string, time.Time) error) error {
	return s.Folder.ShardTimesEach(ctx, kind, func(shard string, t time.Time) error {
		if kind == store.KindSegment && shard == "zz" {
			shard = longShard
		}
		return fn(shard, t)
	})
}

func (s *longPathStore) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	if kind == store.KindSegment {
		name = s.short(name)
		if s.offline[name] {
			return nil, errOffline
		}
	}
	return s.Folder.Get(ctx, kind, name)
}

// TestLongMisnamedPath checks a file of log/ whose name relative to the
// vault folder is longer than the 1,024 bytes this device's state keeps of a
// name (state.MaxName), as finding long-misnamed-path-over-state-name-cap of
// the review of slice 4's part B1 asked, through a store that presents the
// shard folder zz of log/ and each file in it under such names
// (longPathStore). Such a file is misnamed, so read by content and used
// exactly as if correctly named (F-019), and no such name goes into timers
// or a seen/xx file, where one would make each save fail, at every refresh
// and every Open:
//   - into zz come a copy of a segment merged under its own name, the only
//     file of a second segment, and a file of a third that cannot be read
//     now (not ready, design 5.4); two refreshes, and the Open after a
//     restart, succeed, and timers holds no name past the cap;
//   - the second segment merges, and its row in the seen set records the
//     segment's correct name (F-014), where no file is, so the restart's
//     Open, whose rebuild cannot read it there, merges it from its copy
//     (F-021) by its listing, that Open made to rebuild the tree, the cache
//     written under other Unicode tables (forceRebuild; the main Claude
//     session's decision C7 of 2026-12-14), since an Open that takes the
//     cache reads none of these files;
//   - no row by name can keep any of the three files, so each is counted
//     past the budget of S4-11 (Status.Overflow.Segments), as a file the
//     budget cannot keep is, and read again at the next full listing, which
//     merges the third once it can be read.
//
// Rules: F-019, F-021.
// Break it by: keep a misnamed file's identification in timers whatever
// the length of its name.
func TestLongMisnamedPath(t *testing.T) {
	lv := newListingVault(t, "long path")
	o, clock := testOptions(t, "long path")
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	merged, only, later := lv.tv.segment(lv.k1, 1), lv.tv.segment(lv.k1, 2), lv.tv.segment(lv.k1, 3)
	plantFile(t, root, "log/"+segName(merged), merged)
	s := &longPathStore{Folder: f, offline: map[string]bool{}}
	if n := len("log/" + s.long("zz/c.ccj")); n <= state.MaxName {
		t.Fatalf("the test's long names are %d bytes, not past state's cap of %d", n, state.MaxName)
	}
	v := mustOpen(t, s, lv.u, o)
	defer func() { v.Close() }()
	shows := func(when string, tags ...byte) {
		t.Helper()
		for _, tag := range tags {
			if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
				t.Errorf("%s, the view lacks the folder of segment %d", when, tag)
			}
		}
	}

	plantFile(t, root, "log/zz/a.ccj", merged)
	plantFile(t, root, "log/zz/b.ccj", only)
	plantFile(t, root, "log/zz/c.ccj", later)
	s.offline["zz/c.ccj"] = true
	for i := range 2 {
		clock.Advance(time.Minute)
		if _, err := v.Refresh(t.Context()); err != nil {
			t.Fatalf("refresh %d, with three files at names past state's cap: %v", i+1, err)
		}
	}
	shows("after the refreshes", 1, 2)
	if _, ok := v.Snapshot().Node(format.NodeID{3, 1}); ok {
		t.Error("the view shows the folder of a segment whose only file cannot be read")
	}
	if n := v.Status().Overflow.Segments; n != 3 {
		t.Errorf("Status.Overflow counts %d segments, want the 3 files whose names no row can keep", n)
	}
	tm := loadTimers(t, o.StateRoot, lv.tv.ID)
	for _, nd := range tm.NotDelivered {
		if len(nd.Name) > state.MaxName {
			t.Errorf("timers holds a first-seen time for a name of %d bytes", len(nd.Name))
		}
	}
	for _, m := range tm.Misnamed {
		if len(m.Name) > state.MaxName {
			t.Errorf("timers identifies a file under a name of %d bytes", len(m.Name))
		}
	}
	id := wire.ObjectIDOf(only)
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.Name != format.SegmentPath(id) {
		t.Errorf("the row of the segment whose only file has a long name records %d bytes of name (%v), want its correct name %q", len(e.Name), ok, format.SegmentPath(id))
	}

	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v = mustOpen(t, s, lv.u, forceRebuild(o))
	shows("after a restart", 1, 2)

	delete(s.offline, "zz/c.ccj")
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	shows("once the third file can be read, after the full listing", 1, 2, 3)
}

// TestCloseEndsListing checks that Close does not wait for a refresh's
// listing to end (design 5.1; the slice 4 plan's 2.3 and 3.3), as finding
// close-waits-for-listing of the review of slice 4's part B1 asked, nor for
// its step that reads keys/, as finding close-waits-for-keys-step of the
// second fix round of that review asked, nor for an Unlock's reading of
// keys/ or the rest of its tries, as finding close-waits-for-unlock of the
// third fix round asked: Close ends the session's context before it takes
// the gate, a refresh and an Unlock run on a context that ends with it
// (Vault.living), the listing and the reading of keys/ check that context
// and the session itself between two files (Vault.ended), as a merge does
// between two steps, and an Unlock checks the session before each try
// (opener.stopped). In every case but that of a password try, the vault
// folder holds 30 junk files the call reads, under names that do not fit,
// each read by content and refused (F-019, F-015), and in every case the
// shard folders of two segments of the vault, which a refresh lists after
// them.
//   - log/: the junk is in a shard folder listed before every other. While
//     the refresh's read of the first junk file is held, Close begins; once
//     that read goes on, the refresh reads no other file of log/ and gives
//     context.Canceled, and Close returns.
//   - keys/: the junk is in keys/, which a refresh reads first. While the
//     refresh's read of the first junk key file is held, Close begins; once
//     that read goes on, the refresh reads no other file of keys/, makes no
//     call of log/ or packs/, its shard times included, and gives
//     context.Canceled, and Close returns.
//   - Unlock, reading keys/: the junk is in keys/, beside the key file of
//     K2, which replaces K1, and a key file listed but not delivered, half
//     written (F-018), all new since Open, and the Unlock is of K2's
//     password. While the Unlock's read of the first file of keys/ is held,
//     Close begins; once that read goes on, the Unlock reads no other file
//     of keys/, so it tries none, and gives context.Canceled.
//   - Unlock, password try: keys/ holds, beside K1's key file, K2's and that
//     of a third key of the vault at a higher fileGen, which a refresh read,
//     and the key file not delivered, new since; the store's reads go on
//     whatever their context, as those of a store whose calls do not stop
//     once it ends (deafFolder). While the Unlock's read of the third key's
//     file, which F-077 tries first, is held, Close begins; once that read
//     goes on, its try fails, and the Unlock reads no other file of keys/,
//     K2's included, and gives context.Canceled.
//   - late cancel, keys/, and late cancel, Unlock, reading keys/: the cases
//     of keys/ and of an Unlock's reading of keys/ again, but the context
//     the call runs on does not end with the session (Options.lateLiving),
//     as while context.AfterFunc has not yet run the cancel that Close sets
//     off (Vault.living), so only the checks that read the session directly
//     can stop the call; it reads no other file of keys/ all the same
//     (finding keys-reading-sees-close-late of the review of the third fix
//     round: the cases of keys/ and of an Unlock's reading failed now and
//     then under the race detector).
//
// An Unlock that Close cut short changes nothing (the main Claude session's
// decision on that finding, which the owner will confirm): the session's
// rows of keys/, this device's timers, with no first-seen time for the file
// not delivered, its anchors and keyfiles, with K2's key file not recorded,
// and Status are as they were before it; Close then wipes the key ring and
// drops the key for the keychain. In every case, a reopen then gives the
// tree listing of a fresh merge (F-211), the two segments merged: what the
// call cut short did not reach, the next Open reads.
//
// Rules: F-211.
// Break it by: run Refresh on the caller's context alone, not one that also
// ends with the session (Vault.living), and check only that context between
// two files of a listing or of keys/, in Vault.ended (the three cases of a
// refresh fail, and so does the late case of an Unlock's reading; the first
// change alone fails no case, each check between two files reading the
// session too); or run Unlock's layout check and reading of keys/ on the
// caller's context alone, and have that reading check only that context
// (both cases of its reading fail); or have the reading of keys/ check only
// its context between two files, not the session, in the stop that Refresh
// and Unlock give keySession.read (both late cases fail); or, in
// opener.unlockPresent, drop the check before each try; or let what an
// Unlock read of keys/ become the session's before its tries, as Refresh's
// reread does; or drop Unlock's check of the session once its tries are
// over (each of the last three fails the case of a password try).
func TestCloseEndsListing(t *testing.T) {
	// The Unlock cases (finding close-waits-for-unlock): cut short in the
	// reading of keys/, or before a password try.
	const (
		unlockReading = 1 + iota
		unlockTry
	)
	for _, c := range []struct {
		name string
		// kind is the kind whose files the junk is among, and whose first
		// read the case holds.
		kind store.Kind
		// unlock, when set, makes the call an Unlock, cut short as it says;
		// otherwise it is a refresh.
		unlock int
		// late, when set, keeps the context the call runs on from ending
		// with the session (Options.lateLiving; finding
		// keys-reading-sees-close-late).
		late bool
	}{
		{"log/", store.KindSegment, 0, false},
		{"keys/", store.KindKey, 0, false},
		{"Unlock, reading keys/", store.KindKey, unlockReading, false},
		{"Unlock, password try", store.KindKey, unlockTry, false},
		{"late cancel, keys/", store.KindKey, 0, true},
		{"late cancel, Unlock, reading keys/", store.KindKey, unlockReading, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			lv := newListingVault(t, "close ends listing "+c.name)
			var v *Vault
			var s *recordingFolder
			var o Options
			var clock *fakeClock
			if c.unlock == unlockTry {
				o, clock = testOptions(t, "close ends listing "+c.name)
				f := newVaultFolder(t)
				putKeyFile(t, f, 0, lv.kf0)
				s = newRecordingFolder(f)
				v = mustOpen(t, deafFolder{s}, lv.u, o)
				t.Cleanup(func() { v.Close() })
			} else {
				v, s, o, clock = lv.open(t, "close ends listing "+c.name)
			}
			// No call of the session is in flight, so the seam is set here.
			v.o.lateLiving = c.late
			root := s.folder.Root()
			// "0 junk" comes before every shard folder named by hexadecimal
			// digits, since a space comes before every digit and letter.
			const junk = 30
			for i := range junk {
				if c.unlock == unlockTry {
					break
				}
				if c.kind == store.KindKey {
					plantFile(t, root, fmt.Sprintf("keys/junk-%02d.cck", i), []byte(fmt.Sprintf("junk key file %d", i)))
				} else {
					plantFile(t, root, fmt.Sprintf("log/0 junk/junk-%02d.ccj", i), []byte(fmt.Sprintf("junk %d", i)))
				}
			}
			// For an Unlock: K2's key file, which lists K1 and opens with p2,
			// and half the key file of a fourth key, at its correct name; for
			// a password try, also the key file of a third key at a higher
			// fileGen than K2's, read with K2's by a refresh before the half
			// file is planted.
			const p2 = "the password of K2"
			var name3 string
			if c.unlock != 0 {
				kf2 := lv.tv.keyFile(lv.tv.newKey(1), 1, p2, withHistory(lv.k1))
				kf4 := lv.tv.keyFile(lv.tv.newKey(3), 3, "the password of a fourth key")
				plantFile(t, root, "keys/"+keyFileName(kf2, 1), kf2)
				if c.unlock == unlockTry {
					kf3 := lv.tv.keyFile(lv.tv.newKey(2), 2, "the password of a third key")
					name3 = keyFileName(kf3, 2)
					plantFile(t, root, "keys/"+name3, kf3)
					clock.Advance(time.Minute)
					mustRefresh(t, v)
				}
				plantFile(t, root, "keys/"+keyFileName(kf4, 3), kf4[:len(kf4)/2])
			}
			segs := [][]byte{lv.tv.segment(lv.k1, 1), lv.tv.segment(lv.k1, 2)}
			for _, b := range segs {
				plantFile(t, root, "log/"+segName(b), b)
			}
			started, release := make(chan struct{}), make(chan struct{})
			var held atomic.Bool
			var after, folders atomic.Int32
			s.failCalls(func(sc storeCall) error {
				if held.Load() && c.kind == store.KindKey && (sc.Kind == store.KindSegment || sc.Kind == store.KindPack) {
					folders.Add(1)
				}
				if sc.Method != "Get" || sc.Kind != c.kind {
					return nil
				}
				// For a password try, the read held is that of the try of the
				// third key's file; the Unlock's reading of keys/ before it
				// reads only the half file.
				if c.unlock == unlockTry && !held.Load() && sc.Name != name3 {
					return nil
				}
				if held.CompareAndSwap(false, true) {
					close(started)
					<-release
					return nil
				}
				after.Add(1)
				return nil
			})
			clock.Advance(time.Minute)
			what, call := "the refresh", func() error {
				_, err := v.Refresh(t.Context())
				return err
			}
			var before keyedState
			if c.unlock != 0 {
				what, call = "the Unlock", func() error {
					return v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: lv.tv.ID})
				}
				before = keyedOf(t, v, o.StateRoot, lv.tv.ID)
			}
			refreshed := make(chan error, 1)
			go func() { refreshed <- call() }()
			<-started
			closed := make(chan error, 1)
			go func() { closed <- v.Close() }()
			// Close ends the session's context before it waits at the gate.
			<-v.life.Done()
			close(release)
			if err := <-refreshed; !errors.Is(err, context.Canceled) {
				t.Errorf("%s that Close cut short gives %v, want context.Canceled", what, err)
			}
			if err := <-closed; err != nil {
				t.Fatal(err)
			}
			if n := after.Load(); n != 0 {
				t.Errorf("after Close began, %s read %d more files of %v/, want 0: Close waited for %s", what, n, c.kind, what)
			}
			if n := folders.Load(); n != 0 {
				t.Errorf("after Close began in %s's reading of keys/, %s made %d calls of log/ and packs/, want 0", what, what, n)
			}
			if c.unlock != 0 {
				before.unchanged(t, keyedOf(t, v, o.StateRoot, lv.tv.ID))
			}

			s.failCalls(nil)
			v2 := mustOpen(t, s, lv.u, o)
			got := listing(t, v2)
			for i := range segs {
				if _, ok := v2.Snapshot().Node(format.NodeID{byte(i + 1), 1}); !ok {
					t.Errorf("the reopen does not show the folder of segment %d, which %s cut short did not reach", i+1, what)
				}
			}
			v2.Close()
			fo, _ := testOptions(t, "close ends listing fresh "+c.name)
			fresh := mustOpen(t, s.folder, lv.u, fo)
			want := listing(t, fresh)
			fresh.Close()
			if got != want {
				t.Errorf("the reopen's tree listing is\n%s\nwant a fresh merge's\n%s", got, want)
			}
		})
	}
}

// TestCloseDuringLastKeyRead checks that a key file whose read Close cut
// short is never taken as not ready (design 5.4, "Read errors"; F-188):
// were it, a refresh's reading of keys/ that Close cut short during the read
// of the last file keys/ lists would end with that file classed not ready,
// and timers would keep a first-seen time for a key file that is delivered.
// The session holds K1; a key file of the vault, delivered at its correct
// name, is new since Open, and the store lists it last and holds its read
// until the refresh's context has ended (lastKeyFolder). Close begins during
// that read: the refresh gives context.Canceled, and timers holds no
// first-seen time for the file. Finding new-branches-survive-removal
// (adversarial, MINOR) of the second fix round of the review of slice 4's
// part B1, its mutation m10: no test failed when readKeyRow classed such a
// read not ready. The store lets the read go on all the same once
// heldCallFallback, 30 seconds, has passed, and the test then fails, so
// that a refresh whose context Close does not end (Vault.living) fails it
// with a message rather than at the test binary's time limit (finding
// living-context-unpinned-after-stop-check of the review of the fourth fix
// round).
//
// Rules: F-188.
// Break it by: in readKeyRow, class a read that Close cut short as not
// ready; or run Refresh on the caller's context alone, not one that also
// ends with the session (Vault.living), under which the read is let go only
// by the fallback.
func TestCloseDuringLastKeyRead(t *testing.T) {
	lv := newListingVault(t, "close during last key read")
	o, clock := testOptions(t, "close during last key read")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	ls := &lastKeyFolder{recordingFolder: newRecordingFolder(f)}
	v := mustOpen(t, ls, lv.u, o)
	defer v.Close()
	kf := lv.tv.keyFile(lv.tv.newKey(1), 1, "another password", withHistory(lv.k1))
	name := keyFileName(kf, 1)
	plantFile(t, f.Root(), "keys/"+name, kf)
	started := make(chan struct{})
	released := make(chan bool, 1)
	ls.last, ls.started, ls.released = name, started, released
	clock.Advance(time.Minute)
	refreshed := make(chan error, 1)
	go func() {
		_, err := v.Refresh(t.Context())
		refreshed <- err
	}()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- v.Close() }()
	if err := <-refreshed; !errors.Is(err, context.Canceled) {
		t.Errorf("the refresh that Close cut short gives %v, want context.Canceled", err)
	}
	if !<-released {
		t.Errorf("the read of keys/%s, held until its context ended, was let go only by the fallback after %v: Close did not end the context the refresh runs on (Vault.living), and waited for the read", name, heldCallFallback)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if at, ok := firstSeenOf(loadTimers(t, o.StateRoot, lv.tv.ID), "keys/"+name); ok {
		t.Errorf("Close cut the refresh short during the read of a delivered key file, and timers keeps a first-seen time for it, %v, as for a file not ready (F-188)", at)
	}
}

// lastKeyFolder is a recordingFolder that lists keys/ with the file named
// last at the end, as a store may list it, and, once started is set, holds
// the first read of that file until the read's context has ended, as when
// Close begins during it, or until heldCallFallback has passed (holdCall):
// released then gives whether the end of the read's context let it go.
type lastKeyFolder struct {
	*recordingFolder
	last     string
	started  chan struct{}
	released chan bool
	once     sync.Once
}

func (l *lastKeyFolder) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	if kind == store.KindKey && name == l.last && l.started != nil {
		l.once.Do(func() {
			close(l.started)
			l.released <- holdCall(ctx)
		})
	}
	return l.recordingFolder.Get(ctx, kind, name)
}

func (l *lastKeyFolder) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return l.ListEachHidden(ctx, kind, shard, fn, nil)
}

// ListEachHidden is what ListEach does, for a listing that names hidden
// files too (the main Claude session's decision J99, point 4).
func (l *lastKeyFolder) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	if kind != store.KindKey {
		return l.recordingFolder.ListEachHidden(ctx, kind, shard, fn, hidden)
	}
	var all []store.Item
	if err := l.recordingFolder.ListEachHidden(ctx, kind, shard, func(items []store.Item) error {
		all = append(all, items...)
		return nil
	}, hidden); err != nil {
		return err
	}
	slices.SortStableFunc(all, func(a, b store.Item) int {
		switch {
		case a.Name == l.last && b.Name != l.last:
			return 1
		case b.Name == l.last && a.Name != l.last:
			return -1
		}
		return 0
	})
	return fn(all)
}

// deafFolder is a recordingFolder whose reads go on whatever their context,
// as those of a store whose calls do not stop once it ends, so that only
// the engine's own checks stop a call that reads through it.
type deafFolder struct{ *recordingFolder }

func (d deafFolder) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	return d.recordingFolder.Get(context.WithoutCancel(ctx), kind, name)
}

// TestCloseEndsCallInFlight checks that Close ends the context of a store
// call already in flight in a refresh or an Unlock, so that Close does not
// wait for the call to end of itself (design 4.2: Close cancels the
// context, then takes the gate once the holder has let it go): a refresh,
// and an Unlock's layout check, its reading of keys/ and its tries, run on a
// context that ends with the session (Vault.living). The test holds a store
// call of a refresh's layout check, of its reading of keys/ and of its
// listing of log/, and of an Unlock's layout check, its reading of keys/ and
// a try; not the refresh's shard times, its listing of packs/ or its merge.
// Since the fourth fix round of the review of slice 4's part B1, each check
// between two files reads the session directly, so TestCloseEndsListing no
// longer fails when a call leaves that context; this test holds the calls
// to it (finding living-context-unpinned-after-stop-check of the review of
// that round, and the main Claude session's decision on it, which the owner
// will confirm). The cases of the refresh's layout check and its listing of
// log/, and of a try, came with the sixth fix round (finding
// refresh-held-only-through-keys-listing of the review of the fifth, and the
// main Claude session's decision on it, which the owner will confirm).
// The store (holdFolder) holds one store call of the refresh or the Unlock
// until that call's own context has ended, or until heldCallFallback, 30
// seconds, has passed, and says which release came, so that a call whose
// context Close does not end fails the test with a message rather than
// hanging it. Close begins while the call is held:
//   - Refresh, layout check: the call held is the refresh's layout check
//     (CheckLayout), its first store call.
//   - Refresh, listing keys/: the call held is the refresh's listing of
//     keys/ (ListEach), the first store call of its reading of keys/.
//   - Refresh, listing a shard folder of log/: the call held is the
//     refresh's listing (ListEach) of the first shard folder of log/ it
//     lists, after its reading of keys/ and its shard times of log/.
//   - Refresh, reading a segment: the call held is the refresh's read (Get)
//     of the first segment it reads, in that shard folder.
//   - Unlock, layout check: the call held is the Unlock's layout check
//     (CheckLayout), its first store call.
//   - Unlock, reading keys/: the call held is the Unlock's read of K2's key
//     file, new since Open, the first file of keys/ its reading reads.
//   - Unlock, a try's read: the call held is the read of K2's key file by
//     the try of K2's password (loadKeyFile), the Unlock's second read of
//     that file, after its reading of keys/ read it (nthCall).
//
// In each, the end of the call's context lets it go, the refresh or the
// Unlock gives context.Canceled, and Close returns. An Unlock that Close cut
// short changes nothing (keyedState), and a reopen gives the tree listing of
// a fresh merge (F-211), with the two segments that arrived since Open.
//
// Rules: F-211.
// Break it by: run Unlock's layout check and its reading of keys/ on the
// caller's context, not one that also ends with the session (Vault.living),
// under which the cases of the Unlock's layout check and its reading of
// keys/ fail, their held calls let go only by the fallback (with either
// change alone, its own case fails); or run its tries on the caller's
// context, under which the case of a try's read fails so; or run Refresh on
// the caller's context alone, under which each case of a refresh fails so;
// or run only the refresh's listing of log/ and packs/ and its merge
// (refreshFolder) on the caller's context, under which the cases of its
// listing of a shard folder of log/ and of its read of a segment fail so;
// or only its layout check, under which the case of its layout check fails
// so.
func TestCloseEndsCallInFlight(t *testing.T) {
	const p2 = "the password of K2"
	for _, c := range []struct {
		name string
		// unlock makes the call an Unlock of K2's password; otherwise it is a
		// refresh.
		unlock bool
		// hold accepts the store call the case holds.
		hold func(storeCall) bool
	}{
		{"Refresh, layout check", false, func(c storeCall) bool { return c.Method == "CheckLayout" }},
		{"Refresh, listing keys/", false, func(c storeCall) bool { return c.Method == "ListEach" && c.Kind == store.KindKey }},
		{"Refresh, listing a shard folder of log/", false, func(c storeCall) bool { return c.Method == "ListEach" && c.Kind == store.KindSegment }},
		{"Refresh, reading a segment", false, func(c storeCall) bool { return c.Method == "Get" && c.Kind == store.KindSegment }},
		{"Unlock, layout check", true, func(c storeCall) bool { return c.Method == "CheckLayout" }},
		{"Unlock, reading keys/", true, func(c storeCall) bool { return c.Method == "Get" && c.Kind == store.KindKey }},
		{"Unlock, a try's read", true, nthCall(2, func(c storeCall) bool { return c.Method == "Get" && c.Kind == store.KindKey })},
	} {
		t.Run(c.name, func(t *testing.T) {
			lv := newListingVault(t, "close ends call in flight "+c.name)
			o, clock := testOptions(t, "close ends call in flight "+c.name)
			f := newVaultFolder(t)
			root := f.Root()
			putKeyFile(t, f, 0, lv.kf0)
			s := newHoldFolder(f)
			v := mustOpen(t, s, lv.u, o)
			t.Cleanup(func() { v.Close() })
			// New since Open: K2's key file, which lists K1 and opens with p2,
			// and two segments of the vault, which the call cut short does not
			// merge.
			kf2 := lv.tv.keyFile(lv.tv.newKey(1), 1, p2, withHistory(lv.k1))
			plantFile(t, root, "keys/"+keyFileName(kf2, 1), kf2)
			segs := [][]byte{lv.tv.segment(lv.k1, 1), lv.tv.segment(lv.k1, 2)}
			for _, b := range segs {
				plantFile(t, root, "log/"+segName(b), b)
			}
			clock.Advance(time.Minute)
			what, call := "the refresh", func() error {
				_, err := v.Refresh(t.Context())
				return err
			}
			var before keyedState
			if c.unlock {
				what, call = "the Unlock", func() error {
					return v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: lv.tv.ID})
				}
				before = keyedOf(t, v, o.StateRoot, lv.tv.ID)
			}
			// No call of the session is in flight, so the hold is set here.
			s.hold = c.hold
			done := make(chan error, 1)
			go func() { done <- call() }()
			select {
			case <-s.started:
			case err := <-done:
				t.Fatalf("%s gave %v before it made the store call the case holds", what, err)
			}
			closed := make(chan error, 1)
			go func() { closed <- v.Close() }()
			err := <-done
			if !<-s.released {
				t.Errorf("the store call of %s that the case holds until its context ends was let go only by the fallback after %v: Close did not end the context the call runs on (Vault.living), and waited for it", what, heldCallFallback)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s that Close cut short gives %v, want context.Canceled", what, err)
			}
			if err := <-closed; err != nil {
				t.Fatal(err)
			}
			if c.unlock {
				before.unchanged(t, keyedOf(t, v, o.StateRoot, lv.tv.ID))
			}

			v2 := mustOpen(t, f, lv.u, o)
			got := listing(t, v2)
			for i := range segs {
				if _, ok := v2.Snapshot().Node(format.NodeID{byte(i + 1), 1}); !ok {
					t.Errorf("the reopen does not show the folder of segment %d, which %s cut short did not merge", i+1, what)
				}
			}
			v2.Close()
			fo, _ := testOptions(t, "close ends call in flight fresh "+c.name)
			fresh := mustOpen(t, f, lv.u, fo)
			want := listing(t, fresh)
			fresh.Close()
			if got != want {
				t.Errorf("the reopen's tree listing is\n%s\nwant a fresh merge's\n%s", got, want)
			}
		})
	}
}

// heldCallFallback is how long a test's store holds a call that waits for
// the call's context to end (holdCall) before it lets the call go on all
// the same, so that a test whose call runs on a context that Close does not
// end fails with a message rather than at the test binary's time limit
// (finding living-context-unpinned-after-stop-check of the review of the
// fourth fix round of the review of slice 4's part B1).
const heldCallFallback = 30 * time.Second

// holdCall holds its caller, a store call, until ctx has ended or
// heldCallFallback has passed, and reports whether the end of ctx let it go.
func holdCall(ctx context.Context) bool {
	fallback := time.NewTimer(heldCallFallback)
	defer fallback.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-fallback.C:
		return false
	}
}

// holdFolder is a recordingFolder that holds the first of its calls that
// hold accepts, given as a storeCall, until that call's own context has
// ended or heldCallFallback has passed (holdCall), and then lets it go on:
// started is closed as the hold begins, and released then gives whether the
// end of the call's context let it go. hold is set while no call is in
// flight. It also holds a PutNew until the test releases it (holdPutNew;
// the slice 5 plan's 2.1), which no test that sets only hold sees.
type holdFolder struct {
	*recordingFolder
	hold     func(storeCall) bool
	started  chan struct{}
	released chan bool
	once     sync.Once
	// put is the hold of a PutNew that holdPutNew armed, nil for none.
	put atomic.Pointer[putHold]
}

var _ interface {
	store.Store
	store.LayoutChecker
	store.ShardTimer
	store.BatchLister
} = (*holdFolder)(nil)

func newHoldFolder(f *store.Folder) *holdFolder {
	return &holdFolder{recordingFolder: newRecordingFolder(f), started: make(chan struct{}), released: make(chan bool, 1)}
}

// nthCall returns a hold for holdFolder that accepts the n-th call, counting
// from 1, of those that match accepts, and no other. It counts in the calls
// of one session, which the gate makes one at a time.
func nthCall(n int, match func(storeCall) bool) func(storeCall) bool {
	seen := 0
	return func(c storeCall) bool {
		if !match(c) {
			return false
		}
		seen++
		return seen == n
	}
}

// wait holds the call c, made on ctx, when it is the first that hold
// accepts.
func (h *holdFolder) wait(ctx context.Context, c storeCall) {
	if h.hold == nil || !h.hold(c) {
		return
	}
	h.once.Do(func() {
		close(h.started)
		h.released <- holdCall(ctx)
	})
}

func (h *holdFolder) CheckLayout(ctx context.Context) error {
	h.wait(ctx, storeCall{Method: "CheckLayout"})
	return h.recordingFolder.CheckLayout(ctx)
}

func (h *holdFolder) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	h.wait(ctx, storeCall{Method: "Get", Kind: kind, Name: name})
	return h.recordingFolder.Get(ctx, kind, name)
}

func (h *holdFolder) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return h.ListEachHidden(ctx, kind, shard, fn, nil)
}

// ListEachHidden is held as ListEach is, under that method's name (the
// main Claude session's decision J99, point 4).
func (h *holdFolder) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	h.wait(ctx, storeCall{Method: "ListEach", Kind: kind, Name: shard})
	return h.recordingFolder.ListEachHidden(ctx, kind, shard, fn, hidden)
}

// putHold is a hold of one PutNew of a holdFolder that the test releases
// (holdPutNew; the slice 5 plan's 2.1): the first PutNew that match accepts
// waits, before the wrapped call or, with after set, once it has returned,
// until release is called or heldCallFallback has passed, and then goes
// on, giving what the wrapped call gave. started is closed as the hold
// begins, and released then gives whether release, not the fallback, let
// it go. store.Folder's PutNew checks its context just before its rename,
// so a test of what Close does once a segment is in the folder holds after
// (the plan's S5-25; TestCommitCloseAfterSegment).
type putHold struct {
	match    func(storeCall) bool
	after    bool
	started  chan struct{}
	released chan bool
	free     chan struct{}
	take     sync.Once
	let      sync.Once
}

// release lets the held PutNew go on, or the one the hold takes later pass
// at once; a second call does nothing.
func (p *putHold) release() { p.let.Do(func() { close(p.free) }) }

// wait holds c, a PutNew, when it is the first that p accepts.
func (p *putHold) wait(c storeCall) {
	if !p.match(c) {
		return
	}
	p.take.Do(func() {
		close(p.started)
		fallback := time.NewTimer(heldCallFallback)
		defer fallback.Stop()
		select {
		case <-p.free:
			p.released <- true
		case <-fallback.C:
			p.released <- false
		}
	})
}

// holdPutNew arms h to hold the first PutNew that match accepts, once the
// wrapped call has returned when after is set, and before it otherwise,
// and returns the hold; tb's cleanup releases it, so that a test that fails
// never leaves the call held. It is called while no call of the session is
// in flight, as hold is set.
func (h *holdFolder) holdPutNew(tb testing.TB, match func(storeCall) bool, after bool) *putHold {
	tb.Helper()
	p := &putHold{match: match, after: after, started: make(chan struct{}), released: make(chan bool, 1), free: make(chan struct{})}
	h.put.Store(p)
	tb.Cleanup(p.release)
	return p
}

func (h *holdFolder) PutNew(ctx context.Context, kind store.Kind, name string, rd io.Reader) error {
	c := storeCall{Method: "PutNew", Kind: kind, Name: name}
	p := h.put.Load()
	if p != nil && !p.after {
		p.wait(c)
	}
	err := h.recordingFolder.PutNew(ctx, kind, name, rd)
	if p != nil && p.after {
		p.wait(c)
	}
	return err
}

// keyedState is what an Unlock that Close or its context cut short leaves
// as it was (Vault.Unlock; the main Claude session's decision on finding
// close-waits-for-unlock of the third fix round of the review of slice 4's
// part B1): the session's rows of keys/, by name, class and size; this
// device's timers, and the bytes of its anchors and keyfiles; and Status.
type keyedState struct {
	rows   []string
	timers *state.Timers
	files  map[string][]byte
	status Status
}

// keyedOf returns the keyedState of the session v of the vault vault, whose
// state is under root. It reads the session's rows without the gate, so no
// call of v may be in flight.
func keyedOf(tb testing.TB, v *Vault, root string, vault [16]byte) keyedState {
	tb.Helper()
	var rows []string
	for _, r := range v.keys.rows {
		rows = append(rows, fmt.Sprintf("%s class %d, %d bytes", r.name, r.class, r.size))
	}
	return keyedState{rows: rows, timers: loadTimers(tb, root, vault), files: keyState(tb, root), status: v.Status()}
}

// unchanged fails tb unless now is k.
func (k keyedState) unchanged(tb testing.TB, now keyedState) {
	tb.Helper()
	if !slices.Equal(now.rows, k.rows) {
		tb.Errorf("the Unlock cut short changed the session's rows of keys/ from\n%q\nto\n%q", k.rows, now.rows)
	}
	if !reflect.DeepEqual(now.timers, k.timers) {
		tb.Errorf("the Unlock cut short changed this device's timers from %+v to %+v", *k.timers, *now.timers)
	}
	if !maps.EqualFunc(now.files, k.files, bytes.Equal) {
		tb.Error("the Unlock cut short changed this device's anchors or keyfiles")
	}
	if !reflect.DeepEqual(now.status, k.status) {
		tb.Errorf("the Unlock cut short changed Status from %+v to %+v", k.status, now.status)
	}
}

// TestPastBudgetFilesWaitForFullListing checks S4-11's rule as written (the
// slice 4 plan's 5.7 and R8), as the owner decided on the plan's question
// Q28 on 2026-12-13, its option (b), for the shard folders of log/: a file
// of log/ past the budget of S4-11 is read again only at each full listing
// and when the keys held change, not whenever a new file lands in its shard
// folder, and a new file there that no row keeps, a real segment included,
// waits for the next full listing, since the session keeps nothing of the
// files past the budget one by one to tell it from them (finding
// pastcap-reread-when-new-file-arrives-residual of the third fix round of
// the review of slice 4's part B1). With the budget lowered through
// Options to room for one row by name, the shard folder ab of log/ holds ten
// segments under a key K2 that the device does not hold, waiting for their
// key (F-023), under names that do not fit (F-019), as a writer with no key
// can plant, beside a segment of the vault at its correct name (F-014):
// Open reads each once, keeps the identification of one planted file,
// counts nine past the budget, and merges the segment. Then, before each of
// five refreshes within the first full listing's 10 minutes, a segment of
// the vault lands in ab at its correct name, which changes the folder's
// time, so each refresh lists ab: no refresh reads a planted file again,
// nor a new segment, none of which merges, and Status still counts nine;
// but the merged segment's own file, whose time changed before the first of
// them, is read by that refresh, once, and its row records its new time,
// since it is the row's file whatever its size and time. The next full
// listing reads each planted file past the budget once and each new
// segment once, merges all five, and reads the merged segment's file no
// more.
//
// Rules: F-019, F-017, F-014, F-023.
// Break it by: in folderListing.stick, return nil, so that each listing of
// a shard folder reads its files that no row keeps; or, in lister.handle,
// leave a seen row's file at its correct name unread with the others while
// stick is set (the merged segment's new time is then not recorded).
func TestPastBudgetFilesWaitForFullListing(t *testing.T) {
	lv := newListingVault(t, "past budget wait")
	tv, k1 := lv.tv, lv.k1
	o, clock := testOptions(t, "past budget wait")
	o.caps = &tableCaps{keyRows: 4096, segBytes: nameRowCost("log/ab/planted 00.ccj"), folderBytes: 128 << 10}
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	root := f.Root()
	k2 := tv.newKey(0)
	var planted []string
	for i := range 10 {
		b := tv.segmentOf(k2, byte(40+i), 1, [32]byte{}, folderPut(byte(40+i), 1, 1))
		name := fmt.Sprintf("ab/planted %02d.ccj", i)
		plantFile(t, root, "log/"+name, b)
		planted = append(planted, name)
	}
	// The merged segment and the new ones, each drawn until its object id
	// falls in ab.
	var arrivals [][]byte
	for tag := byte(1); len(arrivals) < 6; tag++ {
		for n := 0; ; n++ {
			if n > 1<<14 {
				t.Fatal("no segment of the test vault falls in the shard folder ab")
			}
			if b := tv.segmentOf(k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)); wire.ObjectIDOf(b).Shard() == "ab" {
				arrivals = append(arrivals, b)
				break
			}
		}
	}
	merged := arrivals[5]
	arrivals = arrivals[:5]
	plantFile(t, root, "log/"+segName(merged), merged)
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	if _, ok := v.Snapshot().Node(format.NodeID{6, 1}); !ok {
		t.Fatal("Open did not merge the segment at its correct name in ab")
	}
	if n := v.Status().Overflow.Segments; n != 9 {
		t.Fatalf("after Open, Status.Overflow counts %d segments, want 9 of the 10 planted past the budget", n)
	}
	reads := func(names []string) int {
		n := 0
		for _, r := range readsOf(s.Calls(), store.KindSegment, names) {
			n += r
		}
		return n
	}
	var landed []string
	shown := func() int {
		n := 0
		for i := range landed {
			if _, ok := v.Snapshot().Node(format.NodeID{byte(1 + i), 1}); ok {
				n++
			}
		}
		return n
	}
	base := reads(planted)
	mergedReads := gets(s.Calls(), store.KindSegment, segName(merged))
	setModTime(t, root, "log/"+segName(merged), fakeEpoch.Add(time.Hour))
	for i, b := range arrivals {
		plantFile(t, root, "log/"+segName(b), b)
		landed = append(landed, segName(b))
		setModTime(t, root, "log/ab", fakeEpoch.Add(time.Duration(2*(i+1))*time.Second))
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if n := reads(planted) - base; n != 0 {
			t.Errorf("refresh %d, before the full listing: the planted files past the budget were read %d times again, want 0 (S4-11)", i+1, n)
		}
		if n := reads(landed); n != 0 || shown() != 0 {
			t.Errorf("refresh %d, before the full listing: the new segments were read %d times and %d of them merged, want none: a new file in a shard folder that holds files past the budget waits for the next full listing", i+1, n, shown())
		}
		if n := v.Status().Overflow.Segments; n != 9 {
			t.Errorf("refresh %d: Status.Overflow counts %d segments, want 9, as the last full listing counted them", i+1, n)
		}
		if n := gets(s.Calls(), store.KindSegment, segName(merged)) - mergedReads; n != 1 {
			t.Errorf("after refresh %d, the merged segment's file, whose time changed before the first refresh, was read %d times, want 1", i+1, n)
		}
	}
	id := wire.ObjectIDOf(merged)
	if e, ok := recordedEntry(t, o.StateRoot, lv.tv.ID, id); !ok || e.ModTime != modTimeOf(t, root, "log/"+segName(merged)) {
		t.Errorf("seen/xx records the merged segment's time %d (%v), want its file's new time %d", e.ModTime, ok, modTimeOf(t, root, "log/"+segName(merged)))
	}
	clock.Set(fakeEpoch.Add(o.Limits.FullListing))
	mustRefresh(t, v)
	if n := reads(planted) - base; n != 9 {
		t.Errorf("the full listing read the planted files %d times again, want 9: each past the budget once", n)
	}
	if n := reads(landed); n != len(landed) || shown() != len(landed) {
		t.Errorf("the full listing read the new segments %d times and merged %d of them, want %d and %d", n, shown(), len(landed), len(landed))
	}
	if n := gets(s.Calls(), store.KindSegment, segName(merged)) - mergedReads; n != 1 {
		t.Errorf("the full listing read the merged segment's file again: %d reads since Open, want 1", n)
	}
}

// TestSeenRowFileWhileFolderWaits checks how a listing between full listings
// handles the file at a seen row's correct name in a shard folder whose last
// listing counted files past the budget of S4-11, and whose other files that
// no row keeps it therefore leaves unread (S4-11's rule as written, the
// owner's decision of 2026-12-13 on the slice 4 plan's question Q28, (b);
// TestPastBudgetFilesWaitForFullListing): such a file is handled only when
// its size or time differs from what its row records, and it is then counted
// as the last listing counted it, not once more (the main Claude session's
// decision on finding seen-row-exception-recounts-and-rereads of the
// adversarial check of the design of that decision). The budget, lowered
// through Options, holds one row by name.
//   - In the shard folder ab, three segments under a key K2 that the device
//     does not hold lie under names that do not fit them (F-019, F-023),
//     beside a merged segment M at its correct name: Open keeps one planted
//     file's identification, counts two past the budget, and merges M. A
//     writer with no key then puts a file past the segment cap at M's
//     correct name, and changes ab's time before each of five refreshes
//     within the first full listing's 10 minutes: no refresh reads that
//     file, which is listed at a size past the cap (F-007, F-117), and
//     Status counts two after each, as the last full listing did; the full
//     listing then counts three, that file among them, and the view shows
//     M's folder throughout.
//   - A segment under K2, merged in a session that held K2, a first Open
//     with the recovery key that met K1's and K2's key files in one pass,
//     F-076 refusing the password slot of K2's (F-083), waits for its key in
//     the next session, opened with K1's password (F-023), whose Open is
//     made to rebuild the tree (forceRebuild; the main Claude session's
//     decision C7 of 2026-12-14), since an Open that takes the cache keeps
//     the segment's records, merged before (TestCacheKeepsMergedSegments).
//     (Before the
//     binding of a key id to its key, the owner's decision on question Q24
//     of the slice 4 plan, the first session was opened with K1's password
//     and made K2, which listed no key, current through Unlock with K2's
//     password, which the binding refuses.) The budget is taken by planted
//     files in the folder "!a", listed first, so Open counts the segment's
//     file past the budget with two planted files.
//     Its shard folder's time then changes before each of five refreshes
//     within the first full listing's 10 minutes: none reads the segment,
//     whose file is as its row records it, and Status counts three after
//     each.
//
// Rules: F-019, F-023, F-007, F-117.
// Break it by: let the file at a seen row's correct name through, while a
// listing leaves the files that no row keeps in its folder unread, whatever
// its size and time, and count it past the budget again when it overflows
// (lister.handle, lister.overflow).
func TestSeenRowFileWhileFolderWaits(t *testing.T) {
	lv := newListingVault(t, "seen row file waits")

	t.Run("a file past the cap at a merged row's correct name", func(t *testing.T) {
		tv, k1 := lv.tv, lv.k1
		o, clock := testOptions(t, "seen row file past cap")
		o.caps = &tableCaps{keyRows: 4096, segBytes: nameRowCost("log/ab/planted 00.ccj"), folderBytes: 128 << 10}
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		root := f.Root()
		k2 := tv.newKey(0)
		for i := range 3 {
			b := tv.segmentOf(k2, byte(40+i), 1, [32]byte{}, folderPut(byte(40+i), 1, 1))
			plantFile(t, root, fmt.Sprintf("log/ab/planted %02d.ccj", i), b)
		}
		var m []byte
		for n := 0; m == nil; n++ {
			if n > 1<<14 {
				t.Fatal("no segment of the test vault falls in the shard folder ab")
			}
			if b := tv.segmentOf(k1, 6, 1, [32]byte{}, folderPut(6, 1, 1)); wire.ObjectIDOf(b).Shard() == "ab" {
				m = b
			}
		}
		plantFile(t, root, "log/"+segName(m), m)
		s := newRecordingFolder(f)
		v := mustOpen(t, s, lv.u, o)
		defer v.Close()
		if _, ok := v.Snapshot().Node(format.NodeID{6, 1}); !ok {
			t.Fatal("Open did not merge M")
		}
		if n := v.Status().Overflow.Segments; n != 2 {
			t.Fatalf("after Open, Status.Overflow counts %d segments, want 2 of the 3 planted past the budget", n)
		}
		plantFile(t, root, "log/"+segName(m), bytes.Repeat([]byte{0xAB}, format.SegmentMaxSize+100))
		before := gets(s.Calls(), store.KindSegment, segName(m))
		for i := range 5 {
			setModTime(t, root, "log/ab", fakeEpoch.Add(time.Duration(2*(i+1))*time.Second))
			clock.Advance(time.Minute)
			mustRefresh(t, v)
			if n := v.Status().Overflow.Segments; n != 2 {
				t.Errorf("refresh %d, before the full listing: Status.Overflow counts %d segments, want 2, as the last full listing counted them", i+1, n)
			}
			if _, ok := v.Snapshot().Node(format.NodeID{6, 1}); !ok {
				t.Errorf("refresh %d: the view lacks M's folder", i+1)
			}
		}
		if n := gets(s.Calls(), store.KindSegment, segName(m)) - before; n != 0 {
			t.Errorf("the refreshes read the file past the segment cap at M's correct name %d times, want 0 (F-007)", n)
		}
		clock.Set(fakeEpoch.Add(o.Limits.FullListing))
		mustRefresh(t, v)
		if n := v.Status().Overflow.Segments; n != 3 {
			t.Errorf("after the full listing, Status.Overflow counts %d segments, want 3: the 2 planted and the file at M's correct name", n)
		}
		if _, ok := v.Snapshot().Node(format.NodeID{6, 1}); !ok {
			t.Error("after the full listing, the view lacks M's folder")
		}
	})

	t.Run("a seen segment waiting for its key", func(t *testing.T) {
		tv := lv.tv
		k2, k3 := tv.newKey(0), tv.newKey(0)
		const p2 = "the second password"
		o, clock := testOptions(t, "seen row file key waiting")
		o.caps = &tableCaps{keyRows: 4096, segBytes: nameRowCost("log/!a/planted 00.ccj"), folderBytes: 128 << 10}
		f := newVaultFolder(t)
		root := f.Root()
		// K1's key file, opened by K1's password as lv.kf0 is, at a fileGen
		// above K2's, so the recovery key opens it first and the pass then
		// opens K2's, whose password slot F-076 refuses.
		putKeyFile(t, f, 2, tv.keyFile(lv.k1, 2, "a password"))
		below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
		putKeyFile(t, f, 1, tv.keyFileAt(lowFloor, 1, k2, 1, p2, below))
		for i := range 3 {
			planted := tv.segmentOf(k3, byte(40+i), 1, [32]byte{}, folderPut(byte(40+i), 1, 1))
			plantFile(t, root, fmt.Sprintf("log/!a/planted %02d.ccj", i), planted)
		}
		s := newRecordingFolder(f)
		v := mustOpen(t, s, Unlocker{RecoveryKey: tv.recoveryKey(), VaultID: tv.ID}, o)
		b := tv.segmentOf(k2, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, root, "log/"+segName(b), b)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		if _, ok := v.Snapshot().Node(format.NodeID{7, 1}); !ok {
			t.Fatal("the segment under K2 did not merge in the session that holds K2's key")
		}
		v.Close()

		v = mustOpen(t, s, lv.u, forceRebuild(o))
		defer v.Close()
		if r := v.seen.row(wire.ObjectIDOf(b)); r == nil || r.flags&rowUnmerged == 0 {
			t.Fatal("the session that does not hold K2's key holds the records of the segment under K2")
		}
		if n := v.Status().Overflow.Segments; n != 3 {
			t.Fatalf("after the second Open, Status.Overflow counts %d segments, want 3: 2 planted and the segment waiting for K2", n)
		}
		shard := wire.ObjectIDOf(b).Shard()
		open := clock.Now()
		before := gets(s.Calls(), store.KindSegment, segName(b))
		for i := range 5 {
			setModTime(t, root, "log/"+shard, fakeEpoch.Add(time.Duration(10+2*i)*time.Second))
			clock.Set(open.Add(time.Duration(i+1) * time.Minute))
			mustRefresh(t, v)
			if n := v.Status().Overflow.Segments; n != 3 {
				t.Errorf("refresh %d, before the full listing: Status.Overflow counts %d segments, want 3, as the last full listing counted them", i+1, n)
			}
		}
		if n := gets(s.Calls(), store.KindSegment, segName(b)) - before; n != 0 {
			t.Errorf("with the keys held unchanged, five refreshes read the segment waiting for K2 %d times, want 0 (LR-10)", n)
		}
	})
}
