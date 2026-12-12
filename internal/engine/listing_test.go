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
// the same, also after a restart (design 5.4). Open with no cache of the
// tree reads each segment of the seen set once more to rebuild the tree
// (design 5.2 step 6 and 5.4.1; the plan's 3.1 step 7 and 3.4), so after a
// restart each has been read twice, and the rebuilt tree holds both. Open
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
			// time, across a restart too, so the listing does not read
			// either again. The second Open, with no cache of the tree,
			// reads each once to rebuild the tree, which then holds the
			// folder each segment puts (testVault.segment).
			v.Close()
			v = mustOpen(t, s, lv.u, o)
			want("at a second Open", segShards, packShards)
			for _, c := range []struct {
				name string
				tag  byte
			}{{oddName, 3}, {lateName, 4}} {
				if got := gets(s.Calls(), store.KindSegment, c.name); got != 2 {
					t.Errorf("after three full listings and a restart, log/%s was read %d times, want 2: once by the first Open's listing, once by the second Open's rebuild of the tree", c.name, got)
				}
				if _, ok := v.Snapshot().Node(format.NodeID{c.tag, 1}); !ok {
					t.Errorf("after a restart, the rebuilt tree does not hold the folder that log/%s puts", c.name)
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
