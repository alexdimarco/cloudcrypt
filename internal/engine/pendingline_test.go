// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of how this device resolves a pending own line (the slice 5
// plan's S5-5, 3.6 and its 6.2 row of TestPendingLineResolved, sub-step 3),
// on F-228 as written until the owner answers the plan's question P-35 (the
// main Claude session's decision J90).

import (
	"encoding/hex"
	"errors"
	"fmt"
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

// errShardUnlistable is the error a test's store gives for the listing of a
// shard folder of log/ that it cannot list now.
var errShardUnlistable = errors.New("engine test: this shard folder cannot be listed now")

// pendingFixture is the fixture of a case of TestPendingLineResolved: a
// session, its state reached through a faultDir, in which the device has
// committed once, at sequence 1 (r1), and then committed the batch of the
// node {0x0c, 2} at 2 with its segment's PutNew failing, which left the
// line at 2 pending, of the segment seg (its object id id and SHA-256
// sha), its bytes in the folder or not as the failure left them.
type pendingFixture struct {
	*crashFixture
	seg []byte
	id  wire.ObjectID
	sha [32]byte
	// waitOldest is the first-seen time Status.Waiting.Own gave the line
	// at the first commit that waited for it (wantWaits).
	waitOldest time.Time
}

// newPendingFixture returns the fixture of the case name, the segment's
// PutNew failing after the wrapped call has returned, the segment at its
// name, when after is set (the folder's flush after the rename failing,
// F-182), and before the call otherwise, writing nothing. edit, when set,
// is given the options before the session that commits opens.
func newPendingFixture(t *testing.T, name string, after bool, edit func(*Options)) *pendingFixture {
	t.Helper()
	a := newAcceptFixture(t, "pending line resolved, "+name)
	a.v.Close()
	if edit != nil {
		edit(&a.o)
	}
	x := &pendingFixture{crashFixture: &crashFixture{acceptFixture: a, fd: a.faultOpen()}}
	x.r1 = mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(1)}})
	fail := func(c storeCall) error {
		if c.Method == "PutNew" && c.Kind == store.KindSegment {
			return storePutErr(c, errInjected)
		}
		return nil
	}
	if after {
		a.s.failAfterCalls(fail)
	} else {
		a.s.failCalls(fail)
	}
	_, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(2)}})
	a.s.failCalls(nil)
	a.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) {
		t.Fatalf("the commit at 2 whose segment's PutNew fails: %v; want that failure", err)
	}
	line := ownLineRead(t, a.o.StateRoot, a.tv.ID, x.r1.Tag, 2)
	if line.State != state.OwnPending {
		t.Fatalf("after the commit at 2 whose PutNew failed, its line is in state %d; want pending (F-228)", line.State)
	}
	x.id, x.sha = wire.ObjectID(line.ObjectID()), line.SHA256
	if after {
		x.seg = readFile(t, a.f.Root(), format.SegmentPath(x.id))
	}
	return x
}

// shard returns the shard folder of log/ of the pending line's segment.
func (x *pendingFixture) shard() string { return x.id.Shard() }

// failListingOnce makes the store fail, with errShardUnlistable, the next
// listing of the pending line's shard folder, and only that one, as a
// folder not ready for a moment gives, so that a commit's refresh does not
// list it and the commit's own listing of step 6 does.
func (x *pendingFixture) failListingOnce() {
	var done atomic.Bool
	shard := x.shard()
	x.s.failCalls(func(c storeCall) error {
		if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard && !done.Swap(true) {
			return errShardUnlistable
		}
		return nil
	})
}

// wantWaits commits the batch of the node {0x0c, 3} and wants Commit to
// wait for the line at 2, writing nothing: an error of class wire.Waiting
// that names the line's tag and number (decision J90), wrapping want when
// it is set (C5-6), no PutNew and no save of a facts file, an own line or
// own/chain; the line still pending; and Status.Waiting.Own counting the
// one line, from the first time a commit or Open found it so, the same at
// each later wait (S5-33).
func (x *pendingFixture) wantWaits(t *testing.T, when string, want error) {
	t.Helper()
	calls, puts := len(x.fd.Calls()), x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	tag := hex.EncodeToString(x.r1.Tag[:])
	if !errors.Is(err, wire.Waiting) || err == nil || !strings.Contains(err.Error(), tag) || !strings.Contains(err.Error(), "sequence 2 ") {
		t.Errorf("%s, Commit gives %v, %v; want an error of class wire.Waiting naming tag %s and sequence 2, the pending line neither published nor abandoned (S5-5; decision J90)", when, tagSeq{r.Tag, r.Seq}, err, tag)
	}
	if want != nil && !errors.Is(err, want) {
		t.Errorf("%s, Commit gives %v; want it to wrap %v, the listing's error (C5-6)", when, err, want)
	}
	if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || x.puts() != puts {
		t.Errorf("%s, Commit saved %v and made %d PutNew; want nothing written while it waits", when, got, x.puts()-puts)
	}
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.SHA256 != x.sha || got.State != state.OwnPending {
		t.Errorf("%s, the last line at 2 is %x in state %d; want the pending line %x, still pending", when, got.SHA256[:4], got.State, x.sha[:4])
	}
	own := x.v.Status().Waiting.Own
	switch {
	case own.Count != 1:
		t.Errorf("%s, Status.Waiting.Own is %+v; want the one pending line counted (S5-33)", when, own)
	case x.waitOldest.IsZero():
		x.waitOldest = own.Oldest
		if own.Oldest.IsZero() || own.Oldest.After(x.clock.Now()) || own.PastGrace != 0 {
			t.Errorf("%s, Status.Waiting.Own is %+v at %v; want the line counted from a time no later than now, not past the grace (S5-33)", when, own, x.clock.Now())
		}
	case !own.Oldest.Equal(x.waitOldest):
		t.Errorf("%s, Status.Waiting.Own counts the line from %v; want %v, the first time the session found it so (S5-33)", when, own.Oldest, x.waitOldest)
	}
}

// wantReused commits the batch of the node {0x0c, 3} and wants it sealed
// at 2 again after r1, the pending line abandoned (F-228: a pending
// segment that never reached the folder gives its number up again;
// F-103).
func (x *pendingFixture) wantReused(t *testing.T, when string) {
	t.Helper()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if err != nil {
		t.Fatalf("%s, Commit: %v; want it sealed at 2 again, the line abandoned", when, err)
	}
	wantChainAfter(t, x.acceptFixture, r, x.r1.Tag, 2, x.r1.SHA256)
	if st := x.lineState(t); st != state.OwnAbandoned {
		t.Errorf("%s, the pending line at 2 is in state %d; want abandoned (S5-5)", when, st)
	}
	if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
		t.Errorf("%s, Status.Waiting.Own is %+v; want nothing waited for once the line is abandoned (S5-33)", when, own)
	}
}

// wantNext commits the batch of the node {0x0c, 3} after the line at 2 was
// found, and wants the line published and the commit sealed at 3 after the
// segment at 2, no number used twice, and Status.Waiting.Own counting
// nothing then. With written, the segment at 2 found by the commit's own
// listing of step 6 alone, which the view does not hold, the first commit
// is instead refused with an error of class wire.Waiting, writing nothing
// to the vault folder and no facts file, the line saved published, and
// own/chain repaired after it, and the segment counted by
// Status.Waiting.Own (S5-24, S5-33); and the commit after it, a full
// listing due by then, whose refresh admits the segment, is the one sealed
// at 3.
func (x *pendingFixture) wantNext(t *testing.T, when string, written bool) {
	t.Helper()
	if written {
		calls, puts := len(x.fd.Calls()), x.puts()
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if !errors.Is(err, wire.Waiting) || r.Segment != (wire.ObjectID{}) {
			t.Errorf("%s, Commit gives %v, %v; want an error of class wire.Waiting, the line published by its own listing while the view does not hold the segment (S5-24)", when, tagSeq{r.Tag, r.Seq}, err)
		}
		if got := x.fd.Calls()[calls:]; x.puts() != puts || countOf(got, "SaveFacts") > 0 {
			t.Errorf("%s, Commit saved %v and made %d PutNew; want the published line and own/chain's repair alone saved, nothing written to the vault folder and no facts file (S5-24)", when, ownWrites(got), x.puts()-puts)
		}
		if st := x.lineState(t); st != state.OwnPublished {
			t.Errorf("%s, the line at 2 is in state %d; want it saved published before Commit refused (F-228)", when, st)
		}
		if own := x.v.Status().Waiting.Own; own.Count != 1 || own.PastGrace != 0 {
			t.Errorf("%s, Status.Waiting.Own is %+v; want the segment at 2 counted (S5-33)", when, own)
		}
		when += ", then the next commit"
		// A full listing, due once Limits.FullListing has passed, lists the
		// shard folder whatever its tries before.
		x.clock.Advance(x.o.Limits.FullListing)
	}
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if err != nil {
		t.Errorf("%s, Commit: %v; want it sealed at 3 after the segment at 2, found", when, err)
	} else {
		wantChainAfter(t, x.acceptFixture, r, x.r1.Tag, 3, x.sha)
	}
	if st := x.lineState(t); st != state.OwnPublished {
		t.Errorf("%s, the line at 2 is in state %d; want published, a file with its object id found (F-228)", when, st)
	}
	if twice := usedTwice(segmentNumbers(t, x.acceptFixture)); len(twice) > 0 {
		t.Errorf("%s, two segments carry %v; want no number used twice (F-228, F-103)", when, twice)
	}
	if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
		t.Errorf("%s, Status.Waiting.Own is %+v; want nothing waited for (S5-33)", when, own)
	}
}

// lineState returns the state on disk of the pending line of the fixture.
func (x *pendingFixture) lineState(t *testing.T) state.OwnState {
	t.Helper()
	sh, err := openStateRO(t, x.o.StateRoot, x.tv.ID).LoadOwnTag(x.r1.Tag, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range sh.Lines {
		if l.SHA256 == x.sha {
			return l.State
		}
	}
	t.Fatalf("no own line of %x", x.sha[:4])
	return 0
}

// wantPendingAtOpen wants the line at 2 still pending on disk after the
// Open that just ran, neither published nor abandoned, and
// Status.Waiting.Own counting it from that Open's time (S5-5, S5-33).
func (x *pendingFixture) wantPendingAtOpen(t *testing.T, when string) {
	t.Helper()
	if st := x.lineState(t); st != state.OwnPending {
		t.Errorf("%s, the line at 2 is in state %d; want pending, a place that could hold its segment left by that Open's listing (S5-5; decision J90)", when, st)
	}
	if own := x.v.Status().Waiting.Own; own.Count != 1 || !own.Oldest.Equal(x.clock.Now()) {
		t.Errorf("%s, Status.Waiting.Own is %+v; want the line counted from that Open, at %v (S5-33)", when, own, x.clock.Now())
	}
}

// wantKept commits the batch of the node {0x0c, 3} on a view that cannot
// be taken for the real folder and wants Commit to write nothing and to
// leave the line at 2 pending: in the plan's sub-step 3 it waits, as
// wantWaits checks, and from its sub-step 4 step 3 refuses first, with
// the *WriteStop of StopReportOnly (the plan's 6.2 row).
func (x *pendingFixture) wantKept(t *testing.T, when string) {
	t.Helper()
	calls, puts := len(x.fd.Calls()), x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if !x.v.Snapshot().ReportOnly() {
		t.Fatalf("setup: %s, the view is not report-only", when)
	}
	tag := hex.EncodeToString(x.r1.Tag[:])
	var stop *WriteStop
	waits := errors.Is(err, wire.Waiting) && strings.Contains(err.Error(), tag) && strings.Contains(err.Error(), "sequence 2 ")
	if !waits && !(errors.As(err, &stop) && stop.Reason == StopReportOnly) {
		t.Errorf("%s, Commit gives %v, %v; want an error of class wire.Waiting naming tag %s and sequence 2, or the refusal of StopReportOnly, the line neither published nor abandoned on a listing that cannot be taken for the real folder (S5-5)", when, tagSeq{r.Tag, r.Seq}, err, tag)
	}
	if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || x.puts() != puts {
		t.Errorf("%s, Commit saved %v and made %d PutNew; want nothing written", when, got, x.puts()-puts)
	}
	if st := x.lineState(t); st != state.OwnPending {
		t.Errorf("%s, the line at 2 is in state %d; want pending (S5-5)", when, st)
	}
	if own := x.v.Status().Waiting.Own; waits && own.Count != 1 {
		t.Errorf("%s, Status.Waiting.Own is %+v; want the one pending line counted (S5-33)", when, own)
	}
}

// pastGrace moves the clock past Limits.Grace, the 24 hours after which
// draft 4 of the plan gave a number up, and wants Commit to wait still,
// Status.Waiting.Own counting the line past the grace (S5-33).
func (x *pendingFixture) pastGrace(t *testing.T) {
	t.Helper()
	x.clock.Advance(x.o.Limits.Grace + time.Minute)
	x.wantWaits(t, "past Limits.Grace", nil)
	if own := x.v.Status().Waiting.Own; own.PastGrace != 1 {
		t.Errorf("past Limits.Grace, Status.Waiting.Own is %+v; want the line counted past the grace, since it waits with no time limit (S5-33)", own)
	}
}

// TestPendingLineResolved checks how this device resolves a pending own
// line of its current tag, at Open once its listing of log/ has ended and
// in each commit's step 6, on F-228 as written until the owner answers the
// slice 5 plan's question P-35 (the main Claude session's decision J90;
// the plan's S5-5, 3.6 and M2R-23): a line is published only when a
// listing finds a file with its object id, and abandoned, its number given
// up, only when a whole listing of its shard folder of log/ leaves no
// place that could hold its segment by the sentinel's rule D1; otherwise
// Commit waits, writing nothing, with an error of class wire.Waiting that
// names the line's tag and number, with no time limit. Each case's session
// commits once, at 1, then at 2 with its segment's PutNew failing, but for
// the case of the history file's failure at Open, whose first commit's
// PutNew fails:
//   - after a PutNew error once the segment is at its name (the folder's
//     flush after the rename failing, F-182), the line stays pending, and
//     the next commit finds the segment, publishes the line and takes the
//     next number, after the segment at 2; when only the commit's own
//     listing of the line's shard folder finds the segment, its refresh
//     having failed to list that folder, or a copy beside it whose name
//     begins with its hash32 (F-019, F-021), the commit publishes the
//     line and then refuses with S5-24's error of class wire.Waiting while
//     the view does not hold the segment, and the commit after it, whose
//     refresh admits the segment, takes the next number; and so it does at
//     once when an earlier listing of the session identified a copy under
//     another name whose folder cannot be listed now (C5-10);
//   - with the line's shard folder unlistable, Commit waits, its error
//     wrapping the listing's (C5-6);
//   - on an older copy of the folder, as a provider serves one after a
//     restore, which lacks the segment at 2 and the seen segment at 1, so
//     that the view is report-only and no listing can be taken for the
//     real folder: the commit abandons nothing and waits, writing nothing,
//     and once the real folder is back the next commit finds the segment
//     and takes the next number (S5-5);
//   - at Open, the listing of log/ resolves the line before Open publishes,
//     and an Open that goes on past a failure of the history file, here a
//     first sync's build, which the listing records, resolves nothing, the
//     next commit resolving it;
//   - at Open, a line whose shard folder Open's listing could not list
//     whole, its segment unreadable at its name now, stays pending, and so
//     does one whose shard folder the listing listed whole with a place by
//     rule D1 in it: a stub at its correct name within S4-10's share, a
//     visible "<name>.icloud" placeholder of it, or a file not ready whose
//     name begins with its object id; Status.Waiting.Own counts it from
//     that Open, and the next commit waits, or, once the folder lists
//     again, takes the next number;
//   - with the segment only at a place by rule D1 that no listing settles,
//     a visible "<name>.icloud" placeholder of it, a file not ready whose
//     name begins with its object id, a stub at its correct name, a file
//     passed over past S4-10's share by Open's listing, which applies the
//     share, or by a refresh in another shard folder, which step 6's own
//     listing does not read (the mark passOver gives the line; C5-1), or a
//     "<xx> (1)" folder that cannot be listed: the line is neither
//     published nor abandoned, and Commit waits, past Limits.Grace on the
//     fake clock as well; once the place is gone and a whole listing finds
//     nothing, the line is abandoned and its number taken again with the
//     same previous hash, R-11's stated residual should the segment have
//     been there (C5-2);
//   - a reopen whose save of the resolved line fails, and one whose save
//     of own/chain's repair fails: Open opens, Status.LastStateWriteFailure
//     set, the line resolved in the session, and the next commit saves
//     what failed before any PutNew, writing nothing while that save still
//     fails (S5-28; the plan's question P-27).
//
// From the plan's sub-step 4, while the view is report-only or another
// stop holds, Commit refuses before any listing (Open's half, that it
// abandons nothing then, is in TestCommitCrashTable), so the case of the
// older copy takes that refusal too, and the stale check refuses the same
// batch committed again; and from its sub-step 9, a
// pending line of an old tag does not stop Commit, and the reopen's Open
// adopts no fresh tag (the plan's 6.2 row). Each wait is counted by
// Status.Waiting.Own from the first time the session found it so, past
// Limits.Grace as well, and nothing is counted once the line is resolved
// (S5-33). That a commit waits, and what Status counts, are no rule's;
// F-228 is the rule its cases check.
//
// Rules: F-228.
// Break it by: mark a pending line abandoned without listing its shard; or
// abandon it while a placeholder of its name is listed, or once
// Limits.Grace has passed while one is; or publish it on a placeholder or
// partial copy of its name, as draft 4 did; or, at Open, fail on the
// resolution's failed save; or let passOver leave a pending line unmarked
// (C5-1); or let a commit write once its own listing published a line
// whose segment the view does not hold (the cases where only that listing
// finds the segment); or, in a commit, abandon a line on a listing that
// cannot be taken for the real folder (the older copy's case; from the
// plan's sub-step 4 with step 3's refusal skipped too); or, at Open,
// abandon a line whose shard folder was not listed whole, or while a
// stub at its correct name, or a placeholder or a file not ready of its
// name, stands in its shard folder (the cases at Open of each).
func TestPendingLineResolved(t *testing.T) {
	t.Run("a PutNew error once the segment is at its name", func(t *testing.T) {
		x := newPendingFixture(t, "at its name", true, nil)
		x.wantNext(t, "the next commit", false)
	})
	t.Run("the segment found by the commit's own listing", func(t *testing.T) {
		x := newPendingFixture(t, "own listing", true, nil)
		x.failListingOnce()
		x.wantNext(t, "the next commit, its refresh failing to list the shard folder", true)
	})
	t.Run("a copy beside the segment whose name begins with its hash32", func(t *testing.T) {
		x := newPendingFixture(t, "copy beside", true, nil)
		removeLogFile(t, x.f.Root(), format.SegmentPath(x.id))
		plantFile(t, x.f.Root(), "log/"+x.shard()+"/"+x.id.String()+" (1).ccj", x.seg)
		x.failListingOnce()
		x.wantNext(t, "the next commit, the copy read by its own listing", true)
	})
	t.Run("a copy an earlier listing identified, its folder unlistable now", func(t *testing.T) {
		x := newPendingFixture(t, "copy identified", true, nil)
		removeLogFile(t, x.f.Root(), format.SegmentPath(x.id))
		renamed := x.shard() + " (1)"
		plantFile(t, x.f.Root(), "log/"+renamed+"/"+x.id.String()+".ccj", x.seg)
		mustRefresh(t, x.v)
		x.s.failCalls(func(c storeCall) error {
			if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == renamed {
				return errShardUnlistable
			}
			return nil
		})
		x.wantNext(t, "the next commit, the copy's folder unlistable", false)
	})
	t.Run("the line's shard folder unlistable", func(t *testing.T) {
		x := newPendingFixture(t, "shard unlistable", false, nil)
		shard := x.shard()
		x.s.failCalls(func(c storeCall) error {
			if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
				return errShardUnlistable
			}
			return nil
		})
		x.wantWaits(t, "its shard folder unlistable", errShardUnlistable)
	})
	t.Run("a commit on an older copy of the folder", func(t *testing.T) {
		x := newPendingFixture(t, "older copy", true, nil)
		rel, rel1 := format.SegmentPath(x.id), format.SegmentPath(x.r1.Segment)
		seg1 := readFile(t, x.f.Root(), rel1)
		// An older copy of the folder, as a provider serves one after a
		// restore (SC-17): neither the segment at 2 nor the seen segment at 1,
		// whose absence makes the view report-only, so that no listing of the
		// session can be taken for the real folder.
		removeLogFile(t, x.f.Root(), rel)
		removeLogFile(t, x.f.Root(), rel1)
		x.wantKept(t, "on an older copy of the folder")
		plantFile(t, x.f.Root(), rel1, seg1)
		plantFile(t, x.f.Root(), rel, x.seg)
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantNext(t, "the real folder back, a full listing since", false)
	})
	t.Run("at Open, the line's shard folder unlistable, its segment unreadable", func(t *testing.T) {
		x := newPendingFixture(t, "unlistable at Open", true, nil)
		x.v.Close()
		shard, correct := x.shard(), strings.TrimPrefix(format.SegmentPath(x.id), "log/")
		// Open's listing cannot list the line's shard folder, and the
		// segment cannot be read at its name now, so no look-up finds it
		// (deliveredBytes would publish the line on a read that succeeds).
		x.s.failCalls(func(c storeCall) error {
			switch {
			case (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard:
				return errShardUnlistable
			case c.Method == "Get" && c.Kind == store.KindSegment && c.Name == correct:
				return errInjected
			}
			return nil
		})
		x.reopen()
		x.wantPendingAtOpen(t, "after an Open whose listing could not list the line's shard folder")
		x.s.failCalls(nil)
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantNext(t, "once the folder lists again, a full listing since", false)
	})
	for _, c := range []struct {
		name     string
		rel      func(x *pendingFixture) string
		getFails bool
	}{
		{"at Open, a stub at its correct name", func(x *pendingFixture) string { return format.SegmentPath(x.id) }, false},
		{"at Open, a visible placeholder of its name", func(x *pendingFixture) string {
			return "log/" + x.shard() + "/" + x.id.String() + ".ccj.icloud"
		}, false},
		{"at Open, a file not ready whose name begins with its object id", func(x *pendingFixture) string {
			return "log/" + x.shard() + "/" + x.id.String() + " (1).ccj"
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Open's listing lists the line's shard folder whole and leaves
			// this place in it, within S4-10's share.
			x := newPendingFixture(t, c.name, false, nil)
			x.v.Close()
			rel := c.rel(x)
			plantFile(t, x.f.Root(), rel, []byte("a place that could hold the segment"))
			if c.getFails {
				name := strings.TrimPrefix(rel, "log/")
				x.s.failCalls(func(sc storeCall) error {
					if sc.Method == "Get" && sc.Kind == store.KindSegment && sc.Name == name {
						return errInjected
					}
					return nil
				})
			}
			x.reopen()
			x.wantPendingAtOpen(t, "after an Open whose listing left that place")
			x.wantWaits(t, "the commit after that Open", nil)
		})
	}
	t.Run("at Open, before the publish", func(t *testing.T) {
		x := newPendingFixture(t, "at Open", true, nil)
		x.v.Close()
		var mu sync.Mutex
		var atPublish []state.OwnState
		x.o.published = func(*Snapshot) {
			mu.Lock()
			defer mu.Unlock()
			if len(atPublish) == 0 {
				atPublish = append(atPublish, x.lineState(t))
			}
		}
		x.reopen()
		x.o.published = nil
		mu.Lock()
		got := atPublish
		mu.Unlock()
		if len(got) != 1 || got[0] != state.OwnPublished {
			t.Errorf("as Open publishes its view, the line at 2 is in state %v; want published already, resolved after the listing and before the publish (S5-5)", got)
		}
		x.wantNext(t, "the commit after Open", false)
	})
	t.Run("at Open, past a failure of the history file", func(t *testing.T) {
		// A first commit, so that the reopen is a first sync, whose one-pass
		// build fails on the history file and Open goes on (decision J80).
		a := newAcceptFixture(t, "pending line resolved, a cut listing at Open")
		a.v.Close()
		x := &pendingFixture{crashFixture: &crashFixture{acceptFixture: a, fd: a.faultOpen()}}
		a.s.failAfterCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				return storePutErr(c, errInjected)
			}
			return nil
		})
		_, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(1)}})
		a.s.failAfterCalls(nil)
		if !errors.Is(err, errInjected) {
			t.Fatalf("the first commit whose PutNew fails after the rename: %v; want that failure", err)
		}
		chain := ownChainRead(t, a.o.StateRoot, a.tv.ID)
		x.r1.Tag = chain.Tag
		line := ownLineRead(t, a.o.StateRoot, a.tv.ID, chain.Tag, 1)
		x.sha = line.SHA256
		a.v.Close()
		var off atomic.Bool
		a.o.histFault = func(_ [16]byte, write bool) error {
			if write && !off.Load() {
				return fmt.Errorf("%w: the history file cannot be written", errInjected)
			}
			return nil
		}
		x.reopen()
		if x.v.Status().LastStateWriteFailure == nil {
			t.Fatal("Open whose first sync's build failed on the history file recorded no failure; want it to go on past a recorded failure (decision J80)")
		}
		if st := x.lineState(t); st != state.OwnPending {
			t.Errorf("after an Open that went on past a failure of the history file, the line at 1 is in state %d; want pending, nothing resolved (the plan's 3.6)", st)
		}
		off.Store(true)
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if err != nil {
			t.Fatalf("the commit after that Open: %v", err)
		}
		wantChainAfter(t, a, r, chain.Tag, 2, line.SHA256)
		if st := x.lineState(t); st != state.OwnPublished {
			t.Errorf("after the commit, the line at 1 is in state %d; want published", st)
		}
	})
	t.Run("a visible placeholder of its name", func(t *testing.T) {
		x := newPendingFixture(t, "placeholder", false, nil)
		holder := "log/" + x.shard() + "/" + x.id.String() + ".ccj.icloud"
		plantFile(t, x.f.Root(), holder, []byte("a sync client's placeholder"))
		x.wantWaits(t, "a placeholder of its name listed", nil)
		x.pastGrace(t)
		removeLogFile(t, x.f.Root(), holder)
		x.wantReused(t, "the placeholder gone")
	})
	t.Run("a file not ready whose name begins with its object id", func(t *testing.T) {
		x := newPendingFixture(t, "not ready", false, nil)
		name := x.shard() + "/" + x.id.String() + " (1).ccj"
		plantFile(t, x.f.Root(), "log/"+name, []byte("a copy that cannot be read now"))
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "Get" && c.Kind == store.KindSegment && c.Name == name {
				return errInjected
			}
			return nil
		})
		x.wantWaits(t, "a file not ready under a name that begins with its object id", nil)
		x.pastGrace(t)
		x.s.failCalls(nil)
		removeLogFile(t, x.f.Root(), "log/"+name)
		x.wantReused(t, "the file gone")
	})
	t.Run("a stub at its correct name", func(t *testing.T) {
		x := newPendingFixture(t, "stub", false, nil)
		plantFile(t, x.f.Root(), format.SegmentPath(x.id), []byte("a stub or partial copy"))
		x.wantWaits(t, "a stub at its correct name", nil)
		x.pastGrace(t)
		removeLogFile(t, x.f.Root(), format.SegmentPath(x.id))
		x.wantReused(t, "the stub gone")
	})
	share0 := func(o *Options) { o.shares = lowShares(o, func(sh *timerShares) { sh.names = 0 }) }
	t.Run("a stub at its correct name passed over by Open's listing", func(t *testing.T) {
		x := newPendingFixture(t, "passed over at Open", false, share0)
		x.v.Close()
		plantFile(t, x.f.Root(), format.SegmentPath(x.id), []byte("a stub or partial copy"))
		x.reopen()
		if st := x.lineState(t); st != state.OwnPending {
			t.Errorf("after an Open whose listing passed the stub over, the line at 2 is in state %d; want pending, the passed-over file a place that could hold its segment (C5-1)", st)
		}
		if own := x.v.Status().Waiting.Own; own.Count != 1 || !own.Oldest.Equal(x.clock.Now()) {
			t.Errorf("after that Open, Status.Waiting.Own is %+v; want the line counted from that Open, at %v, which its resolution left pending (S5-33)", own, x.clock.Now())
		}
		x.wantWaits(t, "after that Open", nil)
		x.pastGrace(t)
		removeLogFile(t, x.f.Root(), format.SegmentPath(x.id))
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantReused(t, "the stub gone, a full listing since")
	})
	t.Run("a file passed over in another shard folder", func(t *testing.T) {
		x := newPendingFixture(t, "passed over elsewhere", false, share0)
		other := wire.ObjectID{x.id[0] + 1}.Shard()
		name := other + "/" + x.id.String() + ".ccj"
		plantFile(t, x.f.Root(), "log/"+name, []byte("a copy that cannot be read now"))
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "Get" && c.Kind == store.KindSegment && c.Name == name {
				return errInjected
			}
			return nil
		})
		x.wantWaits(t, "a file passed over in another shard folder", nil)
		x.s.failCalls(nil)
		removeLogFile(t, x.f.Root(), "log/"+name)
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantReused(t, "the file gone, a full listing since")
	})
	t.Run("a renamed shard folder that cannot be listed", func(t *testing.T) {
		x := newPendingFixture(t, "renamed folder", false, nil)
		renamed := x.shard() + " (1)"
		plantFile(t, x.f.Root(), "log/"+renamed+"/junk", []byte("a file of a folder that cannot be listed"))
		x.s.failCalls(func(c storeCall) error {
			if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == renamed {
				return errShardUnlistable
			}
			return nil
		})
		x.wantWaits(t, "a \"<xx> (1)\" folder that cannot be listed", nil)
		x.pastGrace(t)
		removeLogFile(t, x.f.Root(), "log/"+renamed+"/junk")
		removeLogFile(t, x.f.Root(), "log/"+renamed)
		x.s.failCalls(nil)
		x.wantReused(t, "the folder gone")
	})
	for _, c := range []struct {
		name, call string
	}{
		{"a reopen whose save of the resolved line fails", "SaveOwnTag"},
		{"a reopen whose save of own/chain's repair fails", "SaveOwnChain"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newPendingFixture(t, c.name, true, nil)
			x.v.Close()
			var failing atomic.Bool
			failing.Store(true)
			x.reopenFailing(func(call string) error {
				if call == c.call && failing.Load() {
					return fmt.Errorf("%w: %s", errInjected, call)
				}
				return nil
			})
			if x.v.Status().LastStateWriteFailure == nil {
				t.Errorf("Open whose %s failed records no failure; want Status.LastStateWriteFailure set (S5-28)", c.call)
			}
			if p := x.v.ss.own.pending(); len(p) > 0 {
				t.Errorf("after that Open, the session holds %d pending lines; want the line resolved in the session (S5-28)", len(p))
			}
			calls, puts := len(x.fd.Calls()), x.puts()
			if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}}); !errors.Is(err, errInjected) {
				t.Errorf("a commit while %s still fails: %v; want that failure", c.call, err)
			}
			if got := x.fd.Calls()[calls:]; x.puts() != puts || countOf(got, "SaveFacts") > 0 || countOf(got, c.call) == 0 {
				t.Errorf("a commit while %s still fails saved %v and made %d PutNew; want %s tried again first, and nothing else written", c.call, ownWrites(got), x.puts()-puts, c.call)
			}
			failing.Store(false)
			calls = len(x.fd.Calls())
			x.wantNext(t, "once the save goes through", false)
			if got := ownWrites(x.fd.Calls()[calls:]); len(got) == 0 || got[0] != c.call {
				t.Errorf("the commit once the save goes through saves %v; want %s first, before anything else (S5-28)", got, c.call)
			}
		})
	}
}

// reopenFailing opens the vault again, its state reached through a new
// faultDir that fails each call fail chooses from Open on.
func (x *pendingFixture) reopenFailing(fail func(call string) error) {
	x.t.Helper()
	x.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		x.fd = newFaultDir(d)
		x.fd.failCalls(fail)
		return x.fd, nil
	}
	x.open()
}
