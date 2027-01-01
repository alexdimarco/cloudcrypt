// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of a commit whose save or merge fails once its segment is in
// the vault folder (the slice 5 plan's S5-11, S5-22, S5-24 and S5-33, and
// its 6.2 row of TestCommitSaveFailureAfterSegment, sub-step 3).

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// unlistable makes the store fail, with errShardUnlistable, every listing
// of the shard folder shard of log/, by List and by ListEach, as a folder
// that is not ready gives (design 5.4), until the store's failures are set
// again; nothing else fails.
func (x *crashFixture) unlistable(shard string) {
	x.s.failCalls(func(c storeCall) error {
		if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
			return errShardUnlistable
		}
		return nil
	})
}

// failedAfterSegment commits the batch of the node {0x0c, 2} with the
// failure the caller armed, which comes after the segment's PutNew, wants
// it to fail with errInjected and no receipt (S5-11), the failure recorded
// in Status.LastStateWriteFailure as of the commit, of class class, then
// disarms every failure and returns the own line of sequence number 2 as
// the state folder holds it, with the time of the commit.
func (x *crashFixture) failedAfterSegment(t *testing.T, class StateFailureClass) (state.OwnLine, time.Time) {
	t.Helper()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
	at := x.clock.Now()
	x.fd.failCalls(nil)
	x.s.failCalls(nil)
	x.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) || r.Segment != (wire.ObjectID{}) {
		t.Fatalf("the commit whose save fails after its segment's PutNew gives %v, %v; want that failure and no receipt (S5-11)", tagSeq{r.Tag, r.Seq}, err)
	}
	if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != class {
		t.Errorf("after that commit, Status.LastStateWriteFailure is %+v; want the failure of class %d at %v, recorded though it stopped nothing before it acted (S5-11; the plan's 2.2)", f, class, at)
	}
	line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
	if !hasLogFile(t, x.f.Root(), format.SegmentPath(wire.ObjectID(line.ObjectID()))) {
		t.Fatalf("after that commit, the segment of its line at 2 is not in the vault folder")
	}
	return line, at
}

// wantWrittenWait commits the batch of the node {0x0c, 3} while the view
// does not hold the segment of line, written at since, and wants Commit
// to refuse with an error of class wire.Waiting, making no PutNew and
// saving no facts file, its only own saves those of saves, the marks the
// session held resolved and unsaved before that commit (the published
// line's save, SaveOwnTag, and own/chain's, SaveOwnChain), each once,
// which every commit makes first, and the line then published on disk
// (the main Claude session's decision J96, point 1), and
// Status.Waiting.Own to count that one segment from since (S5-24, S5-33).
func (x *crashFixture) wantWrittenWait(t *testing.T, when string, line state.OwnLine, since time.Time, saves ...string) {
	t.Helper()
	calls, puts := len(x.fd.Calls()), x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if !errors.Is(err, wire.Waiting) || r.Segment != (wire.ObjectID{}) {
		t.Errorf("%s, Commit gives %v, %v; want an error of class wire.Waiting, the segment at 2 in the folder and not in the view (S5-24)", when, tagSeq{r.Tag, r.Seq}, err)
	}
	if got := ownWrites(x.fd.Calls()[calls:]); !slices.Equal(got, saves) || x.puts() != puts {
		t.Errorf("%s, Commit saved %v and made %d PutNew; want no PutNew, no facts file and, of own state, the saves %v of the marks held unsaved before it, each once, while it waits (S5-24; decision J96)", when, got, x.puts()-puts, saves)
	}
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished || got.SHA256 != line.SHA256 {
		t.Errorf("%s, after that commit, the line at 2 is %x in state %d on disk; want %x published (S5-11; decision J96)", when, got.SHA256[:4], got.State, line.SHA256[:4])
	}
	if own := x.v.Status().Waiting.Own; own.Count != 1 || !own.Oldest.Equal(since) || own.PastGrace != 0 {
		t.Errorf("%s, Status.Waiting.Own is %+v; want the one segment written at %v, counted from then (S5-33)", when, own, since)
	}
}

// wantWrittenKept commits the batch of the node {0x0c, 3} on a view that
// cannot be taken for the real folder, while the view does not hold the
// segment of line, written at since, and wants Commit to write nothing: in
// the plan's sub-step 3 it refuses as wantWrittenWait checks, and from its
// sub-step 4 step 3 refuses first, with the *WriteStop of StopReportOnly.
func (x *crashFixture) wantWrittenKept(t *testing.T, when string, line state.OwnLine, since time.Time) {
	t.Helper()
	calls, puts := len(x.fd.Calls()), x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if !x.v.Snapshot().ReportOnly() {
		t.Fatalf("setup: %s, the view is not report-only", when)
	}
	var stop *WriteStop
	waits := errors.Is(err, wire.Waiting)
	if !waits && !(errors.As(err, &stop) && stop.Reason == StopReportOnly) || r.Segment != (wire.ObjectID{}) {
		t.Errorf("%s, Commit gives %v, %v; want an error of class wire.Waiting, or the refusal of StopReportOnly, the segment at 2 kept waiting on a listing that cannot be taken for the real folder (S5-24)", when, tagSeq{r.Tag, r.Seq}, err)
	}
	if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || x.puts() != puts {
		t.Errorf("%s, Commit saved %v and made %d PutNew; want nothing written (S5-24)", when, got, x.puts()-puts)
	}
	if own := x.v.Status().Waiting.Own; waits && (own.Count != 1 || !own.Oldest.Equal(since)) {
		t.Errorf("%s, Status.Waiting.Own is %+v; want the one segment written at %v, counted from then (S5-33)", when, own, since)
	}
}

// wantNextAfter wants a refresh, once the view can hold the segment of
// line, to admit and merge it, the view then holding the change of the
// batch whose receipt was not given (row 17) and Status.Waiting.Own
// counting nothing; then it commits the batch of the node {0x0c, 3} and
// wants it sealed at 3 after that segment's SHA-256, no number used twice
// and none skipped. The clock is moved by Limits.FullListing first, so
// that the refresh is a full listing, which lists the segment's shard
// folder whatever its tries before.
func (x *crashFixture) wantNextAfter(t *testing.T, when string, line state.OwnLine) {
	t.Helper()
	x.clock.Advance(x.o.Limits.FullListing)
	mustRefresh(t, x.v)
	x.wantInView(t, when, 2)
	if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
		t.Errorf("%s, after a refresh that merged the segment, Status.Waiting.Own is %+v; want nothing waited for (S5-33)", when, own)
	}
	x.after(t, 3, line.SHA256)
}

// TestCommitSaveFailureAfterSegment checks what a commit keeps and refuses
// when a save or its merge fails once its segment's PutNew has succeeded
// (the slice 5 plan's S5-11, S5-22, S5-24 and S5-33; its 3.7 and the row of
// its 3.5 table of such a failure with no crash; design 4.9 step 4 and
// 6.3): Commit returns that failure and no receipt, and
// Status.LastStateWriteFailure records it, though it stopped nothing before
// it acted; the session holds the segment's line as published and own/chain
// at the next number at once, whatever the saves give, tries a failed save
// again first in the next commit, before it waits or writes anything (the
// main Claude session's decision J96, point 1), and never seals at that
// number again (F-228: only a pending segment that never reached the folder
// gives its number up again); and until the view holds the segment Commit
// refuses with an error of class wire.Waiting, writing nothing but those
// saves, for at most Limits.Grace, Status.Waiting.Own counting the segment
// from the time it was written. Each case's session commits once, at
// sequence 1, then the batch of the node {0x0c, 2} with a failure after its
// segment's PutNew:
//   - in turn the published line's save, own/chain's save, the seen
//     shard's save and seen/tags' save: with the segment's shard folder of
//     log/ unlistable, so that no refresh can admit it, the next commit is
//     refused, having saved again the line or own/chain whose save failed,
//     each once, and nothing else (decision J96); once the folder lists
//     again, a refresh admits and merges the segment, the view holding node
//     2 (row 17) and Status.Waiting.Own counting nothing, and the next
//     commit takes 3 after that segment's SHA-256;
//     after a reopen in place of the refused commit, the same holds, Open's
//     listing admitting the segment, which TestCommitCrashTable's rows of
//     these four failures check;
//   - the published line's save, with the segment deleted from the vault
//     folder before the next listing, its line pending on disk: the next
//     commit, of the same batch, saves the line as published before any
//     other write of its own, and takes 3 after the deleted segment's
//     SHA-256, the number 2 left a gap that the session never takes again,
//     and the batch committed once (data-loss review DL-1 of the plan's
//     draft 3);
//   - the seen shard's save, the segment then kept out of the view by its
//     shard folder unlistable: the next commits are refused until
//     Limits.Grace has passed on the fake clock since the segment was
//     written, Status.Waiting.Own ending its count then, and the same
//     batch committed then takes 3 and is written a second time, S5-24's
//     stated repeat, both versions shown once the folder lists again,
//     nothing lost (the check of the plan's draft 4, FC-5);
//   - the seen shard's save, then each thing that keeps the wait going
//     though a listing could otherwise end it: the clock set back a year,
//     the segment's first-seen time then set to now, so that the wait ends
//     Limits.Grace later, not a year more (design 6.4); the segment cut
//     short at its correct name in a folder that lists whole, a place by
//     the sentinel's rule D1, until it is delivered; the segment gone from
//     its folder while a "<xx> (1)" folder that cannot be listed could
//     hold it, the next commit taking 3 once that folder is gone, the
//     number 2 a gap; an older copy of the folder, which lacks the segment
//     and the seen segment at 1, the view report-only, so that its listing
//     cannot be taken for the real folder, until the real folder is back;
//     and an acceptance that rebuilds own under a fresh tag, which is none
//     of the wait's ends (S5-24);
//   - the merge, the history file's reads failing (Options.histFault)
//     once the segment is written, for a delete whose merge reads the
//     node's versions from the history file (a reopen that rebuilt the
//     tree wrote them there): Commit returns the failure the merge
//     recorded (S5-22); the next commit's refresh rebuilds the tree, which
//     fails on the history file, giving that error and writing nothing;
//     the next, with the rebuild waiting out its time, is refused with an
//     error of class wire.Waiting, the session holding no tree (S5-24);
//     and once the history file reads again and the wait is over, the
//     rebuilt view holds the delete and the next commit takes 3;
//   - the merge, the history file's appends failing as on a full disk: an
//     arrival of 6 segments of 1,000 folders with names of 900 bytes, which
//     the commit's refresh merges, brings the overlay to overlayHold while
//     every spill fails, the rest held (decision G25), so the commit's own
//     merge holds its segment back, unmerged, with no error of its own:
//     Commit returns the spill's recorded failure (S5-22); then, as above,
//     the rebuild's failure, the wait while the session holds no tree, and,
//     once the disk has room, the next number.
//
// From the plan's sub-step 4, the same batch committed again once the view
// holds the segment gives ErrStale, the case of the older copy takes step
// 3's refusal of StopReportOnly too, and from its sub-step 9
// SealedByThisDevice is true for its versions (the plan's 6.2 row). That a
// commit waits, and what Status counts, are no rule's; F-228 and F-103 are
// the rules its cases check, the number of a segment that reached the
// folder never sealed again and the numbers rising with no gap but the one
// a deleted segment leaves.
//
// Rules: F-228, F-103.
// Break it by: mark the segment's line published in the session's record
// only once its save succeeds, so that a failed save leaves it pending and
// a listing that shows the segment absent gives its number up (the case of
// the segment deleted); or let a commit run while a segment of the session
// is in the folder and not in the view (the cases' refused commits); or
// give the receipt while the merge left the segment unmerged (the merge's
// cases); or keep a first-seen time ahead of the clock (the clock set
// back); or end the wait while a place by rule D1 could hold the segment,
// at its correct name or in another folder, or on a listing that cannot
// be taken for the real folder (from the plan's sub-step 4 with step 3's
// refusal skipped too); or let an acceptance that rebuilds own drop the
// segments of the session that the view does not hold; or let a refused
// commit leave a line or own/chain unsaved that the session held so (the
// cases of the published line's and own/chain's saves; decision J96).
func TestCommitSaveFailureAfterSegment(t *testing.T) {
	saves := []struct {
		name string
		arm  func(x *crashFixture)
		// unsaved are the saves of the marks the failure leaves unsaved,
		// which the next commit makes first (decision J96, point 1).
		unsaved []string
	}{
		{"the published line's save", func(x *crashFixture) { failNth(x.fd, "SaveOwnTag", 2) }, []string{"SaveOwnTag", "SaveOwnChain"}},
		{"own/chain's save", func(x *crashFixture) { failNth(x.fd, "SaveOwnChain", 1) }, []string{"SaveOwnChain"}},
		{"the seen shard's save", func(x *crashFixture) { x.failAfterPut("SaveSeenShard") }, nil},
		{"seen/tags' save", func(x *crashFixture) { x.failAfterPut("SaveSeenTags") }, nil},
	}
	for _, c := range saves {
		t.Run(c.name, func(t *testing.T) {
			x := newCrashFixture(t, "save failure after segment, "+c.name)
			c.arm(x)
			line, at := x.failedAfterSegment(t, StateWriteFailed)
			id := wire.ObjectID(line.ObjectID())
			x.unlistable(id.Shard())
			x.wantWrittenWait(t, "its shard folder unlistable", line, at, c.unsaved...)
			x.s.failCalls(nil)
			x.wantNextAfter(t, "once the folder lists again", line)
			if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished || got.SHA256 != line.SHA256 {
				t.Errorf("after the commit at 3, the line at 2 is %x in state %d; want %x published, any failed save of it made again (S5-11)", got.SHA256[:4], got.State, line.SHA256[:4])
			}
		})
	}

	t.Run("the published line's save, the segment deleted", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, deleted")
		failNth(x.fd, "SaveOwnTag", 2)
		line, _ := x.failedAfterSegment(t, StateWriteFailed)
		if line.State != state.OwnPending {
			t.Fatalf("after the failed save of the published line, the line at 2 is in state %d on disk; want pending", line.State)
		}
		id := wire.ObjectID(line.ObjectID())
		removeLogFile(t, x.f.Root(), format.SegmentPath(id))
		calls := len(x.fd.Calls())
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		if err != nil {
			t.Fatalf("the same batch committed again, the segment at 2 deleted: %v; want it sealed at 3", err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); len(got) == 0 || got[0] != "SaveOwnTag" {
			t.Errorf("that commit's own writes are %v; want the line at 2 saved as published first, before its facts file (S5-11; DL-1)", got)
		}
		_, seg := committedSegment(t, x.f, x.k1, r)
		if r.Tag != x.r1.Tag || r.Seq != 3 || seg.Prev != line.SHA256 {
			t.Errorf("that commit seals %v after %x; want tag %x at 3 after the deleted segment's %x, the number 2 kept (F-228)", tagSeq{r.Tag, r.Seq}, seg.Prev[:4], x.r1.Tag[:2], line.SHA256[:4])
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished || got.SHA256 != line.SHA256 {
			t.Errorf("after that commit, the line at 2 is %x in state %d; want %x published", got.SHA256[:4], got.State, line.SHA256[:4])
		}
		nums := segmentNumbers(t, x.acceptFixture)
		if twice := usedTwice(nums); len(twice) > 0 || slices.Contains(nums, tagSeq{x.r1.Tag, 2}) {
			t.Errorf("the folder's segments carry %v; want 1 and 3, the deleted 2 a gap taken by no other segment (F-103, F-228)", nums)
		}
		r4 := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(4)}})
		if r4.Seq != 4 {
			t.Errorf("the commit after it seals at %d; want 4, the number 2 never taken again in the session", r4.Seq)
		}
	})

	t.Run("the seen shard's save, the segment kept out of the view past Limits.Grace", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, past the grace")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		id := wire.ObjectID(line.ObjectID())
		x.unlistable(id.Shard())
		x.wantWrittenWait(t, "its shard folder unlistable", line, at)
		// commitNow moves the clock past the batching floor first, so this
		// commit runs a second before Limits.Grace has passed.
		x.clock.Set(at.Add(x.o.Limits.Grace - x.o.Limits.Floor - 2*time.Second))
		x.wantWrittenWait(t, "a second before Limits.Grace has passed", line, at)
		x.clock.Set(at.Add(x.o.Limits.Grace))
		if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
			t.Errorf("at Limits.Grace, Status.Waiting.Own is %+v; want nothing, the wait for a segment of the session ending then (S5-33)", own)
		}
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		if err != nil || r.Tag != x.r1.Tag || r.Seq != 3 {
			t.Fatalf("past Limits.Grace, the same batch committed again gives %v, %v; want it sealed at 3, the wait over and the number 2 kept (S5-24)", tagSeq{r.Tag, r.Seq}, err)
		}
		x.s.failCalls(nil)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		heads, err := x.v.Snapshot().Heads(format.NodeID{0x0c, 2})
		if err != nil || len(heads) != 2 {
			t.Errorf("once the folder lists again, node 2 shows the heads %v (%v); want two, the batch written twice past the grace, nothing lost (FC-5)", heads, err)
		}
	})

	t.Run("the seen shard's save, the clock set back while the segment waits", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, clock back")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		x.unlistable(wire.ObjectID(line.ObjectID()).Shard())
		// The clock goes back a year (design 6.4): the segment's first-seen
		// time, then ahead of now, is set to the time of the next commit, so
		// that the wait lasts Limits.Grace from there, not a year more.
		back := at.AddDate(-1, 0, 0)
		x.clock.Set(back)
		x.wantWrittenWait(t, "the clock set back a year", line, back.Add(x.o.Limits.Floor+time.Second))
		x.clock.Set(back.Add(x.o.Limits.Grace))
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if err != nil || r.Tag != x.r1.Tag || r.Seq != 3 {
			t.Errorf("Limits.Grace after the clock went back, Commit gives %v, %v; want it sealed at 3, the wait over and the number 2 kept (S5-24; design 6.4)", tagSeq{r.Tag, r.Seq}, err)
		}
	})

	t.Run("the seen shard's save, the segment then cut short at its name", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, cut short")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		rel := format.SegmentPath(wire.ObjectID(line.ObjectID()))
		whole := readFile(t, x.f.Root(), rel)
		// The file at its correct name not delivered, as a sync client's
		// partial copy is, in a folder that lists whole: a place that could
		// hold the segment by the sentinel's rule D1, so the wait goes on.
		plantFile(t, x.f.Root(), rel, whole[:len(whole)/2])
		x.wantWrittenWait(t, "the segment cut short at its correct name", line, at)
		plantFile(t, x.f.Root(), rel, whole)
		x.wantNextAfter(t, "once the segment is delivered", line)
	})

	t.Run("the seen shard's save, the segment then gone and a renamed folder unlistable", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, renamed folder")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		id := wire.ObjectID(line.ObjectID())
		// The segment's own shard folder lists whole without it, and a
		// "<xx> (1)" folder that cannot be listed is a place in another
		// folder that could hold it by rule D1 (linePlace).
		removeLogFile(t, x.f.Root(), format.SegmentPath(id))
		renamed := id.Shard() + " (1)"
		plantFile(t, x.f.Root(), "log/"+renamed+"/junk", []byte("a file of a folder that cannot be listed"))
		x.unlistable(renamed)
		x.wantWrittenWait(t, "the segment gone from its folder, a \"<xx> (1)\" folder unlistable", line, at)
		x.s.failCalls(nil)
		removeLogFile(t, x.f.Root(), "log/"+renamed+"/junk")
		removeLogFile(t, x.f.Root(), "log/"+renamed)
		r := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if r.Tag != x.r1.Tag || r.Seq != 3 {
			t.Errorf("once that folder is gone, Commit seals %v; want tag %x at 3, the number 2 kept as a gap (S5-11)", tagSeq{r.Tag, r.Seq}, x.r1.Tag[:2])
		}
		if twice := usedTwice(segmentNumbers(t, x.acceptFixture)); len(twice) > 0 {
			t.Errorf("two segments carry %v; want no number used twice (F-228)", twice)
		}
	})

	t.Run("the seen shard's save, then an older copy of the folder", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, older copy")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		rel, rel1 := format.SegmentPath(wire.ObjectID(line.ObjectID())), format.SegmentPath(x.r1.Segment)
		seg, seg1 := readFile(t, x.f.Root(), rel), readFile(t, x.f.Root(), rel1)
		// An older copy of the folder, which lacks the segment and the seen
		// segment at 1, so that the view is report-only and no listing of
		// the session can be taken for the real folder: the wait goes on.
		removeLogFile(t, x.f.Root(), rel)
		removeLogFile(t, x.f.Root(), rel1)
		x.wantWrittenKept(t, "on an older copy of the folder", line, at)
		plantFile(t, x.f.Root(), rel1, seg1)
		plantFile(t, x.f.Root(), rel, seg)
		x.wantNextAfter(t, "the real folder back", line)
	})

	t.Run("the seen shard's save, then an acceptance that rebuilds own", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, accepting")
		x.failAfterPut("SaveSeenShard")
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		x.unlistable(wire.ObjectID(line.ObjectID()).Shard())
		x.wantWrittenWait(t, "before accepting the folder", line, at)
		// own/chain turns damaged in both copies in the session, which the
		// plan of accepting loads again and lists: accepting the folder then
		// rebuilds own under a fresh tag (rebuildOwn), which is none of the
		// wait's ends.
		spoilState(t, x.o.StateRoot, x.tv.ID, "own/chain")
		p := x.plan()
		if !listsDamaged(p, "own/chain", false) {
			t.Fatalf("setup: the plan lists %+v damaged; want own/chain among them", p.Damaged)
		}
		if _, err := x.v.AcceptFolder(t.Context(), x.pw(x.p1), p); err != nil {
			t.Fatalf("AcceptFolder: %v", err)
		}
		x.wantWrittenWait(t, "after accepting the folder rebuilt own", line, at)
		x.s.failCalls(nil)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		x.wantInView(t, "once the folder lists again", 2)
		heads, err := x.v.Snapshot().Heads(format.NodeID{0x0c, 2})
		if err != nil || len(heads) != 1 {
			t.Errorf("once the folder lists again, node 2 shows the heads %v (%v); want one, the batch written once", heads, err)
		}
		if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
			t.Errorf("once the folder lists again, Status.Waiting.Own is %+v; want nothing waited for (S5-33)", own)
		}
	})

	t.Run("the merge, the history file's reads failing", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, merge read")
		x.v.Close()
		var failing atomic.Bool
		x.o.histFault = func(_ [16]byte, write bool) error {
			if !write && failing.Load() {
				return fmt.Errorf("%w: a block of the history file cannot be read", errInjected)
			}
			return nil
		}
		// A reopen that rebuilds the tree writes node 1's versions to the
		// history file, which a delete's merge then reads.
		x.o = forceRebuild(x.o)
		x.reopen()
		x.s.failAfterCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				failing.Store(true)
			}
			return nil
		})
		del := &Batch{Ops: []Op{{Kind: OpDelete, Node: format.NodeID{0x0c, 1}, Base: []format.VersionID{x.r1.Versions[0]}}}}
		x.mergeFailure(t, del, StateReadFailed, &failing, nil, nil)
		if n, ok := x.v.Snapshot().Node(format.NodeID{0x0c, 1}); !ok || n.State == tree.StateLive {
			t.Errorf("after the commit at 3, node 1 is %+v (%v); want the delete at 2 in the view, the node not live (row 17)", n, ok)
		}
	})

	t.Run("the merge, the history file's appends failing", func(t *testing.T) {
		x := newCrashFixture(t, "save failure after segment, merge append")
		x.v.Close()
		var full atomic.Bool
		x.o.histFault = func(_ [16]byte, write bool) error {
			if write && full.Load() {
				return fmt.Errorf("%w: the history file cannot be written, the disk full", errInjected)
			}
			return nil
		}
		x.reopen()
		for i := range 6 {
			tag := byte(0x20 + i)
			b := x.tv.segmentOf(x.k1, tag, 1, [32]byte{}, longFolders(tag, 1000)...)
			plantFile(t, x.f.Root(), "log/"+segName(b), b)
		}
		full.Store(true)
		x.mergeFailure(t, &Batch{Ops: []Op{crashOp(2)}}, StateWriteFailed, nil, &full, func() {
			if ov := x.v.Snapshot().OverlayBytes(); ov < overlayHold || len(x.v.stopped) == 0 {
				t.Fatalf("setup: after the commit, the overlay is %d bytes, %d segments held; want it at overlayHold, %d bytes, or past, and the arrivals past it held", ov, len(x.v.stopped), overlayHold)
			}
		})
		x.wantInView(t, "after the commit at 3", 2)
	})
}

// longFolders returns n puts of folders of tag, each named with 900 bytes,
// so that few records bring the tree's overlay to its bound
// (overlayHold).
func longFolders(tag byte, n int) []format.Record {
	recs := manyFolders(tag, n)
	for i := range recs {
		recs[i].Name = fmt.Sprintf("%-900s", recs[i].Name)
	}
	return recs
}

// failAfterPut makes this device's state fail with errInjected each call
// named call once the segment's PutNew has returned, so that the saves of
// the commit's own refresh go through (segmentPut).
func (x *crashFixture) failAfterPut(call string) {
	put := segmentPut(x.acceptFixture)
	x.fd.failCalls(func(c string) error {
		if c == call && put.Load() {
			return fmt.Errorf("%w: %s", errInjected, call)
		}
		return nil
	})
}

// mergeFailure commits b, whose merge fails on the history file once its
// segment is written, as the caller armed it, readFail or full on until
// the case ends them, calls setup, when set, to check the arrangement,
// and checks what follows (S5-22, S5-24): Commit
// gives the failure the merge recorded, of class class, and no receipt;
// the next commit's refresh rebuilds the tree, which fails, writing
// nothing; the next, the rebuild waiting out Limits.FullListing, is
// refused with an error of class wire.Waiting, the session holding no
// tree, nothing written, Status.Waiting.Own counting the segment; and
// once the history file works again and the wait is over, the rebuilt view
// holds the segment, which the caller checks, and the next commit takes 3
// after its SHA-256, Status.Waiting.Own counting nothing.
func (x *crashFixture) mergeFailure(t *testing.T, b *Batch, class StateFailureClass, readFail, full *atomic.Bool, setup func()) {
	t.Helper()
	r, err := commitNow(t, x.v, x.clock, b)
	at := x.clock.Now()
	x.s.failAfterCalls(nil)
	if setup != nil {
		setup()
	}
	if !errors.Is(err, errInjected) || !errors.Is(err, tree.ErrStore) || r.Segment != (wire.ObjectID{}) {
		t.Fatalf("the commit whose merge fails on the history file gives %v, %v; want the failure the merge recorded, wrapping tree.ErrStore, and no receipt (S5-22)", tagSeq{r.Tag, r.Seq}, err)
	}
	if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != class {
		t.Errorf("after that commit, Status.LastStateWriteFailure is %+v; want the failure of class %d at %v (S5-22; the plan's 2.2)", f, class, at)
	}
	line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
	if line.State != state.OwnPublished {
		t.Fatalf("after that commit, the line at 2 is in state %d; want published, its saves made", line.State)
	}
	calls, puts := len(x.fd.Calls()), x.puts()
	if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}}); !errors.Is(err, errInjected) {
		t.Errorf("the next commit, its refresh rebuilding the tree on a failing history file: %v; want that failure", err)
	}
	if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || x.puts() != puts {
		t.Errorf("that commit saved %v and made %d PutNew; want nothing written", got, x.puts()-puts)
	}
	if !x.v.Snapshot().Rebuilding() {
		t.Fatal("after the rebuild that failed, the view is not the placeholder")
	}
	x.wantWrittenWait(t, "the rebuild waiting out its time, the session holding no tree", line, at)
	if readFail != nil {
		readFail.Store(false)
	}
	if full != nil {
		full.Store(false)
	}
	x.clock.Advance(x.o.Limits.FullListing)
	x.after(t, 3, line.SHA256)
	if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
		t.Errorf("once the history file works again and the wait is over, Status.Waiting.Own is %+v; want nothing waited for", own)
	}
}
