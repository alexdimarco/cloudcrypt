// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the saves of the own marks that the session holds resolved
// and unsaved, which every commit makes first and Close makes too (the
// main Claude session's decision J96 of 2026-12-30, point 1, on finding
// B2-2 of pass (B) of the slice 5 plan's sub-step 3 and findings J95-3 and
// J95-6 of the adversarial check of its decision J95).

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// unsavedMarks returns the fixture of the case name, in which the session
// committed once, at 1, then the batch of the node {0x0c, 2} with the
// published line's save failing after its segment's PutNew (S5-11), and
// the line at 2 as the state folder holds it: pending, while the session
// holds it published and own/chain at 3, neither saved. Every failure is
// disarmed.
func unsavedMarks(t *testing.T, name string) (*crashFixture, state.OwnLine) {
	t.Helper()
	x := newCrashFixture(t, "own marks saved, "+name)
	failNth(x.fd, "SaveOwnTag", 2)
	line, _ := x.failedAfterSegment(t, StateWriteFailed)
	if line.State != state.OwnPending {
		t.Fatalf("setup: after the published line's failed save, the line at 2 is in state %d on disk; want pending", line.State)
	}
	return x, line
}

// wantMarksSaved wants calls, the calls of the session's state folder
// since a point, to save of an own segment the published line at 2 and
// own/chain, each once, in that order, and no facts file, and the state
// folder then to hold the line at 2 published and own/chain at 3 after it
// (S5-11, S5-12).
func (x *crashFixture) wantMarksSaved(t *testing.T, when string, calls []string, line state.OwnLine) {
	t.Helper()
	if got := ownWrites(calls); !slices.Equal(got, []string{"SaveOwnTag", "SaveOwnChain"}) {
		t.Errorf("%s, the own saves are %v; want the published line's and then own/chain's, each once, and no facts file (decision J96)", when, got)
	}
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished || got.SHA256 != line.SHA256 {
		t.Errorf("%s, the line at 2 is %x in state %d on disk; want %x published (decision J96)", when, got.SHA256[:4], got.State, line.SHA256[:4])
	}
	x.wantChainOnDisk(t, when, 3, line.SHA256)
}

// wantNotSealedAgain closes the session, removes the segment of line from
// the vault folder, as another writer may, opens the vault again and
// commits the batch of the node {0x0c, 3}: the line at 2 stays published
// and the commit takes 3 after the removed segment's SHA-256, the number 2
// a gap, never sealed again (F-228: only a pending segment that never
// reached the folder gives its number up again).
func (x *crashFixture) wantNotSealedAgain(t *testing.T, when string, line state.OwnLine) {
	t.Helper()
	x.v.Close()
	x.s.failCalls(nil)
	removeLogFile(t, x.f.Root(), format.SegmentPath(wire.ObjectID(line.ObjectID())))
	x.reopen()
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished {
		t.Errorf("%s, after a reopen with the segment at 2 gone from the folder, the line at 2 is in state %d; want published, its number kept (F-228)", when, got.State)
	}
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if err != nil || r.Tag != x.r1.Tag || r.Seq != 3 {
		t.Fatalf("%s, the commit after that reopen gives %v, %v; want tag %x at 3, the number 2 never sealed again (F-228)", when, tagSeq{r.Tag, r.Seq}, err, x.r1.Tag[:2])
	}
	if _, seg := committedSegment(t, x.f, x.k1, r); seg.Prev != line.SHA256 {
		t.Errorf("%s, the commit at 3 follows %x; want the removed segment's %x (F-103)", when, seg.Prev[:4], line.SHA256[:4])
	}
	if twice := usedTwice(segmentNumbers(t, x.acceptFixture)); len(twice) > 0 {
		t.Errorf("%s, two segments carry %v; want no number used twice (F-228)", when, twice)
	}
}

// TestCommitSavesOwnMarksFirst checks that a commit saves the own marks
// the session holds resolved and unsaved, a published line and own/chain
// whose saves failed once the segment's PutNew had succeeded (S5-11), at
// its first point after the check of S4-7 (stateHeld), before both waits
// of S5-24 and before anything else it writes, own state only and nothing
// to the vault folder (the main Claude session's decision J96 of
// 2026-12-30, point 1). Each case's session commits once, at 1, then the
// batch of the node {0x0c, 2} with the published line's save failing
// after its segment's PutNew, which leaves that line pending on disk; the
// disk then works again, but where a case says otherwise:
//   - while the segment waits, its shard folder of log/ unlistable, the
//     next commit is refused with S5-24's error of class wire.Waiting,
//     having saved the line published and own/chain at 3, each once, with
//     no PutNew and no facts file; after Close, and a reopen with the
//     segment gone from the folder, the line stays published and the
//     next commit takes 3, the number 2 never sealed again (finding B2-2's
//     order);
//   - while the session holds no tree, as a rebuild during the session
//     that failed on the history file leaves it while it waits out
//     Limits.FullListing (decisions G6 and G26), the next commit is
//     refused the same way, with an error of class wire.Waiting, having
//     made the same saves (finding J95-6 (b));
//   - with no wait to refuse it, a refresh having merged the segment at
//     2, the published line's save failing once more in the next commit,
//     that commit gives that save's failure, not a wait, and writes
//     nothing more: no own/chain, no PutNew and no facts file, the line at
//     2 still pending on disk; the commit after it takes 3, the number 2
//     never sealed again (the plan's 3.1 step 6: a failure of that save
//     fails the commit, writing nothing; finding D-R-D5 of the reviews of
//     decision J96's build);
//   - while the published line's save keeps failing, the next commit,
//     refused by S5-24's wait, gives that wait's error joined with the
//     save's failure, so that errors.Is finds both, and
//     Status.LastStateWriteFailure records the failed save, with no PutNew
//     and no facts file (finding J95-6 (a)).
//
// From the plan's sub-step 4, step 3's refusals come after this save too.
// That a commit waits, what it returns, and what Status records are no
// rule's; F-228 is the rule its cases check, the number of a segment that
// reached the folder never sealed again.
//
// Rules: F-228.
// Break it by: save those marks only after S5-24's waits, in step 6 as
// before (the first two cases); or save them after the wait while the
// session holds no tree, but before the wait for a segment of the session
// (the case of no tree); or go on past that save's failure when no wait
// refuses, for step 6 to save again (the case of no wait); or return the
// wait's error alone, or the save's failure alone, when the save fails
// (the last case).
func TestCommitSavesOwnMarksFirst(t *testing.T) {
	t.Run("while a segment of the session waits", func(t *testing.T) {
		x, line := unsavedMarks(t, "the wait")
		x.unlistable(wire.ObjectID(line.ObjectID()).Shard())
		calls, puts := len(x.fd.Calls()), x.puts()
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if !errors.Is(err, wire.Waiting) || r.Segment != (wire.ObjectID{}) {
			t.Errorf("the commit while the segment at 2 waits gives %v, %v; want S5-24's error of class wire.Waiting", tagSeq{r.Tag, r.Seq}, err)
		}
		if got := x.puts() - puts; got > 0 {
			t.Errorf("that commit made %d PutNew; want none", got)
		}
		x.wantMarksSaved(t, "that refused commit", x.fd.Calls()[calls:], line)
		x.wantNotSealedAgain(t, "after Close", line)
	})
	t.Run("while the session holds no tree", func(t *testing.T) {
		x, line := unsavedMarks(t, "no tree")
		// What a rebuild during the session that a failure of the history
		// file ended leaves while it waits out Limits.FullListing
		// (dropRebuild), set as TestPlanAcceptFolderAfterFailedRebuild sets
		// it: the placeholder the view, and no tree.
		x.v.gate.Lock()
		x.v.publishPlaceholder()
		x.v.tree, x.v.rebuildFailed = nil, x.clock.Now()
		x.v.gate.Unlock()
		calls, puts := len(x.fd.Calls()), x.puts()
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if !errors.Is(err, wire.Waiting) || !errors.Is(err, errCommitAwaitsRebuild) || r.Segment != (wire.ObjectID{}) {
			t.Errorf("the commit while the session holds no tree gives %v, %v; want S5-24's error of class wire.Waiting for the rebuild", tagSeq{r.Tag, r.Seq}, err)
		}
		if got := x.puts() - puts; got > 0 {
			t.Errorf("that commit made %d PutNew; want none", got)
		}
		x.wantMarksSaved(t, "that refused commit", x.fd.Calls()[calls:], line)
	})
	t.Run("no wait to refuse it, the published line's save failing once more", func(t *testing.T) {
		x, line := unsavedMarks(t, "no wait")
		// A refresh lists the segment's shard folder of log/ again (S5-23)
		// and merges the segment at 2, so that no wait of S5-24 refuses the
		// next commit; the first own save that commit makes fails.
		mustRefresh(t, x.v)
		if !inView(x.v, format.NodeID{0x0c, 2}) {
			t.Fatalf("setup: after a refresh, the view does not hold node 2; want the segment at 2 merged, so that no wait refuses the next commit")
		}
		failNth(x.fd, "SaveOwnTag", 1)
		calls, puts := len(x.fd.Calls()), x.puts()
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		at := x.clock.Now()
		x.fd.failCalls(nil)
		if !errors.Is(err, errInjected) || errors.Is(err, wire.Waiting) || r.Segment != (wire.ObjectID{}) {
			t.Errorf("the commit whose first own save fails, no wait refusing it, gives %v, %v; want that save's failure, not a wait, and no receipt (the plan's 3.1 step 6)", tagSeq{r.Tag, r.Seq}, err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); !slices.Equal(got, []string{"SaveOwnTag"}) || x.puts() != puts {
			t.Errorf("that commit saved %v and made %d PutNew; want the published line's save tried once and nothing else written: no own/chain, no facts file, no PutNew (the plan's 3.1 step 6)", got, x.puts()-puts)
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPending || got.SHA256 != line.SHA256 {
			t.Errorf("after that commit, the line at 2 is %x in state %d on disk; want %x still pending, its save having failed", got.SHA256[:4], got.State, line.SHA256[:4])
		}
		if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != StateWriteFailed {
			t.Errorf("after that commit, Status.LastStateWriteFailure is %+v; want the failed save at %v, of class %d", f, at, StateWriteFailed)
		}
		r, err = commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		if err != nil || r.Tag != x.r1.Tag || r.Seq != 3 {
			t.Fatalf("the commit after it, the disk working again, gives %v, %v; want tag %x at 3, the number 2 never sealed again (F-228)", tagSeq{r.Tag, r.Seq}, err, x.r1.Tag[:2])
		}
		if _, seg := committedSegment(t, x.f, x.k1, r); seg.Prev != line.SHA256 {
			t.Errorf("the commit at 3 follows %x; want the segment at 2, %x (F-103)", seg.Prev[:4], line.SHA256[:4])
		}
		if twice := usedTwice(segmentNumbers(t, x.acceptFixture)); len(twice) > 0 {
			t.Errorf("two segments carry %v; want no number used twice (F-228)", twice)
		}
	})
	t.Run("the published line's save failing again", func(t *testing.T) {
		x, line := unsavedMarks(t, "the save failing again")
		x.unlistable(wire.ObjectID(line.ObjectID()).Shard())
		x.fd.failCalls(func(call string) error {
			if call == "SaveOwnTag" {
				return fmt.Errorf("%w: SaveOwnTag fails again", errInjected)
			}
			return nil
		})
		calls, puts := len(x.fd.Calls()), x.puts()
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		at := x.clock.Now()
		if !errors.Is(err, wire.Waiting) || !errors.Is(err, errInjected) || r.Segment != (wire.ObjectID{}) {
			t.Errorf("the commit while the segment at 2 waits and the save of its line fails gives %v, %v; want S5-24's error of class wire.Waiting joined with the save's failure, errors.Is finding both (decision J96)", tagSeq{r.Tag, r.Seq}, err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); !slices.Equal(got, []string{"SaveOwnTag"}) || x.puts() != puts {
			t.Errorf("that commit saved %v and made %d PutNew; want the published line's save tried once and nothing else written", got, x.puts()-puts)
		}
		if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != StateWriteFailed {
			t.Errorf("after that commit, Status.LastStateWriteFailure is %+v; want the failed save at %v, of class %d", f, at, StateWriteFailed)
		}
	})
}

// TestCloseSavesOwnMarks checks that Close saves the own marks the session
// holds resolved and unsaved, under the gate, not while S4-7 holds, a
// failed save recorded as Status.LastStateWriteFailure and Close going on
// (the main Claude session's decision J96 of 2026-12-30, point 1, on
// finding J95-3 of the adversarial check of its decision J95: a refusal
// that comes before a commit's first point, as a refresh that keeps
// failing, keeps a commit from saving them). Each case's session commits
// once, at 1, then the batch of the node {0x0c, 2} with the published
// line's save failing after its segment's PutNew, which leaves that line
// pending on disk:
//   - every later commit failing at its refresh, the layout check unable
//     to run, so that none reaches its first point and saves nothing,
//     Close saves the line published and own/chain at 3, each once; after
//     a reopen with the segment gone from the folder, the line stays
//     published and the next commit takes 3, the number 2 never sealed
//     again (finding J95-3's order);
//   - while S4-7 holds, own/chain found damaged in both copies by the plan
//     of accepting the folder, Close saves no own line and no own/chain,
//     the line staying pending on disk;
//   - the published line's save failing at Close, Close records the failed
//     save at its time and goes on, closing the state folder, and the error
//     it returns holds that failure, as it holds a failed cache write's
//     (decision C8; the main Claude session's decision J97 of 2026-12-31).
//
// That Close saves, and what it records, are no rule's; F-228 is the rule
// its first case checks, the number of a segment that reached the folder
// never sealed again.
//
// Rules: F-228.
// Break it by: save nothing at Close (the first case); or save at Close
// while S4-7 holds (the case of S4-7); or let Close return, or record
// nothing, once that save fails, or leave that failure out of the error
// Close returns (the last case).
func TestCloseSavesOwnMarks(t *testing.T) {
	t.Run("every refresh failing until Close", func(t *testing.T) {
		x, line := unsavedMarks(t, "refresh failing")
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "CheckLayout" {
				return fmt.Errorf("%w: the layout check cannot run now", errInjected)
			}
			return nil
		})
		calls := len(x.fd.Calls())
		if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}}); !errors.Is(err, errInjected) {
			t.Fatalf("setup: the commit whose refresh's layout check fails gives %v; want that failure", err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 {
			t.Fatalf("setup: the commit that failed at its refresh saved %v; want nothing", got)
		}
		calls = len(x.fd.Calls())
		x.v.Close()
		x.wantMarksSaved(t, "Close", x.fd.Calls()[calls:], line)
		x.wantNotSealedAgain(t, "after that Close", line)
	})
	t.Run("while S4-7 holds", func(t *testing.T) {
		x, line := unsavedMarks(t, "S4-7")
		// own/chain turns damaged in both copies in the session, which the
		// plan of accepting loads again: S4-7 starts (noteLoad).
		spoilState(t, x.o.StateRoot, x.tv.ID, "own/chain")
		if p := x.plan(); !listsDamaged(p, "own/chain", false) || x.v.stateHeld() == nil {
			t.Fatalf("setup: the plan lists %+v damaged; want own/chain among them, S4-7 holding", p.Damaged)
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPending {
			t.Fatalf("setup: before Close, the line at 2 is in state %d on disk; want pending", got.State)
		}
		calls := len(x.fd.Calls())
		x.v.Close()
		if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 {
			t.Errorf("Close while S4-7 holds saved %v; want no own line and no own/chain saved (S4-7)", got)
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPending || got.SHA256 != line.SHA256 {
			t.Errorf("after that Close, the line at 2 is %x in state %d on disk; want %x pending, nothing saved while S4-7 holds", got.SHA256[:4], got.State, line.SHA256[:4])
		}
	})
	t.Run("the published line's save failing at Close", func(t *testing.T) {
		x, _ := unsavedMarks(t, "the save failing at Close")
		x.fd.failCalls(func(call string) error {
			if call == "SaveOwnTag" {
				return fmt.Errorf("%w: SaveOwnTag fails at Close", errInjected)
			}
			return nil
		})
		x.clock.Advance(time.Minute)
		at := x.clock.Now()
		calls := len(x.fd.Calls())
		cerr := x.v.Close()
		got := x.fd.Calls()[calls:]
		if !errors.Is(cerr, errInjected) {
			t.Errorf("Close gives %v; want an error that holds the failed save, as a failed cache write's (decisions C8 and J97)", cerr)
		}
		tried, closed := slices.Index(got, "SaveOwnTag"), slices.Index(got, "Close")
		if tried < 0 || closed < tried || countOf(got, "SaveOwnChain") > 0 {
			t.Errorf("Close made the calls %v; want the published line's save tried, own/chain not saved after it failed, and the state folder then closed, Close going on (decision J96)", got)
		}
		if f := x.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != StateWriteFailed {
			t.Errorf("after that Close, Status.LastStateWriteFailure is %+v; want the failed save at %v, of class %d (decision J96)", f, at, StateWriteFailed)
		}
	})
}
