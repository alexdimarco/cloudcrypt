// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of a commit's crash order (the slice 5 plan's 3.5 and its 6.2
// row of TestCommitCrashTable, sub-step 3): what a crash, or a failure, at
// each point of a commit leaves, and what the next Open makes of it.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// failNth makes fd fail with errInjected the n-th call named call from now
// on, counting from 1; every other call goes through.
func failNth(fd *faultDir, call string, n int) {
	var seen atomic.Int64
	fd.failCalls(func(c string) error {
		if c == call && int(seen.Add(1)) == n {
			return fmt.Errorf("%w: %s", errInjected, call)
		}
		return nil
	})
}

// segmentPut returns a flag that a's store sets once the PutNew of a
// segment has returned, a failAfterCalls used as an observer only, so that
// a test fails a save only after that PutNew, not the saves of the
// commit's own refresh (part 1's report: a commit's own row has no
// modification time until a listing records it).
func segmentPut(a *acceptFixture) *atomic.Bool {
	var put atomic.Bool
	a.s.failAfterCalls(func(c storeCall) error {
		put.Store(put.Load() || c.Kind == store.KindSegment)
		return nil
	})
	return &put
}

// crashOp returns the put of the file n.txt, a new node of the id {0x0c,
// n}, so that a test finds the node of a batch whose receipt was not given.
func crashOp(n byte) Op {
	return putFileOp(fmt.Sprintf("%d.txt", n), []byte(fmt.Sprintf("the content of %d", n)), format.NodeID{0x0c, n})
}

// ownFactsIDs returns the object ids of the facts files that this device's
// state of a's vault reports own (state.Dir.FactsIDs), read without
// writing.
func ownFactsIDs(t *testing.T, a *acceptFixture) []wire.ObjectID {
	t.Helper()
	var out []wire.ObjectID
	err := openStateRO(t, a.o.StateRoot, a.tv.ID).FactsIDs(func(id [16]byte, own bool) error {
		if own {
			out = append(out, wire.ObjectID(id))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wantChainAfter fails t unless r, the receipt of the commit after a crash,
// carries tag at seq after the previous-segment hash prev (F-103, F-104),
// and the segments of a's vault folder, with held, segments a test holds
// back from it, carry no tag and sequence number twice, the ones of tag
// rising by one with no gap.
func wantChainAfter(t *testing.T, a *acceptFixture, r Receipt, tag [16]byte, seq uint64, prev [32]byte, held ...[]byte) {
	t.Helper()
	_, seg := committedSegment(t, a.f, a.k1, r)
	if r.Tag != tag || r.Seq != seq || seg.DeviceTag != tag || seg.Seq != seq || seg.Prev != prev {
		t.Errorf("the commit after the crash seals %v after %x (receipt %v); want tag %x at %d after %x (F-103, F-104)", tagSeq{seg.DeviceTag, seg.Seq}, seg.Prev[:4], tagSeq{r.Tag, r.Seq}, tag[:2], seq, prev[:4])
	}
	nums := segmentNumbers(t, a, held...)
	if twice := usedTwice(nums); len(twice) > 0 {
		t.Errorf("two segments carry %v; want no tag and sequence number used twice (F-228, F-103)", twice)
	}
	var seqs []uint64
	for _, n := range nums {
		if n.tag == tag {
			seqs = append(seqs, n.seq)
		}
	}
	slices.Sort(seqs)
	for i := range seqs {
		if seqs[i] != seqs[0]+uint64(i) {
			t.Errorf("the segments of tag %x carry the sequence numbers %v; want them to rise by one with no gap (F-103)", tag[:2], seqs)
			break
		}
	}
}

// crashFixture is the fixture of a crash row: a vault folder with its
// session's state reached through a faultDir, in which the device has
// committed once, at sequence 1 (r1).
type crashFixture struct {
	*acceptFixture
	fd *faultDir
	r1 Receipt
}

// newCrashFixture returns the fixture of the crash row name.
func newCrashFixture(t *testing.T, name string) *crashFixture {
	t.Helper()
	a := newAcceptFixture(t, "commit crash table, "+name)
	a.v.Close()
	x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
	x.r1 = mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(1)}})
	if x.r1.Seq != 1 {
		t.Fatalf("the first commit seals at %d; want 1", x.r1.Seq)
	}
	return x
}

// crash commits the batch of the node {0x0c, 2} with the failures the
// caller armed, wants it to fail with errInjected, giving no receipt, and
// then disarms every failure and closes the session, as a crash there
// leaves the state folder and the vault folder: a commit saves no cache
// and no timers (the plan's 3.5), and Close writes only the cache, which a
// row that needs the cache left behind fails too, its saves of own state
// failing (closeAsCrash).
func (x *crashFixture) crash(t *testing.T) {
	t.Helper()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
	x.fd.failCalls(nil)
	x.s.failCalls(nil)
	x.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) || r.Segment != (wire.ObjectID{}) {
		t.Fatalf("the crashing commit gives %+v, %v; want the injected failure and no receipt (S5-11)", tagSeq{r.Tag, r.Seq}, err)
	}
	x.closeAsCrash()
}

// closeAsCrash closes the session as a crash at that point leaves this
// device's state: Close saves the own lines and own/chain that the session
// holds as resolved and unsaved (the main Claude session's decision J96,
// point 1), which a crash does not, so those saves fail while it closes;
// every other call of the state folder goes through.
func (x *crashFixture) closeAsCrash() {
	x.fd.failCalls(func(call string) error {
		if call == "SaveOwnTag" || call == "SaveOwnChain" {
			return fmt.Errorf("%w: the process is gone, so %s is not made", errInjected, call)
		}
		return nil
	})
	x.v.Close()
	x.fd.failCalls(nil)
}

// reopen opens the vault again, its state reached through a new faultDir.
func (x *crashFixture) reopen() { x.fd = x.faultOpen() }

// after commits the batch of the node {0x0c, 3} after the crash and wants
// it to carry the device's tag at seq after prev, the numbers of the
// folder rising with no gap and none used twice.
func (x *crashFixture) after(t *testing.T, seq uint64, prev [32]byte) Receipt {
	t.Helper()
	r := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	wantChainAfter(t, x.acceptFixture, r, x.r1.Tag, seq, prev)
	return r
}

// wantChainOnDisk fails t unless own/chain in this device's state is at
// next after prev, as the Open before the check left it.
func (x *crashFixture) wantChainOnDisk(t *testing.T, when string, next uint64, prev [32]byte) {
	t.Helper()
	if c := ownChainRead(t, x.o.StateRoot, x.tv.ID); c.Tag != x.r1.Tag || c.NextSeq != next || c.Prev != prev {
		t.Errorf("%s, own/chain is tag %x at %d after %x; want %x at %d after %x (S5-12)", when, c.Tag[:2], c.NextSeq, c.Prev[:4], x.r1.Tag[:2], next, prev[:4])
	}
}

// wantInView fails t unless the view holds node {0x0c, n}, as the caller
// finds the change of a batch whose receipt was not given (design 4.9's
// row 17).
func (x *crashFixture) wantInView(t *testing.T, when string, n byte) {
	t.Helper()
	if !inView(x.v, format.NodeID{0x0c, n}) {
		t.Errorf("%s, the view does not hold node %d; want the change of the batch the crash cut, merged (row 17)", when, n)
	}
}

// TestCommitCrashTable checks the rows of the slice 5 plan's 3.5 table
// that are its sub-step 3's (design 4.9 with M2R-12 and M2R-23; 6.3): a
// crash, or a failure, at each point of a commit, then a reopen, then a
// commit. Each row's session commits once, at sequence 1, then a commit
// that a failure cuts at its row gives no receipt, and the session closes
// as a crash there leaves state; the commit after the reopen then takes
// the number the row gives: the one the crash would have taken, with the
// same previous-segment hash, when nothing reached the folder, and the
// next, after the cut segment's SHA-256, once its segment reached the
// folder, so that the sequence numbers rise by one with no gap and none is
// used twice (F-228: only a pending segment that never reached the folder
// gives its number up again; F-103, F-104):
//   - nothing written, the facts file's save failing: the same number;
//   - a fresh tag's own/chain, a first commit whose facts file's save
//     fails: the commit after the reopen takes that tag at 1;
//   - the facts file, the pending line's save failing: the facts file is
//     kept, own (cleanFacts, S5-19), and the number is the same;
//   - the pending line, the segment's PutNew failing before it wrote:
//     Open's listing finds no file with its object id and no place that
//     could hold it, so the line becomes abandoned, its hash staying own,
//     and the next commit takes the number again with the same previous
//     hash; with a seen segment missing, the view report-only, Open
//     abandons nothing and the line stays pending (S5-5); and with the
//     PutNew failing for lack of space, a minute after the commit began,
//     Status lists StopProviderFull since the time of that failed write
//     (S5-18), and after the reopen no longer, the session keeping it in
//     memory (S5-13);
//   - the segment's PutNew, the published line's save failing, and an
//     error of the PutNew after its rename (M2R-23): Open's listing finds
//     the segment, publishes the line and repairs own/chain, the view
//     holds the change, and the next commit takes the next number;
//   - the published line, own/chain's save failing: Open repairs
//     own/chain from the latest published line (S5-12); with S4-7 at the
//     reopen, a seen shard damaged, Open repairs nothing, and the first
//     commit after accepting the folder ends S4-7 repairs it, so a commit
//     whose session's Open did not repair still takes the next number;
//     and at the end of an own shard, own/chain at 256, Open reads forward
//     into own shard 1, loading the manifest first (the main Claude
//     session's decision J94, point 3);
//   - own/chain, the seen shard's save failing: Open's listing admits the
//     segment as a new one, keeps its own facts file as it is, and merges
//     it;
//   - the seen shard, seen/tags' save failing: Open's repair of seen/tags
//     brings it up to the row (repairSeenTags), and the row is merged;
//   - seen/tags, the receipt given, then a crash before the cache's write:
//     Open merges what the cache lacks, and the view holds the version the
//     receipt named, so M3 adopts it with no second commit (R7-13);
//   - a merge's step that held a new orphan root back (decision G1), with
//     no save of timers after it: at the next Open the root takes the
//     spell's time and shows under Recovered, that Open writing nothing to
//     the vault folder (decision G21);
//   - a load in the commit that finds S4-7, the manifest damaged as the
//     commit loads it to cross into own shard 1: nothing written, S4-7
//     after the reopen, nothing written then either, and after accepting
//     the folder the commit takes a fresh tag at 1;
//   - a save that fails after the segment's PutNew with no crash,
//     own/chain's: in the session the number is kept, and while the view
//     does not hold the segment, its shard folder of log/ unlistable,
//     Commit refuses with an error of class wire.Waiting, writing nothing
//     but own/chain, which it saves again first (S5-11, S5-24; the main
//     Claude session's decision J96, point 1); once the folder lists again,
//     the next commit's refresh admits and merges the segment, and the
//     commit takes the next number;
//   - a re-seal after a name already taken (F-156), the re-sealed
//     segment's PutNew failing before it wrote: the first line abandoned,
//     the second pending, both hashes own; Open's listing finds no file
//     with the second's object id and abandons it, as the row of the
//     pending line, and the next commit takes the number again with the
//     same previous hash (design 4.9).
//
// Its other rows are later sub-steps' (the plan's 6.2 row): the packs'
// rows sub-step 7's and the fresh tag saved at a foreign segment's
// admission sub-step 9's; and S5-26's case, a seen shard that a commit's
// load finds damaged after the segment's PutNew, is sub-step 4's.
// That a commit writes nothing while S4-7 holds is no rule's (design 6.1;
// the slice 4 plan's decision Q15), and neither is how the orphan clock
// shows a root (F-210 brings it home), nor that a commit waits, nor the
// stop that a write failing for lack of space sets, and its time (design
// 5.8 and 7.5; the slice 5 plan's S5-18).
//
// Rules: F-228, F-103, F-104.
// Break it by: reuse a pending line's number without listing its shard;
// or, in a commit, repair own/chain only after a resolution; or let a
// commit run while a segment of the session is in the folder and not in
// the view; or return ErrNameTaken without sealing again; or set no stop
// for a PutNew that fails for lack of space, or give that stop a time the
// commit read before its write.
func TestCommitCrashTable(t *testing.T) {
	t.Run("nothing written", func(t *testing.T) {
		x := newCrashFixture(t, "nothing written")
		puts := x.puts()
		failNth(x.fd, "SaveFacts", 1)
		x.crash(t)
		if got := x.puts() - puts; got > 0 {
			t.Errorf("the crashing commit made %d PutNew; want none", got)
		}
		x.reopen()
		x.after(t, 2, x.r1.SHA256)
	})
	t.Run("a fresh tag's own/chain", func(t *testing.T) {
		a := newAcceptFixture(t, "commit crash table, a fresh tag's own/chain")
		a.v.Close()
		x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
		failNth(x.fd, "SaveFacts", 1)
		x.crash(t)
		drawn := ownChainRead(t, a.o.StateRoot, a.tv.ID)
		if drawn.Tag == ([16]byte{}) || drawn.NextSeq != 1 {
			t.Fatalf("after a first commit cut after its own/chain, own/chain is %+v; want a drawn tag at 1", drawn)
		}
		x.reopen()
		r := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		wantChainAfter(t, a, r, drawn.Tag, 1, [32]byte{})
	})
	t.Run("the facts file", func(t *testing.T) {
		x := newCrashFixture(t, "the facts file")
		before := ownFactsIDs(t, x.acceptFixture)
		failNth(x.fd, "SaveOwnTag", 1)
		x.crash(t)
		left := ownFactsIDs(t, x.acceptFixture)
		if len(left) != len(before)+1 {
			t.Fatalf("after the crash, own facts files %v; want one more than %v", left, before)
		}
		x.reopen()
		if got := ownFactsIDs(t, x.acceptFixture); !slices.Equal(got, left) {
			t.Errorf("after Open, own facts files %v; want %v, the one no line names kept by its Own flag (S5-19)", got, left)
		}
		x.after(t, 2, x.r1.SHA256)
	})
	t.Run("the pending line", func(t *testing.T) {
		x := newCrashFixture(t, "the pending line")
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				return errInjected
			}
			return nil
		})
		x.crash(t)
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		if line.State != state.OwnPending {
			t.Fatalf("after a crash after the pending line, the line at 2 is in state %d; want pending", line.State)
		}
		x.reopen()
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnAbandoned || got.SHA256 != line.SHA256 {
			t.Errorf("after Open, the line at 2 is in state %d; want abandoned, no file with its object id and no place that could hold it (S5-5)", got.State)
		}
		if !slices.Contains(ownFactsIDs(t, x.acceptFixture), wire.ObjectID(line.ObjectID())) {
			t.Errorf("after Open, the facts file of the abandoned line is not own; want its hash to stay own (design 4.9)")
		}
		x.after(t, 2, x.r1.SHA256)
	})
	t.Run("the pending line, the segment's PutNew failing for lack of space", func(t *testing.T) {
		x := newCrashFixture(t, "the pending line, no space")
		var failedAt time.Time
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				// The write fails a minute after the commit began, so that its
				// time and the commit's first reading of the clock differ.
				x.clock.Advance(time.Minute)
				failedAt = x.clock.Now()
				return storePutErr(c, store.ErrNoSpace)
			}
			return nil
		})
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		x.s.failCalls(nil)
		if !errors.Is(err, store.ErrNoSpace) || r.Segment != (wire.ObjectID{}) {
			t.Fatalf("the commit whose segment's PutNew fails for lack of space gives %v, %v; want store.ErrNoSpace and no receipt", tagSeq{r.Tag, r.Seq}, err)
		}
		var full *WriteStop
		for _, s := range x.v.Status().Stops {
			if s.Reason == StopProviderFull {
				full = &s
			}
		}
		if full == nil || !full.Since.Equal(failedAt) {
			t.Errorf("after that commit, Status.Stops is %+v; want StopProviderFull since %v, the time of the failed write (S5-18)", x.v.Status().Stops, failedAt)
		}
		x.v.Close()
		x.reopen()
		if hasStop(x.v.Status(), StopProviderFull) {
			t.Errorf("after the reopen, Status.Stops is %+v; want no StopProviderFull, which the session keeps in memory (S5-13)", x.v.Status().Stops)
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnAbandoned {
			t.Errorf("after Open, the line at 2 is in state %d; want abandoned, its segment never written (S5-5)", got.State)
		}
		x.after(t, 2, x.r1.SHA256)
	})
	t.Run("the pending line, the view report-only at Open", func(t *testing.T) {
		x := newCrashFixture(t, "the pending line, report-only")
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				return errInjected
			}
			return nil
		})
		x.crash(t)
		// A seen segment missing makes every view report-only at once
		// (F-222), so the listing cannot be taken for the real folder.
		removeLogFile(t, x.f.Root(), format.SegmentPath(x.r1.Segment))
		x.reopen()
		if !x.v.Snapshot().ReportOnly() {
			t.Fatal("after Open with a seen segment missing, the view is not report-only")
		}
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPending {
			t.Errorf("after Open with the view report-only, the line at 2 is in state %d; want it pending, nothing abandoned on a listing that cannot be taken for the real folder (S5-5)", got.State)
		}
	})
	for _, c := range []struct {
		name string
		arm  func(x *crashFixture)
	}{
		{"the segment's PutNew", func(x *crashFixture) { failNth(x.fd, "SaveOwnTag", 2) }},
		{"an error of the segment's PutNew after its rename", func(x *crashFixture) {
			x.s.failAfterCalls(func(c storeCall) error {
				if c.Method == "PutNew" && c.Kind == store.KindSegment {
					return storePutErr(c, errInjected)
				}
				return nil
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newCrashFixture(t, c.name)
			c.arm(x)
			x.crash(t)
			line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
			if line.State != state.OwnPending || !hasLogFile(t, x.f.Root(), format.SegmentPath(wire.ObjectID(line.ObjectID()))) {
				t.Fatalf("after the crash, the line at 2 is in state %d; want it pending, its segment in the folder", line.State)
			}
			x.reopen()
			if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2); got.State != state.OwnPublished {
				t.Errorf("after Open, the line at 2 is in state %d; want published, Open's listing having found a file with its object id (S5-5; F-228)", got.State)
			}
			x.wantChainOnDisk(t, "after Open", 3, line.SHA256)
			x.wantInView(t, "after Open", 2)
			x.after(t, 3, line.SHA256)
		})
	}
	t.Run("the published line", func(t *testing.T) {
		x := newCrashFixture(t, "the published line")
		failNth(x.fd, "SaveOwnChain", 1)
		x.crash(t)
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		x.wantChainOnDisk(t, "after the crash", 2, x.r1.SHA256)
		x.reopen()
		x.wantChainOnDisk(t, "after Open", 3, line.SHA256)
		x.after(t, 3, line.SHA256)
	})
	t.Run("the published line, then S4-7 at the reopen, ended by accepting", func(t *testing.T) {
		x := newCrashFixture(t, "the published line, then S4-7")
		failNth(x.fd, "SaveOwnChain", 1)
		x.crash(t)
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		// A durable file that is not own, damaged in both copies: Open notes
		// it, S4-7 holds, and Open neither resolves nor repairs (the plan's
		// 2.4); accepting the folder rebuilds it and keeps own, which loaded
		// whole, so S4-7 ends in the session.
		spoilState(t, x.o.StateRoot, x.tv.ID, fmt.Sprintf("seen/%02x", x.r1.Segment[0]))
		x.reopen()
		if !x.v.ss.durableBad {
			t.Fatal("after the reopen with a seen shard damaged, S4-7 does not hold")
		}
		x.wantChainOnDisk(t, "after that Open", 2, x.r1.SHA256)
		x.accept(x.pw(x.p1))
		if x.v.ss.durableBad {
			t.Fatal("after accepting the folder, S4-7 still holds")
		}
		x.after(t, 3, line.SHA256)
	})
	t.Run("the published line at the end of an own shard", func(t *testing.T) {
		a := newAcceptFixture(t, "commit crash table, the published line at 256")
		a.v.Close()
		plantOwnAt(t, a, 256, false)
		x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
		x.r1.Tag = [16]byte{9}
		failNth(x.fd, "SaveOwnChain", 1)
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		x.fd.failCalls(nil)
		if !errors.Is(err, errInjected) || r.Segment != (wire.ObjectID{}) {
			t.Fatalf("the commit at 256 whose own/chain save fails gives %v, %v; want that failure and no receipt", tagSeq{r.Tag, r.Seq}, err)
		}
		x.closeAsCrash()
		line := ownLineRead(t, a.o.StateRoot, a.tv.ID, x.r1.Tag, 256)
		if line.State != state.OwnPublished {
			t.Fatalf("after the crash, the line at 256 is in state %d; want published", line.State)
		}
		x.reopen()
		x.wantChainOnDisk(t, "after Open", 257, line.SHA256)
		calls := x.fd.Calls()
		first, last := slices.Index(calls, "LoadOwnTag"), -1
		for i, c := range calls {
			if c == "LoadOwnTag" {
				last = i
			}
		}
		if first < 0 || first == last || !slices.Contains(calls[first:last], "LoadManifest") {
			t.Errorf("Open loads %v; want own shard 0, then the manifest, then own shard 1, read forward by the repair (decision J94, points 3 and 4)", calls)
		}
		x.after(t, 257, line.SHA256)
	})
	t.Run("own/chain", func(t *testing.T) {
		x := newCrashFixture(t, "own/chain")
		put := segmentPut(x.acceptFixture)
		x.fd.failCalls(func(call string) error {
			if call == "SaveSeenShard" && put.Load() {
				return errInjected
			}
			return nil
		})
		x.crash(t)
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		id := wire.ObjectID(line.ObjectID())
		facts, own := factsRead(t, x.o.StateRoot, x.tv.ID, id)
		x.reopen()
		after, ownAfter := factsRead(t, x.o.StateRoot, x.tv.ID, id)
		if !own || !ownAfter || !after.Own || len(after.Records) != len(facts.Records) {
			t.Errorf("after Open, the facts file of the segment at 2: own %v, Own %v, %d facts; want it kept as it was, own, %d facts (lister.classify; state.ErrFactsDiffer)", ownAfter, after.Own, len(after.Records), len(facts.Records))
		}
		if !seenHolds(t, x.o.StateRoot, x.tv.ID, id) {
			t.Errorf("after Open, the seen set does not hold the segment at 2; want it admitted as a new segment")
		}
		x.wantInView(t, "after Open", 2)
		x.after(t, 3, line.SHA256)
	})
	t.Run("the seen shard, before seen/tags", func(t *testing.T) {
		x := newCrashFixture(t, "the seen shard")
		put := segmentPut(x.acceptFixture)
		x.fd.failCalls(func(call string) error {
			if call == "SaveSeenTags" && put.Load() {
				return errInjected
			}
			return nil
		})
		x.crash(t)
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		if tg, _ := seenTagOf(t, x.o.StateRoot, x.tv.ID, x.r1.Tag); tg.HighestSeq != 1 {
			t.Fatalf("after the crash, seen/tags gives the tag the highest sequence number %d; want 1, its save of 2 cut", tg.HighestSeq)
		}
		x.reopen()
		if tg, _ := seenTagOf(t, x.o.StateRoot, x.tv.ID, x.r1.Tag); tg.HighestSeq != 2 || tg.HighestHash != line.SHA256 {
			t.Errorf("after Open, seen/tags gives the tag %d after %x; want 2 after %x, repaired from the seen shard (repairSeenTags)", tg.HighestSeq, tg.HighestHash[:4], line.SHA256[:4])
		}
		x.wantInView(t, "after Open", 2)
		x.after(t, 3, line.SHA256)
	})
	t.Run("seen/tags, the receipt given", func(t *testing.T) {
		x := newCrashFixture(t, "seen/tags")
		r2 := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		// A crash before the cache's write: Close's write fails, so the
		// cache on disk is the one from before the commit.
		x.fd.failCalls(func(call string) error {
			if call == "SaveCache" {
				return errInjected
			}
			return nil
		})
		x.v.Close()
		x.reopen()
		heads, err := x.v.Snapshot().Heads(format.NodeID{0x0c, 2})
		if err != nil || len(heads) != 1 || heads[0].ID != r2.Versions[0] {
			t.Errorf("after Open, node 2 shows the heads %v (%v); want the version %x the receipt named, merged (R7-13)", heads, err, r2.Versions[0][:4])
		}
		x.after(t, 3, r2.SHA256)
	})
	t.Run("a merge's step that held a new orphan root back", func(t *testing.T) {
		x := newOrphanFix(t, "commit crash table, an orphan root held back", func(o *Options) {
			o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
		})
		x.at(69 * time.Minute)
		x.released("69 minutes on", orphanC1, orphanC2)
		// A commit brings P1 home, which frees C1's room in the share, and
		// puts N under P3, which has no version: N takes that room, held
		// back with the time now by the settling of the commit's step
		// (decision G1), which no save of timers follows.
		mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{
			{Kind: OpPutFolder, Node: format.NodeID{tagO, orphanP1}, Name: "P1", Modified: fakeEpoch.UnixNano()},
			{Kind: OpPutFolder, Node: format.NodeID{tagO, orphanN}, Parent: format.NodeID{tagO, orphanP3}, Name: "N", Modified: fakeEpoch.UnixNano()},
		}})
		x.home("after the commit", orphanC1)
		x.waits("after the commit, N in C1's room", orphanN)
		x.released("after the commit", orphanC2)
		calls := len(x.s.Calls())
		x.restart()
		x.released("after the reopen, N with the spell's time", orphanN, orphanC2)
		for _, c := range x.s.Calls()[calls:] {
			if c.Method == "PutNew" {
				t.Errorf("the Open after the crash wrote %v %s; want nothing written to the vault folder (F-210)", c.Kind, c.Name)
			}
		}
	})
	t.Run("a load that finds S4-7", func(t *testing.T) {
		a := newAcceptFixture(t, "commit crash table, a load that finds S4-7")
		a.v.Close()
		plantOwnAt(t, a, 256, false)
		x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
		if r := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(1)}}); r.Tag != ([16]byte{9}) || r.Seq != 256 {
			t.Fatalf("the commit before the crossing seals %v; want tag {9} at 256", tagSeq{r.Tag, r.Seq})
		}
		// The manifest turned damaged in the session, as state gives it once
		// a failed write of the manifest reads it back so: a faultDir stands
		// in for that turn, as in TestNextOwnShardLoad, since state keeps
		// the manifest it read in memory; the next Open finds it so on disk.
		x.fd.failCalls(func(call string) error {
			if call == "LoadManifest" || call == "LoadOwnTag" {
				return fmt.Errorf("%w: engine test: the manifest turned damaged in the session", state.ErrDamaged)
			}
			return nil
		})
		calls, puts := len(x.fd.Calls()), a.puts()
		_, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		x.fd.failCalls(nil)
		var stop *WriteStop
		if !errors.Is(err, state.ErrDamaged) || errors.As(err, &stop) || !x.v.ss.durableBad {
			t.Errorf("the commit that crosses into own shard 1 under a damaged manifest: %v; want an error that wraps state.ErrDamaged and is not a *WriteStop, S4-7 started", err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || a.puts() != puts {
			t.Errorf("that commit saved %v and made %d PutNew; want nothing written", got, a.puts()-puts)
		}
		x.v.Close()
		spoilState(t, a.o.StateRoot, a.tv.ID, "manifest")
		x.reopen()
		calls, puts = len(x.fd.Calls()), a.puts()
		if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}}); !errors.Is(err, state.ErrDamaged) && !errors.As(err, &stop) {
			t.Errorf("after the reopen, under S4-7, Commit gives %v; want nothing written", err)
		}
		if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || a.puts() != puts {
			t.Errorf("after the reopen, Commit saved %v and made %d PutNew; want nothing written while S4-7 holds", got, a.puts()-puts)
		}
		a.accept(a.pw(a.p1))
		chain := ownChainRead(t, a.o.StateRoot, a.tv.ID)
		r := mustCommit(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
		wantChainAfter(t, a, r, chain.Tag, 1, [32]byte{})
		if chain.Tag == ([16]byte{9}) {
			t.Errorf("after accepting the folder under a damaged manifest, own/chain keeps tag {9}; want a fresh tag")
		}
	})
	t.Run("a failed save after the segment's PutNew, with no crash", func(t *testing.T) {
		x := newCrashFixture(t, "a failed save in the session")
		failNth(x.fd, "SaveOwnChain", 1)
		line, at := x.failedAfterSegment(t, StateWriteFailed)
		x.unlistable(wire.ObjectID(line.ObjectID()).Shard())
		x.wantWrittenWait(t, "in the session, the view not holding the segment", line, at, "SaveOwnChain")
		x.s.failCalls(nil)
		// A full listing, due once Limits.FullListing has passed, lists the
		// folder whatever its tries before.
		x.clock.Advance(x.o.Limits.FullListing)
		r3 := x.after(t, 3, line.SHA256)
		x.wantInView(t, "after the commit at 3", 2)
		x.wantChainOnDisk(t, "after the commit at 3", 4, r3.SHA256)
	})
	t.Run("a re-seal after a name already taken", func(t *testing.T) {
		x := newCrashFixture(t, "a re-seal")
		taken := x.takeNames(t, 1, errInjected)
		x.crash(t)
		lines := x.linesAt(t, 2)
		if len(*taken) != 1 || len(lines) != 2 || lines[0].State != state.OwnAbandoned || lines[1].State != state.OwnPending {
			t.Fatalf("after the crash, %d names taken and the lines at 2 %+v; want one, the first line abandoned, the second pending", len(*taken), lines)
		}
		x.reopen()
		after := x.linesAt(t, 2)
		if len(after) != 2 || after[0] != lines[0] || after[1].State != state.OwnAbandoned || after[1].SHA256 != lines[1].SHA256 {
			t.Errorf("after Open, the lines at 2 are %+v; want the first kept abandoned and the second abandoned, no file with its object id (S5-5)", after)
		}
		own := ownFactsIDs(t, x.acceptFixture)
		for _, l := range lines {
			if !slices.Contains(own, wire.ObjectID(l.ObjectID())) {
				t.Errorf("after Open, the facts file of the line %x is not own; want both hashes own (design 4.9)", l.SHA256[:4])
			}
		}
		x.wantOtherBytesKept(t, *taken)
		x.after(t, 2, x.r1.SHA256)
	})
}

// removeLogFile removes the file rel, relative to the vault folder, from
// the vault folder under root.
func removeLogFile(tb testing.TB, root, rel string) {
	tb.Helper()
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
		tb.Fatal(err)
	}
}

// hasLogFile reports whether the vault folder under root holds the file
// rel, relative to it.
func hasLogFile(tb testing.TB, root, rel string) bool {
	tb.Helper()
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
	switch {
	case err == nil:
		return true
	case errors.Is(err, os.ErrNotExist):
		return false
	}
	tb.Fatal(err)
	return false
}
