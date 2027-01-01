// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of a hidden placeholder of one of this device's own segments,
// iCloud's ".<name>.icloud" stub, which the owner answered on the slice 5
// plan's question P-35, its addition, counts as a place that could hold the
// segment (decision J98), as the main Claude session's decision J99 of
// 2026-12-31, point 3, builds it.

import (
	"errors"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// hiddenStubOf returns the name, relative to the vault folder, of iCloud's
// hidden stub of the segment id in the folder folder of log/ [recall: the
// form docs/sync-root-markers.md records].
func hiddenStubOf(id wire.ObjectID, folder string) string {
	return "log/" + folder + "/." + id.String() + ".ccj.icloud"
}

// openOn opens x's vault again on the store s, its state reached through
// a new faultDir (x.fd), the fixture's Status.Waiting.Own time of the line
// started again, as a restart starts it (S5-33).
func (x *pendingFixture) openOn(s store.Store) {
	x.t.Helper()
	x.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		x.fd = newFaultDir(d)
		return x.fd, nil
	}
	x.v = mustOpen(x.t, s, x.pw(x.p1), x.o)
	v := x.v
	x.t.Cleanup(func() { v.Close() })
	x.waitOldest = time.Time{}
}

// moveLogFile moves the file from to to, both named relative to the vault
// folder, making to's folder.
func moveLogFile(t *testing.T, root, from, to string) {
	t.Helper()
	b := readFile(t, root, from)
	removeLogFile(t, root, from)
	plantFile(t, root, to, b)
}

// TestPendingLineHiddenPlaceholder checks that a hidden placeholder of the
// name of one of this device's own segments, ".<hash32>.ccj.icloud" as
// iCloud leaves it, is a place that could hold the segment (the owner's
// answer to the slice 5 plan's question P-35, its addition, decision J98):
// the store names it, reading nothing of it (store.HiddenLister), the
// listing marks the own segment it names until the next full listing that
// reads its folder whole, and a commit's own listing of a line's shard
// folder counts it, so that no number is given up and no wait ends while it
// stands (the main Claude session's decision J99 of 2026-12-31, point 3).
// The session commits at 1, then at 2 with its PutNew failing once the
// segment is at its name, and the segment's file is then replaced by its
// hidden stub, moved from place to place:
//   - (a) in its own shard folder, the commit's refresh unable to list that
//     folder once, so that only the commit's own listing of step 6 sees the
//     stub (finding H-4 of the adversarial check): the commit waits;
//   - (b) in a renamed "<xx> (1)" folder at an Open on a plain
//     store.Folder, the store the engine is given outside tests: the line
//     stays pending and the commit waits;
//   - (e) in another shard's folder at an Open, which marks the line, and
//     that folder not ready at the next full listing: the commit waits,
//     the mark kept since that listing did not read the folder (decision
//     J99, point 2, the order of finding H-3); once the folder lists whole
//     without the stub, the line is abandoned and its number taken again;
//   - (c) a segment of the session whose records the view does not hold,
//     its seen shard's save failing after its PutNew, its file replaced by
//     its hidden stub in a renamed folder: a retry of its batch waits, with
//     no PutNew (S5-24);
//   - (d) a pending line whose segment never reached the folder, beside a
//     hidden stub of another segment's name, a hidden folder named as its
//     own stub, and a hidden file whose name only begins with its hash32:
//     none is a place, and the commit takes its number again.
//
// A seen segment's hidden stub counts as missing still, by decision E2 of
// 2026-12-14, as TestSentinelMissingSeenSegment's case of it checks. That a
// commit waits is no rule's; F-228 is the rule its cases check.
//
// Rules: F-228.
// Break it by: let step 6's own listing of the line's shard folder ignore
// hidden names (case a); or let the listing mark nothing for a hidden name
// (cases b, c and e); or drop, at a full listing's end, a mark whose folder
// it could not list (case e); or mark for a hidden folder, for any hidden
// name, or for a hidden name by the object id it begins with (case d).
func TestPendingLineHiddenPlaceholder(t *testing.T) {
	x := newPendingFixture(t, "hidden placeholder", true, nil)
	root, shard := x.f.Root(), x.shard()
	stub := hiddenStubOf(x.id, shard)
	removeLogFile(t, root, format.SegmentPath(x.id))
	plantFile(t, root, stub, []byte("iCloud's stub, a small property list"))
	x.failListingOnce()
	x.wantWaits(t, "(a) its hidden stub in its shard folder, seen by step 6's own listing alone", nil)

	x.v.Close()
	renamed := hiddenStubOf(x.id, shard+" (1)")
	moveLogFile(t, root, stub, renamed)
	x.s.failCalls(nil)
	x.openOn(x.f)
	x.wantPendingAtOpen(t, "(b) after an Open on a plain store.Folder, its hidden stub in a renamed folder")
	x.wantWaits(t, "(b) the commit after that Open", nil)

	x.v.Close()
	other := wire.ObjectID{x.id[0] + 1}.Shard()
	elsewhere := hiddenStubOf(x.id, other)
	moveLogFile(t, root, renamed, elsewhere)
	x.openOn(x.s)
	x.wantPendingAtOpen(t, "(e) after an Open, its hidden stub in another shard's folder")
	x.clock.Advance(x.o.Limits.FullListing)
	x.s.failCalls(getFails(nil, other))
	x.wantWaits(t, "(e) a full listing that cannot list that folder", nil)
	x.s.failCalls(nil)
	removeLogFile(t, root, elsewhere)
	x.clock.Advance(x.o.Limits.FullListing)
	x.wantReused(t, "(e) the stub gone, a full listing that lists its folder since")

	id, seg := keptOut(t, x.crashFixture, crashOp(4), 3)
	plantFile(t, root, hiddenStubOf(id, id.Shard()+" (1)"), []byte("iCloud's stub, a small property list"))
	wantRetryWaits(t, x.crashFixture, "(c) a segment of the session, its hidden stub in a renamed folder", crashOp(4), 3)
	backInView(t, x.crashFixture, "(c) its file back", id, seg, 4)

	x.s.failCalls(func(c storeCall) error {
		if c.Method == "PutNew" && c.Kind == store.KindSegment {
			return storePutErr(c, errInjected)
		}
		return nil
	})
	_, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(5)}})
	x.s.failCalls(nil)
	if !errors.Is(err, errInjected) {
		t.Fatalf("(d) the commit at 4 whose PutNew fails: %v; want that failure", err)
	}
	id = wire.ObjectID(ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 4).ObjectID())
	plantFile(t, root, hiddenStubOf(wire.ObjectID{id[0], 0x55}, id.Shard()), []byte("the stub of another segment"))
	plantFile(t, root, hiddenStubOf(id, id.Shard())+"/inner", []byte("a file in a hidden folder named as the stub"))
	plantFile(t, root, "log/"+id.Shard()+"/."+id.String()+" (1).ccj", []byte("a hidden file whose name begins with the hash32"))
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(5)}})
	if err != nil || r.Tag != x.r1.Tag || r.Seq != 4 {
		t.Errorf("(d) the commit beside hidden names that are no place gives %v, %v; want tag %x at 4 again, the line abandoned, its segment never in the folder (F-228)", tagSeq{r.Tag, r.Seq}, err, x.r1.Tag[:2])
	}
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 4); got.State != state.OwnPublished {
		t.Errorf("(d) after that commit, the last line at 4 is in state %d; want the commit's own, published", got.State)
	}
	if own := x.v.Status().Waiting.Own; own != (WaitCount{}) {
		t.Errorf("(d) Status.Waiting.Own is %+v; want nothing waited for (S5-33)", own)
	}
}
