// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of a pending own line whose segment's name a placeholder shows
// past S4-11's budget (the main Claude session's decision J96 of
// 2026-12-30, point 3, on finding B1-10 (1) of pass (B) of the slice 5
// plan's sub-step 3).

import (
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// noRoom gives the sessions of o no room in S4-11's budget of the rows of
// log/ (tableCaps.segBytes 0, the seam of caps_test.go's case "segments
// past the cap still count"), so that a listing keeps no file of log/ it
// refuses; the other caps are the defaults.
func noRoom(o *Options) {
	c := defaultTableCaps()
	c.segBytes = 0
	o.caps = &c
}

// TestPendingLinePlaceholderPastBudget checks that a listing that refuses,
// past S4-11's budget of the rows of log/, a visible placeholder of the
// name of a pending own line's segment ("<name>.icloud", placeholderOf)
// marks the line, as passOver marks one for a file it passes over past
// S4-10's share, so that no whole listing gives the line's number up while
// that placeholder stands, as within the budget the listing's record of
// the refused placeholder keeps it (addRefused); and that a refused file
// whose name only begins with the line's object id is no place, past the
// budget as within it, since the sentinel's rule D1 counts a file under
// another name only while it is not ready (the main Claude session's
// decision J96 of 2026-12-30, point 3, on finding B1-10 (1) of pass (B) of
// the slice 5 plan's sub-step 3 and findings J95-2 and J95-8 of the
// adversarial check of decision J95). Each case's session has no room in
// S4-11's budget, but where it says otherwise, and commits once, at 1,
// then at 2 with its segment's PutNew failing before it wrote, which
// leaves the line at 2 pending and no file of its segment in the folder:
//   - at Open, a placeholder of its name in its own shard folder: the line
//     stays pending, Status.Waiting.Own counting it from that Open, and the
//     next commit waits;
//   - in a commit, a placeholder of its name in a "<xx> (1)" folder that
//     lists, which the commit's refresh lists and step 6's own listing of
//     the line's shard folder does not read: the commit waits; once the
//     placeholder is gone and a full listing has run, the line is abandoned
//     and its number taken again;
//   - at Open, a file of other bytes that reads whole, named
//     "<hash32> (1).ccj", within the budget and past it: the line is
//     abandoned, and the next commit, the file standing, takes its number
//     again.
//
// The mark is an own segment's alone, a pending line's or, since the
// owner's answer to the slice 5 plan's question P-37 (decision J98), a
// segment of ownSession.written's, which TestOwnSegmentUnreadPlaces checks:
// a seen row's placeholder past the budget counts as missing still
// (decision E2 of 2026-12-14), as TestSentinelMissingSeenSegment's case of
// a placeholder past S4-11's budget checks. That a commit waits is no rule's; F-228 is the rule its
// cases check, a number given up only by a pending segment that never
// reached the folder.
//
// Rules: F-228.
// Break it by: mark nothing for a placeholder refused past S4-11's budget
// (the cases of a placeholder); or mark the line for a refused file whose
// name begins with its object id, as passOver marks one for a file not
// ready (the case of the file of other bytes, past the budget).
func TestPendingLinePlaceholderPastBudget(t *testing.T) {
	t.Run("at Open, a placeholder of its name in its shard folder", func(t *testing.T) {
		x := newPendingFixture(t, "placeholder past the budget at Open", false, noRoom)
		x.v.Close()
		plantFile(t, x.f.Root(), "log/"+x.shard()+"/"+x.id.String()+".ccj.icloud", []byte("a sync client's placeholder"))
		x.reopen()
		if over := x.v.Status().Overflow.Segments; over == 0 || x.v.list.rows() != 0 {
			t.Fatalf("setup: Open's listing counts %d files past S4-11's budget and keeps %d rows; want the placeholder past it, no row kept", over, x.v.list.rows())
		}
		x.wantPendingAtOpen(t, "after an Open whose listing refused a placeholder of its name past S4-11's budget")
		x.wantWaits(t, "the commit after that Open", nil)
	})
	t.Run("in a commit, a placeholder of its name in a renamed folder that lists", func(t *testing.T) {
		x := newPendingFixture(t, "placeholder past the budget elsewhere", false, noRoom)
		renamed := x.shard() + " (1)"
		holder := "log/" + renamed + "/" + x.id.String() + ".ccj.icloud"
		plantFile(t, x.f.Root(), holder, []byte("a sync client's placeholder"))
		x.wantWaits(t, "a placeholder of its name in \""+renamed+"\", past S4-11's budget", nil)
		if over := x.v.Status().Overflow.Segments; over == 0 {
			t.Errorf("setup: the commit's refresh counts no file past S4-11's budget; want the placeholder past it")
		}
		removeLogFile(t, x.f.Root(), holder)
		removeLogFile(t, x.f.Root(), "log/"+renamed)
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantReused(t, "the placeholder gone, a full listing since")
	})
	for _, c := range []struct {
		name string
		edit func(*Options)
	}{
		{"within the budget", nil},
		{"past the budget", noRoom},
	} {
		t.Run("at Open, a file of other bytes whose name begins with its object id, "+c.name, func(t *testing.T) {
			x := newPendingFixture(t, "a file of other bytes, "+c.name, false, c.edit)
			x.v.Close()
			plantFile(t, x.f.Root(), "log/"+x.shard()+"/"+x.id.String()+" (1).ccj", []byte("other bytes, read whole, under a name that begins with the hash32"))
			x.reopen()
			if over := x.v.Status().Overflow.Segments; (over > 0) != (c.edit != nil) {
				t.Fatalf("setup: Open's listing counts %d files past S4-11's budget; want the file %s", over, c.name)
			}
			if st := x.lineState(t); st != state.OwnAbandoned {
				t.Errorf("after an Open whose listing read that file, the line at 2 is in state %d; want abandoned, a file under another name that reads whole being no place by rule D1 (S5-5)", st)
			}
			r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
			if err != nil || r.Tag != x.r1.Tag || r.Seq != 2 {
				t.Fatalf("the commit after that Open, the file standing, gives %v, %v; want tag %x at 2 again, the line abandoned (F-228)", tagSeq{r.Tag, r.Seq}, err, x.r1.Tag[:2])
			}
			if _, seg := committedSegment(t, x.f, x.k1, r); seg.Prev != x.r1.SHA256 {
				t.Errorf("the commit at 2 follows %x; want the segment at 1, %x (F-103)", seg.Prev[:4], x.r1.SHA256[:4])
			}
		})
	}
}
