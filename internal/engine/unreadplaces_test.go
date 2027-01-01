// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of the one rule in the listing that the owner answered yes to
// on the slice 5 plan's question P-37 (the main Claude session's decision
// J98 of 2026-12-31), as the main Claude session's decision J99 of that
// date settles its adversarial check: the listing marks a pending own line
// of the current tag, or a segment of ownSession.written, for every name it
// leaves unread or unrecorded that could hold the segment, and for a
// folder past the budget of folders that changed since the last full
// listing, until the next full listing that reads the place whole.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// stubBytes are the bytes of the sync client's placeholders the tests
// plant: they read whole as no segment.
var stubBytes = []byte("a sync client's placeholder")

// shareNone gives the sessions of o no room in S4-10's share of unknown
// names, so that a listing passes over every file of log/ new to it that
// is not delivered or not ready (passOver).
func shareNone(o *Options) { o.shares = lowShares(o, func(sh *timerShares) { sh.names = 0 }) }

// noFolderRoom gives the sessions of o no room in the budget of folders
// (tableCaps.folderBytes 0), so that every shard folder of log/ whose name
// is not a shard name is past it, listed only at full listings.
func noFolderRoom(o *Options) {
	c := o.tableCaps()
	c.folderBytes = 0
	o.caps = &c
}

// getFails returns the store's failure of each Get of the files of log/
// that names holds, named relative to log/, as a file not ready gives; and,
// of each listing of the shard folders of log/ that unlisted holds, as a
// folder not ready gives.
func getFails(names []string, unlisted ...string) func(storeCall) error {
	return func(c storeCall) error {
		switch {
		case c.Kind != store.KindSegment:
		case c.Method == "Get" && containsName(names, c.Name):
			return errInjected
		case (c.Method == "List" || c.Method == "ListEach") && containsName(unlisted, c.Name):
			return errShardUnlistable
		}
		return nil
	}
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// stuckFolder makes the folder "<shard> (1)" of log/ hold a file of other
// bytes, refused past S4-11's budget in a session with no room in it
// (noRoom), and refreshes, so that the next listing that is not full lists
// that folder with its new files left unread (folderListing.stick; S4-11's
// rule as written): the order of finding D-R-D1 of the reviews of decision
// J96's build.
func stuckFolder(t *testing.T, a *acceptFixture, shard string) string {
	t.Helper()
	renamed := shard + " (1)"
	plantFile(t, a.f.Root(), "log/"+renamed+"/other bytes.bin", []byte("other bytes, read whole"))
	mustRefresh(t, a.v)
	a.v.gate.Lock()
	o := a.v.list.over[renamed]
	a.v.gate.Unlock()
	if o == nil || o.files == 0 {
		t.Fatalf("setup: the folder %q counts no file past S4-11's budget (%+v); want it stuck", renamed, o)
	}
	return renamed
}

// keptOut commits op with the save of the seen shard failing once the
// segment's PutNew has returned (the slice 5 plan's S5-11), so that the
// segment, at seq, is one of the session's segments in the vault folder
// whose records the view does not hold (ownSession.written; S5-24), and
// then takes its file out of its correct name, as a sync client that moves
// or evicts it does, before any listing admits it. It returns the
// segment's object id and bytes.
func keptOut(t *testing.T, x *crashFixture, op Op, seq uint64) (wire.ObjectID, []byte) {
	t.Helper()
	x.failAfterPut("SaveSeenShard")
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{op}})
	x.fd.failCalls(nil)
	x.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) || r.Segment != (wire.ObjectID{}) {
		t.Fatalf("the commit at %d whose seen shard's save fails after its segment's PutNew gives %v, %v; want that failure and no receipt (S5-11)", seq, tagSeq{r.Tag, r.Seq}, err)
	}
	line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, seq)
	id := wire.ObjectID(line.ObjectID())
	rel := format.SegmentPath(id)
	seg := readFile(t, x.f.Root(), rel)
	removeLogFile(t, x.f.Root(), rel)
	return id, seg
}

// wantRetryWaits commits op again, the retry of a batch whose segment, at
// seq, got no receipt, and wants Commit to refuse with S5-24's error of
// class wire.Waiting naming that number, making no PutNew, while a place
// that could hold the segment stands: else the change is written twice.
func wantRetryWaits(t *testing.T, x *crashFixture, when string, op Op, seq uint64) {
	t.Helper()
	puts := x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{op}})
	if !errors.Is(err, wire.Waiting) || !strings.Contains(fmt.Sprint(err), fmt.Sprintf("sequence %d ", seq)) || x.puts() != puts {
		t.Errorf("%s, the retry gives %v, %v and makes %d PutNew; want S5-24's wait for the segment at %d, an error of class wire.Waiting, and no PutNew, so that the change is not written twice (P-37)", when, tagSeq{r.Tag, r.Seq}, err, x.puts()-puts, seq)
	}
}

// backInView puts the segment id's bytes back at its correct name and
// wants the next full listing to merge it, the view then holding node
// {0x0c, n}, so that the session's wait for it ends (S5-24).
func backInView(t *testing.T, x *crashFixture, when string, id wire.ObjectID, seg []byte, n byte) {
	t.Helper()
	plantFile(t, x.f.Root(), format.SegmentPath(id), seg)
	x.clock.Advance(x.o.Limits.FullListing)
	mustRefresh(t, x.v)
	x.wantInView(t, when, n)
}

// TestOwnSegmentUnreadPlaces checks the rule that the owner answered yes
// to on the slice 5 plan's question P-37 (decision J98), for the names a
// listing leaves unread or unrecorded: one that could hold one of this
// device's own segments, a pending line of the current tag or a segment of
// ownSession.written, marks it, so that no whole listing gives a pending
// line's number up, and no wait for a written segment ends, while such a
// name stands, until the next full listing that reads its folder whole
// (the main Claude session's decision J99, points 2 and 5; findings
// D-R-D1, D-R-D2 and C-C-2 of the reviews of decision J96's build, and
// P37-4 of the rule's adversarial check). Its cases, each in the order of
// the review's or the check's probe:
//   - a pending line whose segment reached the folder, its PutNew failing
//     after the rename, moved by a sync client as a visible placeholder of
//     its name into a "<xx> (1)" folder whose last listing counted a file
//     past S4-11's budget, which a listing that is not full lists with its
//     new files left unread (folderListing.stick): the commit waits (a);
//     once the placeholder is gone and a full listing has read the folder
//     whole, the line is abandoned and its number taken again (e);
//   - a pending line whose segment never reached the folder, a file not
//     ready whose name begins with its object id standing under a name of
//     more than the 1,024 bytes this device's state keeps (state.MaxName),
//     which no listing records, through a store that presents such names
//     (longPathStore): the line stays pending at Open and the commit waits
//     (f);
//   - a segment of the session in the folder whose records the view does
//     not hold, its seen shard's save failing after its PutNew, moved as a
//     file not ready into such a stuck folder (b), as a visible placeholder
//     of its name refused past S4-11's budget (c), and as a file not ready
//     that a listing passes over past S4-10's share, in another shard's
//     folder (d): a retry of its batch waits, with no PutNew.
//
// That a commit waits is no rule's; F-228 is the rule its cases check, a
// number given up only by a pending segment that never reached the folder.
//
// Rules: F-228.
// Break it by: mark nothing for a name a stuck folder leaves unread (cases
// a, b); or mark only pending lines, as markOver did (cases b to d); or
// mark nothing for a name too long to record (case f); or keep a mark past
// a full listing that read its folder whole (case e).
func TestOwnSegmentUnreadPlaces(t *testing.T) {
	t.Run("a pending line", func(t *testing.T) {
		x := newPendingFixture(t, "unread places", true, noRoom)
		root := x.f.Root()
		removeLogFile(t, root, format.SegmentPath(x.id))
		renamed := stuckFolder(t, x.acceptFixture, x.shard())
		holder := "log/" + renamed + "/" + x.id.String() + ".ccj.icloud"
		plantFile(t, root, holder, stubBytes)
		x.wantWaits(t, "(a) a placeholder of its name in a stuck folder, between full listings", nil)
		removeLogFile(t, root, holder)
		x.clock.Advance(x.o.Limits.FullListing)
		x.wantReused(t, "(e) the placeholder gone, a full listing since")

		// (f) A second pending line, at 3, whose segment never reached the
		// folder, and a file not ready whose name begins with its object id
		// under a name too long to record.
		x.s.failCalls(func(c storeCall) error {
			if c.Method == "PutNew" && c.Kind == store.KindSegment {
				return storePutErr(c, errInjected)
			}
			return nil
		})
		_, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(4)}})
		x.s.failCalls(nil)
		if !errors.Is(err, errInjected) {
			t.Fatalf("the commit at 3 whose PutNew fails: %v; want that failure", err)
		}
		id := wire.ObjectID(ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 3).ObjectID())
		x.v.Close()
		name := "zz/" + id.String() + " (1).ccj"
		plantFile(t, root, "log/"+name, []byte("a copy that cannot be read now"))
		ls := &longPathStore{Folder: x.f, offline: map[string]bool{name: true}, after: 32}
		if n := len("log/" + ls.long(name)); n <= state.MaxName {
			t.Fatalf("setup: the long name is %d bytes, not past state's cap of %d", n, state.MaxName)
		}
		v := mustOpen(t, ls, x.pw(x.p1), x.o)
		t.Cleanup(func() { v.Close() })
		if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 3); got.State != state.OwnPending {
			t.Errorf("(f) after an Open whose listing found a file not ready of the line's object id under a name too long to record, the line at 3 is in state %d; want pending (P-37)", got.State)
		}
		r, err := commitNow(t, v, x.clock, &Batch{Ops: []Op{crashOp(5)}})
		if !errors.Is(err, wire.Waiting) || !strings.Contains(fmt.Sprint(err), "sequence 3 ") {
			t.Errorf("(f) the commit after that Open gives %v, %v; want it to wait for the line at 3, an error of class wire.Waiting (S5-5; P-37)", tagSeq{r.Tag, r.Seq}, err)
		}
	})
	t.Run("a segment of the session that the view does not hold", func(t *testing.T) {
		a := newAcceptFixture(t, "unread places, written")
		a.v.Close()
		noRoom(&a.o)
		shareNone(&a.o)
		x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
		x.r1 = mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(1)}})
		root := x.f.Root()

		id, seg := keptOut(t, x, crashOp(2), 2)
		renamed := stuckFolder(t, a, id.Shard())
		name := renamed + "/" + id.String() + ".ccj"
		plantFile(t, root, "log/"+name, seg)
		x.s.failCalls(getFails([]string{name}))
		wantRetryWaits(t, x, "(b) a file of it not ready in a stuck folder, between full listings", crashOp(2), 2)
		x.s.failCalls(nil)
		x.clock.Advance(x.o.Limits.FullListing)
		mustRefresh(t, x.v)
		x.wantInView(t, "(b) the file readable, a full listing since", 2)

		id, seg = keptOut(t, x, crashOp(4), 3)
		plantFile(t, root, "log/"+id.Shard()+" (2)/"+id.String()+".ccj.icloud", stubBytes)
		wantRetryWaits(t, x, "(c) a placeholder of its name refused past S4-11's budget", crashOp(4), 3)
		backInView(t, x, "(c) its file back", id, seg, 4)

		id, seg = keptOut(t, x, crashOp(5), 4)
		name = wire.ObjectID{id[0] + 1}.Shard() + "/" + id.String() + ".ccj"
		plantFile(t, root, "log/"+name, seg)
		x.s.failCalls(getFails([]string{name}))
		wantRetryWaits(t, x, "(d) a file of it not ready in another shard's folder, past S4-10's share", crashOp(5), 4)
	})
}

// wantLineWaits commits op and wants Commit to wait for the pending own
// line at seq, writing nothing to the vault folder: an error of class
// wire.Waiting naming that number (S5-5; decision J90), no PutNew, and the
// line still pending; else its number is given up while a place that
// could hold its segment stands (P-37).
func wantLineWaits(t *testing.T, x *crashFixture, when string, op Op, seq uint64) {
	t.Helper()
	puts := x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{op}})
	if !errors.Is(err, wire.Waiting) || !strings.Contains(fmt.Sprint(err), fmt.Sprintf("sequence %d ", seq)) || x.puts() != puts {
		t.Errorf("%s, Commit gives %v, %v and makes %d PutNew; want it to wait for the pending line at %d, an error of class wire.Waiting, and no PutNew, so that its number is not used twice (S5-5; P-37)", when, tagSeq{r.Tag, r.Seq}, err, x.puts()-puts, seq)
	}
	if got := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, seq); got.State != state.OwnPending {
		t.Errorf("%s, the last line at %d is in state %d; want it still pending (S5-5)", when, seq, got.State)
	}
}

// TestOwnMarkKeptWhileFolderUnlisted checks how long a listing's mark of
// an own segment lasts (the main Claude session's decision J99, points 2
// and 5, on findings P37-2, P37-5, H-3 and H-9 of the adversarial checks of
// the owner's answers to the slice 5 plan's questions P-37 and P-35's
// addition): a pending line's mark goes with its segment when step 6
// publishes the line and the view does not hold the segment, and the
// segment's wait then lasts while the marked name stands; a full listing
// that cannot list the folder the marked name stands in keeps the mark;
// and the full listing that then reads that folder whole, the name gone,
// ends it. The order is the check's probe: S4-10's share of unknown names
// at 0, a pending line whose segment reached the folder, its PutNew failing
// after the rename, and a copy of it, not ready, in the next shard's
// folder, which a refresh passes over, marking the line, while the line's
// own shard folder cannot be listed; then a commit whose refresh does not
// list that folder and whose own listing of step 6 finds the segment
// there, which publishes the line and waits (S5-24); the segment then taken
// out of its folder, the next commit still waits, the copy standing; the
// next full listing cannot list the copy's folder, and the commit waits; and
// once that folder lists whole without the copy, the commit after a full
// listing takes the next number, 3, the number 2 kept.
//
// The session then goes on, in the orders of the reviews of the rule's
// build (findings D-P37R-2, D-P37R-4, C-RC-1 and C-RC-2): a commit at 4
// whose PutNew fails after the rename leaves a pending line at 4, added
// after the marks above built the set of pending ids (P37-7), and a sync
// client moves its segment out of its folder as copies not ready in five
// other shard folders, which a refresh passes over, so that its mark
// records four folders and, past them, a flag: the commit waits; once the
// copies in the four folders it records are gone, a full listing that
// cannot list the fifth copy's folder keeps the flag, and the commit waits;
// and once the fifth is gone too and a full listing has listed every
// folder of log/ whole, the line at 4 is abandoned and the commit takes the
// number 4 again. That a commit waits is no rule's; F-228 is the rule its
// cases check.
//
// Rules: F-228.
// Break it by: drop a pending line's mark when step 6 publishes the line
// (the commit once the segment is taken out fails); or drop, at a full
// listing's end, every own mark that listing did not give again, whatever
// folder of log/ it could not list (the commit at the full listing that
// cannot list the copy's folder fails); or keep a mark past a full listing
// that read its folder whole (the commit that takes the number 3 fails); or
// let a change of the record's lines leave the set of pending ids as it was
// (the first commit that waits for the line at 4 fails); or record nothing
// of a mark past its fourth folder, or drop that record at a full
// listing's end while a folder of log/ was not listed whole (the commit at
// the full listing that cannot list the fifth copy's folder fails); or keep
// that record past a full listing that listed every folder of log/ whole
// (the last commit fails).
func TestOwnMarkKeptWhileFolderUnlisted(t *testing.T) {
	x := newPendingFixture(t, "mark kept while its folder is unlisted", true, shareNone)
	root, shard := x.f.Root(), x.shard()
	other := wire.ObjectID{x.id[0] + 1}.Shard()
	copyName := other + "/" + x.id.String() + ".ccj"
	plantFile(t, root, "log/"+copyName, x.seg)
	x.s.failCalls(getFails([]string{copyName}, shard))
	x.clock.Advance(time.Minute)
	mustRefresh(t, x.v)
	if n := x.v.Status().Overflow.Timers; n == 0 {
		t.Fatalf("setup: the refresh counts no file past S4-10's share; want the copy passed over")
	}
	// The commit's refresh leaves the line's shard folder unlisted, its next
	// try not come, and step 6's own listing of it finds the segment.
	x.s.failCalls(getFails([]string{copyName}))
	puts := x.puts()
	r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if !errors.Is(err, wire.Waiting) || x.puts() != puts || x.lineState(t) != state.OwnPublished {
		t.Fatalf("setup: the commit whose own listing finds the segment gives %v, %v, makes %d PutNew, the line at 2 in state %d; want S5-24's wait, the line published", tagSeq{r.Tag, r.Seq}, err, x.puts()-puts, x.lineState(t))
	}
	removeLogFile(t, root, format.SegmentPath(x.id))
	wantRetryWaits(t, x.crashFixture, "the segment taken out of its folder, its copy standing", crashOp(3), 2)
	x.clock.Advance(x.o.Limits.FullListing)
	x.s.failCalls(getFails([]string{copyName}, other))
	wantRetryWaits(t, x.crashFixture, "a full listing that cannot list the copy's folder", crashOp(3), 2)
	x.s.failCalls(nil)
	removeLogFile(t, root, "log/"+copyName)
	x.clock.Advance(x.o.Limits.FullListing)
	r, err = commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}})
	if err != nil {
		t.Fatalf("once a full listing read the copy's folder whole without it, the commit gives %v; want it sealed at 3", err)
	}
	wantChainAfter(t, x.acceptFixture, r, x.r1.Tag, 3, x.sha, x.seg)

	// A pending line at 4, its segment moved out of its folder as copies not
	// ready in five other shard folders, in name order so that the fifth is
	// the one its mark records only by the flag.
	x.s.failAfterCalls(func(c storeCall) error {
		if c.Method == "PutNew" && c.Kind == store.KindSegment {
			return storePutErr(c, errInjected)
		}
		return nil
	})
	_, err = commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(4)}})
	x.s.failAfterCalls(nil)
	if !errors.Is(err, errInjected) {
		t.Fatalf("setup: the commit at 4 whose PutNew fails after the rename gives %v; want that failure", err)
	}
	id := wire.ObjectID(ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 4).ObjectID())
	seg := readFile(t, root, format.SegmentPath(id))
	removeLogFile(t, root, format.SegmentPath(id))
	var folders, names []string
	for i := byte(1); i <= 5; i++ {
		folders = append(folders, wire.ObjectID{id[0] + i}.Shard())
	}
	slices.Sort(folders)
	for _, f := range folders {
		names = append(names, f+"/"+id.String()+".ccj")
		plantFile(t, root, "log/"+names[len(names)-1], seg)
	}
	x.s.failCalls(getFails(names))
	x.clock.Advance(time.Minute)
	wantLineWaits(t, x.crashFixture, "the line at 4, added since the set of pending ids was built, its copies not ready in five other shard folders", crashOp(4), 4)
	for _, n := range names[:4] {
		removeLogFile(t, root, "log/"+n)
	}
	x.clock.Advance(x.o.Limits.FullListing)
	x.s.failCalls(getFails(names[4:], folders[4]))
	wantLineWaits(t, x.crashFixture, "the copies in the four folders its mark records gone, a full listing that cannot list the fifth copy's folder", crashOp(4), 4)
	x.s.failCalls(nil)
	removeLogFile(t, root, "log/"+names[4])
	x.clock.Advance(x.o.Limits.FullListing)
	r4, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(4)}})
	if err != nil {
		t.Fatalf("once every copy is gone and a full listing listed every folder of log/ whole, the commit gives %v; want it sealed at 4 again, the line abandoned", err)
	}
	wantChainAfter(t, x.acceptFixture, r4, x.r1.Tag, 4, r.SHA256, x.seg)
}

// TestOwnSegmentFarFolder checks the folder-level place of the rule that
// the owner answered yes to on the slice 5 plan's question P-37 (decision
// J98), as the main Claude session's decision J99, point 1, takes finding
// P37-1 and H-1 of its adversarial checks: a shard folder of log/ past the
// budget of folders is listed only at full listings, so no name in it can
// be marked between them; a listing that is not full and finds the
// fingerprint of those folders whose names begin with a shard name changed
// since the last full listing holds every own segment of that shard, a
// pending line of the current tag or a segment of ownSession.written, as a
// place could hold it, until the next full listing that lists those folders
// whole. With no room in the budget of folders (Options.caps), the cases,
// in the order of the check's probes:
//   - a pending line whose segment reached the folder, its PutNew failing
//     after the rename, moved by a sync client as a visible placeholder of
//     its name into a renamed "<xx> (1)" folder between full listings: the
//     commit waits; at the next full listing, which reads that folder, the
//     placeholder standing, it waits still; once the placeholder is gone
//     and a full listing has run, the line is abandoned and its number
//     taken again;
//   - then a segment of the session whose records the view does not hold,
//     its seen shard's save failing after its PutNew, moved as a visible
//     placeholder of its name into such a folder: a retry of its batch
//     waits, with no PutNew;
//   - then that placeholder gone and the segment's hidden stub in a folder
//     past the budget of folders whose name begins with another shard's
//     name, "<yy> (1)", which a full listing reads, marking the segment,
//     and the next full listing cannot list: the retry still waits, since
//     the mark is kept while a folder it records cannot be listed (decision
//     J99, point 2), and neither the far doubt nor a folder whose name
//     begins with the segment's shard name holds it there (findings
//     D-P37R-3 and C-RC-3 of the reviews of the rule's build).
//
// That a commit waits is no rule's; F-228 is the rule its cases check.
//
// Rules: F-228.
// Break it by: count no folder past the budget of folders whose
// fingerprint changed since the last full listing (the first commit and
// the first retry fail); or keep that doubt past a full listing that
// listed the folder whole (the commit once the placeholder is gone fails);
// or leave the folders that own marks record out of those a listing keeps
// track of (the last retry, at the full listing that cannot list the
// stub's folder, fails).
func TestOwnSegmentFarFolder(t *testing.T) {
	x := newPendingFixture(t, "far folder", true, noFolderRoom)
	root := x.f.Root()
	removeLogFile(t, root, format.SegmentPath(x.id))
	holder := "log/" + x.shard() + " (1)/" + x.id.String() + ".ccj.icloud"
	plantFile(t, root, holder, stubBytes)
	x.wantWaits(t, "a placeholder of its name in a folder past the budget of folders, between full listings", nil)
	if n := x.v.Status().Overflow.ShardFolders; n == 0 {
		t.Errorf("setup: Status.Overflow counts no shard folder past the budget of folders")
	}
	x.clock.Advance(x.o.Limits.FullListing)
	x.wantWaits(t, "at a full listing, the placeholder standing", nil)
	removeLogFile(t, root, holder)
	x.clock.Advance(x.o.Limits.FullListing)
	x.wantReused(t, "the placeholder gone, a full listing since")

	id, _ := keptOut(t, x.crashFixture, crashOp(4), 3)
	placeholder := "log/" + id.Shard() + " (2)/" + id.String() + ".ccj.icloud"
	plantFile(t, root, placeholder, stubBytes)
	wantRetryWaits(t, x.crashFixture, "a segment of the session, a placeholder of its name in a folder past the budget of folders", crashOp(4), 3)

	removeLogFile(t, root, placeholder)
	far := wire.ObjectID{id[0] + 1}.Shard() + " (1)"
	plantFile(t, root, hiddenStubOf(id, far), stubBytes)
	x.clock.Advance(x.o.Limits.FullListing)
	wantRetryWaits(t, x.crashFixture, "its hidden stub in a folder past the budget of folders of another shard's name, at a full listing", crashOp(4), 3)
	x.clock.Advance(x.o.Limits.FullListing)
	x.s.failCalls(getFails(nil, far))
	wantRetryWaits(t, x.crashFixture, "a full listing that cannot list the stub's folder", crashOp(4), 3)
	x.s.failCalls(nil)
}
