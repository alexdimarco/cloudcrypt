// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the durable mark of the rows an acceptance held (the main Claude
// session's decision J78 of 2026-12-26) that extend no earlier test.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// heldFixture is the order the tests of this file share, that of
// TestAcceptListsHeldRowItsRebuildCannotRead: folders 2-1 and 3-1 each have
// a segment, merged; a writer with no key removes 2-1's, so the owner
// accepts the folder, the plan dropping 2-1's segment alone, 3-1's being
// delivered; and 3-1's segment becomes one the acceptance's rebuild cannot
// read: its bytes replaced before the plan, its size and modification time
// kept, so the listing takes it unread as the row's (F-222), or zero-filled
// as the acceptance saves its list (zeroFill, which the test calls).
type heldFixture struct {
	t     *testing.T
	a     *acceptFixture
	fd    *faultDir
	dir   string
	s3    []byte
	id2   wire.ObjectID
	v3    [32]byte
	want  AcceptedSegment
	plan  AcceptPlan
	mu    sync.Mutex
	crash bool
}

// newHeldFixture makes heldFixture's order and returns it with the plan
// made. Each name in damaged is a durable state file made damaged in both
// copies before the session that accepts is opened, through a faultDir.
func newHeldFixture(t *testing.T, name string, sameSig bool, damaged ...string) *heldFixture {
	t.Helper()
	h := &heldFixture{t: t, a: newAcceptFixture(t, name)}
	a := h.a
	s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	h.s3 = a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	h.id2 = wire.ObjectIDOf(s2)
	plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
	plantFile(t, a.f.Root(), "log/"+segName(h.s3), h.s3)
	mustRefresh(t, a.v)
	h.v3 = versionOf(t, a, h.s3)
	h.want = AcceptedSegment{ObjectID: wire.ObjectIDOf(h.s3), Tag: [16]byte{3}, Seq: 1}
	a.v.Close()
	h.dir = filepath.Join(a.o.StateRoot, "vaults", hex.EncodeToString(a.tv.ID[:]))
	for _, n := range damaged {
		plantFile(t, h.dir, n, []byte("damaged"))
		plantFile(t, h.dir, n+".2", []byte("damaged too"))
	}
	// After a crash (stop), no history file is written either.
	a.o.histFault = func(gen [16]byte, write bool) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.crash && write {
			return fmt.Errorf("%w: the process has stopped", errInjected)
		}
		return nil
	}
	h.fd = a.faultOpen()
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	a.clock.Advance(time.Minute)
	if sameSig {
		p3 := filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(h.s3)))
		fi, err := os.Stat(p3)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p3, bytes.Repeat([]byte{0xA5}, len(h.s3)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p3, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
		if fi2, err := os.Stat(p3); err != nil || fi2.Size() != fi.Size() || !fi2.ModTime().Equal(fi.ModTime()) {
			t.Fatalf("setup: 3-1's file is not at its old size and time (%v)", err)
		}
	}
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{3, 1}) {
		t.Fatal("setup: the view does not show 3-1 before the acceptance, so this case does not hold")
	}
	h.plan = a.plan()
	if len(h.plan.Missing) != 1 || h.plan.Missing[0].ObjectID != h.id2 || h.plan.StillArriving != 0 {
		t.Fatalf("setup: the plan drops %+v and counts %d still arriving; want 2-1's segment alone dropped, 3-1's delivered", h.plan.Missing, h.plan.StillArriving)
	}
	return h
}

// zeroFill makes 3-1's segment one no rebuild can read, at its name.
func (h *heldFixture) zeroFill() {
	plantFile(h.t, h.a.f.Root(), "log/"+segName(h.s3), make([]byte, len(h.s3)))
}

// stop makes every later write of this device's state and of its history
// file fail, as after the process stopped.
func (h *heldFixture) stop() {
	h.mu.Lock()
	h.crash = true
	h.mu.Unlock()
}

// listed reports whether PendingAccepted lists 3-1's segment or version; a
// list that cannot be loaded, as one damaged in both copies, lists nothing.
func (h *heldFixture) listed() bool {
	pend, err := h.a.v.PendingAccepted()
	return err == nil && (slices.Contains(pend.Unknown, h.want) || listsVersion(pend, h.v3))
}

// named reports whether Status names 3-1's segment behind report-only.
func (h *heldFixture) named() bool {
	return slices.ContainsFunc(h.a.v.Status().ReportOnly.Segments, func(s SegmentRef) bool { return s.ObjectID == h.want.ObjectID })
}

// check fails the test when 3-1's version is out of a view that is not
// report-only and listed nowhere.
func (h *heldFixture) check(when string) {
	h.t.Helper()
	if !h.a.v.Snapshot().ReportOnly() && !inView(h.a.v, format.NodeID{3, 1}) && !h.listed() {
		h.t.Errorf("%s: the view is not report-only, lacks 3-1, and 3-1 is listed nowhere", when)
	}
}

// throughGrace checks at refreshes a minute, an hour and 12 hours later,
// and past the grace.
func (h *heldFixture) throughGrace() {
	h.t.Helper()
	for _, d := range []time.Duration{time.Minute, time.Hour, 12 * time.Hour} {
		h.a.clock.Advance(d)
		mustRefresh(h.t, h.a.v)
		h.check(fmt.Sprintf("a refresh %v later", d))
	}
	h.a.clock.Advance(h.a.o.Limits.Grace)
	mustRefresh(h.t, h.a.v)
	h.check("past the grace")
}

// isWrite reports whether call, a faultDir's, can change a file of the
// state folder (writeCalls).
func isWrite(call string) bool { return len(writeCalls([]string{call})) == 1 }

// TestAcceptListsHeldRowAfterQuit checks that a row whose records the tree
// from before an acceptance held, which the acceptance keeps and its
// rebuild cannot read, is listed in accepted when the acceptance is cut
// short between its seen reset and the listing of that row, by the end of
// the caller's context or by Close, and the vault is opened again (findings
// j59-mark-lost-on-cancel-or-close of the review of the fix6 round and
// j59-quit-during-accept-rebuild-unlisted of the fitness review of
// 2026-12-19, from their probes; the main Claude session's decision J78 of
// 2026-12-26): accepted's HeldUnlisted mark, saved with step 5's list
// before the seen set changes, has the reopen list each row its tree does
// not hold. In heldFixture's order, in six cases: 3-1's bytes changed
// before the plan, the caller's context ended as the seen reset saves its
// first file; the same, Close begun there (its first step, which ends the
// session's life); 3-1 zero-filled as step 5 saves its list, the caller's
// context ended at the seen reset; 3-1's bytes changed, Close begun as
// seen/tags is saved; the caller's context ended at the seen reset, then
// the acceptance made again after the reopen, within the grace; and Close
// begun at the seen reset, the reopen's save of the list failing once, an
// Open that goes on all the same, its view report-only with Status naming
// 3-1 and the failure, the mark kept, and the next Open lists the row
// (finding open-fails-while-accepted-unsaveable of the check of the mark;
// the main Claude session's decision J79 of 2026-12-26). The acceptance
// gives the end of its context. After the reopen
// PendingAccepted lists 3-1's segment, with its tag and sequence number,
// and at the reopen, after the second acceptance, and at refreshes a
// minute, an hour and 12 hours later and past the grace, the view is
// report-only or shows 3-1, or 3-1 is listed. Two cases with no quit check
// the mark's end: in the seventh, the mark goes once the rows are listed:
// the caller confirms the list in the same session, the cache is removed,
// and an Open whose rebuild cannot read 3-1 lists nothing again, as
// question Q26's residual has it for a rebuild outside an acceptance; in
// the eighth, 3-1 readable, the acceptance's save that only clears the
// mark fails once, and the acceptance gives that failure with its rebuilt
// view published, which shows 3-1, the failure noted in Status
// (LastStateWriteFailure), the mark staying for the next Open [judgement:
// a mark left set can only list more, so the view is not rebuilt again for
// it].
//
// F-018 and F-188 (a file not delivered is never an error for 24 hours) are
// the rules of the row the rebuild cannot read, and F-103 (the sequence
// number listed) that of the entry, as for
// TestAcceptListsHeldRowItsRebuildCannotRead; F-222, report-only, and
// F-226, accepting the folder, stay in ci/rules-later.txt until slices 5
// and 6, so these are the closest rules (decision Q7).
//
// Rules: F-018, F-188, F-103.
// Break it by: in AcceptFolder, save step 5's list without the HeldUnlisted
// mark (the six quit cases fail: 3-1 listed nowhere after the reopen; and
// the eighth, which then makes no save that clears a mark); or, in
// relistAtOpen, list nothing (the six quit cases fail); or, in
// listUnread, leave the mark set once the rows are listed (the seventh case
// fails: the later Open lists 3-1 again); or, in rebuildInSession, drop
// the rebuild when the save that only clears the mark fails, as for a
// failed save that lists a row (the eighth case fails: the placeholder
// stays the view); or, in relistAtOpen, give a failed save as Open's
// error, as before decision J79 (the sixth case fails: that Open fails).
func TestAcceptListsHeldRowAfterQuit(t *testing.T) {
	for _, c := range []struct {
		name string
		// sameSig: 3-1's bytes are replaced before the plan, else it is
		// zero-filled as step 5 saves its list, unless readable; quit:
		// "cancel" ends the caller's context, "close" begins Close
		// (Vault.end), at the first state call named at, and "" cuts
		// nothing short; retry makes the acceptance again after the reopen;
		// failOpen fails the reopen's save of accepted once; control checks
		// that the mark goes with the listing; failClear fails the save
		// that only clears the mark, 3-1 being readable.
		sameSig, readable                   bool
		quit, at                            string
		retry, failOpen, control, failClear bool
	}{
		{name: "bytes changed before the plan, the caller's context ended at the seen reset", sameSig: true, quit: "cancel", at: "SaveSeenShard"},
		{name: "bytes changed before the plan, Close begun at the seen reset", sameSig: true, quit: "close", at: "SaveSeenShard"},
		{name: "zero-filled as step 5 saves its list, the caller's context ended at the seen reset", quit: "cancel", at: "SaveSeenShard"},
		{name: "bytes changed before the plan, Close begun as seen/tags is saved", sameSig: true, quit: "close", at: "SaveSeenTags"},
		{name: "the caller's context ended at the seen reset, then the acceptance made again", sameSig: true, quit: "cancel", at: "SaveSeenShard", retry: true},
		{name: "Close begun at the seen reset, the reopen's save of the list failing once", sameSig: true, quit: "close", at: "SaveSeenShard", failOpen: true},
		{name: "no quit: the mark goes once the rows are listed", sameSig: true, control: true},
		{name: "no quit, 3-1 readable: the save that only clears the mark failing once", readable: true, failClear: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHeldFixture(t, "accept lists a held row after a quit", c.sameSig)
			a := h.a
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			accSaves, quit := 0, false
			h.fd.failCalls(func(call string) error {
				if call == "SaveAccepted" {
					accSaves++
					switch {
					case accSaves == 1 && !c.sameSig && !c.readable:
						h.zeroFill()
					case accSaves == 2 && c.failClear:
						return errInjected
					}
				}
				if c.quit != "" && call == c.at && !quit {
					quit = true
					switch c.quit {
					case "cancel":
						cancel()
					case "close":
						a.v.end()
					}
				}
				return nil
			})
			r, err := a.v.AcceptFolder(ctx, a.pw(a.p1), h.plan)
			h.fd.failCalls(nil)
			switch {
			case c.failClear:
				// Every row the acceptance held was read: the failed save
				// that only clears the mark is given, and the rebuilt view
				// is published all the same (decision J78) [judgement].
				if !errors.Is(err, errInjected) || accSaves != 2 || a.v.Snapshot().Rebuilding() || !inView(a.v, format.NodeID{3, 1}) || a.v.Status().LastStateWriteFailure == nil {
					t.Errorf("an acceptance whose save that only clears the mark fails gives %v after %d saves of accepted; the placeholder %v, 3-1 shown %v, the failure noted %v; want the failed save given, the rebuilt view published with 3-1, the failure noted in Status",
						err, accSaves, a.v.Snapshot().Rebuilding(), inView(a.v, format.NodeID{3, 1}), a.v.Status().LastStateWriteFailure != nil)
				}
			case c.quit == "":
				if err != nil || !slices.Contains(r.Unknown, h.want) {
					t.Fatalf("setup: AcceptFolder gives %v and lists %+v; want 3-1's segment listed (decision J59)", err, r.Unknown)
				}
			case !quit || !errors.Is(err, context.Canceled):
				t.Fatalf("setup: AcceptFolder gives %v, the quit made %v; want the end of its context", err, quit)
			}
			if c.control {
				// The mark went with the listing: the caller confirms the list
				// in the same session, and an Open that rebuilds and cannot read
				// 3-1 lists nothing again, as for any rebuild outside an
				// acceptance (Q26). No Open comes between, which would clear a
				// mark left set (relistAtOpen).
				pend, err := a.v.PendingAccepted()
				if err != nil {
					t.Fatal(err)
				}
				var vers []format.VersionID
				for _, x := range pend.Versions {
					vers = append(vers, x.Version)
				}
				var segs []wire.ObjectID
				for _, x := range pend.Unknown {
					segs = append(segs, x.ObjectID)
				}
				if err := a.v.AckAccepted(vers, segs); err != nil {
					t.Fatal(err)
				}
				a.v.Close()
				if err := os.Remove(filepath.Join(h.dir, cacheFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				a.open()
				if inView(a.v, format.NodeID{3, 1}) {
					t.Fatal("setup: after the cache was removed, the reopen shows 3-1, so this case does not hold")
				}
				if pend, err := a.v.PendingAccepted(); err != nil || len(pend.Unknown) != 0 || len(pend.Versions) != 0 {
					t.Errorf("after the list was confirmed, an Open that cannot read 3-1 lists %+v, %+v (%v); want nothing listed again, the mark gone with the listing (decision J78)", pend.Versions, pend.Unknown, err)
				}
				return
			}
			a.v.Close()
			a.o.openDir = nil
			if c.failOpen {
				failed := false
				a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
					d, err := state.Open(root, vault)
					if err != nil {
						return nil, err
					}
					fd := newFaultDir(d)
					fd.failCalls(func(call string) error {
						if call == "SaveAccepted" && !failed {
							failed = true
							return errInjected
						}
						return nil
					})
					return fd, nil
				}
				// The Open goes on, report-only, the mark kept, the failure
				// noted (decision J79).
				v, err := Open(t.Context(), a.s, a.pw(a.p1), a.o)
				if err != nil {
					t.Errorf("the reopen whose save of the list fails gives %v, its save failed %v; want it to open, report-only (decision J79)", err, failed)
				} else {
					a.v = v
					if !failed || !v.Snapshot().ReportOnly() || !h.named() || v.Status().LastStateWriteFailure == nil {
						t.Errorf("the reopen whose save of the list fails: its save failed %v, report-only %v, Status names 3-1 %v, the failure noted %v; want the view report-only, 3-1 named in Status and the failure noted (decision J79)",
							failed, v.Snapshot().ReportOnly(), h.named(), v.Status().LastStateWriteFailure != nil)
					}
					h.check("after the reopen whose save of the list fails")
					v.Close()
				}
				a.o.openDir = nil
			}
			a.open()
			h.check("after the reopen")
			if !c.readable && !h.listed() {
				t.Errorf("after the reopen, PendingAccepted does not list 3-1's segment %+v; want it listed, with its tag and sequence number (decision J78)", h.want)
			}
			if c.retry {
				p2 := a.plan()
				r2, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p2)
				if err != nil {
					t.Fatalf("the acceptance made again: %v", err)
				}
				if !slices.Contains(r2.Unknown, h.want) && !listsVersion(r2, h.v3) {
					t.Errorf("the acceptance made again lists %+v, %+v; want 3-1's segment or version among its list", r2.Unknown, r2.Versions)
				}
				h.check("after the acceptance made again")
			}
			h.throughGrace()
		})
	}
}

// TestAcceptHeldRowListedAcrossCrash checks that whichever write an
// acceptance makes last before the process stops, a row whose records the
// tree from before it held, which it keeps and its rebuild cannot read, is
// never out of a view that is not report-only without being listed (the
// main Claude session's decision J78 of 2026-12-26, its "a crash between
// any two saves"): in heldFixture's order, an acceptance with no crash
// counts and names its writes; then, for each write in turn, an acceptance
// whose state folder and history file fail that write and every later one,
// as when the process stops just before it, then Close, which can write
// nothing either, and an Open from the files the acceptance left. After
// that Open, after the acceptance that ends S4-7 when S4-7 still holds, at
// refreshes a minute, an hour and 12 hours later and past the grace, the
// view is report-only or shows 3-1, or 3-1 is listed. In three cases: 3-1's
// bytes changed before the plan, its size and time kept; 3-1 zero-filled
// as step 5 saves its list; and refused damaged in both copies at Open, so
// that S4-7 holds until the acceptance ends it, 3-1's bytes changed.
//
// F-018 and F-188 are the rules of the row the rebuild cannot read and
// F-103 that of the entry, the closest rules (decision Q7), as for
// TestAcceptListsHeldRowItsRebuildCannotRead.
//
// Rules: F-018, F-188, F-103.
// Break it by: in AcceptFolder, save step 5's list without the HeldUnlisted
// mark (a stop at each write after the seen reset's first, up to the
// listing's save, fails: writes 4 and 5 of 5, and 5 to 7 of 7 with refused
// damaged); or, in relistAtOpen, list nothing and hide nothing (the same
// writes fail).
func TestAcceptHeldRowListedAcrossCrash(t *testing.T) {
	for _, c := range []struct {
		name    string
		sameSig bool
		damaged []string
	}{
		{name: "bytes changed before the plan, size and time kept", sameSig: true},
		{name: "zero-filled as step 5 saves its list"},
		{name: "refused damaged at Open, bytes changed before the plan", sameSig: true, damaged: []string{"refused"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// arm has the acceptance zero-fill 3-1 at step 5's save, and stop
			// the process at its write n (0: never).
			arm := func(h *heldFixture, n int) {
				accSaves, writes := 0, 0
				h.fd.failCalls(func(call string) error {
					if call == "SaveAccepted" {
						if accSaves++; accSaves == 1 && !c.sameSig {
							h.zeroFill()
						}
					}
					if !isWrite(call) {
						return nil
					}
					if writes++; n > 0 && writes >= n {
						h.stop()
						return fmt.Errorf("%w: the process has stopped", errInjected)
					}
					return nil
				})
			}
			h := newHeldFixture(t, "accept held row across a crash "+c.name, c.sameSig, c.damaged...)
			before := len(h.fd.Calls())
			arm(h, 0)
			r := h.a.acceptOK(h.plan)
			writes := writeCalls(h.fd.Calls()[before:])
			if !slices.Contains(r.Unknown, h.want) && !listsVersion(r, h.v3) {
				t.Fatalf("setup: the acceptance with no crash lists %+v, %+v; want 3-1 listed, so this case does not hold", r.Unknown, r.Versions)
			}
			if len(writes) == 0 {
				t.Fatal("setup: the acceptance with no crash made no write, so this case does not hold")
			}
			for i := 1; i <= len(writes); i++ {
				t.Run(fmt.Sprintf("%d %s", i, writes[i-1]), func(t *testing.T) {
					h := newHeldFixture(t, "accept held row across a crash "+c.name, c.sameSig, c.damaged...)
					a := h.a
					arm(h, i)
					_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), h.plan)
					h.mu.Lock()
					stopped := h.crash
					h.mu.Unlock()
					if !stopped {
						t.Fatalf("a stop at write %d: AcceptFolder gives %v without reaching that write", i, err)
					}
					a.v.Close()
					h.fd.failCalls(nil)
					a.o.openDir = nil
					h.mu.Lock()
					h.crash = false
					h.mu.Unlock()
					a.open()
					h.check("after the reopen")
					if hasStop(a.v.Status(), StopStateDamaged) {
						p := a.plan()
						if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
							t.Fatalf("the acceptance that ends S4-7: %v", err)
						}
						h.check("after the acceptance that ends S4-7")
					}
					h.throughGrace()
				})
			}
		})
	}
}

// TestAcceptHeldRowSurvivesRestartUnderS47 checks that a row whose records
// the tree from before an acceptance held, which the acceptance keeps and
// its rebuild cannot read while S4-7 holds, stays hidden through any number
// of restarts while S4-7 holds, the view report-only and Status naming it,
// with nothing saved (question Q17), and is listed by the acceptance that
// ends S4-7 (finding j65-s47-restart-unlisted of the review of the fix7
// round, from its probe; the main Claude session's decisions J70 and J78
// of 2026-12-19 and 2026-12-26): accepted's HeldUnlisted mark, saved with
// step 5's list, has each Open under S4-7 hide each row its tree does not
// hold, the mark staying, and so does an accepted damaged in both copies,
// whose mark cannot be read. In heldFixture's order, in five cases: refused
// damaged in both copies at Open, so S4-7 holds, and the acceptance's save
// of refused, in the rest of step 7, failing once, 3-1 zero-filled then,
// then a refresh a minute later, whose rebuild cannot read 3-1 (the
// review's probe); the same, 3-1's bytes changed before the plan; the
// same, zero-filled, with no refresh before the restarts; and accepted
// damaged in both copies as the acceptance's seen reset begins, so its
// rebuild, which cannot read 3-1, finds it damaged and S4-7 starts, 3-1
// zero-filled as step 5 saves its list, or its bytes changed before the
// plan. Then two restarts: after each, StopStateDamaged, the view
// report-only, and Status names 3-1's segment. From the end of the first
// acceptance to the start of the one that ends S4-7, no save of accepted
// is made while S4-7 holds. The acceptance that ends S4-7 lists 3-1's
// version or segment, and after it, after a reopen, at refreshes a minute,
// an hour and 12 hours later and past the grace, 3-1 is listed, and the
// view is report-only or shows 3-1 or 3-1 is listed at every check. In
// three more cases S4-7 holds of the key state alone, and the next
// acceptance's key half of step 7 ends it before its step 5 (finding
// mark-cleared-outside-acceptance-keystate-s47 of the check of the mark,
// from its probe; the main Claude session's decision J79 of 2026-12-26):
// in heldFixture's order, 3-1's bytes changed before the plan, an
// acceptance is cut short by Close at its seen reset; anchors, or keyfiles,
// is damaged in both copies, and after a restart StopStateDamaged holds,
// the view is report-only and Status names 3-1; the next acceptance's save
// of accepted at its step 5 fails once, after its key half has ended S4-7;
// then, in two cases, a rebuild during the session after a failure of the
// history file, after which PendingAccepted lists 3-1, and in the third
// none; and after a restart, and at refreshes a minute, an hour and 12
// hours later and past the grace, 3-1 is listed, the view report-only or
// showing 3-1 or 3-1 listed at every check.
//
// F-018, F-188 and F-103 are the closest rules (decision Q7), as for
// TestAcceptHeldRowListingWaitsOutS47.
//
// Rules: F-018, F-188, F-103.
// Break it by: in relistAtOpen, hide nothing while S4-7 holds (every case
// fails: Status does not name 3-1 after a restart, and the acceptance that
// ends S4-7 keeps 3-1 as still arriving and does not list it); or, in
// loadState, take the mark of an accepted that loads damaged as clear (the
// two cases with accepted damaged fail); or save step 5's list without the
// mark (the three cases with refused damaged fail, and the three of the key
// state); or, in listUnread, list no hidden row that is not marked held
// while the mark is set, as before decision J79 (the two cases of the key
// state with a rebuild in the session fail: 3-1 is listed nowhere after the
// rebuild, nor after the restart).
func TestAcceptHeldRowSurvivesRestartUnderS47(t *testing.T) {
	for _, c := range []struct {
		name string
		// sameSig: 3-1's bytes are replaced before the plan; s47AtOpen:
		// refused is damaged at Open and the acceptance's save of refused
		// fails once, else accepted is damaged as the seen reset begins;
		// refresh: a refresh a minute after the acceptance rebuilds before
		// the restarts.
		sameSig, s47AtOpen, refresh bool
	}{
		{name: "S4-7 from Open, the rest of step 7 failing once, zero-filled, a refresh's rebuild", s47AtOpen: true, refresh: true},
		{name: "S4-7 from Open, the rest of step 7 failing once, bytes changed before the plan, a refresh's rebuild", sameSig: true, s47AtOpen: true, refresh: true},
		{name: "S4-7 from Open, the rest of step 7 failing once, zero-filled, no refresh", s47AtOpen: true},
		{name: "accepted damaged during the acceptance, zero-filled"},
		{name: "accepted damaged during the acceptance, bytes changed before the plan", sameSig: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var damaged []string
			if c.s47AtOpen {
				damaged = []string{"refused"}
			}
			h := newHeldFixture(t, "held row survives a restart under S4-7", c.sameSig, damaged...)
			a := h.a
			if got := hasStop(a.v.Status(), StopStateDamaged); got != c.s47AtOpen {
				t.Fatalf("setup: after Open, StopStateDamaged %v; want %v", got, c.s47AtOpen)
			}
			// phase: 0 during the first acceptance, whose faults the hook
			// makes; 1 from its end to the start of the one that ends S4-7,
			// S4-7 holding throughout, when a save of accepted can only be a
			// refresh's, a plan's or an Open's; 2 from then on.
			phase, s47Saves := 0, 0
			accSaves, seenSaves, refusedFailed := 0, 0, false
			hook := func(fd *faultDir) {
				fd.failCalls(func(call string) error {
					switch {
					case call == "SaveAccepted" && phase == 1:
						s47Saves++
					case call == "SaveAccepted" && phase == 0:
						if accSaves++; accSaves == 1 && !c.sameSig && !c.s47AtOpen {
							h.zeroFill()
						}
					case (call == "SaveSeenShard" || call == "SaveSeenTags") && phase == 0:
						if seenSaves++; seenSaves == 1 && !c.s47AtOpen {
							plantFile(t, h.dir, "accepted", []byte("damaged"))
							plantFile(t, h.dir, "accepted.2", []byte("damaged too"))
						}
					case call == "SaveRefused" && phase == 0 && c.s47AtOpen && !refusedFailed:
						refusedFailed = true
						if !c.sameSig {
							h.zeroFill()
						}
						return errInjected
					}
					return nil
				})
			}
			hook(h.fd)
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), h.plan)
			phase = 1
			if c.s47AtOpen != (err != nil) {
				t.Fatalf("setup: AcceptFolder gives %v; want the injected failure of refused's save %v", err, c.s47AtOpen)
			}
			if c.refresh {
				a.clock.Advance(time.Minute)
				if _, err := a.v.Refresh(t.Context()); err != nil {
					t.Fatalf("setup: the refresh a minute later, which rebuilds: %v", err)
				}
			}
			for i := 1; i <= 2; i++ {
				a.v.Close()
				a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
					d, err := state.Open(root, vault)
					if err != nil {
						return nil, err
					}
					fd := newFaultDir(d)
					hook(fd)
					return fd, nil
				}
				a.open()
				when := fmt.Sprintf("after restart %d", i)
				if !hasStop(a.v.Status(), StopStateDamaged) || !a.v.Snapshot().ReportOnly() || !h.named() {
					t.Errorf("%s: StopStateDamaged %v, report-only %v, Status names 3-1 %v; want S4-7 holding, the view report-only and 3-1 named (decision J78)",
						when, hasStop(a.v.Status(), StopStateDamaged), a.v.Snapshot().ReportOnly(), h.named())
				}
				h.check(when)
				a.clock.Advance(time.Minute)
				if _, err := a.v.Refresh(t.Context()); err != nil {
					t.Errorf("%s, a refresh: %v", when, err)
				}
				h.check(when + ", a refresh")
			}
			if s47Saves != 0 {
				t.Errorf("accepted was saved %d times while S4-7 held, outside an acceptance; want none (question Q17)", s47Saves)
			}
			phase = 2
			p2 := a.plan()
			r2, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p2)
			if err != nil {
				t.Fatalf("AcceptFolder, which ends S4-7: %v", err)
			}
			if !slices.Contains(r2.Unknown, h.want) && !listsVersion(r2, h.v3) {
				t.Errorf("the acceptance that ends S4-7 lists %+v, %+v; want 3-1's version or its segment (decisions J70 and J78)", r2.Versions, r2.Unknown)
			}
			if hasStop(a.v.Status(), StopStateDamaged) {
				t.Error("after the acceptance that ends S4-7, StopStateDamaged is still listed")
			}
			h.check("after the acceptance that ends S4-7")
			a.v.Close()
			a.o.openDir = nil
			a.open()
			if !h.listed() {
				t.Error("after the acceptance that ends S4-7 and a reopen, 3-1 is listed nowhere")
			}
			h.throughGrace()
		})
	}
	// S4-7 of the key state alone at a restart, which the key half of step 7
	// ends inside the next acceptance before its step 5 (keyStateRebuild):
	// with that acceptance's step 5 save failing, a rebuild during the
	// session lists the row the restart hid (finding
	// mark-cleared-outside-acceptance-keystate-s47 of the mark's check, from
	// its probe; decision J79).
	for _, c := range []struct {
		name, file string
		rebuild    bool
	}{
		{name: "anchors damaged at a restart after a quit, the next acceptance failing at its step 5, a rebuild in the session", file: "anchors", rebuild: true},
		{name: "keyfiles damaged at a restart after a quit, the next acceptance failing at its step 5, a rebuild in the session", file: "keyfiles", rebuild: true},
		{name: "anchors damaged at a restart after a quit, the next acceptance failing at its step 5, no rebuild before the next restart", file: "anchors"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHeldFixture(t, "held row survives a restart under S4-7 of the key state", true)
			a := h.a
			quit := false
			h.fd.failCalls(func(call string) error {
				if call == "SaveSeenShard" && !quit {
					quit = true
					a.v.end()
				}
				return nil
			})
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), h.plan)
			h.fd.failCalls(nil)
			if !quit || err == nil {
				t.Fatalf("setup: the first acceptance gives %v, cut short %v; want it cut short by Close at its seen reset", err, quit)
			}
			a.v.Close()
			plantFile(t, h.dir, c.file, []byte("damaged"))
			plantFile(t, h.dir, c.file+".2", []byte("damaged too"))
			fd := a.faultOpen()
			when := "after a restart with " + c.file + " damaged"
			if !hasStop(a.v.Status(), StopStateDamaged) || !a.v.Snapshot().ReportOnly() || !h.named() {
				t.Errorf("%s: StopStateDamaged %v, report-only %v, Status names 3-1 %v; want S4-7 holding, the view report-only and 3-1 named (decision J78)",
					when, hasStop(a.v.Status(), StopStateDamaged), a.v.Snapshot().ReportOnly(), h.named())
			}
			h.check(when)
			p2 := a.plan()
			failed := false
			fd.failCalls(func(call string) error {
				if call == "SaveAccepted" && !failed {
					failed = true
					return errInjected
				}
				return nil
			})
			_, err = a.v.AcceptFolder(t.Context(), a.pw(a.p1), p2)
			fd.failCalls(nil)
			if !failed || !errors.Is(err, errInjected) {
				t.Fatalf("setup: the next acceptance gives %v, its save of accepted failed %v; want that failure", err, failed)
			}
			h.check("after the next acceptance, which failed at its step 5")
			if c.rebuild {
				a.v.hist.failed.Store(true)
				a.clock.Advance(time.Minute)
				if _, err := a.v.Refresh(t.Context()); err != nil {
					t.Fatalf("setup: the refresh that rebuilds after a failure of the history file: %v", err)
				}
				if !h.listed() {
					t.Error("after the rebuild during the session, PendingAccepted does not list 3-1, which the restart hid; want it listed by the save that clears the mark (decision J79)")
				}
				h.check("after the rebuild during the session")
			}
			a.v.Close()
			a.o.openDir = nil
			a.open()
			h.check("after the next restart")
			if !h.listed() {
				t.Error("after the next restart, 3-1 is listed nowhere")
			}
			h.throughGrace()
		})
	}
}

// TestAcceptListsHiddenRowItKeeps checks that a row an earlier rebuild left
// hidden (rowHidden), its versions out of the view, which an acceptance
// keeps and its rebuild cannot read, is listed in accepted, the acceptance
// counting a hidden row among the rows its tree held (heldRow, markHeld), so
// that the HeldUnlisted mark goes only once every such row is listed (the
// main Claude session's decision J78 of 2026-12-26). Before M7, a hidden
// row that a plan finds present stays unmerged only when it opens under no
// key the session holds (decision J57's M7 item) or when a failure of the
// history file stopped its merge, so the test makes that state by hand: in
// heldFixture's order, 3-1's bytes changed before the plan, its row is
// marked hidden and unmerged, as an Open under S4-7 leaves a row it cannot
// read (relistAtOpen), the plan having found it present. In two cases: as
// step 5 saves its list, beside rows the tree holds; and as the acceptance
// saves anchors, before its step 5, with 2-1's row, which the plan drops,
// marked unmerged too, so that the hidden row is the only one by which step
// 5 sets the mark (anyHeld) [judgement: since decision J79 the listing also
// lists a hidden row while the mark is set (listUnread), so only the second
// case finds the hidden row counted as held]. The acceptance lists 3-1's
// segment, and after a Close and a reopen, at refreshes a minute, an hour
// and 12 hours later and past the grace, 3-1 is listed, or the view is
// report-only or shows 3-1.
//
// F-018, F-188 and F-103 are the closest rules (decision Q7), as for
// TestAcceptListsHeldRowItsRebuildCannotRead.
//
// Rules: F-018, F-188, F-103.
// Break it by: in heldRow, count no hidden row, as markHeld did before
// decision J78 (the second case fails: 3-1 is listed nowhere after the
// reopen); or do that and, in listUnread, list no hidden row that is not
// marked held while the mark is set, as before decision J79 (both cases
// fail).
func TestAcceptListsHiddenRowItKeeps(t *testing.T) {
	for _, c := range []struct {
		name string
		// alone: 3-1 is hidden as the acceptance saves anchors, before step
		// 5, and 2-1 made unmerged then too; else 3-1 is hidden as step 5
		// saves its list.
		alone bool
	}{
		{name: "hidden as step 5 saves its list, beside rows the tree holds"},
		{name: "hidden before step 5, the only row by which step 5 sets the mark", alone: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHeldFixture(t, "accept lists a hidden row it keeps", true)
			a := h.a
			hid, loaded := false, false
			h.fd.failCalls(func(call string) error {
				switch {
				case call == "LoadAccepted":
					// Step 5's list is loaded before the key state is saved
					// (acceptedList).
					loaded = true
				case !hid && (c.alone && loaded && call == "SaveAnchors" || !c.alone && call == "SaveAccepted"):
					hid = true
					if r := a.v.seen.row(h.want.ObjectID); r != nil {
						r.flags |= rowUnmerged | rowHidden
					}
					if r := a.v.seen.row(h.id2); c.alone && r != nil {
						r.flags |= rowUnmerged
					}
				}
				return nil
			})
			r, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), h.plan)
			h.fd.failCalls(nil)
			if err != nil || !hid {
				t.Fatalf("setup: AcceptFolder gives %v, 3-1 hidden %v", err, hid)
			}
			if !slices.Contains(r.Unknown, h.want) {
				t.Errorf("the acceptance lists %+v in Unknown; want 3-1's segment, a hidden row it kept and could not read (decision J78)", r.Unknown)
			}
			a.v.Close()
			a.o.openDir = nil
			a.open()
			h.check("after the reopen")
			if !h.listed() {
				t.Error("after the reopen, 3-1 is listed nowhere")
			}
			h.throughGrace()
		})
	}
}

// TestRefreshAndPlanGoOnWhenMarkKept checks that a refresh, and a plan of
// accepting the folder, whose rebuild during the session meets a failed
// save that would only have cleared accepted's HeldUnlisted mark go on
// from the rebuilt view, recording the failure as
// Status.LastStateWriteFailure and giving no error for it, as AcceptFolder
// goes on past it to its closing key-file pass: the refresh lists and
// merges what arrived, and the plan is made (finding
// kept-mark-error-from-refresh-and-plan of the check of the durable mark;
// the main Claude session's decision J79 of 2026-12-26) [judgement: as a
// failed write of the cache stops no refresh; the mark, still set, can only
// have the next Open list more]. In heldFixture's order, 3-1 readable, the
// acceptance's save that only clears the mark fails once, the mark staying
// set; then 4-1's segment arrives, a failure of the history file asks for a
// rebuild, and every save of accepted fails: in two cases, a refresh a
// minute later gives no error and shows 4-1, or PlanAcceptFolder gives a
// plan and no error. Status records the failure at that time, the view is
// the rebuilt one and shows 3-1, and after a reopen, whose saves work, the
// view shows 3-1 and 4-1 and is not report-only.
//
// F-018, F-188 and F-103 are the closest rules (decision Q7), as for
// TestAcceptListsHeldRowAfterQuit.
//
// Rules: F-018, F-188, F-103.
// Break it by: in Refresh, give that failure as the refresh's error, as
// before decision J79 (the refresh case fails: the refresh gives it, and
// 4-1 is not merged); or, in planNow, give it as the plan's error (the plan
// case fails: PlanAcceptFolder gives it).
func TestRefreshAndPlanGoOnWhenMarkKept(t *testing.T) {
	for _, plan := range []bool{false, true} {
		name := "a refresh"
		if plan {
			name = "PlanAcceptFolder"
		}
		t.Run(name, func(t *testing.T) {
			h := newHeldFixture(t, "refresh and plan go on when the mark is kept", false)
			a := h.a
			saves := 0
			h.fd.failCalls(func(call string) error {
				if call == "SaveAccepted" {
					if saves++; saves == 2 {
						return errInjected
					}
				}
				return nil
			})
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), h.plan)
			h.fd.failCalls(nil)
			if saves != 2 || !errors.Is(err, errInjected) {
				t.Fatalf("setup: the acceptance gives %v after %d saves of accepted; want its save that only clears the mark failing (decision J78)", err, saves)
			}
			s4 := a.tv.segmentOf(a.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s4), s4)
			failures := 0
			h.fd.failCalls(func(call string) error {
				if call == "SaveAccepted" {
					failures++
					return errInjected
				}
				return nil
			})
			a.v.hist.failed.Store(true)
			a.clock.Advance(time.Minute)
			at := a.clock.Now()
			if plan {
				p, err := a.v.PlanAcceptFolder(t.Context())
				if err != nil || p.Digest == ([32]byte{}) || failures == 0 {
					t.Errorf("PlanAcceptFolder, whose rebuild's save that only clears the mark fails, gives %v and a plan %v after %d failed saves; want the plan and no error (decision J79)", err, p.Digest != ([32]byte{}), failures)
				}
			} else {
				_, err := a.v.Refresh(t.Context())
				if err != nil || failures == 0 || !inView(a.v, format.NodeID{4, 1}) {
					t.Errorf("the refresh whose rebuild's save that only clears the mark fails gives %v after %d failed saves, 4-1 shown %v; want no error, and 4-1 merged by its listing (decision J79)", err, failures, inView(a.v, format.NodeID{4, 1}))
				}
			}
			h.fd.failCalls(nil)
			if f := a.v.Status().LastStateWriteFailure; f == nil || !f.Time.Equal(at) || f.Class != StateWriteFailed {
				t.Errorf("Status.LastStateWriteFailure is %+v; want the failed save of %v, a failed write (decision J79)", f, at)
			}
			if a.v.Snapshot().Rebuilding() || !inView(a.v, format.NodeID{3, 1}) {
				t.Errorf("after it, the view is the placeholder %v, shows 3-1 %v; want the rebuilt view, showing 3-1", a.v.Snapshot().Rebuilding(), inView(a.v, format.NodeID{3, 1}))
			}
			a.v.Close()
			a.o.openDir = nil
			a.open()
			if a.v.Snapshot().ReportOnly() || !inView(a.v, format.NodeID{3, 1}) || !inView(a.v, format.NodeID{4, 1}) {
				t.Errorf("after a reopen: report-only %v, 3-1 shown %v, 4-1 shown %v; want both shown, not report-only", a.v.Snapshot().ReportOnly(), inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{4, 1}))
			}
		})
	}
}
