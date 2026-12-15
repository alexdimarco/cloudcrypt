// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of sub-step 11's second part, the gaps that the port of its
// prototype left (the main Claude session's decisions J2, J9, J17 to J21
// and J23 of 2026-12-15).

import (
	"crypto/sha256"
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
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestSetAsideKeyFilesRankLast checks the rank of a set-aside key file
// within S4-11's cap of rows of keys/ (keyKeeper; the main Claude session's
// decisions J9 and J41 of 2026-12-15): last among the key files of the
// vault that parse, and above every file that does not parse. With the cap
// lowered through Options to one row besides the key files this device
// records, a writer with no key plants two key files of the vault under a
// key of its own at fileGens 10 and 11, which Lock the vault; accepting the
// folder sets both aside. The owner's password change made on another
// device then lands, a key file of the current key at fileGen 1: it ranks
// above both set-aside files, whatever their fileGens, so it takes the one
// row, the next refresh authenticates it under the session's key and
// records it, nothing Locks, and a fresh Open with the new password opens.
// In the case "above files that do not parse" (decision J41), the cap at
// two rows, the owner's password change is itself the set-aside file
// (written into anchors here, as an acceptance leaves an honest file in
// the narrow cases of finding j9-junk-outranks-set-aside-honest-file),
// beside three files that do not parse, two of them at names that fit
// F-015 with higher fileGens: it ranks above all three, so the next refresh
// authenticates it under the session's key, records it and takes it off
// the set-aside list (F-225: unlocking still tries a set-aside file), and a
// fresh Open with the new password opens. A set-aside file is one the
// device cannot read and that Locks nothing (F-081), so its rank changes
// which files get a row, never which keys the device trusts.
//
// Rules: F-081, F-015.
// Break it by: in keyHeap.tier, rank a set-aside key file by its tier and
// fileGen as any other file; or rank it below every other file, as decision
// J9 first had it; or rank it just above the files at names that do not
// fit F-015.
func TestSetAsideKeyFilesRankLast(t *testing.T) {
	a := newAcceptFixture(t, "set-aside files rank last")
	a.v.Close()
	a.o.caps = &tableCaps{keyRows: 1, segBytes: 2 << 20, folderBytes: 128 << 10}
	a.open()
	k3 := a.tv.newKey(0)
	putKeyFile(t, a.f, 10, a.tv.keyFile(k3, 10, "a planter's password"))
	putKeyFile(t, a.f, 11, a.tv.keyFile(k3, 11, "a planter's password"))
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedNewKey) {
		t.Fatal("the planted key files do not Lock the vault, so this case does not hold")
	}
	a.accept(a.pw(a.p1))
	if n := len(loadAnchors(t, a.o.StateRoot, a.tv.ID).SetAside); n != 2 {
		t.Fatalf("accepting the folder set aside %d key files, want the 2 planted ones", n)
	}
	const changed = "the owner's new password"
	changedFile := a.tv.keyFile(a.k1, 1, changed)
	putKeyFile(t, a.f, 1, changedFile)
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	st := a.v.Status()
	if len(st.Locked) > 0 {
		t.Errorf("after the owner's password change landed beside the set-aside files, Status.Locked is %+v; want the change authenticated within the one row, the set-aside files ranked below it", st.Locked)
	}
	if !recordedOf(loadAnchors(t, a.o.StateRoot, a.tv.ID)).sha[sha256.Sum256(changedFile)] {
		t.Error("anchors does not record the owner's password change, which the set-aside files kept from the one row")
	}
	a.v.Close()
	v, err := Open(t.Context(), a.s, a.pw(changed), a.o)
	if err != nil {
		t.Fatalf("Open with the owner's new password, the set-aside files still in keys/: %v", err)
	}
	v.Close()

	t.Run("above files that do not parse", func(t *testing.T) {
		a := newCappedAcceptFixture(t, "set-aside files rank above junk", 2)
		a.v.Close()
		const changed = "the owner's new password"
		changedFile := a.tv.keyFile(a.k1, 1, changed)
		putKeyFile(t, a.f, 1, changedFile)
		sum := sha256.Sum256(changedFile)
		// The owner's password change, set aside as an acceptance leaves an
		// honest file in its narrow cases (decision J41), written into
		// anchors here.
		d, err := state.Open(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		an, err := d.LoadAnchors()
		if err != nil {
			t.Fatal(err)
		}
		an.SetAside = append(an.SetAside, state.SetAside{ObjectID: [16]byte(sum[:16]), SHA256: sum, Reason: asideNewKey, Date: 1})
		if err := d.SaveAnchors(an); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		// Files that do not parse: two at names that fit F-015, of higher
		// fileGens, which fill the two rows by themselves, and one at a name
		// that does not fit.
		for gen := uint64(100); gen <= 101; gen++ {
			putKeyFile(t, a.f, gen, []byte(fmt.Sprintf("junk of a writer with no key, fileGen %d", gen)))
		}
		plantFile(t, a.f.Root(), "keys/junk of a writer with no key.cck", []byte("junk at a name that does not fit"))
		a.open()
		a.clock.Advance(a.o.Limits.FullListing + 1)
		mustRefresh(t, a.v)
		if !recordedOf(loadAnchors(t, a.o.StateRoot, a.tv.ID)).sha[sum] {
			t.Error("anchors does not record the owner's set-aside password change, which files that do not parse kept from a row")
		}
		if asideSHAs(t, a.o.StateRoot, a.tv.ID)[sum] {
			t.Error("the owner's password change is still set aside after a refresh: unlocking never tried it")
		}
		a.v.Close()
		v, err := Open(t.Context(), a.s, a.pw(changed), a.o)
		if err != nil {
			t.Fatalf("Open with the owner's new password, the files that do not parse still in keys/: %v", err)
		}
		v.Close()
	})
}

// TestAcceptIncompleteIsDurable checks that the accepted list keeps its
// Incomplete mark on disk (findings incomplete-cleared-by-ack and
// incomplete-not-durable of the checks of the revision of sub-steps 11 and
// 12; the main Claude session's decision J17 of 2026-12-15): with the
// budget lowered to 1 version and 2 segments, an acceptance drops three
// other devices' segments of 2 versions each, whose versions do not fit, so
// two segments go into Unknown and the third finds no room: the result is
// Incomplete. After AckAccepted confirms one segment of Unknown and the
// vault is opened again, PendingAccepted still says Incomplete, and so does
// a later acceptance that drops nothing; once the caller confirms the whole
// list, the mark is gone, after a reopen too. In the case "accepted
// damaged" (decision J43 of 2026-12-15, note
// j17-damaged-accepted-not-marked-incomplete), a first acceptance lists a
// version the caller does not confirm, and accepted is then damaged in both
// copies: the acceptance that rebuilds it, dropping a second segment, lists
// that segment's version alone and is Incomplete, since the entry not
// confirmed was lost with the file; PendingAccepted says Incomplete, after
// a reopen too, until the caller confirms the whole list. F-129 is the
// closest rule (decision Q7).
//
// Rules: F-129.
// Break it by: in AckAccepted, clear the Incomplete mark at any
// confirmation, whatever is left of the list; or, in acceptedList, start
// the list without the mark of the list pending; or, in acceptedList, leave
// the list unmarked when accepted loaded damaged.
func TestAcceptIncompleteIsDurable(t *testing.T) {
	a := newAcceptFixture(t, "accept incomplete is durable")
	a.v.Close()
	a.o.acceptCaps = &acceptedBudget{versions: 1, unknown: 2}
	a.open()
	var segs [][]byte
	for tag := byte(2); tag <= 4; tag++ {
		seg := a.tv.segmentOf(a.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1), folderPut(tag, 2, 2))
		plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
		segs = append(segs, seg)
	}
	mustRefresh(t, a.v)
	for _, seg := range segs {
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
			t.Fatal(err)
		}
	}
	mustRefresh(t, a.v)
	r := a.accept(a.pw(a.p1))
	if len(r.Versions) != 0 || len(r.Unknown) != 2 || !r.Incomplete {
		t.Fatalf("the acceptance lists %d versions and %d segments in Unknown, Incomplete %v; want 0, 2 and true, so this case does not hold", len(r.Versions), len(r.Unknown), r.Incomplete)
	}
	pending := func(when string) AcceptResult {
		t.Helper()
		p, err := a.v.PendingAccepted()
		if err != nil {
			t.Fatalf("%s: PendingAccepted: %v", when, err)
		}
		return p
	}
	if err := a.v.AckAccepted(nil, []wire.ObjectID{r.Unknown[0].ObjectID}); err != nil {
		t.Fatalf("AckAccepted of one segment: %v", err)
	}
	if p := pending("after a partial AckAccepted"); len(p.Unknown) != 1 || !p.Incomplete {
		t.Errorf("after AckAccepted of one segment of Unknown, PendingAccepted gives %d segments, Incomplete %v; want 1 and true: a dropped segment is still named nowhere", len(p.Unknown), p.Incomplete)
	}
	a.v.Close()
	a.open()
	if p := pending("after a reopen"); len(p.Unknown) != 1 || !p.Incomplete {
		t.Errorf("after a partial AckAccepted and a reopen, PendingAccepted gives %d segments, Incomplete %v; want 1 and true", len(p.Unknown), p.Incomplete)
	}
	if r2 := a.accept(a.pw(a.p1)); len(r2.Unknown) != 1 || !r2.Incomplete {
		t.Errorf("a later acceptance that drops nothing gives %d segments, Incomplete %v; want 1 and true", len(r2.Unknown), r2.Incomplete)
	}
	if err := a.v.AckAccepted(nil, []wire.ObjectID{r.Unknown[1].ObjectID}); err != nil {
		t.Fatalf("AckAccepted of the rest: %v", err)
	}
	if p := pending("after the whole list is confirmed"); len(p.Versions)+len(p.Unknown) != 0 || p.Incomplete {
		t.Errorf("once the whole list is confirmed, PendingAccepted gives %d versions, %d segments, Incomplete %v; want an empty list, not Incomplete", len(p.Versions), len(p.Unknown), p.Incomplete)
	}
	a.v.Close()
	a.open()
	if p := pending("after the whole list is confirmed and a reopen"); p.Incomplete {
		t.Error("once the whole list is confirmed, PendingAccepted after a reopen still says Incomplete")
	}

	t.Run("accepted damaged", func(t *testing.T) {
		a := newAcceptFixture(t, "accept incomplete when accepted is damaged")
		a.dropChain(1)
		if r := a.acceptOK(a.plan()); len(r.Versions) != 1 || r.Incomplete {
			t.Fatalf("the first acceptance lists %d versions, Incomplete %v; want 1 and false, so this case does not hold", len(r.Versions), r.Incomplete)
		}
		sc := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 3))
		plantFile(t, a.f.Root(), "log/"+segName(sc), sc)
		mustRefresh(t, a.v)
		a.v.Close()
		removeFile(t, a.f.Root(), "log/"+segName(sc))
		spoilState(t, a.o.StateRoot, a.tv.ID, "accepted")
		a.open()
		if p := a.plan(); !listsDamaged(p, "accepted", false) {
			t.Fatalf("the plan lists %+v as damaged, want accepted, so this case does not hold", p.Damaged)
		}
		r := a.acceptOK(a.plan())
		if len(r.Versions) != 1 || !listsVersion(r, versionOf(t, a, sc)) {
			t.Fatalf("the acceptance that rebuilds the damaged accepted lists %+v, want the second segment's version alone", r.Versions)
		}
		if !r.Incomplete {
			t.Error("the acceptance that rebuilds the damaged accepted is not Incomplete, though the entries the caller had not confirmed are named nowhere")
		}
		pending := func(when string) AcceptResult {
			t.Helper()
			p, err := a.v.PendingAccepted()
			if err != nil {
				t.Fatalf("%s: PendingAccepted: %v", when, err)
			}
			return p
		}
		if p := pending("after the acceptance"); !p.Incomplete {
			t.Error("after the acceptance that rebuilt the damaged accepted, PendingAccepted does not say Incomplete")
		}
		a.v.Close()
		a.open()
		if p := pending("after a reopen"); len(p.Versions) != 1 || !p.Incomplete {
			t.Errorf("after a reopen, PendingAccepted gives %d versions, Incomplete %v; want 1 and true", len(p.Versions), p.Incomplete)
		}
		if err := a.v.AckAccepted([]format.VersionID{r.Versions[0].Version}, nil); err != nil {
			t.Fatalf("AckAccepted of the whole list: %v", err)
		}
		if p := pending("after the whole list is confirmed"); len(p.Versions)+len(p.Unknown) != 0 || p.Incomplete {
			t.Errorf("once the whole list is confirmed, PendingAccepted gives %d versions, %d segments, Incomplete %v; want an empty list, not Incomplete", len(p.Versions), len(p.Unknown), p.Incomplete)
		}
	})
}

// TestAcceptRebuildRechecksUnreadRow checks the dependency of accepting the
// folder on sub-step 9's rebuild during the session (finding
// rebuild-skips-unreadable-kept-segment of the checks of the revision of
// sub-steps 11 and 12; the main Claude session's decisions J20 and J31 of
// 2026-12-15): folders 2-1 and 3-1 each have a segment, merged, and the one
// of 2-1 leaves the folder, so the acceptance drops it; while the tree is
// rebuilt from the rows kept, the store fails each read of 3-1's segment,
// as a passing error does. The rebuild marks each row unmerged before it
// reads it (Vault.rebuild), so 3-1's row stays unmerged, and the
// acceptance still succeeds, the view showing neither folder; since the
// view showed 3-1 before the acceptance, it stays report-only for it,
// Status naming its segment (decision J35 of 2026-12-15); once reads work
// again, the next refresh, whose listing is full, merges 3-1's segment,
// with 2-1 still gone, and the view is no longer report-only. F-211 is the
// rule the rebuild during the session keeps (its tree from the rows
// kept).
//
// Rules: F-211.
// Break it by: in Vault.rebuild, leave a row it cannot read marked merged
// (mark rows unmerged only as Open's rebuild found them), as the prototype's
// rebuild, written for Open, did.
func TestAcceptRebuildRechecksUnreadRow(t *testing.T) {
	a := newAcceptFixture(t, "accept rebuild rechecks an unread row")
	s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
	plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{2, 1}) || !inView(a.v, format.NodeID{3, 1}) {
		t.Fatal("setup: the view does not show both folders")
	}
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
		t.Fatal(err)
	}
	p := a.plan()
	if len(p.Missing) != 1 || p.Missing[0].ObjectID != wire.ObjectIDOf(s2) {
		t.Fatalf("setup: the plan drops %+v, want the segment of 2-1", p.Missing)
	}
	reads := 0
	a.s.failCalls(func(c storeCall) error {
		if (c.Method == "Get" || c.Method == "GetRange") && c.Name == segName(s3) {
			reads++
			return fmt.Errorf("%w: a passing read error", errInjected)
		}
		return nil
	})
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
		t.Fatalf("AcceptFolder whose rebuild cannot read a kept segment: %v", err)
	}
	a.s.failCalls(nil)
	if reads == 0 {
		t.Fatal("the rebuild did not read 3-1's segment, so this case does not hold")
	}
	a.v.gate.Lock()
	r := a.v.seen.row(wire.ObjectIDOf(s3))
	unmerged := r != nil && r.unmerged()
	a.v.gate.Unlock()
	if !unmerged || inView(a.v, format.NodeID{3, 1}) || inView(a.v, format.NodeID{2, 1}) {
		t.Errorf("right after the acceptance: 3-1's row unmerged %v, the view shows 3-1 %v and 2-1 %v; want the row unmerged and neither folder", unmerged, inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{2, 1}))
	}
	st := a.v.Status()
	if named := slices.ContainsFunc(st.ReportOnly.Segments, func(s SegmentRef) bool { return s.ObjectID == wire.ObjectIDOf(s3) }); !a.v.Snapshot().ReportOnly() || !hasStop(st, StopReportOnly) || !named {
		t.Errorf("right after the acceptance: the view report-only %v, StopReportOnly %v, Status names 3-1's segment %v; want all three, 3-1's versions having left the view unlisted (decision J35)", a.v.Snapshot().ReportOnly(), hasStop(st, StopReportOnly), named)
	}
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{3, 1}) || inView(a.v, format.NodeID{2, 1}) || a.v.Snapshot().ReportOnly() {
		t.Errorf("at the next refresh, the view shows 3-1 %v and 2-1 %v, report-only %v; want 3-1 merged again, 2-1 still gone, and not report-only", inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{2, 1}), a.v.Snapshot().ReportOnly())
	}
}

// TestAcceptTriesRecordedKeyFilesFirst checks the order in which step 1 of
// accepting the folder tries a password (finding
// junk-blocks-password-at-accept of the checks of the revision of
// sub-steps 11 and 12, F-077's residual; the main Claude session's
// decision J21 of 2026-12-15, as F-077's last sentence suggests): a writer
// with no key plants 8 key files of the vault under a key of its own at
// fileGens 1 to 8, which Lock the vault. In F-077's order they fill the
// password's 8 tries, and the owner's correct password would never reach
// the device's own key file, at fileGen 0, whose stored copy is not tried
// since its file is in keys/. Step 1 tries the key files this device
// records first, so accepting with the owner's password succeeds, sets the
// 8 files aside, and nothing Locks. Only the order changes: the planted
// files are still tried after, within what is left of the caps.
//
// Rules: F-077.
// Break it by: in acceptUnlock, leave opener.first unset, so step 1 tries
// in F-077's order alone.
func TestAcceptTriesRecordedKeyFilesFirst(t *testing.T) {
	a := newAcceptFixture(t, "accept tries recorded key files first")
	k3 := a.tv.newKey(0)
	for gen := uint64(1); gen <= 8; gen++ {
		putKeyFile(t, a.f, gen, a.tv.keyFile(k3, gen, "a planter's password"))
	}
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedNewKey) {
		t.Fatal("the planted key files do not Lock the vault, so this case does not hold")
	}
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), a.plan()); err != nil {
		t.Fatalf("AcceptFolder with the owner's correct password, 8 planted key files at higher fileGens: %v", err)
	}
	if n := len(loadAnchors(t, a.o.StateRoot, a.tv.ID).SetAside); n != 8 {
		t.Errorf("accepting set aside %d key files, want the 8 planted ones", n)
	}
	mustRefresh(t, a.v)
	if st := a.v.Status(); len(st.Locked) > 0 {
		t.Errorf("after accepting, Status.Locked is %+v; want none", st.Locked)
	}
}

// TestAcceptKeepsKeyFileSessionKeyOpens checks that accepting the folder
// does not set aside a key file that would Lock only because no reading of
// keys/ gave it a row, when the session's own key of its key id, the key
// bound to that id, authenticates it (finding
// honest-file-set-aside-behind-flood of the checks of the revision of
// sub-steps 11 and 12; the main Claude session's decision J21 of
// 2026-12-15): with S4-11's cap lowered to 2 rows of keys/ besides the key
// files this device records, a writer with no key plants 4 key files of the
// vault under a key of its own at fileGens 10 to 13, and the owner's
// password change made on another device lands, a key file of the current
// key at fileGen 1, which the 4 keep from a row, so the session never tries
// it. The plan lists the 4 planted files and not the owner's; accepting
// sets the 4 aside and not the owner's; then, the set-aside files ranking
// last (decision J9), the owner's file takes a row at the next reading,
// the session authenticates and records it, nothing Locks, and a fresh
// Open with the new password opens. No key is trusted that was not: the key
// that opens the file is the session's key that the binding of a key id to
// its key bound to K1 (F-081's authentication).
//
// Rules: F-081.
// Break it by: in readKeysForAccept, judge a file that would Lock without
// trying the session's key of its key id (make sessionOpens report false
// for every file).
func TestAcceptKeepsKeyFileSessionKeyOpens(t *testing.T) {
	a := newCappedAcceptFixture(t, "accept keeps a key file the session key opens", 2)
	k3 := a.tv.newKey(0)
	for gen := uint64(10); gen <= 13; gen++ {
		putKeyFile(t, a.f, gen, a.tv.keyFile(k3, gen, "a planter's password"))
	}
	const changed = "the owner's new password"
	changedFile := a.tv.keyFile(a.k1, 1, changed)
	putKeyFile(t, a.f, 1, changedFile)
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	csum := sha256.Sum256(changedFile)
	if a.v.keys.authenticated(csum) {
		t.Fatal("the session authenticated the owner's key file, which the planted files were to keep from a row, so this case does not hold")
	}
	p := a.plan()
	for _, k := range p.Unreadable {
		if k.KeyFile == wire.ObjectIDOf(changedFile) {
			t.Error("the plan lists the owner's key file as one the device cannot authenticate, though the session's bound key of K1 opens it")
		}
	}
	if n := len(p.Unreadable) + p.UnreadableMore; n != 4 {
		t.Errorf("the plan counts %d key files to set aside, want the 4 planted ones", n)
	}
	a.acceptOK(p)
	if asideSHAs(t, a.o.StateRoot, a.tv.ID)[csum] {
		t.Error("accepting set aside the owner's key file of the current key")
	}
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	if st := a.v.Status(); len(st.Locked) > 0 {
		t.Errorf("after accepting and a full reading of keys/, Status.Locked is %+v; want none", st.Locked)
	}
	if !recordedOf(loadAnchors(t, a.o.StateRoot, a.tv.ID)).sha[csum] {
		t.Error("anchors does not record the owner's key file after accepting and a full reading of keys/")
	}
	a.v.Close()
	v, err := Open(t.Context(), a.s, a.pw(changed), a.o)
	if err != nil {
		t.Fatalf("Open with the owner's new password: %v", err)
	}
	v.Close()
}

// TestAcceptRelistsOwnVersionsWhenAcceptedLost checks decision S7 of the
// main Claude session's decision J23 of 2026-12-15: when accepted is
// damaged in both copies, the entries not yet confirmed are lost (the slice
// 4 plan's 4.8 step 5), and the own versions of this device's own segments
// whose seen rows are gone are listed again, within the list's budget, so a
// version of this device's own that left the view is not named nowhere: an
// own segment of tag 9, published by this device and never in the folder,
// is listed at a first acceptance, which saves a gone entry for it; accepted
// is then damaged, and the next acceptance, which rebuilds accepted, lists
// its version again, as an own version, and PendingAccepted gives it. The
// listing is a superset: a version the caller confirmed before comes back
// [the main Claude session's choice]. F-129 is the closest rule (decision
// Q7).
//
// Rules: F-129.
// Break it by: in ownGone, pass over an own line whose seen row is gone
// whatever accepted's state, as the port did.
func TestAcceptRelistsOwnVersionsWhenAcceptedLost(t *testing.T) {
	a := newAcceptFixture(t, "accept relists own versions when accepted is lost")
	a.v.Close()
	own := a.ownSegment(1, [32]byte{}, 1)
	plantOwn(t, a, 2, own)
	a.open()
	if r := a.acceptOK(a.plan()); !listsVersion(r, own.version) {
		t.Fatalf("the first acceptance lists %+v, without the own version, so this case does not hold", r.Versions)
	}
	if !seenGone(a.v, wire.ObjectIDOf(own.b)) {
		t.Fatal("the first acceptance saved no gone entry of the own segment, so this case does not hold")
	}
	a.v.Close()
	spoilState(t, a.o.StateRoot, a.tv.ID, "accepted")
	a.open()
	p := a.plan()
	if !listsDamaged(p, "accepted", false) {
		t.Fatalf("the plan lists %+v as damaged, want accepted", p.Damaged)
	}
	r := a.acceptOK(p)
	if !listsVersion(r, own.version) || !r.Versions[0].Own {
		t.Errorf("with accepted damaged, AcceptResult lists %+v; want the own version of the own segment whose row is gone, listed again as own", r.Versions)
	}
	if pend, err := a.v.PendingAccepted(); err != nil || !listsVersion(pend, own.version) {
		t.Errorf("PendingAccepted gives %+v (%v), want the own version listed again", pend.Versions, err)
	}
	a.settled("after accepting")
}

// crashCase is a vault state for TestAcceptCrashOrderOfStep7, made by
// setup, and what an acceptance of it must leave whatever write fails.
type crashCase struct {
	name  string
	setup func(t *testing.T, a *acceptFixture) crashWant
}

// crashWant is what TestAcceptCrashOrderOfStep7 checks once a crash and
// the acceptances after it are over: each version pending or listed by an
// acceptance, each node in the view, and seen/tags' highest merged
// sequence number of each tag as the run with no crash leaves it, 0 for a
// tag it does not hold as merged.
type crashWant struct {
	versions [][32]byte
	view     []format.NodeID
	tags     map[byte]uint64
}

// segmentOutside returns a segment of tag, sequence 1, putting the folder
// node {tag, 1}, whose object id's first byte, its seen/xx shard, is none of
// those of others, the tag counting up from tag until one is: the cases
// spoil the seen/xx files of others, and the segment's must stay whole.
func segmentOutside(t *testing.T, a *acceptFixture, tag byte, others ...[]byte) ([]byte, byte) {
	t.Helper()
	for ; tag < 250; tag++ {
		b := a.tv.segmentOf(a.k1, tag, 1, [32]byte{}, folderPut(tag, 1, int64(tag)))
		id := wire.ObjectIDOf(b)
		if !slices.ContainsFunc(others, func(o []byte) bool { return wire.ObjectIDOf(o)[0] == id[0] }) {
			return b, tag
		}
	}
	t.Fatal("no tag gives a segment outside the other segments' shards")
	return nil, 0
}

// crashCases are the vault states of the step 7 check's crash probe, each
// with durable files damaged in both copies that step 7 rebuilds.
func crashCases() []crashCase {
	return []crashCase{
		{"seen/xx, an older own shard and refused", func(t *testing.T, a *acceptFixture) crashWant {
			sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			sb := a.tv.segmentOf(a.k1, 2, 2, sha256.Sum256(sa), folderPut(2, 2, 2))
			sc, tc := segmentOutside(t, a, 3, sa, sb)
			for _, b := range [][]byte{sa, sb, sc} {
				plantFile(t, a.f.Root(), "log/"+segName(b), b)
			}
			mustRefresh(t, a.v)
			vb, vc := versionOf(t, a, sb), versionOf(t, a, sc)
			a.v.Close()
			early := a.ownSegment(1, [32]byte{}, 1)
			late := a.ownSegment(257, sha256.Sum256(early.b), 2)
			plantOwn(t, a, 258, early, late)
			d, err := state.Open(a.o.StateRoot, a.tv.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SaveRefused(&state.Refused{}); err != nil {
				t.Fatal(err)
			}
			if err := d.SaveAccepted(&state.Accepted{Versions: []state.AcceptedVersion{{Version: [32]byte{5}}}}); err != nil {
				t.Fatal(err)
			}
			d.Close()
			for _, b := range [][]byte{sb, sc} {
				if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(b)))); err != nil {
					t.Fatal(err)
				}
			}
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sa))
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sb))
			spoilState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 0))
			spoilState(t, a.o.StateRoot, a.tv.ID, "refused")
			return crashWant{versions: [][32]byte{early.version, late.version, vb, vc, {5}}, view: []format.NodeID{{2, 1}}, tags: map[byte]uint64{2: 1, tc: 0}}
		}},
		{"the manifest, an older own shard and seen/tags", func(t *testing.T, a *acceptFixture) crashWant {
			sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			sb := a.tv.segmentOf(a.k1, 2, 2, sha256.Sum256(sa), folderPut(2, 2, 2))
			for _, b := range [][]byte{sa, sb} {
				plantFile(t, a.f.Root(), "log/"+segName(b), b)
			}
			mustRefresh(t, a.v)
			vb := versionOf(t, a, sb)
			a.v.Close()
			early := a.ownSegment(1, [32]byte{}, 1)
			late := a.ownSegment(257, sha256.Sum256(early.b), 2)
			plantOwn(t, a, 258, early, late)
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(sb)))); err != nil {
				t.Fatal(err)
			}
			spoilState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 0))
			spoilState(t, a.o.StateRoot, a.tv.ID, "manifest")
			spoilState(t, a.o.StateRoot, a.tv.ID, "seen/tags")
			return crashWant{versions: [][32]byte{early.version, late.version, vb}, view: []format.NodeID{{2, 1}}, tags: map[byte]uint64{2: 1}}
		}},
		{"seen/xx alone, a tag's top row and a tag's only row dropped", func(t *testing.T, a *acceptFixture) crashWant {
			sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			sb := a.tv.segmentOf(a.k1, 2, 2, sha256.Sum256(sa), folderPut(2, 2, 2))
			// sd, of a tag of its own, shares sb's damaged shard when a tag
			// gives one; else its own shard is damaged too.
			sd, td := sameShard(t, a, sb, sa)
			for _, b := range [][]byte{sa, sb, sd} {
				plantFile(t, a.f.Root(), "log/"+segName(b), b)
			}
			mustRefresh(t, a.v)
			vb, vd := versionOf(t, a, sb), versionOf(t, a, sd)
			a.v.Close()
			for _, b := range [][]byte{sb, sd} {
				if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(b)))); err != nil {
					t.Fatal(err)
				}
			}
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sb))
			spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sd))
			return crashWant{versions: [][32]byte{vb, vd}, view: []format.NodeID{{2, 1}}, tags: map[byte]uint64{2: 1, td: 0}}
		}},
	}
}

// sameShard returns a segment of a tag of its own, sequence 1, whose object
// id's first byte is that of in's, and outside the shard of out, the tag
// counting up from 3, with its tag.
func sameShard(t *testing.T, a *acceptFixture, in, out []byte) ([]byte, byte) {
	t.Helper()
	want, avoid := wire.ObjectIDOf(in)[0], wire.ObjectIDOf(out)[0]
	for tag := byte(3); tag < 250; tag++ {
		b := a.tv.segmentOf(a.k1, tag, 1, [32]byte{}, folderPut(tag, 1, int64(tag)))
		if id := wire.ObjectIDOf(b); id[0] == want && id[0] != avoid {
			return b, tag
		}
	}
	t.Fatal("no tag gives a segment in the shard wanted")
	return nil, 0
}

// writeCalls returns the write calls of calls, a faultDir's, in order.
func writeCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		switch {
		case strings.HasPrefix(c, "Save"), c == "RebuildManifest", c == "RemoveFacts", c == "CreateLog", c == "OpenLog", c == "RemoveLogs":
			out = append(out, c)
		}
	}
	return out
}

// TestAcceptCrashOrderOfStep7 checks the crash order of step 7 of accepting
// the folder (the slice 4 plan's 3.5 and 4.8 step 7; finding
// step7-seen-tags-crash-window of the step 7 check, the main Claude
// session's decision J23 of 2026-12-15, from the check's probe): for each
// case, durable files damaged in both copies, an acceptance with no crash
// counts and names its writes; then, for each write in turn, an acceptance
// whose state folder fails that write (what was written before it staying,
// as after a crash) gives the failure, the vault is opened again, and the
// folder is accepted until no file is damaged and no segment counts as
// missing. After a refresh and a reopen, no stop of local state is listed,
// the view is not report-only, the plan lists nothing; each version the
// case dropped is pending or was listed by an acceptance; the kept node is
// in the view; and seen/tags holds each tag at the highest merged sequence
// number the run with no crash left: Open's repair lowers a tag whose top
// row is gone from the seen set, and a tag none of whose rows is kept, as
// step 7 would have.
//
// F-108 (seen/tags, which withholding reads) is the rule a crash broke; no
// rule covers local state's own files (the plan's decision Q15).
//
// Rules: F-108.
// Break it by: in lowerGoneTops, lower only a tag whose top row is a gone
// row of the seen set, as before the step 7 check (red in the two cases
// whose seen/tags is not damaged, which drop a tag's top row or its only
// row, at a crash before seen/tags is written; the case whose seen/tags is
// damaged stays green, its seen/tags rebuilt from the rows kept).
func TestAcceptCrashOrderOfStep7(t *testing.T) {
	for _, cc := range crashCases() {
		t.Run(cc.name, func(t *testing.T) {
			// A run with no crash, to count and name the writes.
			a := newAcceptFixture(t, "accept crash order "+cc.name)
			want := cc.setup(t, a)
			fd := a.faultOpen()
			p := a.plan()
			before := len(fd.Calls())
			a.acceptOK(p)
			writes := writeCalls(fd.Calls()[before:])
			if len(writes) == 0 {
				t.Fatal("the acceptance with no crash made no write, so this case does not hold")
			}
			for tag, seq := range want.tags {
				if tg, ok := seenTagOf(t, a.o.StateRoot, a.tv.ID, [16]byte{tag}); ok && tg.HighestSeq != seq || !ok && seq != 0 {
					t.Fatalf("with no crash, seen/tags holds tag %d at %d (%v), want %d, so this case does not hold", tag, tg.HighestSeq, ok, seq)
				}
			}
			for i := 1; i <= len(writes); i++ {
				t.Run(fmt.Sprintf("%d %s", i, writes[i-1]), func(t *testing.T) {
					a := newAcceptFixture(t, "accept crash order "+cc.name)
					want := cc.setup(t, a)
					fd := a.faultOpen()
					p := a.plan()
					fd.failNthWrite(i)
					_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
					if !errors.Is(err, errInjected) {
						t.Fatalf("a crash at write %d: AcceptFolder gives %v, want the failed write", i, err)
					}
					a.v.Close()
					a.o.openDir = nil
					a.open()
					var listed [][32]byte
					for round := 0; ; round++ {
						p := a.plan()
						if len(p.Damaged) == 0 && len(p.Missing) == 0 && !hasStop(a.v.Status(), StopStateDamaged) {
							break
						}
						if round == 3 {
							t.Fatalf("after the crash, 3 acceptances leave the plan listing damaged %+v and %d missing", p.Damaged, len(p.Missing))
						}
						r, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
						if err != nil {
							t.Fatalf("after the crash, acceptance %d: %v", round+1, err)
						}
						for _, x := range r.Versions {
							listed = append(listed, [32]byte(x.Version))
						}
					}
					mustRefresh(t, a.v)
					notStopped(t, "after the crash and the acceptances", a.v)
					a.v.Close()
					a.open()
					notStopped(t, "after a reopen", a.v)
					if p := a.plan(); len(p.Damaged) > 0 || len(p.Missing) > 0 {
						t.Errorf("after a reopen, the plan lists damaged %+v and %d missing", p.Damaged, len(p.Missing))
					}
					pend, err := a.v.PendingAccepted()
					if err != nil {
						t.Fatal(err)
					}
					for _, ver := range want.versions {
						if !listsVersion(pend, ver) && !slices.Contains(listed, ver) {
							t.Errorf("version %x is neither pending nor listed after the crash", ver[:2])
						}
					}
					for _, n := range want.view {
						if !inView(a.v, n) {
							t.Errorf("node %v is not in the view", n)
						}
					}
					for tag, seq := range want.tags {
						tg, ok := seenTagOf(t, a.o.StateRoot, a.tv.ID, [16]byte{tag})
						if ok && tg.HighestSeq != seq || !ok && seq != 0 {
							t.Errorf("seen/tags holds tag %d at %d (%v), the run with no crash at %d", tag, tg.HighestSeq, ok, seq)
						}
					}
				})
			}
		})
	}
}

// TestDroppedSegmentMergesAgain checks that a segment accepting the folder
// dropped merges again once it comes back (part 11.7 of the revision of
// sub-steps 11 and 12, its open item 2 (a); the main Claude session's
// decision J2 of 2026-12-15): folder 2-1's segment leaves the folder, the
// view turns report-only, and accepting drops its row, which becomes a gone
// entry, and lists its version. The same segment is then put back at its
// correct name: the next refresh reads it, as a gone row's file whose
// segment may come back, clears the gone mark in its seen/xx file and in
// memory, and merges it, so 2-1 is in the view again, which is not
// report-only, and the version stays pending until the caller confirms it;
// 2-1 stays in the view after a reopen; and a second loss of the segment
// counts again, the view turning report-only. Invariant (2) of the alpha
// design's 11.4: "every device that has all files shows the same tree". F-222
// itself is listed in ci/rules-later.txt until slice 5; F-018 (a file
// counts once delivered) is the rule the return rests on.
//
// Rules: F-018.
// Break it by: in lister.classify, class a gone row's delivered segment as
// merged and leave it gone, as before (lister.returns reporting false).
func TestDroppedSegmentMergesAgain(t *testing.T) {
	a := newAcceptFixture(t, "a dropped segment merges again")
	seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	id := wire.ObjectIDOf(seg)
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	mustRefresh(t, a.v)
	ver := versionOf(t, a, seg)
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
		t.Fatal(err)
	}
	mustRefresh(t, a.v)
	if !a.v.Snapshot().ReportOnly() {
		t.Fatal("the missing segment does not make the view report-only, so this case does not hold")
	}
	if r := a.accept(a.pw(a.p1)); !listsVersion(r, ver) || !seenGone(a.v, id) {
		t.Fatalf("accepting lists %+v and leaves the row gone %v; want the version listed and the row gone, so this case does not hold", r.Versions, seenGone(a.v, id))
	}
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{2, 1}) || seenGone(a.v, id) || a.v.Snapshot().ReportOnly() {
		t.Errorf("once the dropped segment is back, after a refresh: 2-1 in the view %v, the row gone %v, the view report-only %v; want 2-1 shown, the row not gone, not report-only",
			inView(a.v, format.NodeID{2, 1}), seenGone(a.v, id), a.v.Snapshot().ReportOnly())
	}
	if e, ok := entryOf(t, a.o.StateRoot, a.tv.ID, id); !ok || e.Gone {
		t.Errorf("the segment's entry in its seen/xx file is there %v, gone %v; want it there, the gone mark cleared", ok, e.Gone)
	}
	if p, err := a.v.PendingAccepted(); err != nil || !listsVersion(p, ver) {
		t.Errorf("PendingAccepted gives %+v (%v); want the version still pending until the caller confirms it", p.Versions, err)
	}
	a.v.Close()
	a.open()
	if !inView(a.v, format.NodeID{2, 1}) || seenGone(a.v, id) {
		t.Errorf("after a reopen: 2-1 in the view %v, the row gone %v; want 2-1 shown and the row not gone", inView(a.v, format.NodeID{2, 1}), seenGone(a.v, id))
	}
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
		t.Fatal(err)
	}
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	if !a.v.Snapshot().ReportOnly() {
		t.Error("a second loss of the segment that came back does not make the view report-only; its row no longer counts")
	}
}
