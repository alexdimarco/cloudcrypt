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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestSetAsideKeyFilesRankLast checks the rank of a set-aside key file
// within S4-11's cap of rows of keys/ (keyKeeper; the main Claude session's
// decision J9 of 2026-12-15): with the cap lowered through Options to one
// row besides the key files this device records, a writer with no key
// plants two key files of the vault under a key of its own at fileGens 10
// and 11, which Lock the vault; accepting the folder sets both aside. The
// owner's password change made on another device then lands, a key file of
// the current key at fileGen 1: it ranks above both set-aside files,
// whatever their fileGens, so it takes the one row, the next refresh
// authenticates it under the session's key and records it, nothing Locks,
// and a fresh Open with the new password opens. A set-aside file is one the
// device cannot read and that Locks nothing (F-081), so ranking it last
// changes which files get a row, never which keys the device trusts.
//
// Rules: F-081, F-015.
// Break it by: in keyHeap.tier, rank a set-aside key file by its tier and
// fileGen as any other file.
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
// list, the mark is gone, after a reopen too. F-129 is the closest rule
// (decision Q7).
//
// Rules: F-129.
// Break it by: in AckAccepted, clear the Incomplete mark at any
// confirmation, whatever is left of the list; or, in acceptedList, start
// the list without the mark of the list pending.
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
// acceptance still succeeds, the view showing neither folder; once reads
// work again, the next refresh, whose listing is full, merges 3-1's segment,
// with 2-1 still gone. F-211 is the rule the rebuild during the session
// keeps (its tree from the rows kept).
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
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	if !inView(a.v, format.NodeID{3, 1}) || inView(a.v, format.NodeID{2, 1}) {
		t.Errorf("at the next refresh, the view shows 3-1 %v and 2-1 %v; want 3-1 merged again and 2-1 still gone", inView(a.v, format.NodeID{3, 1}), inView(a.v, format.NodeID{2, 1}))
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
