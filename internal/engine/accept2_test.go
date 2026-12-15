// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the revision of sub-steps 11 and 12 (revise-11-12), first
// written for its prototype, each a case of a test of the slice 4 plan's
// 6.9, folded from the two checks of the accept-whole design, then landed
// with the port of sub-step 11.

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// seenGone reports whether this device's seen set holds the row of id as a
// gone row (M2R-8), in memory.
func seenGone(v *Vault, id wire.ObjectID) bool {
	v.gate.Lock()
	defer v.gate.Unlock()
	r := v.seen.row(id)
	return r != nil && r.flags&rowGone != 0
}

// TestAcceptDropsRowsThatCount checks which seen rows accepting the folder
// drops (the slice 4 plan's 4.8 steps 5 and 6; the accept-whole design's
// open item 8): those the sentinel counts toward report-only now (sub-step
// 8's verdict), a segment missing at once, and one whose file at its name
// is not delivered once 24 hours have passed since its first-missing time;
// and, within its grace, one not delivered whose records the tree holds,
// whose versions are listed (the main Claude session's decision J49 of
// 2026-12-15, which changed this case's expectation, B kept and the view
// report-only for B alone, that decision J35 had given it). A row within
// its grace that the tree does not hold is kept, so its segment merges if
// it arrives whole: C's, whose file was cut short before an Open that
// rebuilt the tree and so could not read it. Segments A, B and C are
// merged; C's file is cut in half and the vault opened again with a
// rebuild; then A's file is removed and B's cut in half. Within their
// grace the plan drops A's and B's segments and counts C's still arriving
// until its grace ends, and the acceptance lists B's version. Right after
// each acceptance, before any refresh, the view is not report-only and
// Status lists no segment behind report-only, the sentinel's verdict being
// judged again over the rows kept (finding report-only-right-after-accept;
// decision J18 of 2026-12-15). Past C's grace the view is report-only, the
// plan drops C's segment alone, and once accepted the view is report-only
// no more. A case of TestAcceptResultNamesOwnVersions.
//
// Rules: F-188, F-018.
// Break it by: keep every row whose file is listed at its correct name,
// delivered or not, as the accept-whole prototype's missingRows did; or, in
// AcceptFolder, leave the sentinel's verdict of step 0's listing standing
// after the seen reset (drop the calls of rejudge); or keep a row the tree
// holds while it is within its grace, as decision J35 had it (dropsRow
// without its clause for a row not delivered that the tree holds: within
// B's grace the plan keeps B's segment).
func TestAcceptDropsRowsThatCount(t *testing.T) {
	a := newAcceptFixture(t, "accept drops the rows that count")
	segA := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	segB := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	segC := a.tv.segmentOf(a.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
	idA, idB, idC := wire.ObjectIDOf(segA), wire.ObjectIDOf(segB), wire.ObjectIDOf(segC)
	for _, b := range [][]byte{segA, segB, segC} {
		plantFile(t, a.f.Root(), "log/"+segName(b), b)
	}
	mustRefresh(t, a.v)
	vB := versionOf(t, a, segB)
	// C's file cut short, then an Open that rebuilds the tree, which cannot
	// read it: the tree holds no record of C.
	a.v.Close()
	plantFile(t, a.f.Root(), "log/"+segName(segC), segC[:len(segC)/2])
	a.o = forceRebuild(a.o)
	a.open()
	if r := a.v.seen.row(idC); r == nil || !r.unmerged() || !inView(a.v, format.NodeID{2, 1}) || !inView(a.v, format.NodeID{3, 1}) {
		t.Fatal("setup: after the Open that rebuilt the tree, C's row is not unmerged, or A's or B's folder is not shown, so this case does not hold")
	}
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(segA)))); err != nil {
		t.Fatal(err)
	}
	plantFile(t, a.f.Root(), "log/"+segName(segB), segB[:len(segB)/2])
	mustRefresh(t, a.v)
	p := a.plan()
	dropped := func(p AcceptPlan, id wire.ObjectID) bool {
		return slices.ContainsFunc(p.Missing, func(s SegmentRef) bool { return s.ObjectID == id })
	}
	if len(p.Missing) != 2 || !dropped(p, idA) || !dropped(p, idB) {
		t.Fatalf("within their grace the plan drops %+v, want A's and B's segments, B's held by the tree and not delivered (decision J49)", p.Missing)
	}
	if want := a.clock.Now().Add(a.o.Limits.Grace); p.StillArriving != 1 || !p.StillArrivingUntil.Equal(want) {
		t.Errorf("within C's grace the plan counts %d segments still arriving until %v, want C's alone until %v (finding plan-hides-what-comes-back)", p.StillArriving, p.StillArrivingUntil, want)
	}
	r := a.accept(a.pw(a.p1))
	rightAfter := func(when string) {
		t.Helper()
		st := a.v.Status()
		if a.v.Snapshot().ReportOnly() || hasStop(st, StopReportOnly) || len(st.ReportOnly.Segments)+st.ReportOnly.More > 0 {
			t.Errorf("right after accepting %s: the view report-only %v, StopReportOnly %v, Status.ReportOnly lists %d segments and %d more; want none, every row that counted dropped (decision J18)",
				when, a.v.Snapshot().ReportOnly(), hasStop(st, StopReportOnly), len(st.ReportOnly.Segments), st.ReportOnly.More)
		}
	}
	rightAfter("within C's grace")
	if !listsVersion(r, vB) {
		t.Errorf("the acceptance within B's grace lists %+v, without B's version (decision J49)", r.Versions)
	}
	if !seenGone(a.v, idA) || !seenGone(a.v, idB) || seenGone(a.v, idC) {
		t.Errorf("after accepting within C's grace: A gone %v, B gone %v, C gone %v; want A and B gone and C kept", seenGone(a.v, idA), seenGone(a.v, idB), seenGone(a.v, idC))
	}
	if inView(a.v, format.NodeID{2, 1}) || inView(a.v, format.NodeID{3, 1}) {
		t.Errorf("after accepting within C's grace, the view shows A's folder %v and B's %v; want neither", inView(a.v, format.NodeID{2, 1}), inView(a.v, format.NodeID{3, 1}))
	}
	a.clock.Advance(25 * time.Hour)
	mustRefresh(t, a.v)
	if !a.v.Snapshot().ReportOnly() {
		t.Fatal("C not delivered for 25 hours does not make the view report-only")
	}
	p = a.plan()
	if len(p.Missing) != 1 || p.Missing[0].ObjectID != idC {
		t.Fatalf("past C's grace the plan drops %+v, want C's segment alone", p.Missing)
	}
	a.accept(a.pw(a.p1))
	rightAfter("past C's grace")
	if !seenGone(a.v, idC) {
		t.Error("past its grace, accepting did not drop C's row")
	}
	mustRefresh(t, a.v)
	if a.v.Snapshot().ReportOnly() {
		t.Error("after accepting past C's grace, the view is still report-only")
	}
	if _, ok := a.v.Snapshot().Node(format.NodeID{4, 1}); ok {
		t.Error("C's dropped node is in the view")
	}
}

// newCappedAcceptFixture is newAcceptFixture with S4-11's cap of rows of
// keys/ lowered to keyRows.
func newCappedAcceptFixture(t *testing.T, name string, keyRows int) *acceptFixture {
	t.Helper()
	a := &acceptFixture{t: t, tv: newTestVault(t, name), p1: "the first password"}
	a.k1 = a.tv.newKey(0)
	a.f1 = a.tv.keyFile(a.k1, 0, a.p1)
	a.f = newVaultFolder(t)
	a.s = newRecordingFolder(a.f)
	a.o, a.clock = testOptions(t, name)
	a.o.caps = &tableCaps{keyRows: keyRows, segBytes: 2 << 20, folderBytes: 128 << 10}
	a.n1 = putKeyFile(t, a.f, 0, a.f1)
	a.open()
	return a
}

// lockedNow reports whether the session's Status shows a Locked fact.
func lockedNow(v *Vault) bool { return len(v.Status().Locked) > 0 }

// TestAcceptSetsAsideFloodPastKeyCap checks that one acceptance sets aside
// every key file present that would Lock, those past S4-11's cap of rows
// of keys/ included (the slice 4 plan's 4.8 step 3 and 6.9, within Rule E;
// findings flood-past-key-cap-never-clears and
// folded-locking-files-never-set-aside of the checks of the accept-whole
// design): a writer with no key plants 8 key files of new keys and 3 of
// another build while keys/ keeps 2 rows; one acceptance ends Locked, at
// the next refresh and after the next full reading of keys/. A set-aside
// file that is not delivered at a later acceptance keeps its entry (finding
// set-aside-entry-dropped-while-not-delivered); one that has left the
// folder loses it (S4-12, Q20), while those past the cap keep theirs. Past
// Rule E's budget, lowered to 3, accepting refuses with ErrSetAsideFull and
// writes nothing. A case of TestPlantedKeyFileSetAside.
//
// Rules: F-081, F-018.
// Break it by: judge, in the acceptance's own reading of keys/, only the
// files the session's last reading of keys/ kept a row of, as the
// accept-whole prototype's use of the Locked facts did.
func TestAcceptSetsAsideFloodPastKeyCap(t *testing.T) {
	a := newCappedAcceptFixture(t, "accept sets aside a flood past the cap", 2)
	var planted [][]byte
	var names []string
	for i := range 8 {
		b := a.tv.keyFile(a.tv.newKey(uint32(5+i)), uint64(10+i), "a planter's password")
		names = append(names, putKeyFile(t, a.f, uint64(10+i), b))
		planted = append(planted, b)
	}
	for i := range 3 {
		b := patchU16(a.tv.keyFile(a.tv.newKey(0), uint64(3+i), "another build's password"), 6, 2)
		names = append(names, putKeyFile(t, a.f, uint64(3+i), b))
		planted = append(planted, b)
	}
	mustRefresh(t, a.v)
	if !lockedNow(a.v) {
		t.Fatal("the planted key files do not Lock the vault")
	}
	full := func() {
		t.Helper()
		a.clock.Advance(a.o.Limits.FullListing + time.Minute)
		mustRefresh(t, a.v)
	}

	saved := maxSetAside
	maxSetAside = 3
	before, puts := a.protected(), a.puts()
	_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), a.plan())
	maxSetAside = saved
	if !errors.Is(err, ErrSetAsideFull) {
		t.Errorf("past a set-aside budget of 3, AcceptFolder gives %v, want ErrSetAsideFull", err)
	}
	wantKept(t, "past the set-aside budget", before, a.protected())
	if n := a.puts(); n != puts {
		t.Errorf("past the set-aside budget: %d PutNew calls, want none", n-puts)
	}

	p := a.plan()
	if n := len(p.Unreadable) + p.UnreadableMore; n != len(planted) {
		t.Errorf("the plan counts %d key files to set aside, want %d", n, len(planted))
	}
	a.accept(a.pw(a.p1))
	aside := asideSHAs(t, a.o.StateRoot, a.tv.ID)
	for i, b := range planted {
		if !aside[sha256.Sum256(b)] {
			t.Errorf("planted key file %d is not set aside", i)
		}
	}
	mustRefresh(t, a.v)
	if lockedNow(a.v) {
		t.Errorf("after one acceptance, the next refresh shows Locked: %+v", a.v.Status().Locked)
	}
	full()
	if lockedNow(a.v) {
		t.Errorf("after one acceptance, the next full reading of keys/ shows Locked: %+v", a.v.Status().Locked)
	}

	// One set-aside file not delivered at the next acceptance, one gone.
	plantFile(t, a.f.Root(), "keys/"+names[0], planted[0][:len(planted[0])/2])
	if err := os.Remove(filepath.Join(a.f.Root(), "keys", names[1])); err != nil {
		t.Fatal(err)
	}
	putKeyFile(t, a.f, 30, a.tv.keyFile(a.tv.newKey(20), 30, "a later planter's password"))
	full()
	a.accept(a.pw(a.p1))
	aside = asideSHAs(t, a.o.StateRoot, a.tv.ID)
	if !aside[sha256.Sum256(planted[0])] {
		t.Error("the entry of a set-aside file not delivered at the acceptance was dropped")
	}
	if aside[sha256.Sum256(planted[1])] {
		t.Error("the entry of a set-aside file that left the folder was kept")
	}
	for i := 2; i < len(planted); i++ {
		if !aside[sha256.Sum256(planted[i])] {
			t.Errorf("the entry of set-aside file %d, still in the folder past the cap, was dropped", i)
		}
	}
	plantFile(t, a.f.Root(), "keys/"+names[0], planted[0])
	full()
	if lockedNow(a.v) {
		t.Errorf("the set-aside file whole again Locks the vault: %+v", a.v.Status().Locked)
	}
}

// TestAcceptRecordsWeakerSettingsFileOnce checks that what step 1's pass
// saves becomes the session's (finding accept-new-key-wedges-session, on
// the path an honest owner reaches before M7): a key file of the current
// key whose password slot F-076 refuses, as one written below a floor a
// later build raised, Locks the vault with the weaker-settings reason
// (F-191); accepting with the recovery key, which opens its recovery slot
// (F-083), records it once, so keyfiles holds one copy of it, the next
// refresh shows no Locked and records no failed state write, and a reopen
// with the password keeps it recorded. A case of
// TestPlantedKeyFileSetAside.
//
// Rules: F-083, F-076.
// Break it by: save step 1's pass with step 1's own key session, which the
// session never reads, as the accept-whole prototype did.
func TestAcceptRecordsWeakerSettingsFileOnce(t *testing.T) {
	a := newAcceptFixture(t, "accept records a weaker-settings key file once")
	below := func(s *format.KeyFileSpec) { s.Argon = belowFloor }
	low := a.tv.keyFileAt(lowFloor, 1, a.k1, 1, "a password under weak settings", below)
	putKeyFile(t, a.f, 1, low)
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedWeakerSettings) {
		t.Fatalf("the weaker-settings key file does not Lock the vault: %+v", a.v.Status().Stops)
	}
	if _, err := a.v.AcceptFolder(t.Context(), Unlocker{RecoveryKey: a.tv.recoveryKey(), VaultID: a.tv.ID}, a.plan()); err != nil {
		t.Fatalf("AcceptFolder with the recovery key: %v", err)
	}
	n := 0
	for _, c := range keyFileCopies(t, a.o.StateRoot, a.tv.ID) {
		if sha256.Sum256(c) == sha256.Sum256(low) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("keyfiles holds %d copies of the weaker-settings key file, want 1", n)
	}
	if _, err := a.v.Refresh(t.Context()); err != nil {
		t.Errorf("the refresh after accepting: %v", err)
	}
	st := a.v.Status()
	if len(st.Locked) != 0 || st.LastStateWriteFailure != nil {
		t.Errorf("after accepting, Status shows Locked %+v and a failed state write %+v", st.Locked, st.LastStateWriteFailure)
	}
	a.v.Close()
	a.v = mustOpen(t, a.s, a.pw(a.p1), a.o)
	if lockedNow(a.v) {
		t.Errorf("after a reopen with the password, Status shows Locked %+v", a.v.Status().Locked)
	}
}

// TestAcceptWriteBackFollowsPlan checks that step 2 writes back only what
// the plan lists (finding write-back-ignores-arriving-rule): the recorded
// key file of the current key, listed at its name but not delivered for
// less than 24 hours, counts as present (M2-D64), so the plan lists no
// write-back, and an acceptance made for another reason, a planted key
// file, makes no PutNew call; once it has not been delivered for 24 hours,
// the plan lists it under another name and accepting writes it back so.
// A case of TestAcceptWritesBackCurrentKeyFile.
//
// Rules: F-154, F-018.
// Break it by: count a recorded key file listed at its name while it
// arrives as missing, whatever its first-seen time, as the accept-whole
// prototype's writeBack did.
func TestAcceptWriteBackFollowsPlan(t *testing.T) {
	a := newAcceptFixture(t, "accept writes back what the plan lists")
	plantFile(t, a.f.Root(), "keys/"+a.n1, a.f1[:len(a.f1)/2])
	putKeyFile(t, a.f, 7, a.tv.keyFile(a.tv.newKey(5), 7, "a planter's password"))
	mustRefresh(t, a.v)
	p := a.plan()
	if len(p.WriteBack) != 0 {
		t.Fatalf("within the grace the plan lists the write-back %+v, want none", p.WriteBack)
	}
	puts := a.puts()
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
		t.Fatalf("AcceptFolder: %v", err)
	}
	if n := a.puts() - puts; n != 0 {
		t.Errorf("an acceptance whose plan lists no write-back made %d PutNew calls", n)
	}
	a.clock.Advance(25 * time.Hour)
	mustRefresh(t, a.v)
	p = a.plan()
	if len(p.WriteBack) != 1 || !p.WriteBack[0].OtherName {
		t.Fatalf("past the grace the plan lists the write-back %+v, want K1's file under another name", p.WriteBack)
	}
	puts = a.puts()
	if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); err != nil {
		t.Fatalf("AcceptFolder past the grace: %v", err)
	}
	if n := a.puts() - puts; n < 1 {
		t.Error("past the grace, accepting wrote nothing back")
	}
}

// plantOwnLine records in this device's state, as slice 5's Commit will,
// that it published the own segment b of tag {9}, sequence number 1, with
// its facts file (two copies) naming one version, and returns that version.
func plantOwnLine(t *testing.T, a *acceptFixture, b []byte) [32]byte {
	t.Helper()
	d, err := state.Open(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	sum := sha256.Sum256(b)
	ver := [32]byte{9, 1}
	for _, err := range []error{
		d.SaveOwnChain(&state.OwnChain{Tag: [16]byte{9}, NextSeq: 2, Prev: sum}),
		d.SaveOwnTag([16]byte{9}, 0, &state.OwnShard{Lines: []state.OwnLine{{Seq: 1, SHA256: sum, KeyID: a.k1.ID, State: state.OwnPublished}}}),
		d.SaveFacts(wire.ObjectIDOf(b), &state.Facts{Own: true, Records: []state.RecordFact{{Version: ver, Node: [16]byte{9, 1}, Kind: uint8(format.KindPut)}}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return ver
}

// listsVersion reports whether r lists the version ver.
func listsVersion(r AcceptResult, ver [32]byte) bool {
	for _, x := range r.Versions {
		if [32]byte(x.Version) == ver {
			return true
		}
	}
	return false
}

// TestAcceptListsOwnVersionsOnce checks the own versions of AcceptResult
// (design 7.7, 13.1 item 4; the slice 4 plan's 4.8 step 5; question Q9;
// findings own-version-behind-bytes-at-its-name and
// own-versions-relisted-after-ack): a published own segment that no seen
// row holds counts as present as F-222 judges a seen segment, delivered at
// its name or identified under another, or not delivered for less than 24
// hours; so bytes at its name that are not its own, a truncated upload,
// hide it only for those 24 hours, after which accepting lists its version;
// and a version listed and confirmed with AckAccepted is not listed again
// by a later acceptance. A case of
// TestAcceptResultNamesOwnVersions. F-129 (the version ids listed) is the
// closest rule, as for that test's row, with F-018 for when a file counts
// as delivered; F-226, accepting the folder, stays in ci/rules-later.txt
// until slice 6, and F-222, the presence it judges, until slice 5
// (decision Q7).
//
// Rules: F-129, F-018.
// Break it by: count an own segment present while any bytes are at its
// name, as the accept-whole prototype's ownGone did.
func TestAcceptListsOwnVersionsOnce(t *testing.T) {
	a := newAcceptFixture(t, "accept lists own versions once")
	a.v.Close()
	own := a.tv.segmentOf(a.k1, 9, 1, [32]byte{}, folderPut(9, 1, 3))
	ver := plantOwnLine(t, a, own)
	plantFile(t, a.f.Root(), "log/"+segName(own), own[:len(own)/2])
	a.open()
	putKeyFile(t, a.f, 7, a.tv.keyFile(a.tv.newKey(5), 7, "a planter's password"))
	mustRefresh(t, a.v)
	if r := a.accept(a.pw(a.p1)); listsVersion(r, ver) {
		t.Error("within 24 hours of a truncated file at its name, accepting lists the own version")
	}
	a.clock.Advance(25 * time.Hour)
	putKeyFile(t, a.f, 8, a.tv.keyFile(a.tv.newKey(6), 8, "another planter's password"))
	mustRefresh(t, a.v)
	r := a.accept(a.pw(a.p1))
	if !listsVersion(r, ver) || !r.Versions[0].Own {
		t.Fatalf("past 24 hours of a truncated file at its name, AcceptResult lists %+v, want the own version first", r.Versions)
	}
	if err := a.v.AckAccepted([]format.VersionID{format.VersionID(ver)}, nil); err != nil {
		t.Fatal(err)
	}
	putKeyFile(t, a.f, 9, a.tv.keyFile(a.tv.newKey(7), 9, "a third planter's password"))
	mustRefresh(t, a.v)
	if r := a.accept(a.pw(a.p1)); listsVersion(r, ver) {
		t.Error("a later acceptance lists again the own version the caller confirmed")
	}
	a.v.Close()
	a.open()
	putKeyFile(t, a.f, 10, a.tv.keyFile(a.tv.newKey(8), 10, "a fourth planter's password"))
	mustRefresh(t, a.v)
	if r := a.accept(a.pw(a.p1)); listsVersion(r, ver) {
		t.Error("after a reopen, an acceptance lists again the own version the caller confirmed")
	}
}

// seenTagHighest returns the highest merged sequence number seen/tags holds
// for tag in this device's state, read without writing, and whether it
// holds the tag.
func seenTagHighest(t *testing.T, a *acceptFixture, tag [16]byte) (uint64, bool) {
	t.Helper()
	d, err := state.OpenReadOnly(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st, err := d.LoadSeenTags()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range st.Tags {
		if x.Tag == tag {
			return x.HighestSeq, true
		}
	}
	return 0, false
}

// TestAcceptLowersSeenTags checks seen/tags after an acceptance (the
// accept-whole design's open item 9 as recommended; finding
// seen-tags-lowering-not-crash-safe): a tag's highest merged number comes
// down to the rows kept, so this device's next seen list claims no dropped
// segment (F-197); and after a crash between the seen/xx files and
// seen/tags, the next Open brings it down, as its repair of the plan's 3.5
// brings a tag up. A case of TestAcceptResultNamesOwnVersions.
// F-129 is the closest rule, as for that test's row (decision Q7): F-197,
// which the lowered tags serve, and F-226, accepting the folder, stay in
// ci/rules-later.txt.
//
// Rules: F-129.
// Break it by: let the repair at Open only raise a tag's number, as before
// this revision.
func TestAcceptLowersSeenTags(t *testing.T) {
	for _, crash := range []bool{false, true} {
		name := "no crash"
		if crash {
			name = "a crash before seen/tags"
		}
		t.Run(name, func(t *testing.T) {
			a := newAcceptFixture(t, "accept lowers seen/tags, "+name)
			s1 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			s2 := a.tv.segmentOf(a.k1, 3, 2, sha256.Sum256(s1), folderPut(3, 2, 2))
			plantFile(t, a.f.Root(), "log/"+segName(s1), s1)
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			mustRefresh(t, a.v)
			if n, _ := seenTagHighest(t, a, [16]byte{3}); n != 2 {
				t.Fatalf("seen/tags holds %d for tag 3, want 2", n)
			}
			a.v.Close()
			var fd *faultDir
			a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
				d, err := state.Open(root, vault)
				if err != nil {
					return nil, err
				}
				fd = newFaultDir(d)
				return fd, nil
			}
			a.open()
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(s2)))); err != nil {
				t.Fatal(err)
			}
			p := a.plan()
			if crash {
				fd.failCalls(func(call string) error {
					if call == "SaveSeenTags" {
						return errInjected
					}
					return nil
				})
			}
			_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
			fd.failCalls(nil)
			if crash != (err != nil) {
				t.Fatalf("AcceptFolder gives %v", err)
			}
			if crash {
				a.v.Close()
				a.open()
			}
			if n, ok := seenTagHighest(t, a, [16]byte{3}); !ok || n != 1 {
				t.Errorf("after accepting, seen/tags holds %d for tag 3 (held %v), want 1", n, ok)
			}
		})
	}
}

// TestAckAcceptedUnderDamagedState checks the accept-whole design's open
// item 5 as recommended, and finding pending-failure-unnoted: while S4-7
// holds, AckAccepted saves nothing and refuses with an error wrapping
// state.ErrDamaged, so the caller knows its confirmation was not kept; and
// a failed read of accepted by PendingAccepted is noted in
// Status.LastStateWriteFailure (M2R-55). A case of
// TestAcceptResultNamesOwnVersions. F-129 (the version ids a confirmation
// names) is the closest rule, as for that test's row; F-226, accepting the
// folder, stays in ci/rules-later.txt until slice 6, and no rule covers
// this device's own state files (decision Q7).
//
// Rules: F-129.
// Break it by: return nil from AckAccepted while S4-7 holds, as the
// accept-whole prototype did.
func TestAckAcceptedUnderDamagedState(t *testing.T) {
	a := newAcceptFixture(t, "ack under damaged state")
	seg := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
	plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
	mustRefresh(t, a.v)
	if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(seg)))); err != nil {
		t.Fatal(err)
	}
	mustRefresh(t, a.v)
	r := a.accept(a.pw(a.p1))
	if len(r.Versions) != 1 {
		t.Fatalf("AcceptResult lists %d versions, want 1", len(r.Versions))
	}
	a.v.Close()
	spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
	var fd *faultDir
	a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd = newFaultDir(d)
		return fd, nil
	}
	a.open()
	before := a.protected()
	err := a.v.AckAccepted([]format.VersionID{r.Versions[0].Version}, nil)
	if !errors.Is(err, state.ErrDamaged) {
		t.Errorf("AckAccepted while S4-7 holds gives %v, want an error wrapping state.ErrDamaged", err)
	}
	wantKept(t, "AckAccepted under S4-7", before, a.protected())
	fd.failCalls(func(call string) error {
		if call == "LoadAccepted" {
			return errInjected
		}
		return nil
	})
	if _, err := a.v.PendingAccepted(); !errors.Is(err, errInjected) {
		t.Errorf("PendingAccepted with its read failing gives %v, want the injected failure", err)
	}
	fd.failCalls(nil)
	if a.v.Status().LastStateWriteFailure == nil {
		t.Error("a failed read of accepted by PendingAccepted is not noted in Status.LastStateWriteFailure")
	}
}

// TestAcceptedListWithinBudget checks the budget of the accepted list
// (finding accepted-list-memory-over-q3; the slice 4 plan's 5.7, lowered to
// fit decision Q3, the numbers the owner's): own versions first; past the
// versions budget, a segment's versions go whole into Unknown, own segments
// first; past the budget of Unknown, the result is Incomplete, so M3
// compares the whole mirror with the view; PendingAccepted gives the same
// after a reopen. Here the budget is lowered to 3 versions and 2 segments,
// and an acceptance drops one own segment of 2 versions and three other
// devices' segments of 2 versions each. A case of
// TestAcceptResultNamesOwnVersions. F-129 (the version ids listed) is the
// closest rule, as for that test's row; F-226, accepting the folder, stays
// in ci/rules-later.txt until slice 6 (decision Q7).
//
// Rules: F-129.
// Break it by: list every version the dropped segments' facts files name,
// as the accept-whole prototype did.
func TestAcceptedListWithinBudget(t *testing.T) {
	a := newAcceptFixture(t, "accepted list within its budget")
	a.v.Close()
	a.o.acceptCaps = &acceptedBudget{versions: 3, unknown: 2}
	own := a.tv.segmentOf(a.k1, 9, 1, [32]byte{}, folderPut(9, 1, 3), folderPut(9, 2, 3))
	d, err := state.Open(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	osum := sha256.Sum256(own)
	for _, err := range []error{
		d.SaveOwnChain(&state.OwnChain{Tag: [16]byte{9}, NextSeq: 2, Prev: osum}),
		d.SaveOwnTag([16]byte{9}, 0, &state.OwnShard{Lines: []state.OwnLine{{Seq: 1, SHA256: osum, KeyID: a.k1.ID, State: state.OwnPublished}}}),
		d.SaveFacts(wire.ObjectIDOf(own), &state.Facts{Own: true, Records: []state.RecordFact{
			{Version: [32]byte{9, 1}, Node: [16]byte{9, 1}, Kind: uint8(format.KindPut)},
			{Version: [32]byte{9, 2}, Node: [16]byte{9, 2}, Kind: uint8(format.KindPut)},
		}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	d.Close()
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
	check := func(when string, r AcceptResult) {
		t.Helper()
		if len(r.Versions) != 2 || !r.Versions[0].Own || !r.Versions[1].Own {
			t.Errorf("%s: AcceptResult lists %d versions (the first two own: %v), want the own segment's two versions alone", when, len(r.Versions), len(r.Versions) >= 2 && r.Versions[0].Own && r.Versions[1].Own)
		}
		if len(r.Unknown) != 2 || !r.Incomplete {
			t.Errorf("%s: AcceptResult has %d segments in Unknown and Incomplete %v, want 2 and true", when, len(r.Unknown), r.Incomplete)
		}
	}
	check("the acceptance", a.accept(a.pw(a.p1)))
	a.v.Close()
	a.open()
	pend, err := a.v.PendingAccepted()
	if err != nil {
		t.Fatal(err)
	}
	check("PendingAccepted after a reopen", pend)
}
