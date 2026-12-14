// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of the caps of the slice 4 plan's S4-11 (its 2.3, 5.7 and R8,
// sub-step 7): the engine's tables of files of keys/ and of segments that
// cannot merge, which a writer of the folder with no key fills.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// readsOf returns how many times calls read each of names, files of kind
// named as the store names them.
func readsOf(calls []storeCall, kind store.Kind, names []string) []int {
	out := make([]int, len(names))
	for i, n := range names {
		out[i] = gets(calls, kind, n)
	}
	return out
}

// TestPlantedFilesBounded checks the caps of the slice 4 plan's S4-11 (its
// 2.3, 5.7 and R8) on what the engine keeps of files it cannot use, with the
// caps lowered through Options: 3 rows of keys/ besides the key files this
// device records, and room for 3 rows of segments of log/ kept by object id.
// The vault folder holds K1's key file, a real segment under K1, and what a
// writer of the folder with no key planted: in log/, six segments under a
// key K2 that the device does not hold, waiting for their key (F-187), and
// six under K1's key id that K1 does not authenticate (M2-D52); in keys/,
// six files at names that fit F-015, of fileGens 10 to 15, that are no key
// files (F-161), and one key file of another build (F-027) under a name
// that does not fit.
//   - Open keeps at most the caps: 3 rows of keys/, K1's key file, which
//     parses, and the two files of the highest fileGens among the others,
//     and 3 rows of segments. It counts the others, 5 files of keys/ and 9
//     segments, in Status.Overflow. Their classes still count: the key file
//     of another build, past the cap, Locks the vault (F-165's Locked state,
//     whose citation slice 5 adds). The real segment merges.
//   - A refresh before the next full listing reads none of them again, also
//     once a writer has added a file to each shard folder of log/ that holds
//     a planted segment and removed it again, which changes each folder's
//     time, so the refresh lists it: no file of log/ past the cap is read
//     again between full listings (S4-11's rule as written, the plan's
//     question Q28, (b), as the owner decided on 2026-12-13; findings
//     pastcap-log-files-reread-per-shard-listing and
//     past-cap-files-reread-every-shard-listing of the review of slice 4's
//     part B1), and no file of keys/ past it while the files that no row
//     keeps in keys/ are those the last reading counted, as their count and
//     a fingerprint of their names, sizes and times tell. At the next full
//     listing (Limits.FullListing) each file past a cap is read again once,
//     and no file a row keeps. K1's key file, recorded since Open, keeps its
//     row besides the cap, so the full listing keeps the file of fileGen 13
//     within it, and counts 4 files of keys/.
//   - K2's key file, which replaces K1 (so that K2, which this device
//     records nothing of, becomes current through a key replacement, the
//     binding of a key id to its key, the owner's decision on question Q24
//     of the slice 4 plan; before the binding it listed no key, and became a
//     second current key), arrives, so the files of keys/ that no row keeps
//     are no longer those past the cap before, and Unlock with K2's password,
//     reading keys/ as a refresh does, reads each of them again; K2's key
//     file, which parses, takes the place of the file of fileGen 13, and 5
//     are counted. The keys held change, so the next refresh reads again the
//     segments that wait for a key, those past the cap included, and all six
//     of K2 merge, as real segments do; their rows freed, the six that K1
//     does not authenticate fill the 3 rows, and 3 are counted.
//
// Then, each in a session of its own, what is past a cap still counts where
// a decision reads it:
//   - with no room for a row of log/, two segments of another build and one
//     held for a newer format under the current key are counted past the cap,
//     and still count in Status.NewerFiles, warn-only, and in
//     NeedsNewer.NewerFormat with StopNewerFormat (F-028, F-030, F-036);
//   - with room for one row of keys/, a device joining with two key files of
//     another build in keys/, one past the cap, is refused with ErrOtherBuild
//     (F-164), and once a file that is not of another build is planted too,
//     past the cap, it is not, and waits for a key file instead: not every
//     key file is of another build;
//   - with room for one row, K1's key file, recorded, and two key files of
//     the vault under a key this device does not hold, of fileGens 5 and 6:
//     Open ranks K1's out of the cap before it reads this device's state,
//     then reads keys/ again with it, so K1's key file is found and no older
//     vault shows (F-223's state, whose citation slice 5 adds), and both
//     planted key files Lock the vault, the one of fileGen 5 from past the
//     cap (F-082's state, whose citation slice 5 adds);
//   - with room for one row, the vault's key file of fileGen 0 ranks before
//     another vault's key file of fileGen 9, so the vault's password opens it
//     (F-171);
//   - with room for 4 rows of misnamed files of log/, a writer replaces 4
//     misnamed junk files, each refused (F-161), with 4 new ones under other
//     names at each of 12 refreshes, all before the next full listing: each
//     refresh drops the rows of the files gone from the shard folder before
//     it reads the new ones, so none is counted past the cap, and the object
//     ids by which the refusals are remembered (F-162) are only those that
//     the rows kept name, never more than 4 (findings
//     refused-ids-past-s4-11-budget and refused-ids-outside-budget of the
//     review of slice 4's part B1).
//
// Rules: F-023, F-028, F-030, F-036, F-162, F-164, F-171.
// Break it by: keep a segClass row for every delivered segment that cannot
// merge.
func TestPlantedFilesBounded(t *testing.T) {
	lv := newListingVault(t, "planted files")
	tv, k1 := lv.tv, lv.k1
	k2 := tv.newKey(0)
	const p2 = "the second password"
	const keyRows, segRows = 3, 3
	o, clock := testOptions(t, "planted files")
	o.caps = &tableCaps{keyRows: keyRows, segBytes: segRows * namedRowCost}
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)

	var segs []string
	var waitNodes []format.NodeID
	for i := range 6 {
		tag := byte(20 + i)
		b := tv.segmentOf(k2, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
		plantFile(t, root, "log/"+segName(b), b)
		segs = append(segs, segName(b))
		waitNodes = append(waitNodes, format.NodeID{tag, 1})

		wrong := tv.newKey(0)
		fb, err := format.EncodeSegment(tv.src, &wrong.Key, k1.ID,
			&format.Segment{DeviceTag: [16]byte{byte(40 + i)}, Seq: 1, Time: 1, Label: "engine test"},
			[]format.Record{folderPut(byte(40+i), 1, 1)})
		if err != nil {
			t.Fatal(err)
		}
		plantFile(t, root, "log/"+segName(fb), fb)
		segs = append(segs, segName(fb))
	}
	real := tv.segmentOf(k1, 1, 1, [32]byte{}, folderPut(1, 1, 1))
	plantFile(t, root, "log/"+segName(real), real)

	// keys/: the six files of fileGens 10 to 15, in that order, then the key
	// file of another build; the two highest keep rows.
	var keyNames []string
	for i := range 6 {
		b := []byte(fmt.Sprintf("planted, no key file %d", i))
		name := keyFileName(b, uint64(10+i))
		plantFile(t, root, "keys/"+name, b)
		keyNames = append(keyNames, name)
	}
	other := patchU16(tv.keyFile(tv.newKey(0), 0, "another password"), 6, 2)
	const otherName = "planted other build.cck"
	plantFile(t, root, "keys/"+otherName, other)
	keyNames = append(keyNames, otherName)
	// Past the cap at Open: the files of fileGens 10 to 13 and the key file
	// of another build. Once K1's key file is recorded, its row no longer
	// counts toward the cap, so the full listing keeps the file of fileGen
	// 13 within it.
	pastOpen := map[string]bool{keyNames[0]: true, keyNames[1]: true, keyNames[2]: true, keyNames[3]: true, otherName: true}
	pastFull := map[string]bool{keyNames[0]: true, keyNames[1]: true, keyNames[2]: true, otherName: true}

	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	bounded := func(when string, keyOver, segOver int) {
		t.Helper()
		st := v.Status()
		if st.Overflow.KeyFiles != keyOver || st.Overflow.Segments != segOver {
			t.Errorf("%s: Status.Overflow counts %d files of keys/ and %d segments, want %d and %d", when, st.Overflow.KeyFiles, st.Overflow.Segments, keyOver, segOver)
		}
		recorded := len(loadAnchors(t, o.StateRoot, tv.ID).Entries)
		if n := len(v.keys.rows); n > keyRows+recorded {
			t.Errorf("%s: the session keeps %d rows of keys/, want at most %d besides the %d key files it records", when, n, keyRows, recorded)
		}
		if n := v.list.rows(); n > segRows {
			t.Errorf("%s: the session keeps %d rows of segments that cannot merge, want at most %d", when, n, segRows)
		}
	}
	bounded("after Open", 5, 9)
	if !lockedOnly(v.Status(), StopLockedOtherBuild, wire.ObjectIDOf(other)) {
		t.Errorf("Status.Locked is %+v; want the key file of another build past the cap, folded into Locked", v.Status().Locked)
	}
	if _, ok := v.Snapshot().Node(format.NodeID{1, 1}); !ok {
		t.Fatal("the real segment did not merge")
	}

	segReads := readsOf(s.Calls(), store.KindSegment, segs)
	keyReads := readsOf(s.Calls(), store.KindKey, keyNames)
	// A writer adds a file to each shard folder of log/ that holds a planted
	// segment and removes it again: each folder's time changes, so the
	// refresh lists each (findings pastcap-log-files-reread-per-shard-listing
	// and past-cap-files-reread-every-shard-listing).
	before := len(s.Calls())
	var plantedShards []string
	for i, name := range segs {
		shard, _, _ := strings.Cut(name, "/")
		setModTime(t, root, "log/"+shard, fakeEpoch.Add(time.Duration(i+1)*time.Second))
		plantedShards = append(plantedShards, shard)
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	listedNow := shardsListed(s.Calls()[before:], store.KindSegment)
	for _, shard := range plantedShards {
		if !slices.Contains(listedNow, shard) {
			t.Errorf("the refresh did not list log/%s, whose time changed", shard)
		}
	}
	if got := readsOf(s.Calls(), store.KindSegment, segs); !slices.Equal(got, segReads) {
		t.Errorf("a refresh before the full listing, whose shard folders of log/ changed time, read planted segments again: %v, then %v", segReads, got)
	}
	if got := readsOf(s.Calls(), store.KindKey, keyNames); !slices.Equal(got, keyReads) {
		t.Errorf("a refresh before the full listing read planted files of keys/ again: %v, then %v", keyReads, got)
	}

	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	again := 0
	for i, n := range readsOf(s.Calls(), store.KindSegment, segs) {
		switch n - segReads[i] {
		case 0:
		case 1:
			again++
		default:
			t.Errorf("the full listing read the planted segment %s %d times", segs[i], n-segReads[i])
		}
	}
	if again != 9 {
		t.Errorf("the full listing read %d planted segments again, want the 9 past the cap", again)
	}
	for i, n := range readsOf(s.Calls(), store.KindKey, keyNames) {
		if want := map[bool]int{true: 1, false: 0}[pastOpen[keyNames[i]]]; n-keyReads[i] != want {
			t.Errorf("the full listing read the planted file keys/%s %d times more, want %d", keyNames[i], n-keyReads[i], want)
		}
	}
	bounded("after the full listing", 4, 9)

	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
	keyReads = readsOf(s.Calls(), store.KindKey, keyNames)
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K2's password: %v", err)
	}
	for i, n := range readsOf(s.Calls(), store.KindKey, keyNames) {
		if pastFull[keyNames[i]] && n == keyReads[i] {
			t.Errorf("Unlock, after K2's key file arrived, did not read the planted file keys/%s again, past the cap", keyNames[i])
		}
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	for _, n := range waitNodes {
		if _, ok := v.Snapshot().Node(n); !ok {
			t.Errorf("after Unlock, the folder %x of a segment under K2 did not merge", n)
		}
	}
	bounded("after Unlock", 5, 3)

	t.Run("segments past the cap still count", func(t *testing.T) {
		o, _ := testOptions(t, "planted files no room")
		o.caps = &tableCaps{keyRows: keyRows, segBytes: 0}
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		for _, b := range [][]byte{
			patchU16(tv.segment(k1, 60), 6, 2),
			patchU16(patchU16(tv.segment(k1, 61), 6, 2), 8, 2),
			// Sealed through format's test-only writer (finding
			// held-fixture-seals-segment-in-engine-tests).
			tv.held(k1, 62, 1, [32]byte{}, folderPut(62, 1, 1)),
		} {
			plantFile(t, f.Root(), "log/"+segName(b), b)
		}
		v := mustOpen(t, f, lv.u, o)
		defer v.Close()
		st := v.Status()
		if st.Overflow.Segments != 3 || v.list.rows() != 0 {
			t.Errorf("with no room, Status.Overflow counts %d segments and the session keeps %d rows; want 3 and none", st.Overflow.Segments, v.list.rows())
		}
		if st.NewerFiles != 2 || st.NeedsNewer.NewerFormat != 1 || !hasStop(st, StopNewerFormat) {
			t.Errorf("past the cap, Status counts %d newer files and %d held segments, with stops %+v; want 2, 1 and StopNewerFormat (F-028, F-030, F-036)", st.NewerFiles, st.NeedsNewer.NewerFormat, st.Stops)
		}
	})

	t.Run("key files of another build past the cap", func(t *testing.T) {
		o, _ := testOptions(t, "planted files other build")
		o.caps = &tableCaps{keyRows: 1, segBytes: segRows * namedRowCost}
		mine := tv.keyFile(k1, 0, "a password")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, patchU16(mine, 6, 2))
		putKeyFile(t, f, 1, patchU16(patchU16(mine, 6, 2), 8, 2))
		joining := Unlocker{Password: []byte("a password")}
		if _, err := Open(t.Context(), f, joining, o); !errors.Is(err, ErrOtherBuild) {
			t.Errorf("with every key file of another build, one past the cap, Open gives %v, want ErrOtherBuild (F-164)", err)
		}
		plantFile(t, f.Root(), "keys/planted junk.cck", []byte("no key file"))
		if _, err := Open(t.Context(), f, joining, o); errors.Is(err, ErrOtherBuild) || !errors.Is(err, wire.Waiting) {
			t.Errorf("with a file that is not of another build past the cap, Open gives %v, want an error of class wire.Waiting: not every key file is of another build (F-164)", err)
		}
	})

	t.Run("a recorded key file ranked out at Open's first reading", func(t *testing.T) {
		o, _ := testOptions(t, "planted files recorded")
		o.caps = &tableCaps{keyRows: 1, segBytes: segRows * namedRowCost}
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		mustOpen(t, f, lv.u, o).Close()
		k3 := tv.newKey(0)
		planted5 := tv.keyFile(k3, 5, "a planter's password")
		planted6 := tv.keyFile(k3, 6, "a planter's password")
		putKeyFile(t, f, 5, planted5)
		putKeyFile(t, f, 6, planted6)
		v, err := Open(t.Context(), f, lv.u, o)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		st := v.Status()
		v.Close()
		if st.OlderVault != nil {
			t.Errorf("Status shows an older vault %+v; K1's recorded key file, ranked out of the cap before Open read its state, is in keys/", st.OlderVault)
		}
		if !lockedOnly(st, StopLockedNewKey, wire.ObjectIDOf(planted5), wire.ObjectIDOf(planted6)) || st.Overflow.KeyFiles != 1 {
			t.Errorf("Status.Locked is %+v, with %d files of keys/ past the cap; want both planted key files of fileGens 5 and 6, which this device cannot read (F-082), the one of fileGen 5 past the cap", st.Locked, st.Overflow.KeyFiles)
		}
	})

	t.Run("the vault's key file before another vault's", func(t *testing.T) {
		o, _ := testOptions(t, "planted files other vault")
		o.caps = &tableCaps{keyRows: 1, segBytes: segRows * namedRowCost}
		tb := newTestVault(t, "planted files vault B")
		f := newVaultFolder(t)
		putKeyFile(t, f, 0, lv.kf0)
		putKeyFile(t, f, 9, tb.keyFile(tb.newKey(0), 9, "B's password"))
		v, err := Open(t.Context(), f, lv.u, o)
		if err != nil {
			t.Fatalf("with another vault's key file of a higher fileGen, Open with the vault's password gives %v; want the vault's key file kept within the cap (F-171)", err)
		}
		if st := v.Status(); st.Overflow.KeyFiles != 1 {
			t.Errorf("Status.Overflow counts %d files of keys/, want the other vault's", st.Overflow.KeyFiles)
		}
		v.Close()
	})

	// Findings refused-ids-past-s4-11-budget and refused-ids-outside-budget
	// of the review of slice 4's part B1.
	t.Run("misnamed junk replaced between refreshes", func(t *testing.T) {
		o, clock := testOptions(t, "planted files replaced")
		const rows = 4
		junk := func(r, i int) string { return fmt.Sprintf("log/ab/junk-%04d-%d.ccj", r, i) }
		o.caps = &tableCaps{keyRows: keyRows, segBytes: rows * nameRowCost(junk(0, 0))}
		f := newVaultFolder(t)
		root := f.Root()
		putKeyFile(t, f, 0, lv.kf0)
		v := mustOpen(t, f, lv.u, o)
		defer v.Close()
		var prev []string
		for r := range 12 {
			for _, rel := range prev {
				if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
					t.Fatal(err)
				}
			}
			prev = prev[:0]
			for i := range rows {
				plantFile(t, root, junk(r, i), []byte(fmt.Sprintf("junk %d %d, no segment header", r, i)))
				prev = append(prev, junk(r, i))
			}
			setModTime(t, root, "log/ab", fakeEpoch.Add(time.Duration(r+1)*time.Hour))
			clock.Advance(5 * time.Second)
			mustRefresh(t, v)
			if n := v.Status().Overflow.Segments; n != 0 {
				t.Errorf("refresh %d: Status.Overflow counts %d segments; want none, the rows of the files gone from log/ab dropped before the new ones are read", r, n)
			}
			if n, kept := len(v.list.refused), v.list.rows(); n > kept || kept > rows {
				t.Errorf("refresh %d: the session keeps %d refused object ids and %d rows; want at most %d rows, and no object id that no row names", r, n, kept, rows)
			}
		}
	})
}

// TestKeyFileLandingPastCapReadAtRefresh checks that keys/ keeps the
// reading the fix round of the review of slice 4's part B1 gave it, where
// the owner's decision of 2026-12-13 on the slice 4 plan's question Q28,
// S4-11's rule as written, is for the shard folders of log/: a file that
// lands in a keys/ past its cap between full listings is read at the next
// refresh, with the files past the cap, which are read again since the
// files that no row keeps are no longer those the last reading counted
// (their count and fingerprint), because keys/ is read before any segment
// (F-212) and decides which keys are current and whether the vault is
// Locked [the main Claude session's choice on Q28 for keys/]. With the cap
// of keys/ lowered through Options to 3 rows besides the key files this
// device records, keys/ holds K1's key file, recorded, and six files at
// names that fit F-015, of fileGens 10 to 15, that are no key files: Open,
// which ranks K1's key file among them since this device records it only
// once Open has read it, keeps two of them and counts four past the cap.
// The owner's replacement of K1 by K2 then lands, a key file of K2 at
// fileGen 1, above the recorded mark, that lists K1 with K1's key: the next
// refresh, before
// the next full listing, reads it once and each file past the cap once
// more; K2's key file, which parses, ranks within the cap, and Locks the
// vault, since this device cannot authenticate it (F-081); and an Unlock
// with K2's password then makes K2 the key for the keychain.
//
// Rules: F-081, F-015.
// Break it by: at a refresh, leave the files of keys/ that no row keeps
// unread between full listings while the last reading counted files past
// the cap, reading them again only at an Unlock (keySession.read).
func TestKeyFileLandingPastCapReadAtRefresh(t *testing.T) {
	lv := newListingVault(t, "key file past cap")
	tv, k1 := lv.tv, lv.k1
	k2 := tv.newKey(1)
	const p2 = "the replacement's password"
	o, clock := testOptions(t, "key file past cap")
	o.caps = &tableCaps{keyRows: 3, segBytes: 2 << 20, folderBytes: 128 << 10}
	f := newVaultFolder(t)
	root := f.Root()
	putKeyFile(t, f, 0, lv.kf0)
	var junk []string
	for i := range 6 {
		b := []byte(fmt.Sprintf("planted, no key file %d", i))
		name := keyFileName(b, uint64(10+i))
		plantFile(t, root, "keys/"+name, b)
		junk = append(junk, name)
	}
	s := newRecordingFolder(f)
	v := mustOpen(t, s, lv.u, o)
	defer v.Close()
	if n := v.Status().Overflow.KeyFiles; n != 4 {
		t.Fatalf("after Open, Status.Overflow counts %d files of keys/, want 4 past the cap", n)
	}
	before := readsOf(s.Calls(), store.KindKey, junk)
	replacement := tv.keyFile(k2, 1, p2, withHistory(k1))
	name := putKeyFile(t, f, 1, replacement)
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if n := gets(s.Calls(), store.KindKey, name); n != 1 {
		t.Errorf("the refresh after K2's key file landed read it %d times, want 1", n)
	}
	for i, n := range readsOf(s.Calls(), store.KindKey, junk) {
		if want := map[bool]int{true: 1, false: 0}[i < 4]; n-before[i] != want {
			t.Errorf("the refresh read keys/%s %d times more, want %d: the files past the cap once more", junk[i], n-before[i], want)
		}
	}
	if !lockedOnly(v.Status(), StopLockedNewKey, wire.ObjectIDOf(replacement)) {
		t.Errorf("after the refresh, Status.Locked is %+v; want K2's key file, which this device cannot authenticate (F-081)", v.Status().Locked)
	}
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K2's password: %v", err)
	}
	if item := v.KeyForKeychain(); item.KeyID != k2.ID {
		t.Errorf("after Unlock with K2's password, KeyForKeychain gives key %x, want K2's", item.KeyID)
	}
}
