// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestTimersKeepMisnamedShare checks S4-10's share of timers.Misnamed, which
// the owner's word of 2026-12-14 on S4-10's figures ("The clock file -
// lower its limits") sets below S4-11's budget of rows (timers.go): a
// device joins a vault folder in which a conflict copy lies beside each of
// three segments' files, with the share lowered to two identifications, by
// its entries and then by its bytes:
//   - its Open reads each of the six files once; timers then identifies the
//     two copies of the least names, and the session all three, so the full
//     listing that follows reads none of the six again;
//   - a restart's Open, made to rebuild the tree (forceRebuild; the main
//     Claude session's decision C7 of 2026-12-14, since an Open that takes
//     the cache reads no correctly named file), reads each correctly named
//     file once, to rebuild the tree, the copy that timers left out once, by
//     content (F-019), and the two others not at all, and the view shows the
//     three segments' folders, each copy one object with its segment's file
//     (F-021).
//
// Rules: F-019, F-021.
// Break it by: keep every identification in timers (listSession.timers):
// timers identifies the three copies, and the restart reads none; or bound
// the share by its entries alone, not their bytes (the bytes case: timers
// identifies the three copies).
func TestTimersKeepMisnamedShare(t *testing.T) {
	lv := newListingVault(t, "misnamed share")
	for _, c := range []struct {
		name  string
		lower func(sh *timerShares, copyName string)
	}{
		{"by entries", func(sh *timerShares, _ string) { sh.misnamed = 2 }},
		{"by bytes", func(sh *timerShares, name string) { sh.misnamedBytes = 2 * nameCost(name) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, clock := testOptions(t, "misnamed share "+c.name)
			f := newVaultFolder(t)
			root := f.Root()
			putKeyFile(t, f, 0, lv.kf0)
			var correct, copies []string
			for tag := byte(1); tag <= 3; tag++ {
				b := lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
				plantFile(t, root, "log/"+segName(b), b)
				plantFile(t, root, "log/"+conflictCopyName(b), b)
				correct, copies = append(correct, segName(b)), append(copies, conflictCopyName(b))
			}
			// The copies' names are of one length, so the bytes of two
			// identifications fit and those of a third do not.
			slices.Sort(copies)
			o.shares = lowShares(&o, func(sh *timerShares) { c.lower(sh, "log/"+copies[0]) })
			names := append(slices.Clone(correct), copies...)
			s := newRecordingFolder(f)
			v := mustOpen(t, s, lv.u, o)
			defer func() { v.Close() }()
			for i, r := range readsOf(s.Calls(), store.KindSegment, names) {
				if r != 1 {
					t.Errorf("Open read log/%s %d times, want 1", names[i], r)
				}
			}
			identified := func(when string) {
				t.Helper()
				var got []string
				for _, m := range loadTimers(t, o.StateRoot, lv.tv.ID).Misnamed {
					got = append(got, m.Name)
				}
				if want := []string{"log/" + copies[0], "log/" + copies[1]}; !slices.Equal(got, want) {
					t.Errorf("%s, timers identifies %q; want the two copies of the least names, %q", when, got, want)
				}
			}
			identified("after Open")
			before := readsOf(s.Calls(), store.KindSegment, names)
			clock.Advance(o.Limits.FullListing + time.Minute)
			mustRefresh(t, v)
			if got := readsOf(s.Calls(), store.KindSegment, names); !slices.Equal(got, before) {
				t.Errorf("the full listing after Open read the files %q again: %v, then %v", names, before, got)
			}
			if err := v.Close(); err != nil {
				t.Fatal(err)
			}
			before = readsOf(s.Calls(), store.KindSegment, names)
			v = mustOpen(t, s, lv.u, forceRebuild(o))
			after := readsOf(s.Calls(), store.KindSegment, names)
			for i, want := range []int{1, 1, 1, 0, 0, 1} {
				if got := after[i] - before[i]; got != want {
					t.Errorf("the restart's Open read log/%s %d times, want %d", names[i], got, want)
				}
			}
			for tag := byte(1); tag <= 3; tag++ {
				if _, ok := v.Snapshot().Node(format.NodeID{tag, 1}); !ok {
					t.Errorf("after the restart, the view does not show the folder of segment %d", tag)
				}
			}
			identified("after the restart")
		})
	}
}

// TestTimersSaveWithinBudget checks the owner's word of 2026-12-14 on
// S4-10's figures ("The clock file - lower its limits"; timers.go): with
// each share of timers that a writer of the vault folder with no key can
// fill full at its default (the unknown names of timers.NotDelivered,
// WaitingForKey, DataMissing, OrphanRoots, and the identifications of
// timers.Misnamed while S4-11's budget of rows is full of misnamed copies),
// and the protected entries at the plan's scale (4,096 recorded key files
// not delivered, the 512 shard folders of log/ and packs/ not ready, and
// 200,000 seen rows' first-missing times), one changed save of timers
// allocates under 12 MiB, measured by runtime.MemStats.TotalAlloc, which
// does not depend on the machine's load:
//   - the listing's save (Vault.saveTimers), the share of unknown names
//     filled by files of log/ of names of 43 and of 1,024 bytes, after one
//     file's first-seen time changed, and after one orphan root's time
//     changed, which builds the lists of the kinds the listing fills again;
//   - the key-file pass's save (sessionState.noteKeyFiles), the share filled
//     by key files that cannot be read now, of names of 260 and 770 bytes,
//     keys/ holding no such file past the share, after a recorded key file
//     left keys/, and after it came back;
//   - the same save with keys/ holding S4-11's 4,096 rows of files that
//     cannot be read now besides the recorded key files, the share taking
//     the first of them, each name in keys/ 765 bytes, 255 characters of
//     three bytes, as many UTF-16 units: the most APFS and NTFS allow in
//     one name, so a writer with no key reaches it on macOS and Windows.
//     The pass builds a name of keys/ only for the rows it gives a time
//     (keyFileTimers; the main Claude session's decision G3 of 2026-12-15,
//     finding keys-junk-save-over-12mib-reachable-on-macos).
//
// Rules: F-188.
// Break it by: give the unknown names their share as built, 65,536 entries
// and 2 MiB (the cases of names of 1,024, 260 and 770 bytes and of S4-11's
// 4,096 rows pass 12 MiB); or give OrphanRoots its share as built, 65,536
// (every case passes it); or keep every identification of a misnamed file
// in timers (listSession.timers: the cases of names of 1,024, 260 and 770
// bytes and of S4-11's 4,096 rows pass it); or, in keyFileTimers, build
// "keys/" and the name of every row of keys/ that is not delivered or not
// ready twice at each pass, as before decision G3 (the case of S4-11's
// 4,096 rows passes it).
func TestTimersSaveWithinBudget(t *testing.T) {
	const budget = 12 << 20
	for _, c := range []struct {
		name    string
		nameLen int
		keys    bool
		// keyRows, when set, is how many files of keys/ that cannot be read
		// now keys/ holds besides the recorded key files, each name in
		// keys/ nameLen bytes of three-byte characters (wideName).
		keyRows int
	}{
		{"the listing's save, names of 43 bytes", 43, false, 0},
		{"the listing's save, names of 1,024 bytes", 1024, false, 0},
		{"the key-file pass's save, names of 260 bytes", 260, true, 0},
		{"the key-file pass's save, names of 770 bytes", 770, true, 0},
		{"the key-file pass's save, keys/ holding S4-11's 4,096 rows, names of 765 bytes", 765, true, 4096},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newSentFix(t, "timers save "+c.name, nil)
			v, ls := x.v, x.v.list
			sh := v.o.timerShares()
			at := fakeEpoch.UnixNano()
			// The protected entries at the plan's scale: 200,000 seen rows,
			// each with a first-missing time; every shard folder of log/
			// and packs/ not ready; 4,096 recorded key files not delivered.
			for _, id := range sentinelIDs(200_000) {
				e := state.SeenEntry{Tag: [16]byte{9}, Seq: 1}
				copy(e.SHA256[:16], id[:])
				v.seen.add(&e, 0)
			}
			for b := range v.seen.shards {
				for i := range v.seen.shards[b].rows {
					v.sent.set(byte(b), i, at, len(v.seen.shards[b].rows))
				}
			}
			for b := range 256 {
				ls.unlisted[logFolders[b]] = &arrival{firstSeen: at}
				ls.unlisted["packs/"+shardNames[b]+"/"] = &arrival{firstSeen: at}
			}
			rec := &recordedKeys{sha: map[[sha256.Size]byte]bool{}, gen: map[wire.ObjectID]uint64{}}
			var rows []keyRow
			for i := range state.MaxKeyFileEntries {
				id := junkID(fmt.Sprint("recorded key file ", i))
				gen := uint64(1000 + i)
				rec.gen[id] = gen
				rows = append(rows, keyRow{name: strings.TrimPrefix(format.KeyFilePath(gen, id), "keys/"), class: keyNotDelivered, fits: true, nameGen: gen, nameID: id})
			}
			// padded returns a name of c.nameLen bytes that begins with
			// prefix and ends with suffix.
			padded := func(prefix, suffix string) string {
				return prefix + strings.Repeat("x", max(c.nameLen-len(prefix)-len(suffix), 0)) + suffix
			}
			// The unknown names: key files that cannot be read now, or files
			// of log/ not delivered, as many as the share takes.
			var keyUse shareUse
			for i := 0; c.keys && c.keyRows == 0; i++ {
				name := padded(fmt.Sprintf("keys/%d-", i), ".cck")
				if !sh.fits(name, ls.use, keyUse) {
					break
				}
				keyUse.add(name)
				rows = append(rows, keyRow{name: strings.TrimPrefix(name, "keys/"), class: keyNotReady})
			}
			// Or keys/ holds c.keyRows such files, all first seen now, of
			// which the share takes the first in the order of rows that fit.
			for i := range c.keyRows {
				name := wideName(i, c.nameLen/3)
				if len(name) != c.nameLen || utf8.RuneCountInString(name) != c.nameLen/3 {
					t.Fatalf("setup: a name of %d bytes, %d characters; want %d bytes of three-byte characters", len(name), utf8.RuneCountInString(name), c.nameLen)
				}
				if sh.fits("keys/"+name, ls.use, keyUse) {
					keyUse.add("keys/" + name)
				}
				rows = append(rows, keyRow{name: name, class: keyNotReady})
			}
			now := fakeEpoch
			if err := v.ss.noteKeyFiles(rows, now, rec, sh, ls.use); err != nil {
				t.Fatal(err)
			}
			var last string
			for i := 0; !c.keys; i++ {
				id := junkID(fmt.Sprint("unknown name ", i))
				name := padded("log/"+id.Shard()+"/"+id.String(), ".ccj")
				if !sh.fits(name, ls.use, v.ss.keyUse) {
					break
				}
				ls.putArriving(name, &arrival{firstSeen: at + int64(i)})
				last = name
			}
			// The identifications of misnamed copies, to the end of
			// S4-11's budget of rows.
			for i := 0; ; i++ {
				id := junkID(fmt.Sprint("misnamed copy ", i))
				name := padded("log/"+id.Shard()+"/"+id.String(), " (1).ccj")
				if !ls.putMisnamed(name, &misnamedFile{sig: fileSig{size: 1, mtime: 1}, id: id}) {
					break
				}
			}
			// The kinds the listing fills, WaitingForKey among them since
			// the plan's sub-step 10 (lister.waitForKeys).
			for i := range sh.waitingForKey {
				ls.waitKey[junkID(fmt.Sprint("waiting ", i))] = &keyWait{key: [16]byte{7}, first: at, row: true}
			}
			for i := range sh.dataMissing {
				ls.missing[junkID(fmt.Sprint("missing pack ", i))] = at
			}
			var root tree.Root
			for i := range sh.orphanRoots {
				root = tree.Root{Node: format.NodeID(junkID(fmt.Sprint("orphan ", i))), Missing: format.NodeID(junkID(fmt.Sprint("parent ", i)))}
				ls.orphans[root] = at
			}
			ls.listsDirty = true
			if err := v.saveTimers(); err != nil {
				t.Fatal(err)
			}
			full := loadTimers(t, v.o.StateRoot, v.vaultID)
			if len(full.WaitingForKey) != sh.waitingForKey || len(full.DataMissing) != sh.dataMissing || len(full.OrphanRoots) != sh.orphanRoots || len(full.Misnamed) == 0 ||
				len(full.NotDelivered) != 512+state.MaxKeyFileEntries+max(keyUse.n, ls.use.n) {
				t.Fatalf("timers holds %d not delivered, %d misnamed, %d waiting for a key, %d missing and %d orphan roots; want %d, some, %d, %d and %d",
					len(full.NotDelivered), len(full.Misnamed), len(full.WaitingForKey), len(full.DataMissing), len(full.OrphanRoots),
					512+state.MaxKeyFileEntries+max(keyUse.n, ls.use.n), sh.waitingForKey, sh.dataMissing, sh.orphanRoots)
			}
			allocated := func(when string, save func() error, saved func(*state.Timers) bool) {
				t.Helper()
				var m0, m1 runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&m0)
				if err := save(); err != nil {
					t.Fatal(err)
				}
				runtime.ReadMemStats(&m1)
				got := m1.TotalAlloc - m0.TotalAlloc
				t.Logf("%s: the save allocated %d bytes (%.2f MiB)", when, got, float64(got)/(1<<20))
				if !saved(loadTimers(t, v.o.StateRoot, v.vaultID)) {
					t.Fatalf("%s: timers was not saved", when)
				}
				if got >= budget {
					t.Errorf("%s: the save allocated %d bytes (%.2f MiB); want under 12 MiB", when, got, float64(got)/(1<<20))
				}
			}
			if !c.keys {
				a := ls.arriving[last]
				allocated("one file's first-seen time changed", func() error { a.firstSeen++; return v.saveTimers() },
					func(t *state.Timers) bool { at, ok := firstSeenOf(t, last); return ok && at.UnixNano() == a.firstSeen })
				allocated("one orphan root's time changed", func() error { ls.orphans[root]++; ls.listsDirty = true; return v.saveTimers() },
					func(t *state.Timers) bool {
						return slices.ContainsFunc(t.OrphanRoots, func(r state.OrphanRoot) bool { return r.Node == [16]byte(root.Node) && r.FirstSeen == ls.orphans[root] })
					})
				return
			}
			gone := "keys/" + rows[0].name
			allocated("a recorded key file left keys/", func() error { return v.ss.noteKeyFiles(rows[1:], now, rec, sh, ls.use) },
				func(t *state.Timers) bool { _, ok := firstSeenOf(t, gone); return !ok })
			allocated("it came back", func() error { return v.ss.noteKeyFiles(rows, now.Add(time.Minute), rec, sh, ls.use) },
				func(t *state.Timers) bool {
					at, ok := firstSeenOf(t, gone)
					return ok && at.Equal(now.Add(time.Minute))
				})
		})
	}
}

// wideName returns a name of n characters of three bytes each in UTF-8, one
// UTF-16 unit each, the first two telling i apart, for i below 4,096.
func wideName(i, n int) string {
	return string([]rune{0x4E00 + rune(i/64), 0x4E00 + rune(i%64)}) + strings.Repeat("\u65E5", n-2)
}
