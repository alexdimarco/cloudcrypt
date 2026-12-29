// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of an Open whose step 7 can use no cache, which builds its tree
// in one pass, step 7's tree.Builder kept open through Open's listing
// (buildAtOpen; firstsync.go; the main Claude session's decision J82 of
// 2026-12-27, finding cut-first-sync-resumes-one-at-a-time of the review of
// the build of its decision J80): the next Open after a first sync cut
// short, and an Open whose cache is refused or damaged, build the tree a
// clean first sync builds, compact, with one Builder; a failure of the
// history file that such an Open's Builder meets over a seen set that held
// a row fails Open; a first sync whose build failed leaves the orphan
// clock's times and spell as they were; the first-missing times of the
// segments of location-0x03 entries are kept across such an Open; and while
// timers holds a spell of roots past the share over a seen set that holds a
// row, step 7 rebuilds first, as before, so that the clock's first run
// keeps decision G2. The tests that open a year skip the flushes of this
// device's state files (platform.TestOnlySkipFlushes), as those of
// firstsync_test.go do.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/platform"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// cutFirstSync runs a first sync of y over f with o, cut by the end of its
// context as batch at of its listing is saved, or, with at 0, once the
// batches saved hold half of the year's segments, as a quit cuts it; it
// fails t unless that Open failed with the end of its context after its
// listing saved a batch and the seen set in o's state folder, read back
// from there (readState), holds a row, so that the next Open resumes a
// first sync rather than makes a clean one. The seam counts a batch as its
// save begins (lister.saveBatch), before its rows are written, so only the
// state read back shows that they were (finding
// cut-premise-counted-before-save of the review of the build of the main
// Claude session's decision J82). The cut's seam of batches is its own
// (Options.countBatch).
func cutFirstSync(t *testing.T, y *fsYear, f store.Store, o Options, at int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	batches, saved := 0, 0
	o.countBatch = func(c batchCounts) {
		batches++
		saved += c.segments
		if (at > 0 && batches == at) || (at == 0 && saved >= y.segs/2) {
			cancel()
		}
	}
	v, err := Open(ctx, f, y.u, o)
	switch {
	case err == nil:
		v.Close()
		t.Fatalf("the first sync was not cut (%d batches, %d segments saved)", batches, saved)
	case !errors.Is(err, context.Canceled):
		t.Fatalf("the cut first sync: %v; want the end of its context", err)
	case saved == 0:
		t.Fatal("the cut first sync saved no batch")
	}
	if len(readState(t, o.StateRoot, y.tv.ID).seen) == 0 {
		t.Fatalf("the cut first sync left no row in the seen set of its state folder (%d batches, %d segments counted as their saves began)", batches, saved)
	}
}

// plantPart writes into f the year's files of log/ that pick takes, by
// their index in y.files.
func (y *fsYear) plantPart(t *testing.T, f *store.Folder, pick func(i int) bool) {
	t.Helper()
	for i, file := range y.files {
		if pick(i) {
			plantFile(t, f.Root(), file.rel, file.b)
		}
	}
}

// lateFile picks the files of log/ that arrive after the first session in
// the tests of a refused cache with files to admit: every fourth.
func lateFile(i int) bool { return i%4 == 1 }

// renameShards renames the first n shard folders of log/ in f that hold a
// file to "<xx> (1)", as a sync client renames a folder in a conflict.
func renameShards(t *testing.T, f *store.Folder, n int) {
	t.Helper()
	dir := filepath.Join(f.Root(), "log")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := 0
	for _, e := range ents {
		if done == n {
			break
		}
		if !e.IsDir() || !isShardName(e.Name()) {
			continue
		}
		in, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if len(in) == 0 {
			continue
		}
		if err := os.Rename(filepath.Join(dir, e.Name()), filepath.Join(dir, e.Name()+" (1)")); err != nil {
			t.Fatal(err)
		}
		done++
	}
	if done < n {
		t.Fatalf("renamed %d shard folders of log/; want %d", done, n)
	}
}

// damageCache writes junk over the cache file in this device's state of
// vault under root.
func damageCache(t *testing.T, root string, vault [16]byte) {
	t.Helper()
	p := filepath.Join(stateDirOf(root, vault), cacheFile)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("no cache to damage: %v", err)
	}
	if err := os.WriteFile(p, []byte("a cache file that a crash of the disk left damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// cacheSum returns the SHA-256 of the cache file in this device's state of
// vault under root, and whether there is one.
func cacheSum(t *testing.T, root string, vault [16]byte) ([32]byte, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDirOf(root, vault), cacheFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return [32]byte{}, false
	case err != nil:
		t.Fatal(err)
	}
	return sha256.Sum256(b), true
}

// keepTimersOnly moves every entry of this device's state of vault under
// root but timers aside, into a folder of root's own, as a state folder
// that kept only its timers: with no durable file left, the manifest counts
// as new, so that the next Open's seen set is empty with no S4-7, a first
// sync, while timers' orphan clock gives its roots, their first-seen times
// and its spell.
func keepTimersOnly(t *testing.T, root string, vault [16]byte) {
	t.Helper()
	dir := stateDirOf(root, vault)
	aside := filepath.Join(root, "aside")
	if err := os.MkdirAll(aside, 0o755); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == "timers" {
			continue
		}
		if err := os.Rename(filepath.Join(dir, e.Name()), filepath.Join(aside, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// TestOpenAfterCutFirstSyncBuildsInOnePass checks the next Open after a
// first sync cut short (the main Claude session's decision J82 of
// 2026-12-27, finding cut-first-sync-resumes-one-at-a-time of the review of
// the build of its decision J80): on three random years whose files'
// versions arrive out of order, a first sync cut by the end of its context
// as batch 1, 2 or 8 of its listing is saved, or once half the year is
// saved, leaves a seen set that holds rows, and no cache; the next Open's
// step 7 finds no cache and keeps its Builder open through the listing,
// which gives it the rest of the year, so that this Open finishes one
// Builder and merges at most two steps, the release state's and its
// settling, rather than one batch at a time; its tree holds no head row or
// chunk row that no head uses and no deleted node in its node table
// (tree.TestOnlyRows), and is the tree a clean first sync of the year
// builds, Status giving Merged as that one's does.
// Rules: F-199, F-211.
// Break it by: in Vault.treeAtOpen, call Vault.rebuild for every Open that
// took no cache, so that step 7 finishes its rebuild of the rows saved
// before the cut and the listing merges the rest one batch at a time.
func TestOpenAfterCutFirstSyncBuildsInOnePass(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	for _, seed := range []uint64{1, 2, 3} {
		y := newFSYear(t, seed, fsShape{records: 480, chunks: 3, chain: true})
		clean, _, _, _ := y.firstSync(t, "a clean first sync", nil)
		want, merged := fsDump(t, clean.Snapshot().Snapshot, y.nodes), clean.Status().Merged
		clean.Close()
		for _, at := range []int{1, 2, 8, 0} {
			name := fmt.Sprintf("seed %d, cut as batch %d is saved", seed, at)
			if at == 0 {
				name = fmt.Sprintf("seed %d, cut once half the year is saved", seed)
			}
			t.Run(name, func(t *testing.T) {
				f := y.folder(t, true)
				o, clock := testOptions(t, "the Open after a cut first sync")
				cutFirstSync(t, y, f, o, at)
				if _, ok := cacheKeyOf(t, o.StateRoot, y.tv.ID); ok {
					t.Fatal("the cut first sync left a cache")
				}
				clock.Advance(time.Minute)
				var c fsCalls
				restore := c.count()
				w := mustOpen(t, f, y.u, o)
				restore()
				defer w.Close()
				if c.finish != 1 || c.merge > 2 {
					t.Errorf("the next Open, over %d segments, finished %d Builders and made %d merges; want one Builder and at most 2 merges", y.segs, c.finish, c.merge)
				}
				if heads, chunks, deleted := tree.TestOnlyRows(w.Snapshot().Snapshot); heads != 0 || chunks != 0 || deleted != 0 {
					t.Errorf("the next Open's tree holds %d head rows and %d chunk rows that no head uses, and %d deleted nodes in its node table; want none", heads, chunks, deleted)
				}
				if got := fsDump(t, w.Snapshot().Snapshot, y.nodes); got != want {
					t.Errorf("the next Open gives the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
				}
				if got := w.Status().Merged; got != merged {
					t.Errorf("the next Open's Status gives Merged %v; a clean first sync's %v", got, merged)
				}
			})
		}
	}
}

// TestOpenWithNoUsableCacheBuildsInOnePass checks an Open over a full seen
// set whose cache cannot be used (the main Claude session's decision J82 of
// 2026-12-27; finding j82-cures-refused-cache-over-renamed-folders of the
// adversarial check of its design): on three random years whose files'
// versions arrive out of order, the first session closes, writing the
// cache; then the cache is refused for its key (other Unicode tables) or
// damaged, and the vault folder holds the files the first session had,
// or gains every fourth file of the year, which the first session did not
// have, or holds three shard folders of log/ renamed "<xx> (1)" by a sync
// client, whose segments step 7 cannot read at their correct names
// (LR-10). The Open's step 7 keeps its Builder open through the listing,
// which gives it what it admits and the rows it finds under other names
// (F-019, F-021), so that this Open finishes one Builder and merges at most
// two steps, the release state's and its settling; its tree is compact
// (tree.TestOnlyRows) and is the tree a clean first sync of the year
// builds, Status giving Merged as that one's does; and the cache its Close
// writes is taken by the next Open, which finishes no Builder and gives
// that tree again.
// Rules: F-199, F-211, F-019, F-021.
// Break it by: in Vault.treeAtOpen, call Vault.rebuild for every Open that
// took no cache (the Opens with files late or under renamed folders then
// merge them one batch at a time).
func TestOpenWithNoUsableCacheBuildsInOnePass(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	for _, seed := range []uint64{4, 5, 6} {
		y := newFSYear(t, seed, fsShape{records: 480, chunks: 3, chain: true})
		clean, _, _, _ := y.firstSync(t, "a clean first sync", nil)
		want, merged := fsDump(t, clean.Snapshot().Snapshot, y.nodes), clean.Status().Merged
		clean.Close()
		for _, cache := range []string{"refused", "damaged"} {
			for _, files := range []string{"as before", "late files", "renamed shard folders"} {
				t.Run(fmt.Sprintf("seed %d, the cache %s, %s", seed, cache, files), func(t *testing.T) {
					f := y.folder(t, false)
					if files == "late files" {
						y.plantPart(t, f, func(i int) bool { return !lateFile(i) })
					} else {
						y.plant(t, f)
					}
					o, clock := testOptions(t, "an Open with no usable cache")
					mustOpen(t, f, y.u, o).Close()
					if _, ok := cacheKeyOf(t, o.StateRoot, y.tv.ID); !ok {
						t.Fatal("the first session wrote no cache")
					}
					switch files {
					case "late files":
						y.plantPart(t, f, lateFile)
					case "renamed shard folders":
						renameShards(t, f, 3)
					}
					if cache == "refused" {
						o = forceRebuild(o)
					} else {
						damageCache(t, o.StateRoot, y.tv.ID)
					}
					clock.Advance(time.Minute)
					var c fsCalls
					restore := c.count()
					w := mustOpen(t, f, y.u, o)
					restore()
					if c.finish != 1 || c.merge > 2 {
						t.Errorf("the Open with the cache %s finished %d Builders and made %d merges; want one Builder and at most 2 merges", cache, c.finish, c.merge)
					}
					if heads, chunks, deleted := tree.TestOnlyRows(w.Snapshot().Snapshot); heads != 0 || chunks != 0 || deleted != 0 {
						t.Errorf("the Open's tree holds %d head rows and %d chunk rows that no head uses, and %d deleted nodes in its node table; want none", heads, chunks, deleted)
					}
					if got := fsDump(t, w.Snapshot().Snapshot, y.nodes); got != want {
						t.Errorf("the Open gives the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
					}
					if got := w.Status().Merged; got != merged {
						t.Errorf("the Open's Status gives Merged %v; a clean first sync's %v", got, merged)
					}
					if err := w.Close(); err != nil {
						t.Fatal(err)
					}
					clock.Advance(time.Minute)
					var again fsCalls
					restore = again.count()
					w = mustOpen(t, f, y.u, o)
					restore()
					defer w.Close()
					if again.finish != 0 {
						t.Error("the Open after it finished a Builder rather than take the cache its Close wrote")
					}
					if got := fsDump(t, w.Snapshot().Snapshot, y.nodes); got != want {
						t.Errorf("the Open from that cache gives the tree of fingerprint %s; want %s", fsPrint(got), fsPrint(want))
					}
				})
			}
		}
	}
}

// faultHist is a seam of the history file (Options.histFault) that counts
// its appends and its reads, each from 1, and fails those that failAppend
// and failRead pick, until off; through Options.startTree, which Open
// calls as its step 7 ends, it notes whether the first failure came before
// then (inStep7), and, with Options.countFolders, which the listing calls
// as its listing of log/ ends, before the Builder is finished, the part of
// Open each append came in (phases).
type faultHist struct {
	mu                   sync.Mutex
	appends, reads       int
	failAppend, failRead func(n int) bool
	failed               int
	step7Ended, inStep7  bool
	logListed            bool
	phases               []appendPhase
	off                  bool
}

// appendPhase is the part of Open an append to the history file came in.
type appendPhase int

const (
	inStep7   appendPhase = iota // step 7's Builder, given the seen set
	inListing                    // the listing's batches, given to it
	atFinish                     // its Finish, once log/ is listed
)

func (h *faultHist) edit(o *Options) {
	o.histFault = func(_ [16]byte, write bool) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.off {
			return nil
		}
		n, pick := 0, h.failRead
		if write {
			h.appends++
			n, pick = h.appends, h.failAppend
			ph := inStep7
			switch {
			case h.logListed:
				ph = atFinish
			case h.step7Ended:
				ph = inListing
			}
			h.phases = append(h.phases, ph)
		} else {
			h.reads++
			n = h.reads
		}
		if pick == nil || !pick(n) {
			return nil
		}
		if h.failed == 0 {
			h.inStep7 = !h.step7Ended
		}
		h.failed++
		return fmt.Errorf("%w: the history file cannot be used", errInjected)
	}
	o.startTree = func(weak.Pointer[tree.Snapshot]) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.step7Ended = true
	}
	o.countFolders = func(c folderCounts) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if c.kind == store.KindSegment {
			h.logListed = true
		}
	}
}

// stop makes the seam fail nothing more.
func (h *faultHist) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.off = true
}

// TestOpenThatBuildsFailsOnHistoryFailure checks what a failure of the
// history file leaves at an Open that builds its tree in one pass over a
// seen set that held a row as its step 7 began (the main Claude session's
// decision J82 of 2026-12-27, its rule (c)): an Open whose cache is refused
// for its key, with files to admit that the session before did not have,
// and the next Open after a first sync cut once half its year was saved,
// each over a small year and over a year of puts of thousands of chunks
// each, whose Builder flushes its buffer of 16 MiB to the history file
// during step 7 at the Open whose cache is refused and during the listing
// at the Open after the cut first sync, which the test checks, and at
// Finish at both. The failures: at each of that Open's
// appends to the history file, and at five of its reads, the first three,
// the middle one and the last; and from the first append on and from the
// first read on, as a full disk or a history file that cannot be read
// gives them (every failure ends that Open at once, so that a failure from
// a later call on runs as one at that call alone). With the race detector,
// the year of large puts fails only the first append of each part of Open
// that appends, step 7, the listing and Finish, and every read from the
// first on (raceBuild). After each failure, Open fails, rather than
// publish a view that holds none of the year or only part of it, with an
// error that is a failure of this device's state (stateFailure) and that
// wraps errBuildAtOpen when the failure came after step 7, in the listing
// or at the Builder's Finish, as a failed rebuild at step 7 fails Open with
// its own; the cache on disk is the one before that Open, or none; and the
// next Open, with no failure, gives the tree a clean first sync of the year
// builds, its state consistent (the plan's 3.5).
// Rules: F-211.
// Break it by: in Vault.buildFirst or Vault.finishFirst, take a failure
// that a Builder over a seen set that held a row meets as a first sync's,
// recorded (firstBuild.held left out): Open then publishes the view the
// listing started from, which holds none of the year.
func TestOpenThatBuildsFailsOnHistoryFailure(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	years := []struct {
		name  string
		sh    fsShape
		seed  uint64
		large bool
	}{
		{"a small year", fsShape{records: 160, chunks: 4, extras: true}, 301, false},
		// About 7,000 chunks a put, so that the Builder's buffer fills
		// before step 7 ends and again during the listing, as in
		// TestFirstSyncHistoryFailure; the test checks that it does.
		{"a year of large puts", fsShape{records: 120, chunks: 14000}, 302, true},
	}
	for _, yy := range years {
		y := newFSYear(t, yy.seed, yy.sh)
		clean, _, _, _ := y.firstSync(t, "a clean first sync", nil)
		want := fsDump(t, clean.Snapshot().Snapshot, y.nodes)
		clean.Close()
		for _, open := range []string{"the cache refused, with files to admit", "the next Open after a cut first sync"} {
			// The vault folder and the state before the Open under test,
			// made once: each run gets a folder of hard links to the vault's
			// files, which the engine never changes in place, and a copy of
			// the state, as the memory benchmark's cases do (linkTree,
			// copyTree). Its options' deterministic source is not the runs',
			// so that the generation of the history file a run's Open makes is
			// not one the state holds already.
			made, _ := testOptions(t, "the state before an Open that builds")
			var mf *store.Folder
			if open == "the next Open after a cut first sync" {
				mf = y.folder(t, true)
				cutFirstSync(t, y, mf, made, 0)
			} else {
				mf = y.folder(t, false)
				y.plantPart(t, mf, func(i int) bool { return !lateFile(i) })
				mustOpen(t, mf, y.u, made).Close()
				y.plantPart(t, mf, lateFile)
			}
			// prepare readies a vault folder and a state for the Open under
			// test, as made, and returns its options, the clock a minute on.
			prepare := func(t *testing.T) (*store.Folder, Options, *fakeClock) {
				root := t.TempDir()
				linkTree(t, mf.Root(), root)
				f, err := store.OpenFolder(root)
				if err != nil {
					t.Fatal(err)
				}
				o, clock := testOptions(t, "an Open that builds, failing")
				copyTree(t, made.StateRoot, o.StateRoot)
				if open != "the next Open after a cut first sync" {
					o = forceRebuild(o)
				}
				clock.Advance(time.Minute)
				return f, o, clock
			}
			// The calls of the Open under test with no failure, and the
			// part of Open each append comes in.
			var appends, reads int
			var phases []appendPhase
			{
				f, o, _ := prepare(t)
				h := &faultHist{}
				h.edit(&o)
				w := mustOpen(t, f, y.u, o)
				h.stop()
				appends, reads, phases = h.appends, h.reads, h.phases
				w.Close()
			}
			if appends < 1 || reads < 1 {
				t.Fatalf("%s, %s: with no failure the Open appends %d times and reads %d times; want both", yy.name, open, appends, reads)
			}
			// The first append of each part of Open, by its number.
			first := map[appendPhase]int{}
			for i, ph := range phases {
				if _, ok := first[ph]; !ok {
					first[ph] = i + 1
				}
			}
			t.Logf("%s, %s: with no failure the Open appends %d times, from append %d in step 7, %d in the listing and %d at Finish (0: none), and reads %d times", yy.name, open, appends, first[inStep7], first[inListing], first[atFinish], reads)
			// The premise of the year of large puts: its Builder flushes
			// during step 7 at the Open whose cache is refused, which gives
			// step 7 three quarters of the year, and during the listing at
			// the Open after the cut first sync, whose listing gives it half.
			premise := inStep7
			if open == "the next Open after a cut first sync" {
				premise = inListing
			}
			if yy.large && first[premise] == 0 {
				t.Fatalf("%s, %s: with no failure the Open appends from append %d in step 7 and %d in the listing (0: none); want appends in %s", yy.name, open, first[inStep7], first[inListing], map[appendPhase]string{inStep7: "step 7", inListing: "the listing"}[premise])
			}
			type fault struct {
				write bool
				n     int
				on    bool
			}
			// Every failure ends this Open at once, so one from a later call
			// on, failing the calls after it too, runs as one at that call
			// alone: of those, the failures from the first append on and
			// from the first read on run, as a full disk or a history file
			// that cannot be read gives them from the start.
			faults := []fault{{true, 1, true}, {false, 1, true}}
			if raceBuild && yy.large {
				// With the race detector, the year of large puts fails the
				// first append of each part of Open that appends, and from
				// the first read on (raceBuild).
				faults = faults[1:]
				for _, ph := range []appendPhase{inStep7, inListing, atFinish} {
					if n, ok := first[ph]; ok {
						faults = append(faults, fault{true, n, false})
					}
				}
			} else {
				for n := 1; n <= appends; n++ {
					faults = append(faults, fault{true, n, false})
				}
				sampled := []int{1, 2, 3, (reads + 1) / 2, reads}
				slices.Sort(sampled)
				for _, n := range slices.Compact(sampled) {
					if n <= reads {
						faults = append(faults, fault{false, n, false})
					}
				}
			}
			for _, fl := range faults {
				kind := "read"
				if fl.write {
					kind = "append"
				}
				name := fmt.Sprintf("%s, %s, %s %d of %d", yy.name, open, kind, fl.n, map[bool]int{true: appends, false: reads}[fl.write])
				if fl.on {
					name += " and on"
				}
				t.Run(name, func(t *testing.T) {
					f, o, clock := prepare(t)
					before, had := cacheSum(t, o.StateRoot, y.tv.ID)
					fo := o
					h := &faultHist{}
					pick := func(n int) bool { return n == fl.n || fl.on && n > fl.n }
					if fl.write {
						h.failAppend = pick
					} else {
						h.failRead = pick
					}
					h.edit(&fo)
					v, err := Open(t.Context(), f, y.u, fo)
					h.stop()
					switch {
					case h.failed == 0:
						if err == nil {
							v.Close()
						}
						t.Fatalf("the Open met no failure of the history file (Open: %v)", err)
					case err == nil:
						st := v.Status()
						nodes := 0
						for _, id := range y.nodes {
							if _, ok := v.Snapshot().Node(id); ok {
								nodes++
							}
						}
						v.Close()
						t.Fatalf("the Open over a seen set that held rows opened after %d failures of the history file, its view showing %d of the year's %d nodes, Merged %v; want it to fail", h.failed, nodes, len(y.nodes), st.Merged)
					}
					var sf *stateFailure
					if !errors.As(err, &sf) {
						t.Errorf("the failed Open gives %v; want a failure of this device's state", err)
					}
					if wraps := errors.Is(err, errBuildAtOpen); wraps == h.inStep7 {
						t.Errorf("the Open whose first failure came in step 7 (%v) gives %v, which wraps errBuildAtOpen: %v; want it to wrap it just when the failure came after step 7", h.inStep7, err, wraps)
					}
					if after, has := cacheSum(t, o.StateRoot, y.tv.ID); has != had || after != before {
						t.Errorf("the failed Open left the cache file changed (a cache before %v, after %v)", had, has)
					}
					clock.Advance(time.Minute)
					w := mustOpen(t, f, y.u, o)
					got := fsDump(t, w.Snapshot().Snapshot, y.nodes)
					w.Close()
					if got != want {
						t.Errorf("the next Open gives the tree of fingerprint %s; want a clean first sync's, %s", fsPrint(got), fsPrint(want))
					}
					wantConsistent(t, "after the next Open", readState(t, o.StateRoot, y.tv.ID), [][]byte{y.kf}, nil)
				})
			}
		}
	}
}

// orphanTimes is what timers keeps of the orphan clock: each root's
// first-seen time by its node, and the time the spell of roots past the
// share began, zero while there is none.
type orphanTimes struct {
	roots map[[16]byte]int64
	spell int64
}

// orphanTimesOf returns what timers keeps of the orphan clock in this
// device's state of vault under root.
func orphanTimesOf(t *testing.T, root string, vault [16]byte) orphanTimes {
	t.Helper()
	tm := loadTimers(t, root, vault)
	ot := orphanTimes{roots: map[[16]byte]int64{}, spell: tm.OrphanOverflowSince}
	for _, r := range tm.OrphanRoots {
		ot.roots[r.Node] = r.FirstSeen
	}
	return ot
}

// recoveredOf returns the node ids that the view s shows directly under
// Recovered, in ascending order.
func recoveredOf(s *Snapshot) []format.NodeID {
	var ids []format.NodeID
	for _, nv := range s.ListRecovered() {
		ids = append(ids, nv.ID)
	}
	slices.SortFunc(ids, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// TestFailedFirstSyncKeepsOrphanTimes checks what the orphan clock keeps
// after a first sync whose build of its tree met a failure of the history
// file (the main Claude session's decision J82 of 2026-12-27, its rule (d),
// on finding failed-build-resets-orphan-times of the review of the build of
// its decision J80): the tree is then the one the listing started from,
// which holds none of the seen set's rows, and the clock does not read it
// (Vault.unbuilt), so that timers keeps each root's first-seen time and the
// spell of roots past the share as the Open found them, and once the
// session's first refresh has rebuilt the tree, the roots that showed under
// Recovered show there again at once, rather than wait their hour again.
// S4-10's share of roots is lowered to one, so that a spell of roots past
// it is due as each case's first sync begins, as decision G1's settling at
// Open's end reads the tree only then (Vault.settled). Each case's state
// keeps only timers, from a session that saw its roots wait and released
// them (keepTimersOnly):
//   - the orphan clock's vault of the roots C1 and C2, 69 minutes on both
//     released, the spell from the epoch; its first sync's Finish fails to
//     append: after it, timers keeps C1's and C2's times and the spell, and
//     after the first refresh both show under Recovered;
//   - a year of puts of thousands of chunks each, whose first sync's Builder
//     fails at the first flush of its buffer, in the middle of the listing
//     (an Add): after it, timers keeps what it kept before, and after the
//     first refresh Recovered shows what it shows after the same first sync
//     and refresh with no failure.
//
// F-210 and F-023 are cited as TestOrphanReleasedAfterHourAndFullListing
// cites them.
// Rules: F-210, F-023.
// Break it by: drop the unbuilt check in lister.tickOrphans (both cases:
// timers loses the roots' times and the spell at the failed first sync, and
// after the first refresh the roots wait); or drop it in Vault.settled
// (both cases, the same way, but only while a spell of roots past the share
// is due as here: with the share left at its default, nothing is past it
// and settled reads no tree at Open); or, in Vault.finishFirst, leave
// unbuilt unset (the first case), or in Vault.buildFirst (the second).
func TestFailedFirstSyncKeepsOrphanTimes(t *testing.T) {
	defer platform.TestOnlySkipFlushes()()
	one := func(o *Options) { o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 }) }
	t.Run("the orphan clock's vault, its first sync's Finish failing", func(t *testing.T) {
		x := newOrphanFix(t, "a failed first sync keeps the orphan times", one)
		t0 := fakeEpoch
		x.at(69 * time.Minute)
		x.released("69 minutes on", orphanC1, orphanC2)
		x.over("69 minutes on", 1, t0)
		x.v.Close()
		keepTimersOnly(t, x.o.StateRoot, x.lv.tv.ID)
		// C1 keeps a time of its own in the share of one, C2 the spell's.
		before := orphanTimesOf(t, x.o.StateRoot, x.lv.tv.ID)
		if len(before.roots) != 1 || before.roots[[16]byte{tagO, orphanC1}] != t0.UnixNano() || before.spell != t0.UnixNano() {
			t.Fatalf("timers kept the roots %v and a spell from %d; want C1 first seen at the epoch, and the spell from the epoch", before.roots, before.spell)
		}
		x.clock.Set(t0.Add(75 * time.Minute))
		fo := x.o
		ff := &fsFailing{write: true}
		ff.edit(&fo)
		x.v = mustOpen(t, x.s, x.lv.u, fo)
		if ff.failed == 0 {
			t.Fatal("the first sync met no failure of the history file")
		}
		if st := x.v.Status(); st.LastStateWriteFailure == nil || st.Merged {
			t.Fatalf("the failed first sync's Status gives the failure %v and Merged %v; want the failure recorded and Merged false (decision J80)", st.LastStateWriteFailure, st.Merged)
		}
		if got := orphanTimesOf(t, x.o.StateRoot, x.lv.tv.ID); !sameOrphanTimes(got, before) {
			t.Errorf("after the failed first sync, timers keeps the roots %v and the spell from %d; want %v and %d, as before it", got.roots, got.spell, before.roots, before.spell)
		}
		ff.off = true
		x.clock.Set(t0.Add(76 * time.Minute))
		mustRefresh(t, x.v)
		x.released("after the first refresh, which rebuilt the tree", orphanC1, orphanC2)
	})
	t.Run("a year of large puts, its first sync's Builder failing at an Add", func(t *testing.T) {
		y := newFSYear(t, 303, fsShape{records: 120, chunks: 14000})
		run := func(fail bool) (kept, was orphanTimes, rec []format.NodeID) {
			f := y.folder(t, true)
			o, clock := testOptions(t, "a failed first sync keeps the orphan times")
			one(&o)
			v := mustOpen(t, f, y.u, o)
			clock.Advance(o.Limits.OrphanHold + o.Limits.FullListing)
			mustRefresh(t, v)
			clock.Advance(o.Limits.FullListing)
			mustRefresh(t, v)
			if len(v.Snapshot().ListRecovered()) < 2 {
				t.Fatalf("Recovered shows %d of the year's roots; the year is too small for the test", len(v.Snapshot().ListRecovered()))
			}
			v.Close()
			keepTimersOnly(t, o.StateRoot, y.tv.ID)
			was = orphanTimesOf(t, o.StateRoot, y.tv.ID)
			clock.Advance(time.Minute)
			fo := o
			ff := &fsFailing{write: true}
			if fail {
				ff.edit(&fo)
			}
			var c fsCalls
			restore := c.count()
			w := mustOpen(t, f, y.u, fo)
			restore()
			defer w.Close()
			switch {
			case fail && (ff.failed == 0 || c.finish != 0):
				t.Fatalf("the first sync failed %d appends and finished %d Builders; want a failure at an Add, no Builder finished", ff.failed, c.finish)
			case fail && w.Status().LastStateWriteFailure == nil:
				t.Fatal("the failed first sync records no failure")
			}
			kept = orphanTimesOf(t, o.StateRoot, y.tv.ID)
			ff.off = true
			clock.Advance(time.Minute)
			mustRefresh(t, w)
			return kept, was, recoveredOf(w.Snapshot())
		}
		_, _, want := run(false)
		kept, was, got := run(true)
		if !sameOrphanTimes(kept, was) {
			t.Errorf("after the failed first sync, timers keeps %d roots and the spell from %d; want the %d roots and the spell from %d it kept before", len(kept.roots), kept.spell, len(was.roots), was.spell)
		}
		if !slices.Equal(got, want) {
			t.Errorf("after the first refresh, Recovered shows %d nodes; want the %d it shows after the same first sync with no failure", len(got), len(want))
		}
	})
}

// sameOrphanTimes reports whether a and b keep the same roots, times and
// spell.
func sameOrphanTimes(a, b orphanTimes) bool {
	if a.spell != b.spell || len(a.roots) != len(b.roots) {
		return false
	}
	for id, at := range a.roots {
		if bt, ok := b.roots[id]; !ok || bt != at {
			return false
		}
	}
	return true
}

// TestInlineTimesKeptAtOpenThatBuilds checks the first-missing times of the
// segments of location-0x03 entries across an Open whose cache is refused,
// which builds its tree in one pass (the main Claude session's decision J82
// of 2026-12-27; notes inline-presence-delay-confirmed of the adversarial
// check of its design): the vault of
// TestMissingInlineSegmentReportedAfter24h, the segment S putting two files
// whose one chunk each is inline in the segments X and Y, which are never
// merged; X missing from the start and Y removed after the first full
// listing, so that timers keeps both first-missing times; the session
// closes, Y comes back or not, and 12 hours on an Open whose cache is
// refused for its key builds the tree, whose listing of log/ starts from a
// tree that holds no segment:
//   - after that Open, timers and Status keep X's time and, while Y is
//     missing, Y's, neither started again, and Y's, back, is kept or
//     cleared, never started again;
//   - the full listing ten minutes on keeps X's and a missing Y's, and
//     clears Y's once Y is back;
//   - 24 hours after X's time, Status lists X, first seen then.
//
// Rules: F-176, F-188, F-023.
// Break it by: drop the call of lister.needSegs on the tree Open's Builder
// built (listFolder): the end of that Open's listing of packs/ then drops
// the times, which timers holds among the packs', and the full listing ten
// minutes on starts them again.
func TestInlineTimesKeptAtOpenThatBuilds(t *testing.T) {
	for _, back := range []bool{false, true} {
		t.Run(fmt.Sprintf("Y back %v", back), func(t *testing.T) {
			lv := newListingVault(t, "inline times at an Open that builds")
			o, clock := testOptions(t, "inline times at an Open that builds")
			f := newVaultFolder(t)
			root := f.Root()
			putKeyFile(t, f, 0, lv.kf0)
			k9 := lv.tv.newKey(0)
			xb := lv.tv.segmentOf(k9, 0x58, 1, [32]byte{}, folderPut(0x58, 1, 1))
			yb := lv.tv.segmentOf(k9, 0x59, 1, [32]byte{}, folderPut(0x59, 1, 1))
			idX, idY := wire.ObjectIDOf(xb), wire.ObjectIDOf(yb)
			plantFile(t, root, "log/"+segName(yb), yb)
			first, second := format.NodeID{0x5a, 1}, format.NodeID{0x5a, 2}
			inX := format.ChunkRef{Location: format.InlineElsewhere, ChunkID: format.ChunkID{0x5a, 1}, Object: idX, PlainLen: 100}
			inY := format.ChunkRef{Location: format.InlineElsewhere, ChunkID: format.ChunkID{0x5a, 2}, Object: idY, PlainLen: 100}
			s := lv.tv.segmentOf(lv.k1, 0x5a, 1, [32]byte{}, filePut(first, "inline in X", 1, []format.ChunkRef{inX}), filePut(second, "inline in Y", 1, []format.ChunkRef{inY}))
			plantFile(t, root, "log/"+segName(s), s)
			ticks := 0
			bump := func(id wire.ObjectID) {
				ticks++
				setModTime(t, root, "log/"+id.Shard(), fakeEpoch.Add(time.Duration(4000+ticks)*time.Second))
			}
			v := mustOpen(t, f, lv.u, o)
			defer func() { v.Close() }()
			// want fails unless timers keeps the first-missing time of each
			// segment of times, and Status counts them, and, of maybe, keeps
			// the time it gives or none.
			want := func(when string, times, maybe map[wire.ObjectID]time.Time) {
				t.Helper()
				kept := map[wire.ObjectID]int64{}
				for _, m := range loadTimers(t, o.StateRoot, lv.tv.ID).DataMissing {
					kept[m.ObjectID] = m.FirstSeen
				}
				count := v.Status().Waiting.DataMissing.Count
				t.Logf("%s: Status counts %d missing; timers keeps %d", when, count, len(kept))
				for id, at := range times {
					if got, ok := kept[id]; !ok || got != at.UnixNano() {
						t.Errorf("%s: timers gives %v the first-missing time %v (%v); want %v", when, id, time.Unix(0, got).UTC(), ok, at)
					}
				}
				extra := 0
				for id, at := range maybe {
					if got, ok := kept[id]; ok {
						extra++
						if got != at.UnixNano() {
							t.Errorf("%s: timers gives %v the first-missing time %v; want %v or none", when, id, time.Unix(0, got).UTC(), at)
						}
					}
				}
				if len(kept) != len(times)+extra || count != len(kept) {
					t.Errorf("%s: timers keeps %d first-missing times and Status counts %d; want %d", when, len(kept), count, len(times)+extra)
				}
			}
			clock.Set(fakeEpoch.Add(o.Limits.FullListing))
			mustRefresh(t, v)
			t1 := clock.Now()
			removeFile(t, root, "log/"+segName(yb))
			bump(idY)
			clock.Set(fakeEpoch.Add(o.Limits.FullListing + time.Minute))
			mustRefresh(t, v)
			t2 := clock.Now()
			want("before the restart", map[wire.ObjectID]time.Time{idX: t1, idY: t2}, nil)
			if err := v.Close(); err != nil {
				t.Fatal(err)
			}
			if back {
				plantFile(t, root, "log/"+segName(yb), yb)
				bump(idY)
			}
			clock.Set(t1.Add(12 * time.Hour))
			o = forceRebuild(o)
			var c fsCalls
			restore := c.count()
			v = mustOpen(t, f, lv.u, o)
			restore()
			if c.finish != 1 {
				t.Fatalf("the Open with the cache refused finished %d Builders; want one", c.finish)
			}
			missing, maybe := map[wire.ObjectID]time.Time{idX: t1, idY: t2}, map[wire.ObjectID]time.Time(nil)
			if back {
				missing, maybe = map[wire.ObjectID]time.Time{idX: t1}, map[wire.ObjectID]time.Time{idY: t2}
			}
			want("after the Open with the cache refused", missing, maybe)
			clock.Set(t1.Add(12*time.Hour + o.Limits.FullListing))
			mustRefresh(t, v)
			want("after the full listing ten minutes on", missing, nil)
			clock.Set(t1.Add(o.Limits.Grace))
			mustRefresh(t, v)
			if st := v.Status(); len(st.MissingData) != 1 || st.MissingData[0].Object != idX || !st.MissingData[0].Since.Equal(t1) {
				t.Errorf("24 hours after X's time: Status lists %+v; want X alone, first seen at %v", st.MissingData, t1)
			}
		})
	}
}

// TestSpellKeepsReportedRootAtOpenThatRebuilds checks that an Open whose
// cache is refused while timers holds a spell of roots past the share, over
// a seen set that holds a row, rebuilds the tree at step 7 before its
// listing, as before (the main Claude session's decision J82 of 2026-12-27,
// its exception to rule (a)): the orphan clock's first run then reads the
// record of the roots of the tree the listing started from, which a
// finished rebuild gives and an open Builder would not, so that a root that
// tree reported keeps the spell's time when it takes room in the share
// (decision G2, as J80 changes G20). In the orphan clock's vault of the
// roots C1 and C2, S4-10's share of the kind lowered to one, so that C2 is
// past it: 69 minutes on both show under Recovered; the session closes,
// P1's segment arrives, and an Open 75 minutes on, whose cache is refused
// for its key, merges it, so that C1 goes home and C2 takes C1's room, with
// the spell's time, and stays under Recovered; timers keeps C2's first
// sight and no spell.
// F-210 and F-023 are cited as TestOrphanReleasedAfterHourAndFullListing
// cites them.
// Rules: F-210, F-023.
// Break it by: in Vault.treeAtOpen, keep step 7's Builder open also under a
// spell over a seen set that holds a row (buildAtOpen for every Open that
// took no cache): C2 then takes the time now and leaves Recovered.
func TestSpellKeepsReportedRootAtOpenThatRebuilds(t *testing.T) {
	x := newOrphanFix(t, "a spell keeps a reported root at an Open that rebuilds", func(o *Options) {
		o.shares = lowShares(o, func(sh *timerShares) { sh.orphanRoots = 1 })
	})
	t0 := fakeEpoch
	x.at(69 * time.Minute)
	x.released("69 minutes on", orphanC1, orphanC2)
	x.over("69 minutes on", 1, t0)
	x.v.Close()
	plantFile(t, x.root, "log/"+segName(x.parent), x.parent)
	x.clock.Set(t0.Add(75 * time.Minute))
	x.o = forceRebuild(x.o)
	x.v = mustOpen(t, x.s, x.lv.u, x.o)
	x.home("after the Open, P1's segment merged", orphanC1)
	x.released("after the Open, C2 in C1's room", orphanC2)
	x.holds("after the Open", t0.Add(75*time.Minute), map[byte]time.Time{orphanC2: t0})
	x.over("after the Open", 0, time.Time{})
}
