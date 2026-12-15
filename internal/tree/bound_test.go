// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// boundChain returns n versions of file a, each a put naming the one
// before, labelled label and a number, in segments first to first+segs-1
// from record index at on, so that chains made with other labels, segments
// or indexes share no version id and no Home.
func boundChain(a format.NodeID, label string, n int, first, segs byte, at int) []Entry {
	var out []Entry
	for k := range n {
		var bases []string
		if k > 0 {
			bases = []string{fmt.Sprint(label, k-1)}
		}
		e := filePut(fmt.Sprint(label, k), a, root, label+".txt", int64(10+k), inline(fmt.Sprint(label, "-c", k), 2000), bases...)
		out = append(out, in(e, first+byte(k%int(segs)), at+k/int(segs)))
	}
	return out
}

// historyIDs returns the ids History gives of node n of s, in its order.
func historyIDs(t *testing.T, s *Snapshot, n format.NodeID) []format.VersionID {
	t.Helper()
	var out []format.VersionID
	for v, err := range s.History(n, false) {
		if err != nil {
			t.Error(err)
			return out
		}
		out = append(out, v.ID)
	}
	return out
}

// within runs fn on a goroutine of its own and fails the test if it has
// not returned within d, as a query that waits for a bound held by the
// History around it, or a Hold that waits for one held across a yield,
// never would.
func within(t *testing.T, d time.Duration, what string, fn func()) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		t.Errorf("%s had not returned after %v: something waits for the bound while a History holds it across a yield", what, d)
		return false
	}
}

// liveLeast returns the least of three readings of the live heap, each
// after a collection: a single reading can come out several MiB high
// [measured: darwin/arm64, Go 1.26.0, scratch runs of History over the
// history benchmark's autosaved file, bound and unbound alike].
func liveLeast() uint64 {
	return min(liveAfterGC(), liveAfterGC(), liveAfterGC())
}

// stoppedTogether runs readers Histories at once, the i-th of node of(i)
// of s, each stopping after its first version until every one has; it
// returns the live heap then, above the live heap before they started, and
// what each gave in all, once they went on to their ends.
func stoppedTogether(t *testing.T, s *Snapshot, readers int, of func(i int) format.NodeID) (uint64, [][]format.VersionID, bool) {
	t.Helper()
	var stopped, all sync.WaitGroup
	stopped.Add(readers)
	goOn := make(chan struct{})
	got := make([][]format.VersionID, readers)
	base := liveLeast()
	for i := range readers {
		all.Go(func() {
			first := true
			for v, err := range s.History(of(i), false) {
				if err != nil {
					t.Errorf("History %d: %v", i, err)
					break
				}
				got[i] = append(got[i], v.ID)
				if first {
					first = false
					stopped.Done()
					<-goOn
				}
			}
			if first {
				stopped.Done()
			}
		})
	}
	var held uint64
	ok := within(t, 2*time.Minute, "the Histories' first versions", func() {
		stopped.Wait()
		held = liveLeast() - min(liveLeast(), base)
	})
	close(goOn)
	if !ok {
		return 0, nil, false
	}
	if !within(t, 2*time.Minute, "the Histories' ends", all.Wait) {
		return 0, nil, false
	}
	return held, got, true
}

// TestHistoryQueriesBounded checks the bound on the chain derivations of
// history queries (DeriveBound; the slice 4 plan's note of 2026-12-11
// beside 2.2). Over two files of 20,000 versions, each naming the one
// before, and one of 2,000, bound to a limit of one large file's History
// set and a quarter more:
//
//   - Eight Histories of one large file, each stopped after its first
//     version until all eight are, share one derived set: the live heap
//     rises by at most the limit and their batches of views, where without
//     the bound it holds eight sets, and each gives every version in
//     F-205's order, once.
//   - Four Histories of each large file, which cannot be kept together,
//     stay within the same bound, by the live heap and by the bound's own
//     count, and each gives every version in order, though their sets
//     were dropped and derived again; no derivation ran alone.
//   - Inside a History's loop, at its first version and at its second
//     batch's, Version, Descends, Present and Heads of the file, a History
//     of the small file and one of the same file return the unbound
//     snapshot's answers, the queries of the same file reading the
//     History's kept set, and the outer History gives every version. This
//     clause's limit is one batch of views larger, since the bound counts
//     the outer History's batch, beside which the small file's chain read
//     would otherwise not fit (the main Claude session's decision J26).
//   - Hold drops the kept set of a History stopped after its first
//     version; a Version asked meanwhile waits, deriving nothing, until
//     Release; the History then derives its set again and gives the rest.
//   - Merge and Spill make snapshots that derive under the same bound.
//   - Under a limit of half a set, a History derives alone, past the limit
//     by no more than its own set, and gives every version.
//
// Break it by: in DeriveBound.charge, drop no kept set (remove its loop);
// or, in Snapshot.fork, leave out the bound; or hold the bound in History
// from its first batch until the iterator returns, as a counted bound held
// until History's iterator returns would.
func TestHistoryQueriesBounded(t *testing.T) {
	const n, small = 20000, 2000
	a, c2, other := nid(0x61), nid(0x63), nid(0x62)
	st := newMemStore()
	bld := NewBuilder(st)
	for _, chain := range [][]Entry{
		boundChain(a, "as", n, 1, 200, 0),
		boundChain(c2, "cs", n, 1, 200, 1000),
		boundChain(other, "bs", small, 201, 50, 0),
	} {
		if err := bld.Add(chain); err != nil {
			t.Fatal(err)
		}
	}
	s0, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[format.NodeID][]format.VersionID{}
	for _, node := range []format.NodeID{a, c2, other} {
		want[node] = historyIDs(t, s0, node)
	}
	if len(want[a]) != n || len(want[c2]) != n || len(want[other]) != small {
		t.Fatalf("History of the unbound snapshot gave %d, %d and %d versions, want %d, %d and %d", len(want[a]), len(want[c2]), len(want[other]), n, n, small)
	}
	top, old := vid(fmt.Sprint("as", n-1)), vid(fmt.Sprint("as", 10))
	oldView, ok, err := s0.Version(a, old)
	if err != nil || !ok {
		t.Fatalf("Version of the unbound snapshot: %v, %v", ok, err)
	}
	ch, _ := s0.chainOf(a)
	d, err := s0.deriveChain(&ch, true)
	if err != nil {
		t.Fatal(err)
	}
	set := d.bytes() + 4*n
	d = nil
	limit := set + set/4
	batch := historyBatch * (viewBytes + 32)
	t.Logf("one History set of a large file: %.2f MiB; limit %.2f MiB; a batch of views about %.2f MiB", float64(set)/(1<<20), float64(limit)/(1<<20), float64(batch)/(1<<20))
	const readers = 8
	heldBound := uint64(limit + readers*batch + 1<<20)

	t.Run("eight Histories of one file", func(t *testing.T) {
		b := NewDeriveBound(limit)
		s := b.Bind(s0)
		held, got, ok := stoppedTogether(t, s, readers, func(int) format.NodeID { return a })
		if !ok {
			return
		}
		t.Logf("stopped after their first version: live heap %.2f MiB above the start; bound %.2f MiB", float64(held)/(1<<20), float64(heldBound)/(1<<20))
		if held > heldBound {
			t.Errorf("eight Histories of one file stopped after their first version raised the live heap by %.2f MiB, past the limit, their batches and 1 MiB: %.2f MiB", float64(held)/(1<<20), float64(heldBound)/(1<<20))
		}
		for i := range readers {
			if !slices.Equal(got[i], want[a]) {
				t.Errorf("History %d gave %d versions; want the unbound snapshot's %d in its order", i, len(got[i]), n)
			}
		}
		if f := b.Facts(); f.Derives != 1 || f.Peak > limit || f.Kept != 0 {
			t.Errorf("the bound counted %+v; want one derivation, shared, a peak within the limit %d and nothing kept at the end", f, limit)
		}
	})

	t.Run("four Histories of each of two files", func(t *testing.T) {
		b := NewDeriveBound(limit)
		s := b.Bind(s0)
		nodes := []format.NodeID{a, c2}
		held, got, ok := stoppedTogether(t, s, readers, func(i int) format.NodeID { return nodes[i%2] })
		if !ok {
			return
		}
		t.Logf("stopped after their first version: live heap %.2f MiB above the start; bound %.2f MiB", float64(held)/(1<<20), float64(heldBound)/(1<<20))
		if held > heldBound {
			t.Errorf("Histories of two files stopped after their first version raised the live heap by %.2f MiB, past %.2f MiB", float64(held)/(1<<20), float64(heldBound)/(1<<20))
		}
		for i := range readers {
			if !slices.Equal(got[i], want[nodes[i%2]]) {
				t.Errorf("History %d gave %d versions; want the unbound snapshot's %d in its order", i, len(got[i]), n)
			}
		}
		f := b.Facts()
		t.Logf("facts: %+v", f)
		if f.Peak > limit || f.Alone != 0 || f.Kept != 0 || f.Drops < 1 || f.Derives < 3 {
			t.Errorf("the bound counted %+v; want a peak within the limit %d, no derivation alone, nothing kept at the end, and sets dropped and derived again", f, limit)
		}
	})

	t.Run("queries inside a History's loop", func(t *testing.T) {
		b := NewDeriveBound(limit + batch)
		s := b.Bind(s0)
		within(t, 2*time.Minute, "a History with queries in its loop", func() {
			var outer []format.VersionID
			for v, err := range s.History(a, false) {
				if err != nil {
					t.Error(err)
					return
				}
				outer = append(outer, v.ID)
				if len(outer) != 1 && len(outer) != historyBatch+1 {
					continue
				}
				if got, ok, err := s.Version(a, old); err != nil || !ok || fmt.Sprint(got) != fmt.Sprint(oldView) {
					t.Errorf("Version inside the loop: %+v, %v, %v", got, ok, err)
				}
				if ok, err := s.Descends(a, top, old); err != nil || !ok {
					t.Errorf("Descends inside the loop: %v, %v", ok, err)
				}
				if ok, err := s.Present(a, old); err != nil || !ok {
					t.Errorf("Present inside the loop: %v, %v", ok, err)
				}
				if hs, err := s.Heads(a); err != nil || len(hs) != 1 || hs[0].ID != top {
					t.Errorf("Heads inside the loop: %d, %v", len(hs), err)
				}
				if got := historyIDs(t, s, other); !slices.Equal(got, want[other]) {
					t.Errorf("History of the small file inside the loop: %d versions, want %d", len(got), small)
				}
				if got := historyIDs(t, s, a); !slices.Equal(got, want[a]) {
					t.Errorf("History of the same file inside the loop: %d versions, want %d", len(got), n)
				}
			}
			if !slices.Equal(outer, want[a]) {
				t.Errorf("the History with queries in its loop gave %d versions, want the unbound snapshot's %d in its order", len(outer), n)
			}
		})
		if f := b.Facts(); f.Derives != 3 || f.Drops != 0 || f.Kept != 0 {
			t.Errorf("the bound counted %+v; want three derivations, the large file's once and the small file's at each of the loop's two stops, none dropped, the queries of the large file reading its kept set", f)
		}
	})

	t.Run("Hold", func(t *testing.T) {
		b := NewDeriveBound(limit)
		s := b.Bind(s0)
		next, stop := iter.Pull2(s.History(a, false))
		defer stop()
		first, err, ok := next()
		if !ok || err != nil || first.ID != want[a][0] {
			t.Fatalf("the History's first version: %v, %v, %v", lbl(first.ID), err, ok)
		}
		before := b.Facts()
		if before.Kept == 0 {
			t.Fatalf("a History stopped after its first version keeps no set: %+v", before)
		}
		if !within(t, time.Minute, "Hold", b.Hold) {
			return
		}
		held := b.Facts()
		answered := make(chan error, 1)
		go func() {
			_, ok, err := s.Version(a, old)
			if err == nil && !ok {
				err = fmt.Errorf("Version found no version %s", lbl(old))
			}
			answered <- err
		}()
		deadline := time.Now().Add(time.Minute)
		for b.Facts().Waiting == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		during := b.Facts()
		b.Release()
		if err := <-answered; err != nil {
			t.Error(err)
		}
		after := b.Facts()
		if held.Kept != 0 || held.Drops != before.Drops+1 || held.Holds != 1 {
			t.Errorf("Hold left %+v, from %+v; want the kept set dropped", held, before)
		}
		if during.Waiting != 1 || during.Derives != held.Derives || after.Derives != held.Derives+1 {
			t.Errorf("a Version asked during the Hold: waiting %d and %d derivations during it, %d after; want it waiting, and deriving only after Release (%d before)", during.Waiting, during.Derives, after.Derives, held.Derives)
		}
		rest := []format.VersionID{first.ID}
		for {
			v, err, ok := next()
			if !ok {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			rest = append(rest, v.ID)
		}
		if !slices.Equal(rest, want[a]) {
			t.Errorf("after Hold dropped its set, the History gave %d versions, want %d in order", len(rest), n)
		}
		if f := b.Facts(); f.Derives < after.Derives+1 || f.Kept != 0 {
			t.Errorf("the History did not derive its set again after the Hold, or keeps one at its end: %+v", f)
		}
	})

	t.Run("Merge and Spill carry the bound", func(t *testing.T) {
		b := NewDeriveBound(limit)
		s := b.Bind(s0)
		later := in(filePut("as-late", a, root, "as.txt", int64(10+n), inline("as-late-c", 2000), fmt.Sprint("as", n-1)), 255, 0)
		next, _, err := Merge(s, Input{Add: []Entry{later}})
		if err != nil {
			t.Fatal(err)
		}
		sp, err := next.Spill()
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range []*Snapshot{s, next, sp} {
			f0 := b.Facts()
			if _, ok, err := q.Version(a, old); err != nil || !ok {
				t.Fatalf("Version of snapshot %d: %v, %v", i, ok, err)
			}
			if f := b.Facts(); f.Derives != f0.Derives+1 {
				t.Errorf("Version of snapshot %d (0 bound, 1 merged from it, 2 spilled) derived %d times under the bound, want 1", i, f.Derives-f0.Derives)
			}
		}
	})

	t.Run("a set past the limit runs alone", func(t *testing.T) {
		b := NewDeriveBound(set / 2)
		s := b.Bind(s0)
		if got := historyIDs(t, s, a); !slices.Equal(got, want[a]) {
			t.Errorf("History under a limit below its set gave %d versions, want %d", len(got), n)
		}
		f := b.Facts()
		if f.Alone < 1 || f.Peak > set+set/8 || f.Kept != 0 {
			t.Errorf("under a limit of half a set, the bound counted %+v; want the History alone, its peak within its own set %d and an eighth", f, set)
		}
	})
}

// inProgress runs a History of each of nodes of s at once, each stopping
// after its first version until every one has; it returns the live heap
// then, above the live heap before they started, and the bound's facts
// then, and what each gave in all, once they went on to their ends.
func inProgress(t *testing.T, s *Snapshot, b *DeriveBound, nodes []format.NodeID) (uint64, DeriveFacts, [][]format.VersionID, bool) {
	t.Helper()
	var stopped, all sync.WaitGroup
	stopped.Add(len(nodes))
	goOn := make(chan struct{})
	got := make([][]format.VersionID, len(nodes))
	base := liveLeast()
	for i, n := range nodes {
		all.Go(func() {
			first := true
			for v, err := range s.History(n, false) {
				if err != nil {
					t.Errorf("History %d: %v", i, err)
					break
				}
				got[i] = append(got[i], v.ID)
				if first {
					first = false
					stopped.Done()
					<-goOn
				}
			}
			if first {
				stopped.Done()
			}
		})
	}
	var held uint64
	var f DeriveFacts
	ok := within(t, 2*time.Minute, "the Histories' first versions", func() {
		stopped.Wait()
		held = liveLeast() - min(liveLeast(), base)
		f = b.Facts()
	})
	close(goOn)
	if !ok || !within(t, 2*time.Minute, "the Histories' ends", all.Wait) {
		return 0, DeriveFacts{}, nil, false
	}
	return held, f, got, true
}

// TestHistoriesInProgressBounded checks that the batches of views History
// iterations hold count in their bound (DeriveBound; the main Claude
// session's decision J26, finding batches-outside-bound of the check of
// the history-limit design of 2026-12-14): K Histories of K files, each
// stopped after its first version, so that each holds the batch it made
// and has not yet given, raise the live heap by at most the bound's
// limit, a view for each History and 1 MiB; by the bound's own count
// their sets and batches hold at most the limit, a view for each History
// and one file's set; and each then gives every version of its file in
// F-205's order, and nothing stays counted. The files hold 500 versions,
// whose whole history one batch held before the batches counted, or
// 2,000; 16 and 64 Histories run, under a limit of 2.5 MiB, about
// TestHistoryQueriesBounded's.
//
// Break it by: make DeriveBound.addBatch count nothing, as before decision
// J26 (64 Histories of the 500-version files then raise the live heap by
// about 13 MiB, as the check measured on the prototype).
func TestHistoriesInProgressBounded(t *testing.T) {
	const limit = 5 << 19
	for _, c := range []struct{ histories, versions int }{{16, 500}, {64, 500}, {64, 2000}} {
		t.Run(fmt.Sprintf("%d Histories of %d versions", c.histories, c.versions), func(t *testing.T) {
			bld := NewBuilder(newMemStore())
			var nodes []format.NodeID
			for i := range c.histories {
				n := nid(byte(0x80 + i))
				nodes = append(nodes, n)
				if err := bld.Add(boundChain(n, fmt.Sprintf("p%d-%02d-", c.versions, i), c.versions, byte(1+i), 1, 0)); err != nil {
					t.Fatal(err)
				}
			}
			s0, err := bld.Finish(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := make([][]format.VersionID, len(nodes))
			for i, n := range nodes {
				if want[i] = historyIDs(t, s0, n); len(want[i]) != c.versions {
					t.Fatalf("History of the unbound snapshot gave %d versions of file %d, want %d", len(want[i]), i, c.versions)
				}
			}
			ch, _ := s0.chainOf(nodes[0])
			d, err := s0.deriveChain(&ch, true)
			if err != nil {
				t.Fatal(err)
			}
			set := d.bytes() + 4*c.versions
			d = nil
			view := viewBytes + 32 + len(fmt.Sprintf("p%d-%02d-.txt", c.versions, 0))
			b := NewDeriveBound(limit)
			held, f, got, ok := inProgress(t, b.Bind(s0), b, nodes)
			if !ok {
				return
			}
			heapBound := uint64(limit + c.histories*view + 1<<20)
			countBound := limit + c.histories*view + set
			t.Logf("in progress: live heap %.2f MiB above the start, bound %.2f MiB; the bound's count %d bytes of sets and %d of batches, bound %d; facts %+v",
				float64(held)/(1<<20), float64(heapBound)/(1<<20), f.Kept, f.Batches, countBound, f)
			if held > heapBound {
				t.Errorf("%d Histories in progress raised the live heap by %.2f MiB, past the limit, a view each and 1 MiB: %.2f MiB", c.histories, float64(held)/(1<<20), float64(heapBound)/(1<<20))
			}
			if f.Kept+f.Batches > countBound || f.Batches == 0 {
				t.Errorf("%d Histories in progress: the bound counts %d bytes of kept sets and %d of batches; want batches counted, and both within the limit, a view each and one set: %d", c.histories, f.Kept, f.Batches, countBound)
			}
			for i := range nodes {
				if !slices.Equal(got[i], want[i]) {
					t.Errorf("History %d gave %d versions; want the unbound snapshot's %d in its order", i, len(got[i]), c.versions)
				}
			}
			if f := b.Facts(); f.Kept != 0 || f.Batches != 0 || f.Waiting != 0 {
				t.Errorf("once every History ended, the bound counted %+v; want nothing kept, no batch and no one waiting", f)
			}
		})
	}
}

// TestHistoryEndWaitsForNothing checks that stopping a History never waits
// for its bound (decision J26, finding hold-spans-folder-reads of the check
// of the history-limit design): a History of a file of 2,000 versions,
// stopped after its first version, is stopped while the engine's Hold is
// in force, and returns at once, its batch leaving the bound's count; and
// another, whose set the bound keeps, is stopped while a derivation of
// another file holds the bound's lock, and returns at once too, its set
// still counted until that derivation ends and then let go, which no
// iteration uses any more.
//
// Break it by: in historyRun.end, wait for the bound's lock (b.lock) in
// place of trying it.
func TestHistoryEndWaitsForNothing(t *testing.T) {
	a, other := nid(0x71), nid(0x72)
	bld := NewBuilder(newMemStore())
	for _, chain := range [][]Entry{boundChain(a, "ea", 2000, 1, 20, 0), boundChain(other, "eo", 2000, 21, 20, 0)} {
		if err := bld.Add(chain); err != nil {
			t.Fatal(err)
		}
	}
	s0, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := NewDeriveBound(64 << 20)
	s := b.Bind(s0)
	start := func(what string) func() {
		t.Helper()
		next, stop := iter.Pull2(s.History(a, false))
		if _, err, ok := next(); !ok || err != nil {
			t.Fatalf("%s: the History's first version: %v, %v", what, err, ok)
		}
		if f := b.Facts(); f.Kept == 0 || f.Batches == 0 {
			t.Fatalf("%s: a History stopped after its first version keeps no set or counts no batch: %+v", what, f)
		}
		return stop
	}

	stop := start("while the bound is held")
	b.Hold()
	if within(t, 30*time.Second, "stopping a History while the bound is held", stop) {
		if f := b.Facts(); f.Batches != 0 || f.Kept != 0 {
			t.Errorf("a History stopped while the bound is held left %+v; want its batch off the count, and nothing kept", f)
		}
	}
	b.Release()

	stop = start("while a derivation holds the bound")
	entered, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	chainDerived = func(id format.NodeID) {
		if id == other {
			once.Do(func() { close(entered) })
			<-goOn
		}
	}
	defer func() { chainDerived = nil }()
	answered := make(chan error, 1)
	go func() {
		_, ok, err := s.Version(other, vid("eo10"))
		if err == nil && !ok {
			err = fmt.Errorf("Version found no version %s", lbl(vid("eo10")))
		}
		answered <- err
	}()
	<-entered
	stopped := within(t, 30*time.Second, "stopping a History while a derivation holds the bound", stop)
	during := b.Facts()
	close(goOn)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if after := b.Facts(); stopped && (during.Kept == 0 || during.Batches != 0 || after.Kept != 0) {
		t.Errorf("a History whose set the bound keeps, stopped while a derivation held the bound: %+v during it, %+v once it ended; want the set still counted during it, its batch off the count, and the set let go once the derivation ended", during, after)
	}
}

// TestQueryWaitEndsWithContext checks the main Claude session's decision
// H1 (decision J26): while the bound is held, each query asked through its
// Context form, VersionContext, PresentContext and DescendsContext of a
// file, HeadsContext and HeadSetDigestContext of a deleted folder, and the
// next batch of a HistoryContext in progress, stops waiting once its
// context ends, giving the context's error, wrapped, never ErrStore, and
// no answer, each counted as cancelled, none deriving, and the History
// gives no version after its error; after Release the same queries,
// through Context forms whose context has not ended and through the forms
// without one, answer as the unbound snapshot does, and nobody waits.
//
// Break it by: in DeriveBound.lock, wait for the lock whatever ctx says.
func TestQueryWaitEndsWithContext(t *testing.T) {
	a, dir := nid(0x73), nid(0x74)
	bld := NewBuilder(newMemStore())
	for _, chain := range [][]Entry{
		boundChain(a, "ca", 600, 1, 6, 0),
		{in(folderPut("cd0", dir, root, "gone", 1), 7, 0), in(del("cd1", dir, 2, "cd0"), 7, 1)},
	} {
		if err := bld.Add(chain); err != nil {
			t.Fatal(err)
		}
	}
	s0, err := bld.Finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	top, old := vid("ca599"), vid("ca10")
	type answer struct {
		version  VersionView
		ok, pres bool
		desc     bool
		heads    []Head
		digest   [32]byte
	}
	ask := func(ctx context.Context, s *Snapshot) (answer, []error) {
		var x answer
		var errs [5]error
		x.version, x.ok, errs[0] = s.VersionContext(ctx, a, old)
		x.pres, errs[1] = s.PresentContext(ctx, a, old)
		x.desc, errs[2] = s.DescendsContext(ctx, a, top, old)
		x.heads, errs[3] = s.HeadsContext(ctx, dir)
		x.digest, errs[4] = s.HeadSetDigestContext(ctx, dir)
		return x, errs[:]
	}
	want, errs := ask(t.Context(), s0)
	if errors.Join(errs...) != nil || !want.ok || !want.pres || !want.desc || len(want.heads) != 1 {
		t.Fatalf("the unbound snapshot answers %+v, %v; want version %s present, descending from %s, and the deleted folder's one head", want, errs, lbl(old), lbl(top))
	}
	wantHist := historyIDs(t, s0, a)

	b := NewDeriveBound(64 << 20)
	s := b.Bind(s0)
	hctx, hcancel := context.WithCancel(t.Context())
	defer hcancel()
	next, stop := iter.Pull2(s.HistoryContext(hctx, a, false))
	defer stop()
	var gave []format.VersionID
	for len(gave) < historyBatch {
		v, err, ok := next()
		if !ok || err != nil {
			t.Fatalf("the History's first batch: %d versions, then %v, %v", len(gave), err, ok)
		}
		gave = append(gave, v.ID)
	}
	b.Hold()
	before := b.Facts()
	var got answer
	var qerrs []error
	var herr error
	var hok bool
	within(t, 30*time.Second, "the queries whose context ends while the bound is held", func() {
		hdone := make(chan struct{})
		go func() {
			defer close(hdone)
			var v VersionView
			v, herr, hok = next()
			if hok && herr == nil {
				gave = append(gave, v.ID)
			}
		}()
		for waiting := false; !waiting; {
			select {
			case <-hdone:
				waiting = true
			case <-time.After(time.Millisecond):
				waiting = b.Facts().Waiting > 0
			}
		}
		qctx, qcancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer qcancel()
		got, qerrs = ask(qctx, s)
		hcancel()
		<-hdone
	})
	during := b.Facts()
	b.Release()
	for i, err := range qerrs {
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrStore) {
			t.Errorf("query %d of VersionContext, PresentContext, DescendsContext, HeadsContext and HeadSetDigestContext while the bound is held gives %v; want the context's deadline, not ErrStore", i, err)
		}
	}
	if got.ok || got.pres || got.desc || got.heads != nil {
		t.Errorf("the queries whose context ended answer %+v; want no answer", got)
	}
	if !hok || !errors.Is(herr, context.Canceled) || errors.Is(herr, ErrStore) {
		t.Errorf("the History's next batch while the bound is held gives %v, %v; want the context's end, not ErrStore", herr, hok)
	}
	if _, err, ok := next(); ok {
		t.Errorf("the History gave more after its error: %v", err)
	}
	if !slices.Equal(gave, wantHist[:historyBatch]) {
		t.Errorf("the History gave %d versions before its error; want its first batch, %d, in order", len(gave), historyBatch)
	}
	if n := during.Cancelled - before.Cancelled; n != 6 || during.Derives != before.Derives {
		t.Errorf("while the bound was held, %d waits ended with their context and %d derivations ran; want 6 and none", n, during.Derives-before.Derives)
	}
	for _, ctx := range []context.Context{t.Context(), nil} {
		var x answer
		if ctx != nil {
			x, errs = ask(ctx, s)
		} else {
			x.version, x.ok, errs[0] = s.Version(a, old)
			x.pres, errs[1] = s.Present(a, old)
			x.desc, errs[2] = s.Descends(a, top, old)
			x.heads, errs[3] = s.Heads(dir)
			x.digest, errs[4] = s.HeadSetDigest(dir)
		}
		if errors.Join(errs...) != nil || fmt.Sprint(x) != fmt.Sprint(want) {
			t.Errorf("after Release, with context %v: %+v, %v; want the unbound snapshot's %+v", ctx != nil, x, errs, want)
		}
	}
	if f := b.Facts(); f.Waiting != 0 || f.Held {
		t.Errorf("after Release, the bound counted %+v; want nobody waiting and no hold", f)
	}
}
