// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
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
//     History's kept set, and the outer History gives every version.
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
		b := NewDeriveBound(limit)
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
