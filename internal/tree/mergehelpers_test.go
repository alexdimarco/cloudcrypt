// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Helpers for the tests of the incremental merge (M2 design 3.6, 11.4;
// layout 3.5).

// step is one Merge call of a test.
type step struct {
	add     []Entry
	remove  []wire.ObjectID
	refused map[format.VersionID]Refused
	release map[Root]bool
}

// model is a test's own account of a record set: Merge applies a step's
// removal first, then its additions.
type model struct{ entries []Entry }

func (m *model) apply(st step) {
	gone := make(map[wire.ObjectID]bool)
	for _, id := range st.remove {
		gone[id] = true
	}
	m.entries = slices.DeleteFunc(m.entries, func(e Entry) bool { return gone[e.Home.Segment] })
	m.entries = append(m.entries, st.add...)
}

// fresh makes the fresh merge of entries over a new Store.
func fresh(t *testing.T, entries []Entry, refused map[format.VersionID]Refused, release map[Root]bool) *Snapshot {
	t.Helper()
	b := NewBuilder(newMemStore())
	if err := b.Add(entries); err != nil {
		t.Fatalf("Add: %v", err)
	}
	s, err := b.Finish(refused, release)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return s
}

// The ways a test runs a sequence of merges (layout 3.5): rows never
// spilled; a spill after every merge, so every slow path reads the Store;
// and spills, encodes and decodes at random points.
const (
	spillNever = iota
	spillEach
	spillRandom
)

var modeNames = []string{"never spilled", "spilled after each merge", "random spills and round trips"}

// runner merges steps one at a time over one Store.
type runner struct {
	t    *testing.T
	st   *memStore
	s    *Snapshot
	mode int
	r    *rand.Rand
	m    model
	// all holds every entry any step added, for queries about records that
	// left the set too.
	all []Entry
	// checkChanges compares each merge's Changes with what every node's
	// rendering says.
	checkChanges bool
}

func newRunner(t *testing.T, mode int, seed uint64) *runner {
	st := newMemStore()
	return &runner{t: t, st: st, s: Empty(st), mode: mode, r: rand.New(rand.NewPCG(seed, 13))}
}

// merge applies one step, then spills, encodes and decodes as the mode
// says.
func (u *runner) merge(st step) {
	u.t.Helper()
	if err := u.try(st); err != nil {
		u.t.Fatalf("Merge: %v", err)
	}
}

// try is merge, but returns the error of a Merge that fails, which then
// changes nothing.
func (u *runner) try(st step) error {
	t := u.t
	t.Helper()
	prev := u.s
	s, ch, err := Merge(prev, Input{Add: st.add, Remove: st.remove, Refused: st.refused, Release: st.release})
	if err != nil {
		return err
	}
	if u.checkChanges {
		wantChanges(t, prev, s, ch)
	}
	u.m.apply(st)
	u.all = append(u.all, st.add...)
	switch {
	case u.mode == spillEach:
		s = u.spill(s)
	case u.mode == spillRandom:
		if u.r.IntN(3) == 0 {
			s = u.spill(s)
		}
		if u.r.IntN(4) == 0 {
			s = u.roundTrip(s)
		}
	}
	u.s = s
	return nil
}

func (u *runner) spill(s *Snapshot) *Snapshot {
	u.t.Helper()
	s2, err := s.Spill()
	if err != nil {
		u.t.Fatalf("Spill: %v", err)
	}
	if s2.OverlayBytes() != 0 {
		u.t.Fatalf("OverlayBytes after Spill: %d", s2.OverlayBytes())
	}
	return s2
}

// roundTrip encodes s and decodes it over the same Store, and checks that
// encoding the decoded snapshot gives the same bytes.
func (u *runner) roundTrip(s *Snapshot) *Snapshot {
	t := u.t
	t.Helper()
	key := CacheKey{StoreGen: [16]byte{1}, StoreLen: u.st.size()}
	var b bytes.Buffer
	if err := s.Encode(&b, key); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	d, _, err := Decode(bytes.NewReader(b.Bytes()), int64(b.Len()), u.st)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	var again bytes.Buffer
	if err := d.Encode(&again, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Bytes(), b.Bytes()) {
		t.Fatal("encoding a decoded snapshot gave other bytes")
	}
	return d
}

// renderAll writes what s shows of every node it has a row for: Node's
// answer and the node's conflict copies, written with fmt, not with the
// comparison Merge uses.
func renderAll(s *Snapshot, ids map[format.NodeID]bool) map[format.NodeID]string {
	copies := make(map[format.NodeID][]Copy)
	for _, c := range s.Conflicts() {
		copies[c.Node] = c.Copies
	}
	out := make(map[format.NodeID]string)
	for id := range ids {
		v, ok := s.Node(id)
		out[id] = fmt.Sprintf("%v %+v %+v", ok, v, copies[id])
	}
	return out
}

// wantChanges fails the test unless ch lists exactly the nodes whose
// rendering differs between prev and s.
func wantChanges(t *testing.T, prev, s *Snapshot, ch Changes) {
	t.Helper()
	if want := changedNodes(prev, s); !slices.Equal(ch.Nodes, want) {
		t.Fatalf("Changes: got %x, want %x", ch.Nodes, want)
	}
}

// changedNodes returns the nodes s has a row for whose rendering differs
// between prev and s, in ascending byte order of id: what a merge's
// Changes from prev to s must list.
func changedNodes(prev, s *Snapshot) []format.NodeID {
	ids := make(map[format.NodeID]bool)
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		ids[s.nodes.at(r).id] = true
	}
	a, b := renderAll(prev, ids), renderAll(s, ids)
	var want []format.NodeID
	for id := range ids {
		if a[id] != b[id] {
			want = append(want, id)
		}
	}
	slices.SortFunc(want, func(x, y format.NodeID) int { return bytes.Compare(x[:], y[:]) })
	return want
}

// partition cuts entries, shuffled, into steps of 1 to max entries, and
// sends some entries again in a later step, as a sync client that delivers
// a segment twice does.
func partition(r *rand.Rand, entries []Entry, max int) []step {
	order := slices.Clone(entries)
	r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	var steps []step
	for len(order) > 0 {
		k := min(1+r.IntN(max), len(order))
		add := slices.Clone(order[:k])
		if len(steps) > 0 && r.IntN(4) == 0 {
			prev := steps[r.IntN(len(steps))].add
			add = append(add, prev[r.IntN(len(prev))])
		}
		steps = append(steps, step{add: add})
		order = order[k:]
	}
	return steps
}

// sub returns a random part of m, or nil.
func sub[K comparable, V any](r *rand.Rand, m map[K]V) map[K]V {
	if r.IntN(3) == 0 {
		return nil
	}
	// Each key is formatted once, not at each comparison of the sort.
	type keyed struct {
		k K
		s string
	}
	keys := make([]keyed, 0, len(m))
	for k := range m {
		keys = append(keys, keyed{k, fmt.Sprint(k)})
	}
	slices.SortFunc(keys, func(a, b keyed) int { return cmp.Compare(a.s, b.s) })
	out := make(map[K]V)
	for _, k := range keys {
		if r.IntN(2) == 0 {
			out[k.k] = m[k.k]
		}
	}
	return out
}

// withInputs gives every step but the last a random part of the
// refused-version map and the release set, and the last both whole, so
// that each merge recomputes what changed in them.
func withInputs(r *rand.Rand, steps []step, refused map[format.VersionID]Refused, release map[Root]bool) {
	for i := range steps {
		if i == len(steps)-1 {
			steps[i].refused, steps[i].release = maps.Clone(refused), maps.Clone(release)
			continue
		}
		steps[i].refused, steps[i].release = sub(r, refused), sub(r, release)
	}
}

// segmentsOf returns the segments entries are read from, in ascending
// order.
func segmentsOf(entries []Entry) []wire.ObjectID {
	var out []wire.ObjectID
	for _, e := range entries {
		out = append(out, e.Home.Segment)
	}
	slices.SortFunc(out, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// chop cuts entries, in the order given, into steps of 1 to most entries.
func chop(r *rand.Rand, entries []Entry, most int) []step {
	var steps []step
	for len(entries) > 0 {
		k := min(1+r.IntN(most), len(entries))
		steps = append(steps, step{add: slices.Clone(entries[:k])})
		entries = entries[k:]
	}
	return steps
}

// lateOrder moves about permille per thousand of entries to random later
// places, as a sync client that delivers some segments late does.
func lateOrder(r *rand.Rand, entries []Entry, permille int) []Entry {
	var keep, late []Entry
	for _, e := range entries {
		if r.IntN(1000) < permille {
			late = append(late, e)
		} else {
			keep = append(keep, e)
		}
	}
	for _, e := range late {
		keep = slices.Insert(keep, r.IntN(len(keep)+1), e)
	}
	return keep
}

// treeOf renders what s shows of nodes: each node's view, its heads with
// their slots, and their digest; and the tree listing, the conflicts and
// the orphans. It compares the snapshots of a long chain or a large set,
// where everything's Descends of every pair of a node's versions, whose
// count grows with their square, would take seconds or minutes.
func treeOf(t *testing.T, s *Snapshot, nodes []format.NodeID) string {
	t.Helper()
	var sb strings.Builder
	for _, n := range nodes {
		v, ok := s.Node(n)
		dg, err := s.HeadSetDigest(n)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sb, "node %x: %v %+v %x heads %s\n", n[:2], ok, v, dg[:4], headSlots(t, s, n))
	}
	sb.WriteString(canonical(t, s))
	fmt.Fprintf(&sb, "conflicts %+v\norphans %+v\n", s.Conflicts(), s.Orphans())
	return sb.String()
}
