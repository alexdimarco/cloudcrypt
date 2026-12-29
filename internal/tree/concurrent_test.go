// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"hash/maphash"
	"iter"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// concurrentQueries names every query of the Snapshot's API: each exported
// method of *Snapshot but Spill, which makes a snapshot. readEvery runs
// them all: answers (wideset_test.go), through everything and summary,
// runs each but Encode, OverlayBytes, the Context forms of the queries
// that derive a chain and OrphanRootFingerprints, and readEvery runs those
// (contextAnswers, fingerprintAnswers).
var concurrentQueries = []string{
	"Canonical", "Chunk", "Collides", "CollidesRecovered", "ConflictCounts", "Conflicts", "Descends", "DescendsContext",
	"Encode", "Group", "HeadSetDigest", "HeadSetDigestContext", "Heads", "HeadsContext", "History",
	"HistoryContext", "IsOrphanRoot", "List", "ListRecovered", "LosingFolders", "MaxRaiseLevel",
	"Node", "Objects", "OrphanRootFingerprints", "OrphanRootsAfter", "Orphans", "OverlayBytes", "Present", "PresentContext",
	"RecoveredName", "Stat", "Using", "Version", "VersionContext",
}

// querySet is what readEvery asks a snapshot about, as answers takes it: a
// record set's entries, its refused-version map and the nodes to ask about.
type querySet struct {
	entries []Entry
	refused map[format.VersionID]Refused
	nodes   []format.NodeID
}

// reading is what readEvery read of a snapshot: the answers, and apart,
// since two snapshots that answer alike may name other blocks of the
// Store, the SHA-256 of the cache Encode writes.
type reading struct {
	answers string
	cache   [32]byte
}

// readEvery runs every query of s (concurrentQueries) over qs. It asks
// Descends itself of every pair that answers asks of (descendsEach), not
// of one derivation, so that each pair is a call of the Snapshot's API
// beside the merges and spills.
func readEvery(t *testing.T, s *Snapshot, qs querySet) reading {
	t.Helper()
	a := answersBy(t, s, qs.entries, qs.refused, qs.nodes, descendsEach) + fmt.Sprintf("overlay %d bytes\n", s.OverlayBytes()) + contextAnswers(t, s, qs) + fingerprintAnswers(t, s)
	return reading{a, cacheOf(t, s)}
}

// fingerprintAnswers asks OrphanRootFingerprints of s under a seed of its
// own, failing the test unless it gives the fingerprint of each root that
// Orphans lists, once, in ascending order (the main Claude session's
// decision J80 of 2026-12-26), and renders how many it gave, which does not
// depend on the seed.
func fingerprintAnswers(t *testing.T, s *Snapshot) string {
	t.Helper()
	var roots []Root
	for _, o := range s.Orphans() {
		roots = append(roots, o.Root())
	}
	slices.SortFunc(roots, compareRoots)
	roots = slices.Compact(roots)
	seed := maphash.MakeSeed()
	want := make([]uint64, 0, len(roots))
	for _, rt := range roots {
		want = append(want, rt.Fingerprint(seed))
	}
	slices.Sort(want)
	got := s.OrphanRootFingerprints(seed, nil)
	if !slices.Equal(got, want) {
		t.Errorf("OrphanRootFingerprints gives %d fingerprints %x; want those of the %d roots Orphans lists, in order, %x", len(got), got, len(want), want)
	}
	return fmt.Sprintf("orphan root fingerprints %d\n", len(got))
}

// contextAnswers asks the Context form of each query that derives a chain
// (HistoryContext, HeadsContext, HeadSetDigestContext, PresentContext,
// VersionContext and DescendsContext) of every node qs names, with a
// context that never ends, and renders what they give, failing the test
// where one gives other than its form without a context: History of each
// node, its Heads and head-set digest, Present and Version of every id the
// set has or names, and Descends of its last version from each.
func contextAnswers(t *testing.T, s *Snapshot, qs querySet) string {
	t.Helper()
	ctx := context.Background()
	var sb strings.Builder
	ids := func(seq iter.Seq2[VersionView, error]) []format.VersionID {
		var out []format.VersionID
		for v, err := range seq {
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, v.ID)
		}
		return out
	}
	named := namedIDs(qs.entries, qs.refused)
	for _, n := range qs.nodes {
		hist := ids(s.HistoryContext(ctx, n, false))
		if plain := ids(s.History(n, false)); !slices.Equal(hist, plain) {
			t.Errorf("HistoryContext of %x gives %s; History %s", n[:2], labels(hist), labels(plain))
		}
		fmt.Fprintf(&sb, "history context %x: %s\n", n[:2], labels(hist))
		heads, err := s.HeadsContext(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		plainHeads, err := s.Heads(n)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(heads) != fmt.Sprint(plainHeads) {
			t.Errorf("HeadsContext of %x gives %+v; Heads %+v", n[:2], heads, plainHeads)
		}
		digest, err := s.HeadSetDigestContext(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		if plain, err := s.HeadSetDigest(n); err != nil || plain != digest {
			t.Errorf("HeadSetDigestContext of %x gives %x; HeadSetDigest %x, %v", n[:2], digest, plain, err)
		}
		fmt.Fprintf(&sb, "heads context %x: %d, digest %x\n", n[:2], len(heads), digest[:4])
		for _, id := range named {
			p, err := s.PresentContext(ctx, n, id)
			if err != nil {
				t.Fatal(err)
			}
			v, ok, err := s.VersionContext(ctx, n, id)
			if err != nil {
				t.Fatal(err)
			}
			pp, perr := s.Present(n, id)
			pv, pok, verr := s.Version(n, id)
			if perr != nil || verr != nil || pp != p || pok != ok || fmt.Sprint(pv) != fmt.Sprint(v) {
				t.Errorf("of %x, %s: PresentContext %v and VersionContext %v %+v; Present %v and Version %v %+v (%v, %v)", n[:2], lbl(id), p, ok, v, pp, pok, pv, perr, verr)
			}
			if p || ok {
				fmt.Fprintf(&sb, "context of %x, %s: %v %v %+v\n", n[:2], lbl(id), p, ok, v)
			}
		}
		if len(hist) == 0 {
			continue
		}
		top := hist[len(hist)-1]
		for _, x := range hist {
			yes, err := s.DescendsContext(ctx, n, top, x)
			if err != nil {
				t.Fatal(err)
			}
			if plain, err := s.Descends(n, top, x); err != nil || plain != yes {
				t.Errorf("DescendsContext of %x, %s from %s gives %v; Descends %v, %v", n[:2], lbl(top), lbl(x), yes, plain, err)
			}
			if yes {
				fmt.Fprintf(&sb, "descends context %x: %s %s\n", n[:2], lbl(top), lbl(x))
			}
		}
	}
	return sb.String()
}

// cacheOf returns the SHA-256 of the cache s encodes under a fixed key.
func cacheOf(t *testing.T, s *Snapshot) [32]byte {
	t.Helper()
	var b bytes.Buffer
	if err := s.Encode(&b, CacheKey{StoreGen: [16]byte{0x43}, StoreLen: 1 << 40}); err != nil {
		t.Errorf("Encode: %v", err)
	}
	return sha256.Sum256(b.Bytes())
}

// wantReading fails the test unless got answers as want does and, when
// cache is set, encodes as want does.
func wantReading(t *testing.T, what string, got, want reading, cache bool) {
	t.Helper()
	if got.answers != want.answers {
		t.Errorf("%s: %s", what, firstDiff(got.answers, want.answers))
	} else if cache && got.cache != want.cache {
		t.Errorf("%s: Encode wrote other bytes", what)
	}
}

// TestSnapshotConcurrentQueries runs every query of a snapshot's API
// (concurrentQueries, asked of every id, name and path of the set, as
// answers asks them) from several goroutines at once, while others merge
// from that snapshot and from one merged from it, spill, and query what
// they make: M2 design 3.2 says "A Snapshot is immutable and safe for
// concurrent use", and the slice 4 plan says "The queries run outside the
// gate", beside the engine's merges and spills. One goroutine, as the
// gate, makes every spill, since the Store's Append calls never overlap,
// and each snapshot it makes is queried while it goes on from it; merges
// that do not spill run beside it. Under the race detector, a query, a
// merge or a spill that writes what another goroutine reads fails it; and
// every reading must equal the one the same work gives alone. The
// snapshots are the Builder's of a random set, and wide sets' merged in
// steps, with rows in the Store and in the overlay, one decoded from its
// cache; and the Builder's of crowdedSet, which those sets never make: a
// page of the column of places of chunk rows (more than chunkChain rows of
// one chunk id), a node past the bound on the names memory keeps
// (nfUnlisted), and a second page of the name arena (over 64 KiB of
// names), which its writers' merges change too, as the round checks
// (finding tests/tests/concurrent-queries-race-reach). It also fails
// unless concurrentQueries names each exported method of the Snapshot but
// Spill, and nothing else. Finding
// concurrency/concurrent-queries-test-covers-six-queries: it ran six
// queries, and beside no merge or spill. What the race detector sees is
// bounded: memStore takes one mutex in each of Read, Append and Scan, and
// Go's mutex tells the detector that each unlock happens before the next
// lock, so the goroutines are ordered at every Store call they make, and
// two accesses on either side of such a call are reported only in the
// interleavings that leave no call of the Store between them, which a run
// may not happen to take [judgement]; and the gate keeps spills from
// running at once, as the engine does.
// Break it by: in Snapshot.Heads, record the node asked in a field of the
// Snapshot, and run the test with -race; or count the calls of
// Snapshot.LosingFolders in a field of the Snapshot, likewise; or, in
// sparseTable.set, write in place a page the table does not own, so that
// a merge changes the places of the snapshot it came from, which only the
// crowded set's round meets.
func TestSnapshotConcurrentQueries(t *testing.T) {
	var api []string
	for i := range reflect.TypeFor[*Snapshot]().NumMethod() {
		if m := reflect.TypeFor[*Snapshot]().Method(i); m.Name != "Spill" {
			api = append(api, m.Name)
		}
	}
	if !slices.Equal(api, concurrentQueries) {
		t.Fatalf("the Snapshot's queries are %q; concurrentQueries, which readEvery runs, names %q", api, concurrentQueries)
	}

	// The snapshot the test queried before, from eight goroutines: the
	// Builder's of randomSet(3). The writers merge randomSet(4)'s records
	// under both sets' refused versions, and then go back to randomSet(3)'s
	// alone.
	t.Run("the Builder's snapshot", func(t *testing.T) {
		entries, refused3, nodes := randomSet(3)
		more, refused, _ := randomSet(4)
		maps.Copy(refused, refused3)
		base := build(t, refused3, entries...)
		r := rand.New(rand.NewPCG(3, 0xc0))
		release := map[Root]bool{{Node: nid(2), Missing: nid(3)}: true}
		in := roundInputs(r, more, refused, nil, refused3, release, sid(2))
		queryRound(t, querySet{slices.Concat(entries, more), refused, nodes}, base, in, 8)
	})
	t.Run("a crowded set", func(t *testing.T) {
		entries, more, nodes := crowdedSet()
		base := build(t, nil, entries...)
		after, _, err := Merge(base, Input{Add: more})
		if err != nil {
			t.Fatal(err)
		}
		c0, c1 := crowding(base), crowding(after)
		t.Logf("crowdedSet: the snapshot has %+v, and with the writers' records merged %+v", c0, c1)
		if c0.pages == 0 || c0.unlisted == 0 || c0.arena < 2 || c1.places == c0.places || c1.unlisted == 0 || c1.arena < 2 || c1.names == c0.names {
			t.Fatalf("crowdedSet: the snapshot has %+v, and with the writers' records merged %+v; want a page of chunk places, a node marked nfUnlisted and two pages of names in each, and other places and more names after", c0, c1)
		}
		r := rand.New(rand.NewPCG(5, 0xc0))
		in := roundInputs(r, more, nil, nil, nil, nil, sid(5))
		queryRound(t, querySet{slices.Concat(entries, more), nil, nodes}, base, in, 3)
	})
	for seed := range uint64(2) {
		t.Run(fmt.Sprint("wide set ", seed), func(t *testing.T) {
			entries, refused, release, nodes := wideSet(seed)
			r := rand.New(rand.NewPCG(seed, 0xc0))
			order := slices.Clone(entries)
			r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
			cut := len(order) * 2 / 5
			u := newRunner(t, spillNever, seed)
			u.merge(step{add: order[:cut/2], refused: refused, release: release})
			u.s = u.spill(u.s)
			u.merge(step{add: order[cut/2 : cut], refused: refused, release: release})
			if seed == 1 {
				u.s = u.roundTrip(u.s)
			}
			in := roundInputs(r, order[cut:], refused, release, sub(r, refused), sub(r, release), sid(3), sid(8))
			queryRound(t, querySet{entries, refused, nodes}, u.s, in, 3)
		})
	}
}

// crowdedSet returns the records of a snapshot that holds what the other
// query sets of TestSnapshotConcurrentQueries do not, and the records its
// writers merge, which change each of the three: the column of places of
// chunk rows, with more than chunkChain files of one chunk (14 put, then 4
// more put and 3 edited to content of their own); a node past the bound on
// the names memory keeps, a file whose put names maxNodeNames + 2 ids that
// no record has (then an edit of it, naming 3 more); and more than one
// page of the name arena, with 70 files of names of 1,000 bytes (then 10
// more, and 6 of them renamed). It also returns every node the records
// name.
func crowdedSet() (entries, more []Entry, nodes []format.NodeID) {
	dir, u := nid(0x50), nid(0x52)
	same := inline("crowded same", 7)
	entries = append(entries, in(folderPut("cr-dir", dir, root, "crowded", 1), 1, 0))
	nodes = append(nodes, dir, u)
	sameNode := func(i int) format.NodeID { return format.NodeID{0x4e, 0x51, byte(i)} }
	longNode := func(i int) format.NodeID { return format.NodeID{0x4e, 0x53, byte(i)} }
	longName := func(i, gen int) string { return fmt.Sprintf("%03d %d %s", i, gen, strings.Repeat("n", 990)) }
	for i := range 14 {
		entries = append(entries, in(filePut(fmt.Sprint("cr-same", i), sameNode(i), dir, fmt.Sprint("same ", i), 2, same), 1, 1+i))
		nodes = append(nodes, sameNode(i))
	}
	absent := make([]string, maxNodeNames+2)
	for i := range absent {
		absent[i] = fmt.Sprint("cr-absent", i)
	}
	entries = append(entries, in(filePut("cr-u0", u, dir, "unlisted", 2, inline("cr-u0", 3), absent...), 2, 0))
	for i := range 70 {
		entries = append(entries, in(filePut(fmt.Sprint("cr-long", i), longNode(i), dir, longName(i, 0), 3, inline(fmt.Sprint("cr-long", i), 3)), 3, i))
		nodes = append(nodes, longNode(i))
	}
	// The writers' records, interleaved so that each quarter roundInputs
	// cuts holds records of each kind.
	for i := range 10 {
		var es []Entry
		if i < 4 {
			n := sameNode(14 + i)
			es = append(es, in(filePut(fmt.Sprint("cr-same", 14+i), n, dir, fmt.Sprint("same ", 14+i), 4, same), 4, i))
			nodes = append(nodes, n)
		}
		if i < 3 {
			es = append(es, in(filePut(fmt.Sprint("cr-same-edit", i), sameNode(i), dir, fmt.Sprint("same ", i), 5, inline(fmt.Sprint("cr-same-edit", i), 7), fmt.Sprint("cr-same", i)), 5, i))
		}
		if i == 2 {
			es = append(es, in(filePut("cr-u1", u, dir, "unlisted", 5, inline("cr-u1", 3), "cr-u0", "cr-absent-more0", "cr-absent-more1", "cr-absent-more2"), 5, 3))
		}
		n := longNode(70 + i)
		es = append(es, in(filePut(fmt.Sprint("cr-long", 70+i), n, dir, longName(70+i, 0), 6, inline(fmt.Sprint("cr-long", 70+i), 3)), 6, i))
		nodes = append(nodes, n)
		if i < 6 {
			es = append(es, in(move(fmt.Sprint("cr-long-move", i), longNode(i), dir, longName(i, 1), 6, fmt.Sprint("cr-long", i)), 6, 10+i))
		}
		more = append(more, es...)
	}
	return entries, more, nodes
}

// crowded is what crowding counts of a snapshot.
type crowded struct {
	pages, places int // pages of the column of places, and chunk rows with a place
	unlisted      int // nodes marked nfUnlisted
	arena, names  int // pages of the name arena, and the bytes its last uses
}

// crowding counts what crowdedSet is to put in a snapshot.
func crowding(s *Snapshot) crowded {
	c := crowded{pages: s.cplace.made(), arena: len(s.names.pages), names: int(s.names.used)}
	for r := range s.chunks.len() {
		if s.placeOf(r) != 0 {
			c.places++
		}
	}
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		if s.nodes.at(r).flags&nfUnlisted != 0 {
			c.unlisted++
		}
	}
	return c
}

// roundInputs returns queryRound's inputs: entries cut in four, each
// under refused and release, the last shuffled; a removal of the segments
// gone; and an input that adds nothing and changes the maps to refused2
// and release2.
func roundInputs(r *rand.Rand, entries []Entry, refused map[format.VersionID]Refused, release map[Root]bool,
	refused2 map[format.VersionID]Refused, release2 map[Root]bool, gone ...wire.ObjectID) [6]Input {
	var in [6]Input
	for i := range 4 {
		lo, hi := len(entries)*i/4, len(entries)*(i+1)/4
		in[i] = Input{Add: slices.Clone(entries[lo:hi]), Refused: refused, Release: release}
	}
	r.Shuffle(len(in[3].Add), func(i, j int) { in[3].Add[i], in[3].Add[j] = in[3].Add[j], in[3].Add[i] })
	in[4] = Input{Remove: gone, Refused: refused, Release: release}
	in[5] = Input{Refused: refused2, Release: release2}
	return in
}

// queryRound is one round of TestSnapshotConcurrentQueries over base, with
// roundInputs' in. in[0] makes a, a snapshot merged from base, which claims
// the tail pages of the overlay and the name arena that base shares with
// it. Then, at once: readers goroutines query base, and as many query a;
// one goroutine, the gate, merges from a with spills between, spills base
// and merges from what that makes, and spills a, while another goroutine
// queries each snapshot it makes; and other goroutines merge from base,
// whose merges copy the tails a claimed, and from a, and query what they
// make. Afterwards each reading is compared with the same work done alone.
func queryRound(t *testing.T, qs querySet, base *Snapshot, in [6]Input, readers int) {
	t.Helper()
	a, _, err := Merge(base, in[0])
	if err != nil {
		t.Fatal(err)
	}
	add1, add2, add3, rm, mapsOnly := &in[1], &in[2], &in[3], &in[4], &in[5]
	all := Input{Add: slices.Concat(add1.Add, add2.Add, add3.Add), Refused: add3.Refused, Release: add3.Release}
	// A job is a writer's calls from a snapshot: a merge of each input, and
	// a spill for each nil.
	type job struct {
		from *Snapshot
		ins  []*Input
	}
	gate := []job{{a, []*Input{add1, nil, add2, rm, nil}}, {base, []*Input{nil, add1}}, {a, []*Input{nil}}}
	merges := []job{{base, []*Input{&all}}, {a, []*Input{add3}}, {a, []*Input{rm}}, {base, []*Input{mapsOnly}}, {a, []*Input{mapsOnly, add2}}}
	apply := func(x *Snapshot, in *Input) (*Snapshot, error) {
		if in == nil {
			return x.Spill()
		}
		y, _, err := Merge(x, *in)
		return y, err
	}

	from := [2]*Snapshot{base, a}
	names := [2]string{"the first snapshot", "the snapshot merged from it"}
	want := [2]reading{readEvery(t, base, qs), readEvery(t, a, qs)}
	got := [2][]reading{make([]reading, readers), make([]reading, readers)}
	var made []*Snapshot // the gate's snapshots, in order
	steps := 0
	for _, j := range gate {
		steps += len(j.ins)
	}
	madeRead := make([]reading, steps)
	mergedRead := make([]reading, len(merges))
	// An unexpected error in a goroutine fails the test there, and a reader
	// that calls t.Fatal through answers stops only its own goroutine.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for k := range from {
		for i := range readers {
			wg.Go(func() {
				<-start
				got[k][i] = readEvery(t, from[k], qs)
			})
		}
	}
	for i, j := range merges {
		wg.Go(func() {
			<-start
			x := j.from
			for _, in := range j.ins {
				var err error
				if x, err = apply(x, in); err != nil {
					t.Errorf("merge %d: %v", i, err)
					return
				}
			}
			mergedRead[i] = readEvery(t, x, qs)
		})
	}
	wg.Go(func() {
		<-start
		for i, j := range gate {
			x := j.from
			for _, in := range j.ins {
				var err error
				if x, err = apply(x, in); err != nil {
					t.Errorf("the gate's job %d: %v", i, err)
					return
				}
				k, y := len(made), x
				made = append(made, y)
				wg.Go(func() { madeRead[k] = readEvery(t, y, qs) })
			}
		}
	})
	close(start)
	wg.Wait()
	if len(made) != steps {
		t.Fatalf("the gate made %d snapshots, want %d", len(made), steps)
	}

	for k, s := range from {
		for i, r := range got[k] {
			wantReading(t, fmt.Sprintf("reader %d of %s, beside merges and spills", i, names[k]), r, want[k], true)
		}
		wantReading(t, names[k]+", read again afterwards", readEvery(t, s, qs), want[k], true)
	}
	// The same work alone. The gate's spills append to the Store again, so
	// what it makes alone must answer as before and may encode otherwise;
	// each snapshot it made must encode now as it did while it went on.
	k := 0
	for i, j := range gate {
		x := j.from
		for _, in := range j.ins {
			if x, err = apply(x, in); err != nil {
				t.Fatalf("the gate's job %d alone: %v", i, err)
			}
			what := fmt.Sprintf("the gate's snapshot %d (job %d), read while it went on from it", k, i)
			wantReading(t, what, madeRead[k], readEvery(t, x, qs), false)
			if madeRead[k].cache != cacheOf(t, made[k]) {
				t.Errorf("%s: Encode wrote other bytes than it does afterwards", what)
			}
			k++
		}
	}
	// A removal's Scan also meets the blocks other snapshots appended,
	// which may derive a node again for nothing (merger.findAffected), so
	// what a removal makes may encode otherwise.
	for i, j := range merges {
		x := j.from
		for _, in := range j.ins {
			if x, err = apply(x, in); err != nil {
				t.Fatalf("merge %d alone: %v", i, err)
			}
		}
		scans := slices.ContainsFunc(j.ins, func(in *Input) bool { return in != nil && len(in.Remove) > 0 })
		wantReading(t, fmt.Sprintf("merge %d, beside the others", i), mergedRead[i], readEvery(t, x, qs), !scans)
	}
}
