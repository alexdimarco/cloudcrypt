// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// Tests of twins: two entries with one version id and one Home but other
// content or times. No decoded record set holds a twin, since a version id
// is its record's SHA-256 (F-129) and a Home is one record of one segment,
// but checkEntry accepts each entry, and step 1 keeps the copy that
// holderCompare orders first (F-199). Since cuts 1 and 5 of layout section
// 8, whatever reads a head's content row from its block (Heads, Chunk, the
// fast path's group check, Spill's choice of a head's block) must take that
// copy too (finding
// cuts-equivalence/equivalence/content-row-first-match-same-home).

// twinOf returns e, a version or a discard, with a written time 1 later
// and, for a put, another modified time, and, for a file's, content of its
// own made from label: one version id and one Home with e, which
// holderCompare orders after e, so that step 1 keeps e.
func twinOf(e Entry, label string) Entry {
	w := e
	w.Written++
	if e.Kind == format.KindPut {
		w.Modified += 7
		if e.NodeKind == format.NodeFile {
			w.Size = 5
			w.Chunks = []format.ChunkRef{{Location: format.InlineHere, ChunkID: cid(label), PlainLen: 5}}
		}
	}
	return w
}

// contentAnswers renders what s answers of node n's content: its heads,
// with their chunk lists and modified times, Chunk of each of chunks, and
// Version of id, an error among them.
func contentAnswers(s *Snapshot, n format.NodeID, id format.VersionID, chunks ...format.ChunkID) string {
	var sb strings.Builder
	hs, err := s.Heads(n)
	fmt.Fprintf(&sb, "heads, error %v\n", err)
	for _, h := range hs {
		fmt.Fprintf(&sb, "  %+v\n", h)
	}
	for _, c := range chunks {
		l, ok, err := s.Chunk(c)
		fmt.Fprintf(&sb, "chunk %x: %+v %v, error %v\n", c[:4], l, ok, err)
	}
	v, ok, err := s.Version(n, id)
	fmt.Fprintf(&sb, "version %s: %+v %v, error %v\n", lbl(id), v, ok, err)
	return sb.String()
}

// TestTwinsAnswerAsTheKeptCopy checks that two entries with one version
// id and one Home but other content answer as the copy step 1 keeps
// (holderCompare, here the one written first) alone does, whatever order
// they come in and however they are merged. Put x1, beside a sibling head
// q, and a twin of other content, size and times, or of other written and
// modified times only, merged in one call in both orders, by the Builder
// in both orders, and in two calls in both orders, each then spilled and
// encoded and decoded, answer every query (everything), the twin's chunk
// asked too, as the fresh merge of the set without the twin does; and so
// does each after a later merge of an edit of q with x1's content, whose
// group check reads x1's whole chunk list from its block
// (rowSet.loadPrefixed). With 2,100 versions of the node between x1 and its
// twin in one call, Spill puts the two in different blocks of the node,
// and Heads, Chunk and Version answer as without the twin before and after
// it and after a round trip (Snapshot.movedHeads). Finding
// cuts-equivalence/equivalence/content-row-first-match-same-home.
// Rules: F-199.
// Break it by: in blockReads.content, return the block's first put row
// with the head's version id and Home; or, in Snapshot.movedHeads, send a
// head to the block of the first such row of the node's spilled rows.
func TestTwinsAnswerAsTheKeptCopy(t *testing.T) {
	A := nid(0x38)
	nodes := []format.NodeID{A}
	p := in(filePut("twins p", A, root, "a", 1, inline("twins 1", 3)), 1, 0)
	q := in(filePut("twins q", A, root, "a", 6, inline("twins 4", 3), "twins p"), 3, 0)
	x1 := in(filePut("twins x", A, root, "a", 5, inline("twins 2", 3), "twins p"), 2, 0)
	content := twinOf(x1, "twins 3")
	times := x1 // other written and modified times only
	times.Written, times.Modified = 9, 999
	// z, an edit of q with x1's content: in the merge of z the fast path's
	// group check finds z's chunk list and x1's equal on the prefixes
	// memory keeps, and reads x1's whole list from its block.
	z := in(filePut("twins z", A, root, "a", 7, inline("twins 2", 3), "twins q"), 4, 0)
	for _, c := range []struct {
		name string
		twin Entry
	}{{"other content", content}, {"other times", times}} {
		set := []Entry{p, q, x1}
		asked := append(slices.Clone(set), c.twin)
		want := everything(t, fresh(t, set, nil, nil), asked, nodes)
		wantLater := everything(t, fresh(t, append(slices.Clone(set), z), nil, nil), append(slices.Clone(asked), z), nodes)
		for _, way := range []struct {
			name    string
			calls   [][]Entry
			builder bool
		}{
			{"one merge, the twin last", [][]Entry{{p, q, x1, c.twin}}, false},
			{"one merge, the twin first", [][]Entry{{p, q, c.twin, x1}}, false},
			{"the Builder, the twin last", [][]Entry{{p, q, x1, c.twin}}, true},
			{"the Builder, the twin first", [][]Entry{{p, q, c.twin, x1}}, true},
			{"two merges, the twin last", [][]Entry{{p, q, x1}, {c.twin}}, false},
			{"two merges, the twin first", [][]Entry{{p, q, c.twin}, {x1}}, false},
		} {
			t.Run(c.name+", "+way.name, func(t *testing.T) {
				st := newMemStore()
				var s *Snapshot
				var err error
				if way.builder {
					b := NewBuilder(st)
					if err := b.Add(way.calls[0]); err != nil {
						t.Fatal(err)
					}
					if s, err = b.Finish(nil, nil); err != nil {
						t.Fatal(err)
					}
				} else {
					s = Empty(st)
					for _, add := range way.calls {
						if s, _, err = Merge(s, Input{Add: add}); err != nil {
							t.Fatal(err)
						}
					}
				}
				sp, err := s.Spill()
				if err != nil {
					t.Fatal(err)
				}
				var buf bytes.Buffer
				if err := sp.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
					t.Fatal(err)
				}
				decoded, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
				if err != nil {
					t.Fatal(err)
				}
				for _, at := range []struct {
					name string
					s    *Snapshot
				}{{"merged", s}, {"spilled", sp}, {"decoded", decoded}} {
					if got := everything(t, at.s, asked, nodes); got != want {
						t.Errorf("%s: answers otherwise than the fresh merge without the twin: %s", at.name, firstDiff(got, want))
					}
					later, _, err := Merge(at.s, Input{Add: []Entry{z}})
					if err != nil {
						t.Errorf("%s: the merge of an edit with x1's content: %v", at.name, err)
						continue
					}
					if got := everything(t, later, append(slices.Clone(asked), z), nodes); got != wantLater {
						t.Errorf("%s, then the edit: answers otherwise than the fresh merge without the twin: %s", at.name, firstDiff(got, wantLater))
					}
				}
			})
		}
	}

	t.Run("2,100 versions between the copies", func(t *testing.T) {
		B := nid(0x39)
		var chain []Entry
		for k := range 2100 {
			var bases []string
			if k > 0 {
				bases = []string{fmt.Sprint("twins m", k-1)}
			}
			chain = append(chain, in(filePut(fmt.Sprint("twins m", k), B, root, "b", int64(10+k), inline(fmt.Sprint("twins m", k), 3), bases...), byte(1+k%200), k/200))
		}
		y1 := in(filePut("twins y", B, root, "b", 5000, inline("twins y1", 3), "twins m2099"), 201, 0)
		y2 := twinOf(y1, "twins y2")
		chunks := []format.ChunkID{cid("twins y1"), cid("twins y2")}
		want := contentAnswers(fresh(t, append(slices.Clone(chain), y1), nil, nil), B, y1.Version, chunks...)
		for _, c := range []struct {
			name string
			add  []Entry
		}{
			{"the kept copy first", append(append([]Entry{y1}, chain...), y2)},
			{"the twin first", append(append([]Entry{y2}, chain...), y1)},
		} {
			st := newMemStore()
			s, _, err := Merge(Empty(st), Input{Add: c.add})
			if err != nil {
				t.Fatal(err)
			}
			if s.ov.blocks.len() < 3 {
				t.Fatalf("%s: the merge put %d blocks in the overlay, want 3", c.name, s.ov.blocks.len())
			}
			sp, err := s.Spill()
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := sp.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
				t.Fatal(err)
			}
			decoded, _, err := Decode(bytes.NewReader(buf.Bytes()), int64(buf.Len()), st)
			if err != nil {
				t.Fatal(err)
			}
			for _, at := range []struct {
				name string
				s    *Snapshot
			}{{"merged", s}, {"spilled", sp}, {"decoded", decoded}} {
				if got := contentAnswers(at.s, B, y1.Version, chunks...); got != want {
					t.Errorf("%s, %s: answers\n%s\nwant, as the fresh merge without the twin:\n%s", c.name, at.name, got, want)
				}
			}
		}
	})
}

// TestMergeTwinsAnswerAsTheirEntry checks that twins (twinOf) of about one
// entry in five of each wide set, which no decoded record set holds but
// checkEntry accepts, change no answer, since step 1 keeps the entry
// (F-199): each set, its twins with it, fed to the Builder shuffled with
// copies sent again, and to Merge as a shuffled partition the three ways
// of layout 3.5, answers every query, the twins' chunks asked too, as the
// fresh merge of the set without them does (finding
// cuts-equivalence/equivalence/content-row-first-match-same-home). The
// twins are drawn from a random stream of their own, so the other property
// tests' sets and orders are as they were.
// Rules: F-199.
// Break it by: in blockReads.content, return the block's first put row
// with the head's version id and Home.
func TestMergeTwinsAnswerAsTheirEntry(t *testing.T) {
	for seed := range uint64(8) {
		entries, refused, release, nodes := wideSet(seed)
		r := rand.New(rand.NewPCG(seed, 59))
		asked := slices.Clone(entries)
		for _, e := range entries {
			if (isVersionKind(e.Kind) || e.Kind == format.KindDiscard) && r.IntN(5) == 0 {
				asked = append(asked, twinOf(e, "twin of "+lbl(e.Version)))
			}
		}
		want := answers(t, fresh(t, entries, refused, release), asked, refused, nodes)
		feed := shuffled(r, asked)
		b := NewBuilder(newMemStore())
		if err := b.Add(feed); err != nil {
			t.Fatalf("Add: %v", err)
		}
		s, err := b.Finish(refused, release)
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		if got := answers(t, s, asked, refused, nodes); got != want {
			t.Fatalf("seed %d, the Builder: %s", seed, firstDiff(got, want))
		}
		for mode, name := range modeNames {
			u := newRunner(t, mode, seed)
			steps := partition(u.r, feed, 7)
			for i := range steps {
				steps[i].refused, steps[i].release = refused, release
			}
			for _, st := range steps {
				u.merge(st)
			}
			if got := answers(t, u.s, asked, refused, nodes); got != want {
				t.Fatalf("seed %d, merged %s: %s", seed, name, firstDiff(got, want))
			}
		}
	}
}
