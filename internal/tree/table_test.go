// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"crypto/sha256"
	"encoding/binary"
	"hash/maphash"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestTableCopyOnWrite checks the copy on write of layout 2.1 and 4: a
// forked table shares every page until it changes one, a change never
// reaches the table it was forked from, a call copies a page once and then
// changes it in place, and rows added to a fork stay out of the original.
// Break it by: in table.mut, change a page in place even when the table
// does not own it.
func TestTableCopyOnWrite(t *testing.T) {
	var a table[uint64]
	for i := range 3000 {
		a.add(uint64(i))
	}
	b := a.fork()
	*b.mut(5) = 99
	first := b.pages[0]
	*b.mut(6) = 98
	if b.pages[0] != first {
		t.Error("a second change to one page in one call copied the page again")
	}
	if *a.at(5) != 5 || *a.at(6) != 6 {
		t.Errorf("the original changed: %d, %d", *a.at(5), *a.at(6))
	}
	if *b.at(5) != 99 || *b.at(6) != 98 {
		t.Errorf("the fork did not change: %d, %d", *b.at(5), *b.at(6))
	}
	if a.pages[1] != b.pages[1] || a.pages[2] != b.pages[2] {
		t.Error("pages the fork did not change were copied")
	}
	b.add(7)
	if a.len() != 3000 || b.len() != 3001 || *b.at(3000) != 7 {
		t.Errorf("lengths %d and %d after adding to the fork", a.len(), b.len())
	}
	c := b.fork()
	*c.mut(2999) = 1
	if *b.at(2999) != 2999 || *a.at(2999) != 2999 || *c.at(2999) != 1 {
		t.Error("a fork of a fork changed its parent")
	}
}

// TestSparseTableCopyOnWrite checks the sparse column that keeps the chunk
// rows' places (Snapshot.cplace; finding hostile/chunk-index-equal-ids):
// a row of a missing page, or past the last, reads 0, and setting one to 0
// makes no page; a page is made only for a row set to another value; a
// forked column shares every page until it changes one, a change never
// reaches the column it was forked from, and a call copies a page once.
// Break it by: in sparseTable.set, change a page in place even when the
// column does not own it.
func TestSparseTableCopyOnWrite(t *testing.T) {
	var a sparseTable
	a.set(5000, 0)
	if a.made() != 0 || a.get(5000) != 0 || a.get(1<<30) != 0 {
		t.Fatalf("an empty column made %d pages or read a value", a.made())
	}
	a.set(5, 7)
	a.set(3000, 9)
	if a.made() != 2 || a.get(5) != 7 || a.get(3000) != 9 || a.get(6) != 0 || a.get(1500) != 0 {
		t.Fatalf("after two values: %d pages, values %d %d %d %d", a.made(), a.get(5), a.get(3000), a.get(6), a.get(1500))
	}
	b := a.fork()
	b.set(5, 8)
	first := b.pages[0]
	b.set(6, 1)
	if b.pages[0] != first {
		t.Error("a second change to one page in one call copied the page again")
	}
	b.set(1500, 4)
	if a.get(5) != 7 || a.get(6) != 0 || a.get(1500) != 0 || a.made() != 2 {
		t.Errorf("the original changed: %d %d %d, %d pages", a.get(5), a.get(6), a.get(1500), a.made())
	}
	if b.get(5) != 8 || b.get(6) != 1 || b.get(1500) != 4 || b.get(3000) != 9 {
		t.Errorf("the fork reads %d %d %d %d", b.get(5), b.get(6), b.get(1500), b.get(3000))
	}
	if a.pages[2] != b.pages[2] {
		t.Error("a page the fork did not change was copied")
	}
}

// TestHashIndex checks the hash indexes of layout 2.2: every row inserted
// is found, rows that share an id are all found (condition LR-11), removing
// a row keeps every other row's probe chain whole (condition LR-11), pages
// grow as they fill, and changes to a forked index never reach the index it
// was forked from. It runs with well-spread hashes and with hashes that
// all fall in one page and pile up.
// Break it by: in hashIndex.remove, empty the removed slot without moving
// later slots back.
func TestHashIndex(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rows, keys uint32 // rows keys and up share a key with a row below
		hash       func(key uint32) uint64
	}{
		{"spread", 20000, 15000, func(k uint32) uint64 { return hashBytes(binary.BigEndian.AppendUint32(nil, k)) }},
		{"piled up", 3000, 2000, func(k uint32) uint64 { return uint64(k % 50) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyOf := func(r uint32) uint32 { return r % tc.keys }
			hashOf := func(r uint32) uint64 { return tc.hash(keyOf(r)) }
			var x hashIndex
			for r := range tc.rows {
				x.insert(hashOf(r), r, hashOf)
			}
			lookup := func(x *hashIndex, key uint32) []uint32 {
				var out []uint32
				x.each(tc.hash(key), func(r uint32) bool {
					if keyOf(r) == key {
						out = append(out, r)
					}
					return true
				})
				slices.Sort(out)
				return out
			}
			want := func(key uint32, removed func(uint32) bool) []uint32 {
				var out []uint32
				for _, r := range []uint32{key, key + tc.keys} {
					if r < tc.rows && !removed(r) {
						out = append(out, r)
					}
				}
				return out
			}
			none := func(uint32) bool { return false }
			third := func(r uint32) bool { return r%3 == 0 }
			y := x.fork()
			for r := range tc.rows {
				if third(r) && !y.remove(hashOf(r), r, hashOf) {
					t.Fatalf("remove(%d) found nothing", r)
				}
			}
			if y.remove(hashOf(3), 3, hashOf) {
				t.Error("a second remove of one row found it again")
			}
			for key := range tc.keys {
				if got := lookup(&x, key); !slices.Equal(got, want(key, none)) {
					t.Fatalf("original, key %d: got rows %v, want %v", key, got, want(key, none))
				}
				if got := lookup(&y, key); !slices.Equal(got, want(key, third)) {
					t.Fatalf("after removals, key %d: got rows %v, want %v", key, got, want(key, third))
				}
			}
		})
	}
}

// TestArenaOlderSnapshotCopiesTail checks the name arena of layout 2.2 and
// 4: every name comes back as stored, and an arena forked from an older
// snapshot copies the shared tail page rather than writing where a newer
// snapshot's arena wrote.
// Break it by: in arena.add, write in place without the compare-and-swap
// of the page's high-water mark.
func TestArenaOlderSnapshotCopiesTail(t *testing.T) {
	var a arena
	x := a.add("first")
	newer := a.fork()
	y := newer.add("newer")
	older := a.fork()
	z := older.add("older")
	if newer.get(y) != "newer" || older.get(z) != "older" {
		t.Errorf("got %q and %q, want newer and older", newer.get(y), older.get(z))
	}
	for _, ar := range []*arena{&a, &newer, &older} {
		if ar.get(x) != "first" {
			t.Errorf("got %q, want first", ar.get(x))
		}
	}

	var big arena
	names := make(map[uint32]string)
	for i := range 10000 {
		s := strings.Repeat(string(rune('a'+i%26)), i%maxName+1)
		names[big.add(s)] = s
	}
	if len(big.pages) < 2 {
		t.Fatalf("%d pages, want several", len(big.pages))
	}
	for off, s := range names {
		if big.get(off) != s {
			t.Fatalf("name at %#x: got %d bytes, want %d", off, len(big.get(off)), len(s))
		}
	}
}

// TestBloomProbesFromIDs checks the Bloom filter of layout 2.2: it never
// answers "absent" for an id it holds, rules out most ids it does not
// hold, and gives the same answers whatever the per-process seed of the
// hash indexes, so a filter saved in the cache answers the same after a
// restart (condition LR-8); the test switches that seed, as a new process
// would. A filter built for no id answers "absent" until an id is added,
// and "maybe" after.
// Break it by: in bloom.probes, take the page and block from hashBytes of
// the id, which uses the per-process seed.
func TestBloomProbesFromIDs(t *testing.T) {
	idOf := func(i int) format.VersionID { return sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i))) }
	f := newBloom(20000)
	for i := range 10000 {
		id := idOf(i)
		f.add(&id)
	}
	saved := idxSeed
	idxSeed = maphash.MakeSeed()
	defer func() { idxSeed = saved }()
	g := newBloom(20000)
	for i := range 10000 {
		id := idOf(i)
		g.add(&id)
	}
	for p := range f.pages {
		if !slices.Equal(f.pages[p], g.pages[p]) {
			t.Fatalf("page %d differs under another seed", p)
		}
	}
	for i := range 10000 {
		if id := idOf(i); !f.mayContain(&id) {
			t.Fatalf("id %d added but answered absent", i)
		}
	}
	maybes := 0
	for i := 10000; i < 110000; i++ {
		if id := idOf(i); f.mayContain(&id) {
			maybes++
		}
	}
	if maybes > 1000 {
		t.Errorf("%d of 100,000 absent ids answered maybe; want under 1%%", maybes)
	}

	empty := newBloom(0)
	id := idOf(1)
	if empty.mayContain(&id) {
		t.Error("an empty filter answered maybe")
	}
	empty.add(&id)
	if other := idOf(2); !empty.mayContain(&id) || !empty.mayContain(&other) {
		t.Error("a filter built for no id answered absent after an add")
	}
}
