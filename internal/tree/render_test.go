// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
)

// TestStatListCollides checks the queries over rendered names (M2 design
// 3.2, layout 2.2): Stat finds a shown node by its rendered path exactly,
// a suffixed name, a node under Recovered and Recovered's own lengthened
// name included, and finds nothing at a stored name a suffix replaced, in
// another letter case, through a file, at a waiting or deleted node, or at
// Recovered itself, which has no node id; List and ListRecovered give a
// folder's shown children in byte order of rendered name; Collides says
// whether a name's collision key equals that of a name shown in a folder:
// a stored name kept, any member of its group, a suffixed name in any
// letter case, and in the root Recovered's name while it shows.
// Break it by: in Snapshot.matches, leave out the children whose rendered
// names carry a suffix.
func TestStatListCollides(t *testing.T) {
	Docs, a, b, Sub, x := nid(1), nid(2), nid(3), nid(4), nid(5)
	top, s1, rec, o, d := nid(6), nid(7), nid(8), nid(9), nid(10)
	entries := []Entry{
		folderPut("docs", Docs, root, "Docs", 1),
		filePut("a", a, Docs, "a.txt", 1, inline("a", 1)),
		filePut("b", b, Docs, "A.TXT", 2, inline("b", 1)),
		folderPut("sub", Sub, Docs, "Sub", 1),
		filePut("x", x, Sub, "x", 1, inline("x", 1)),
		filePut("top", top, root, "top.txt", 1, inline("top", 1)),
		filePut("s1", s1, s1, "s.txt", 1, inline("s1", 1)),
		filePut("rec", rec, root, "recovered", 1, inline("rec", 1)),
		filePut("o", o, nid(99), "o.txt", 1, inline("o", 1)),
		filePut("d0", d, root, "d.txt", 1, inline("d0", 1)),
		del("d1", d, 2, "d0"),
	}
	bSuffixed := "A (" + hexN(b, 8) + ").TXT"
	buildEach(t, nil, entries, func(t *testing.T, s *Snapshot) {
		stats := map[string]format.NodeID{
			"/Docs/a.txt":                         a,
			"Docs/a.txt":                          a,
			"/Docs/" + bSuffixed:                  b,
			"/Docs/Sub":                           Sub,
			"/Docs/Sub/x":                         x,
			"/top.txt":                            top,
			"/recovered":                          rec,
			"/Recovered (CloudCrypt)/s.txt":       s1,
			"/Docs/A.TXT":                         {},
			"/Docs/" + strings.ToLower(bSuffixed): {},
			"/docs/a.txt":                         {},
			"/top.txt/x":                          {},
			"/Recovered/s.txt":                    {},
			"/Recovered (CloudCrypt)":             {},
			"/o.txt":                              {},
			"/d.txt":                              {},
			"/":                                   {},
			"":                                    {},
			"//Docs":                              {},
			"/Docs/":                              {},
		}
		for path, want := range stats {
			v, ok := s.Stat(path)
			if ok != (want != format.NodeID{}) || ok && v.ID != want {
				t.Errorf("Stat(%q): %x, %v; want %x", path, v.ID[:2], ok, want[:2])
			}
		}

		ids := func(vs []NodeView) []format.NodeID {
			var out []format.NodeID
			for _, v := range vs {
				out = append(out, v.ID)
			}
			return out
		}
		if got, want := ids(s.List(Docs)), []format.NodeID{b, Sub, a}; !slices.Equal(got, want) {
			t.Errorf("List(Docs): %x, want %x", got, want)
		}
		if got, want := ids(s.List(root)), []format.NodeID{Docs, rec, top}; !slices.Equal(got, want) {
			t.Errorf("List(root): %x, want %x", got, want)
		}
		for _, f := range []format.NodeID{top, o, d, nid(99)} {
			if got := s.List(f); got != nil {
				t.Errorf("List(%x) of a node that is no shown folder: %d children", f[:2], len(got))
			}
		}
		if got, want := ids(s.ListRecovered()), []format.NodeID{s1}; !slices.Equal(got, want) {
			t.Errorf("ListRecovered: %x, want %x", got, want)
		}

		collides := map[string]bool{
			"a.txt": true, "A.TXT": true, "A.txt": true,
			bSuffixed: true, strings.ToLower(bSuffixed): true,
			"a (" + hexN(b, 8)[:7] + "1).txt": false,
			"Sub":                             true, "SUB": true, "b.txt": false, "x": false,
		}
		for name, want := range collides {
			if got := s.Collides(Docs, name); got != want {
				t.Errorf("Collides(Docs, %q) = %v, want %v", name, got, want)
			}
		}
		rootCollides := map[string]bool{
			"RECOVERED (CLOUDCRYPT)": true, "recovered": true, "TOP.TXT": true,
			"o.txt": false, "d.txt": false, "s.txt": false,
		}
		for name, want := range rootCollides {
			if got := s.Collides(root, name); got != want {
				t.Errorf("Collides(root, %q) = %v, want %v", name, got, want)
			}
		}
		if !s.CollidesRecovered("S.TXT") || s.CollidesRecovered("t.txt") {
			t.Error("CollidesRecovered: want true for S.TXT and false for t.txt")
		}
		if s.Collides(top, "x") || s.Collides(o, "x") {
			t.Error("Collides in a node that is no shown folder")
		}
	})
}

// TestQueriesIgnoreRowNumbers builds random record sets in two orders,
// which number the rows of nodes, heads and chunks differently, and
// requires every query to answer alike (layout 3.5: no output may depend on
// row numbers): every list is ordered by node id, version id or rendered
// name.
// Break it by: in Snapshot.Conflicts, leave the nodes in row order instead
// of sorting them by node id.
func TestQueriesIgnoreRowNumbers(t *testing.T) {
	for seed := range uint64(25) {
		entries, refused, release, nodes := cacheSet(seed)
		rev := slices.Clone(entries)
		slices.Reverse(rev)
		var want string
		for try, order := range [][]Entry{entries, rev} {
			b := NewBuilder(newMemStore())
			if try == 1 {
				b.limit = 1
			}
			if err := b.Add(order); err != nil {
				t.Fatal(err)
			}
			s, err := b.Finish(refused, release)
			if err != nil {
				t.Fatal(err)
			}
			got := everything(t, s, entries, nodes)
			if try == 0 {
				want = got
			} else if got != want {
				t.Fatalf("seed %d: the reversed order answers otherwise:\n%s\nwant:\n%s", seed, got, want)
			}
		}
	}
}

// TestSuffixLettersFoldOnlyFromASCII checks, over every Unicode scalar value
// above U+007F, that none has a collision key holding a space, a
// parenthesis, a dot or a hex digit that is not followed by a combining
// mark. Stat and Collides rely on it: a name whose key equals a suffixed
// name's key then carries the same " (hex)" in ASCII, so removing it finds
// the stored name.
// Break it by: in internal/names, make foldRune map U+FF21, the fullwidth
// capital A, to "A".
func TestSuffixLettersFoldOnlyFromASCII(t *testing.T) {
	special := func(r rune) bool { return strings.ContainsRune(" ().0123456789ABCDEFabcdef", r) }
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		k := []rune(names.CollisionKey(string(r)))
		for i, kr := range k {
			if special(kr) && (i+1 == len(k) || !unicode.In(k[i+1], unicode.Mn, unicode.Mc, unicode.Me)) {
				t.Errorf("U+%04X has the key %q, with %q standing alone", r, string(k), kr)
			}
		}
	}
}

// TestCanonicalListing checks the tree listing's form (F-211): ASCII lines
// in ascending byte order, one per node that is live, deleted or kept
// (F-206), "node", its id, its state (live, deleted or kept), its kind
// (file, folder or - while not known), the winner's representative or -
// when not live, its path as shown with each name in hex (collision
// suffixes and Recovered's name included) or - when not shown or waiting,
// and the missing parent id it waits for or -; and one per conflict head,
// "conflict", the node id, the representative and the folder it shows in
// or -, with the missing id it waits for or -. It leaves out what F-211
// asks of the vault vectors and the independent decoder.
// Break it by: in Snapshot.Canonical, write a node's stored name instead
// of its rendered name.
func TestCanonicalListing(t *testing.T) {
	F, a, b, c, d := nid(1), nid(2), nid(3), nid(4), nid(5)
	K, k, U, o, o2 := nid(6), nid(7), nid(8), nid(9), nid(10)
	s1, r, absent, absent2 := nid(11), nid(12), nid(99), nid(98)
	entries := []Entry{
		folderPut("fp", F, root, "F", 1),
		filePut("ap", a, F, "a.txt", 1, inline("a", 1)),
		filePut("bp", b, F, "A.TXT", 2, inline("b", 1)),
		filePut("cw", c, root, "c.txt", 10, inline("cw", 1)),
		filePut("cf", c, F, "c.txt", 1, inline("cf", 1)),
		filePut("cr", c, c, "c.txt", 2, inline("cr", 1)),
		filePut("co", c, absent2, "c.txt", 3, inline("co", 1)),
		filePut("dp", d, root, "d.txt", 1, inline("d", 1)),
		del("dd", d, 2, "dp"),
		folderPut("kp", K, root, "K", 1),
		del("kd", K, 2, "kp"),
		filePut("kk", k, K, "k.txt", 3, inline("k", 1)),
		move("um", U, root, "U", 5, "uabsent"),
		folderPut("op", o, absent, "O", 1),
		filePut("o2p", o2, o, "o2", 1, inline("o2", 1)),
		filePut("s1p", s1, s1, "s", 1, inline("s1", 1)),
		filePut("rp", r, nid(97), "r", 1, inline("r", 1)),
	}
	h := func(s string) string { return hex.EncodeToString([]byte(s)) }
	id := func(n format.NodeID) string { return hex.EncodeToString(n[:]) }
	v := func(l string) string { x := vid(l); return hex.EncodeToString(x[:]) }
	path := func(names ...string) string {
		var out []string
		for _, n := range names {
			out = append(out, h(n))
		}
		return "/" + strings.Join(out, "/")
	}
	want := []string{
		"node " + id(F) + " live folder " + v("fp") + " " + path("F") + " -",
		"node " + id(a) + " live file " + v("ap") + " " + path("F", "a.txt") + " -",
		"node " + id(b) + " live file " + v("bp") + " " + path("F", "A ("+hexN(b, 8)+").TXT") + " -",
		"node " + id(c) + " live file " + v("cw") + " " + path("c.txt") + " -",
		"conflict " + id(c) + " " + v("cf") + " " + path("F") + " -",
		"conflict " + id(c) + " " + v("cr") + " " + path("Recovered") + " -",
		"conflict " + id(c) + " " + v("co") + " - " + id(absent2),
		"node " + id(d) + " deleted file - - -",
		"node " + id(K) + " kept folder - " + path("K") + " -",
		"node " + id(k) + " live file " + v("kk") + " " + path("K", "k.txt") + " -",
		"node " + id(U) + " live - " + v("um") + " " + path("U") + " -",
		"node " + id(o) + " live folder " + v("op") + " - " + id(absent),
		"node " + id(o2) + " live file " + v("o2p") + " - " + id(absent),
		"node " + id(s1) + " live file " + v("s1p") + " " + path("Recovered", "s") + " -",
		"node " + id(r) + " live file " + v("rp") + " " + path("Recovered", "r") + " -",
	}
	slices.Sort(want)
	wantText := strings.Join(want, "\n") + "\n"
	buildEachReleased(t, []Root{{Node: r, Missing: nid(97)}}, entries, func(t *testing.T, s *Snapshot) {
		got := canonical(t, s)
		if got != wantText {
			t.Errorf("Canonical:\n%s\nwant:\n%s", got, wantText)
		}
		lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
		if !slices.IsSorted(lines) || len(slices.Compact(slices.Clone(lines))) != len(lines) {
			t.Error("Canonical: lines not in ascending byte order, or a line twice")
		}
		for _, l := range lines {
			for i := 0; i < len(l); i++ {
				if l[i] < 0x20 || l[i] > 0x7e || 'A' <= l[i] && l[i] <= 'Z' {
					t.Fatalf("Canonical: line %q is not lower-case ASCII", l)
				}
			}
		}
	})
}
