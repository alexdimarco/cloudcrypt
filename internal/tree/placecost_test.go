// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The tests of what the incremental placement and the queries over the
// rendered tree cost (M2 design 3.5's incremental paragraph and 3.6: a
// merge of k records costs about O(k), plus the folders it touches, plus
// one cycle walk over the folders). Each counts, through the placement's
// counting hook (visitsDuring), the node rows that a merge or a query
// reads, at a size n and at 2n: every row the node table's accessors hand
// out, every pair of an index of node rows (keyedRows) that a lookup
// examines, and the rows code reports itself, such as a head row's node.
// Work that grows with n about doubles, while a walk or a scan repeated
// for each of n rows grows about four times. Each also checks that the
// result is the fresh merge's.

// costNode returns node i of a cost test's set tag.
func costNode(tag byte, i int) format.NodeID {
	return format.NodeID{0x43, tag, byte(i >> 16), byte(i >> 8), byte(i)}
}

// costChain returns n folder puts of set tag in segment seg, folder i
// inside folder i-1 and the first inside top.
func costChain(tag byte, n int, top format.NodeID, seg byte) []Entry {
	out := make([]Entry, 0, n)
	parent := top
	for i := range n {
		id := costNode(tag, i)
		out = append(out, in(folderPut(fmt.Sprint("cost chain ", tag, " ", i), id, parent, fmt.Sprint("d", i), 1), seg, i))
		parent = id
	}
	return out
}

// costFiles returns n file puts of set tag in segment seg, file i named
// name i in folder parent(i), written at w, with content of its own.
func costFiles(tag byte, n int, parent func(i int) format.NodeID, name string, w int64, seg byte) []Entry {
	out := make([]Entry, 0, n)
	for i := range n {
		label := fmt.Sprint("cost file ", tag, " ", i, " ", w)
		out = append(out, in(filePut(label, costNode(tag, i), parent(i), fmt.Sprint(name, i), w, inline(label, 3)), seg, i))
	}
	return out
}

// costFolders returns n empty folders of set tag in the root, in segment
// seg, and the deletes of each, in segment seg+1.
func costFolders(tag byte, n int, seg byte) (puts, dels []Entry) {
	for i := range n {
		label := fmt.Sprint("cost folder ", tag, " ", i)
		puts = append(puts, in(folderPut(label, costNode(tag, i), root, fmt.Sprint("folder ", tag, " ", i), 1), seg, i))
		dels = append(dels, in(del(label+" deleted", costNode(tag, i), 2, label), seg+1, i))
	}
	return puts, dels
}

// visitsOf returns how many times fn read a node row, through the
// placement's counting hook.
func visitsOf(fn func()) int {
	n := 0
	for _, c := range visitsDuring(fn) {
		n += c
	}
	return n
}

// mergeCounted merges in into prev, failing the test on an error, and
// returns the new snapshot and how many times the merge read a node row.
func mergeCounted(t *testing.T, prev *Snapshot, in Input) (*Snapshot, int) {
	t.Helper()
	var s *Snapshot
	var err error
	visits := visitsOf(func() { s, _, err = Merge(prev, in) })
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	return s, visits
}

// wantFresh fails the test unless s, which merges of entries made, holds
// what the full placement gives over its rows and lists the tree as the
// fresh merge of entries does.
func wantFresh(t *testing.T, what string, s *Snapshot, entries []Entry) {
	t.Helper()
	wantPlacedAsFull(t, what, s)
	if got, want := canonical(t, s), canonical(t, fresh(t, entries, nil, nil)); got != want {
		t.Fatalf("%s: the tree listing differs from the fresh merge's: %s", what, firstDiff(got, want))
	}
}

// wantLinear fails the test unless cost(2n), node rows read at size 2n,
// is at most 2.5 times cost(n): work that grows as n does doubles, and
// work that grows as n times n grows four times.
func wantLinear(t *testing.T, what string, n int, cost func(n int) int) {
	t.Helper()
	a, b := cost(n), cost(2*n)
	t.Logf("%s: %d node rows read at n = %d, %d at n = %d", what, a, n, b, 2*n)
	if 2*b > 5*a {
		t.Errorf("%s: %d node rows read at n = %d, %d at n = %d, %.2f times; work that grows as n does about doubles", what, a, n, b, 2*n, float64(b)/float64(max(a, 1)))
	}
}

// wantFlat fails the test unless cost(2n) is at most cost(n) and a
// quarter, plus 4: a query about one name reads about as much whatever the
// number of other names.
func wantFlat(t *testing.T, what string, n int, cost func(n int) int) {
	t.Helper()
	a, b := cost(n), cost(2*n)
	t.Logf("%s: %d node rows read at n = %d, %d at n = %d", what, a, n, b, 2*n)
	if 4*b > 5*a+16 {
		t.Errorf("%s: %d node rows read at n = %d, %d at n = %d; a query about one name should read about as much whatever n is", what, a, n, b, 2*n)
	}
}

// TestPlacementWalksChainsOnce checks that the incremental placement walks
// each folder above the rows it places again once in a merge, as the full
// placement does, and not once for each row below it (findings
// equivalence/deep-chain-quadratic and hostile/deep-chain-walks): a chain
// of n nested folders merged into the empty snapshot in one call; the
// same chain under a parent no record has, so that it waits; the chain
// closed into a ring by its first folder's parent, a cycle of n folders
// whose latest edge goes unused; and every folder of a chain merged before
// given a new version in its place, in one call, so that the walks over
// the previous snapshot's edges, the first pass of incPlacer.cycles, start
// from n rows that existed before, which no case merged into the empty
// snapshot reaches (finding tests/tests/cycles-first-pass-untested). The
// node rows each counted merge reads grow about as n does, from n = 512
// to 1,024, where walking up to the top of the chain from each row read
// about n times n / 2; one Merge of each allocates within FuzzMerge's
// bound (mergeAllocBound, design 11.5), which the walks' own sets passed
// nearly eight times over at n = 1,024; and each result is the fresh
// merge's.
// Rules: F-208.
// Break it by: in incPlacer.cycles, give each walk of its first pass, over
// the previous snapshot's edges, a new cycleWalk of its own (old :=
// cycleWalk{edge: oldEdge, hint: len(p.region)} inside its loop), so that
// it walks up to the top of the edges again; the edited chain then reads
// about four times as many rows at n = 1,024 as at 512.
func TestPlacementWalksChainsOnce(t *testing.T) {
	ghost := costNode(0xff, 0)
	for _, c := range []struct {
		name string
		// make returns what a first call merges into the empty snapshot,
		// nothing for the first three, and the records of the call that
		// is counted.
		make func(n int) (first, then []Entry)
	}{
		{"a chain of n folders", func(n int) ([]Entry, []Entry) { return nil, costChain(1, n, root, 1) }},
		{"a chain of n folders under a parent no record has", func(n int) ([]Entry, []Entry) { return nil, costChain(2, n, ghost, 1) }},
		{"a ring of n folders", func(n int) ([]Entry, []Entry) {
			es := costChain(3, n, root, 1)
			es[0].Parent = costNode(3, n-1)
			return nil, es
		}},
		{"every folder of a chain of n folders edited", func(n int) ([]Entry, []Entry) {
			chain := costChain(30, n, root, 1)
			edits := make([]Entry, 0, n)
			for i, e := range chain {
				edits = append(edits, in(folderPut(fmt.Sprint("cost chain 30 edit ", i), e.Node, e.Parent, e.Name, 2, lbl(e.Version)), 2, i))
			}
			return chain, edits
		}},
	} {
		wantLinear(t, c.name+", merged in one call", 512, func(n int) int {
			first, then := c.make(n)
			prev := Empty(newMemStore())
			if len(first) > 0 {
				prev, _ = mergeCounted(t, prev, Input{Add: first})
			}
			all := append(slices.Clone(first), then...)
			s, visits := mergeCounted(t, prev, Input{Add: then})
			wantFresh(t, fmt.Sprintf("%s, n = %d", c.name, n), s, all)
			var err error
			got := mergeAllocated(func() { _, _, err = Merge(prev, Input{Add: then}) })
			if err != nil {
				t.Fatal(err)
			}
			if bound := mergeAllocBound(all); got > bound {
				t.Errorf("%s, n = %d: one Merge allocated %d bytes, over FuzzMerge's bound of %d", c.name, n, got, bound)
			}
			return visits
		})
	}
}

// TestOrphanRootFoundOnce checks that a pass over many nodes that wait
// finds each one's missing parent id with walks that remember, for every
// row they pass, the orphan root above it, and not with a walk up to the
// orphan root for each node (findings equivalence/deep-chain-quadratic and
// hostile/deep-chain-walks): a chain of n nested folders waits under a
// parent no record has, and n files each have a conflict copy in folder i
// of the chain; Canonical lists them and Conflicts gives the copies, each
// with its missing parent id; then the parent's put arrives, so that every
// folder and copy of the chain shows, and Changes compares what the
// snapshot before showed of each, its missing parent id included. Each
// reads a number of node rows that grows about as n does, from n = 512 to
// 1,024, and the merge's result is the fresh merge's.
// Rules: F-205, F-211.
// Break it by: in Snapshot.missingOf, leave out the memo's lookup, so that
// each row walks up to the orphan root again.
func TestOrphanRootFoundOnce(t *testing.T) {
	ghost := costNode(0xfe, 0)
	type run struct{ canonical, conflicts, merge int }
	runs := make(map[int]run)
	measure := func(n int) run {
		if r, ok := runs[n]; ok {
			return r
		}
		chain := costChain(4, n, ghost, 1)
		copies := costFiles(5, n, func(i int) format.NodeID { return costNode(4, i) }, "copy ", 1, 2)
		winners := costFiles(5, n, func(int) format.NodeID { return root }, "file ", 2, 3)
		all := append(append(append([]Entry{}, chain...), copies...), winners...)
		s, _ := mergeCounted(t, Empty(newMemStore()), Input{Add: all})
		if got := len(s.Conflicts()); got != n {
			t.Fatalf("n = %d: %d nodes with conflict copies, want %d", n, got, n)
		}
		var r run
		r.canonical = visitsOf(func() {
			if err := s.Canonical(io.Discard); err != nil {
				t.Fatal(err)
			}
		})
		r.conflicts = visitsOf(func() { s.Conflicts() })
		top := in(folderPut("cost ghost", ghost, root, "ghost", 3), 4, 0)
		s, r.merge = mergeCounted(t, s, Input{Add: []Entry{top}})
		wantFresh(t, fmt.Sprintf("n = %d, the parent arrived", n), s, append(all, top))
		runs[n] = r
		return r
	}
	wantLinear(t, "Canonical of a waiting chain with copies", 512, func(n int) int { return measure(n).canonical })
	wantLinear(t, "Conflicts of copies waiting in a chain", 512, func(n int) int { return measure(n).conflicts })
	wantLinear(t, "the merge in which the chain's parent arrives", 512, func(n int) int { return measure(n).merge })
}

// waitsReaders names the functions of the package that may read a list of
// waiting rows (Snapshot's waits field), each with how it reads it: the
// first reports every row it hands out to the counting hook, and each other
// reads the list at most once a call, as reading its code shows (finding
// tests/cost-source-check-reads-one-file). wantListsReadThroughCounters
// checks that no other function reads it, not how often these are called.
var waitsReaders = map[string]string{
	"incPlacer.prevWaits":     "yields prev's waiting rows, reporting each to the counting hook",
	"incPlacer.lists":         "keeps the new snapshot's list: a search for each row placed again, and one copy when a row joins or leaves it",
	"merger.changes":          "one pass over the new snapshot's waiting rows, for those whose rendering a change above them may have changed",
	"Snapshot.fork":           "copies the list's slice to the new snapshot",
	"Snapshot.deriveRowLists": "builds the list from the node rows, once in the Builder's placement and once in Decode",
}

// recoveredReaders names, as waitsReaders does, the functions that may read
// the rows shown in Recovered: that call folderSpan or folderEntries with
// rowRecovered, or a function that hands one of them its parameter, such
// as listRow.
var recoveredReaders = map[string]string{
	"incPlacer.prevRecovered": "yields the rows prev showed in Recovered, reporting each to the counting hook",
	"incPlacer.recovered":     "asks only whether Recovered shows a row",
	"Snapshot.recoveredShown": "asks only whether Recovered shows a row, once in the Builder's placement and once in Decode",
	"Snapshot.ListRecovered":  "the query that lists Recovered's children, through listRow",
}

// uncountedReaders names, for each field or method through which code
// can read node rows, or the pairs of an index of node rows (keyedRows),
// without the count seeing the read, the functions that may use it, each
// with why: raw, the node table's rows unlogged; indexedID, a node row's
// id unlogged, which only the node index reads; and pairs, an index's
// pairs, other than through keyedRows.at, which reports each pair it hands
// out. Every other read of a node row or a pair is counted where it is
// made (finding round-d/tests/cost-tests-miss-scans-outside-the-two-lists).
var uncountedReaders = map[string]map[string]string{
	"raw": {
		"nodeTable.fork":      "shares the table's pages with a new snapshot",
		"nodeTable.len":       "reads the number of rows",
		"nodeTable.at":        "hands out a row for reading, logging it",
		"nodeTable.mut":       "hands out a row for writing, logging it",
		"nodeTable.add":       "appends a row",
		"nodeTable.shrink":    "lets go of the rows past a number, in Finish",
		"nodeTable.indexedID": "reads a row's id, for the node index",
	},
	"indexedID": {
		"Snapshot.nodeRowOf": "compares the ids of the rows on a probe chain of the node index",
		"Snapshot.nodeHash":  "hashes a row's id, for the node index",
	},
	"pairs": {
		"keyedRows.add":  "appends a pair",
		"keyedRows.len":  "reads the number of pairs",
		"keyedRows.sort": "sorts an index's pairs once it is built, reporting each pair's row",
		"keyedRows.at":   "hands out a pair, reporting its row",
	},
}

// wantListsReadThroughCounters is the cost tests' second line. Their count
// (visitsDuring) holds every node row the node table's accessors hand out
// and every pair of an index of node rows (keyedRows) that a lookup
// examines, so a scan that reads node rows or pairs is counted whatever
// its form and wherever it is written (finding
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists, whose
// keyedRows.of as a filter of every pair, and whose scan of every node
// row's waiting flag in place of an index's lookup, passed when the count
// held only the rows code reported). This check fails the test unless, in
// every non-test Go file of the package, as the files are on disk: only
// the functions uncountedReaders names read node rows or pairs uncounted,
// through raw, indexedID or a pairs field; only the functions waitsReaders
// names read a list of waiting rows (a waits field), and only those
// recoveredReaders names read the rows shown in Recovered, since a scan of
// either list need read no node row; and each function named reads what
// it is named for. So a scan of either list made by any other function
// fails the test, wherever it is written, and one through
// incPlacer.prevWaits or prevRecovered adds every row it reads to the
// count (findings tests/tests/statuses-cost-test-blind-to-prefix-scan and
// tests/cost-source-check-reads-one-file, whose scan, moved into a
// Snapshot method of folder.go, passed while the check read placeincr.go
// alone). It parses the package's files from disk, so a change made
// through go test -overlay is not seen by it, only by the count: apply a
// change it should see to the files themselves, in a scratch copy. It
// reads the source without types: a function is named as Type.method, a
// read seen by the name of the field or method it selects, a call matched
// by the name of the function it calls, a read of Recovered seen where the
// argument is rowRecovered itself, and a function hands folderSpan its
// parameter when it passes that parameter to it, or to such a function,
// as it is. Neither the count nor this check sees a scan, repeated for each
// row, written inside a function uncountedReaders names, which reads node
// rows or pairs uncounted by design, such as a search of every row in
// Snapshot.nodeRowOf through indexedID; nor one that reads no node row and
// no pair: of the waiting rows or the rows in Recovered inside a function
// those lists name, or through a named function called for each row; of a
// copy of node rows or pairs made once; of a list or table that holds node
// rows' numbers but is not the node table, such as the head rows, the
// folder index's entries (folders), the nodes with two or more heads
// (multi), a small table, a map or a copy of a list, when it compares the
// numbers alone; or of the rows in Recovered found through a folder
// argument computed otherwise, such as a variable set to rowRecovered.
func wantListsReadThroughCounters(t *testing.T) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	type decl struct {
		name string // Type.method or function; a place for other declarations
		node ast.Node
	}
	var decls []decl
	var funcs []*ast.FuncDecl
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				decls = append(decls, decl{funcName(fn), fn})
				if fn.Body != nil {
					funcs = append(funcs, fn)
				}
				continue
			}
			decls = append(decls, decl{"the declaration at " + fset.Position(d.Pos()).String(), d})
		}
	}
	if len(funcs) == 0 {
		t.Fatal("found no function in the package's files")
	}

	// passes holds, by the name of a function, the indexes of the
	// parameters it hands to folderSpan or folderEntries as the folder
	// row, itself or through another such function.
	passes := map[string]map[int]bool{"folderSpan": {0: true}, "folderEntries": {0: true}}
	for changed := true; changed; {
		changed = false
		for _, fn := range funcs {
			params := make(map[string]int)
			i := 0
			for _, field := range fn.Type.Params.List {
				for _, id := range field.Names {
					params[id.Name] = i
					i++
				}
				if len(field.Names) == 0 {
					i++
				}
			}
			name := fn.Name.Name
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				for k := range passes[calleeName(c)] {
					if j, ok := params[argName(c, k)]; ok && !passes[name][j] {
						if passes[name] == nil {
							passes[name] = make(map[int]bool)
						}
						passes[name][j], changed = true, true
					}
				}
				return true
			})
		}
	}

	readsWaits, readsRecovered := make(map[string]bool), make(map[string]bool)
	readsUncounted := make(map[string]map[string]bool)
	for _, d := range decls {
		ast.Inspect(d.node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if allowed, ok := uncountedReaders[x.Sel.Name]; ok {
					if readsUncounted[x.Sel.Name] == nil {
						readsUncounted[x.Sel.Name] = make(map[string]bool)
					}
					readsUncounted[x.Sel.Name][d.name] = true
					if _, ok := allowed[d.name]; !ok {
						t.Errorf("%s: %s reads through %s, which only the functions uncountedReaders names for it may, so that the cost tests count every node row and every pair of an index of node rows a scan reads", fset.Position(x.Pos()), d.name, x.Sel.Name)
					}
				}
				if x.Sel.Name != "waits" {
					break
				}
				readsWaits[d.name] = true
				if _, ok := waitsReaders[d.name]; !ok {
					t.Errorf("%s: %s reads a list of waiting rows, which only the functions waitsReaders names read, incPlacer.prevWaits counting each row it hands out, so that the cost tests count every row a scan reads", fset.Position(x.Pos()), d.name)
				}
			case *ast.CallExpr:
				for k := range passes[calleeName(x)] {
					if argName(x, k) != "rowRecovered" {
						continue
					}
					readsRecovered[d.name] = true
					if _, ok := recoveredReaders[d.name]; !ok {
						t.Errorf("%s: %s reads the rows shown in Recovered (%s of rowRecovered), which only the functions recoveredReaders names read, incPlacer.prevRecovered counting each row it hands out, so that the cost tests count every row a scan reads", fset.Position(x.Pos()), d.name, calleeName(x))
					}
				}
			}
			return true
		})
	}
	for _, list := range []struct {
		name  string
		names map[string]string
		reads map[string]bool
	}{{"waitsReaders", waitsReaders, readsWaits}, {"recoveredReaders", recoveredReaders, readsRecovered}} {
		for name := range list.names {
			if !list.reads[name] {
				t.Errorf("%s names %s, which does not read its list: take it out, so that the list names only the readers", list.name, name)
			}
		}
	}
	for sel, names := range uncountedReaders {
		for name := range names {
			if !readsUncounted[sel][name] {
				t.Errorf("uncountedReaders names %s for %s, which it does not read through: take it out, so that the list names only the readers", name, sel)
			}
		}
	}
}

// funcName names fn as waitsReaders does: Type.method for a method, the
// function's name otherwise.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	switch x := typ.(type) {
	case *ast.IndexExpr:
		typ = x.X
	case *ast.IndexListExpr:
		typ = x.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// calleeName returns the name of the function or method c calls, or "".
func calleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// argName returns the name of c's argument k when it is an identifier, or
// "".
func argName(c *ast.CallExpr, k int) string {
	if k < len(c.Args) {
		if id, ok := c.Args[k].(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// TestStatusesReadWaitsOnce checks that when a row's status changes
// (shown or waiting, F-207), the incremental placement finds the rows that
// waited in it through an index of the previous snapshot's waiting rows
// that it builds once in a merge, not by scanning them, or every node row,
// for each such row (findings equivalence/waits-multi-scan-quadratic and
// hostile/placement-scans-waits): n files wait in a folder no record has,
// then its put arrives; a folder waits under a parent no record has, with
// n waiting folders in it, then the parent's put arrives; and a chain of n
// nested folders waits under a parent no record has, then the parent's put
// arrives. The node rows the last merge of each reads grow about as n
// does, from n = 512 to 1,024, and each result is the fresh merge's. The
// count holds every node row that any code reads through the node table,
// every pair of the index that a lookup examines, and every row a scan of
// the waiting rows through incPlacer.prevWaits reads, kept or not, since
// each is reported as it is handed out; and the source check,
// wantListsReadThroughCounters, fails the test when a function of the
// package's non-test files reads the waiting rows other than those
// waitsReaders names, or node rows or pairs uncounted, wherever it is
// written (findings tests/tests/statuses-cost-test-blind-to-prefix-scan,
// whose scan of the waiting rows read every row, counted only those it
// kept, and passed; tests/cost-source-check-reads-one-file, where the same
// scan in folder.go passed; and
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists, whose scan of
// every node row, and whose index lookup made a filter of every pair,
// passed while the count held only the rows code reported).
// wantListsReadThroughCounters says what the two do not see.
// Break it by: in incPlacer.statuses, put back commit 19c4170's loop in
// place of the index's lookup: for _, y := range prev.waits { if n :=
// prev.nodes.at(y); n.flags&nfOrphan == 0 && n.rparent == f { kids =
// append(kids, y) } }; or put that loop, over s.waits, in a Snapshot
// method of folder.go and call it there (finding
// tests/cost-source-check-reads-one-file); or, in place of the lookup,
// scan every node row: for y := uint32(rowRecovered + 1); y <
// prev.nodes.len(); y++ { if n := prev.nodes.at(y); n.flags&nfWaits != 0
// && n.flags&nfOrphan == 0 && n.rparent == f { kids = append(kids, y) } };
// or make keyedRows.of a filter of every pair, through x.at(i) or over
// x.pairs (finding round-d/tests/cost-tests-miss-scans-outside-the-two-lists).
// Write the change to the package's files, in a scratch copy, not through
// go test -overlay: the source check parses the files on disk (finding
// cuts-memory-tests/tests/source-check-break-lines-need-disk).
func TestStatusesReadWaitsOnce(t *testing.T) {
	wantListsReadThroughCounters(t)
	for _, c := range []struct {
		name string
		make func(n int) (first []Entry, then Entry)
	}{
		{"n files in a folder no record has, then its put", func(n int) ([]Entry, Entry) {
			g := costNode(0xfd, 0)
			return costFiles(6, n, func(int) format.NodeID { return g }, "w", 1, 1), in(folderPut("cost g6", g, root, "g", 2), 9, 0)
		}},
		{"a folder holding n folders under a parent no record has, then the parent's put", func(n int) ([]Entry, Entry) {
			g, top := costNode(0xfd, 1), costNode(0xfd, 2)
			es := []Entry{in(folderPut("cost top7", top, g, "top", 1), 2, 0)}
			for i := range n {
				es = append(es, in(folderPut(fmt.Sprint("cost sub7 ", i), costNode(7, i), top, fmt.Sprint("sub", i), 1), 1, i))
			}
			return es, in(folderPut("cost g7", g, root, "g", 2), 9, 0)
		}},
		{"a chain of n folders under a parent no record has, then the parent's put", func(n int) ([]Entry, Entry) {
			g := costNode(0xfd, 3)
			return costChain(8, n, g, 1), in(folderPut("cost g8", g, root, "g", 2), 9, 0)
		}},
	} {
		wantLinear(t, c.name, 512, func(n int) int {
			first, then := c.make(n)
			s, _ := mergeCounted(t, Empty(newMemStore()), Input{Add: first})
			if len(s.waits) < n {
				t.Fatalf("%s, n = %d: %d rows wait, want at least %d", c.name, n, len(s.waits), n)
			}
			s, visits := mergeCounted(t, s, Input{Add: []Entry{then}})
			wantFresh(t, fmt.Sprintf("%s, n = %d", c.name, n), s, append(first, then))
			return visits
		})
	}
}

// TestChildrenPrevReadsListsOnce checks that the incremental placement
// finds the rows that waited with a row as their parent, or showed in
// Recovered with it as their parent, through indexes of the previous
// snapshot's lists that it builds once in a merge, not by scanning both
// lists, or every pair of the indexes, for each row it asks about
// (findings equivalence/waits-multi-scan-quadratic and
// hostile/placement-scans-waits): n files wait, each under a folder of its
// own that no record has, then the n folders' puts arrive in one merge,
// which places again the children of each node whose kind changed; n files
// wait, each under a parent of its own that no record has, beside n empty
// folders, then the n folders are deleted in one merge, which asks for
// each whether a child keeps it (F-206); and the same with n nodes shown in
// Recovered, each placed in a file, in place of the waiting files. The
// node rows the last merge of each reads grow about as n does, from n =
// 512 to 1,024, and each result is the fresh merge's. The count holds every
// node row that any code reads through the node table, every pair of the
// indexes that a lookup examines, and every row that a scan of either list
// through incPlacer.prevWaits or incPlacer.prevRecovered reads, kept or
// not, since each is reported as it is handed out; and the source check,
// wantListsReadThroughCounters, fails the test when a function of the
// package's non-test files reads either list other than those waitsReaders
// and recoveredReaders name, or node rows or pairs uncounted, wherever it
// is written (findings tests/tests/statuses-cost-test-blind-to-prefix-scan,
// tests/cost-source-check-reads-one-file and
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists).
// wantListsReadThroughCounters says what the two do not see.
// Rules: F-206.
// Break it by: in incPlacer.childrenPrev, put back commit 19c4170's loops
// in place of the indexes' lookups: for _, y := range prev.waits {
// visit(y); if parentIs(y) && !fn(y) { return } }, and lo, hi =
// prev.folderSpan(rowRecovered), then the same over prev.folders.at(i).node
// for i from lo to hi, with parentIs(y) true when prev.placementOf(y) has
// x as its parent; or move the second of those loops, without its visits,
// into a Snapshot method of folder.go that takes the folder row as a
// parameter, and call it there with rowRecovered (finding
// tests/cost-source-check-reads-one-file); or make keyedRows.of a filter of
// every pair, through x.at(i) or over x.pairs; or, in incPlacer.statuses,
// scan every node row in place of the waiting rows' index, as
// TestStatusesReadWaitsOnce's line says (finding
// round-d/tests/cost-tests-miss-scans-outside-the-two-lists). Write the
// change to the package's files, in a scratch copy, not through go test
// -overlay: the source check parses the files on disk (finding
// cuts-memory-tests/tests/source-check-break-lines-need-disk).
func TestChildrenPrevReadsListsOnce(t *testing.T) {
	wantListsReadThroughCounters(t)
	for _, c := range []struct {
		name string
		make func(n int) (first, then []Entry)
	}{
		{"n files each waiting in a folder no record has, then the n folders' puts", func(n int) ([]Entry, []Entry) {
			files := costFiles(9, n, func(i int) format.NodeID { return costNode(10, i) }, "w", 1, 1)
			var folders []Entry
			for i := range n {
				folders = append(folders, in(folderPut(fmt.Sprint("cost g10 ", i), costNode(10, i), root, fmt.Sprint("g", i), 2), 9, i))
			}
			return files, folders
		}},
		{"n files each waiting under a parent no record has, then n empty folders deleted", func(n int) ([]Entry, []Entry) {
			files := costFiles(11, n, func(i int) format.NodeID { return costNode(12, i) }, "w", 1, 1)
			puts, dels := costFolders(13, n, 2)
			return append(files, puts...), dels
		}},
		{"n nodes shown in Recovered, each placed in a file, then n empty folders deleted", func(n int) ([]Entry, []Entry) {
			parents := costFiles(14, n, func(int) format.NodeID { return root }, "p", 1, 1)
			kids := costFiles(15, n, func(i int) format.NodeID { return costNode(14, i) }, "k", 1, 4)
			puts, dels := costFolders(16, n, 2)
			return append(append(parents, kids...), puts...), dels
		}},
	} {
		wantLinear(t, c.name, 512, func(n int) int {
			first, then := c.make(n)
			s, visits := mergeCounted(t, Empty(newMemStore()), Input{Add: first})
			s, visits = mergeCounted(t, s, Input{Add: then})
			wantFresh(t, fmt.Sprintf("%s, n = %d", c.name, n), s, append(first, then...))
			return visits
		})
	}
}

// TestSupportedReadsCopiesOnce checks that when the incremental placement
// asks whether a deleted folder keeps a conflict copy (F-206, condition
// M2R-2), it looks the folder up in an index of the parents the heads of
// nodes with two or more heads name, built once in a merge, and finds a
// node's copies once, not reading every head of every such node for each
// folder (findings equivalence/waits-multi-scan-quadratic and
// hostile/placement-scans-waits): one node with n heads that differ, all
// in the root, beside n empty folders, which one merge deletes; n files
// with two heads each, beside n empty folders, which one merge deletes;
// and one node with n heads, head i in folder i, so each folder holds the
// node or one of its copies and is kept when one merge deletes all n. The
// node rows, a row counted once for each head row of it read, that the
// last merge of each reads grow about as n does, from n = 256 to 512, and
// each result is the fresh merge's.
// Rules: F-205, F-206.
// Break it by: in incPlacer.supported, in place of nearOf and hasCopyIn,
// walk every head of every node of prev.multi that the call did not derive
// again, for each candidate, and read the copies of each with a head in c.
func TestSupportedReadsCopiesOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(n int) (first, then []Entry)
	}{
		{"one node with n heads in the root, then n empty folders deleted", func(n int) ([]Entry, []Entry) {
			heads := costFiles(17, n, func(int) format.NodeID { return root }, "h", 1, 1)
			for i := range heads {
				heads[i].Node, heads[i].Name = costNode(18, 0), "same.txt"
			}
			puts, dels := costFolders(19, n, 2)
			return append(heads, puts...), dels
		}},
		{"n files with two heads each, then n empty folders deleted", func(n int) ([]Entry, []Entry) {
			a := costFiles(20, n, func(int) format.NodeID { return root }, "m", 1, 1)
			b := costFiles(20, n, func(int) format.NodeID { return root }, "m", 2, 4)
			puts, dels := costFolders(21, n, 2)
			return append(append(a, b...), puts...), dels
		}},
		{"one node with n heads, head i in folder i, then the n folders deleted", func(n int) ([]Entry, []Entry) {
			puts, dels := costFolders(22, n, 2)
			heads := costFiles(23, n, func(i int) format.NodeID { return costNode(22, i) }, "h", 1, 1)
			for i := range heads {
				heads[i].Node, heads[i].Name, heads[i].Written = costNode(24, 0), "same.txt", int64(1+i)
			}
			return append(heads, puts...), dels
		}},
	} {
		wantLinear(t, c.name, 256, func(n int) int {
			first, then := c.make(n)
			s, _ := mergeCounted(t, Empty(newMemStore()), Input{Add: first})
			if len(s.multi) == 0 {
				t.Fatalf("%s, n = %d: no node has two or more heads", c.name, n)
			}
			s, visits := mergeCounted(t, s, Input{Add: then})
			wantFresh(t, fmt.Sprintf("%s, n = %d", c.name, n), s, append(first, then...))
			return visits
		})
	}
}

// TestRecoveredNameKept checks that a snapshot keeps Recovered's name,
// found when the names shown in the root change, so that a query reads it
// instead of trying "Recovered", "Recovered (CloudCrypt)", "Recovered
// (CloudCrypt 2)" and so on against the root's names each time (finding
// hostile/recovered-name-per-stat): with n root folders that take the
// first n of those names and a file in the root that holds a node, which
// so shows in Recovered, Stat of the file, Stat of the node through
// Recovered, Collides in the root and RecoveredName read about as many
// node rows at n = 512 as at 1,024, in the Builder's snapshot, a merge's
// and Decode's. Each gives the n+1-th name, and after a merge that deletes
// the folder named "Recovered (CloudCrypt 5)", the name it frees.
// Rules: F-210.
// Break it by: in Snapshot.RecoveredName, Stat and Collides, find the name
// with recoveredName instead of reading recName.
func TestRecoveredNameKept(t *testing.T) {
	taken := func(i int) string {
		switch i {
		case 0:
			return "Recovered"
		case 1:
			return "Recovered (CloudCrypt)"
		}
		return fmt.Sprintf("Recovered (CloudCrypt %d)", i)
	}
	for _, way := range []string{"Builder", "Merge", "Decode"} {
		wantFlat(t, "queries in the root, "+way, 512, func(n int) int {
			var es []Entry
			for i := range n {
				es = append(es, in(folderPut(fmt.Sprint("cost taken ", i), costNode(25, i), root, taken(i), 1), 1, i))
			}
			file := in(filePut("cost plain", costNode(26, 0), root, "plain.txt", 1, inline("plain", 3)), 2, 0)
			kid := in(filePut("cost kid", costNode(26, 1), file.Node, "kid.txt", 1, inline("kid", 3)), 2, 1)
			es = append(es, file, kid)
			var s *Snapshot
			switch way {
			case "Builder":
				s = fresh(t, es, nil, nil)
			case "Merge":
				s, _ = mergeCounted(t, Empty(newMemStore()), Input{Add: es})
			case "Decode":
				st := newMemStore()
				b := NewBuilder(st)
				if err := b.Add(es); err != nil {
					t.Fatal(err)
				}
				built, err := b.Finish(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				var buf bytes.Buffer
				if err := built.Encode(&buf, CacheKey{StoreLen: st.size()}); err != nil {
					t.Fatal(err)
				}
				if s, _, err = Decode(&buf, int64(buf.Len()), st); err != nil {
					t.Fatal(err)
				}
			}
			want := taken(n)
			if name, shown := s.RecoveredName(); name != want || !shown {
				t.Fatalf("%s, n = %d: Recovered is %q, shown %v; want %q, shown", way, n, name, shown, want)
			}
			visits := visitsOf(func() {
				if _, ok := s.Stat("/plain.txt"); !ok {
					t.Fatalf("%s, n = %d: Stat of /plain.txt found nothing", way, n)
				}
				if v, ok := s.Stat("/" + want + "/kid.txt"); !ok || v.ID != kid.Node {
					t.Fatalf("%s, n = %d: Stat of the node in Recovered gave %x, %v", way, n, v.ID[:3], ok)
				}
				if !s.Collides(root, want) || s.Collides(root, "elsewhere.txt") {
					t.Fatalf("%s, n = %d: Collides in the root disagrees with Recovered's name", way, n)
				}
				s.RecoveredName()
			})
			if way == "Merge" {
				gone := in(del("cost taken 5 deleted", costNode(25, 5), 2, "cost taken 5"), 3, 0)
				s, _ = mergeCounted(t, s, Input{Add: []Entry{gone}})
				if name, _ := s.RecoveredName(); name != taken(5) {
					t.Fatalf("n = %d: after the folder named %q left, Recovered is %q", n, taken(5), name)
				}
				wantFresh(t, fmt.Sprintf("n = %d, a name freed", n), s, append(es, gone))
			}
			return visits
		})
	}
}

// TestStatFindsSuffixedNameByID checks that Stat finds a child that shows
// with a collision suffix (F-209) among the members of its group whose node
// id begins with the suffix's bytes, and the member that shows with no
// suffix among the group's entries that show so, which the folder index
// keeps first, and does not render or read every member of the group,
// whose size a writer chooses (finding hostile/recovered-name-per-stat,
// the related cost its review measured, and finding
// tests/hostile/recovered-name-per-stat-unsuffixed-member): in a folder of
// n files under one name, beside a file whose stored name is one member's
// name with a 16-character suffix, so that member takes 32, Stat of the
// member that shows with no suffix, of members that show with 8, 16 and 32
// characters and of that file reads about as many node rows at n = 512 as
// at 1,024, and each finds the node it names; and so does Stat of a
// second folder's group of n, whose member that keeps the name has the
// largest node id, by its earlier placement-since. Members i and j of the
// first set share their ids' first 4 bytes when i / 256 = j / 256, which
// is how most take 16 characters, so the member with 8 is looked for
// among 256 entries at both sizes: a writer that chooses ids with a common
// prefix keeps that cost for the one or two members whose suffix is
// shorter than the shared prefix.
// Rules: F-209.
// Break it by: in Snapshot.matches, in exact mode, look at every entry of
// the name's hash span, not only those that show with no suffix, which come
// first, so that the Stats of the two members that keep the name read their
// whole groups; or at every entry of a cut's hash span, not only those
// whose node id begins with the cut's bytes.
func TestStatFindsSuffixedNameByID(t *testing.T) {
	dir, dir2 := costNode(27, 0), costNode(27, 1)
	wantFlat(t, "Stat of members of a collision group", 512, func(n int) int {
		es := []Entry{in(folderPut("cost dir27", dir, root, "dir", 1), 1, 0), in(folderPut("cost dir27b", dir2, root, "dir2", 1), 1, 1)}
		for _, e := range costFiles(28, n, func(int) format.NodeID { return dir }, "", 1, 2) {
			e.Name = "Same Name.txt"
			es = append(es, e)
		}
		for i, e := range costFiles(31, n, func(int) format.NodeID { return dir2 }, "", 2, 4) {
			e.Name = "Other Name.txt"
			if i == n-1 {
				e.Written, e.Modified = 1, 1 // the largest id keeps the name
			}
			es = append(es, e)
		}
		thirtyTwo := costNode(28, 5)
		decoy := fmt.Sprintf("Same Name (%x).txt", thirtyTwo[:8])
		es = append(es, in(filePut("cost decoy", costNode(29, 0), dir, decoy, 1, inline("decoy", 3)), 3, 0))
		s, _ := mergeCounted(t, Empty(newMemStore()), Input{Add: es})
		probes := map[format.NodeID]int{costNode(28, 0): 0, costNode(28, 1): 8, costNode(28, 7): 16, thirtyTwo: 32, costNode(29, 0): 0, costNode(31, n-1): 0}
		paths := make(map[format.NodeID]string)
		for id, k := range probes {
			v, ok := s.Node(id)
			if r, _ := s.nodeRowOf(id); !ok || !v.Shown || int(s.nodes.at(r).suffix) != k {
				t.Fatalf("n = %d: node %x shows as %q, suffix %d; want a suffix of %d", n, id[:5], v.RenderedName, s.nodes.at(r).suffix, k)
			}
			folder := "/dir2/"
			if v.Parent == dir {
				folder = "/dir/"
			}
			paths[id] = folder + v.RenderedName
		}
		if paths[costNode(31, n-1)] != "/dir2/Other Name.txt" {
			t.Fatalf("n = %d: the second group's last member shows at %q", n, paths[costNode(31, n-1)])
		}
		return visitsOf(func() {
			for id, path := range paths {
				if v, ok := s.Stat(path); !ok || v.ID != id {
					t.Fatalf("n = %d: Stat(%q) gave %x, %v; want %x", n, path, v.ID[:5], ok, id[:5])
				}
			}
		})
	})
}
