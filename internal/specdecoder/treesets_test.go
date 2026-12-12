// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tree sets: record sets that the reference merge's generators make,
// each with the reference's tree listing, in a file that the reference's
// tests write and check (internal/tree, TestTreeSetsFile), never by hand,
// as the golden vaults' expected-tree.txt are written. The decoder reads
// the file as data, like a vault, so it shares no code with the reference
// (F-153), and merges each set with its own tree: random sets thus reach
// both trees, as the golden vaults and their few records do (M2 design
// 11.1).

// treeSetsFile is the tree sets' file; the -tree-sets flag names another,
// such as one the reference wrote with many more sets (its
// -many-tree-sets flag).
var treeSetsFile = flag.String("tree-sets", filepath.Join("..", "..", "testdata", "tree-sets", "sets.txt.gz"), "the tree sets' file TestTreeSets reads")

// fileTreeSet is one record set of the file: its records, its refused
// versions, its release set, and the reference's tree listing.
type fileTreeSet struct {
	name    string
	recs    []record
	refused map[string]refusedVersion
	release map[orphanRoot]bool
	tree    []byte
}

// readTreeSets reads the tree sets' file: a gzip stream of lines, "#"
// lines skipped, each set "set" and its name, a "record" line per record
// (version id and bytes, in hex), a "refused" line per refused version
// (version id, node id and base ids, in hex), a "release" line per orphan
// root of the release set (node id and the id that holds it back, in hex,
// F-207), a "tree" line per line of the listing, and "end".
func readTreeSets(path string) ([]fileTreeSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(nil, 1<<24)
	var sets []fileTreeSet
	var cur *fileTreeSet
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		word, rest, _ := strings.Cut(line, " ")
		fail := func(why string) error { return fmt.Errorf("%s, line %d: %s", path, n, why) }
		switch {
		case strings.HasPrefix(line, "#"):
		case word == "set" && cur == nil:
			sets = append(sets, fileTreeSet{name: rest, refused: map[string]refusedVersion{}, release: map[orphanRoot]bool{}})
			cur = &sets[len(sets)-1]
		case cur == nil:
			return nil, fail("a line outside a set")
		case word == "record":
			id, raw, ok := strings.Cut(rest, " ")
			v, err1 := hex.DecodeString(id)
			b, err2 := hex.DecodeString(raw)
			if !ok || err1 != nil || err2 != nil || len(v) != 32 {
				return nil, fail("a record line that does not read")
			}
			r, err := treeSetRecord(v, b)
			if err != nil {
				return nil, fail(err.Error())
			}
			cur.recs = append(cur.recs, r)
		case word == "refused":
			fields := strings.Fields(rest)
			var ids [][]byte
			for _, x := range fields {
				b, err := hex.DecodeString(x)
				if err != nil {
					return nil, fail("a refused line that does not read")
				}
				ids = append(ids, b)
			}
			if len(ids) < 2 || len(ids[0]) != 32 || len(ids[1]) != 16 {
				return nil, fail("a refused line that does not read")
			}
			r := refusedVersion{node: string(ids[1])}
			for _, b := range ids[2:] {
				r.bases = append(r.bases, string(b))
			}
			cur.refused[string(ids[0])] = r
		case word == "release":
			node, holder, ok := strings.Cut(rest, " ")
			n, err1 := hex.DecodeString(node)
			h, err2 := hex.DecodeString(holder)
			if !ok || err1 != nil || err2 != nil || len(n) != 16 || len(h) != 16 {
				return nil, fail("a release line that does not read")
			}
			cur.release[orphanRoot{string(n), string(h)}] = true
		case word == "tree":
			cur.tree = append(cur.tree, rest+"\n"...)
		case line == "end":
			cur = nil
		default:
			return nil, fail("a line of no kind the file has")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cur != nil {
		return nil, fmt.Errorf("%s: set %s has no end", path, cur.name)
	}
	return sets, nil
}

// treeSetRecord reads one record's bytes (section 7): a kind byte, the
// body's length and the body, whose fields, for a kind the merge reads,
// are a tag, a length and a value each, in strictly ascending order of tag
// (F-118, F-120, F-121). Its version id is the one the file gives, which
// need not be the hash of its bytes, so that sets with records no writer
// makes, such as loops of bases, can be merged (F-129).
func treeSetRecord(version, raw []byte) (record, error) {
	r := &reader{b: raw}
	rec := record{version: version, kind: byte(r.num(1))}
	body := r.take(r.varint())
	r.need(len(r.b) == 0, "bytes after the record's body (F-118)")
	switch rec.kind {
	case 0x01, 0x02, 0x03, 0x04, 0x85:
		b := &reader{b: body}
		for len(b.b) > 0 && b.err == nil {
			f := field{tag: byte(b.num(1))}
			f.value = b.take(b.varint())
			b.need(f.tag != 0x00 && f.tag != 0x80, "invalid field tag 0x%02x (F-120)", f.tag)
			b.need(len(rec.fields) == 0 || f.tag > rec.fields[len(rec.fields)-1].tag, "field tag 0x%02x out of order (F-121)", f.tag)
			rec.fields = append(rec.fields, f)
		}
		r.need(b.err == nil, "%v", b.err)
	}
	if r.err != nil {
		return record{}, fmt.Errorf("record %x: %w", version, r.err)
	}
	return rec, nil
}

// TestTreeSets merges each record set of the tree sets' file with the
// decoder's tree, with the set's refused versions and its release set
// (F-207 since its amendment of 2026-12-12; finding
// rules/rules/f207-root-identity-unstated), and requires its tree listing
// to equal the reference merge's, byte for byte (F-211). The sets are
// those the reference's property tests generate: wide sets, where
// conflicts, groups, moves whose chain meets a delete or a refused
// version, folders kept for their children, cycles, orphan roots under
// parents with no version or of a kind not known, released or not, the
// roots of one node released together or apart, collisions, bases across
// nodes, loops of bases at one place, copies in several segments and equal
// and negative written times occur often; cache sets and random sets;
// FuzzMerge's seeds; the fixed set that holds a case of each outcome of
// F-199 to F-210; and the fixed set of names that are not ASCII, whose
// collision keys fold together, and of Recovered's lengthened names. The
// file's header counts the records that hold field values section 7
// refuses (F-127), on which the two trees would be compared outside the
// specification: none since 2026-12-12, when the reference's merge began
// to refuse such values and its generators stopped writing them (finding
// merge/checkentry-accepts-format-refused-fields). It fails, never skips,
// when the file is missing, and when it holds no set.
// It cites the rules that no line of ci/rules-later.txt holds: F-200,
// F-202, F-203 and F-207 wait there for doctor's tests and the engine's
// orphan clock, though the sets reach their merge too.
// Rules: F-199, F-201, F-204, F-205, F-206, F-208, F-209, F-210, F-211.
// Break it by: in tree_test.go, make since return a version's own written
// time always, so that in the sets where an edit, or a loop of bases,
// keeps a node's name in a collision group, the other node keeps it
// instead and the listings differ.
func TestTreeSets(t *testing.T) {
	sets, err := readTreeSets(*treeSetsFile)
	if err != nil {
		t.Fatalf("the tree sets' file: %v (internal/tree's TestTreeSetsFile writes it with -update-tree-sets)", err)
	}
	if len(sets) == 0 {
		t.Fatalf("%s holds no set", *treeSetsFile)
	}
	differ := 0
	for _, set := range sets {
		tr, err := mergeTree(set.recs, set.refused, set.release)
		var got []byte
		if err == nil {
			got = tr.listing()
		}
		switch {
		case err != nil:
			differ++
			t.Errorf("set %s: the decoder's merge refuses its records: %v", set.name, err)
		case !bytes.Equal(got, set.tree):
			differ++
			t.Errorf("set %s: the decoder's tree listing differs from the reference's (- reference, + decoder):\n%s", set.name, lineDiff(set.tree, got))
		}
	}
	t.Logf("%d sets, %d differ", len(sets), differ)
}
