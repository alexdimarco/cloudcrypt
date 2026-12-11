// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The tree sets: record sets of the property tests' generators, each with
// the reference merge's tree listing (F-211), written to a file that the
// independent decoder's tree reads and compares its own listing with
// (internal/specdecoder, TestTreeSets), so that the two trees are compared
// on random sets as on the golden vaults (M2 design 11.1, 11.4; known item
// (l) of slice 2's review). The decoder imports nothing of this module
// (F-153), so the sets reach it as the golden vaults' tree listings do: as
// files the reference's generator writes, never by hand. Each record is
// the bytes section 7 gives it, under the version id its set gives it,
// which is a label's hash and not the record's (F-129), so that sets with
// records no writer makes, such as loops of bases, are compared too. The
// listing is that of a device that refused the set's refused versions and
// released no orphan root, since the decoder has no release step (F-211's
// reading for the golden vaults).

// updateTreeSets is the flag that writes the tree sets' file from the
// generators and the reference merge.
var updateTreeSets = flag.Bool("update-tree-sets", false, "write the tree sets' file, testdata/tree-sets/sets.txt.gz, from the property tests' generators and the reference merge")

// manyTreeSets is the flag that also writes, to the path it gives, a file
// of the same form with many more sets (treeSets with many), which the
// decoder's TestTreeSets reads with its own -tree-sets flag: a wider
// comparison than the file in the repository holds, run by hand.
var manyTreeSets = flag.String("many-tree-sets", "", "also write a tree sets' file with many more sets to this path, for the decoder's -tree-sets flag")

// treeSetsPath is the tree sets' file, seen from this package's folder.
var treeSetsPath = filepath.Join("..", "..", "testdata", "tree-sets", "sets.txt.gz")

// treeSetsHeader opens the file's text; the decoder skips lines that start
// with "#".
const treeSetsHeader = `# CloudCrypt tree sets, format 1. Written by internal/tree's TestTreeSetsFile
# with -update-tree-sets, from the record sets of its property tests'
# generators, and read by internal/specdecoder's TestTreeSets. Do not edit.
# Each set: "set" and its name; a "record" line per record, as many as the
# set holds, copies included, with its version id (64 hex) and its bytes as
# section 7 encodes them (hex); a "refused" line per refused version, with
# its version id, node id (32 hex) and base ids; a "tree" line per line of
# the reference merge's tree listing (F-211), with no orphan root
# released; and "end".
`

// treeSet is one record set of the file.
type treeSet struct {
	name    string
	entries []Entry
	refused map[format.VersionID]Refused
}

// treeSets returns the sets the file holds, in order: wide sets, cache
// sets, random sets and FuzzMerge's seeds as their generators make them,
// the fixed set of TestCodeVersionPinned and the deleted nodes' set
// [judgement: enough seeds of each to hold every case the generators make,
// in a file of about a quarter of a MiB]. With many, it gives many more
// seeds of each generator and four large wide sets, for a file written by
// hand to a path of one's own (-many-tree-sets).
func treeSets(many bool) []treeSet {
	wide, cache, random, large := uint64(16), uint64(12), uint64(12), uint64(0)
	if many {
		wide, cache, random, large = 400, 200, 200, 4
	}
	var out []treeSet
	for seed := range wide {
		entries, refused, _, _ := wideSet(seed)
		out = append(out, treeSet{fmt.Sprint("wide ", seed), entries, refused})
	}
	for seed := range cache {
		entries, refused, _, _ := cacheSet(seed)
		out = append(out, treeSet{fmt.Sprint("cache ", seed), entries, refused})
	}
	for seed := range random {
		entries, refused, _ := randomSet(seed)
		out = append(out, treeSet{fmt.Sprint("random ", seed), entries, refused})
	}
	for i, data := range fuzzMergeSeeds() {
		if fs := decodeFuzzMergeSet(data); fs != nil {
			out = append(out, treeSet{fmt.Sprint("fuzz seed ", i), fs.kept, fs.refused})
		}
	}
	for seed := range large {
		entries, refused, _, _ := largeWideSet(seed)
		out = append(out, treeSet{fmt.Sprint("large wide ", seed), entries, refused})
	}
	entries, refused, _ := goldenSet()
	out = append(out, treeSet{"golden", entries, refused})
	out = append(out, treeSet{"deleted", deletedSet(), nil})
	return out
}

// appendRecord appends e's record as section 7 encodes it: the kind byte,
// the body's length as a uvarint and the body, the fields of e's kind in
// ascending order of tag, each a tag, a uvarint length and the value. A
// move or a delete with no base and a put with no base leave the base
// field out, as a record of no base would; a kind the merge ignores has an
// empty body.
func appendRecord(b []byte, e *Entry) []byte {
	var body []byte
	field := func(tag byte, v []byte) {
		body = append(body, tag)
		body = binary.AppendUvarint(body, uint64(len(v)))
		body = append(body, v...)
	}
	be64 := func(v int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(v)) }
	bases := func() {
		if len(e.Base) > 0 {
			var v []byte
			for _, id := range e.Base {
				v = append(v, id[:]...)
			}
			field(0x09, v)
		}
	}
	switch e.Kind {
	case format.KindPut:
		field(0x01, e.Node[:])
		field(0x02, e.Parent[:])
		field(0x03, []byte(e.Name))
		field(0x04, []byte{byte(e.NodeKind)})
		file := e.NodeKind == format.NodeFile
		if file {
			field(0x05, binary.AppendUvarint(nil, e.Size))
		}
		field(0x06, be64(e.Modified))
		if file {
			x := byte(0)
			if e.Executable {
				x = 1
			}
			field(0x07, []byte{x})
			var list []byte
			for _, c := range e.Chunks {
				list = append(list, byte(c.Location))
				list = append(list, c.ChunkID[:]...)
				if c.Location != format.InlineHere {
					list = append(list, c.Object[:]...)
				}
				if c.Location == format.InPack {
					list = binary.AppendUvarint(list, c.Offset)
					list = binary.AppendUvarint(list, uint64(c.SealedLen))
				}
				list = binary.AppendUvarint(list, uint64(c.PlainLen))
			}
			field(0x08, list)
		}
		bases()
		field(0x0a, be64(e.Written))
	case format.KindMove:
		field(0x01, e.Node[:])
		field(0x02, e.Parent[:])
		field(0x03, []byte(e.Name))
		bases()
		field(0x0a, be64(e.Written))
	case format.KindDelete:
		field(0x01, e.Node[:])
		bases()
		field(0x0a, be64(e.Written))
	case format.KindDiscard:
		field(0x01, e.Node[:])
		field(0x0a, be64(e.Written))
		field(0x0b, e.Target[:])
	case format.KindRaiseMinWriter:
		field(0x0c, binary.BigEndian.AppendUint16(nil, e.Level))
	}
	b = append(b, byte(e.Kind))
	b = binary.AppendUvarint(b, uint64(len(body)))
	return append(b, body...)
}

// treeSetsText returns the file's text: the header, and each set with its
// records, its refused versions in ascending order of id and the reference
// merge's tree listing. It fails the test when two records of a set have
// one version id but different bytes, which the decoder and the merge
// could each keep differently (F-199 makes them one version).
func treeSetsText(t *testing.T, many bool) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(treeSetsHeader)
	for _, set := range treeSets(many) {
		fmt.Fprintf(&sb, "set %s\n", set.name)
		seen := make(map[format.VersionID][]byte)
		for i := range set.entries {
			e := &set.entries[i]
			rec := appendRecord(nil, e)
			if prev, ok := seen[e.Version]; ok && !bytes.Equal(prev, rec) {
				t.Fatalf("set %s: two records of version %s differ", set.name, lbl(e.Version))
			}
			seen[e.Version] = rec
			fmt.Fprintf(&sb, "record %x %x\n", e.Version[:], rec)
		}
		ids := slices.SortedFunc(func(yield func(format.VersionID) bool) {
			for id := range set.refused {
				if !yield(id) {
					return
				}
			}
		}, func(a, b format.VersionID) int { return bytes.Compare(a[:], b[:]) })
		for _, id := range ids {
			r := set.refused[id]
			fmt.Fprintf(&sb, "refused %x %x", id[:], r.Node[:])
			for _, b := range r.Base {
				fmt.Fprintf(&sb, " %x", b[:])
			}
			sb.WriteString("\n")
		}
		for _, line := range strings.SplitAfter(canonical(t, fresh(t, set.entries, set.refused, nil)), "\n") {
			if line != "" {
				sb.WriteString("tree " + line)
			}
		}
		sb.WriteString("end\n")
	}
	return sb.String()
}

// TestTreeSetsFile checks that the tree sets' file holds, byte for byte
// once decompressed, what the generators and the reference merge give
// now, so that the listings the independent decoder compares its own with
// are the merge's, never written by hand; with -update-tree-sets it writes
// the file first, compressed (the bytes of the compressed file may differ
// between Go releases, so only its text is compared). Run that only when
// the merge or a generator changes, and say why in the commit, as for the
// golden vaults' expected-tree.txt (make vectors).
// Break it by: in Snapshot.Canonical, write a node's stored name instead
// of its rendered name, so that the listings of the sets whose names
// collide differ from the file's.
func TestTreeSetsFile(t *testing.T) {
	text := treeSetsText(t, false)
	if *updateTreeSets {
		if err := os.MkdirAll(filepath.Dir(treeSetsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		writeTreeSets(t, treeSetsPath, text)
	}
	if *manyTreeSets != "" {
		writeTreeSets(t, *manyTreeSets, treeSetsText(t, true))
	}
	f, err := os.Open(treeSetsPath)
	if err != nil {
		t.Fatalf("the tree sets' file is missing (%v): write it with go test ./internal/tree -run TestTreeSetsFile -update-tree-sets", err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		t.Fatalf("%s: %v", treeSetsPath, err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("%s: %v", treeSetsPath, err)
	}
	if string(got) == text {
		return
	}
	// Name the first set that differs, and its first line.
	want := strings.Split(text, "\n")
	have := strings.Split(string(got), "\n")
	set := "the header"
	for i := 0; i < max(len(want), len(have)); i++ {
		var w, h string
		if i < len(want) {
			w = want[i]
		}
		if i < len(have) {
			h = have[i]
		}
		if strings.HasPrefix(w, "set ") {
			set = strings.TrimPrefix(w, "set ")
		}
		if w != h {
			t.Fatalf("%s differs from what the generators and the merge give now, first in %s, line %d:\n file: %.200s\n  now: %.200s\nwrite it again with go test ./internal/tree -run TestTreeSetsFile -update-tree-sets when the merge or a generator changed on purpose",
				treeSetsPath, set, i+1, h, w)
		}
	}
}

// writeTreeSets writes text to path, compressed with gzip.
func writeTreeSets(t *testing.T, path, text string) {
	t.Helper()
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(zw, text); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
