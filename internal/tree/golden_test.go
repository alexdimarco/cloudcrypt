// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The golden trees: the tree listing of F-211 of each vault vector under
// testdata/vectors, its expected-tree.txt (M2 design 11.1, 11.4). The
// vectors' other files come from internal/format's TestVectors, which sits
// below this package (design 5.2) and leaves expected-tree.txt to the tests
// here.

// updateTrees is the flag that make vectors passes: with it,
// TestMergeGoldenVaults writes each vault vector's expected-tree.txt from the
// reference merge before it checks the files.
var updateTrees = flag.Bool("update-trees", false, "write each vault vector's expected-tree.txt from the reference merge (make vectors)")

// goldenVectorsRoot is the folder of the golden vectors, seen from this
// package's folder, where go test runs.
var goldenVectorsRoot = filepath.Join("..", "..", "testdata", "vectors")

// goldenTreeFile is the file of a vault vector that holds its tree listing.
const goldenTreeFile = "expected-tree.txt"

// goldenVault is a vault vector read for the merge.
type goldenVault struct {
	name     string
	dir      string
	segments []goldenSegment // in ascending byte order of object id
}

// goldenSegment is one segment of a golden vault: its device's sequence
// number and its records as entries.
type goldenSegment struct {
	seq     uint64
	entries []Entry
}

// goldenEntries returns the entries of segments, segment by segment, in
// the order given.
func goldenEntries(segments []goldenSegment) []Entry {
	var out []Entry
	for _, sg := range segments {
		out = append(out, sg.entries...)
	}
	return out
}

// goldenVaultNames returns the names of the vectors under testdata/vectors
// whose folder holds a vault folder, in ascending order. It fails the test
// when there is none.
func goldenVaultNames(t *testing.T) []string {
	t.Helper()
	roots, err := filepath.Glob(filepath.Join(goldenVectorsRoot, "*", "vault"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range roots {
		names = append(names, filepath.Base(filepath.Dir(r)))
	}
	if len(names) == 0 {
		t.Fatalf("no vault vector under %s (run make vectors)", goldenVectorsRoot)
	}
	slices.Sort(names)
	return names
}

// goldenInputs reads a vector's inputs.txt, "name = value" lines (F-149).
func goldenInputs(t *testing.T, dir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "inputs.txt"))
	if err != nil {
		t.Fatalf("%v (run make vectors)", err)
	}
	text, ok := strings.CutSuffix(string(b), "\n")
	if !ok {
		t.Fatalf("%s/inputs.txt does not end with a line feed", dir)
	}
	in := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		name, value, ok := strings.Cut(line, " = ")
		if _, dup := in[name]; !ok || dup {
			t.Fatalf("%s/inputs.txt: %q is not a \"name = value\" line with a new name", dir, line)
		}
		in[name] = value
	}
	return in
}

// goldenKeys returns the vault keys the inputs state, by key id: each key_id
// line with the vault_key line of the same suffix (F-149).
func goldenKeys(t *testing.T, in map[string]string) map[[16]byte]*seal.Key {
	t.Helper()
	keys := make(map[[16]byte]*seal.Key)
	for name, value := range in {
		suffix, ok := strings.CutPrefix(name, "key_id")
		if !ok || suffix != "" && suffix[0] != '.' {
			continue
		}
		id, err1 := hex.DecodeString(value)
		k, err2 := hex.DecodeString(in["vault_key"+suffix])
		if err1 != nil || err2 != nil || len(id) != 16 || len(k) != seal.KeySize {
			t.Fatalf("inputs: %s and vault_key%s are not a 16-byte id and a %d-byte key in hex", name, suffix, seal.KeySize)
		}
		key := seal.Key(k)
		keys[[16]byte(id)] = &key
	}
	if len(keys) == 0 {
		t.Fatal("inputs: no key_id")
	}
	return keys
}

// readGoldenVault reads the vault folder of vector name through the store
// with internal/format, as the engine reads a vault (M2 design 3.1): each
// segment is checked against its name (F-161) and opened under the vault
// key its inputs.txt states for the segment's key id, and each record is
// copied into an Entry with its Home. A golden vault has no segment that
// fails, so any failure fails the test.
func readGoldenVault(t *testing.T, name string) goldenVault {
	t.Helper()
	dir := filepath.Join(goldenVectorsRoot, name)
	keys := goldenKeys(t, goldenInputs(t, dir))
	f, err := store.OpenFolder(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	items, err := f.List(ctx, store.KindSegment, "")
	if err != nil || len(items) == 0 {
		t.Fatalf("%s: no segment listed: %v (run make vectors)", name, err)
	}
	v := goldenVault{name: name, dir: dir}
	var ids []wire.ObjectID
	for _, it := range items {
		rel := "log/" + it.Name
		rc, err := f.Get(ctx, store.KindSegment, it.Name)
		if err != nil {
			t.Fatalf("%s: %s: %v", name, rel, err)
		}
		b, err := wire.ReadCapped(rc, format.SegmentMaxSize)
		rc.Close()
		if err != nil {
			t.Fatalf("%s: %s: %v", name, rel, err)
		}
		id, misnamed, err := format.IdentifySegment(rel, b)
		if err != nil || misnamed {
			t.Fatalf("%s: %s is not a segment under its own name: %v", name, rel, err)
		}
		h, _, err := format.ParseSegment(b)
		if err != nil {
			t.Fatalf("%s: %s: %v", name, rel, err)
		}
		k := keys[h.KeyID]
		if k == nil {
			t.Fatalf("%s: %s: the inputs state no vault key with id %x", name, rel, h.KeyID)
		}
		seg, err := format.OpenSegment(b, k)
		if err != nil {
			t.Fatalf("%s: %s: %v", name, rel, err)
		}
		sg := goldenSegment{seq: seg.Seq}
		for i, rec := range seg.Records() {
			sg.entries = append(sg.entries, Entry{
				Version: rec.VersionID, Kind: rec.Kind, Node: rec.NodeID, Parent: rec.ParentID, Name: rec.Name,
				NodeKind: rec.NodeKind, Size: rec.Size, Modified: rec.Modified, Executable: rec.Executable,
				Chunks: slices.Clone(rec.Chunks), Base: slices.Clone(rec.Base), Written: rec.Written,
				Target: rec.Target, Level: rec.Level,
				Home: Home{Segment: id, Index: i, KeyID: h.KeyID, Tag: seg.DeviceTag, Label: seg.Label, Time: seg.Time},
			})
		}
		at, _ := slices.BinarySearchFunc(ids, id, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
		ids = slices.Insert(ids, at, id)
		v.segments = slices.Insert(v.segments, at, sg)
	}
	return v
}

// goldenTreeLine matches the two line forms of F-211.
var goldenTreeLine = regexp.MustCompile(`^(` +
	`node [0-9a-f]{32} (live|deleted|kept) (file|folder|-) ([0-9a-f]{64}|-) (/|(/([0-9a-f]{2})+)+|-) ([0-9a-f]{32}|-)|` +
	`conflict [0-9a-f]{32} [0-9a-f]{64} (/|(/([0-9a-f]{2})+)+|-) ([0-9a-f]{32}|-)` +
	`)$`)

// goldenTreeForm lists where listing breaks the form of F-211: lines of
// one of its two forms, in ascending byte order with none twice, each ended
// by a line feed.
func goldenTreeForm(listing string) []string {
	text, ok := strings.CutSuffix(listing, "\n")
	if !ok || text == "" {
		return []string{"empty, or its last line has no line feed"}
	}
	var out []string
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if !goldenTreeLine.MatchString(line) {
			out = append(out, fmt.Sprintf("line %d, %q, is not a line of F-211", i+1, line))
		}
		if i > 0 && lines[i-1] >= line {
			out = append(out, fmt.Sprintf("line %d is not after line %d in byte order, or the same line twice", i+1, i))
		}
	}
	return out
}

// TestMergeGoldenVaults checks the golden trees (F-211; M2 design 11.1 and
// 11.4): for each vault vector under testdata/vectors, it reads the vault
// folder with internal/format and the vault keys of its inputs.txt, merges
// every record of every segment, with no refused version and no orphan root
// released, and fails unless the tree listing equals the vector's
// expected-tree.txt byte for byte, and has the form F-211 gives. The fresh
// merge (a Builder fed the segments in ascending order of object id) gives
// the listing; a Builder fed them in reverse, and Merge fed one segment at
// a time, in either order, never spilled, spilled after each merge, or
// spilled and round-tripped through the cache at random points, must give
// the same bytes. An expected-tree.txt in a folder with no vault folder
// fails too. With -update-trees (make vectors), the test first writes each
// expected-tree.txt from the fresh merge, so the check that follows also
// shows that every way of merging agrees. internal/format's TestVectors
// leaves these files to this test (F-148).
// Break it by: in Snapshot.Canonical, delete the two lines that set a
// conflict line's folder, so that it stays "-".
func TestMergeGoldenVaults(t *testing.T) {
	names := goldenVaultNames(t)
	stray, err := filepath.Glob(filepath.Join(goldenVectorsRoot, "*", goldenTreeFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range stray {
		if name := filepath.Base(filepath.Dir(p)); !slices.Contains(names, name) {
			t.Errorf("testdata/vectors/%s/%s: a tree listing of a vector that holds no vault", name, goldenTreeFile)
		}
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			v := readGoldenVault(t, name)
			listing := canonical(t, fresh(t, goldenEntries(v.segments), nil, nil))
			path := filepath.Join(v.dir, goldenTreeFile)
			if *updateTrees {
				if err := os.WriteFile(path, []byte(listing), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run make vectors)", err)
			}
			for _, p := range goldenTreeForm(string(want)) {
				t.Errorf("%s/%s: %s", name, goldenTreeFile, p)
			}
			if listing != string(want) {
				t.Fatalf("%s/%s differs from the fresh merge's tree listing; run make vectors if the merge or the vectors changed:\n%s\nwant:\n%s",
					name, goldenTreeFile, listing, want)
			}

			reversed := slices.Clone(v.segments)
			slices.Reverse(reversed)
			b := NewBuilder(newMemStore())
			for _, sg := range reversed {
				if err := b.Add(sg.entries); err != nil {
					t.Fatalf("Add: %v", err)
				}
			}
			s, err := b.Finish(nil, nil)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if got := canonical(t, s); got != listing {
				t.Errorf("the Builder fed the segments in reverse gives another listing:\n%s", got)
			}
			for order, segments := range map[string][]goldenSegment{"ascending": v.segments, "reversed": reversed} {
				for mode, modeName := range modeNames {
					u := newRunner(t, mode, uint64(len(name)))
					for _, sg := range segments {
						u.merge(step{add: sg.entries})
					}
					if got := canonical(t, u.s); got != listing {
						t.Errorf("Merge, one segment at a time in %s order of object id, %s, gives another listing:\n%s", order, modeName, got)
					}
				}
			}
		})
	}
}

// The planted markers that internal/format's vault generators put before
// every file and folder name (vecPlantFile and vecPlantFolder there).
const (
	goldenPlantFile   = "CCPLANT-file-name-W3KD "
	goldenPlantFolder = "CCPLANT-folder-name-Q7RZ "
)

// goldenHandTree is the tree listing of a golden vault, written out by hand
// from what its generator's doc comment says the vault holds and shows.
type goldenHandTree struct {
	t     *testing.T
	v     goldenVault
	lines []string
}

// node returns the one node that records of the vault place under the
// stored name name.
func (h *goldenHandTree) node(name string) format.NodeID {
	h.t.Helper()
	var found []format.NodeID
	for _, e := range goldenEntries(h.v.segments) {
		if (e.Kind == format.KindPut || e.Kind == format.KindMove) && e.Name == name && !slices.Contains(found, e.Node) {
			found = append(found, e.Node)
		}
	}
	if len(found) != 1 {
		h.t.Fatalf("%s: %d nodes are placed under the name %q, want 1", h.v.name, len(found), name)
	}
	return found[0]
}

// version returns the version of node n in the segment that the device
// whose label ends with " "+device wrote with sequence number seq.
func (h *goldenHandTree) version(n format.NodeID, device string, seq uint64) format.VersionID {
	h.t.Helper()
	var found []format.VersionID
	for _, sg := range h.v.segments {
		for _, e := range sg.entries {
			if sg.seq == seq && strings.HasSuffix(e.Home.Label, " "+device) && e.Node == n &&
				(e.Kind == format.KindPut || e.Kind == format.KindMove || e.Kind == format.KindDelete) {
				found = append(found, e.Version)
			}
		}
	}
	if len(found) != 1 {
		h.t.Fatalf("%s: segment %d of the %s holds %d versions of node %x, want 1", h.v.name, seq, device, len(found), n[:4])
	}
	return found[0]
}

// goldenPath returns the path of F-211 through the shown names given, "/"
// for none.
func goldenPath(names ...string) string {
	if len(names) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, n := range names {
		b.WriteString("/" + hex.EncodeToString([]byte(n)))
	}
	return b.String()
}

// live adds the line of a live node shown at the path through names.
func (h *goldenHandTree) live(n format.NodeID, kind string, winner format.VersionID, names ...string) {
	h.lines = append(h.lines, fmt.Sprintf("node %x live %s %x %s -", n[:], kind, winner[:], goldenPath(names...)))
}

// deleted adds the line of a deleted node.
func (h *goldenHandTree) deleted(n format.NodeID, kind string) {
	h.lines = append(h.lines, fmt.Sprintf("node %x deleted %s - - -", n[:], kind))
}

// kept adds the line of a folder kept for its children, shown at the path
// through names.
func (h *goldenHandTree) kept(n format.NodeID, names ...string) {
	h.lines = append(h.lines, fmt.Sprintf("node %x kept folder - %s -", n[:], goldenPath(names...)))
}

// conflict adds the line of a conflict head of node n whose representative
// rep shows in the folder at the path through names.
func (h *goldenHandTree) conflict(n format.NodeID, rep format.VersionID, names ...string) {
	h.lines = append(h.lines, fmt.Sprintf("conflict %x %x %s -", n[:], rep[:], goldenPath(names...)))
}

// listing returns the lines as a tree listing: sorted, each ended by a line
// feed.
func (h *goldenHandTree) listing() string {
	lines := slices.Sorted(slices.Values(h.lines))
	return strings.Join(lines, "\n") + "\n"
}

// goldenHandTrees writes out, for each golden vault, the tree its generator
// in internal/format/vectors_vault_test.go describes.
var goldenHandTrees = map[string]func(h *goldenHandTree){
	// One device writes a folder with two files, a large file, then moves
	// the first file to the root, deletes the second, and puts two more
	// files in the root.
	"vault-small": func(h *goldenHandTree) {
		docs := h.node(goldenPlantFolder + "Documents")
		notes := h.node(goldenPlantFile + "caf\u00e9 notes.txt")
		empty := h.node(goldenPlantFile + "empty.txt")
		large := h.node(goldenPlantFile + "large.bin")
		cp := h.node(goldenPlantFile + "first chunk copy.txt")
		script := h.node(goldenPlantFile + "run.sh")
		h.live(docs, "folder", h.version(docs, "laptop", 1), goldenPlantFolder+"Documents")
		h.live(notes, "file", h.version(notes, "laptop", 3), goldenPlantFile+"notes, moved.txt")
		h.deleted(empty, "file")
		h.live(large, "file", h.version(large, "laptop", 2), goldenPlantFile+"large.bin")
		h.live(cp, "file", h.version(cp, "laptop", 3), goldenPlantFile+"first chunk copy.txt")
		h.live(script, "file", h.version(script, "laptop", 3), goldenPlantFile+"run.sh")
	},
	// Two devices edit one file: the desk's later version holds the plain
	// name and the phone's is a conflict head in the same folder (M2 design
	// 11.1).
	"vault-conflict": func(h *goldenHandTree) {
		shared := h.node(goldenPlantFolder + "Shared")
		plan := h.node(goldenPlantFile + "plan.txt")
		h.live(shared, "folder", h.version(shared, "desk", 1), goldenPlantFolder+"Shared")
		h.live(plan, "file", h.version(plan, "desk", 2), goldenPlantFolder+"Shared", goldenPlantFile+"plan.txt")
		h.conflict(plan, h.version(plan, "phone", 1), goldenPlantFolder+"Shared")
	},
	// One device writes a file three times, across a key replacement.
	"vault-replaced-key": func(h *goldenHandTree) {
		reports := h.node(goldenPlantFolder + "Reports")
		report := h.node(goldenPlantFile + "report.txt")
		h.live(reports, "folder", h.version(reports, "laptop", 1), goldenPlantFolder+"Reports")
		h.live(report, "file", h.version(report, "laptop", 3), goldenPlantFolder+"Reports", goldenPlantFile+"report.txt")
	},
	// Condition M2R-37's vault, as vecVaultMerge's doc comment says it
	// shows.
	"vault-merge": func(h *goldenHandTree) {
		docs := goldenPlantFolder + "Docs"
		recovered := "Recovered (CloudCrypt 2)"
		n := func(name string) format.NodeID { return h.node(name) }
		D, readme, upper := n(docs), n(goldenPlantFile+"Readme.TXT"), n(goldenPlantFile+"README.txt")
		lookalike := n(fmt.Sprintf("%sreadme (%x).TXT", goldenPlantFile, upper[:4]))
		plan, budget, notes := n(goldenPlantFile+"plan.txt"), n(goldenPlantFile+"budget.txt"), n(goldenPlantFile+"notes.txt")
		strasse, strasseUpper, old := n(goldenPlantFile+"Stra\u00dfe.txt"), n(goldenPlantFile+"STRASSE.TXT"), n(goldenPlantFile+"old.txt")
		projects, clients, todo := n(goldenPlantFolder+"Projects"), n(goldenPlantFolder+"Clients"), n(goldenPlantFile+"todo.txt")
		drafts, draft, reports := n(goldenPlantFolder+"Drafts"), n(goldenPlantFile+"draft.txt"), n(goldenPlantFolder+"Reports")
		cafe, cafeUpper := n(goldenPlantFolder+"Caf\u00e9"), n(goldenPlantFolder+"CAF\u00c9")
		rootFolder, rootFile := n("recovered"), n("Recovered (CloudCrypt)")

		h.live(D, "folder", h.version(D, "desk", 1), docs)
		h.live(readme, "file", h.version(readme, "desk", 2), docs, goldenPlantFile+"Readme.TXT")
		h.live(upper, "file", h.version(upper, "phone", 1), docs, fmt.Sprintf("%sREADME (%x).txt", goldenPlantFile, upper[:8]))
		h.live(lookalike, "file", h.version(lookalike, "desk", 3), docs, fmt.Sprintf("%sreadme (%x).TXT", goldenPlantFile, upper[:4]))
		h.live(plan, "file", h.version(plan, "phone", 1), docs, goldenPlantFile+"plan.txt")
		h.live(budget, "file", h.version(budget, "desk", 2), docs, goldenPlantFile+"budget.txt")
		h.conflict(budget, h.version(budget, "phone", 1), docs)
		h.live(notes, "file", h.version(notes, "desk", 2), docs, goldenPlantFile+"notes.txt")
		h.live(strasse, "file", h.version(strasse, "desk", 1), docs, goldenPlantFile+"Stra\u00dfe.txt")
		h.live(strasseUpper, "file", h.version(strasseUpper, "phone", 1), docs, goldenPlantFile+"STRASSE.TXT")
		h.deleted(old, "file")
		h.live(projects, "folder", h.version(projects, "desk", 2), recovered, goldenPlantFolder+"Projects")
		h.live(clients, "folder", h.version(clients, "phone", 1), recovered, goldenPlantFolder+"Projects", goldenPlantFolder+"Clients")
		h.live(todo, "file", h.version(todo, "desk", 1), recovered, goldenPlantFolder+"Projects", goldenPlantFolder+"Clients", goldenPlantFile+"todo.txt")
		h.kept(drafts, goldenPlantFolder+"Drafts")
		h.live(draft, "file", h.version(draft, "phone", 1), goldenPlantFolder+"Drafts", goldenPlantFile+"draft.txt")
		h.live(reports, "folder", h.version(reports, "desk", 2), goldenPlantFolder+"Archive")
		h.live(cafe, "folder", h.version(cafe, "desk", 1), goldenPlantFolder+"Caf\u00e9")
		h.live(cafeUpper, "folder", h.version(cafeUpper, "phone", 1), fmt.Sprintf("%sCAF\u00c9 (%x)", goldenPlantFolder, cafeUpper[:4]))
		h.live(rootFolder, "folder", h.version(rootFolder, "phone", 1), "recovered")
		h.live(rootFile, "file", h.version(rootFile, "desk", 3), "Recovered (CloudCrypt)")
	},
}

// TestMergeGoldenVaultsAsDesigned checks the fresh merge of each golden
// vault against the tree that its generator's doc comment, in
// internal/format/vectors_vault_test.go, says it shows, written out here by
// hand from the vault's records, so that expected-tree.txt, which make
// vectors writes from the merge, cannot take in a merge bug unseen. For
// vault-conflict that is M2 design 11.1's statement: the desk's later
// version holds the plain name, and the phone's is a conflict head in the
// same folder. For vault-merge (condition M2R-37) it covers a collision
// suffix lengthened to 16 hex characters and one added at the end of a
// name with no extension, names that do not collide, an applied discard,
// void discards, a group of two members, a folder's losing placement, a
// folder kept for a child, a deleted file, a cycle and Recovered's own
// name. A vault vector with no tree written out here fails, so a new one
// gets one.
// Break it by: in placer.cycles, cut each cycle at its earliest edge
// (p.later(y, cut) < 0), so Clients goes to Recovered with Projects in it.
func TestMergeGoldenVaultsAsDesigned(t *testing.T) {
	names := goldenVaultNames(t)
	for name := range goldenHandTrees {
		if !slices.Contains(names, name) {
			t.Errorf("%s has a tree written out by hand but is not a vault vector under testdata/vectors", name)
		}
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			write := goldenHandTrees[name]
			if write == nil {
				t.Fatalf("vault vector %s has no tree written out by hand in goldenHandTrees", name)
			}
			v := readGoldenVault(t, name)
			h := &goldenHandTree{t: t, v: v}
			write(h)
			want := h.listing()
			if got := canonical(t, fresh(t, goldenEntries(v.segments), nil, nil)); got != want {
				t.Errorf("the merge of %s gives:\n%s\nthe tree its generator describes is:\n%s", name, got, want)
			}
			t.Logf("%s: %d lines, as its generator describes", name, len(h.lines))
		})
	}
}
