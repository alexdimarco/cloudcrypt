// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// vecUpdate is the flag that `make vectors` passes (F-148): with it,
// TestVectors rewrites testdata/vectors from the reference code before it
// checks the files.
var vecUpdate = flag.Bool("update-vectors", false, "rewrite testdata/vectors from the reference code (make vectors)")

// vecRoot is the folder of the golden vectors, seen from this package's
// folder, where go test runs.
var vecRoot = filepath.Join("..", "..", "testdata", "vectors")

// The test-only Argon2id numbers of F-150, and a floor that accepts them
// (design D2).
var (
	vecArgon = seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	vecFloor = seal.TestOnlyFloor(64, 1)
)

// The clock of every vector (F-179): the n-th time the reference code asks
// for, counting from 0, is vecClockStart + n × vecClockStep nanoseconds.
// vecClockStart is 2026-12-01T00:00:00Z, and the step is one second.
const (
	vecClockStart int64 = 1_796_083_200_000_000_000
	vecClockStep  int64 = 1_000_000_000
)

// vecVector is one row of the vector table of section 9 (F-149).
type vecVector struct {
	name string
	// gen writes the vector from the reference code and returns its files
	// by slash-separated path inside the vector's folder. A vault vector
	// writes its vault folder into dir/vault through store.Folder.PutNew
	// instead of returning it.
	gen func(t *testing.T, dir string) map[string][]byte
}

// vecTable returns the vectors of F-149, in the specification's order.
func vecTable() []vecVector {
	return []vecVector{
		{"hkdf", vecHKDF},
		{"chunk-id", vecChunkID},
		{"argon2id", vecArgon2id},
		{"slot", vecSlot},
		{"key-file", vecKeyFile},
		{"key-file-cutoff", vecKeyFileCutoff},
		{"pack", vecPack},
		{"segment", vecSegment},
		{"vault-small", vecVaultSmall},
		{"vault-conflict", vecVaultConflict},
		{"vault-replaced-key", vecVaultReplacedKey},
		{"vault-merge", vecVaultMerge},
		{"recovery-key", vecRecoveryKey},
		{"recovery-key-refusals", vecRecoveryKeyRefusals},
	}
}

// vecTreeListing is the one file of a vector that the reference code of
// this package does not write: a vault vector's tree listing (F-211), which
// comes from the reference merge in internal/tree, above this package
// (design 5.2). internal/tree's TestMergeGoldenVaults writes it (make
// vectors) and checks it; anywhere but at the top of a vault vector's
// folder it is an extra file here (F-148).
const vecTreeListing = "expected-tree.txt"

// TestVectors checks the golden test vectors of section 9. It regenerates
// every vector of the table from the reference code, in memory and, for a
// vault, in a temporary folder through store.Folder.PutNew, and fails on
// any byte that differs from the files under testdata/vectors, naming the
// vector, the file and the first differing offset. It also fails on a file
// the reference code writes that is missing, and on a file or a vector
// folder it does not write, except a vault vector's expected-tree.txt,
// which internal/tree's TestMergeGoldenVaults writes and checks. With
// -update-vectors (make vectors) it first rewrites testdata/vectors, so the
// check that follows also shows that two generations give the same bytes.
// It also reads docs/format-spec.md and fails unless the reference code's
// vectors are exactly the rows of the table of section 9, in its order, and
// its input names exactly the section's list of input names (F-149).
// Rules: F-148, F-149, F-151, F-179.
// Break it by: in EncodeSegment, draw the segment's salt from
// seal.SystemSource() instead of src (or change any byte of a file under
// testdata/vectors other than an expected-tree.txt, or add a row to the
// vector table of section 9).
func TestVectors(t *testing.T) {
	names, inputs := vecSpecTable(t)
	var table []string
	for _, v := range vecTable() {
		table = append(table, v.name)
	}
	if !slices.Equal(table, names) {
		t.Errorf("the reference code writes the vectors %q, but the table of section 9 of %s names %q (F-149)", table, vecSpecPath, names)
	}
	if !slices.Equal(vecInputNames, inputs) {
		t.Errorf("the reference code writes the input names %q, but section 9 of %s lists %q (F-149)", vecInputNames, vecSpecPath, inputs)
	}
	if *vecUpdate {
		vecRewrite(t)
	}
	golden := vecReadGolden(t)
	for _, v := range vecTable() {
		want := golden[v.name]
		if slices.Contains(vecVaultNames, v.name) {
			delete(want, vecTreeListing)
		}
		vecCompare(t, v.name, vecGenerate(t, v), want)
		delete(golden, v.name)
	}
	for _, name := range slices.Sorted(maps.Keys(golden)) {
		t.Errorf("testdata/vectors/%s is not a vector of the table of F-149: the reference code writes no such folder", name)
	}
}

// vecSpecPath is the format specification, seen from this package's
// folder.
var vecSpecPath = filepath.Join("..", "..", "docs", "format-spec.md")

// vecSpecTable reads section 9 of the specification and returns the names
// of its vectors, the first cell of each row of its table that begins with
// a name in backquotes, and its input names, each name in backquotes in the
// sentence that begins "The input names:", both in the document's order.
func vecSpecTable(t *testing.T) (vectors, inputs []string) {
	t.Helper()
	b, err := os.ReadFile(vecSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n## 9. Test vectors\n")
	section, _, _ = strings.Cut(section, "\n## ")
	if !ok {
		t.Fatalf("%s has no section \"## 9. Test vectors\"", vecSpecPath)
	}
	quoted := func(s string) []string {
		var names []string
		for {
			_, rest, ok := strings.Cut(s, "`")
			if !ok {
				return names
			}
			name, after, ok := strings.Cut(rest, "`")
			if !ok {
				return names
			}
			names = append(names, name)
			s = after
		}
	}
	for _, line := range strings.Split(section, "\n") {
		if cell, ok := strings.CutPrefix(line, "| `"); ok {
			name, _, _ := strings.Cut(cell, "`")
			vectors = append(vectors, name)
		}
	}
	_, list, ok := strings.Cut(section, "The input names:")
	list, _, _ = strings.Cut(list, ". ")
	if !ok || len(vectors) == 0 {
		t.Fatalf("section 9 of %s has no vector table or no sentence \"The input names:\"", vecSpecPath)
	}
	return vectors, quoted(list)
}

// vecRewrite replaces testdata/vectors with the vectors the reference code
// writes now (make vectors, F-148).
func vecRewrite(t *testing.T) {
	t.Helper()
	if err := os.RemoveAll(vecRoot); err != nil {
		t.Fatal(err)
	}
	for _, v := range vecTable() {
		dir := filepath.Join(vecRoot, v.name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for p, b := range v.gen(t, dir) {
			full := filepath.Join(dir, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// vecGenerate regenerates vector v in memory and in a temporary folder, and
// returns all of its files.
func vecGenerate(t *testing.T, v vecVector) map[string][]byte {
	t.Helper()
	dir := t.TempDir()
	files := v.gen(t, dir)
	written, err := vecReadTree(dir)
	if err != nil {
		t.Fatalf("vector %s: %v", v.name, err)
	}
	for p, b := range written {
		if _, ok := files[p]; ok {
			t.Fatalf("vector %s: %s is both written and returned", v.name, p)
		}
		files[p] = b
	}
	return files
}

// vecReadGolden returns the files under testdata/vectors by vector name,
// each by its path inside the vector's folder.
func vecReadGolden(t *testing.T) map[string]map[string][]byte {
	t.Helper()
	files, err := vecReadTree(vecRoot)
	if errors.Is(err, fs.ErrNotExist) {
		t.Fatal("testdata/vectors does not exist: run make vectors (F-148)")
	}
	if err != nil {
		t.Fatal(err)
	}
	golden := make(map[string]map[string][]byte)
	for p, b := range files {
		name, rest, _ := strings.Cut(p, "/")
		if golden[name] == nil {
			golden[name] = make(map[string][]byte)
		}
		golden[name][rest] = b
	}
	return golden
}

// vecCompare fails t on every difference between the files the reference
// code wrote for the vector name (got) and its golden files (want).
func vecCompare(t *testing.T, name string, got, want map[string][]byte) {
	t.Helper()
	for _, p := range slices.Sorted(maps.Keys(got)) {
		w, ok := want[p]
		if !ok {
			t.Errorf("vector %s: testdata/vectors/%s/%s is missing; run make vectors if the format changed (F-148)", name, name, p)
			continue
		}
		if at := vecFirstDiff(got[p], w); at >= 0 {
			t.Errorf("vector %s: testdata/vectors/%s/%s differs from the reference code at byte offset %d (the file has %d bytes, the reference code writes %d)",
				name, name, p, at, len(w), len(got[p]))
		}
	}
	for _, p := range slices.Sorted(maps.Keys(want)) {
		if _, ok := got[p]; !ok {
			t.Errorf("vector %s: testdata/vectors/%s/%s is an extra file, which the reference code does not write", name, name, p)
		}
	}
}

// vecFirstDiff returns the offset of the first byte at which a and b
// differ, the shorter length when one is a prefix of the other, or -1 when
// they are equal.
func vecFirstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := range n {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return n
	}
	return -1
}

// vecReadTree returns every file under root by its slash-separated path
// relative to root. Anything that is neither a folder nor a regular file is
// an error, so nothing else can stand in for a vector file.
func vecReadTree(root string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file", filepath.ToSlash(rel))
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = b
		return nil
	})
	return files, err
}

// vecSource draws from the deterministic source of one vector (F-151) and
// fails the test on a broken draw.
type vecSource struct {
	t testing.TB
	*seal.Source
}

// vecNewSource returns the source of the vector named vector.
func vecNewSource(t testing.TB, vector string) vecSource {
	return vecSource{t, seal.TestOnlySource(vector)}
}

// id draws a vault id, key id, device tag or node id.
func (s vecSource) id() [seal.IDSize]byte {
	id, err := s.ID()
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// key draws a vault key or a recovery key.
func (s vecSource) key() seal.Key {
	k, err := s.Key()
	if err != nil {
		s.t.Fatal(err)
	}
	return k
}

// salt draws a salt.
func (s vecSource) salt() [seal.SaltSize]byte {
	salt, err := s.Salt()
	if err != nil {
		s.t.Fatal(err)
	}
	return salt
}

// vecClock gives a vector's times in the order the reference code asks for
// them (F-179).
type vecClock struct{ n int64 }

// next returns the next time.
func (c *vecClock) next() int64 {
	at := vecClockStart + c.n*vecClockStep
	c.n++
	return at
}

// vecInputNames are the input names of section 9, in the specification's
// order, which is also the order of the lines of inputs.txt.
var vecInputNames = []string{
	"vault_key", "vault_id", "key_id", "key_generation", "file_gen", "salt",
	"header", "password", "argon2_memory_kib", "argon2_passes", "argon2_lanes",
	"recovery_key", "recovery_text", "device_tag", "device_label",
	"clock_start", "clock_step", "chunk",
}

// vecLines is a text file of "name = value" lines, each ended by a line
// feed: the form of inputs.txt (F-149) and of the vectors' other text
// outputs. Byte values are lower-case hex, numbers decimal, and text as
// written.
type vecLines []vecLine

// vecLine is one "name = value" line.
type vecLine struct{ name, value string }

// hex adds a byte value.
func (l *vecLines) hex(name string, b []byte) { *l = append(*l, vecLine{name, hex.EncodeToString(b)}) }

// num adds a number.
func (l *vecLines) num(name string, n uint64) {
	*l = append(*l, vecLine{name, strconv.FormatUint(n, 10)})
}

// text adds text as written.
func (l *vecLines) text(name, s string) { *l = append(*l, vecLine{name, s}) }

// file returns the lines in the order added, failing t on a line a reader
// could not read back: an empty value, or a name or value with a line
// break, a name with a space or "=", and a value with a space at either end.
func (l vecLines) file(t testing.TB) []byte {
	t.Helper()
	var b strings.Builder
	for _, x := range l {
		if x.name == "" || strings.ContainsAny(x.name, " =\r\n") || x.value == "" ||
			strings.ContainsAny(x.value, "\r\n") || strings.TrimSpace(x.value) != x.value {
			t.Fatalf("%q = %q cannot be written as one line", x.name, x.value)
		}
		fmt.Fprintf(&b, "%s = %s\n", x.name, x.value)
	}
	return []byte(b.String())
}

// inputs returns the lines as inputs.txt (F-149): every name is an input
// name of section 9, alone or with a suffix .1, .2, …, and appears once;
// the lines are in the order of vecInputNames, then of their suffixes.
func (l vecLines) inputs(t testing.TB) []byte {
	t.Helper()
	type place struct{ name, suffix int }
	places := make(map[string]place, len(l))
	for _, x := range l {
		base, suffix, _ := strings.Cut(x.name, ".")
		name := slices.Index(vecInputNames, base)
		n, err := strconv.Atoi(suffix)
		if suffix == "" {
			n, err = 0, nil
		}
		if _, dup := places[x.name]; dup || name < 0 || err != nil || (suffix != "" && (n < 1 || strconv.Itoa(n) != suffix)) {
			t.Fatalf("inputs.txt: %q is not an input name of section 9 with an optional suffix .1, .2, …, or appears twice", x.name)
		}
		places[x.name] = place{name, n}
	}
	sorted := slices.Clone(l)
	slices.SortStableFunc(sorted, func(a, b vecLine) int {
		pa, pb := places[a.name], places[b.name]
		if pa.name != pb.name {
			return pa.name - pb.name
		}
		return pa.suffix - pb.suffix
	})
	return sorted.file(t)
}

// vecSuffixed returns name for the only one of n values, and name.(i+1) for
// value i of several (F-149).
func vecSuffixed(name string, i, n int) string {
	if n == 1 {
		return name
	}
	return name + "." + strconv.Itoa(i+1)
}

// vecParseLines parses a "name = value" file, failing t on a line that is
// not one, on a repeated name, and on text that does not end with a line
// feed.
func vecParseLines(t testing.TB, what string, b []byte) map[string]string {
	t.Helper()
	text, ok := strings.CutSuffix(string(b), "\n")
	if !ok {
		t.Fatalf("%s does not end with a line feed", what)
	}
	out := make(map[string]string)
	for i, line := range strings.Split(text, "\n") {
		name, value, ok := strings.Cut(line, " = ")
		if !ok || name == "" || value == "" {
			t.Fatalf("%s:%d: %q is not a \"name = value\" line", what, i+1, line)
		}
		if _, dup := out[name]; dup {
			t.Fatalf("%s:%d: %s appears twice", what, i+1, name)
		}
		out[name] = value
	}
	return out
}

// vecReadInputs reads and parses the golden inputs.txt of a vector.
func vecReadInputs(t testing.TB, vector string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vecRoot, vector, "inputs.txt"))
	if err != nil {
		t.Fatalf("%v (run make vectors)", err)
	}
	return vecParseLines(t, vector+"/inputs.txt", b)
}

// vecInputBytes returns the hex value of the input name, which must decode
// to size bytes, or to any number of bytes when size is negative.
func vecInputBytes(t testing.TB, in map[string]string, name string, size int) []byte {
	t.Helper()
	b, err := hex.DecodeString(in[name])
	if err != nil || len(b) == 0 || (size >= 0 && len(b) != size) {
		t.Fatalf("input %s = %q is not %d bytes of lower-case hex", name, in[name], size)
	}
	return b
}

// vecInputKey returns the 32-byte key the input name states.
func vecInputKey(t testing.TB, in map[string]string, name string) seal.Key {
	t.Helper()
	return seal.Key(vecInputBytes(t, in, name, seal.KeySize))
}

// vecInputID returns the 16-byte id the input name states.
func vecInputID(t testing.TB, in map[string]string, name string) [seal.IDSize]byte {
	t.Helper()
	return [seal.IDSize]byte(vecInputBytes(t, in, name, seal.IDSize))
}

// vecInputKeys returns the vault keys an inputs.txt states, by key id: each
// key_id line with the vault_key line of the same suffix.
func vecInputKeys(t testing.TB, in map[string]string) map[[seal.IDSize]byte]*seal.Key {
	t.Helper()
	keys := make(map[[seal.IDSize]byte]*seal.Key)
	for name := range in {
		suffix, ok := strings.CutPrefix(name, "key_id")
		if !ok || (suffix != "" && suffix[0] != '.') {
			continue
		}
		k := vecInputKey(t, in, "vault_key"+suffix)
		keys[vecInputID(t, in, name)] = &k
	}
	if len(keys) == 0 {
		t.Fatal("the inputs state no key_id")
	}
	return keys
}
