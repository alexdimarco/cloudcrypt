// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"unicode/utf8"
)

// The tests in this file check, in each golden vault, what the reference
// writer must get right that the listing of F-180 does not show. The
// vectors are regenerated from the reference code, so without these checks
// a writer that broke one of these rules would pass with its own vectors.

// TestGoldenVaultsKeyFilesAndNames checks that every file of each golden
// vault is under the name its pattern gives it, with the header's fileGen
// for a key file; that each key file holds the minWriter and names profile
// id this draft writes, and the vault id, key id, vault key, key generation
// and fileGen of a key of the inputs; that the fileGens count up from 0 and
// the first key file's history block is empty; that each history entry has
// its key's key generation; and that a key replacement's cutoff block,
// sealed under the new key, retires every older key no other block retires
// and lists the runs of the segments sealed under those keys. In a golden
// vault one device wrote every key file, and the replacing device had
// merged every segment.
// Rules: F-013, F-014, F-015, F-026, F-054, F-055, F-064, F-065, F-070, F-151.
// Break it by: in a copy of the module, make vecVault.replaceKey in internal/format/vectors_vault_test.go give the old key's history entry the key generation old.gen+1, then run make vectors and this test in the copy.
func TestGoldenVaultsKeyFilesAndNames(t *testing.T) {
	for _, vector := range goldenVaults {
		t.Run(vector, func(t *testing.T) {
			g, v := decodeGolden(t, vector)
			for _, problem := range slices.Concat(nameProblems(g.vault, v), keyFileProblems(g.inputs, v), replacementProblems(v)) {
				t.Error(problem)
			}
		})
	}
}

// TestGoldenVaultsSegmentChains checks that each segment of each golden
// vault carries the device tag and label of a device of the inputs, with a
// UTF-8 label; that each tag's sequence numbers run from 1 with no gap or
// repeat; that each previous-segment hash is the SHA-256 of the same tag's
// previous segment file; that each seen-list entry names a segment the vault
// holds; that an entry of the segment names each inline chunk; and that
// every time, the segment's and each record's, is on the vector's clock.
// Rules: F-103, F-104, F-107, F-108, F-113, F-151, F-179.
// Break it by: in a copy of the module, make vecVault.commit in internal/format/vectors_vault_test.go set d.prev to the SHA-256 of the sealed block alone, file[42:], then run make vectors and this test in the copy.
func TestGoldenVaultsSegmentChains(t *testing.T) {
	for _, vector := range goldenVaults {
		t.Run(vector, func(t *testing.T) {
			g, v := decodeGolden(t, vector)
			for _, problem := range segmentProblems(g.inputs, v) {
				t.Error(problem)
			}
		})
	}
}

// nameProblems lists each file of the vault folder dir that is not a vault
// object under the name its pattern gives it (F-013 to F-015). A writer
// leaves no misnamed file, copy or temporary file.
func nameProblems(dir string, v *vault) []string {
	want := map[string]bool{}
	for _, k := range v.keyFiles {
		want[fmt.Sprintf("keys/%d-%s.cck", k.fileGen, objectID(k.raw))] = true
	}
	for id := range v.packs {
		want["packs/"+id[:2]+"/"+id+".ccp"] = true
	}
	for id := range v.segs {
		want["log/"+id[:2]+"/"+id+".ccj"] = true
	}
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if name := filepath.ToSlash(rel); err == nil && !want[name] {
			problems = append(problems, fmt.Sprintf("%s is not under the name its pattern gives it (F-013, F-014, F-015)", name))
		}
		return err
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}

// keyFileProblems checks each key file's header against what this draft
// writes (F-026, F-055) and against the inputs (F-151), the fileGens and the
// first key file (F-054, F-065), and each history entry's key generation
// (F-064).
func keyFileProblems(inputs map[string]string, v *vault) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	byID := map[string]*keyFile{}
	var fileGens []uint64
	for _, k := range v.keyFiles {
		byID[string(k.keyID)], fileGens = k, append(fileGens, k.fileGen)
		if minWriter, profile := binary.BigEndian.Uint16(k.raw[10:12]), binary.BigEndian.Uint16(k.raw[72:74]); minWriter != 1 || profile != 1 {
			add("%s: minWriter %d and names profile id %d, want 1 and 1 (F-026, F-055)", k.name, minWriter, profile)
		}
		s, ok := suffixOf(inputs, "key_id", hex.EncodeToString(k.keyID))
		if !ok || inputs["vault_id"] != hex.EncodeToString(k.vaultID) || inputs["vault_key"+s] != hex.EncodeToString(v.ring[string(k.keyID)]) ||
			inputs["key_generation"+s] != fmt.Sprint(k.keyGen) || inputs["file_gen"+s] != fmt.Sprint(k.fileGen) {
			add("%s: its vault id, key id, vault key, key generation or fileGen is not that of a key of the inputs (F-151)", k.name)
		}
		if k.fileGen == 0 && len(k.gens) != 1 {
			add("%s: the first key file's history block holds %d entries, want 0 (F-065)", k.name, len(k.gens)-1)
		}
	}
	for _, k := range v.keyFiles {
		for id, gen := range k.gens {
			if older, ok := byID[id]; ok && older.keyGen != gen {
				add("%s: its history block gives key %x the key generation %d, and that key's file %d (F-064)", k.name, id, gen, older.keyGen)
			}
		}
	}
	slices.Sort(fileGens)
	for i, gen := range fileGens {
		if gen != uint64(i) {
			add("the key files' fileGens are %v, want 0, 1, 2 and so on (F-054)", fileGens)
			break
		}
	}
	return problems
}

// replacementProblems checks each cutoff block that a key file seals under
// its own key, the block a key replacement writes (F-070): it retires every
// key of the file's history block that no other block of the file retires,
// and has one run per run of the segments sealed under those keys, with the
// run's count, its newest sequence number and that segment's SHA-256.
func replacementProblems(v *vault) []string {
	var problems []string
	for _, k := range v.keyFiles {
		retiredBefore := map[string]bool{} // by blocks under older keys, copied from earlier key files (F-069)
		for _, b := range k.blocks {
			if !bytes.Equal(b.sealing, k.keyID) {
				for _, id := range b.retired {
					retiredBefore[string(id)] = true
				}
			}
		}
		for _, b := range k.blocks {
			if !bytes.Equal(b.sealing, k.keyID) {
				continue
			}
			var want, got, wantRuns, gotRuns []string
			for id := range k.gens {
				if id != string(k.keyID) && !retiredBefore[id] {
					want = append(want, fmt.Sprintf("%x", id))
				}
			}
			retired := map[string]bool{}
			for _, id := range b.retired {
				got, retired[string(id)] = append(got, fmt.Sprintf("%x", id)), true
			}
			byTag := map[string][]*segment{}
			for _, s := range v.segs {
				if retired[string(s.keyID)] {
					byTag[string(s.tag)] = append(byTag[string(s.tag)], s)
				}
			}
			for _, segs := range byTag {
				slices.SortFunc(segs, func(a, b *segment) int { return cmp.Compare(a.seq, b.seq) })
				for i, j := 0, 1; i < len(segs); j++ {
					if j == len(segs) || segs[j].seq != segs[j-1].seq+1 {
						newest := segs[j-1]
						wantRuns, i = append(wantRuns, fmt.Sprintf("%x %d %d %x", newest.tag, j-i, newest.seq, newest.digest)), j
					}
				}
			}
			for _, r := range b.runs {
				gotRuns = append(gotRuns, fmt.Sprintf("%x %d %d %x", r.tag, r.count, r.newest, r.hash))
			}
			for _, list := range [][]string{want, got, wantRuns, gotRuns} {
				slices.Sort(list)
			}
			if !slices.Equal(got, want) || !slices.Equal(gotRuns, wantRuns) {
				problems = append(problems, fmt.Sprintf("%s: its own cutoff block retires %v with the runs %v; F-070 gives %v with the runs %v", k.name, got, gotRuns, want, wantRuns))
			}
		}
	}
	return problems
}

// segmentProblems checks each segment's device against the inputs (F-107,
// F-151), its place in its tag's chain (F-103, F-104), its seen list
// (F-108), its inline chunks (F-113) and its times (F-179).
func segmentProblems(inputs map[string]string, v *vault) []string {
	start, err := strconv.ParseInt(inputs["clock_start"], 10, 64)
	step, err2 := strconv.ParseInt(inputs["clock_step"], 10, 64)
	if err != nil || err2 != nil || step <= 0 {
		return []string{"inputs.txt: clock_start and clock_step are not numbers (F-179)"}
	}
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	at := map[string]*segment{} // by device tag and sequence number
	count, highest := map[string]uint64{}, map[string]uint64{}
	for _, s := range v.segs {
		at[fmt.Sprintf("%x %d", s.tag, s.seq)] = s
		count[string(s.tag)]++
		highest[string(s.tag)] = max(highest[string(s.tag)], s.seq)
	}
	for tag, n := range highest {
		broken := count[tag] != n
		for seq := uint64(1); seq <= n && !broken; seq++ {
			broken = at[fmt.Sprintf("%x %d", tag, seq)] == nil
		}
		if broken {
			add("tag %x: the sequence numbers are not 1 to %d, each once (F-103)", tag, n)
		}
	}
	for id, s := range v.segs {
		suffix, ok := suffixOf(inputs, "device_tag", hex.EncodeToString(s.tag))
		if !ok || inputs["device_label"+suffix] != hex.EncodeToString(s.label) || !utf8.Valid(s.label) {
			add("segment %s: device tag %x with label %q is not a device of the inputs, or the label is not UTF-8 (F-107, F-151)", id, s.tag, s.label)
		}
		if prev := at[fmt.Sprintf("%x %d", s.tag, s.seq-1)]; s.seq > 1 && (prev == nil || !bytes.Equal(s.prev, prev.digest)) {
			add("segment %s: its previous-segment hash is not the SHA-256 of segment %d of its tag (F-104)", id, s.seq-1)
		}
		for _, e := range s.seen {
			if at[fmt.Sprintf("%x %d", e.tag, e.seq)] == nil {
				add("segment %s: its seen list names segment %d of tag %x, which the vault does not hold (F-108)", id, e.seq, e.tag)
			}
		}
		for chunk := range s.inline {
			if !slices.ContainsFunc(s.refs, func(c chunkRef) bool { return c.loc == 0x02 && string(c.id) == chunk }) {
				add("segment %s: no entry of location 0x02 names inline chunk %x (F-113)", id, chunk)
			}
		}
		times := []int64{s.time}
		for _, r := range s.records {
			for _, f := range r.fields {
				if f.tag == 0x06 || f.tag == 0x0a {
					times = append(times, int64(binary.BigEndian.Uint64(f.value)))
				}
			}
		}
		for _, tm := range times {
			if tm < start || (tm-start)%step != 0 {
				add("segment %s: the time %d is not clock_start + n × clock_step (F-179)", id, tm)
			}
		}
	}
	return problems
}
