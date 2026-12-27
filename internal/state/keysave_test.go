// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// The saves of anchors and keyfiles at the size a holder of the current
// key can give them (the slice 4 plan's 5.4 and 5.5): the main Claude
// session's decision J80 of 2026-12-26 on round 2's analysis of the keys/
// flood of BenchmarkMemoryAt200k.

// The keys of the flood: K0 retired, K1 superseded by the current key K2.
var (
	floodK0 = fill16(0x60)
	floodK1 = fill16(0x70)
	floodK2 = fill16(0x80)
)

// Rules C and D of the slice 4 plan's 5.4, full: Rule D keeps 16 key files
// of the superseded key K1, 2 MiB of them; Rule C 1,024 of the current key
// K2, 4 MiB of them.
const (
	ruleDFiles, ruleDFileSize = 16, 128 << 10
	ruleCFiles, ruleCFileSize = 1024, 4 << 10
)

// floodEntry returns the anchors entry of the flood's i-th key file, of key
// key and key generation keyGen, with one cutoff block of runs runs,
// sealed under key and retiring K0, and history the ids of its history
// block: 79 + 16 x len(history) + 73 + 60 x runs bytes.
func floodEntry(i int, key [16]byte, keyGen uint32, runs int, history ...[16]byte) KeyFileEntry {
	c := Cutoff{BodyHash: sha256.Sum256(binary.BigEndian.AppendUint32([]byte("block"), uint32(i))), SealingKeyID: key, Retired: [][16]byte{floodK0}}
	for r := range runs {
		var tag [16]byte
		binary.BigEndian.PutUint32(tag[:], uint32(i))
		binary.BigEndian.PutUint32(tag[4:], uint32(r))
		c.Runs = append(c.Runs, Run{Tag: tag, Count: 1, NewestSeq: 1, NewestHash: [32]byte{1}})
	}
	return KeyFileEntry{
		SHA256: sha256.Sum256(binary.BigEndian.AppendUint32([]byte("key file"), uint32(i))), FileGen: uint64(i),
		KeyID: key, KeyGen: keyGen, MinWriter: 1, History: history, Cutoffs: []Cutoff{c}, FirstAuthenticated: int64(i + 1),
	}
}

// rulesCDAnchors returns anchors with Rules C and D full, entries as the
// keys/ flood of BenchmarkMemoryAt200k records them: each of K1's 16 with
// one cutoff block of 2,150 runs, 129,168 bytes an entry, and each of K2's
// 1,024 with one block of 56 runs, 3,544 bytes an entry; a body of
// 5,695,821 bytes.
func rulesCDAnchors() *Anchors {
	a := &Anchors{VaultID: testVault, MarkFileGen: ruleDFiles + ruleCFiles - 1, MarkKeyGen: 2,
		Superseded: [][16]byte{floodK1}, Retired: [][16]byte{floodK0}}
	for i := range ruleDFiles {
		a.Entries = append(a.Entries, floodEntry(i, floodK1, 1, 2150, floodK0))
	}
	for i := ruleDFiles; i < ruleDFiles+ruleCFiles; i++ {
		a.Entries = append(a.Entries, floodEntry(i, floodK2, 2, 56, floodK1, floodK0))
	}
	return a
}

// leastAllocated returns the fewest bytes that one of five runs of fn
// allocated, as the benchmark's save-accepted case takes the smallest of
// its runs, so that an allocation of the runtime's or the test framework's
// in one run does not count.
func leastAllocated(fn func()) uint64 {
	var runs []uint64
	for range 5 {
		runs = append(runs, allocatedBy(fn))
	}
	return slices.Min(runs)
}

// TestSaveAnchorsChecksWithoutCopy checks what one SaveAnchors allocates
// with Rules C and D of the slice 4 plan's 5.4 full (rulesCDAnchors): at
// most what encoding the file allocates and 1 MiB more [judgement], the
// smallest of five runs of each. The save reads the file it is about to
// write back with a check reader (checkAnchors), which makes every check
// decodeAnchors makes and keeps no list, so no decoded copy is held beside
// the file (the main Claude session's decision J80 of 2026-12-26; cause C1
// of round 2's analysis of the keys/ flood: the decoded copy was 6.23 MiB
// at the flood's size). What encoding allocates, its buffer grown as it
// fills, is the encoder's, not the check's.
// Break it by: in SaveAnchors, check the file with decodeAnchors.
func TestSaveAnchorsChecksWithoutCopy(t *testing.T) {
	d, _ := openTest(t)
	a := rulesCDAnchors()
	// The first save lists anchors in the manifest; the ones measured do not.
	if err := d.SaveAnchors(a); err != nil {
		t.Fatal(err)
	}
	var err error
	save := leastAllocated(func() { err = d.SaveAnchors(a) })
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	enc := leastAllocated(func() { data, err = encodeAnchors(a) })
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("anchors with Rules C and D full: %d entries, a body of %d bytes; one SaveAnchors allocates %d bytes, encoding it %d", len(a.Entries), len(data)-frameSize, save, enc)
	if save > enc+1<<20 {
		t.Errorf("one SaveAnchors allocates %d bytes, %d more than encoding the file, over the 1 MiB the check may take", save, save-enc)
	}
}

// sameRefusal reports whether e1 and e2 are the same answer: both nil, or
// both a refusal with the same text and, when one is a *DecodeError, both
// the same *DecodeError.
func sameRefusal(e1, e2 error) bool {
	if (e1 == nil) != (e2 == nil) {
		return false
	}
	if e1 == nil {
		return true
	}
	var d1, d2 *DecodeError
	if errors.As(e1, &d1) != errors.As(e2, &d2) || d1 != nil && *d1 != *d2 {
		return false
	}
	return e1.Error() == e2.Error()
}

// checkAgreesOnAnchors fails unless checkAnchors gives the answer that
// decodeAnchors gives for body, and checkWritten with each gives the same
// answer for body framed as a whole file. It reports whether body was
// refused.
func checkAgreesOnAnchors(t *testing.T, body []byte) (refused bool) {
	t.Helper()
	_, e1 := decodeAnchors(body)
	_, e2 := checkAnchors(body)
	if !sameRefusal(e1, e2) {
		t.Fatalf("a body of %d bytes: decodeAnchors gives %v, checkAnchors %v", len(body), e1, e2)
	}
	framed := frameBody(kindAnchors, body)
	w1, w2 := checkWritten(kindAnchors, framed, decodeAnchors), checkWritten(kindAnchors, framed, checkAnchors)
	if !sameRefusal(w1, w2) {
		t.Fatalf("a body of %d bytes framed: checkWritten with decodeAnchors gives %v, with checkAnchors %v", len(body), w1, w2)
	}
	return e1 != nil
}

// smallFlood returns the sample anchors, with its superseded and retired
// ids, set-aside entries and hold, and three entries more of the keys/
// flood's shape at a small size: cutoff blocks of 2 to 4 runs.
func smallFlood() *Anchors {
	a := sampleAnchors()
	a.Entries = append(a.Entries, floodEntry(0, floodK1, 1, 2, floodK0), floodEntry(1, floodK2, 2, 3, floodK1, floodK0), floodEntry(2, floodK2, 2, 4, floodK1, floodK0))
	return a
}

// TestCheckAnchorsRefusesAsDecode checks that checkAnchors, the check that
// SaveAnchors makes of the file it is about to write, refuses exactly the
// bodies decodeAnchors refuses, with the same error, and accepts the
// others (the main Claude session's decision J80 of 2026-12-26), on:
//   - the bodies of the sample and of smallFlood, whole, cut at every
//     length, and with each byte in turn flipped (XOR 0xff) and set to 2,
//     neither 0 nor 1, as no flag may be;
//   - those bodies with two entries of one SHA-256, and with a set-aside
//     entry and a hold trigger whose object id is not their SHA-256's;
//   - the body with Rules C and D of the slice 4 plan's 5.4 full
//     (rulesCDAnchors), whole, and cut and flipped at 32 places spread over
//     it.
//
// Each body is also checked framed as a whole file through checkWritten.
// FuzzCheckAnchors checks the same on arbitrary bytes.
// Break it by: in readList, return nil for a check reader before it reads
// the items.
func TestCheckAnchorsRefusesAsDecode(t *testing.T) {
	refused, tried := 0, 0
	try := func(body []byte) {
		t.Helper()
		tried++
		if checkAgreesOnAnchors(t, body) {
			refused++
		}
	}
	bodyOf := func(a *Anchors) []byte {
		t.Helper()
		data, err := encodeAnchors(a)
		if err != nil {
			t.Fatal(err)
		}
		return data[headerSize : len(data)-hashSize]
	}
	twice := sampleAnchors()
	twice.Entries[1].SHA256 = twice.Entries[0].SHA256
	asideOff := sampleAnchors()
	asideOff.SetAside[0].ObjectID[0] ^= 1
	triggerOff := sampleAnchors()
	triggerOff.Hold.Triggers[1].ObjectID[0] ^= 1
	for _, a := range []*Anchors{sampleAnchors(), smallFlood(), twice, asideOff, triggerOff} {
		body := bodyOf(a)
		try(body)
		for n := range len(body) {
			try(body[:n])
			for _, set := range []func(byte) byte{func(b byte) byte { return b ^ 0xff }, func(byte) byte { return 2 }} {
				x := bytes.Clone(body)
				x[n] = set(x[n])
				try(x)
			}
		}
	}
	big := bodyOf(rulesCDAnchors())
	try(big)
	for i := range 32 {
		n := i * (len(big) / 32)
		try(big[:n])
		x := bytes.Clone(big)
		x[n] ^= 0xff
		try(x)
	}
	t.Logf("%d bodies, %d refused: checkAnchors and decodeAnchors agree on each", tried, refused)
	if refused == 0 || refused == tried {
		t.Fatalf("%d of %d bodies refused; want some refused and some not, so this case does not hold", refused, tried)
	}
}

// FuzzCheckAnchors gives arbitrary bytes to checkAnchors, the check that
// SaveAnchors makes of the file it is about to write, and to
// decodeAnchors, as a body and framed as a whole file through
// checkWritten: the check refuses exactly what the full decode refuses,
// with the same error, accepts what it accepts, and never panics (the main
// Claude session's decision J80 of 2026-12-26). TestCheckAnchorsRefusesAsDecode
// checks the same on bodies cut and changed byte by byte.
// Break it by: in readList, return nil for a check reader before it reads
// the items.
func FuzzCheckAnchors(f *testing.F) {
	twice := smallFlood()
	twice.Entries[3].SHA256 = twice.Entries[2].SHA256
	for _, a := range []*Anchors{sampleAnchors(), smallFlood(), twice, {}} {
		data, err := encodeAnchors(a)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data[headerSize : len(data)-hashSize])
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) { checkAgreesOnAnchors(t, body) })
}
