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
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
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

// rulesCDKeyFiles returns keyfiles with Rules C and D full: K1's 16 copies
// of 128 KiB and K2's 1,024 of 4 KiB, 6 MiB of copies, each of other bytes.
func rulesCDKeyFiles() *KeyFiles {
	k := &KeyFiles{}
	add := func(i, size int) {
		f := bytes.Repeat([]byte{0x5a}, size)
		binary.BigEndian.PutUint32(f, uint32(i))
		k.Files = append(k.Files, f)
	}
	for i := range ruleDFiles {
		add(i, ruleDFileSize)
	}
	for i := ruleDFiles; i < ruleDFiles+ruleCFiles; i++ {
		add(i, ruleCFileSize)
	}
	return k
}

// TestSaveKeyFilesStreamed checks what one SaveKeyFiles allocates with
// Rules C and D of the slice 4 plan's 5.4 full (rulesCDKeyFiles, 6 MiB of
// copies): at most 1 MiB [judgement], the smallest of five runs. The save
// writes the file a key file at a time (writeKeyFilesBody,
// saveDurableStream), so it neither holds the file whole nor copies a key
// file to check it (the main Claude session's decision J80 of 2026-12-26;
// cause C1b of round 2's analysis of the keys/ flood: the file held whole,
// 6.08 MiB, beside the copy of every key file that reading it back made,
// 5.95 MiB).
// Break it by: in SaveKeyFiles, encode the file whole and check it with
// decodeKeyFiles (saveDurableValue).
func TestSaveKeyFilesStreamed(t *testing.T) {
	d, _ := openTest(t)
	k := rulesCDKeyFiles()
	// The first save lists keyfiles in the manifest; the ones measured do not.
	if err := d.SaveKeyFiles(k); err != nil {
		t.Fatal(err)
	}
	var err error
	start := time.Now()
	save := leastAllocated(func() { err = d.SaveKeyFiles(k) })
	took := time.Since(start) / 5
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("keyfiles with Rules C and D full: %d copies of %d bytes; one SaveKeyFiles allocates %d bytes and takes about %v", len(k.Files), copyBytes(k), save, took)
	if save > 1<<20 {
		t.Errorf("one SaveKeyFiles allocates %d bytes, over 1 MiB", save)
	}
}

// copyBytes returns the bytes of k's copies.
func copyBytes(k *KeyFiles) (n int) {
	for _, f := range k.Files {
		n += len(f)
	}
	return n
}

// TestSaveKeyFilesWritesWhatEncodeGives saves keyfiles of no key file, of
// one of 1 byte, of one of 4 MiB (F-086's largest), the sample's, and with
// Rules C and D of the slice 4 plan's 5.4 full, each in a state folder of
// its own: both copies on disk are byte for byte what encodeKeyFiles gives,
// and the file loads back as saved. The save writes the file a key file at
// a time (writeKeyFilesBody; the main Claude session's decision J80 of
// 2026-12-26), so its bytes must be the encoder's, whose agreement with the
// decoder FuzzDecode checks.
// Break it by: in writeKeyFilesBody, write each key file's bytes before
// its length.
func TestSaveKeyFilesWritesWhatEncodeGives(t *testing.T) {
	largest := bytes.Repeat([]byte{0xa5}, maxKeyFileSize)
	for _, c := range []struct {
		what string
		k    *KeyFiles
	}{
		{"no key file", &KeyFiles{}},
		{"one key file of 1 byte", &KeyFiles{Files: [][]byte{{0x01}}}},
		{"one key file of 4 MiB", &KeyFiles{Files: [][]byte{largest}}},
		{"the sample", sampleKeyFiles()},
		{"Rules C and D full", rulesCDKeyFiles()},
	} {
		d, root := openTest(t)
		if err := d.SaveKeyFiles(c.k); err != nil {
			t.Fatalf("%s: SaveKeyFiles: %v", c.what, err)
		}
		want, err := encodeKeyFiles(c.k)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"", secondSuffix} {
			if got := readFile(t, statePath(root, keyFilesName)+s); !bytes.Equal(got, want) {
				t.Errorf("%s: the copy %q holds %d bytes, of SHA-256 %x; encodeKeyFiles gives %d, of SHA-256 %x", c.what, keyFilesName+s, len(got), sha256.Sum256(got), len(want), sha256.Sum256(want))
			}
		}
		back, err := reopen(t, root).LoadKeyFiles()
		switch {
		case err != nil:
			t.Errorf("%s: LoadKeyFiles: %v", c.what, err)
		case !slices.EqualFunc(back.Files, c.k.Files, bytes.Equal):
			t.Errorf("%s: LoadKeyFiles gives %d key files; want the %d saved", c.what, len(back.Files), len(c.k.Files))
		}
	}
}

// wholeKeyFilesRefusal is what SaveKeyFiles refused a value with before it
// wrote keyfiles a key file at a time: the error of encoding the file
// whole, or of reading it back with decodeKeyFiles (checkWritten).
func wholeKeyFilesRefusal(k *KeyFiles) error {
	data, err := encodeKeyFiles(k)
	if err != nil {
		return err
	}
	return checkWritten(kindKeyFiles, data, decodeKeyFiles)
}

// TestSaveKeyFilesRefusesAsBefore checks that SaveKeyFiles refuses each
// value it cannot write with exactly the error it gave when it encoded the
// file whole and read it back (wholeKeyFilesRefusal; the main Claude
// session's decision J80 of 2026-12-26), and writes nothing: 4,097 key
// files, over the cap; an empty key file; one over 4 MiB; sixteen of 4 MiB,
// a body over 64 MiB; two of one object id, once at the start and once
// after other key files; and, for the order of the refusals, an empty key
// file after two of one object id, one over 4 MiB before an empty one and
// after it, and two of one object id in a body over 64 MiB.
// TestSaveRefusesWhatItCannotWrite checks three of these as refusals.
// Break it by: in writeKeyFilesBody, give a repeated object id's refusal
// the offset at which its key file begins; or, in keyFilesBody, let an
// empty key file's refusal replace an earlier one (e.err =
// errEmptyKeyFile in place of e.refuse).
func TestSaveKeyFilesRefusesAsBefore(t *testing.T) {
	a, b := []byte("a key file"), []byte("another key file")
	over := make([]byte, maxKeyFileSize+1)
	largest := make([]byte, maxKeyFileSize)
	many := &KeyFiles{}
	for i := range maxKeyFiles + 1 {
		many.Files = append(many.Files, binary.BigEndian.AppendUint32(nil, uint32(i)))
	}
	sixteen := &KeyFiles{}
	for range 16 {
		sixteen.Files = append(sixteen.Files, largest)
	}
	for _, c := range []struct {
		what string
		k    *KeyFiles
	}{
		{"4,097 key files", many},
		{"an empty key file", &KeyFiles{Files: [][]byte{nil}}},
		{"a key file over 4 MiB", &KeyFiles{Files: [][]byte{over}}},
		{"sixteen key files of 4 MiB", sixteen},
		{"two key files of one object id", &KeyFiles{Files: [][]byte{a, a}}},
		{"two of one object id after others", &KeyFiles{Files: [][]byte{b, {1}, a, {2}, a}}},
		{"an empty key file after two of one object id", &KeyFiles{Files: [][]byte{a, a, nil}}},
		{"a key file over 4 MiB before an empty one", &KeyFiles{Files: [][]byte{a, over, nil}}},
		{"a key file over 4 MiB after an empty one", &KeyFiles{Files: [][]byte{a, nil, over}}},
		{"two of one object id in a body over 64 MiB", &KeyFiles{Files: append([][]byte{a, a}, sixteen.Files...)}},
	} {
		d, root := openTest(t)
		want := wholeKeyFilesRefusal(c.k)
		got := d.SaveKeyFiles(c.k)
		if want == nil || !sameRefusal(got, want) || errors.Is(got, ErrOverCap) != errors.Is(want, ErrOverCap) {
			t.Errorf("%s: SaveKeyFiles gives %v; before, it gave %v", c.what, got, want)
		}
		if entries, err := os.ReadDir(vaultPath(root)); err != nil || len(entries) != 0 {
			t.Errorf("%s: the refused save wrote %v (%v)", c.what, entries, err)
		}
	}
}

// bigKeyFileBytes returns the bytes that keyFilesOf takes its key files of
// about 4 MiB from, made once: maxKeyFileSize+256 bytes of a fixed
// pseudo-random stream, so that two key files taken from two offsets
// differ, whatever their lengths.
var bigKeyFileBytes = sync.OnceValue(func() []byte {
	b := make([]byte, maxKeyFileSize+256)
	rand.NewChaCha8([32]byte{'k', 'e', 'y', 'f', 'i', 'l', 'e', 's'}).Read(b)
	return b
})

// manyKeyFiles returns maxKeyFiles+1 key files, made once, each the two
// bytes of its number, so no two have one object id.
var manyKeyFiles = sync.OnceValue(func() [][]byte {
	files := make([][]byte, maxKeyFiles+1)
	for i := range files {
		files[i] = binary.BigEndian.AppendUint16(nil, uint16(i))
	}
	return files
})

// keyFilesOf builds from b the keyfiles value that FuzzKeyFilesStream
// checks. b's first byte c gives the number of key files: c%18 while c is
// below 0xf0; from 0xf0 to 0xfd, 16 or 17 by c's parity, key files of about
// 4 MiB being allowed, enough to pass the cap of keyfiles; at 0xfe,
// maxKeyFiles of manyKeyFiles, and at 0xff, maxKeyFiles+1 of them, one over
// the cap, the rest of b being unread. Otherwise the rest of b, read over
// and over, from its start again past its end (zeros if it is empty),
// gives each key file in turn, by its next byte s:
//   - 255, after a key file: the one of those before it that the next
//     byte picks, so that two key files have one object id;
//   - 254: an empty key file;
//   - 253: maxKeyFileSize+1 bytes of bigKeyFileBytes, one over the cap of
//     a key file, from the offset the next byte gives;
//   - 252, from 0xf0 to 0xfd: maxKeyFileSize bytes less the next byte's
//     value, of bigKeyFileBytes from the offset the byte after it gives;
//   - otherwise s bytes, the next ones.
//
// Key files taken from bigKeyFileBytes or manyKeyFiles share their bytes,
// which nothing writes.
func keyFilesOf(b []byte) *KeyFiles {
	k := &KeyFiles{}
	if len(b) == 0 {
		return k
	}
	c, b := b[0], b[1:]
	switch c {
	case 0xfe:
		k.Files = manyKeyFiles()[:maxKeyFiles:maxKeyFiles]
		return k
	case 0xff:
		k.Files = manyKeyFiles()
		return k
	}
	n, large := int(c)%18, c >= 0xf0
	if large {
		n = 16 + int(c)%2
	}
	pos := 0
	next := func() int {
		if len(b) == 0 {
			return 0
		}
		v := b[pos%len(b)]
		pos++
		return int(v)
	}
	for range n {
		switch s := next(); {
		case s == 255 && len(k.Files) > 0:
			k.Files = append(k.Files, k.Files[next()%len(k.Files)])
		case s == 254:
			k.Files = append(k.Files, nil)
		case s == 253:
			off := next()
			k.Files = append(k.Files, bigKeyFileBytes()[off:off+maxKeyFileSize+1])
		case s == 252 && large:
			short, off := next(), next()
			k.Files = append(k.Files, bigKeyFileBytes()[off:off+maxKeyFileSize-short])
		default:
			f := make([]byte, s)
			for i := range f {
				f[i] = byte(next())
			}
			k.Files = append(k.Files, f)
		}
	}
	return k
}

// keyFilesAtCap returns the input of keyFilesOf for 16 key files of about
// 4 MiB, from 16 offsets of bigKeyFileBytes, the first short bytes short
// of maxKeyFileSize and the others of maxKeyFileSize, and one more, which
// extra gives, when extra is not empty. Sixteen key files of
// maxKeyFileSize, with their lengths and their count, pass the cap of
// keyfiles by 68 bytes, so the 16 make a body at the cap when short is 68,
// and one byte over it when short is 67.
func keyFilesAtCap(short byte, extra ...byte) []byte {
	b := []byte{0xf0}
	if len(extra) > 0 {
		b[0] = 0xf1 // 17 key files
	}
	for i := range 16 {
		s := byte(0)
		if i == 0 {
			s = short
		}
		b = append(b, 252, s, byte(i))
	}
	return append(b, extra...)
}

// FuzzKeyFilesStream checks the body that SaveKeyFiles streams, a key file
// at a time (keyFilesBody, writeKeyFilesBody; the main Claude session's
// decision J80 of 2026-12-26), against the whole-file encoder, on keyfiles
// values built from arbitrary bytes (keyFilesOf): the stream refuses
// exactly what encoding the file whole and reading it back with
// decodeKeyFiles refused (wholeKeyFilesRefusal), with the same error, and
// what it accepts, framed, is byte for byte the file encodeKeyFiles gives,
// of the length keyFilesBody gave. The streamed save no longer decodes
// what it writes, so this ties its checks, written by hand, to the
// decoder's (NOTE streamed-keyfiles-save-no-longer-tracks-decoder of round
// 3's review of the key files; the main Claude session's decision J82 of
// 2026-12-27). The seeds reach each refusal: a count over maxKeyFiles; an
// empty key file; one over maxKeyFileSize; a body one byte over the cap of
// keyfiles; two key files of one object id, at the start and after others;
// and, for the order of the refusals, an empty key file after two of one
// object id, one over 4 MiB before an empty one and after it, two of one
// object id and one over 4 MiB each in a body over the cap. Two more are
// accepted at the caps: maxKeyFiles key files, and a body of exactly the
// cap. TestSaveKeyFilesRefusesAsBefore and
// TestSaveKeyFilesWritesWhatEncodeGives check the save itself on fixed
// values.
// Break it by: in writeKeyFilesBody, write a key file whose object id an
// earlier one has (drop the seen check).
func FuzzKeyFilesStream(f *testing.F) {
	for _, b := range [][]byte{
		{},                       // no key file
		{2, 1, 7, 255, 0},        // two of one object id
		{1, 254},                 // an empty key file
		{12, 0},                  // twelve of 0 bytes
		{1, 253, 0},              // one over maxKeyFileSize
		{3, 1, 'a', 255, 0, 254}, // an empty one after two of one object id
		{3, 1, 'a', 253, 0, 254}, // one over 4 MiB before an empty one
		{3, 1, 'a', 254, 253, 0}, // and after it
		{0xfe},                   // maxKeyFiles
		{0xff},                   // maxKeyFiles+1
		keyFilesAtCap(68),        // a body at the cap
		keyFilesAtCap(67),        // one byte over it
		keyFilesAtCap(0, 255, 0), // two of one object id in a body over it
		keyFilesAtCap(0, 253, 0), // one over 4 MiB in a body over it
		// three key files
		{3, 5, 1, 2, 3, 4, 5, 7, 9, 9, 9, 9, 9, 9, 9, 2, 1, 1},
		// two of one object id after others
		{5, 3, 'b', 'b', 'b', 1, 1, 2, 'a', 'a', 1, 2, 255, 2},
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		k := keyFilesOf(b)
		var body bytes.Buffer
		n, stream := keyFilesBody(k)
		if stream == nil {
			body.Grow(int(n))
			stream = writeKeyFilesBody(&body, k)
		}
		// As wholeKeyFilesRefusal, the file kept.
		want, whole := encodeKeyFiles(k)
		if whole == nil {
			whole = checkWritten(kindKeyFiles, want, decodeKeyFiles)
		}
		if !sameRefusal(stream, whole) || errors.Is(stream, ErrOverCap) != errors.Is(whole, ErrOverCap) {
			t.Fatalf("%d key files: streamed, %v; whole, %v", len(k.Files), stream, whole)
		}
		if stream != nil {
			return
		}
		if int64(body.Len()) != n {
			t.Fatalf("%d key files: keyFilesBody gives a body of %d bytes; writeKeyFilesBody wrote %d", len(k.Files), n, body.Len())
		}
		if got := frameBody(kindKeyFiles, body.Bytes()); !bytes.Equal(got, want) {
			t.Fatalf("%d key files: the streamed body framed, %d bytes of SHA-256 %x, is not the file encodeKeyFiles gives, %d bytes of SHA-256 %x", len(k.Files), len(got), sha256.Sum256(got), len(want), sha256.Sum256(want))
		}
	})
}
