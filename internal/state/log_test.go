// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

const testLogName = "tree.store"

var testGen = fill16(0xf0)

// testBlocks returns n blocks of different lengths, the first of them
// empty.
func testBlocks(n, seed int) [][]byte {
	blocks := make([][]byte, n)
	for i := range blocks {
		b := make([]byte, (i*37+seed)%300)
		for j := range b {
			b[j] = byte(i + j + seed)
		}
		blocks[i] = b
	}
	blocks[0] = nil
	return blocks
}

// logPath returns the path of generation gen of the test log.
func logPath(root string, gen [16]byte) string {
	return statePath(root, logFileName(testLogName, gen))
}

// scanAll returns every block of l with the offset of its frame.
func scanAll(t *testing.T, l *Log) ([]int64, [][]byte) {
	t.Helper()
	var offs []int64
	var blocks [][]byte
	if err := l.Scan(func(off int64, block []byte) error {
		offs = append(offs, off)
		blocks = append(blocks, bytes.Clone(block))
		return nil
	}); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return offs, blocks
}

// sameBlocks reports whether a and b hold the same blocks, an empty block
// equal to a nil one.
func sameBlocks(a, b [][]byte) bool {
	return slices.EqualFunc(a, b, func(x, y []byte) bool { return bytes.Equal(x, y) })
}

// TestLogRoundTrip appends blocks in two calls and reads them back with
// Read and Scan, in this session and after OpenLog: each frame starts where
// Append said, Len is the end of the last frame, and the file begins with
// state's header and the generation (layout 2.4, 3.3).
// Break it by: in appendFrame, leave the block's length out of the
// CRC-32C.
func TestLogRoundTrip(t *testing.T) {
	d, root := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != logHeaderSize {
		t.Fatalf("a new log's Len is %d", l.Len())
	}
	blocks := append(testBlocks(5, 1), testBlocks(3, 2)...)
	offs1, err := l.Append(blocks[:5])
	if err != nil {
		t.Fatal(err)
	}
	offs2, err := l.Append(blocks[5:])
	if err != nil {
		t.Fatal(err)
	}
	offs := append(offs1, offs2...)
	want := int64(logHeaderSize)
	for i, b := range blocks {
		if offs[i] != want {
			t.Fatalf("block %d at %d, want %d", i, offs[i], want)
		}
		want += int64(frameOverhead + len(b))
	}
	if l.Len() != want {
		t.Fatalf("Len %d, want %d", l.Len(), want)
	}
	check := func(l *Log) {
		t.Helper()
		for i, b := range blocks {
			got, err := l.Read(offs[i], uint32(len(b)))
			if err != nil || !bytes.Equal(got, b) {
				t.Fatalf("Read of block %d: %x, %v", i, got, err)
			}
		}
		gotOffs, gotBlocks := scanAll(t, l)
		if !slices.Equal(gotOffs, offs) || !sameBlocks(gotBlocks, blocks) {
			t.Fatalf("Scan: offsets %v, want %v", gotOffs, offs)
		}
	}
	check(l)
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	file := readFile(t, logPath(root, testGen))
	var h [headerSize]byte
	putHeader(h[:], kindLog, schemaVersion, logGenSize)
	if !bytes.Equal(file[:headerSize], h[:]) || !bytes.Equal(file[headerSize:logHeaderSize], testGen[:]) {
		t.Fatalf("the log begins %x", file[:logHeaderSize])
	}
	l2, err := reopen(t, root).OpenLog(testLogName, testGen, want)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	check(l2)
}

// TestLogFrameIsAsSpecified checks one frame against bytes worked out
// outside this package with a bitwise CRC-32C: a u32 length, the block, and
// the CRC-32C (Castagnoli) of the length and the block together (layout
// 2.4). The reader must refuse a frame whose CRC-32C covers the block
// alone, so neither side can leave the length out, even in step with the
// other.
// Break it by: in appendFrame, leave the length out of the CRC-32C.
func TestLogFrameIsAsSpecified(t *testing.T) {
	want, _ := hex.DecodeString("000000076120626c6f636b71198001")
	if got := appendFrame(nil, []byte("a block")); !bytes.Equal(got, want) {
		t.Fatalf("the frame of %q is %x, want %x", "a block", got, want)
	}
	blockOnly, _ := hex.DecodeString("000000076120626c6f636b9aaf5990")
	err := scanFrames(bytes.NewReader(blockOnly), "test", 0, int64(len(blockOnly)), func(int64, []byte) error { return nil })
	if !errors.Is(err, ErrLogDamaged) {
		t.Fatalf("a frame whose CRC-32C covers the block alone: %v, want ErrLogDamaged", err)
	}
}

// TestLogDamagedFrameIsRefused flips one byte of a frame, in its length,
// its block or its CRC-32C: Read and Scan both give ErrLogDamaged. A frame
// read with the wrong length is ErrLogDamaged too.
// Break it by: in checkCRC, return nil.
func TestLogDamagedFrameIsRefused(t *testing.T) {
	d, root := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	blocks := [][]byte{[]byte("first block"), []byte("second block, the one that is damaged"), []byte("third")}
	offs, err := l.Append(blocks)
	if err != nil {
		t.Fatal(err)
	}
	n := l.Len()
	l.Close()
	p := logPath(root, testGen)
	good := readFile(t, p)
	for what, at := range map[string]int64{
		"length": offs[1] + 3,
		"block":  offs[1] + frameHead + 5,
		"crc":    offs[2] - 1,
	} {
		bad := bytes.Clone(good)
		bad[at] ^= 0x01
		writeFile(t, p, bad)
		l, err := d.OpenLog(testLogName, testGen, n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Read(offs[1], uint32(len(blocks[1]))); !errors.Is(err, ErrLogDamaged) {
			t.Fatalf("%s: Read: %v, want ErrLogDamaged", what, err)
		}
		if err := l.Scan(func(int64, []byte) error { return nil }); !errors.Is(err, ErrLogDamaged) {
			t.Fatalf("%s: Scan: %v, want ErrLogDamaged", what, err)
		}
		if got, err := l.Read(offs[0], uint32(len(blocks[0]))); err != nil || !bytes.Equal(got, blocks[0]) {
			t.Fatalf("%s: the frame before the damage: %q, %v", what, got, err)
		}
		l.Close()
	}
	writeFile(t, p, good)
	l, err = d.OpenLog(testLogName, testGen, n)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Read(offs[1], uint32(len(blocks[1])-1)); !errors.Is(err, ErrLogDamaged) {
		t.Fatalf("a frame read with the wrong length: %v, want ErrLogDamaged", err)
	}
}

// TestOpenLogCutsBack appends frames past the length the cache would name,
// the last of them torn: OpenLog cuts the file back to that length, and
// Scan then sees only the frames before it. A file shorter than the length
// asked for is refused (layout 7, L-6).
// Break it by: in OpenLog, skip the Truncate.
func TestOpenLogCutsBack(t *testing.T) {
	d, root := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	kept := testBlocks(4, 3)
	offs, err := l.Append(kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	n := l.Len()
	if _, err := l.Append([][]byte{[]byte("appended after the cache was written"), []byte("torn by the crash")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	p := logPath(root, testGen)
	full := readFile(t, p)
	writeFile(t, p, full[:len(full)-7]) // the last frame is torn

	l, err = reopen(t, root).OpenLog(testLogName, testGen, n)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Stat(p); err != nil || fi.Size() != n {
		t.Fatalf("after OpenLog the file holds %v bytes, want %d (%v)", fi.Size(), n, err)
	}
	if l.Len() != n {
		t.Fatalf("Len %d, want %d", l.Len(), n)
	}
	gotOffs, gotBlocks := scanAll(t, l)
	if !slices.Equal(gotOffs, offs) || !sameBlocks(gotBlocks, kept) {
		t.Fatalf("Scan after the cut: %v", gotOffs)
	}
	if _, err := d.OpenLog(testLogName, testGen, n+1); !errors.Is(err, ErrLogDamaged) {
		t.Fatalf("a log shorter than asked: %v, want ErrLogDamaged", err)
	}
}

// TestAppendAfterOpenLogContinuesAtN opens a log longer than the length
// the cache names: the next Append writes its first frame at that length,
// over what came after it, and the block reads back there.
// Break it by: in OpenLog, record the file's size as the log's length
// instead of n.
func TestAppendAfterOpenLogContinuesAtN(t *testing.T) {
	d, root := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(testBlocks(3, 5)); err != nil {
		t.Fatal(err)
	}
	n := l.Len()
	if _, err := l.Append([][]byte{[]byte("appended after the cache was written")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l, err = reopen(t, root).OpenLog(testLogName, testGen, n)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	more := [][]byte{[]byte("after the cut")}
	offs, err := l.Append(more)
	if err != nil {
		t.Fatal(err)
	}
	if offs[0] != n || l.Len() != n+frameOverhead+int64(len(more[0])) {
		t.Fatalf("Append after OpenLog wrote at %d, Len %d; want %d", offs[0], l.Len(), n)
	}
	if got, err := l.Read(n, uint32(len(more[0]))); err != nil || !bytes.Equal(got, more[0]) {
		t.Fatalf("Read after the cut: %q, %v", got, err)
	}
	_, blocks := scanAll(t, l)
	if len(blocks) != 4 || !bytes.Equal(blocks[3], more[0]) {
		t.Fatalf("Scan after the append: %d blocks", len(blocks))
	}
}

// TestRemoveLogsKeepsOneGeneration makes three generations of the log, a
// generation of another log, a newer build's generation and files whose
// names only look like generations: RemoveLogs removes the other two
// generations of the log and nothing else (layout 4).
// Break it by: in RemoveLogs, skip the comparison with keep.
func TestRemoveLogsKeepsOneGeneration(t *testing.T) {
	d, root := openTest(t)
	gens := [][16]byte{fill16(0x10), fill16(0x20), fill16(0x30)}
	for _, g := range gens {
		l, err := d.CreateLog(testLogName, g)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	other, err := d.CreateLog("other.store", gens[0])
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	newerGen := fill16(0x40)
	newer, err := d.CreateLog(testLogName, newerGen)
	if err != nil {
		t.Fatal(err)
	}
	newer.Close()
	np := logPath(root, newerGen)
	b := readFile(t, np)
	binary.BigEndian.PutUint16(b[4:], schemaVersion+1)
	writeFile(t, np, b)
	odd := []string{testLogName + "-zz", testLogName + "-" + "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF", testLogName + "-" + fmt.Sprintf("%x", gens[0]) + ".2"}
	for _, name := range odd {
		writeFile(t, filepath.Join(vaultPath(root), name), []byte("not a log"))
	}
	if err := d.RemoveLogs(testLogName, gens[1]); err != nil {
		t.Fatal(err)
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	for i, g := range gens {
		if exists(logPath(root, g)) != (i == 1) {
			t.Fatalf("generation %d: present %v", i, exists(logPath(root, g)))
		}
	}
	for _, p := range append([]string{statePath(root, logFileName("other.store", gens[0])), np}, odd...) {
		if !exists(filepath.Join(vaultPath(root), filepath.Base(p))) {
			t.Fatalf("%s was removed", p)
		}
	}
}

// TestRemoveLogRemovesOneGeneration makes two generations of the log, the
// same generation of another log and a newer build's generation: RemoveLog
// removes the generation it names and nothing else, removing it again is
// no error, and a newer build's generation is left (layout 4; 6.1).
// Break it by: in RemoveLog, return before removing the file.
func TestRemoveLogRemovesOneGeneration(t *testing.T) {
	d, root := openTest(t)
	gens := [][16]byte{fill16(0x10), fill16(0x20)}
	for _, g := range gens {
		l, err := d.CreateLog(testLogName, g)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	other, err := d.CreateLog("other.store", gens[0])
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	newerGen := fill16(0x40)
	newer, err := d.CreateLog(testLogName, newerGen)
	if err != nil {
		t.Fatal(err)
	}
	newer.Close()
	np := logPath(root, newerGen)
	b := readFile(t, np)
	binary.BigEndian.PutUint16(b[4:], schemaVersion+1)
	writeFile(t, np, b)
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	for range 2 {
		if err := d.RemoveLog(testLogName, gens[0]); err != nil {
			t.Fatalf("RemoveLog: %v", err)
		}
		if exists(logPath(root, gens[0])) || !exists(logPath(root, gens[1])) || !exists(statePath(root, logFileName("other.store", gens[0]))) {
			t.Fatalf("after RemoveLog of generation 0, generation 0 present %v, generation 1 present %v, the other log's present %v; want only generation 0 gone",
				exists(logPath(root, gens[0])), exists(logPath(root, gens[1])), exists(statePath(root, logFileName("other.store", gens[0]))))
		}
	}
	if err := d.RemoveLog(testLogName, newerGen); err != nil || !exists(np) {
		t.Fatalf("RemoveLog of a newer build's generation gives %v, the file present %v; want no error and the file left", err, exists(np))
	}
}

// TestLogConcurrentReadsWhileAppending reads and scans from several
// goroutines while one appends, under the race detector in CI: every read
// gives the block appended there (layout 4: readers and the one appender
// touch different bytes).
// Break it by: make Log.n a plain int64, read and written without
// sync/atomic (the race detector then fails the test).
func TestLogConcurrentReadsWhileAppending(t *testing.T) {
	d, _ := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type ref struct {
		off   int64
		block []byte
	}
	var mu sync.Mutex
	var refs []ref
	first, err := l.Append(testBlocks(4, 9))
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range testBlocks(4, 9) {
		refs = append(refs, ref{first[i], b})
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			blocks := testBlocks(3, i)
			offs, err := l.Append(blocks)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			for j, b := range blocks {
				refs = append(refs, ref{offs[j], b})
			}
			mu.Unlock()
		}
	}()
	for r := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 300 {
				mu.Lock()
				x := refs[(i*7+r)%len(refs)]
				mu.Unlock()
				got, err := l.Read(x.off, uint32(len(x.block)))
				if err != nil || !bytes.Equal(got, x.block) {
					errs <- fmt.Errorf("Read at %d: %x, %v", x.off, got, err)
					return
				}
				if i%50 == 0 {
					if err := l.Scan(func(int64, []byte) error { return nil }); err != nil {
						errs <- err
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// TestLogRefusals checks what the log refuses: a read outside its frames or
// over the block cap (not ErrLogDamaged, since it is a wrong reference); a
// block over the 2 MiB cap; an existing generation; names that are not a
// plain lower-case name; a header of another generation (ErrLogDamaged); a
// newer build's log (ErrNewer, and the file is not cut); a missing
// generation (fs.ErrNotExist); and calls after Close.
// Break it by: in Read, drop the check that the frame ends inside the log.
func TestLogRefusals(t *testing.T) {
	d, root := openTest(t)
	l, err := d.CreateLog(testLogName, testGen)
	if err != nil {
		t.Fatal(err)
	}
	offs, err := l.Append([][]byte{[]byte("one block")})
	if err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"before the first frame": func() error { _, err := l.Read(0, 9); return err }(),
		"past the end":           func() error { _, err := l.Read(offs[0], 10); return err }(),
		"over the cap":           func() error { _, err := l.Read(offs[0], maxLogBlock+1); return err }(),
	} {
		if err == nil || errors.Is(err, ErrLogDamaged) {
			t.Fatalf("Read %s: %v, want an error that is not damage", what, err)
		}
	}
	if _, err := l.Append([][]byte{make([]byte, maxLogBlock+1)}); !errors.Is(err, ErrOverCap) {
		t.Fatalf("a block over the cap: %v, want ErrOverCap", err)
	}
	n := l.Len()
	l.Close()
	if _, err := l.Read(offs[0], 9); !errors.Is(err, ErrClosed) {
		t.Fatalf("Read after Close: %v", err)
	}
	if _, err := l.Append([][]byte{[]byte("x")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Append after Close: %v", err)
	}
	if _, err := d.CreateLog(testLogName, testGen); err == nil {
		t.Fatal("an existing generation was created again")
	}
	for _, name := range []string{"", "Tree", "tree-store", "../tree", "tree/store", ".tmp-x", "1tree"} {
		if _, err := d.CreateLog(name, fill16(0x01)); err == nil {
			t.Fatalf("CreateLog(%q) was accepted", name)
		}
	}
	if _, err := d.OpenLog(testLogName, fill16(0x01), n); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing generation: %v, want fs.ErrNotExist", err)
	}
	if _, err := d.OpenLog(testLogName, testGen, logHeaderSize-1); err == nil {
		t.Fatal("a length shorter than the header was accepted")
	}
	p := logPath(root, testGen)
	good := readFile(t, p)
	other := fill16(0x55)
	writeFile(t, logPath(root, other), good)
	if _, err := d.OpenLog(testLogName, other, n); !errors.Is(err, ErrLogDamaged) {
		t.Fatalf("a log of another generation: %v, want ErrLogDamaged", err)
	}
	newer := bytes.Clone(good)
	binary.BigEndian.PutUint16(newer[4:], schemaVersion+1)
	writeFile(t, p, newer)
	if _, err := d.OpenLog(testLogName, testGen, logHeaderSize); !errors.Is(err, ErrNewer) {
		t.Fatalf("a newer log: %v, want ErrNewer", err)
	}
	if !bytes.Equal(readFile(t, p), newer) {
		t.Fatal("a newer log was cut")
	}
}

// fuzzLog is FuzzDecode's case for the log: data as a run of frames, and
// as a whole log file. Neither panics; a refusal is ErrLogDamaged or
// ErrNewer; and what is accepted encodes back to exactly the input.
// FuzzDecode measures its allocation.
func fuzzLog(t *testing.T, data []byte) {
	check := func(what string, start int64, header []byte) {
		var blocks [][]byte
		err := scanFrames(bytes.NewReader(data), "fuzz", start, int64(len(data)), func(_ int64, b []byte) error {
			blocks = append(blocks, bytes.Clone(b))
			return nil
		})
		if err != nil {
			if !errors.Is(err, ErrLogDamaged) {
				t.Fatalf("%s: untyped error %v", what, err)
			}
			return
		}
		again := bytes.Clone(header)
		for _, b := range blocks {
			again = appendFrame(again, b)
		}
		if !bytes.Equal(again, data) {
			t.Fatalf("%s: accepted frames do not encode back", what)
		}
	}
	check("frames", 0, nil)
	if len(data) >= logHeaderSize {
		var gen [16]byte
		copy(gen[:], data[headerSize:logHeaderSize])
		err := checkLogHeader("fuzz", data[:logHeaderSize], gen)
		switch {
		case err == nil:
			check("log", logHeaderSize, data[:logHeaderSize])
		case !errors.Is(err, ErrLogDamaged) && !errors.Is(err, ErrNewer):
			t.Fatalf("checkLogHeader: untyped error %v", err)
		}
	}
}
