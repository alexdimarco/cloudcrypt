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
	"io"
	"testing"
)

// cacheBody is the body the cache tests write: about 300 KiB, more than one
// stream buffer.
func cacheBody() []byte {
	b := make([]byte, 300<<10+7)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

// writeInPieces returns a write function for SaveCache that writes body in
// pieces of 1,000 bytes and counts its calls.
func writeInPieces(body []byte, calls *int) func(io.Writer) error {
	return func(w io.Writer) error {
		*calls++
		for p := body; len(p) > 0; {
			n := min(1000, len(p))
			if _, err := w.Write(p[:n]); err != nil {
				return err
			}
			p = p[n:]
		}
		return nil
	}
}

// readAll returns a read function for LoadCache that keeps what it reads in
// *got.
func readAll(got *[]byte) func(io.Reader) error {
	return func(r io.Reader) error {
		b, err := io.ReadAll(r)
		*got = b
		return err
	}
}

// TestCacheRoundTripStreamed saves a cache and loads it back: the body is
// what write wrote, the header holds its length, the hash covers header and
// body (6.1), and write was called twice, once to count and once to write.
// Break it by: in SaveCache, put 0 in the header's body length.
func TestCacheRoundTripStreamed(t *testing.T) {
	d, root := openTest(t)
	body := cacheBody()
	calls := 0
	if err := d.SaveCache(writeInPieces(body, &calls)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("write was called %d times, want 2", calls)
	}
	file := readFile(t, statePath(root, cacheName))
	if string(file[:4]) != fileMagic || binary.BigEndian.Uint16(file[4:]) != schemaVersion || fileKind(file[6]) != kindCache || file[7] != 0 ||
		binary.BigEndian.Uint64(file[8:]) != uint64(len(body)) {
		t.Fatalf("header %x", file[:headerSize])
	}
	if sum := sha256.Sum256(file[:len(file)-hashSize]); !bytes.Equal(sum[:], file[len(file)-hashSize:]) {
		t.Fatal("the hash does not cover the file")
	}
	var got []byte
	if err := reopen(t, root).LoadCache(readAll(&got)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("the body read back differs")
	}
	// A read that stops early succeeds over an undamaged cache;
	// TestCacheHashFailsAfterRead checks that its hash is still checked.
	if err := d.LoadCache(func(r io.Reader) error { _, err := r.Read(make([]byte, 10)); return err }); err != nil {
		t.Fatalf("a read that stops early: %v", err)
	}
}

// TestCacheIsNeverHeldTwice saves and loads a cache of 16 MiB that write
// streams from a small buffer and read consumes in small pieces: neither
// direction allocates anything near the cache's size (6.1).
// Break it by: in SaveCache, collect the first pass in a bytes.Buffer to
// count it.
func TestCacheIsNeverHeldTwice(t *testing.T) {
	d, _ := openTest(t)
	const size = 16 << 20
	piece := make([]byte, 64<<10)
	var err error
	n := allocatedBy(func() {
		err = d.SaveCache(func(w io.Writer) error {
			for range size / len(piece) {
				if _, err := w.Write(piece); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if n > 2<<20 {
		t.Fatalf("saving a 16 MiB cache allocated %d bytes", n)
	}
	n = allocatedBy(func() {
		err = d.LoadCache(func(r io.Reader) error {
			buf := make([]byte, 32<<10)
			for {
				if _, err := r.Read(buf); err == io.EOF {
					return nil
				} else if err != nil {
					return err
				}
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if n > 2<<20 {
		t.Fatalf("loading a 16 MiB cache allocated %d bytes", n)
	}
}

// TestCacheHashFailsAfterRead damages one byte of the body: read gets the
// whole body and succeeds, and LoadCache then returns ErrNoCache, so the
// caller discards what it decoded (6.2). So it does after a read that stops
// after 10 bytes, before the damaged byte: what read leaves unread is read
// to check the hash.
// Break it by: in readCache, skip the comparison of the hash.
func TestCacheHashFailsAfterRead(t *testing.T) {
	d, root := openTest(t)
	body := cacheBody()
	calls := 0
	if err := d.SaveCache(writeInPieces(body, &calls)); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, cacheName)
	file := readFile(t, p)
	file[headerSize+1000] ^= 1
	writeFile(t, p, file)
	var got []byte
	err := d.LoadCache(readAll(&got))
	if !errors.Is(err, ErrNoCache) {
		t.Fatalf("LoadCache: %v, want ErrNoCache", err)
	}
	if len(got) != len(body) {
		t.Fatalf("read got %d bytes, want the whole body of %d", len(got), len(body))
	}
	if err := d.LoadCache(func(r io.Reader) error { _, err := io.ReadFull(r, make([]byte, 10)); return err }); !errors.Is(err, ErrNoCache) {
		t.Fatalf("LoadCache with a read that stops early: %v, want ErrNoCache", err)
	}
}

// TestCacheOlderDamagedOrMissing checks that a cache that is missing, of
// an older schema, cut short, or with a damaged header is ErrNoCache before
// read is called (6.1: an older rebuildable file is discarded).
// Break it by: in cacheHeader, treat an older schema whose hash checks as
// this schema.
func TestCacheOlderDamagedOrMissing(t *testing.T) {
	d, root := openTest(t)
	noRead := func(io.Reader) error { t.Fatal("read was called"); return nil }
	if err := d.LoadCache(noRead); !errors.Is(err, ErrNoCache) {
		t.Fatalf("missing: %v", err)
	}
	calls := 0
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, cacheName)
	good := readFile(t, p)
	for what, data := range map[string][]byte{
		"older":       withSchema(good, 0),
		"short":       good[:len(good)-1],
		"magic":       append([]byte("XXXX"), good[4:]...),
		"kind":        append(append(bytes.Clone(good[:6]), byte(kindTimers)), good[7:]...),
		"empty":       {},
		"header only": good[:headerSize],
	} {
		writeFile(t, p, data)
		if err := d.LoadCache(noRead); !errors.Is(err, ErrNoCache) {
			t.Fatalf("%s: %v, want ErrNoCache", what, err)
		}
	}
}

// TestCacheNewerIsNeverWritten gives the cache a newer schema whose hash
// checks: LoadCache and SaveCache return ErrNewer and the file stays as it
// was (6.1). One whose header says newer but whose hash fails is damaged,
// and SaveCache replaces it.
// Break it by: in cacheNewer, return false.
func TestCacheNewerIsNeverWritten(t *testing.T) {
	d, root := openTest(t)
	calls := 0
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, cacheName)
	newer := withSchema(readFile(t, p), 2)
	writeFile(t, p, newer)
	if err := d.LoadCache(func(io.Reader) error { t.Fatal("read was called"); return nil }); !errors.Is(err, ErrNewer) {
		t.Fatalf("LoadCache: %v, want ErrNewer", err)
	}
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); !errors.Is(err, ErrNewer) {
		t.Fatalf("SaveCache: %v, want ErrNewer", err)
	}
	if !bytes.Equal(readFile(t, p), newer) {
		t.Fatal("a newer cache was written")
	}
	newer[len(newer)-1] ^= 1
	writeFile(t, p, newer)
	if err := d.LoadCache(func(io.Reader) error { return nil }); !errors.Is(err, ErrNoCache) {
		t.Fatalf("damaged: %v, want ErrNoCache", err)
	}
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); err != nil {
		t.Fatalf("SaveCache over a damaged cache: %v", err)
	}
}

// TestCacheFailedSaveKeepsOldCache makes SaveCache fail in three ways: its
// write fails, the second pass writes a different number of bytes, or
// write writes past the first pass's count. The old cache stays whole, as
// the atomic writer leaves it (6.1).
// Break it by: in SaveCache, skip the comparison of the two passes' counts.
func TestCacheFailedSaveKeepsOldCache(t *testing.T) {
	d, root := openTest(t)
	calls := 0
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, cacheName)
	old := readFile(t, p)
	failed := errors.New("the encoder failed")
	// twoPasses writes first bytes on its first call and second on the next.
	twoPasses := func(first, second int) func(io.Writer) error {
		calls := 0
		return func(w io.Writer) error {
			calls++
			size := first
			if calls > 1 {
				size = second
			}
			_, err := w.Write(make([]byte, size))
			return err
		}
	}
	for what, write := range map[string]func(io.Writer) error{
		"write fails":         func(w io.Writer) error { w.Write([]byte("partial")); return failed },
		"second pass shorter": twoPasses(100, 50),
		"second pass longer":  twoPasses(50, 100),
	} {
		if err := d.SaveCache(write); err == nil {
			t.Fatalf("%s: saved", what)
		}
		if !bytes.Equal(readFile(t, p), old) {
			t.Fatalf("%s: the old cache changed", what)
		}
	}
	if temps := stateTemps(t, root); len(temps) != 0 {
		t.Fatalf("failed saves left %q", temps)
	}
}

// TestCacheReadErrorIsReturned checks that an error from read comes back
// from LoadCache as it is.
// Break it by: in readCache, ignore the error read returns.
func TestCacheReadErrorIsReturned(t *testing.T) {
	d, _ := openTest(t)
	calls := 0
	if err := d.SaveCache(writeInPieces(cacheBody(), &calls)); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("the tree refused the cache")
	if err := d.LoadCache(func(io.Reader) error { return refused }); err != refused {
		t.Fatalf("LoadCache: %v, want the read's error", err)
	}
}

// fuzzCache is FuzzDecode's case for the cache: data as a whole cache
// file, streamed to a read that takes everything. It never panics, refuses
// with ErrNoCache or ErrNewer, and accepts only a file that encodes back
// from the body it read. FuzzDecode measures its allocation.
func fuzzCache(t *testing.T, data []byte) {
	var got []byte
	err := readCache(bytes.NewReader(data), int64(len(data)), readAll(&got))
	if err != nil {
		if !errors.Is(err, ErrNoCache) && !errors.Is(err, ErrNewer) {
			t.Fatalf("readCache: untyped error %v", err)
		}
		return
	}
	var h [headerSize]byte
	putHeader(h[:], kindCache, schemaVersion, uint64(len(got)))
	again := append(h[:], got...)
	sum := sha256.Sum256(again)
	if again = append(again, sum[:]...); !bytes.Equal(again, data) {
		t.Fatalf("an accepted cache does not encode back: %x", data)
	}
}
