// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

// Every line of the merged-tree cache's code is in this file and
// cache_test.go, so it can change on its own after the layout review of
// docs/design-m2-tree-layout.md (section 7 there).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// The cache file, tree.cache: rebuildable, one copy (6.2). Its body is an
// opaque blob that the tree encodes and decodes; state frames it as every
// state file and streams it both ways, so it is never held in memory twice
// (6.1).
const (
	kindCache fileKind = 12
	cacheName          = "tree.cache"
	// maxCacheBody caps the cache's body at 4 GiB [judgement]: about 45
	// times the year-scale estimate of about 90 MB (the M2R-39 note), and
	// state allocates nothing by it, since it streams; the tree's Decode
	// has its own caps.
	maxCacheBody = 4 << 30
	// cacheBuffer is the buffer of each direction of the stream.
	cacheBuffer = 64 << 10
)

// ErrNoCache: there is no cache to use: none was written, or it is of an
// older schema, or it is damaged. LoadCache returns it before calling read
// when it can tell, and after read when the hash fails; either way the
// engine discards what it decoded and rebuilds (6.2).
var ErrNoCache = errors.New("state: no tree cache to use")

// LoadCache streams the cache's body to read and checks the body's hash as
// it is read. A hash that does not match makes LoadCache return an error
// wrapping ErrNoCache even after read succeeded; the caller then discards
// what it decoded (6.2). What read leaves unread is read, to check the
// hash. An error from read is returned as it is. A cache of a newer schema
// is ErrNewer and is never written (6.1). read must not call the Dir.
func (d *Dir) LoadCache(read func(io.Reader) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return err
	}
	f, err := os.Open(d.file(cacheName))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoCache
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoCache, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoCache, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrNoCache)
	}
	return readCache(f, fi.Size(), read)
}

// readCache checks the cache file of size bytes that r holds and streams
// its body to read, hashing it as it goes.
func readCache(r io.ReadSeeker, size int64, read func(io.Reader) error) error {
	n, h, err := cacheHeader(r, size)
	if err != nil {
		return err
	}
	sum := sha256.New()
	sum.Write(h[:])
	body := &hashingReader{r: bufio.NewReaderSize(io.LimitReader(r, n), int(min(cacheBuffer, max(16, n)))), h: sum}
	if err := read(body); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return fmt.Errorf("%w: reading the body: %v", ErrNoCache, err)
	}
	if body.n != n {
		return fmt.Errorf("%w: the body ends after %d of its %d bytes", ErrNoCache, body.n, n)
	}
	var want [hashSize]byte
	if _, err := io.ReadFull(r, want[:]); err != nil {
		return fmt.Errorf("%w: reading the hash: %v", ErrNoCache, err)
	}
	if !bytes.Equal(sum.Sum(nil), want[:]) {
		return fmt.Errorf("%w: its SHA-256 does not match; discard what was read", ErrNoCache)
	}
	return nil
}

// cacheHeader reads the header of the cache file of size bytes that r
// holds, checks it against the size, and returns the body's length and the
// header, with r at the body's start. A file of another schema is checked
// whole by its hash: a newer one is ErrNewer, an older or damaged one wraps
// ErrNoCache.
func cacheHeader(r io.ReadSeeker, size int64) (n int64, h [headerSize]byte, err error) {
	if size < frameSize {
		return 0, h, fmt.Errorf("%w: %d bytes, shorter than a header and a hash", ErrNoCache, size)
	}
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, h, fmt.Errorf("%w: reading the header: %v", ErrNoCache, err)
	}
	bodyLen := binary.BigEndian.Uint64(h[8:])
	if string(h[:4]) != fileMagic || fileKind(h[6]) != kindCache || h[7] != 0 || bodyLen != uint64(size-frameSize) {
		return 0, h, fmt.Errorf("%w: its header is damaged", ErrNoCache)
	}
	if v := binary.BigEndian.Uint16(h[4:]); v != schemaVersion {
		ok, err := cacheHashMatches(r, size)
		switch {
		case err != nil:
			return 0, h, fmt.Errorf("%w: %v", ErrNoCache, err)
		case !ok:
			return 0, h, fmt.Errorf("%w: its header is damaged", ErrNoCache)
		case v > schemaVersion:
			return 0, h, fmt.Errorf("%w: %s has schema %d, and this build knows %d", ErrNewer, cacheName, v, schemaVersion)
		}
		return 0, h, fmt.Errorf("%w: schema %d is older than %d", ErrNoCache, v, schemaVersion)
	}
	if bodyLen > maxCacheBody {
		return 0, h, fmt.Errorf("%w: a body of %d bytes, over the cap of %d", ErrNoCache, bodyLen, int64(maxCacheBody))
	}
	if _, err := r.Seek(headerSize, io.SeekStart); err != nil {
		return 0, h, fmt.Errorf("%w: %v", ErrNoCache, err)
	}
	return int64(bodyLen), h, nil
}

// cacheHashMatches streams the whole cache file of size bytes that r holds
// through SHA-256 and compares the sum with its last 32 bytes.
func cacheHashMatches(r io.ReadSeeker, size int64) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	br := bufio.NewReaderSize(r, int(min(cacheBuffer, max(16, size))))
	sum := sha256.New()
	if _, err := io.CopyN(sum, br, size-hashSize); err != nil {
		return false, err
	}
	var want [hashSize]byte
	if _, err := io.ReadFull(br, want[:]); err != nil {
		return false, err
	}
	return bytes.Equal(sum.Sum(nil), want[:]), nil
}

// hashingReader passes the cache's body through and hashes it as it goes.
type hashingReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (r *hashingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.h.Write(p[:n])
	r.n += int64(n)
	return n, err
}

// SaveCache writes the cache from what write writes, in one copy, through
// platform.WriteFileAtomicFunc, so a crash leaves the old cache or the new
// one (6.1). The header holds the body's length, which is known only once
// write has run, and the body is streamed, never held: so write is called
// twice, first to count the body's bytes, which go nowhere, then to write
// them [judgement: an encoding of one immutable snapshot writes the same
// bytes each time]. A second pass that writes a different number of bytes
// fails the save, and the old cache stays. write must not call the Dir. A
// cache of a newer schema is never written (ErrNewer).
func (d *Dir) SaveCache(write func(io.Writer) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	p := d.file(cacheName)
	if newer, err := cacheNewer(p); err != nil {
		return err
	} else if newer {
		return fmt.Errorf("%w (%s); it is not written", ErrNewer, cacheName)
	}
	first := &countingWriter{max: maxCacheBody, what: "the cache"}
	if err := write(first); err != nil {
		return err
	}
	n := first.n
	return platform.WriteFileAtomicFunc(p, fileMode, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, cacheBuffer)
		sum := sha256.New()
		out := io.MultiWriter(bw, sum)
		var h [headerSize]byte
		putHeader(h[:], kindCache, schemaVersion, uint64(n))
		if _, err := out.Write(h[:]); err != nil {
			return err
		}
		second := &countingWriter{w: out, max: n, what: "the cache"}
		if err := write(second); err != nil {
			return err
		}
		if second.n != n {
			return fmt.Errorf("state: the cache's write wrote %d bytes, then %d", n, second.n)
		}
		if _, err := bw.Write(sum.Sum(nil)); err != nil {
			return err
		}
		return bw.Flush()
	})
}

// cacheNewer reports whether the cache file at path is of a newer schema,
// checked by its hash, so it must not be written.
func cacheNewer(path string) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("state: reading %s before writing it: %w", cacheName, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("state: reading %s before writing it: %w", cacheName, err)
	}
	_, _, err = cacheHeader(f, fi.Size())
	return errors.Is(err, ErrNewer), nil
}

// countingWriter counts what is written through it to w, or discards it
// when w is nil, and refuses to pass max bytes, naming what it writes (the
// cache, or a durable file's body that SaveAccepted or SaveKeyFiles
// streams through saveDurableStream: the main Claude session's decisions
// J55 of 2026-12-15 and J80 of 2026-12-26).
type countingWriter struct {
	w    io.Writer
	n    int64
	max  int64
	what string
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.max-c.n {
		return 0, fmt.Errorf("%w: %s would pass %d bytes", ErrOverCap, c.what, c.max)
	}
	if c.w == nil {
		c.n += int64(len(p))
		return len(p), nil
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
