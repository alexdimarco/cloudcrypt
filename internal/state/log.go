// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

// The history store's file (docs/design-m2-tree-layout.md 2.4, 3.3, 4 and
// decision L-6). Every line of the Log's code is in this file and
// log_test.go.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// A log file begins with state's header, of the kind "log", whose body
// length counts only the 16-byte generation that follows it; then come the
// frames, each a u32 length, the block, and the CRC-32C (Castagnoli) of
// both, big-endian. Each frame checks itself, so a log has no SHA-256
// [judgement: layout 2.4 gives the header and the frames, not how the
// header's body length reads for a file that grows].
const (
	kindLog       fileKind = 13
	logGenSize             = 16
	logHeaderSize          = headerSize + logGenSize // where the first frame starts
	frameHead              = 4                       // the u32 length
	frameTail              = 4                       // the CRC-32C
	frameOverhead          = frameHead + frameTail
	// maxLogBlock caps one block at 2 MiB [judgement]: tree.MaxBlock (layout
	// 3.3), at most 1,024 rows and 2 MiB, so the row of the largest record
	// (1 MiB, F-119) always fits. state cannot import tree, so the number
	// is repeated here; a larger block is refused, never cut.
	maxLogBlock = 2 << 20
	// maxLogAppend caps one Append at 64 MiB of frames [judgement]: the
	// tree appends in bounded batches (the LR-4 note beside layout 5), a
	// spill of a 4 MiB overlay or a Builder's 16 MiB buffer, and Append
	// holds its frames in one buffer for its one write.
	maxLogAppend = 64 << 20
	// maxLogName caps the name part of a log's file name.
	maxLogName = 64
	// logScanBuffer is Scan's read buffer.
	logScanBuffer = 64 << 10
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ErrLogDamaged: a frame does not match its length or checksum, or a log's
// header is not that of the log asked for, or the log is shorter than the
// length the cache names. The engine then rebuilds into a new generation
// (layout 7).
var ErrLogDamaged = errors.New("state: a block of a log file is damaged")

// errLogRange: a read that is not inside the log's frames, which is a
// wrong reference, not damage.
var errLogRange = errors.New("state: a log read outside the log's frames")

// Log is an append-only file of framed blocks in the vault's state folder,
// of the rebuildable class (6.1), named <name>-<generation in lower-case
// hex>: the history store of layout 2.4. Within a session nothing in it is
// rewritten, cut, renamed or removed; OpenLog cuts it back at Open only
// (L-6). Read, Scan and Len may run concurrently with each other and with
// Append; Append calls are serialised. Its blocks are opaque: state writes
// and checks frames and never looks inside a block.
type Log struct {
	f        *os.File
	name     string // the file's name, for errors
	readOnly bool
	n        atomic.Int64 // the recorded length: the end of the last whole frame
	mu       sync.Mutex   // serialises Append and Close
	closed   atomic.Bool
}

// checkLogName refuses a name that is not a plain lower-case name, so a log
// file can never take the name of another state file or leave the folder.
func checkLogName(name string) error {
	ok := len(name) > 0 && len(name) <= maxLogName && name[0] >= 'a' && name[0] <= 'z'
	for i := 0; ok && i < len(name); i++ {
		c := name[i]
		ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_'
	}
	if !ok {
		return fmt.Errorf("state: %q is not a log name: 1 to %d of a-z, 0-9, '.' and '_', starting with a letter", name, maxLogName)
	}
	return nil
}

func logFileName(name string, gen [16]byte) string { return name + "-" + hex.EncodeToString(gen[:]) }

// parseLogFileName returns the generation of file when it is a log file of
// name.
func parseLogFileName(name, file string) (gen [16]byte, ok bool) {
	h, ok := strings.CutPrefix(file, name+"-")
	if !ok || !isLowerHex(h, 2*logGenSize) {
		return gen, false
	}
	_, err := hex.Decode(gen[:], []byte(h))
	return gen, err == nil
}

// logDamaged returns an error wrapping ErrLogDamaged.
func logDamaged(file string, off int64, why string) error {
	return fmt.Errorf("%w: %s, byte %d: %s", ErrLogDamaged, file, off, why)
}

// checkLogHeader checks the first logHeaderSize bytes of a log file: a log
// of this build's schema and of generation gen. A newer schema is ErrNewer:
// the file is then neither cut nor removed (6.1).
func checkLogHeader(file string, h []byte, gen [16]byte) error {
	switch {
	case len(h) < logHeaderSize:
		return logDamaged(file, 0, "shorter than its header")
	case string(h[:4]) != fileMagic:
		return logDamaged(file, 0, "does not begin with CCST")
	case fileKind(h[6]) != kindLog:
		return logDamaged(file, 6, fmt.Sprintf("file kind %d, not a log", h[6]))
	case h[7] != 0:
		return logDamaged(file, 7, "the byte after the file kind is not 0")
	}
	switch v := binary.BigEndian.Uint16(h[4:]); {
	case v > schemaVersion:
		return fmt.Errorf("%w: %s has schema %d, and this build knows %d", ErrNewer, file, v, schemaVersion)
	case v < schemaVersion:
		return logDamaged(file, 4, fmt.Sprintf("schema %d, older than %d", v, schemaVersion))
	}
	if n := binary.BigEndian.Uint64(h[8:]); n != logGenSize {
		return logDamaged(file, 8, fmt.Sprintf("a body length of %d, not the generation's %d", n, logGenSize))
	}
	if !bytes.Equal(h[headerSize:logHeaderSize], gen[:]) {
		return logDamaged(file, headerSize, fmt.Sprintf("generation %x, not %x", h[headerSize:logHeaderSize], gen))
	}
	return nil
}

// CreateLog creates generation gen of the log name, holding only its
// header, and flushes the file and the folder, so the new file survives a
// crash. A generation is drawn new (16 random bytes, layout 2.1), so an
// existing file of that name is an error and is left as it is.
func (d *Dir) CreateLog(name string, gen [16]byte) (*Log, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return nil, err
	}
	if err := checkLogName(name); err != nil {
		return nil, err
	}
	file := logFileName(name, gen)
	p := d.file(file)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return nil, fmt.Errorf("state: creating log %s: %w", file, err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(p)
		}
	}()
	var h [logHeaderSize]byte
	putHeader(h[:headerSize], kindLog, schemaVersion, logGenSize)
	copy(h[headerSize:], gen[:])
	if err := f.Chmod(fileMode); err != nil {
		return nil, fmt.Errorf("state: creating log %s: %w", file, err)
	}
	if _, err := f.WriteAt(h[:], 0); err != nil {
		return nil, fmt.Errorf("state: creating log %s: %w", file, err)
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("state: creating log %s: %w", file, err)
	}
	if err := platform.SyncDir(d.path); err != nil && !platform.FlushUnsupported(err) {
		return nil, fmt.Errorf("state: creating log %s: %w", file, err)
	}
	ok = true
	l := &Log{f: f, name: file}
	l.n.Store(logHeaderSize)
	return l, nil
}

// OpenLog opens generation gen of the log name and cuts it back to n
// bytes, the length the cache names (layout 7): what follows was appended
// after the cache was written, and nothing refers to it, a torn last frame
// included. A file shorter than n, or whose header is not that of this
// generation, wraps ErrLogDamaged; a missing one wraps fs.ErrNotExist; one
// of a newer schema is ErrNewer and is not cut. A read-only Dir's log is
// not cut: it reads the first n bytes and refuses Append.
func (d *Dir) OpenLog(name string, gen [16]byte, n int64) (*Log, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	if err := checkLogName(name); err != nil {
		return nil, err
	}
	if n < logHeaderSize {
		return nil, fmt.Errorf("state: a log length of %d, shorter than a log's header", n)
	}
	file := logFileName(name, gen)
	flag := os.O_RDWR
	if d.readOnly {
		flag = os.O_RDONLY
	}
	f, err := os.OpenFile(d.file(file), flag, 0)
	if err != nil {
		return nil, fmt.Errorf("state: opening log %s: %w", file, err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("state: opening log %s: %w", file, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, logDamaged(file, 0, "not a regular file")
	}
	var h [logHeaderSize]byte
	if _, err := f.ReadAt(h[:], 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("state: opening log %s: %w", file, err)
	}
	if err := checkLogHeader(file, h[:min(fi.Size(), logHeaderSize)], gen); err != nil {
		return nil, err
	}
	switch size := fi.Size(); {
	case size < n:
		return nil, logDamaged(file, size, fmt.Sprintf("the file holds %d bytes, fewer than the %d the cache names", size, n))
	case size > n && !d.readOnly:
		if err := f.Truncate(n); err != nil {
			return nil, fmt.Errorf("state: cutting log %s back to %d bytes: %w", file, n, err)
		}
	}
	ok = true
	l := &Log{f: f, name: file, readOnly: d.readOnly}
	l.n.Store(n)
	return l, nil
}

// RemoveLogs removes every generation of the log name but keep, at Open
// only, when no Log of them is open in this process (layout 4). A
// generation it cannot remove now, such as one another process holds open
// on Windows, stays for the next Open: the error names each one, and the
// engine lists it as stale and goes on. A file of a newer schema is left
// as it is (6.1).
func (d *Dir) RemoveLogs(name string, keep [16]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if err := checkLogName(name); err != nil {
		return err
	}
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return fmt.Errorf("state: listing the state folder: %w", err)
	}
	var errs []error
	for _, e := range entries {
		gen, ok := parseLogFileName(name, e.Name())
		if !ok || gen == keep || !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(d.path, e.Name())
		if logSaysNewer(p) {
			continue
		}
		if err := platform.RemoveWithRetry(p); err != nil {
			errs = append(errs, fmt.Errorf("state: removing %s, left for the next Open: %w", e.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// RemoveLog removes generation gen of the log name, which the caller made
// and has closed, nothing referring to it, as a rebuild during a session
// that failed leaves it (layout 4). One it cannot remove now, such as one
// another process holds open on Windows, stays for the next Open's
// RemoveLogs, and the error says so; a missing one is no error. A file of
// a newer schema is left as it is (6.1).
func (d *Dir) RemoveLog(name string, gen [16]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if err := checkLogName(name); err != nil {
		return err
	}
	file := logFileName(name, gen)
	p := d.file(file)
	if logSaysNewer(p) {
		return nil
	}
	if err := platform.RemoveWithRetry(p); err != nil {
		return fmt.Errorf("state: removing %s, left for the next Open: %w", file, err)
	}
	return nil
}

// logSaysNewer reports whether the file at path has the header of a log of
// a newer schema. A log has no hash to tell damage from a newer file by, so
// the header decides [judgement: never removing a newer build's file is the
// side to err on].
func logSaysNewer(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var h [headerSize]byte
	_, err = io.ReadFull(f, h[:])
	return err == nil && headerSaysNewer(h[:], kindLog)
}

// appendFrame appends the frame of block to buf.
func appendFrame(buf, block []byte) []byte {
	start := len(buf)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(block)))
	buf = append(buf, block...)
	return binary.BigEndian.AppendUint32(buf, crc32.Checksum(buf[start:], castagnoli))
}

// Append adds blocks after everything appended before, in one write at the
// recorded length (never in append mode, which WriteAt refuses, layout 4),
// with no flush, and returns where each block's frame starts. A block over
// 2 MiB, or more than 64 MiB of frames in one call, is refused before
// anything is written. If the write fails, the recorded length does not
// move, and the next Append writes over what the failed one left.
func (l *Log) Append(blocks [][]byte) (offs []int64, err error) {
	if l.readOnly {
		return nil, ErrReadOnly
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed.Load() {
		return nil, ErrClosed
	}
	total := 0
	for _, b := range blocks {
		if len(b) > maxLogBlock {
			return nil, fmt.Errorf("%w: a log block of %d bytes, cap %d", ErrOverCap, len(b), maxLogBlock)
		}
		if total += frameOverhead + len(b); total > maxLogAppend {
			return nil, fmt.Errorf("%w: more than %d bytes of frames in one Append", ErrOverCap, maxLogAppend)
		}
	}
	if len(blocks) == 0 {
		return nil, nil
	}
	at := l.n.Load()
	buf := make([]byte, 0, total)
	offs = make([]int64, len(blocks))
	for i, b := range blocks {
		offs[i] = at + int64(len(buf))
		buf = appendFrame(buf, b)
	}
	if _, err := l.f.WriteAt(buf, at); err != nil {
		return nil, fmt.Errorf("state: appending to %s: %w", l.name, err)
	}
	l.n.Store(at + int64(len(buf)))
	return offs, nil
}

// Read returns the block of n bytes whose frame starts at off, checked
// against its length and its CRC-32C (ErrLogDamaged). A frame that does not
// lie inside the log's recorded length, or n over the 2 MiB cap, is an
// error that is not ErrLogDamaged; nothing is allocated before those
// checks. Read is safe for concurrent use.
func (l *Log) Read(off int64, n uint32) ([]byte, error) {
	if l.closed.Load() {
		return nil, ErrClosed
	}
	if n > maxLogBlock {
		return nil, fmt.Errorf("%w: a block of %d bytes, over the cap of %d", errLogRange, n, maxLogBlock)
	}
	end := l.n.Load()
	size := frameOverhead + int64(n)
	if off < logHeaderSize || off > end-size {
		return nil, fmt.Errorf("%w: %d bytes at %d, in a log of %d", errLogRange, size, off, end)
	}
	frame := make([]byte, size)
	if _, err := l.f.ReadAt(frame, off); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, logDamaged(l.name, off, "the file ends inside the frame")
		}
		return nil, fmt.Errorf("state: reading %s: %w", l.name, err)
	}
	if m := binary.BigEndian.Uint32(frame); m != n {
		return nil, logDamaged(l.name, off, fmt.Sprintf("a frame of %d bytes where one of %d was asked for", m, n))
	}
	if err := checkCRC(l.name, off, frame); err != nil {
		return nil, err
	}
	return frame[frameHead : frameHead+int(n) : frameHead+int(n)], nil
}

// checkCRC checks the CRC-32C at the end of frame, read at off.
func checkCRC(file string, off int64, frame []byte) error {
	body := len(frame) - frameTail
	if crc32.Checksum(frame[:body], castagnoli) != binary.BigEndian.Uint32(frame[body:]) {
		return logDamaged(file, off, "the CRC-32C does not match")
	}
	return nil
}

// Scan calls fn with each block from the first to the recorded length when
// Scan began, in file order, with the offset of its frame, and stops at the
// first damaged frame (ErrLogDamaged) or the first error fn returns. block
// is valid only until fn returns: Scan reuses it for the next block, so a
// scan of the whole store holds one block at a time [judgement].
func (l *Log) Scan(fn func(off int64, block []byte) error) error {
	if l.closed.Load() {
		return ErrClosed
	}
	return scanFrames(l.f, l.name, logHeaderSize, l.n.Load(), fn)
}

// scanFrames reads the frames of r from start to end. Each length is checked
// against the cap and the bytes left before its block is allocated, so
// nothing is allocated by a length that has not been checked.
func scanFrames(r io.ReaderAt, file string, start, end int64, fn func(off int64, block []byte) error) error {
	br := bufio.NewReaderSize(io.NewSectionReader(r, start, end-start), int(min(logScanBuffer, max(16, end-start))))
	var frame []byte
	for off := start; off < end; {
		if end-off < frameOverhead {
			return logDamaged(file, off, "a frame is cut short")
		}
		var head [frameHead]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			return scanReadError(file, off, err)
		}
		n := binary.BigEndian.Uint32(head[:])
		switch {
		case n > maxLogBlock:
			return logDamaged(file, off, fmt.Sprintf("a frame of %d bytes, over the cap of %d", n, maxLogBlock))
		case int64(n) > end-off-frameOverhead:
			return logDamaged(file, off, fmt.Sprintf("a frame of %d bytes runs past the end", n))
		}
		size := frameOverhead + int(n)
		if cap(frame) < size {
			frame = make([]byte, size)
		}
		frame = frame[:size]
		copy(frame, head[:])
		if _, err := io.ReadFull(br, frame[frameHead:]); err != nil {
			return scanReadError(file, off, err)
		}
		if err := checkCRC(file, off, frame); err != nil {
			return err
		}
		if err := fn(off, frame[frameHead:frameHead+int(n):frameHead+int(n)]); err != nil {
			return err
		}
		off += int64(size)
	}
	return nil
}

// scanReadError classes an error of reading frames: a file that ends early
// is damaged.
func scanReadError(file string, off int64, err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return logDamaged(file, off, "the file ends inside a frame")
	}
	return fmt.Errorf("state: reading %s: %w", file, err)
}

// Len returns the log's recorded length: the end of its last whole frame.
// The cache records it (layout 7, StoreLen).
func (l *Log) Len() int64 { return l.n.Load() }

// Sync flushes the log to disk; the engine calls it before the cache that
// names its length is written (layout 7). A read-only log has nothing to
// flush.
func (l *Log) Sync() error {
	if l.closed.Load() {
		return ErrClosed
	}
	if l.readOnly {
		return nil
	}
	return l.f.Sync()
}

// Close closes the log's file; later calls return ErrClosed. A second Close
// does nothing.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed.Swap(true) {
		return nil
	}
	return l.f.Close()
}
