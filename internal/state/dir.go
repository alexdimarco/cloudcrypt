// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

var (
	// ErrNewer: a file was written by a newer CloudCrypt, of a schema this
	// build does not know. That file is never written; the vault stops as
	// 6.1 says (StopStateNewer).
	ErrNewer = errors.New("state: a file was written by a newer CloudCrypt")
	// ErrDamaged: no copy of a durable file decodes, each one read and
	// refused or missing; or the manifest names it and both copies are
	// missing; or the manifest that would say whether it was written is
	// itself lost (6.1, M2R-25). The vault stops (StopStateDamaged) until
	// the person accepts the folder. A copy that cannot be opened or read
	// now is not damage: the Load returns that error, wrapped, and the
	// engine tries again.
	ErrDamaged = errors.New("state: both copies of a durable file are damaged")
	// ErrReadOnly: a write through a Dir from OpenReadOnly.
	ErrReadOnly = errors.New("state: opened read-only")
	// ErrClosed: a call after Close.
	ErrClosed = errors.New("state: closed")
	// ErrOverCap: a value over a cap of its file kind; nothing is written
	// (codec.go lists the caps).
	ErrOverCap = errors.New("state: a value is over a cap of its file kind")
)

// fileMode and folderMode are the modes of state files and folders (6.1).
// On Windows the bits do nothing but set or clear the read-only attribute
// [recall: os.Chmod on Windows]; access there comes from the permissions
// the state folder inherits from the state root, which M4 places (design
// 8.6).
const (
	fileMode   = 0o600
	folderMode = 0o700
)

// writeFileAtomic writes every state file but the cache, the logs and the
// durable files whose body is streamed. It is a package var so a test can
// stop a write between the temporary file and the rename, as a crash would
// (TestCrashBeforeRenameKeepsOldFile).
var writeFileAtomic = platform.WriteFileAtomic

// writeFileAtomicFunc writes each copy of a durable file whose body is
// streamed, never held whole: accepted and keyfiles (saveDurableStream; the
// main Claude session's decisions J55 of 2026-12-15 and J80 of
// 2026-12-26). It is a package var for the same tests' faults as
// writeFileAtomic (faultyWriter).
var writeFileAtomicFunc = platform.WriteFileAtomicFunc

// tempPrefix begins the name of each temporary file that
// platform.WriteFileAtomicFunc makes (os.CreateTemp with ".tmp-*"). Open
// removes stale ones; TestStaleTempPrefixIsPlatforms pins the coupling.
const tempPrefix = ".tmp-"

// Dir is the open state folder of one vault: <root>/vaults/<vault id in
// lower-case hex>/ (6.1). Its methods are safe for concurrent use; each one
// holds the Dir for its whole run, so the functions given to LoadCache and
// SaveCache must not call the Dir. One process opens a vault's state for
// writing at a time (the agent's lock, design 5.1); OpenReadOnly may run
// beside it.
type Dir struct {
	mu       sync.Mutex
	path     string
	vaultID  [16]byte
	readOnly bool
	closed   bool
	mf       manifest
}

// manifest is the in-memory copy of the manifest of durable files written
// so far (6.1, M2R-25).
type manifest struct {
	status  manifestStatus
	why     error // why the manifest cannot be used
	entries []manifestEntry
	index   map[string]int // name -> position in entries
}

// newManifest returns a usable manifest of entries.
func newManifest(entries []manifestEntry) manifest {
	m := manifest{entries: entries, index: make(map[string]int, len(entries))}
	for i, e := range entries {
		m.index[e.name] = i
	}
	return m
}

type manifestStatus uint8

const (
	manifestOK      manifestStatus = iota
	manifestDamaged                // both copies damaged, or missing beside durable files
	manifestNewer                  // of a newer schema
	manifestUnknown                // a write of it failed, and reading it back failed too
)

func (m *manifest) lookup(name string) (manifestEntry, bool) {
	if i, ok := m.index[name]; ok {
		return m.entries[i], true
	}
	return manifestEntry{}, false
}

// Open opens the state folder of one vault under root, creating it with
// mode 0700 if absent, and removes stale temporary files left there by the
// atomic writer (6.1). root must be an absolute path: M4 passes the state
// folder of design 8.6, tests a temporary folder (M2-D49). It reads the
// manifest of durable files; a manifest that is damaged, or missing beside
// other durable files, does not fail Open: LoadManifest reports it, so the
// engine can stop the vault and still read what is intact.
func Open(root string, vaultID [16]byte) (*Dir, error) { return open(root, vaultID, false) }

// OpenReadOnly opens the state folder of one vault for doctor (M4) and
// never writes: it creates nothing, removes nothing and repairs nothing, and
// every Save, RebuildManifest, CreateLog, RemoveLogs and Log.Append returns
// ErrReadOnly. A vault with no state folder is an error wrapping
// fs.ErrNotExist. Each file it reads is whole, since every write renames a
// whole file into place [judgement, as 6.1 says].
func OpenReadOnly(root string, vaultID [16]byte) (*Dir, error) { return open(root, vaultID, true) }

func open(root string, vaultID [16]byte, readOnly bool) (*Dir, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("state: the state root %q is not an absolute path", root)
	}
	if vaultID == ([16]byte{}) {
		return nil, errors.New("state: the vault id is all zero (F-053)")
	}
	d := &Dir{path: filepath.Join(root, "vaults", hex.EncodeToString(vaultID[:])), vaultID: vaultID, readOnly: readOnly}
	if readOnly {
		fi, err := os.Stat(d.path)
		if err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("state: %s is not a folder", d.path)
		}
	} else {
		if err := makeFolder(d.path); err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
		removeStaleTemps(d.path)
	}
	if err := d.loadManifest(); err != nil {
		return nil, err
	}
	return d, nil
}

// makeFolder creates dir and its missing parents with mode 0700, flushes
// the parent of each folder it created, as platform.WriteFileAtomic does,
// and narrows an existing folder's mode to 0700 outside Windows.
func makeFolder(dir string) error {
	var created []string
	for p := dir; ; {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		created = append(created, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	if err := os.MkdirAll(dir, folderMode); err != nil {
		return err
	}
	for i := len(created) - 1; i >= 0; i-- {
		if err := platform.SyncDir(filepath.Dir(created[i])); err != nil && !platform.FlushUnsupported(err) {
			return err
		}
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&^folderMode != 0 {
		return os.Chmod(dir, folderMode)
	}
	return nil
}

// removeStaleTemps removes the temporary files the atomic writer left in
// the vault's state folder when a write did not finish (6.1). A file that
// cannot be removed now, such as one another program holds open on
// Windows, is left for the next Open: it holds no state, since nothing
// renamed it into place [judgement].
func removeStaleTemps(dir string) {
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() && strings.HasPrefix(e.Name(), tempPrefix) {
			_ = platform.RemoveWithRetry(p)
		}
		return nil
	})
}

// Close ends the Dir's use; every later call returns ErrClosed, but a
// second Close, which does nothing. Every Save is on disk when it returns,
// so Close writes nothing. It does not close the Dir's Logs, which have
// their own Close.
func (d *Dir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return nil
}

// usable returns why the Dir cannot serve a call, if it cannot.
func (d *Dir) usable(write bool) error {
	switch {
	case d.closed:
		return ErrClosed
	case write && d.readOnly:
		return ErrReadOnly
	}
	return nil
}

// file returns the path of a state file from its name relative to the
// vault's state folder.
func (d *Dir) file(name string) string { return filepath.Join(d.path, filepath.FromSlash(name)) }

// copyRead is one copy of a file as read: its bytes, or why it cannot be
// used.
type copyRead struct {
	data    []byte
	missing bool  // no file at its path
	newer   bool  // larger than this build's cap, with a header that says newer
	ioErr   error // could not be opened or read now, which is not damage
	bad     error // read and refused: not a regular file, or over the cap
}

// readCopy reads one copy of a file of kind k. It reads a file whole only
// when its size is within the cap of its kind, so a damaged or hostile size
// allocates nothing; for a larger file it reads only the header, to tell a
// newer file it cannot check from a damaged one. A copy that cannot be
// opened or read (permission denied, too many open files, a sharing
// violation on Windows) is kept apart from one read and refused: it is not
// damage (unreadable).
func readCopy(path string, k fileKind) copyRead {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return copyRead{missing: true}
	}
	if err != nil {
		return copyRead{ioErr: err}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return copyRead{ioErr: err}
	}
	if !fi.Mode().IsRegular() {
		return copyRead{bad: &DecodeError{Kind: k.name(), Reason: "not a regular file"}}
	}
	if size := fi.Size(); size > frameSize+k.maxBody() {
		var h [headerSize]byte
		_, err := io.ReadFull(f, h[:])
		switch {
		case err != nil: // the file is longer than a header
			return copyRead{ioErr: fmt.Errorf("reading %s: %w", path, err)}
		case headerSaysNewer(h[:], k):
			return copyRead{newer: true}
		}
		return copyRead{bad: &DecodeError{Kind: k.name(), Reason: fmt.Sprintf("a file of %d bytes, over the cap of its kind", size)}}
	}
	data := make([]byte, fi.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return copyRead{ioErr: fmt.Errorf("reading %s: %w", path, err)}
	}
	return copyRead{data: data}
}

// decodeCopy checks one copy's frame and decodes its body. A missing copy
// is fs.ErrNotExist.
func decodeCopy[T any](c copyRead, k fileKind, decode func([]byte) (*T, error)) (*T, error) {
	switch {
	case c.missing:
		return nil, fs.ErrNotExist
	case c.newer:
		return nil, fmt.Errorf("%w: %s, larger than this build's cap", ErrNewer, k.name())
	case c.ioErr != nil:
		return nil, c.ioErr
	case c.bad != nil:
		return nil, c.bad
	}
	body, err := decodeFrame(k, c.data)
	if err != nil {
		return nil, err
	}
	return decode(body)
}

// loadTwo reads both copies of the durable file name and applies 6.1's
// rules (M2R-25): both decode and are equal: that value; both decode and
// differ: <name> wins, being written first, and <name>.2 is rewritten from
// it; one cannot be used: the other's value, and the bad copy is rewritten
// from it; neither can be used: ErrDamaged, unless a copy could not be read
// at all, which is that error (unreadable). A copy of a newer schema makes
// the whole file ErrNewer, and nothing is rewritten. found is false when
// both copies are missing. A Dir from OpenReadOnly rewrites nothing; a
// rewrite that fails fails the load, as any failed state write stops what
// asked for it (6.3).
func loadTwo[T any](d *Dir, name string, k fileKind, decode func([]byte) (*T, error)) (v *T, found bool, err error) {
	p1 := d.file(name)
	p2 := p1 + secondSuffix
	c1, c2 := readCopy(p1, k), readCopy(p2, k)
	v1, e1 := decodeCopy(c1, k, decode)
	v2, e2 := v1, e1
	if c1.data == nil || !bytes.Equal(c1.data, c2.data) {
		v2, e2 = decodeCopy(c2, k, decode)
	}
	switch {
	case errors.Is(e1, ErrNewer), errors.Is(e2, ErrNewer):
		return nil, false, fmt.Errorf("%w (%s); it is not written", ErrNewer, name)
	case e1 == nil:
		if e2 != nil || !bytes.Equal(c1.data, c2.data) {
			if err := d.repair(p2, c1.data); err != nil {
				return nil, false, err
			}
		}
		return v1, true, nil
	case e2 == nil:
		if err := d.repair(p1, c2.data); err != nil {
			return nil, false, err
		}
		return v2, true, nil
	case c1.missing && c2.missing:
		return nil, false, nil
	}
	if err := unreadable(name, c1, c2, e1, e2); err != nil {
		return nil, false, err
	}
	return nil, false, fmt.Errorf("%w: %s: %v; %s%s: %v", ErrDamaged, name, e1, name, secondSuffix, e2)
}

// unreadable returns, for a file of which no copy decoded, an error that
// wraps the error of each copy that could not be opened or read, or nil
// when each copy was read and refused, or is missing. Such a copy is not
// damage: 6.1 stops the vault for copies that "cannot be decoded", and one
// that cannot be read now may read whole later, so the engine tries again
// rather than stop (design 5.4 says the same of the vault folder's files).
// e1 and e2 are each copy's error, named in the text.
func unreadable(name string, c1, c2 copyRead, e1, e2 error) error {
	switch {
	case c1.ioErr != nil && c2.ioErr != nil:
		return fmt.Errorf("state: %s cannot be read now: %w; %w", name, c1.ioErr, c2.ioErr)
	case c1.ioErr != nil:
		return fmt.Errorf("state: %s cannot be read now: %w; %s%s: %v", name, c1.ioErr, name, secondSuffix, e2)
	case c2.ioErr != nil:
		return fmt.Errorf("state: %s cannot be read now: %s: %v; %w", name, name, e1, c2.ioErr)
	}
	return nil
}

// repair writes one copy of a durable file again from the other's exact
// bytes (6.1). A read-only Dir repairs nothing.
func (d *Dir) repair(path string, data []byte) error {
	if d.readOnly {
		return nil
	}
	if err := writeFileAtomic(path, data, fileMode); err != nil {
		return fmt.Errorf("state: repairing %s: %w", path, err)
	}
	return nil
}

// loadDurable is loadTwo for a durable file the manifest covers: a file
// missing in both copies loads as empty only when the manifest shows it
// was never written (M2R-25). A file it finds is marked written in the
// manifest before it is returned (markWritten).
func loadDurable[T any](d *Dir, name string, k fileKind, decode func([]byte) (*T, error)) (*T, error) {
	if err := d.manifestKnown(); err != nil {
		return nil, err
	}
	v, found, err := loadTwo(d, name, k, decode)
	if err != nil {
		return nil, err
	}
	if found {
		if err := d.markWritten(name); err != nil {
			return nil, err
		}
		return v, nil
	}
	switch d.mf.status {
	case manifestNewer:
		return nil, fmt.Errorf("%w: %s is missing, and the manifest that would say whether it was written is newer: %v", ErrNewer, name, d.mf.why)
	case manifestDamaged:
		return nil, fmt.Errorf("%w: %s is missing, and the manifest that would say whether it was written is lost: %v", ErrDamaged, name, d.mf.why)
	}
	if e, ok := d.mf.lookup(name); ok && e.written {
		return nil, fmt.Errorf("%w: %s, which the manifest names, is missing in both copies", ErrDamaged, name)
	}
	return new(T), nil
}

// copyNewer reports whether the file at path is of a newer schema than
// this build's, so it must not be written: its header says so, and its
// framing and hash check out, or it is too large for this build to check.
// It reads the header only, and the whole file only when the header says
// newer. A file whose header says newer but whose hash fails is damaged,
// and may be written; so may a file shorter than a header.
func copyNewer(path string, k fileKind) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("state: reading %s before writing it: %w", path, err)
	}
	var h [headerSize]byte
	_, err = io.ReadFull(f, h[:])
	f.Close()
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("state: reading %s before writing it: %w", path, err)
	case !headerSaysNewer(h[:], k):
		return false, nil
	}
	c := readCopy(path, k)
	switch {
	case c.newer:
		return true, nil
	case c.data == nil:
		return false, nil
	}
	_, err = decodeFrame(k, c.data)
	return errors.Is(err, ErrNewer), nil
}

// writeTwo writes both copies of a file, <name> then <name>.2, each
// atomically (6.1), unless either is of a newer schema.
func (d *Dir) writeTwo(name string, k fileKind, data []byte) error {
	return d.writeTwoWith(name, k, func(p string) error { return writeFileAtomic(p, data, fileMode) })
}

// writeTwoWith is writeTwo with each copy, at path p, written by write.
func (d *Dir) writeTwoWith(name string, k fileKind, write func(p string) error) error {
	p1 := d.file(name)
	p2 := p1 + secondSuffix
	for _, p := range []string{p1, p2} {
		newer, err := copyNewer(p, k)
		if err != nil {
			return err
		}
		if newer {
			return fmt.Errorf("%w (%s); it is not written", ErrNewer, name)
		}
	}
	for _, p := range []string{p1, p2} {
		if err := write(p); err != nil {
			return fmt.Errorf("state: writing %s: %w", p, err)
		}
	}
	return nil
}

// saveDurableStream is saveDurableValue for a durable file whose body body
// writes, streamed, never held whole (the main Claude session's decision
// J55 of 2026-12-15): body runs once into a counter, which gives the
// body's length for the header and refuses a body over the cap of its
// kind, before anything is written, body checking each piece as
// checkWritten checks a file held whole (writeAcceptedBody,
// writeKeyFilesBody); then once for each copy, written through
// writeFileAtomicFunc between the header and the SHA-256 it hashes as it
// goes, as writeTwo writes a copy. A run that writes another number of
// bytes fails that copy's write, which leaves the file at its name as it
// was. body must write the same bytes each time.
func (d *Dir) saveDurableStream(name string, k fileKind, body func(io.Writer) error) error {
	first := &countingWriter{max: k.maxBody(), what: name + "'s body"}
	if err := body(first); err != nil {
		return err
	}
	n := first.n
	frame := func(w io.Writer) error {
		sum := sha256.New()
		out := io.MultiWriter(w, sum)
		var h [headerSize]byte
		putHeader(h[:], k, schemaVersion, uint64(n))
		if _, err := out.Write(h[:]); err != nil {
			return err
		}
		second := &countingWriter{w: out, max: n, what: name + "'s body"}
		if err := body(second); err != nil {
			return err
		}
		if second.n != n {
			return fmt.Errorf("state: %s's body was %d bytes, then %d", name, n, second.n)
		}
		_, err := w.Write(sum.Sum(nil))
		return err
	}
	return d.saveDurableWith(name, func() error {
		return d.writeTwoWith(name, k, func(p string) error { return writeFileAtomicFunc(p, fileMode, frame) })
	})
}

// saveDurable writes a durable file's two copies. Before the first write of
// a file the manifest does not list, the manifest lists it as being
// written; after both copies are on disk, as written (6.1, M2R-25). While
// the manifest is damaged the file is written and the manifest is left as
// it is, until RebuildManifest; while it is unknown (manifestKnown) nothing
// is written.
func (d *Dir) saveDurable(name string, k fileKind, data []byte) error {
	return d.saveDurableWith(name, func() error { return d.writeTwo(name, k, data) })
}

// saveDurableWith is saveDurable with the two copies written by writeTwo.
func (d *Dir) saveDurableWith(name string, writeTwo func() error) error {
	if err := d.manifestKnown(); err != nil {
		return err
	}
	_, listed := d.mf.lookup(name)
	switch {
	case d.mf.status == manifestNewer:
		return fmt.Errorf("%w: the manifest; %s is not written", ErrNewer, name)
	case d.mf.status == manifestOK && !listed:
		if err := d.writeManifest(append(slices.Clone(d.mf.entries), manifestEntry{name: name})); err != nil {
			return err
		}
	}
	if err := writeTwo(); err != nil {
		return err
	}
	return d.markWritten(name)
}

// markWritten lists the durable file name as written in the manifest, once
// both its copies are on disk, unless the manifest lists it so already. A
// Load that finds the file calls it too: a save cut by a crash after the
// file's copies and before the "written" mark, or a manifest that lost an
// entry, would otherwise leave a file that the engine loads and uses listed
// as being written, or not at all, and a later loss of both its copies
// would then load as empty in silence (M2R-25). A read-only Dir writes
// nothing, nor does one whose manifest is damaged (until RebuildManifest) or
// newer. A failed write fails the Load, as a failed repair does.
func (d *Dir) markWritten(name string) error {
	e, listed := d.mf.lookup(name)
	if d.readOnly || d.mf.status != manifestOK || (listed && e.written) {
		return nil
	}
	entries := slices.Clone(d.mf.entries)
	if listed {
		entries[d.mf.index[name]].written = true
	} else {
		entries = append(entries, manifestEntry{name: name, written: true})
	}
	return d.writeManifest(entries)
}

// writeManifest writes both copies of the manifest and, once they are on
// disk, makes entries the Dir's. When a write fails, a copy may hold the new
// entries anyway, since a rename can reach the disk before the error
// (platform.WriteFileAtomic), and the next Open reads <name> first. So the
// Dir's manifest is then read again from disk, and is unknown if that fails
// too (manifestKnown): a later write never starts from entries older than a
// copy on disk, which would undo a "written" mark (M2R-25).
func (d *Dir) writeManifest(entries []manifestEntry) error {
	data, err := encodeManifest(entries)
	if err != nil {
		return err
	}
	if err := d.writeTwo(manifestName, kindManifest, data); err != nil {
		if rerr := d.loadManifest(); rerr != nil {
			d.mf = manifest{status: manifestUnknown, why: rerr}
		}
		return err
	}
	d.mf = newManifest(entries)
	return nil
}

// manifestKnown reads the manifest from disk again while a failed write has
// left it unknown, and says why it is still unknown. Every durable Load and
// Save calls it first, since each needs the manifest: so while it is
// unknown they fail, writing nothing, and the first call after the cause
// passes goes on from what is on disk.
func (d *Dir) manifestKnown() error {
	if d.mf.status != manifestUnknown {
		return nil
	}
	if err := d.loadManifest(); err != nil {
		return fmt.Errorf("state: the manifest is unknown since a write of it failed, and reading it again failed: %w", err)
	}
	return nil
}

// loadManifest reads the manifest at Open, and again after a failed write of
// it (writeManifest). A manifest missing in both copies is new when no other
// durable file is present, and lost (damaged) when one is (M2R-25). On an
// error it leaves the Dir's manifest as it was.
func (d *Dir) loadManifest() error {
	m, found, err := loadTwo(d, manifestName, kindManifest, func(body []byte) (*[]manifestEntry, error) {
		m, err := decodeManifest(body)
		return &m, err
	})
	switch {
	case errors.Is(err, ErrNewer):
		d.mf = manifest{status: manifestNewer, why: err}
	case errors.Is(err, ErrDamaged):
		d.mf = manifest{status: manifestDamaged, why: err}
	case err != nil:
		return err
	case found:
		d.mf = newManifest(*m)
	default:
		present, err := d.durablePresent()
		if err != nil {
			return err
		}
		d.mf = newManifest(nil)
		if len(present) > 0 {
			d.mf = manifest{status: manifestDamaged, why: fmt.Errorf("the manifest is missing in both copies beside %d durable files, such as %s", len(present), present[0])}
		}
	}
	return nil
}

// durablePresent lists the durable files, other than the manifest, of
// which at least one copy is present, in sorted order.
func (d *Dir) durablePresent() ([]string, error) {
	var names []string
	for _, folder := range []string{"", "seen", "own"} {
		entries, err := os.ReadDir(filepath.Join(d.path, folder))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("state: listing the state folder: %w", err)
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			name := strings.TrimSuffix(e.Name(), secondSuffix)
			if folder != "" {
				name = folder + "/" + name
			}
			if isDurableName(name) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

// LoadManifest returns the names of the durable files written so far, as
// the manifest lists them (6.1, M2R-25), relative to the vault's state
// folder with "/" separators. It is ErrDamaged when both copies of the
// manifest are damaged, or when it is missing beside other durable files,
// and ErrNewer when it is of a newer schema. The engine calls it at Open:
// either error stops the vault as 6.1 says, even when every other Load
// succeeds. After a failed write of the manifest that could not be read
// back, it reads the manifest again, and returns that error if it fails.
func (d *Dir) LoadManifest() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	if err := d.manifestKnown(); err != nil {
		return nil, err
	}
	switch d.mf.status {
	case manifestNewer:
		return nil, d.mf.why
	case manifestDamaged:
		return nil, fmt.Errorf("%w: the manifest: %v", ErrDamaged, d.mf.why)
	}
	var names []string
	for _, e := range d.mf.entries {
		if e.written {
			names = append(names, e.name)
		}
	}
	return names, nil
}

// DurablePresent lists the durable files of which a copy is present now,
// the manifest left out, in sorted order: the names RebuildManifest would
// write, whatever the manifest says (6.1, M2R-25). Accepting the folder reads
// it to find the own files while the manifest is damaged and cannot name
// them (design 7.7; the M2 slice 4 plan's 4.8 step 7). It writes
// nothing.
func (d *Dir) DurablePresent() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return d.durablePresent()
}

// RebuildManifest writes a manifest that names, as written, every durable
// file of which a copy is present now, and ends a damaged manifest. Accepting
// the folder calls it after it has rebuilt the damaged durable files (7.7):
// a durable file missing in both copies is then no longer expected.
func (d *Dir) RebuildManifest() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if d.mf.status == manifestNewer {
		return fmt.Errorf("%w: the manifest is not written", ErrNewer)
	}
	names, err := d.durablePresent()
	if err != nil {
		return err
	}
	entries := make([]manifestEntry, len(names))
	for i, n := range names {
		entries[i] = manifestEntry{name: n, written: true}
	}
	return d.writeManifest(entries)
}

// checkWritten decodes a file this build is about to write, so it never
// writes one it could not read back.
func checkWritten[T any](k fileKind, data []byte, decode func([]byte) (T, error)) error {
	body, err := decodeFrame(k, data)
	if err == nil {
		_, err = decode(body)
	}
	if err != nil {
		return fmt.Errorf("state: refusing to write a file this build could not read back: %w", err)
	}
	return nil
}

// LoadAnchors loads anchors (6.2). A file never written loads as empty,
// with a zero VaultID.
func (d *Dir) LoadAnchors() (*Anchors, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, anchorsName, kindAnchors, func(body []byte) (*Anchors, error) {
		a, err := decodeAnchors(body)
		if err == nil && a.VaultID != d.vaultID {
			return nil, &DecodeError{Kind: kindAnchors.name(), Offset: headerSize, Reason: "the vault id is not the state folder's"}
		}
		return a, err
	})
}

// SaveAnchors writes both copies of anchors (6.1). a.VaultID must be the
// Dir's vault id. The file is encoded whole, and checkAnchors reads it
// back before it is written: every check decodeAnchors makes, and no
// decoded copy kept (the main Claude session's decision J80 of 2026-12-26).
// At the keys/ flood's size, Rules C and D of the slice 4 plan's 5.4 full,
// that copy was about 6.2 MiB beside the file.
func (d *Dir) SaveAnchors(a *Anchors) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if a == nil {
		return errNotValue
	}
	if a.VaultID != d.vaultID {
		return errors.New("state: anchors of another vault id; nothing is written")
	}
	return saveDurableValue(d, anchorsName, kindAnchors, func() ([]byte, error) { return encodeAnchors(a) }, checkAnchors)
}

// saveDurableValue encodes a value, checks it decodes, and writes it.
func saveDurableValue[T any](d *Dir, name string, k fileKind, encode func() ([]byte, error), decode func([]byte) (T, error)) error {
	data, err := encode()
	if err != nil {
		return err
	}
	if err := checkWritten(k, data, decode); err != nil {
		return err
	}
	return d.saveDurable(name, k, data)
}

// LoadKeyFiles loads keyfiles (6.2).
func (d *Dir) LoadKeyFiles() (*KeyFiles, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, keyFilesName, kindKeyFiles, decodeKeyFiles)
}

// SaveKeyFiles writes both copies of keyfiles (6.1), its body streamed a
// key file at a time and never held whole, the count and each length read
// back and each key file checked before it is written (writeKeyFilesBody,
// saveDurableStream; the main Claude session's decision J80 of 2026-12-26,
// as SaveAccepted since its decision J55): with Rules C and D of the slice
// 4 plan's 5.4 full, 6 MiB of copies, one encoding held the file whole and
// decoded it again whole to check it, a copy of every key file made, and a
// save allocated about 37 MiB. The bytes go to each copy through one buffer
// of at most keyFilesBuffer. The file is byte for byte what encodeKeyFiles
// gives, and a value is refused with the error that encoding it whole and
// reading it back gave.
func (d *Dir) SaveKeyFiles(k *KeyFiles) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if k == nil {
		return errNotValue
	}
	n, err := keyFilesBody(k)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(nil, int(min(n, keyFilesBuffer)))
	return d.saveDurableStream(keyFilesName, kindKeyFiles, func(w io.Writer) error {
		bw.Reset(w)
		if err := writeKeyFilesBody(bw, k); err != nil {
			return err
		}
		return bw.Flush()
	})
}

// keyFilesBuffer is the most bytes SaveKeyFiles' buffer holds
// [judgement]: a body with Rules C and D full, about 6 MiB, goes to each
// copy in about 24 writes, where 6 MiB written 4 KiB at a time took 1,536
// writes and 1.9 s on the builder's Mac, beside other work, and in one write
// 5 ms [measured, darwin/arm64, Go 1.26.0, 2026-12-27].
const keyFilesBuffer = 256 << 10

// LoadSeenShard loads seen/xx, the shard of the seen set whose object ids
// begin with b (6.1 "Sharding", 6.2). A copy that holds another shard is
// damaged.
func (d *Dir) LoadSeenShard(b byte) (*SeenShard, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, seenShardName(b), kindSeenShard, func(body []byte) (*SeenShard, error) {
		got, s, err := decodeSeenShard(body)
		if err == nil && got != b {
			return nil, &DecodeError{Kind: kindSeenShard.name(), Offset: headerSize, Reason: fmt.Sprintf("shard %02x, at the name of shard %02x", got, b)}
		}
		return s, err
	})
}

// SaveSeenShard writes both copies of seen/xx for shard b. Every entry's
// object id must begin with b.
func (d *Dir) SaveSeenShard(b byte, s *SeenShard) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if s == nil {
		return errNotValue
	}
	return saveDurableValue(d, seenShardName(b), kindSeenShard, func() ([]byte, error) { return encodeSeenShard(b, s) },
		func(body []byte) (*SeenShard, error) { _, v, err := decodeSeenShard(body); return v, err })
}

// LoadSeenTags loads seen/tags (6.2).
func (d *Dir) LoadSeenTags() (*SeenTags, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, seenTagsName, kindSeenTags, decodeSeenTags)
}

// SaveSeenTags writes both copies of seen/tags.
func (d *Dir) SaveSeenTags(s *SeenTags) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if s == nil {
		return errNotValue
	}
	return saveDurableValue(d, seenTagsName, kindSeenTags, func() ([]byte, error) { return encodeSeenTags(s) }, decodeSeenTags)
}

// LoadOwnChain loads own/chain (6.2).
func (d *Dir) LoadOwnChain() (*OwnChain, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, ownChainName, kindOwnChain, decodeOwnChain)
}

// SaveOwnChain writes both copies of own/chain.
func (d *Dir) SaveOwnChain(c *OwnChain) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if c == nil {
		return errNotValue
	}
	return saveDurableValue(d, ownChainName, kindOwnChain, func() ([]byte, error) { return encodeOwnChain(c) }, decodeOwnChain)
}

// LoadOwnTag loads own/<tag>-<n>, the lines of the segments this device
// sealed under tag with sequence numbers 256n+1 to 256n+256 (6.2, M2R-12).
// A copy that holds another tag or number is damaged.
func (d *Dir) LoadOwnTag(tag [16]byte, n uint32) (*OwnShard, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, ownShardName(tag, n), kindOwnShard, func(body []byte) (*OwnShard, error) {
		gotTag, gotN, s, err := decodeOwnShard(body)
		if err == nil && (gotTag != tag || gotN != n) {
			return nil, &DecodeError{Kind: kindOwnShard.name(), Offset: headerSize, Reason: "the tag or number is not the file name's"}
		}
		return s, err
	})
}

// SaveOwnTag writes both copies of own/<tag>-<n>. Every line's sequence
// number must belong in file n (OwnShardOf).
func (d *Dir) SaveOwnTag(tag [16]byte, n uint32, s *OwnShard) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if s == nil {
		return errNotValue
	}
	return saveDurableValue(d, ownShardName(tag, n), kindOwnShard, func() ([]byte, error) { return encodeOwnShard(tag, n, s) },
		func(body []byte) (*OwnShard, error) { _, _, v, err := decodeOwnShard(body); return v, err })
}

// LoadRefused loads refused (6.2, 7.5).
func (d *Dir) LoadRefused() (*Refused, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, refusedName, kindRefused, decodeRefused)
}

// SaveRefused writes both copies of refused.
func (d *Dir) SaveRefused(f *Refused) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if f == nil {
		return errNotValue
	}
	return saveDurableValue(d, refusedName, kindRefused, func() ([]byte, error) { return encodeRefused(f) }, decodeRefused)
}

// LoadAccepted loads accepted (M2R-9, 7.7). Before any acceptance it was
// never written, and loads as empty.
func (d *Dir) LoadAccepted() (*Accepted, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	return loadDurable(d, acceptedName, kindAccepted, decodeAccepted)
}

// SaveAccepted writes both copies of accepted, its body streamed a piece
// at a time and never held whole, each piece read back before it is
// written (writeAcceptedBody, saveDurableStream; the main Claude session's
// decision J55 of 2026-12-15): at the engine's cap of 32,768 versions and
// 8,192 segments, a body of about 1.9 MiB that one encoding held whole,
// and decoded again whole to check it, allocated about 12.0 MiB a save.
// The file is byte for byte what encodeAccepted gives.
func (d *Dir) SaveAccepted(a *Accepted) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if a == nil {
		return errNotValue
	}
	return d.saveDurableStream(acceptedName, kindAccepted, func(w io.Writer) error { return writeAcceptedBody(w, a) })
}

// LoadTimers loads timers, a rebuildable file of one copy (6.2). A file
// that is missing, cannot be read, is damaged or is of an older schema
// loads as empty, and the engine's timers start again; one of a newer
// schema is ErrNewer and is never written (6.1).
func (d *Dir) LoadTimers() (*Timers, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	t, err := decodeCopy(readCopy(d.file(timersName), kindTimers), kindTimers, decodeTimers)
	switch {
	case errors.Is(err, ErrNewer):
		return nil, fmt.Errorf("%w (%s); it is not written", err, timersName)
	case err != nil:
		return &Timers{}, nil
	}
	return t, nil
}

// SaveTimers writes timers in one copy, atomically.
func (d *Dir) SaveTimers(t *Timers) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if t == nil {
		return errNotValue
	}
	data, err := encodeTimers(t)
	if err != nil {
		return err
	}
	if err := checkWritten(kindTimers, data, decodeTimers); err != nil {
		return err
	}
	p := d.file(timersName)
	newer, err := copyNewer(p, kindTimers)
	if err != nil {
		return err
	}
	if newer {
		return fmt.Errorf("%w (%s); it is not written", ErrNewer, timersName)
	}
	if err := writeFileAtomic(p, data, fileMode); err != nil {
		return fmt.Errorf("state: writing %s: %w", timersName, err)
	}
	return nil
}

// decodeSentinelShardOf returns the decoder of sentinel/xx for shard b: a
// file that holds another shard is damaged.
func decodeSentinelShardOf(b byte) func([]byte) (*SentinelShard, error) {
	return func(body []byte) (*SentinelShard, error) {
		got, s, err := decodeSentinelShard(body)
		if err == nil && got != b {
			return nil, &DecodeError{Kind: kindSentinelShard.name(), Offset: headerSize, Reason: fmt.Sprintf("shard %02x, at the name of shard %02x", got, b)}
		}
		return s, err
	}
}

// LoadSentinelShard loads sentinel/xx, the first-missing times of the rows
// of seen shard b, a rebuildable file of one copy, as LoadTimers loads
// timers: a file that is missing, cannot be read, is damaged, holds another
// shard or is of an older schema loads as empty, and those clocks start
// again; one of a newer schema is ErrNewer and is never written (6.1).
func (d *Dir) LoadSentinelShard(b byte) (*SentinelShard, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(false); err != nil {
		return nil, err
	}
	name := sentinelShardName(b)
	s, err := decodeCopy(readCopy(d.file(name), kindSentinelShard), kindSentinelShard, decodeSentinelShardOf(b))
	switch {
	case errors.Is(err, ErrNewer):
		return nil, fmt.Errorf("%w (%s); it is not written", err, name)
	case err != nil:
		return &SentinelShard{}, nil
	}
	return s, nil
}

// SaveSentinelShard writes sentinel/xx for shard b in one copy, atomically.
// Every row's object id must begin with b, and the rows must be in
// ascending order of object id.
func (d *Dir) SaveSentinelShard(b byte, s *SentinelShard) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(true); err != nil {
		return err
	}
	if s == nil {
		return errNotValue
	}
	name := sentinelShardName(b)
	data, err := encodeSentinelShard(b, s)
	if err != nil {
		return err
	}
	if err := checkWritten(kindSentinelShard, data, decodeSentinelShardOf(b)); err != nil {
		return err
	}
	p := d.file(name)
	newer, err := copyNewer(p, kindSentinelShard)
	if err != nil {
		return err
	}
	if newer {
		return fmt.Errorf("%w (%s); it is not written", ErrNewer, name)
	}
	if err := writeFileAtomic(p, data, fileMode); err != nil {
		return fmt.Errorf("state: writing %s: %w", name, err)
	}
	return nil
}
