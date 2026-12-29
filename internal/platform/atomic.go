// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package platform

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
)

// syncFile flushes a file's bytes and mode to stable storage. It is a
// package var so a test can check that WriteFileAtomicFunc flushes the
// temporary file after setting its mode and before the rename, and can make
// it fail.
var syncFile = (*os.File).Sync

// skipFlushes is set only while a TestOnlySkipFlushes holds.
var skipFlushes atomic.Bool

// TestOnlySkipFlushes makes WriteFileAtomic and WriteFileAtomicFunc, in the
// whole process, write the temporary file and rename it into place as
// always but flush neither the file nor any folder, until the function it
// returns is called; a crash may then lose what they wrote. SyncDir, and
// every other flush, flush as always. internal/engine's memory benchmark
// calls it for its own run, whose writes through them are this device's
// state files: a flush allocates nothing and holds no memory the benchmark
// counts, so its hours go to what it measures (the main Claude session's
// decision J67 of 2026-12-19). It is set and restored while no write runs.
// Only a test file may use a TestOnly name (design D2;
// TestArchTestOnlyIdentifiers).
func TestOnlySkipFlushes() (restore func()) {
	skipFlushes.Store(true)
	return func() { skipFlushes.Store(false) }
}

// SyncDir flushes a folder's entries to stable storage, so a file renamed or
// created in it survives a crash (design 6.1 principle 1). On Windows it does
// nothing and returns nil; fsync_windows.go says what that leaves open.
func SyncDir(dir string) error { return fsyncDir(dir) }

// errFolderPath is returned for a path that names a folder, not a file.
var errFolderPath = errors.New("the path names a folder, not a file")

// FlushUnsupported reports whether a folder-flush error only says that the
// file system cannot flush a folder (EINVAL, ENOTSUP or EOPNOTSUPP, as some
// FUSE or network mounts return). A caller ignores such an error, since
// nothing better can be done there; any other error, such as EIO, means the
// folder's entries may not be on disk and is returned.
func FlushUnsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP)
}

// WriteFileAtomic writes data to path so that a reader, or the disk after a
// crash, sees either the old file or the whole new one (design 6.1 principle
// 1 and 8.6 "Versions"). It writes a temporary file in the same folder,
// sets the permission bits of perm (setuid, setgid and sticky are dropped),
// flushes it, renames it into place with RenameWithRetry and then flushes the
// folder. Missing parent folders are created with mode 0700, and the parent
// of each folder it creates is flushed too, so the new folder entries survive
// a crash. A folder flush that fails is an error, unless the file system says
// it cannot flush a folder at all (FlushUnsupported). A path whose last
// element is empty, "." or ".." is refused before anything is created.
// It is WriteFileAtomicFunc with a write function that writes data.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteFileAtomicFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteFileAtomicFunc is WriteFileAtomic with the bytes written by write, so
// a large file is never held in memory twice (M2 design 6.1). write is
// called once, with the temporary file, and must not keep it after it
// returns. An error from write fails the write: the temporary file is
// removed, nothing is renamed and the file at path is left as it was.
// Everything else (the temporary name, the folders, the flushes and the
// rename) is as WriteFileAtomic says: WriteFileAtomic calls this function,
// so the two cannot drift apart. While TestOnlySkipFlushes holds, which
// only a test sets, it flushes nothing.
func WriteFileAtomicFunc(path string, perm os.FileMode, write func(io.Writer) error) error {
	if path == "" || os.IsPathSeparator(path[len(path)-1]) {
		return errFolderPath
	}
	if base := filepath.Base(path); base == "." || base == ".." {
		return errFolderPath
	}
	dir := filepath.Dir(path)
	created := missingDirs(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// skip: TestOnlySkipFlushes holds, so nothing is flushed.
	skip := skipFlushes.Load()
	// Flush the parent of each newly created folder, outermost first, so the
	// new entries are on disk before the file is published inside them.
	for i := len(created) - 1; i >= 0 && !skip; i-- {
		if err := fsyncDir(filepath.Dir(created[i])); err != nil && !FlushUnsupported(err) {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		tmp.Close()
		if !ok {
			os.Remove(tmpName)
		}
	}()
	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Chmod(perm & os.ModePerm); err != nil {
		return err
	}
	if !skip {
		if err := syncFile(tmp); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := RenameWithRetry(tmpName, path); err != nil {
		return err
	}
	ok = true
	// The rename is not durable until the folder is flushed: on Linux and
	// macOS a crash before the flush can undo it (design 6.1 principle 1). So
	// a flush error is returned. Only a file system that cannot flush a
	// folder at all (some FUSE or network mounts return EINVAL or ENOTSUP) is
	// let through, since there is nothing more to do there and every write
	// would otherwise fail.
	if skip {
		return nil
	}
	if err := fsyncDir(dir); err != nil && !FlushUnsupported(err) {
		return err
	}
	return nil
}

// missingDirs returns dir and each of its ancestors that does not exist yet,
// innermost first, stopping at the first one that exists or cannot be checked
// (os.MkdirAll then reports any real problem). A folder created by someone
// else between this check and os.MkdirAll only costs one extra flush.
func missingDirs(dir string) []string {
	var missing []string
	for {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			return missing
		}
		missing = append(missing, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			return missing
		}
		dir = parent
	}
}
