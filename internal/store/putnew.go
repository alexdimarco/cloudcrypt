// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// tempPrefix begins every temporary file's name; readers skip it (F-016).
const tempPrefix = ".cc-tmp-"

// errNoExclusiveRename is what sysRenameExclusive returns when the system or
// the file system has no exclusive rename.
var errNoExclusiveRename = errors.New("the file system has no exclusive rename")

// The system calls PutNew makes, as package vars so tests can stand in for a
// file system without an exclusive rename or without hard links, record
// the file and folder flushes, and fail the creation of the temporary file
// or of a folder.
var (
	renameExclusive = sysRenameExclusive
	linkFile        = os.Link
	flushDir        = platform.SyncDir
	syncFile        = (*os.File).Sync
	createTemp      = os.CreateTemp
	makeDir         = os.Mkdir
)

// linkFallback says whether a hard link replaces a missing exclusive rename.
// Windows has no fallback (F-157, section 10's table).
const linkFallback = runtime.GOOS != "windows"

// PutNew creates the file name with the bytes of r, only if no file of that
// name exists (F-154). It writes a temporary file in the final folder,
// flushes it, moves it to the final name with an exclusive rename, or a hard
// link where the file system has none, and then flushes the folder (F-155,
// F-182). It creates the kind and shard folders it needs, flushing the
// parent of each (F-183), but never the vault folder itself.
//
// It writes only in the kind's folder that List reads, the entry of the
// vault folder named exactly keys, packs or log that is a folder and not a
// link (proposed F-198), which it looks up by that name (lookKind). Where a
// link of that name stands in its place, PutNew writes nothing and returns
// ErrLayout, naming it; so it does when an entry of exactly that name is
// not a folder. Where nothing answers to that name, PutNew reads the vault
// folder's own entries before it makes the folder (readLayout), at each
// call that finds the folder absent, and when an entry whose name differs
// from it only in letter case stands there, it writes nothing and returns
// ErrLayout, naming that entry. On a disk that ignores letter case, the
// exact name reaches such an entry, as it reaches an entry of another name
// that the disk takes for the folder, and PutNew writes in it as in the
// folder, before the layout check names it (CheckLayout) and after: what
// stops the writes there is the engine, which asks that check at the start
// of each of its operations and then writes nothing in that folder, a
// stated residual beside proposed F-198 (the owner's decision on the slice
// 4 plan's Q30). Any other entry on the file's path that exists and is not
// a folder, a link among them, fails the write: PutNew never writes through
// a link that is there when it looks (F-017). It looks by name and then
// writes by path, so a folder swapped for a link between the two is
// followed once, and the file can land where the link leads; the commit's
// check that its packs are present then fails, and no segment names such a
// pack. This is a stated residual, as Inspect states its own (M2 design
// 13.1).
//
// If the name exists with the same bytes, the write has already happened and
// PutNew succeeds; with other bytes it returns ErrNameTaken and leaves the
// existing file as it is (F-156). A file system with neither an exclusive
// rename nor hard links gives ErrCreateOnlyUnsupported (F-157). No temporary
// file is left behind when PutNew fails. A failure that the system gives
// for lack of space, in any step, gives an error that wraps ErrNoSpace and
// the system's error; when only the folder's flush after the rename failed,
// the file is already at its final name, whole.
func (f *Folder) PutNew(ctx context.Context, kind Kind, name string, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	final, err := f.path(kind, name)
	if err != nil {
		return err
	}
	dir, _, _ := kind.folder()
	state, err := f.lookKind(dir)
	stood := layoutEntry{state: state, entry: dir}
	if err == nil && state == kindAbsent {
		// Before it makes the folder: a case variant in its place, which a
		// folder made beside it would split the vault from on a disk that
		// tells letter case apart.
		var layout map[Kind]layoutEntry
		if layout, err = f.readLayout(ctx); err == nil {
			stood = layout[kind]
		}
	}
	switch {
	case err != nil:
		return fmt.Errorf("store: put %v %s: %w", kind, name, err)
	case stood.state == kindStandIn, stood.state == kindNotFolder:
		return fmt.Errorf("store: put %v %s: %s: %w", kind, name, standIn(dir, stood), ErrLayout)
	}
	if err := f.makeFolders(filepath.Dir(final)); err != nil {
		return fmt.Errorf("store: put %v %s: %w", kind, name, wrapNoSpace(err))
	}
	if err := f.putNew(ctx, final, r); err != nil {
		return fmt.Errorf("store: put %v %s: %w", kind, name, wrapNoSpace(err))
	}
	return nil
}

// wrapNoSpace returns err, wrapped in ErrNoSpace as well when the system
// gave it for lack of space (noSpace, which lists each system's codes).
// Every system call of PutNew's writes returns its error through
// makeFolders or putNew, so the two wraps of their errors are where it is
// called.
func wrapNoSpace(err error) error {
	if noSpace(err) {
		return fmt.Errorf("%w: %w", ErrNoSpace, err)
	}
	return err
}

// putNew writes and publishes the file; PutNew has checked the name and made
// the folders.
func (f *Folder) putNew(ctx context.Context, final string, r io.Reader) (err error) {
	dir := filepath.Dir(final)
	tmp, err := createTemp(dir, tempPrefix+"*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		tmp.Close()
		if !renamed {
			// Best effort: a removal that fails leaves a dot file every
			// reader skips (F-016).
			platform.RemoveWithRetry(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, ctxReader{ctx, r}); err != nil {
		return err
	}
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	renamed, err = publish(tmpName, final)
	if errors.Is(err, fs.ErrExist) {
		same, cmpErr := sameContent(tmpName, final)
		if cmpErr != nil {
			return cmpErr
		}
		if !same {
			return ErrNameTaken
		}
		// A retry after a crash: the earlier write may not have reached
		// its folder flush, so flush now.
	} else if err != nil {
		return err
	}
	return flushFolder(dir)
}

// publish moves tmp to final only if final does not exist, by an exclusive
// rename or, where the file system has none, a hard link. It reports whether
// tmp was renamed away (after a hard link, tmp is still there for the caller
// to remove). A taken name gives an error that satisfies errors.Is(err,
// fs.ErrExist).
func publish(tmp, final string) (renamed bool, err error) {
	err = renameExclusive(tmp, final)
	if !errors.Is(err, errNoExclusiveRename) {
		return err == nil, err
	}
	if !linkFallback {
		return false, ErrCreateOnlyUnsupported
	}
	err = linkFile(tmp, final)
	if linkUnsupported(err) {
		return false, ErrCreateOnlyUnsupported
	}
	return false, err
}

// linkUnsupported reports whether a hard-link error says that the file system
// cannot make hard links (as FAT and some network and FUSE file systems
// answer [recall]), not that the name is taken or the disk failed.
func linkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS)
}

// makeFolders creates dir and, for a shard folder, the kind's folder above
// it, one level at a time. Before a file is published inside it, each of
// these folders' entries is on disk (F-183): makeFolders flushes the parent
// of every folder on the path that this Folder has not yet flushed into its
// parent, whether it created the folder now, an earlier flush of it failed,
// or another process made it. Each folder costs this extra flush once per
// Folder. It never creates the vault folder: if that has gone, the first
// Mkdir fails. A folder that exists is checked without following a link, so
// a link in the place of a folder, or anything else that is not a folder,
// is an error.
func (f *Folder) makeFolders(dir string) error {
	var missing []string
	for d := dir; d != f.root && filepath.Dir(d) != d; d = filepath.Dir(d) {
		missing = append(missing, d)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		d := missing[i]
		err := makeDir(d, 0o700)
		if errors.Is(err, fs.ErrExist) {
			if fi, statErr := os.Lstat(d); statErr != nil || !fi.IsDir() {
				return notAFolder(d)
			}
		} else if err != nil {
			return err
		}
		if _, done := f.flushed.Load(d); done {
			continue
		}
		if err := flushFolder(filepath.Dir(d)); err != nil {
			return err
		}
		f.flushed.Store(d, true)
	}
	return nil
}

// flushFolder flushes a folder's entries (platform.SyncDir, which does nothing
// on Windows). An error that says only that the file system cannot flush a
// folder (platform.FlushUnsupported) is ignored; any other error is
// returned, since the new entry may not be on disk (F-182).
func flushFolder(dir string) error {
	if err := flushDir(dir); err != nil && !platform.FlushUnsupported(err) {
		return err
	}
	return nil
}

// sameContent reports whether the regular files a and b hold the same bytes.
// A b that is not a regular file is not the same.
func sameContent(a, b string) (bool, error) {
	fb, fib, err := openRegular(b)
	if errors.Is(err, ErrNotRegular) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer fb.Close()
	fa, fia, err := openRegular(a)
	if err != nil {
		return false, err
	}
	defer fa.Close()
	if fia.Size() != fib.Size() {
		return false, nil
	}
	const chunk = 64 << 10
	bufA, bufB := make([]byte, chunk), make([]byte, chunk)
	for {
		na, errA := io.ReadFull(fa, bufA)
		nb, errB := io.ReadFull(fb, bufB)
		if !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false, nil
		}
		endA := errors.Is(errA, io.EOF) || errors.Is(errA, io.ErrUnexpectedEOF)
		endB := errors.Is(errB, io.EOF) || errors.Is(errB, io.ErrUnexpectedEOF)
		switch {
		case errA != nil && !endA:
			return false, errA
		case errB != nil && !endB:
			return false, errB
		case endA || endB:
			return endA && endB, nil
		}
	}
}

// ctxReader stops a copy when its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
