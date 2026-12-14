// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Folder is the Store of a vault folder on a local or synced file system
// (design 6.1): keys/, packs/<xx>/ and log/<xx>/ under one root (F-011).
// It is safe for use by several goroutines, and by several processes or
// devices sharing the folder.
type Folder struct {
	root string
	// flushed holds every folder below root whose entry this Folder has
	// flushed into its parent (F-183).
	flushed sync.Map
}

var _ Store = (*Folder)(nil)

// OpenFolder returns the Store of the vault folder at root, which must
// already exist: a store never creates the vault folder itself, so a folder
// on an unplugged drive is reported, not made again empty.
func OpenFolder(root string) (*Folder, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("store: vault folder %q: %w", root, err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("store: vault folder: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("store: vault folder %q is not a folder", abs)
	}
	return &Folder{root: abs}, nil
}

// Root returns the vault folder's absolute path.
func (f *Folder) Root() string { return f.root }

// List returns the files of a kind's folder that a reader considers: regular
// files whose names do not begin with "." (F-016, F-017). Temporary files,
// sub-folders other than shard folders, links and anything else are left
// out. A kind or shard folder that does not exist yet lists as empty; a
// missing vault folder is an error.
func (f *Folder) List(ctx context.Context, kind Kind, shard string) ([]Item, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, sharded, ok := kind.folder()
	if !ok {
		return nil, fmt.Errorf("store: list %v: %w", kind, ErrBadName)
	}
	if shard != "" && (!sharded || !validPart(shard)) {
		return nil, fmt.Errorf("store: list %v shard %q: %w", kind, shard, ErrBadName)
	}
	kindDir := filepath.Join(f.root, dir)
	var items []Item
	switch {
	case !sharded:
		return f.listFiles(kindDir, "", items)
	case shard != "":
		return f.listFiles(filepath.Join(kindDir, shard), shard+"/", items)
	}
	shards, err := f.readDir(kindDir)
	if err != nil {
		return nil, err
	}
	for _, e := range shards {
		if !e.IsDir() || !validPart(e.Name()) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if items, err = f.listFiles(filepath.Join(kindDir, e.Name()), e.Name()+"/", items); err != nil {
			return nil, err
		}
	}
	// Shard by shard is not name order when a shard name holds a byte
	// below "/", so sort the whole list as the Store interface promises.
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
	return items, nil
}

// listFiles appends the regular files of dir to items, each named prefix
// followed by the file's name.
func (f *Folder) listFiles(dir, prefix string, items []Item) ([]Item, error) {
	entries, err := f.readDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !validPart(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since the folder was read
		}
		if err != nil {
			return nil, fmt.Errorf("store: list: %w", err)
		}
		items = append(items, Item{Name: prefix + e.Name(), Size: fi.Size()})
	}
	return items, nil
}

// readDir reads a folder below the vault folder. A folder that does not exist
// reads as empty, as long as the vault folder itself is still there.
func (f *Folder) readDir(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if _, rootErr := os.Stat(f.root); rootErr != nil {
			return nil, fmt.Errorf("store: vault folder: %w", rootErr)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	return entries, nil
}

// Get opens a regular file of the vault folder for reading. A missing file
// gives an error that satisfies errors.Is(err, fs.ErrNotExist) (F-023); a
// name that is not a regular file gives ErrNotRegular.
func (f *Folder) Get(ctx context.Context, kind Kind, name string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := f.path(kind, name)
	if err != nil {
		return nil, err
	}
	file, _, err := openRegular(p)
	if err != nil {
		return nil, fmt.Errorf("store: get %v %s: %w", kind, name, err)
	}
	return file, nil
}

// GetRange opens n bytes of a file from offset off. A file shorter than
// off+n, including an empty one, gives ErrNotDelivered, as does a file that
// shrinks while it is read: a short read is "not delivered" (F-163).
func (f *Folder) GetRange(ctx context.Context, kind Kind, name string, off, n int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if off < 0 || n < 0 || off > math.MaxInt64-n {
		return nil, fmt.Errorf("store: get %v %s [%d, +%d): %w", kind, name, off, n, ErrBadRange)
	}
	p, err := f.path(kind, name)
	if err != nil {
		return nil, err
	}
	file, fi, err := openRegular(p)
	if err != nil {
		return nil, fmt.Errorf("store: get %v %s: %w", kind, name, err)
	}
	if fi.Size() < off+n {
		file.Close()
		return nil, fmt.Errorf("store: get %v %s: %d bytes, %d asked for: %w", kind, name, fi.Size(), off+n, ErrNotDelivered)
	}
	return &rangeReader{r: io.NewSectionReader(file, off, n), left: n, file: file}, nil
}

// rangeReader reads a section of a file and reports a section that ends
// early, because the file shrank after it was opened, as ErrNotDelivered.
type rangeReader struct {
	r    io.Reader
	left int64
	file *os.File
}

func (r *rangeReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.left -= int64(n)
	if errors.Is(err, io.EOF) && r.left > 0 {
		err = fmt.Errorf("store: %d bytes missing: %w", r.left, ErrNotDelivered)
	}
	return n, err
}

func (r *rangeReader) Close() error { return r.file.Close() }

// openRegular opens path for reading only if it is a regular file, and
// returns it with its information. It refuses a link, folder, pipe or device
// without opening it, and refuses a file swapped for another between the
// check and the open; on Unix the open also refuses a link and never waits
// on a pipe (openFlags).
func openRegular(path string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, ErrNotRegular
	}
	file, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, nil, ErrNotRegular
	}
	return file, after, nil
}

// path checks a kind and a name and returns the file's path in the vault
// folder. A key file's name has one part; a pack's or a segment's has two,
// its shard folder and its file name.
func (f *Folder) path(kind Kind, name string) (string, error) {
	dir, sharded, ok := kind.folder()
	if !ok {
		return "", fmt.Errorf("store: %v %q: %w", kind, name, ErrBadName)
	}
	parts := strings.Split(name, "/")
	want := 1
	if sharded {
		want = 2
	}
	if len(parts) != want {
		return "", fmt.Errorf("store: %v %q: %w", kind, name, ErrBadName)
	}
	for _, part := range parts {
		if !validPart(part) {
			return "", fmt.Errorf("store: %v %q: %w", kind, name, ErrBadName)
		}
	}
	return filepath.Join(append([]string{f.root, dir}, parts...)...), nil
}

// validPart reports whether s may be one part of a name: not empty, not
// beginning with "." (so never ".", ".." or a temporary name, F-016), and
// with no separator or NUL. On Windows it must also be a plain local name,
// with no ":" (a drive or data stream) and not a reserved device name.
func validPart(s string) bool {
	if s == "" || s[0] == '.' || strings.ContainsAny(s, "/\x00") {
		return false
	}
	if runtime.GOOS == "windows" && strings.ContainsAny(s, `\:`) {
		return false
	}
	return filepath.IsLocal(s)
}
