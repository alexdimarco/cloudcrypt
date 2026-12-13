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
	"strconv"
	"strings"
	"sync"
	"time"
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

var (
	_ Store         = (*Folder)(nil)
	_ ShardTimer    = (*Folder)(nil)
	_ LayoutChecker = (*Folder)(nil)
	_ BatchLister   = (*Folder)(nil)
)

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
// files whose names do not begin with "." (F-016, F-017) and are not names
// that macOS or Windows writes into folders (F-236, systemName), each with
// its size and modification time. Temporary files, those system files,
// sub-folders other than shard folders, links and anything else are left
// out. The kind's folder is only the entry of the vault folder named exactly
// keys, packs or log that is a folder and not a link (proposed F-198,
// lookKind). Where the vault folder holds no such folder, because none
// exists yet or because a case variant or a link stands in its place, the
// kind lists as empty, as a shard folder that does not exist yet or is a
// link does. A missing vault folder is an error, as is an entry of the kind
// folder's exact name that is neither a folder nor a link, such as a file or
// a named pipe. List looks at a folder by name and then reads it by path, so
// a folder swapped for a link between the two is read through once; one
// swapped for a named pipe fails at once (F-195). Both are stated residuals
// (M2 design 13.1).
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
	kindDir, err := f.kindDir(dir)
	if err != nil {
		return nil, fmt.Errorf("store: list %v: %w", kind, err)
	}
	var items []Item
	switch {
	case kindDir == "":
		return nil, nil
	case !sharded:
		return f.readFiles(kindDir, "", items)
	case shard != "":
		p := filepath.Join(kindDir, shard)
		isShard, err := isShardDir(p)
		if err != nil {
			return nil, fmt.Errorf("store: list %v shard %s: %w", kind, shard, err)
		}
		if !isShard {
			return nil, nil
		}
		return f.readFiles(p, shard+"/", items)
	}
	shards, err := f.readDir(kindDir)
	if err != nil {
		return nil, err
	}
	for _, e := range shards {
		if !isShardEntry(e) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if items, err = f.readFiles(filepath.Join(kindDir, e.Name()), e.Name()+"/", items); err != nil {
			return nil, err
		}
	}
	// Shard by shard is not name order when a shard name holds a byte
	// below "/", so sort the whole list as the Store interface promises.
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
	return items, nil
}

// listBatch is how many entries ListEach reads from a folder at once, and so
// the most items it hands over at once [judgement: the slice 4 plan, section
// 2.6].
const listBatch = 1024

// ListEach is List in batches (BatchLister). It reads each folder listBatch
// (1,024) entries at a time, in the order the system gives them, and hands
// fn the files a reader considers among each read, when there are any, so
// it never holds more of a folder's listing than one read. It finds the
// kind's folder and the shard folders as List does, and decides with List's
// own code which files and shard folders a reader considers (listFiles,
// isShardEntry). It opens each folder it reads only as a folder
// (openFolderToList), so a named pipe swapped in for one after it looked
// fails at once (F-195); a folder swapped for a link between its look and
// its read is read through once, as List reads it, a stated residual (M2
// design 13.1).
func (f *Folder) ListEach(ctx context.Context, kind Kind, shard string, fn func([]Item) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, sharded, ok := kind.folder()
	if !ok {
		return fmt.Errorf("store: list %v: %w", kind, ErrBadName)
	}
	if shard != "" && (!sharded || !validPart(shard)) {
		return fmt.Errorf("store: list %v shard %q: %w", kind, shard, ErrBadName)
	}
	kindDir, err := f.kindDir(dir)
	if err != nil {
		return fmt.Errorf("store: list %v: %w", kind, err)
	}
	var batch []Item
	switch {
	case kindDir == "":
		return nil
	case !sharded:
		return f.eachFile(ctx, kindDir, "", &batch, fn)
	case shard != "":
		p := filepath.Join(kindDir, shard)
		isShard, err := isShardDir(p)
		if err != nil {
			return fmt.Errorf("store: list %v shard %s: %w", kind, shard, err)
		}
		if !isShard {
			return nil
		}
		return f.eachFile(ctx, p, shard+"/", &batch, fn)
	}
	return f.eachEntry(ctx, kindDir, func(shards []os.DirEntry) error {
		for _, e := range shards {
			if !isShardEntry(e) {
				continue
			}
			if err := f.eachFile(ctx, filepath.Join(kindDir, e.Name()), e.Name()+"/", &batch, fn); err != nil {
				return err
			}
		}
		return nil
	})
}

// eachFile reads the folder dir, keys/ or a shard folder, listBatch entries
// at a time (eachEntry), and hands fn the files a reader considers among
// each read (listFiles), each named prefix followed by the file's name,
// when there are any. batch holds them, and is reused from one read to the
// next.
func (f *Folder) eachFile(ctx context.Context, dir, prefix string, batch *[]Item, fn func([]Item) error) error {
	return f.eachEntry(ctx, dir, func(entries []os.DirEntry) error {
		items, err := listFiles(entries, prefix, (*batch)[:0])
		if err != nil || len(items) == 0 {
			return err
		}
		*batch = items
		return fn(items)
	})
}

// openFolderToList opens a folder below the vault folder for ListEach,
// which reads it a batch at a time. It opens only a folder (dirFlags), as
// os.ReadDir does for List, so a named pipe swapped in for the folder after
// ListEach looked at it fails at once instead of waiting (F-195). Tests wrap
// it to make that swap.
var openFolderToList = func(dir string) (*os.File, error) {
	return os.OpenFile(dir, os.O_RDONLY|dirFlags, 0)
}

// eachEntry reads the folder dir below the vault folder listBatch entries
// at a time, in the order the system gives them, and calls fn with each
// read, checking ctx before each. fn's error, or ctx's, is returned as it
// is. A folder that does not exist reads as empty, as long as the vault
// folder itself is still there (rootGone).
func (f *Folder) eachEntry(ctx context.Context, dir string, fn func([]os.DirEntry) error) error {
	d, err := openFolderToList(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return f.rootGone()
	}
	if err != nil {
		return fmt.Errorf("store: list: %w", err)
	}
	defer d.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := d.ReadDir(listBatch)
		if len(entries) > 0 {
			if err := fn(entries); err != nil {
				return err
			}
		}
		switch {
		case errors.Is(err, io.EOF), err == nil && len(entries) == 0:
			return nil
		case err != nil:
			return fmt.Errorf("store: list: %w", err)
		}
	}
}

// readFiles reads the folder dir, keys/ or a shard folder, whole, and
// appends its files to items (listFiles).
func (f *Folder) readFiles(dir, prefix string, items []Item) ([]Item, error) {
	entries, err := f.readDir(dir)
	if err != nil {
		return nil, err
	}
	return listFiles(entries, prefix, items)
}

// listFiles appends to items the regular files among entries, the entries
// of keys/ or of a shard folder, each named prefix followed by the file's
// name. It skips the names that macOS or Windows writes into folders
// (F-236). List and ListEach both decide with it which files a reader
// considers.
func listFiles(entries []os.DirEntry, prefix string, items []Item) ([]Item, error) {
	for _, e := range entries {
		if !e.Type().IsRegular() || !validPart(e.Name()) || systemName(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since the folder was read
		}
		if err != nil {
			return nil, fmt.Errorf("store: list: %w", err)
		}
		items = append(items, Item{Name: prefix + e.Name(), Size: fi.Size(), ModTime: fi.ModTime()})
	}
	return items, nil
}

// isShardEntry reports whether e, an entry of packs/ or log/, is a shard
// folder a reader considers: a folder, not a link, whose name does not
// begin with "." (F-017). List and ListEach both decide with it.
func isShardEntry(e os.DirEntry) bool { return e.IsDir() && validPart(e.Name()) }

// ShardTimes returns the modification time of each shard folder of packs/ or
// log/ that a reader considers (F-017), keyed by its name, with one Lstat of
// each folder the kind's folder lists, so a reader lists again only the
// shards whose time changed (design 5.4): what ShardTimesEach hands over,
// gathered in one map. KindKey has no shard folders and gives ErrBadName, as
// an unknown kind does.
func (f *Folder) ShardTimes(ctx context.Context, kind Kind) (map[string]time.Time, error) {
	times := map[string]time.Time{}
	err := f.ShardTimesEach(ctx, kind, func(shard string, t time.Time) error {
		times[shard] = t
		return nil
	})
	if err != nil {
		return nil, err
	}
	return times, nil
}

// ShardTimesEach calls fn with the name and the modification time of each
// shard folder of packs/ or log/ that a reader considers (F-017), one at a
// time (ShardTimer): it reads the kind's folder listBatch (1,024) entries at
// a time, as ListEach does (eachEntry), and takes the time of each shard
// folder among them with one Lstat, so it never holds more of the kind's
// folder than one read. It finds the kind's folder as List does: where the
// vault folder holds none, there is no shard. KindKey has no shard folders
// and gives ErrBadName, as an unknown kind does.
func (f *Folder) ShardTimesEach(ctx context.Context, kind Kind, fn func(shard string, t time.Time) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, sharded, ok := kind.folder()
	if !ok || !sharded {
		return fmt.Errorf("store: shard times %v: %w", kind, ErrBadName)
	}
	kindDir, err := f.kindDir(dir)
	if err != nil {
		return fmt.Errorf("store: shard times %v: %w", kind, err)
	}
	if kindDir == "" {
		return nil
	}
	return f.eachEntry(ctx, kindDir, func(entries []os.DirEntry) error {
		for _, e := range entries {
			if !isShardEntry(e) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			fi, err := os.Lstat(filepath.Join(kindDir, e.Name()))
			if errors.Is(err, fs.ErrNotExist) {
				continue // removed since the folder was read
			}
			if err != nil {
				return fmt.Errorf("store: shard times %v: %w", kind, err)
			}
			if fi.IsDir() {
				if err := fn(e.Name(), fi.ModTime()); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// kindState is what the vault folder holds under the name of a kind's
// folder (F-011, proposed F-198).
type kindState uint8

const (
	kindAbsent    kindState = iota // no entry of that name, in any letter case
	kindReal                       // a folder of exactly that name, not a link
	kindStandIn                    // a link of that name or, with no entry of that name, one whose name differs only in letter case
	kindNotFolder                  // an entry of exactly that name that is neither a folder nor a link
)

// lookKind reads the vault folder's own entries, once, and returns what
// stands under dir, the name of a kind's folder, and the entry it found.
// Only an entry named exactly dir, byte for byte, that is a folder and not
// a link is the kind's folder (proposed F-198). A symbolic link is not, nor
// is a Windows junction or other name surrogate, which Go 1.23 and later
// report as irregular and never as a folder. With no entry of that exact
// name, an entry whose name differs from it only in letter case (as
// strings.EqualFold compares) stands where the folder would be: on a disk
// that ignores letter case, joining the vault folder and dir would reach
// it, and on one that tells case apart, a folder made beside it would split
// the vault between devices. Beside the real folder, such an entry changes
// nothing.
func (f *Folder) lookKind(dir string) (kindState, string, error) {
	entries, err := os.ReadDir(f.root)
	if err != nil {
		return kindAbsent, "", fmt.Errorf("vault folder: %w", err)
	}
	variant := ""
	for _, e := range entries {
		switch name := e.Name(); {
		case name == dir && e.IsDir():
			return kindReal, name, nil
		case name == dir && e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0:
			return kindStandIn, name, nil
		case name == dir:
			return kindNotFolder, name, nil
		case variant == "" && strings.EqualFold(name, dir):
			variant = name
		}
	}
	if variant != "" {
		return kindStandIn, variant, nil
	}
	return kindAbsent, "", nil
}

// CheckLayout says, without writing, whether a link, a case variant or an
// entry that is not a folder stands where keys/, packs/ or log/ would be,
// with no real folder of that name (proposed F-198; LayoutChecker). For
// each of the three folders it names the entry standing in its place, the
// first one found if there are several, each in a *LayoutError, which wraps
// ErrLayout, and it joins them (errors.Join).
func (f *Folder) CheckLayout(ctx context.Context) error {
	var errs []error
	for _, kind := range []Kind{KindKey, KindPack, KindSegment} {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir, _, _ := kind.folder()
		state, entry, err := f.lookKind(dir)
		switch {
		case err != nil:
			return fmt.Errorf("store: layout: %w", err)
		case state == kindStandIn:
			errs = append(errs, &LayoutError{Kind: kind, Entry: entry})
		case state == kindNotFolder:
			errs = append(errs, &LayoutError{Kind: kind, Entry: entry, notFolder: true})
		}
	}
	return errors.Join(errs...)
}

// LayoutError is the error CheckLayout gives for one of the vault folder's
// keys/, packs/ and log/ in whose place an entry stands (proposed F-198):
// Kind is the kind whose folder it is, and Entry the name of the entry
// standing there, the first one found if there are several. It wraps
// ErrLayout, and its text names Entry. CheckLayout joins one for each such
// folder, so a caller tells which folders are stood in for by asking
// errors.As of each error the join holds, and lists the others.
type LayoutError struct {
	Kind  Kind
	Entry string
	// notFolder: Entry has the folder's exact name and is not a folder;
	// otherwise it is a link of that name, or a name that differs from it
	// only in letter case (standIn).
	notFolder bool
}

// Error names Entry and how it stands in the folder's place, as
// CheckLayout's error did before it gave a LayoutError.
func (e *LayoutError) Error() string {
	if e.notFolder {
		return fmt.Sprintf("store: %q is not a folder: %v", e.Entry, ErrLayout)
	}
	dir, _, _ := e.Kind.folder()
	return fmt.Sprintf("store: %s: %v", standIn(dir, e.Entry), ErrLayout)
}

// Unwrap returns ErrLayout.
func (e *LayoutError) Unwrap() error { return ErrLayout }

// kindDir returns the path of the kind folder dir when the vault folder
// holds it (lookKind), or "" when a reader finds no such folder there: none
// exists yet, or a case variant or a link stands in its place. An entry of
// exactly that name that is neither a folder nor a link, such as a file or
// a named pipe, is an error.
func (f *Folder) kindDir(dir string) (string, error) {
	state, entry, err := f.lookKind(dir)
	switch {
	case err != nil:
		return "", err
	case state == kindNotFolder:
		return "", notAFolder(filepath.Join(f.root, entry))
	case state != kindReal:
		return "", nil
	}
	return filepath.Join(f.root, dir), nil
}

// standIn says what stands where the kind folder dir would be: entry, a
// link of that name or a name that differs from it only in letter case.
// Go gives a Windows junction and a reparse point that is a file, such as a
// cloud-file placeholder, the same mode, so an entry of the exact name is
// named as a link or another special entry.
func standIn(dir, entry string) string {
	if entry == dir {
		return strconv.Quote(entry) + " is a link or another special entry, not a folder"
	}
	return fmt.Sprintf("%q differs from %s only in letter case", entry, dir)
}

// isShardDir reports whether path, the place of a shard folder, holds one a
// reader considers: a folder that is not a link (F-017). A path that does
// not exist holds none.
func isShardDir(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return fi.IsDir(), nil
}

// findable checks that the file at p, of kind, is where a reader looks for
// one, as List looks: in the vault folder's kind folder (lookKind) and, for
// a pack or a segment, in a shard folder that is a folder and not a link
// (F-017). A file anywhere else is not there, and the error satisfies
// errors.Is(err, fs.ErrNotExist) (F-023). An entry of the kind folder's
// exact name that is neither a folder nor a link gives kindDir's error.
func (f *Folder) findable(kind Kind, p string) error {
	dir, sharded, _ := kind.folder()
	state, entry, err := f.lookKind(dir)
	switch {
	case err != nil:
		return err
	case state == kindNotFolder:
		return notAFolder(filepath.Join(f.root, entry))
	case state == kindStandIn:
		return fmt.Errorf("%s: %w", standIn(dir, entry), fs.ErrNotExist)
	case state == kindAbsent:
		return fmt.Errorf("no %s/ in the vault folder: %w", dir, fs.ErrNotExist)
	}
	if !sharded {
		return nil
	}
	shard := filepath.Dir(p)
	ok, err := isShardDir(shard)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("no shard folder at %s: %w", shard, fs.ErrNotExist)
	}
	return nil
}

// notAFolder says that path exists and is neither a folder nor, for a kind
// folder, a link: no reader can list it and no writer can write in it.
func notAFolder(path string) error {
	return fmt.Errorf("%s exists and is not a folder", path)
}

// readFolder reads a folder's entries for readDir. os.ReadDir opens with
// O_DIRECTORY where the system has it, so a named pipe swapped in for a
// folder after List looked at it fails at once instead of waiting (F-195).
// Tests wrap it to make that swap.
var readFolder = os.ReadDir

// readDir reads a folder below the vault folder. A folder that does not exist
// reads as empty, as long as the vault folder itself is still there.
func (f *Folder) readDir(dir string) ([]os.DirEntry, error) {
	entries, err := readFolder(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, f.rootGone()
	}
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	return entries, nil
}

// rootGone returns nil while the vault folder is there, and otherwise an
// error that says it is gone: a folder below the vault folder that does not
// exist reads as empty only while the vault folder itself is there.
func (f *Folder) rootGone() error {
	if _, err := os.Stat(f.root); err != nil {
		return fmt.Errorf("store: vault folder: %w", err)
	}
	return nil
}

// Get opens a regular file of the vault folder for reading. A missing file
// gives an error that satisfies errors.Is(err, fs.ErrNotExist) (F-023), as
// does a file that is not where List looks (findable); a name that is not a
// regular file gives ErrNotRegular. Like List, Get looks at the folders by
// name and then opens by path, so a folder swapped for a link between the
// two is read through once, a stated residual (M2 design 13.1); the bytes
// read are then checked by their decoder against their name or chunk id.
func (f *Folder) Get(ctx context.Context, kind Kind, name string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := f.path(kind, name)
	if err != nil {
		return nil, err
	}
	if err := f.findable(kind, p); err != nil {
		return nil, fmt.Errorf("store: get %v %s: %w", kind, name, err)
	}
	file, _, err := openRegular(p)
	if err != nil {
		return nil, fmt.Errorf("store: get %v %s: %w", kind, name, err)
	}
	return file, nil
}

// GetRange opens n bytes of a file from offset off. A file shorter than
// off+n, including an empty one, gives ErrNotDelivered, as does a file that
// shrinks while it is read: a short read is "not delivered" (F-163). It
// finds a file as Get does.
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
	if err := f.findable(kind, p); err != nil {
		return nil, fmt.Errorf("store: get %v %s: %w", kind, name, err)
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

// systemName reports whether name is one that macOS or Windows writes into
// folders, so that a reader skips a file of that name in keys/, in every
// shard folder and directly inside packs/ and log/, and never reads it as a
// vault object, and doctor lists it as a note (F-236): "Icon" followed by a
// carriage return, byte for byte, which macOS writes for a folder's custom
// icon, and "desktop.ini" and "Thumbs.db" in any ASCII letter case, which
// Windows writes. Only ASCII letters match without regard to case, so a
// name that Unicode case folding alone makes equal, such as one with a long
// s (U+017F) for its s, is not one of them, and a reader reads it by
// content (F-019). The rule is about files: a shard folder of such a name
// is still a shard folder (F-017).
func systemName(name string) bool {
	return name == "Icon\r" || asciiEqualFold(name, "desktop.ini") || asciiEqualFold(name, "thumbs.db")
}

// asciiEqualFold reports whether s equals lower, which is written in lower
// case, when the ASCII letters A to Z of s are taken as a to z. No other
// byte changes, so the comparison is the same on every system and in every
// Unicode version.
func asciiEqualFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}
