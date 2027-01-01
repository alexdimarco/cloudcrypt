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
	_ HiddenLister  = (*Folder)(nil)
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
// keys, packs or log that is a folder and not a link (proposed F-198), which
// List looks up by that name (lookKind). Where the vault folder holds no
// such folder, because none exists yet, a link stands in its place or, on a
// disk that tells letter case apart, a case variant does, the kind lists as
// empty, as a shard folder that does not exist yet or is a link does. On a
// disk that ignores letter case, the exact name reaches a case variant
// standing in the folder's place, and List lists it as the folder, as it
// does an entry of another name that the disk takes for the folder: List
// never tells either from the folder. Only the layout check names them
// (CheckLayout), and the engine, which asks it at the start of each of its
// operations, then sets that folder aside or refuses, a stated residual
// beside proposed F-198. A missing vault folder, or one that is no longer a
// folder, is an error, as is an entry of the kind folder's exact name that
// is neither a folder nor a link, such as a file or a named pipe. List
// looks at a folder by name and then reads it by path, so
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
	return f.ListEachHidden(ctx, kind, shard, fn, nil)
}

// ListEachHidden is ListEach that also names, to hidden, each regular file
// of the folders it reads whose name begins with "." and is a valid part
// after that dot (HiddenLister; hiddenPart), from the same reads of listBatch
// entries and with the type those reads give, never opening, stat-ing or
// sizing it, and never handing it to fn: so no reader considers it as a
// vault object (F-016, F-017), and a device can count iCloud's hidden stub
// of one of its own segments as a place that could hold it (the owner's
// answer to the slice 5 plan's question P-35, its addition; the main Claude
// session's decision J99 of 2026-12-31, point 3). Its shard folders are
// List's, so a hidden shard folder is never read. With hidden nil it is
// ListEach.
func (f *Folder) ListEachHidden(ctx context.Context, kind Kind, shard string, fn func([]Item) error, hidden func(name string) error) error {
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
		return f.eachFile(ctx, kindDir, "", &batch, fn, hidden)
	case shard != "":
		p := filepath.Join(kindDir, shard)
		isShard, err := isShardDir(p)
		if err != nil {
			return fmt.Errorf("store: list %v shard %s: %w", kind, shard, err)
		}
		if !isShard {
			return nil
		}
		return f.eachFile(ctx, p, shard+"/", &batch, fn, hidden)
	}
	return f.eachEntry(ctx, kindDir, func(shards []os.DirEntry) error {
		for _, e := range shards {
			if !isShardEntry(e) {
				continue
			}
			if err := f.eachFile(ctx, filepath.Join(kindDir, e.Name()), e.Name()+"/", &batch, fn, hidden); err != nil {
				return err
			}
		}
		return nil
	})
}

// eachFile reads the folder dir, keys/ or a shard folder, listBatch entries
// at a time (eachEntry), and hands fn the files a reader considers among
// each read (listFiles), each named prefix followed by the file's name,
// when there are any, and hidden, when set, the names of the hidden files
// among them (listEntries). batch holds them, and is reused from one read to
// the next.
func (f *Folder) eachFile(ctx context.Context, dir, prefix string, batch *[]Item, fn func([]Item) error, hidden func(string) error) error {
	return f.eachEntry(ctx, dir, func(entries []os.DirEntry) error {
		items, err := listEntries(entries, prefix, (*batch)[:0], hidden)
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
// folder itself is still there, a folder (rootGone).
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
	return listEntries(entries, prefix, items, nil)
}

// listEntries is listFiles that also calls hidden, when set, with the name,
// named prefix followed by the file's name, of each regular file among
// entries whose name begins with "." and is a valid part after it
// (hiddenPart), as it meets it, with no call of the system for it:
// ListEachHidden's names (HiddenLister). An error of hidden is returned as
// it is.
func listEntries(entries []os.DirEntry, prefix string, items []Item, hidden func(string) error) ([]Item, error) {
	for _, e := range entries {
		if !e.Type().IsRegular() || systemName(e.Name()) {
			continue
		}
		if !validPart(e.Name()) {
			if hidden != nil && hiddenPart(e.Name()) {
				if err := hidden(prefix + e.Name()); err != nil {
					return nil, err
				}
			}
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
	kindAbsent    kindState = iota // nothing answers to that name (readLayout: and no entry has it in any letter case)
	kindReal                       // a folder of exactly that name, not a link
	kindStandIn                    // a link of that name or, for readLayout, with no entry of that name, one whose name differs only in letter case, or one of another name that the disk takes for it
	kindNotFolder                  // an entry of exactly that name that is neither a folder nor a link
)

// layoutKinds are the kinds whose folders the vault folder holds, in the
// order CheckLayout names them.
var layoutKinds = [...]Kind{KindKey, KindPack, KindSegment}

// lookUpEntry looks up an entry of the vault folder by its name without
// following a link (os.Lstat), for lookKind and readLayout. Tests stand in
// for it to act as a disk that takes an entry of another name for a kind's
// folder, or as Windows, where the path of an entry below a vault folder
// that a file has replaced is not found.
var lookUpEntry = os.Lstat

// lookKind looks up dir, the name of a kind's folder, in the vault folder
// by that exact name and without following a link (lookUpEntry), and says
// what stands there (kindOf): only a folder that is not a link is the
// kind's folder (proposed F-198). It reads none of the vault folder's own
// entries, so a store call costs the same however many entries a writer of
// the folder put beside keys/, packs/ and log/ (the owner's decision on
// the slice 4 plan's Q30, its choice (a)). So it finds no case variant
// itself. Where nothing answers to the exact name (kindAbsent), an entry
// whose name differs from it only in letter case may still stand where the
// folder would be on a disk that tells letter case apart: a reader lists
// nothing and finds nothing there, as it does in that variant's place, and
// only PutNew, before it makes the folder, and CheckLayout read the
// entries to find it (readLayout). On a disk that ignores letter case, the
// exact name reaches such a variant, as it reaches an entry of another name
// that the disk takes for the folder, and lookKind takes either for the
// folder: a call reads it, and PutNew writes in it, as in the folder, before
// the layout check names it (CheckLayout) and after. What stops the reads
// and writes there is the engine, which asks that check at the start of
// each of its operations and then sets the folder aside or refuses: a
// stated residual beside proposed F-198. Where nothing answers to the exact
// name, a vault folder that is gone, or is no longer a folder, is an error
// (vaultFolderThere).
func (f *Folder) lookKind(dir string) (kindState, error) {
	fi, err := lookUpEntry(filepath.Join(f.root, dir))
	if errors.Is(err, fs.ErrNotExist) {
		if err := f.vaultFolderThere(); err != nil {
			return kindAbsent, err
		}
		return kindAbsent, nil
	}
	if err != nil {
		return kindAbsent, fmt.Errorf("vault folder: %w", err)
	}
	return kindOf(fi.Mode().Type()), nil
}

// kindOf says what an entry named exactly as a kind's folder is, from its
// type (proposed F-198): the folder when it is a folder; a stand-in when it
// is a symbolic link, or irregular, as Go 1.23 and later report a Windows
// junction or another name surrogate, never as a folder; otherwise not a
// folder. lookKind and readLayout both decide with it.
func kindOf(t fs.FileMode) kindState {
	switch {
	case t.IsDir():
		return kindReal
	case t&(fs.ModeSymlink|fs.ModeIrregular) != 0:
		return kindStandIn
	}
	return kindNotFolder
}

// openVaultFolder opens the vault folder itself for readLayout, which reads
// its entries a batch at a time. It opens only a folder (dirFlags), as
// openFolderToList does. Tests wrap it to count those readings.
var openVaultFolder = func(root string) (*os.File, error) {
	return os.OpenFile(root, os.O_RDONLY|dirFlags, 0)
}

// layoutEntry is what stands under the name of a kind's folder: its state,
// the name of the entry standing there, and, for alias, that no entry has
// the folder's name in any letter case while the disk takes an entry of
// another name for it, whose name the store cannot learn (entry is then the
// folder's own name, by which the disk reaches it).
type layoutEntry struct {
	state kindState
	entry string
	alias bool
}

// readLayout says what stands under the name of each kind's folder. It
// looks up each of the three names first, without following a link
// (lookUpEntry), and then reads the vault folder's own entries listBatch
// (1,024) at a time, in the order the system gives them, checking ctx
// before each read, so it never holds more of them than one read. Under
// each name stands the entry named exactly so, byte for byte, by its type
// (kindOf); with none, the first in byte order of the entries whose names
// differ from it only in letter case (as strings.EqualFold compares); with
// neither, when the look-up found something, an entry of another name that
// the disk takes for the folder (alias), such as, on Mac OS Extended, a
// name that holds a code point that disk ignores, or on NTFS, FAT and SMB
// shares an entry whose short name is the folder's [recall]. On a disk
// that ignores letter case, joining the vault folder and the name reaches a
// case variant, as it reaches an alias on a disk that has one, and on one
// that tells case apart, a folder made beside a case variant would split
// the vault between devices. Beside the real folder, such an entry changes
// nothing. The look-ups come before the entries are read so that a kind's
// folder that another device makes meanwhile is not taken for an alias
// [judgement]. CheckLayout reads the entries once for the three folders at
// each call, and PutNew only when it would make a kind's folder; no other
// call reads them (lookKind). ctx's error is returned as it is.
func (f *Folder) readLayout(ctx context.Context) (map[Kind]layoutEntry, error) {
	var (
		found   [len(layoutKinds)]bool
		exact   [len(layoutKinds)]fs.FileMode
		seen    [len(layoutKinds)]bool
		variant [len(layoutKinds)]string
	)
	for i, kind := range layoutKinds {
		dir, _, _ := kind.folder()
		_, err := lookUpEntry(filepath.Join(f.root, dir))
		switch {
		case err == nil:
			found[i] = true
		case !errors.Is(err, fs.ErrNotExist):
			return nil, fmt.Errorf("vault folder: %w", err)
		}
	}
	d, err := openVaultFolder(f.root)
	if err != nil {
		return nil, fmt.Errorf("vault folder: %w", err)
	}
	defer d.Close()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := d.ReadDir(listBatch)
		for _, e := range entries {
			name := e.Name()
			for i, kind := range layoutKinds {
				dir, _, _ := kind.folder()
				switch {
				case name == dir:
					exact[i], seen[i] = e.Type(), true
				case strings.EqualFold(name, dir) && (variant[i] == "" || name < variant[i]):
					variant[i] = name
				}
			}
		}
		switch {
		case errors.Is(err, io.EOF), err == nil && len(entries) == 0:
			out := make(map[Kind]layoutEntry, len(layoutKinds))
			for i, kind := range layoutKinds {
				dir, _, _ := kind.folder()
				switch {
				case seen[i]:
					out[kind] = layoutEntry{state: kindOf(exact[i]), entry: dir}
				case variant[i] != "":
					out[kind] = layoutEntry{state: kindStandIn, entry: variant[i]}
				case found[i]:
					out[kind] = layoutEntry{state: kindStandIn, entry: dir, alias: true}
				}
			}
			return out, nil
		case err != nil:
			return nil, fmt.Errorf("vault folder: %w", err)
		}
	}
}

// CheckLayout says, without writing, whether a link, a case variant, an
// entry that is not a folder, or an entry of another name that the disk
// takes for the folder stands where keys/, packs/ or log/ would be, with no
// real folder of that name (proposed F-198; LayoutChecker). It looks up the
// three names and reads the vault folder's own entries once for the three
// folders, a batch at a time (readLayout), and so names a case variant on
// every disk, and an entry of another name on a disk that takes one for
// the folder, where a store call, which looks up only the exact name,
// takes either for the folder on such a disk (lookKind). It changes nothing
// that the store's other calls do: they go on reading and writing through
// such an entry until the engine, told by this check, sets the folder aside
// or refuses. For each of the three folders it names the entry standing in
// its place, the first in byte order if there are several, each in a
// *LayoutError, which wraps ErrLayout, and it joins them (errors.Join). ctx
// is checked before each read of the entries, and when it has ended
// CheckLayout returns ctx.Err() as it is.
func (f *Folder) CheckLayout(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	layout, err := f.readLayout(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return fmt.Errorf("store: layout: %w", err)
	}
	var errs []error
	for _, kind := range layoutKinds {
		switch le := layout[kind]; le.state {
		case kindStandIn:
			errs = append(errs, &LayoutError{Kind: kind, Entry: le.entry, alias: le.alias})
		case kindNotFolder:
			errs = append(errs, &LayoutError{Kind: kind, Entry: le.entry, notFolder: true})
		}
	}
	return errors.Join(errs...)
}

// LayoutError is the error CheckLayout gives for one of the vault folder's
// keys/, packs/ and log/ in whose place an entry stands (proposed F-198):
// Kind is the kind whose folder it is, and Entry the name of the entry
// standing there, the first one found if there are several; for an entry
// of another name that the disk takes for the folder, whose name the check
// cannot learn, Entry is the folder's own name, by which the disk reaches
// it. It wraps ErrLayout, and its text names Entry. CheckLayout joins one
// for each such folder, so a caller tells which folders are stood in for by
// asking errors.As of each error the join holds, and lists the others.
type LayoutError struct {
	Kind  Kind
	Entry string
	// notFolder: Entry has the folder's exact name and is not a folder.
	// alias: the disk takes an entry of another name for the folder.
	// Otherwise Entry is a link of the folder's name, or a name that
	// differs from it only in letter case (standIn).
	notFolder, alias bool
}

// Error names Entry and how it stands in the folder's place, as
// CheckLayout's error did before it gave a LayoutError.
func (e *LayoutError) Error() string {
	dir, _, _ := e.Kind.folder()
	le := layoutEntry{state: kindStandIn, entry: e.Entry, alias: e.alias}
	if e.notFolder {
		le.state = kindNotFolder
	}
	return fmt.Sprintf("store: %s: %v", standIn(dir, le), ErrLayout)
}

// Unwrap returns ErrLayout.
func (e *LayoutError) Unwrap() error { return ErrLayout }

// kindDir returns the path of the kind folder dir when the vault folder
// holds it (lookKind), or "" when a reader finds no such folder there: none
// exists yet, a link stands in its place, or, on a disk that tells letter
// case apart, a case variant does. An entry of exactly that name that is
// neither a folder nor a link, such as a file or a named pipe, is an error.
func (f *Folder) kindDir(dir string) (string, error) {
	state, err := f.lookKind(dir)
	switch {
	case err != nil:
		return "", err
	case state == kindNotFolder:
		return "", notAFolder(filepath.Join(f.root, dir))
	case state != kindReal:
		return "", nil
	}
	return filepath.Join(f.root, dir), nil
}

// standIn says what stands where the kind folder dir would be, as the
// store's errors say it: le.entry, an entry of that name that is not a
// folder, a link of that name, or a name that differs from it only in
// letter case; or, for le.alias, an entry of another name that the disk
// takes for dir. Go gives a Windows junction and a reparse point that is a
// file, such as a cloud-file placeholder, the same mode, so a stand-in of
// the exact name is named as a link or another special entry.
func standIn(dir string, le layoutEntry) string {
	switch {
	case le.state == kindNotFolder:
		return strconv.Quote(le.entry) + " is not a folder"
	case le.alias:
		return strconv.Quote(dir) + " reaches an entry of another name, which this disk takes for it"
	case le.entry == dir:
		return strconv.Quote(le.entry) + " is a link or another special entry, not a folder"
	}
	return fmt.Sprintf("%q differs from %s only in letter case", le.entry, dir)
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
	state, err := f.lookKind(dir)
	switch {
	case err != nil:
		return err
	case state == kindNotFolder:
		return notAFolder(filepath.Join(f.root, dir))
	case state == kindStandIn:
		return fmt.Errorf("%s: %w", standIn(dir, layoutEntry{state: state, entry: dir}), fs.ErrNotExist)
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
// reads as empty, as long as the vault folder itself is still there, a
// folder (rootGone).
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

// rootGone returns nil while the vault folder is there and is a folder, and
// otherwise an error that says it is not (vaultFolderThere): a folder below
// the vault folder that does not exist reads as empty only while the vault
// folder itself is a folder.
func (f *Folder) rootGone() error {
	if err := f.vaultFolderThere(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// vaultFolderThere returns nil while the vault folder is there and is a
// folder, and otherwise an error that says it is gone or is not a folder.
// On Windows, a path that runs through a file, as one below a vault folder
// that a file has replaced, is not found (Go gives ERROR_PATH_NOT_FOUND,
// which satisfies fs.ErrNotExist [recall: Windows not run]), so a folder
// found missing there reads as empty only once the vault folder is seen to
// be a folder.
func (f *Folder) vaultFolderThere() error {
	fi, err := os.Stat(f.root)
	switch {
	case err != nil:
		return fmt.Errorf("vault folder: %w", err)
	case !fi.IsDir():
		return fmt.Errorf("vault folder: %w", notAFolder(f.root))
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

// hiddenPart reports whether s, the name of an entry of a folder, begins
// with "." and is a valid part after that dot (validPart): the names of
// hidden files that ListEachHidden hands over, such as iCloud's
// ".<name>.icloud" stub, never ".", "..", or "..x".
func hiddenPart(s string) bool { return len(s) > 1 && s[0] == '.' && validPart(s[1:]) }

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
