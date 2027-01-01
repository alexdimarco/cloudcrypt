// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"io"
	"strconv"
	"time"
)

// Store is the seam between the engine and the place a vault's files live
// (design 5.2): a folder today, another backend later. It needs only "list",
// "read" and "create a file that does not exist yet".
//
// A name is relative to the kind's folder and uses "/" as its separator:
// "<fileGen>-<hash32>.cck" for a key file, "<xx>/<hash32>.ccp" for a pack and
// "<xx>/<hash32>.ccj" for a segment, where <xx> is the shard folder. No part
// of a name may be empty or begin with "." (F-016).
//
// A missing file gives an error for which errors.Is(err, fs.ErrNotExist)
// holds: the caller reads it as "not here yet" (F-023).
type Store interface {
	// List returns the regular files of a kind's folder whose names do not
	// begin with "." and are not "Icon" followed by a carriage return,
	// "desktop.ini" or "Thumbs.db" in any ASCII letter case, which macOS and
	// Windows write into folders (F-236), sorted by name, each with its size
	// and modification time. For a key file shard must be "". For a pack or
	// a segment, shard names one shard folder, or "" for every shard folder.
	// A folder that does not exist yet lists as empty.
	List(ctx context.Context, kind Kind, shard string) ([]Item, error)

	// Get opens a file for reading. Classifying its bytes (size cap, hash
	// against the name, magic) is the decoder's work (F-161), not the
	// store's.
	Get(ctx context.Context, kind Kind, name string) (io.ReadCloser, error)

	// GetRange opens n bytes of a file from offset off. A file too short to
	// hold them, or one that shrinks while it is read, gives ErrNotDelivered
	// (F-163).
	GetRange(ctx context.Context, kind Kind, name string, off, n int64) (io.ReadCloser, error)

	// PutNew creates a file with the bytes of r, only if no file of that
	// name exists, and never replaces one (F-154). An existing file with
	// the same bytes is success (F-156); one with other bytes gives
	// ErrNameTaken and is left as it is. Where the kind's folder that
	// readers use is missing and a case variant or a link stands in its
	// place, PutNew writes nothing and gives ErrLayout (proposed F-198). A
	// store may tell a case variant, or an entry of another name that its
	// disk takes for the folder, from the folder only at its layout check
	// (LayoutChecker), and write in it before that check and after, as
	// Folder does on a disk that ignores letter case: the engine, which asks
	// the check, then writes nothing in that folder.
	PutNew(ctx context.Context, kind Kind, name string, r io.Reader) error
}

// Kind names one of the three file types of a vault folder (F-011).
type Kind uint8

// The kinds of file in a vault folder.
const (
	KindKey     Kind = iota + 1 // key files, in keys/ (F-015)
	KindPack                    // packs, in packs/<xx>/ (F-013)
	KindSegment                 // segments, in log/<xx>/ (F-014)
)

// String returns the kind's folder name, or "kind(n)" for an unknown kind.
func (k Kind) String() string {
	if dir, _, ok := k.folder(); ok {
		return dir
	}
	return "kind(" + strconv.Itoa(int(k)) + ")"
}

// folder returns the kind's folder name and whether its files sit in shard
// folders below it.
func (k Kind) folder() (dir string, sharded, ok bool) {
	switch k {
	case KindKey:
		return "keys", false, true
	case KindPack:
		return "packs", true, true
	case KindSegment:
		return "log", true, true
	}
	return "", false, false
}

// Item is one file that List or ListEach found.
type Item struct {
	Name    string    // relative to the kind's folder, as Store's names are
	Size    int64     // in bytes, when listed
	ModTime time.Time // the file's modification time, when listed
}

// ShardTimer is an optional interface of a Store whose packs and segments
// sit in shard folders that have a modification time, as Folder's do. A
// reader lists again only the shards whose time changed (design 5.4).
type ShardTimer interface {
	// ShardTimes returns the modification time of each shard folder of a
	// pack's or segment's kind that a reader considers (F-017), keyed by
	// its name. A kind folder that does not exist yet has no shard. KindKey
	// has no shard folders and gives ErrBadName.
	ShardTimes(ctx context.Context, kind Kind) (map[string]time.Time, error)

	// ShardTimesEach calls fn with the name and the modification time of
	// each shard folder that ShardTimes would return, one at a time, so
	// that its caller never holds every folder's time: a writer of the
	// vault folder can make any number of shard folders (F-017), and then
	// costs the caller time, not memory (the slice 4 plan's 3.2 step 2 and
	// its notes). The folders come in no promised order. fn is never called
	// concurrently. ctx is checked before each folder, and when it has
	// ended ShardTimesEach returns ctx.Err() as it is; an error from fn
	// stops it at once, and it returns that error as it is. Any other error
	// is the store's, as ShardTimes's errors are. A folder that changes
	// while it is read gives a listing of no single moment, as List's does.
	ShardTimesEach(ctx context.Context, kind Kind, fn func(shard string, t time.Time) error) error
}

// BatchLister is an optional interface of a Store that hands a listing over
// in batches, so that its caller never holds the whole listing of a folder:
// a keys/ that someone filled with very many files then costs the caller
// time, not memory (the slice 4 plan, section 2.6 and residual R8). Folder
// implements it.
type BatchLister interface {
	// ListEach calls fn with the files that List would return for kind and
	// shard, a batch at a time: the same files, found by the same rules
	// (F-016, F-017, F-236), each with its size and modification time. A
	// folder that does not exist yet hands over nothing. A caller may rely
	// on what follows, and on nothing more.
	//
	// Each batch holds at least one item and at most the store's batch
	// size, 1,024 for Folder. fn is called with one batch at a time, never
	// concurrently, and the slice is valid only until fn returns: ListEach
	// may reuse it for the next batch, so fn copies the items it keeps.
	//
	// The items come in no promised order: in the order the store reads
	// them, which need not be name order and may differ from one listing
	// to the next. A caller that needs an order sorts what it keeps.
	//
	// A kind or shard that List refuses gives ErrBadName before fn is
	// called. ctx is checked before each batch is read, and when it has
	// ended ListEach returns ctx.Err() as it is. An error from fn stops the
	// listing at once, and ListEach returns that error as it is. Any other
	// error is the store's, as List's errors are. After any error, the
	// batches already handed over are only part of the listing: a file
	// missing from them may still be in the folder.
	//
	// A folder that changes while it is read, as while List reads it, gives
	// a listing of no single moment: a file added, removed or renamed
	// meanwhile may be handed over or not, and a name removed and made
	// again may be handed over twice.
	ListEach(ctx context.Context, kind Kind, shard string, fn func([]Item) error) error
}

// HiddenLister is an optional interface of a Store, beside BatchLister,
// for a reader that counts a sync client's hidden stub of one of its own
// files as a place that could hold it: iCloud's ".<name>.icloud" stub of a
// segment it keeps only online [recall, as docs/sync-root-markers.md marks
// it]. No reader considers a file whose name begins with "." as a vault
// object (F-016, F-017), so it is never handed over as an Item; this
// listing only names it.
type HiddenLister interface {
	// ListEachHidden is ListEach, and it also calls hidden with the name,
	// as an Item is named ("<shard>/<name>", or "<name>" in keys/), of each
	// regular file it reads whose name begins with "." and is a valid name
	// after that dot, as the folder's read gives it: it never opens, stats
	// or sizes such a file, and never hands it to fn. Folders, links, "."
	// and "..", and names that are not valid after their dot are never
	// handed over. An error from hidden stops the listing at once, and
	// ListEachHidden returns that error as it is, as one from fn. With
	// hidden nil it is ListEach. List, ListEach and Get do not change: Get
	// still refuses such a name (ErrBadName).
	ListEachHidden(ctx context.Context, kind Kind, shard string, fn func([]Item) error, hidden func(name string) error) error
}

// Errors the store returns. Callers test them with errors.Is.
var (
	// ErrNameTaken says that a file of the name PutNew was asked to create
	// already exists with other bytes. The existing file is left as it is;
	// the writer seals its content again with a fresh salt, which gives new
	// bytes and so a new name (F-156).
	ErrNameTaken = errors.New("a different file already has this name: seal the content again with a fresh salt")

	// ErrCreateOnlyUnsupported says that the vault folder's file system
	// supports neither a create-only rename nor a hard link, so this build
	// refuses to write to it; reading continues (F-157).
	ErrCreateOnlyUnsupported = errors.New("This folder's file system cannot make create-only writes")

	// ErrNoSpace says that PutNew failed because the system gave an error
	// for lack of space: ENOSPC or EDQUOT on Linux, macOS and the other
	// Unix systems, ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL or
	// ERROR_DISK_QUOTA_EXCEEDED on Windows.
	// Folder's PutNew gives it for such a failure in any of its steps: the
	// temporary file's creation, write, flush or rename, a folder it makes
	// or the flush of that folder's parent, and the flush of the final
	// folder after the rename, in an error that wraps the system's too. The
	// engine reads it as "provider full" (M2 design 7.5, M2-D67). After the
	// rename, when only the folder's flush failed (F-182), the file may
	// already be at its final name, whole, so a caller keeps a segment's
	// line pending until a listing finds the file, as after any PutNew
	// error but ErrNameTaken (F-228).
	ErrNoSpace = errors.New("the vault folder's disk or quota is full")

	// ErrNotDelivered says that a file is too short for the bytes asked
	// of it: it is empty, truncated or still arriving, and is retried later
	// (F-163).
	ErrNotDelivered = errors.New("the file is not fully delivered yet")

	// ErrNotRegular says that a name is a folder, a link, a pipe or another
	// thing that is not a regular file, which a reader never reads (F-017).
	ErrNotRegular = errors.New("not a regular file")

	// ErrBadName says that a kind, shard or name is not one the store
	// accepts, for example one with an empty part, a part that begins with
	// "." or the wrong number of parts for its kind.
	ErrBadName = errors.New("not a valid vault file name")

	// ErrBadRange says that GetRange was given a negative offset or length,
	// or a range past the largest file offset.
	ErrBadRange = errors.New("not a valid byte range")

	// ErrLayout says that PutNew refused to write because the vault folder
	// holds no real folder named exactly keys, packs or log, as the file
	// needs, while an entry whose name differs from it only in letter case,
	// a link of that name, or an entry of that name that is not a folder
	// stands where it would be (proposed F-198); PutNew writes nothing when
	// it gives it. CheckLayout reports the same, and also an entry of
	// another name that the disk takes for the folder.
	ErrLayout = errors.New("the vault folder's keys/, packs/ or log/ is not a real folder of exactly that name")
)

// LayoutChecker is implemented by a Store that can tell, without writing,
// whether the vault folder breaks proposed F-198: where keys/, packs/ or
// log/ would be, the vault folder holds no real folder of exactly that name
// but a link of that name, an entry whose name differs from it only in
// letter case, an entry of that name that is not a folder, or, on a disk
// that takes one for the folder, an entry of another name. CheckLayout
// returns nil when nothing stands in the place of any of the three, or an
// error that satisfies errors.Is(err, ErrLayout) and names, for each of the
// three, the entry standing in its place (the first one found, if there are
// several); Folder's joins one *LayoutError for each, which says which
// folder it is. A kind folder that does not exist yet is not an error. The engine
// asks it at the start of each Open, refresh, Unlock and Create (design M2
// 5.2 step 1; the slice 4 plan's 3.2 step 0 and Q30), so the person is told
// why a vault waits, rather than shown one that waits for ever. On a disk
// that ignores letter case, it is where Folder finds a case variant that
// stands in a folder's place, or an entry of another name that the disk
// takes for the folder, which Folder's other calls, looking up only the
// exact name, take for the folder, before the check names it and after:
// the engine, which the check tells, then sets that folder aside or
// refuses.
type LayoutChecker interface {
	CheckLayout(ctx context.Context) error
}
