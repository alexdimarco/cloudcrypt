// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The caps of F-077 on the key files one password attempt tries.
const (
	maxTriedKeyFiles  = 8
	maxTriedArgonSets = 4
)

// Reasons Inspect gives inside an item or a refusal.
var (
	// errChanged says that a folder or file was swapped for another, such
	// as a link, between doctor's look at it and its open, so it was not
	// read.
	errChanged = errors.New("changed while doctor read it")
	// errNotItsName is why a key file whose name fits its pattern is not
	// delivered (F-018).
	errNotItsName = errors.New("bytes do not hash to the file's name")
	// errNotFolder says that the path given as the vault folder is not a
	// folder.
	errNotFolder = errors.New("not a folder")
)

// kindFolders maps the name of each type's folder in the vault folder to
// its kind (F-011).
var kindFolders = map[string]Kind{"keys": KindKey, "packs": KindPack, "log": KindSegment}

// Inspect reads the vault folder at root offline, as cloudcrypt doctor does
// (design 5.1 and 12, M1 item 7), and reports on everything in it: each key
// file, pack and segment; anything misnamed, damaged, not delivered yet or
// made by another build; temporary files an interrupted write left; files
// that macOS or Windows writes into keys/, packs/, log/ and the shard
// folders, which readers skip; and anything that is not part of the layout
// (F-011, F-016 to F-021, F-161, F-236).
//
// It has no key, so it authenticates nothing: it checks each file's size
// against its type's cap, its bytes against its name, and the layout a
// reader checks before any key work, and it shows a key file's header as
// read, unverified (F-074). floor is this build's Argon2id floor,
// seal.ProductionFloor outside tests (design D2); a key file whose numbers
// fail it is listed (F-076), as are the key files a password attempt would
// not try (F-077).
//
// Inspect never writes to the vault folder, and never changes a file's
// bytes, permissions or modification time; reading may still update an
// access time where the system records one. It opens the vault folder as
// an os.Root, so no symbolic link leads it out, and it reads only regular
// files, each checked to be the file it looked at, at most its type's cap
// and one byte (F-007, F-017). It never waits on a named pipe (F-195). It
// reaches every entry through the one vault folder by its path, and os.Root
// follows a link that stays inside the vault folder, so the checks of each
// open are what refuse a link: a file or folder swapped for one after
// doctor looked at it is listed as changed, never read. A folder swapped
// for a link to another folder of the vault during the walk can still make
// doctor read a file of that other folder under the swapped folder's name;
// it never leaves the vault folder, and a second run shows the folder as
// it is.
//
// An error means that the vault folder itself could not be opened or
// listed, or that ctx ended. A file or folder inside it that cannot be read
// is an item of the report, whose Outcome is then OutcomeIncomplete.
func Inspect(ctx context.Context, root string, floor seal.Floor) (*Report, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// os.OpenRoot would wait on a named pipe, so the path must name a
	// folder first. A pipe swapped in for the folder between this check and
	// the open is a residual the person who runs doctor could only cause in
	// their own folder.
	if fi, err := os.Stat(root); err != nil {
		return nil, fmt.Errorf("store: inspect: %w", err)
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("store: inspect: %w", &fs.PathError{Op: "open", Path: root, Err: errNotFolder})
	}
	vault, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("store: inspect: %w", err)
	}
	defer vault.Close()
	entries, err := folderNames(vault)
	if err != nil {
		return nil, fmt.Errorf("store: inspect: %w", err)
	}
	in := &inspector{ctx: ctx, floor: floor, vault: vault}
	if err := in.walkVault(entries); err != nil {
		return nil, fmt.Errorf("store: inspect: %w", err)
	}
	return in.report(), nil
}

// inspector holds what one inspection has found so far.
type inspector struct {
	ctx   context.Context
	floor seal.Floor
	// vault is the vault folder. Every entry is reached through it by its
	// path relative to the vault folder.
	vault *os.Root
	// items are the lines of everything found but the regular files of
	// keys/ and the shard folders that a reader considers, which are in
	// files.
	items []item
	files []*vaultFile
	// counts holds, by kind, the regular files of each type's folders,
	// every file a reader considers (F-017, F-236).
	counts [KindSegment + 1]int
	// keysBad is set when keys/ is something other than a folder, or a
	// folder that could not be read, which its own item reports.
	keysBad bool
}

// add records an item.
func (in *inspector) add(rel string, v verdict, text string) {
	in.items = append(in.items, item{path: rel, verdict: v, text: text})
}

// walkVault looks at each entry of the vault folder (F-011).
func (in *inspector) walkVault(entries []string) error {
	for _, name := range entries {
		if err := in.ctx.Err(); err != nil {
			return err
		}
		fi, ok := in.lstat(name)
		if !ok {
			continue
		}
		kind, layout := kindFolders[name]
		switch {
		case hiddenName(name):
			in.hidden(name, fi)
		case !layout:
			in.add(folderPath(name, fi), vStray, kindPhrase(fi)+"; readers ignore everything but keys/, packs/ and log/")
		case !plainFolder(fi):
			in.keysBad = in.keysBad || kind == KindKey
			text := kindPhrase(fi)
			if fi.Mode()&fs.ModeSymlink != 0 {
				text += ", which doctor does not follow"
			}
			in.add(name, vNotFolder, text)
		default:
			if err := in.walkKind(name, fi, kind); err != nil {
				return err
			}
		}
	}
	if in.counts[KindKey] == 0 && !in.keysBad {
		in.add("keys/", vNoKeyFile, "a vault keeps at least one key file here; it may not be delivered yet")
	}
	return nil
}

// walkKind looks at each entry of keys/, packs/ or log/ (F-017). A regular
// file there of a name that macOS or Windows writes into folders is a note,
// directly inside packs/ and log/ too, where a reader considers no file
// (F-236).
func (in *inspector) walkKind(name string, fi fs.FileInfo, kind Kind) error {
	entries, ok := in.openFolder(name, fi)
	if !ok {
		in.keysBad = in.keysBad || kind == KindKey
		return nil
	}
	for _, e := range entries {
		if err := in.ctx.Err(); err != nil {
			return err
		}
		rel := name + "/" + e
		efi, ok := in.lstat(rel)
		if !ok {
			continue
		}
		switch {
		case hiddenName(e):
			in.hidden(rel, efi)
		case efi.Mode().IsRegular() && systemName(e):
			in.system(rel)
		case kind == KindKey && efi.Mode().IsRegular():
			in.readFile(rel, efi, kind)
		case kind == KindKey && plainFolder(efi):
			in.add(rel+"/", vStray, "a folder; readers do not look in folders inside keys/")
		case kind == KindKey:
			in.add(rel, vNotRegular, kindPhrase(efi)+"; readers read only regular files")
		case plainFolder(efi):
			if err := in.walkShard(rel, efi, kind); err != nil {
				return err
			}
		default:
			in.add(folderPath(rel, efi), vStray, kindPhrase(efi)+"; readers look only in the shard folders inside "+name+"/")
		}
	}
	return nil
}

// walkShard looks at each entry of a shard folder: any folder directly
// inside packs/ or log/ whose name does not begin with "." and that is not
// a link (F-017).
func (in *inspector) walkShard(rel string, fi fs.FileInfo, kind Kind) error {
	entries, ok := in.openFolder(rel, fi)
	if !ok {
		return nil
	}
	for _, e := range entries {
		if err := in.ctx.Err(); err != nil {
			return err
		}
		frel := rel + "/" + e
		efi, ok := in.lstat(frel)
		if !ok {
			continue
		}
		switch {
		case hiddenName(e):
			in.hidden(frel, efi)
		case efi.Mode().IsRegular() && systemName(e):
			in.system(frel)
		case efi.Mode().IsRegular():
			in.readFile(frel, efi, kind)
		case plainFolder(efi):
			in.add(frel+"/", vStray, "a folder; readers do not look in folders inside a shard folder")
		default:
			in.add(frel, vNotRegular, kindPhrase(efi)+"; readers read only regular files")
		}
	}
	return nil
}

// hidden records an entry whose name begins with ".", which readers skip
// (F-016): a temporary file a write left, or anything else.
func (in *inspector) hidden(rel string, fi fs.FileInfo) {
	if strings.HasPrefix(path.Base(rel), tempPrefix) {
		in.add(folderPath(rel, fi), vTemporary, kindPhrase(fi)+" left by an interrupted or unfinished write; readers skip it")
		return
	}
	in.add(folderPath(rel, fi), vHidden, kindPhrase(fi)+"; readers skip names that begin with a dot")
}

// system records a regular file of keys/, of a shard folder, or directly
// inside packs/ or log/, whose name is one that macOS or Windows writes
// into folders (systemName), which readers skip (F-236): a note that needs
// no attention. doctor neither reads nor counts it, so it changes neither
// the outcome nor F-186's refusal.
func (in *inspector) system(rel string) {
	in.add(rel, vSystem, "a file that macOS or Windows writes into folders; readers skip it")
}

// lstat returns what the entry rel of the vault folder is, without
// following a link. An entry removed since its folder was listed is
// skipped; any other error is an item that could not be read.
func (in *inspector) lstat(rel string) (fs.FileInfo, bool) {
	fi, err := in.vault.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		in.add(rel, vUnreadable, reasonOf(err))
		return nil, false
	}
	return fi, true
}

// openFolder opens the folder rel of the vault folder, which lstat found to
// be a plain folder (before); checks that it is still that folder; and
// lists it. The open never waits: it asks for a folder (dirFlags) and
// never blocks (openFlags), so a named pipe swapped in meanwhile fails at
// once (F-195). os.Root follows a link that stays inside the vault folder,
// so the identity check is what refuses a folder swapped for a link. A
// folder removed since its parent was listed reads as empty; one that
// changed, or cannot be opened or listed, is an item that could not be
// read.
func (in *inspector) openFolder(rel string, before fs.FileInfo) ([]string, bool) {
	dir, err := in.vault.OpenFile(rel, os.O_RDONLY|openFlags|dirFlags, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, true
	case errors.Is(err, syscall.ENOTDIR):
		err = errChanged
	}
	var entries []string
	if err == nil {
		defer dir.Close()
		var after fs.FileInfo
		if after, err = dir.Stat(); err == nil && (!after.IsDir() || !os.SameFile(before, after)) {
			err = errChanged
		}
		if err == nil {
			entries, err = dir.Readdirnames(-1)
		}
	}
	if err != nil {
		in.add(rel+"/", vUnreadable, reasonOf(err))
		return nil, false
	}
	slices.Sort(entries)
	return entries, true
}

// folderNames returns the names in the folder dir, sorted.
func folderNames(dir *os.Root) ([]string, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

// readFile reads the regular file rel of the vault folder, which lstat
// found as fi, through its type's cap, and classifies it (F-007, F-161).
func (in *inspector) readFile(rel string, fi fs.FileInfo, kind Kind) {
	limit := capOf(kind)
	var b []byte
	err := error(&wire.Error{Class: wire.TooLarge, Offset: -1, Err: wire.ErrOverCap})
	if fi.Size() <= int64(limit) {
		b, err = readRegular(in.vault, rel, fi, limit)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return // removed since its folder was listed
	case wire.ClassOf(err) == wire.TooLarge:
		in.files = append(in.files, &vaultFile{kind: kind, path: rel, err: err})
	case err != nil:
		in.add(rel, vUnreadable, reasonOf(err))
	default:
		in.files = append(in.files, classify(kind, rel, b, in.floor))
	}
	in.counts[kind]++
}

// readRegular opens the file rel of the vault folder, which lstat found to
// be the regular file before; checks that it is still that file, so one
// swapped for a link or a pipe meanwhile is never read; and reads at most
// limit + 1 bytes of it (F-007).
func readRegular(vault *os.Root, rel string, before fs.FileInfo, limit int) ([]byte, error) {
	f, err := vault.OpenFile(rel, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, errChanged
	}
	return wire.ReadCapped(f, limit)
}

// report sorts what the walk found into a Report: it marks extra copies
// (F-021) and the key files a password attempt would not try (F-077), and
// decides whether this build refuses the vault (F-164).
func (in *inspector) report() *Report {
	slices.SortFunc(in.files, func(a, b *vaultFile) int { return strings.Compare(a.path, b.path) })
	markCopies(in.files)
	markNotTried(in.files)
	r := &Report{
		items:    slices.Clone(in.items),
		keyFiles: in.counts[KindKey],
		packs:    in.counts[KindPack],
		segments: in.counts[KindSegment],
	}
	otherBuild := 0
	for _, f := range in.files {
		r.items = append(r.items, f.item())
		if f.otherBuild() {
			otherBuild++
		}
	}
	// F-164: refused when every key file considered is of another build.
	r.refused = r.keyFiles > 0 && otherBuild == r.keyFiles
	slices.SortStableFunc(r.items, func(a, b item) int { return strings.Compare(a.path, b.path) })
	return r
}

// vaultFile is one regular file of keys/ or of a shard folder, and what
// reading it as its folder's type found (F-161).
type vaultFile struct {
	kind Kind
	path string // relative to the vault folder, with "/" separators
	size int    // the bytes read
	// err is the refusal, a *wire.Error of one class (F-008), or nil when
	// the file passed every check that needs no key.
	err error
	// fits says that the name fits its type's pattern (F-013 to F-015).
	fits bool
	// id is the object id of the bytes (F-012) and canon the name they
	// give, when err is nil.
	id    wire.ObjectID
	canon string
	keyID [seal.IDSize]byte // the key id in a pack's or segment's header
	kf    *keyHeader        // what a key file's reading found, when err is nil
	// copyOf is the file this one is an extra copy of (F-021), and
	// notTried why a password attempt would not try this key file (F-077).
	copyOf   *vaultFile
	notTried string
}

// classify reads b, the bytes of the file found at rel in a folder of kind,
// as a reader does before it needs a key, in the order of F-161: the size
// cap; then, for a name that fits its pattern, the bytes against the name;
// then the common header and the rest of the layout that needs no key, by
// format.ParseKeyFile, ParsePack or ParseSegment.
func classify(kind Kind, rel string, b []byte, floor seal.Floor) *vaultFile {
	f := &vaultFile{kind: kind, path: rel, size: len(b)}
	if kind == KindKey {
		f.classifyKeyFile(b, floor)
		return f
	}
	identify, name := format.IdentifyPack, format.PackPath
	if kind == KindSegment {
		identify, name = format.IdentifySegment, format.SegmentPath
	}
	id, misnamed, err := identify(rel, b)
	if wire.ClassOf(err) == wire.NotDelivered {
		f.fits, f.err = true, err
		return f
	}
	if err != nil {
		f.err = err
		return f
	}
	f.fits = !misnamed
	if f.keyID, f.err = objectKeyID(kind, b); f.err == nil {
		f.id, f.canon = id, name(id)
	}
	return f
}

// classifyKeyFile is classify for a key file. A key file's name also holds
// its fileGen, which is compared with the header's once that is read, so a
// key file whose name fits its pattern with another fileGen is misnamed
// (F-019).
func (f *vaultFile) classifyKeyFile(b []byte, floor seal.Floor) {
	if len(b) > format.KeyFileMaxSize {
		f.err = &wire.Error{Class: wire.TooLarge, Offset: -1, Err: wire.ErrOverCap}
		return
	}
	id := wire.ObjectIDOf(b)
	_, named, fits := format.ParseKeyFilePath(f.path)
	f.fits = fits
	if fits && named != id {
		f.err = &wire.Error{Class: wire.NotDelivered, Offset: -1, Err: errNotItsName}
		return
	}
	kf, err := format.ParseKeyFile(b, floor)
	if err != nil {
		f.err = err
		return
	}
	f.id, f.canon = id, format.KeyFilePath(kf.Unverified.FileGen, id)
	f.kf = &keyHeader{Unverified: kf.Unverified, refused: kf.PasswordRefused()}
}

// keyHeader is what doctor keeps of a key file that passed every check
// that needs no key: its header as read, unverified, and why its password
// slot is refused, if it is (F-076). It keeps none of the file's bytes, so
// many large key files do not stay in memory together (F-196).
type keyHeader struct {
	Unverified format.KeyFileHeader
	refused    error
}

// PasswordRefused returns why the key file's password slot is refused
// (F-076), or nil.
func (k *keyHeader) PasswordRefused() error { return k.refused }

// objectKeyID checks a pack's or segment's bytes outside its sealed values
// and returns the key id its header names.
func objectKeyID(kind Kind, b []byte) ([seal.IDSize]byte, error) {
	if kind == KindPack {
		l, err := format.ParsePack(b)
		if err != nil {
			return [seal.IDSize]byte{}, err
		}
		return l.Header.KeyID, nil
	}
	h, _, err := format.ParseSegment(b)
	if err != nil {
		return [seal.IDSize]byte{}, err
	}
	return h.KeyID, nil
}

// objectName returns the name the file's content gives it, if the file
// passed every check that needs no key.
func (f *vaultFile) objectName() (string, bool) { return f.canon, f.err == nil }

// otherBuild reports whether a key file was refused as made by another
// build: its format minor differs from this build's level, or its
// minReader is above it (F-027, F-030).
func (f *vaultFile) otherBuild() bool {
	return f.kind == KindKey && (errors.Is(f.err, format.ErrKeyFileOtherBuild) || errors.Is(f.err, format.ErrNewerReader))
}

// markCopies sets copyOf on every file that holds the same object as
// another file of its type, which a reader uses instead (F-021): the one
// named as its content says, or else the first by path. files are in
// ascending order of path.
func markCopies(files []*vaultFile) {
	type object struct {
		kind Kind
		id   wire.ObjectID
	}
	kept := map[object]*vaultFile{}
	for _, named := range []bool{true, false} {
		for _, f := range files {
			if f.err != nil || (f.path == f.canon) != named {
				continue
			}
			o := object{f.kind, f.id}
			if k, ok := kept[o]; ok {
				f.copyOf = k
			} else {
				kept[o] = f
			}
		}
	}
}

// markNotTried sets notTried on each key file that a password attempt would
// not try (F-077). It chooses as format.UnlockWithPassword does when given
// one vault's key files, one per object (F-021, F-171), in ascending order
// of object id: in descending fileGen order, at most 8 files and 4 distinct
// sets of Argon2id numbers, where a file whose password slot is refused
// (F-076) does not count.
func markNotTried(files []*vaultFile) {
	byVault := map[[seal.IDSize]byte][]*vaultFile{}
	for _, f := range files {
		if f.kind == KindKey && f.err == nil && f.copyOf == nil {
			id := f.kf.Unverified.VaultID
			byVault[id] = append(byVault[id], f)
		}
	}
	for _, group := range byVault {
		slices.SortFunc(group, func(a, b *vaultFile) int {
			if c := cmp.Compare(b.kf.Unverified.FileGen, a.kf.Unverified.FileGen); c != 0 {
				return c
			}
			return bytes.Compare(a.id[:], b.id[:])
		})
		tried := 0
		var sets []seal.ArgonParams
		for _, f := range group {
			if f.kf.PasswordRefused() != nil {
				continue
			}
			if tried == maxTriedKeyFiles {
				f.notTried = fmt.Sprintf("the password is tried on at most %d key files, newest first", maxTriedKeyFiles)
				continue
			}
			if p := f.kf.Unverified.Argon; !slices.Contains(sets, p) {
				if len(sets) == maxTriedArgonSets {
					f.notTried = fmt.Sprintf("the password is tried with at most %d sets of password-hashing numbers", maxTriedArgonSets)
					continue
				}
				sets = append(sets, p)
			}
			tried++
		}
	}
}

// capOf returns the size cap of a kind's files (F-086, F-098, F-117).
func capOf(kind Kind) int {
	switch kind {
	case KindKey:
		return format.KeyFileMaxSize
	case KindSegment:
		return format.SegmentMaxSize
	}
	return format.PackMaxSize
}

// hiddenName reports whether a name begins with ".", which readers skip
// (F-016, F-017).
func hiddenName(name string) bool { return strings.HasPrefix(name, ".") }

// plainFolder reports whether fi, from Lstat, is a folder and not a link
// (F-017, proposed F-198), as store.Folder takes one. Go never gives a
// symbolic link, a Windows junction or another name surrogate the folder
// bit, so a folder that is also another kind of reparse point, such as a
// cloud-file folder on Windows, counts as a folder.
func plainFolder(fi fs.FileInfo) bool { return fi.IsDir() }

// folderPath returns rel as a report line shows it: ending in "/" for a
// plain folder.
func folderPath(rel string, fi fs.FileInfo) string {
	if plainFolder(fi) {
		return rel + "/"
	}
	return rel
}

// reasonOf returns why err happened, without the path an fs.PathError
// carries, which the line already gives.
func reasonOf(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return pe.Err.Error()
	}
	return err.Error()
}
