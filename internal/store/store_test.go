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
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// newFolder returns the Store of a fresh, empty vault folder.
func newFolder(t *testing.T) *Folder {
	t.Helper()
	f, err := OpenFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// withSeams restores the rename, link, file flush, folder flush, temporary
// file and folder creation seams when the test ends.
func withSeams(t *testing.T) {
	t.Helper()
	r, l, fl, sf, ct, md := renameExclusive, linkFile, flushDir, syncFile, createTemp, makeDir
	t.Cleanup(func() { renameExclusive, linkFile, flushDir, syncFile, createTemp, makeDir = r, l, fl, sf, ct, md })
}

// put calls PutNew with data.
func put(f *Folder, kind Kind, name string, data []byte) error {
	return f.PutNew(context.Background(), kind, name, bytes.NewReader(data))
}

// tempFiles returns every temporary file left anywhere in the vault folder.
func tempFiles(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), tempPrefix) {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// mustRead returns the bytes of a file of the vault folder.
func mustRead(t *testing.T, f *Folder, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.Root(), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPutNewCreatesInPlace checks that PutNew puts each kind's file in its
// folder and shard folder, readable with Get, with no temporary file left.
// Rules: F-011, F-013, F-014, F-015, F-155.
// Break it by: in Folder.path, join the name to the vault folder without the
// kind's folder.
func TestPutNewCreatesInPlace(t *testing.T) {
	f := newFolder(t)
	cases := []struct {
		kind Kind
		name string
		rel  string
	}{
		{KindKey, "0-0123456789abcdef0123456789abcdef.cck", "keys/0-0123456789abcdef0123456789abcdef.cck"},
		{KindPack, "ab/ab23456789abcdef0123456789abcdef.ccp", "packs/ab/ab23456789abcdef0123456789abcdef.ccp"},
		{KindSegment, "cd/cd23456789abcdef0123456789abcdef.ccj", "log/cd/cd23456789abcdef0123456789abcdef.ccj"},
	}
	for _, c := range cases {
		data := []byte("bytes of " + c.rel)
		if err := put(f, c.kind, c.name, data); err != nil {
			t.Fatalf("PutNew %v %s: %v", c.kind, c.name, err)
		}
		if got := mustRead(t, f, c.rel); !bytes.Equal(got, data) {
			t.Fatalf("%s holds %q, want %q", c.rel, got, data)
		}
		rc, err := f.Get(context.Background(), c.kind, c.name)
		if err != nil {
			t.Fatalf("Get %v %s: %v", c.kind, c.name, err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("Get %v %s read %q, %v; want %q", c.kind, c.name, got, err, data)
		}
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestPutNewSameBytesSucceeds checks that a second PutNew of a name with the
// same bytes succeeds, as a retry after a crash must, and changes nothing.
// Rules: F-156.
// Break it by: in PutNew, return ErrNameTaken whenever the name exists,
// without comparing the bytes.
func TestPutNewSameBytesSucceeds(t *testing.T) {
	f := newFolder(t)
	data := []byte("the same sealed bytes")
	for i := range 3 {
		if err := put(f, KindPack, "ab/same.ccp", data); err != nil {
			t.Fatalf("PutNew #%d: %v", i+1, err)
		}
	}
	if got := mustRead(t, f, "packs/ab/same.ccp"); !bytes.Equal(got, data) {
		t.Fatalf("file holds %q, want %q", got, data)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestPutNewDifferentBytesNameTaken checks that PutNew never replaces a file:
// a name that exists with other bytes, longer, shorter or equally long, gives
// ErrNameTaken and leaves the first file as it was. One pair of files is
// longer than the 64 KiB block the comparison reads at a time and differs
// only in its last byte.
// Rules: F-154, F-156.
// Break it by: in putNew, return nil when sameContent reports different
// bytes.
func TestPutNewDifferentBytesNameTaken(t *testing.T) {
	f := newFolder(t)
	first := []byte("first sealed bytes")
	if err := put(f, KindSegment, "ef/name.ccj", first); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][]byte{
		[]byte("first sealed byteZ"), // same length
		[]byte("first sealed bytes and more"),
		[]byte("first"),
		{},
	} {
		err := put(f, KindSegment, "ef/name.ccj", other)
		if !errors.Is(err, ErrNameTaken) {
			t.Fatalf("PutNew of %q over an existing name: got %v, want ErrNameTaken", other, err)
		}
		if got := mustRead(t, f, "log/ef/name.ccj"); !bytes.Equal(got, first) {
			t.Fatalf("existing file changed to %q", got)
		}
	}
	big := bytes.Repeat([]byte{0x5a}, 200<<10)
	if err := put(f, KindPack, "ef/big.ccp", big); err != nil {
		t.Fatal(err)
	}
	other := slices.Clone(big)
	other[len(other)-1] ^= 1
	if err := put(f, KindPack, "ef/big.ccp", other); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("PutNew of 200 KiB differing only in the last byte: got %v, want ErrNameTaken", err)
	}
	if got := mustRead(t, f, "packs/ef/big.ccp"); !bytes.Equal(got, big) {
		t.Fatal("the existing 200 KiB file changed")
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestPutNewConcurrentOneWinner checks that concurrent PutNew calls to one
// name with different bytes leave exactly one winner, whose bytes the file
// holds, and that the others get ErrNameTaken; with equal bytes every call
// succeeds.
// Rules: F-154, F-156.
// Break it by: make sysRenameExclusive call os.Rename.
func TestPutNewConcurrentOneWinner(t *testing.T) {
	const writers = 16
	f := newFolder(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = put(f, KindPack, "aa/race.ccp", []byte(fmt.Sprintf("writer %02d", i)))
		}()
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil:
			if winner >= 0 {
				t.Fatalf("writers %d and %d both won", winner, i)
			}
			winner = i
		case !errors.Is(err, ErrNameTaken):
			t.Fatalf("writer %d: got %v, want nil or ErrNameTaken", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no writer won")
	}
	if got, want := mustRead(t, f, "packs/aa/race.ccp"), fmt.Sprintf("writer %02d", winner); string(got) != want {
		t.Fatalf("file holds %q, want the winner's %q", got, want)
	}

	errs = make([]error, writers)
	start = make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = put(f, KindPack, "bb/same.ccp", []byte("equal bytes"))
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d of equal bytes: %v", i, err)
		}
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// failingReader returns some bytes, then an error.
type failingReader struct{ sent bool }

var errReader = errors.New("reader broke")

func (r *failingReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, errReader
	}
	r.sent = true
	return copy(p, "partial bytes"), nil
}

// TestPutNewLeavesNoTempAfterFailure checks that no temporary file, and no
// file at the final name, is left when the source fails, the context is
// cancelled, the rename fails or the name is taken.
// Rules: F-016, F-155, F-022.
// Break it by: in PutNew, drop the deferred removal of the temporary file.
func TestPutNewLeavesNoTempAfterFailure(t *testing.T) {
	withSeams(t)
	f := newFolder(t)
	ctx := context.Background()

	if err := f.PutNew(ctx, KindPack, "ab/reader.ccp", &failingReader{}); !errors.Is(err, errReader) {
		t.Fatalf("failing reader: got %v, want errReader", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	r := io.MultiReader(strings.NewReader("some bytes"), readerFunc(func([]byte) (int, error) {
		cancel()
		return 0, io.EOF
	}), strings.NewReader("more bytes"))
	if err := f.PutNew(cctx, KindPack, "ab/cancel.ccp", r); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: got %v, want context.Canceled", err)
	}

	errRename := errors.New("rename broke")
	renameExclusive = func(string, string) error { return errRename }
	if err := put(f, KindPack, "ab/rename.ccp", []byte("x")); !errors.Is(err, errRename) {
		t.Fatalf("failing rename: got %v, want errRename", err)
	}
	for _, name := range []string{"reader.ccp", "cancel.ccp", "rename.ccp"} {
		if _, err := os.Lstat(filepath.Join(f.Root(), "packs", "ab", name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s exists after a failed PutNew (%v)", name, err)
		}
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// readerFunc adapts a function to io.Reader.
type readerFunc func([]byte) (int, error)

func (r readerFunc) Read(p []byte) (int, error) { return r(p) }

// flushCall is one folder flush PutNew asked for, and whether the final file
// existed at that moment.
type flushCall struct {
	dir       string
	published bool
}

// TestPutNewFlushesFolders checks the flushes of a create-only write: the
// parent of each folder PutNew creates, before the file is published, then
// the final folder after the rename. A flush error fails the write unless it
// says only that the file system cannot flush a folder.
// Rules: F-156, F-182, F-183.
// Break it by: in PutNew, ignore the error of the final folder flush.
func TestPutNewFlushesFolders(t *testing.T) {
	withSeams(t)
	f := newFolder(t)
	final := filepath.Join(f.Root(), "packs", "ab", "f.ccp")
	var calls []flushCall
	var flushErr error
	flushDir = func(dir string) error {
		_, err := os.Lstat(final)
		calls = append(calls, flushCall{dir, err == nil})
		return flushErr
	}
	if err := put(f, KindPack, "ab/f.ccp", []byte("x")); err != nil {
		t.Fatal(err)
	}
	want := []flushCall{
		{f.Root(), false},
		{filepath.Join(f.Root(), "packs"), false},
		{filepath.Join(f.Root(), "packs", "ab"), true},
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("flushes %v, want %v", calls, want)
	}

	calls = nil
	final = filepath.Join(f.Root(), "packs", "ab", "g.ccp")
	if err := put(f, KindPack, "ab/g.ccp", []byte("y")); err != nil {
		t.Fatal(err)
	}
	if want := []flushCall{{filepath.Join(f.Root(), "packs", "ab"), true}}; !slices.Equal(calls, want) {
		t.Fatalf("flushes into an existing shard %v, want %v", calls, want)
	}

	flushErr = syscall.EIO
	if err := put(f, KindPack, "ab/h.ccp", []byte("z")); !errors.Is(err, syscall.EIO) {
		t.Fatalf("flush error EIO: got %v, want it returned", err)
	}
	// The retry finds equal bytes; the earlier attempt's flush failed, so
	// the retry flushes the final folder before it succeeds (F-156).
	flushErr, calls = nil, nil
	final = filepath.Join(f.Root(), "packs", "ab", "h.ccp")
	if err := put(f, KindPack, "ab/h.ccp", []byte("z")); err != nil {
		t.Fatalf("retry with equal bytes: %v", err)
	}
	if want := []flushCall{{filepath.Join(f.Root(), "packs", "ab"), true}}; !slices.Equal(calls, want) {
		t.Fatalf("flushes of the equal-bytes retry %v, want %v", calls, want)
	}
	for i, e := range []error{syscall.EINVAL, syscall.ENOTSUP, syscall.EOPNOTSUPP} {
		flushErr = e
		if err := put(f, KindPack, fmt.Sprintf("ab/u%d.ccp", i), []byte("u")); err != nil {
			t.Fatalf("flush error %v must be ignored, got %v", e, err)
		}
	}
}

// TestPutNewRetriesFolderFlush checks that a folder's entry is flushed into
// its parent before anything is published inside it, even when the folder
// already exists: after a parent flush that failed, the write fails and
// the retry flushes again, and a shard folder made by another process is
// flushed into its parent once before this process first publishes into
// it.
// Rules: F-182, F-183.
// Break it by: in makeFolders, skip the flush for a folder that already
// exists.
func TestPutNewRetriesFolderFlush(t *testing.T) {
	withSeams(t)
	f := newFolder(t)
	packs := filepath.Join(f.Root(), "packs")
	final := filepath.Join(packs, "ab", "a.ccp")
	var calls []flushCall
	failPacks := true
	flushDir = func(dir string) error {
		_, err := os.Lstat(final)
		calls = append(calls, flushCall{dir, err == nil})
		if dir == packs && failPacks {
			failPacks = false
			return syscall.EIO
		}
		return nil
	}
	if err := put(f, KindPack, "ab/a.ccp", []byte("a")); !errors.Is(err, syscall.EIO) {
		t.Fatalf("parent flush EIO: got %v, want it returned", err)
	}
	if _, err := os.Lstat(final); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was published after its folder's flush failed (%v)", err)
	}
	calls = nil
	if err := put(f, KindPack, "ab/a.ccp", []byte("a")); err != nil {
		t.Fatal(err)
	}
	want := []flushCall{{packs, false}, {filepath.Join(packs, "ab"), true}}
	if !slices.Equal(calls, want) {
		t.Fatalf("flushes of the retry %v, want %v", calls, want)
	}

	// A shard folder another process made: this Folder has not flushed it.
	if err := os.Mkdir(filepath.Join(packs, "cd"), 0o700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenFolder(f.Root())
	if err != nil {
		t.Fatal(err)
	}
	calls = nil
	final = filepath.Join(packs, "cd", "c.ccp")
	if err := g.PutNew(context.Background(), KindPack, "cd/c.ccp", bytes.NewReader([]byte("c"))); err != nil {
		t.Fatal(err)
	}
	want = []flushCall{{f.Root(), false}, {packs, false}, {filepath.Join(packs, "cd"), true}}
	if !slices.Equal(calls, want) {
		t.Fatalf("flushes into a shard made elsewhere %v, want %v", calls, want)
	}
	calls = nil
	final = filepath.Join(packs, "cd", "d.ccp")
	if err := g.PutNew(context.Background(), KindPack, "cd/d.ccp", bytes.NewReader([]byte("d"))); err != nil {
		t.Fatal(err)
	}
	if want := []flushCall{{filepath.Join(packs, "cd"), true}}; !slices.Equal(calls, want) {
		t.Fatalf("flushes of the second write %v, want %v", calls, want)
	}
}

// TestPutNewFlushesFileBeforeRename checks that the temporary file's bytes
// are flushed before the file is published under its final name, and that
// a flush error fails the write with nothing published and no temporary
// file left.
// Rules: F-155.
// Break it by: in putNew, drop the syncFile call.
func TestPutNewFlushesFileBeforeRename(t *testing.T) {
	withSeams(t)
	f := newFolder(t)
	var events []string
	syncFile = func(file *os.File) error {
		events = append(events, "sync")
		return file.Sync()
	}
	rename := renameExclusive
	renameExclusive = func(o, n string) error {
		events = append(events, "rename")
		return rename(o, n)
	}
	if err := put(f, KindPack, "ab/s.ccp", []byte("s")); err != nil {
		t.Fatal(err)
	}
	if want := []string{"sync", "rename"}; !slices.Equal(events, want) {
		t.Fatalf("events %v, want %v", events, want)
	}
	syncFile = func(*os.File) error { return syscall.EIO }
	if err := put(f, KindPack, "ab/t.ccp", []byte("t")); !errors.Is(err, syscall.EIO) {
		t.Fatalf("file flush EIO: got %v, want it returned", err)
	}
	if _, err := os.Lstat(filepath.Join(f.Root(), "packs", "ab", "t.ccp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was published after its flush failed (%v)", err)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestPutNewNeverCreatesVaultFolder checks that PutNew refuses when the
// vault folder itself has gone, as on an unplugged drive, and does not make
// it again.
// Rules: F-011, F-154.
// Break it by: in PutNew, go on to makeFolders when looking for the kind's
// folder gives an error (lookKind, or readLayout after it), and in
// makeFolders, create folders with os.MkdirAll (each alone leaves the other
// to refuse).
func TestPutNewNeverCreatesVaultFolder(t *testing.T) {
	f := newFolder(t)
	if err := os.Remove(f.Root()); err != nil {
		t.Fatal(err)
	}
	if err := put(f, KindPack, "ab/x.ccp", []byte("x")); err == nil {
		t.Fatal("PutNew succeeded without a vault folder")
	}
	if _, err := os.Lstat(f.Root()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the vault folder was made again (%v)", err)
	}
	if _, err := f.List(context.Background(), KindPack, ""); err == nil {
		t.Fatal("List succeeded without a vault folder")
	}
}

// TestListIgnoresTemporaryFiles checks that List returns exactly the regular
// files a reader considers: not temporary or other dot files, not folders,
// not files outside a shard folder, not dot shard folders; misnamed files
// such as conflict copies are listed (they are read by content).
// Rules: F-011, F-016, F-017, F-019.
// Break it by: in listFiles, drop the validPart check of the file's name.
func TestListIgnoresTemporaryFiles(t *testing.T) {
	f := newFolder(t)
	files := map[string]string{
		"keys/0-aa.cck":                    "k",
		"keys/.cc-tmp-123":                 "t",
		"keys/.DS_Store":                   "d",
		"keys/sub/inner.cck":               "s",
		"packs/ab/x.ccp":                   "xx",
		"packs/ab/.cc-tmp-9":               "t",
		"packs/cd/y (conflicted copy).ccp": "yyy",
		"packs/.hidden/z.ccp":              "z",
		"packs/loose.ccp":                  "l",
		"other/ignored":                    "o",
	}
	for rel, s := range files {
		p := filepath.Join(f.Root(), filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	cases := []struct {
		kind  Kind
		shard string
		want  []Item
	}{
		{KindKey, "", []Item{{Name: "0-aa.cck", Size: 1}}},
		{KindPack, "", []Item{{Name: "ab/x.ccp", Size: 2}, {Name: "cd/y (conflicted copy).ccp", Size: 3}}},
		{KindPack, "ab", []Item{{Name: "ab/x.ccp", Size: 2}}},
		{KindPack, "ee", nil},
		{KindSegment, "", nil},
		{KindSegment, "ab", nil},
	}
	for _, c := range cases {
		got, err := f.List(ctx, c.kind, c.shard)
		if err != nil {
			t.Fatalf("List %v %q: %v", c.kind, c.shard, err)
		}
		for i := range got {
			got[i].ModTime = time.Time{} // TestListModTime checks the times
		}
		if !slices.Equal(got, c.want) {
			t.Fatalf("List %v %q = %v, want %v", c.kind, c.shard, got, c.want)
		}
	}
}

// TestListSortedByName checks that listing every shard returns the files in
// name order, as the Store interface promises, even where shard-by-shard
// order differs: "a-b/y" sorts before "a/x" because "-" is below "/".
// Rules: F-017.
// Break it by: in List, drop the final sort.
func TestListSortedByName(t *testing.T) {
	f := newFolder(t)
	for _, rel := range []string{"a/x", "a-b/y"} {
		p := filepath.Join(f.Root(), "packs", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	items, err := f.List(context.Background(), KindPack, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Name)
	}
	if want := []string{"a-b/y", "a/x"}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v", got, want)
	}
}

// TestGetRangeShortIsNotDelivered checks that GetRange reads exactly the
// bytes asked for, and that a file too short for them (empty or truncated),
// or one that shrinks while being read, is "not delivered", while a missing
// file is "not here yet".
// Rules: F-163, F-023, F-094.
// Break it by: in GetRange, drop the size check against off+n; or in
// rangeReader.Read, return io.EOF as it is.
func TestGetRangeShortIsNotDelivered(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	if err := put(f, KindPack, "ab/p.ccp", data); err != nil {
		t.Fatal(err)
	}
	if err := put(f, KindPack, "ab/empty.ccp", nil); err != nil {
		t.Fatal(err)
	}
	read := func(name string, off, n int64) ([]byte, error) {
		rc, err := f.GetRange(ctx, KindPack, name, off, n)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(rc)
	}
	if got, err := read("ab/p.ccp", 10, 20); err != nil || !bytes.Equal(got, data[10:30]) {
		t.Fatalf("range [10,30) = %v, %v", got, err)
	}
	if got, err := read("ab/p.ccp", 0, 100); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("whole range = %v, %v", got, err)
	}
	for _, c := range []struct {
		name   string
		off, n int64
	}{{"ab/p.ccp", 90, 20}, {"ab/p.ccp", 100, 1}, {"ab/empty.ccp", 0, 4}} {
		// The open itself refuses, before any byte is read.
		if _, err := f.GetRange(ctx, KindPack, c.name, c.off, c.n); !errors.Is(err, ErrNotDelivered) {
			t.Fatalf("short range %s [%d,+%d): got %v, want ErrNotDelivered", c.name, c.off, c.n, err)
		}
	}
	if _, err := read("ab/missing.ccp", 0, 1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: got %v, want fs.ErrNotExist", err)
	}
	for _, r := range [][2]int64{{-1, 1}, {0, -1}, {1, 1<<63 - 1}} {
		if _, err := read("ab/p.ccp", r[0], r[1]); !errors.Is(err, ErrBadRange) {
			t.Fatalf("range %v: got %v, want ErrBadRange", r, err)
		}
	}

	rc, err := f.GetRange(ctx, KindPack, "ab/p.ccp", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if err := os.Truncate(filepath.Join(f.Root(), "packs", "ab", "p.ccp"), 50); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(rc); !errors.Is(err, ErrNotDelivered) {
		t.Fatalf("file shrunk while read: got %v, want ErrNotDelivered", err)
	}
}

// TestGetMissingAndNotRegular checks that Get reports a missing file as
// "not here yet" and refuses a folder at a file's name.
// Rules: F-023, F-017.
// Break it by: in openRegular, drop both IsRegular checks.
func TestGetMissingAndNotRegular(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	if _, err := f.Get(ctx, KindKey, "0-missing.cck"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: got %v, want fs.ErrNotExist", err)
	}
	if err := os.MkdirAll(filepath.Join(f.Root(), "keys", "0-dir.cck"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get(ctx, KindKey, "0-dir.cck"); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("folder: got %v, want ErrNotRegular", err)
	}
	if _, err := f.GetRange(ctx, KindKey, "0-dir.cck", 0, 0); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("folder range: got %v, want ErrNotRegular", err)
	}
}

// TestNamesStayInTheirFolder checks that every method refuses a kind, shard
// or name that could leave the kind's folder, name a temporary or dot file,
// or has the wrong number of parts, before touching the disk.
// Rules: F-011, F-016.
// Break it by: in validPart, drop the check for a leading ".".
func TestNamesStayInTheirFolder(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	bad := map[Kind][]string{
		KindPack: {"", "ab", "ab/", "/ab/x", "ab//x", "ab/cd/x.ccp", "../x.ccp", "ab/../x", "..", "ab/..",
			"ab/.", "ab/.cc-tmp-1", ".ab/x.ccp", "ab/x\x00"},
		KindKey:  {"", "a/b", ".x", ".cc-tmp-1", "..", "."},
		Kind(0):  {"0-a.cck"},
		Kind(99): {"ab/x.ccp"},
	}
	for kind, names := range bad {
		for _, name := range names {
			if err := put(f, kind, name, []byte("x")); !errors.Is(err, ErrBadName) {
				t.Fatalf("PutNew %v %q: got %v, want ErrBadName", kind, name, err)
			}
			if _, err := f.Get(ctx, kind, name); !errors.Is(err, ErrBadName) {
				t.Fatalf("Get %v %q: got %v, want ErrBadName", kind, name, err)
			}
			if _, err := f.GetRange(ctx, kind, name, 0, 1); !errors.Is(err, ErrBadName) {
				t.Fatalf("GetRange %v %q: got %v, want ErrBadName", kind, name, err)
			}
		}
	}
	for _, c := range []struct {
		kind  Kind
		shard string
	}{{KindKey, "ab"}, {KindPack, ".."}, {KindPack, "a/b"}, {KindSegment, ".cc-tmp-1"}, {Kind(0), ""}} {
		if _, err := f.List(ctx, c.kind, c.shard); !errors.Is(err, ErrBadName) {
			t.Fatalf("List %v %q: got %v, want ErrBadName", c.kind, c.shard, err)
		}
	}
	entries, err := os.ReadDir(f.Root())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("refused names touched the vault folder: %v", entries)
	}
}
