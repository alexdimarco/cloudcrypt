// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix || windows

package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// noSpaceCode is a system's error code, named for a case of
// TestPutNewNoSpace.
type noSpaceCode struct {
	name string
	code syscall.Errno
}

// noSpaceStep is a step of PutNew that TestPutNewNoSpace makes fail. fail
// sets the seams so that the step fails with err in a write of data to the
// file final, and returns the reader PutNew is given; published says that
// the file is then at its final name, whole.
type noSpaceStep struct {
	name      string
	fail      func(final string, data []byte, err error) io.Reader
	published bool
}

// noSpaceSteps returns the steps of PutNew that every system has, then
// those that only this system has (noSpaceSystemSteps).
func noSpaceSteps() []noSpaceStep {
	pathErr := func(op, path string, err error) error { return &fs.PathError{Op: op, Path: path, Err: err} }
	steps := []noSpaceStep{
		{name: "the temporary file's creation", fail: func(_ string, data []byte, err error) io.Reader {
			createTemp = func(dir, pattern string) (*os.File, error) {
				return nil, pathErr("open", filepath.Join(dir, pattern), err)
			}
			return bytes.NewReader(data)
		}},
		{name: "its write", fail: func(final string, data []byte, err error) io.Reader {
			// io.Copy returns a write's error and the reader's alike, so
			// the reader stands in for a write that fails partway.
			return io.MultiReader(bytes.NewReader(data[:1]), readerFunc(func([]byte) (int, error) {
				return 0, pathErr("write", filepath.Join(filepath.Dir(final), tempPrefix+"1"), err)
			}))
		}},
		{name: "its flush", fail: func(_ string, data []byte, err error) io.Reader {
			syncFile = func(file *os.File) error { return pathErr("sync", file.Name(), err) }
			return bytes.NewReader(data)
		}},
		{name: "its rename", fail: func(_ string, data []byte, err error) io.Reader {
			renameExclusive = func(o, n string) error { return &os.LinkError{Op: "rename", Old: o, New: n, Err: err} }
			return bytes.NewReader(data)
		}},
		{name: "a folder it makes", fail: func(_ string, data []byte, err error) io.Reader {
			makeDir = func(name string, _ fs.FileMode) error { return pathErr("mkdir", name, err) }
			return bytes.NewReader(data)
		}},
		{name: "the flush of a new folder's parent", fail: func(final string, data []byte, err error) io.Reader {
			flushDir = func(dir string) error {
				if _, statErr := os.Lstat(final); statErr == nil {
					return nil
				}
				return pathErr("sync", dir, err)
			}
			return bytes.NewReader(data)
		}},
		{name: "the final folder's flush after the rename", published: true, fail: func(final string, data []byte, err error) io.Reader {
			flushDir = func(dir string) error {
				if _, statErr := os.Lstat(final); statErr != nil {
					return nil
				}
				return pathErr("sync", dir, err)
			}
			return bytes.NewReader(data)
		}},
	}
	return append(steps, noSpaceSystemSteps...)
}

// TestPutNewNoSpace checks that a failure the system gives for lack of
// space, in any step of PutNew, gives an error that wraps ErrNoSpace and
// the system's error: the temporary file's creation, its write (through
// the reader, since io.Copy returns a write's error and the reader's
// alike), its flush, its rename or, on Unix, the hard link that stands in
// for a missing exclusive rename, a folder makeFolders makes, the flush of
// that folder's parent, and the flush of the final folder after the
// rename. Another error of each step does not wrap ErrNoSpace. After a
// failure before the rename, no file is at the final name and no temporary
// file is left; after the final folder's flush fails, the file is at its
// final name, whole, and the error wraps ErrNoSpace. The codes are each
// system's own, from nospace_unix_test.go and nospace_windows_test.go.
// What every case checks, that lack of space is told apart from other
// failures, is no rule's: M2 design 7.5 and M2-D67 ask for it ("provider
// full"). The rules cited are those of the steps the cases fail and of
// what each case finds left.
// Rules: F-016, F-022, F-155, F-182, F-183.
// Break it by: in PutNew, return the system's error unwrapped, without
// ErrNoSpace, at both wraps, makeFolders' and putNew's (every case of lack
// of space then fails, on every system).
func TestPutNewNoSpace(t *testing.T) {
	data := []byte("the bytes of a pack")
	for _, step := range noSpaceSteps() {
		for _, c := range noSpaceTestCodes {
			t.Run(step.name+"/"+c.name, func(t *testing.T) { putNewFailsWith(t, step, c.code, data, true) })
		}
		for _, c := range otherTestCodes {
			t.Run(step.name+"/"+c.name, func(t *testing.T) { putNewFailsWith(t, step, c.code, data, false) })
		}
	}
}

// putNewFailsWith makes step fail with code in a PutNew of data into a new
// vault folder, and checks that the error wraps the code, and ErrNoSpace
// exactly when space is true, and what the write left.
func putNewFailsWith(t *testing.T, step noSpaceStep, code syscall.Errno, data []byte, space bool) {
	t.Helper()
	withSeams(t)
	f := newFolder(t)
	final := filepath.Join(f.Root(), "packs", "ab", "x.ccp")
	err := f.PutNew(context.Background(), KindPack, "ab/x.ccp", step.fail(final, data, code))
	switch {
	case err == nil:
		t.Fatal("PutNew succeeded")
	case errors.Is(err, ErrNoSpace) != space:
		t.Fatalf("got %v: errors.Is(err, ErrNoSpace) is %v, want %v", err, !space, space)
	case !errors.Is(err, code):
		t.Fatalf("got %v, which does not wrap the system's error %v", err, code)
	}
	got, readErr := os.ReadFile(final)
	switch {
	case step.published && (readErr != nil || !bytes.Equal(got, data)):
		t.Fatalf("the final name holds %q (%v), want the whole file", got, readErr)
	case !step.published && !errors.Is(readErr, fs.ErrNotExist):
		t.Fatalf("a file is at the final name after a failure before the rename (%v)", readErr)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
