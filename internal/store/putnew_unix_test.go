// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestPutNewHardLinkFallback checks that, when the file system has no
// exclusive rename, PutNew publishes by a hard link and then removes the
// temporary name, still never replacing an existing file.
// Rules: F-154, F-155, F-156.
// Break it by: in publish, return errNoExclusiveRename instead of trying
// linkFile.
func TestPutNewHardLinkFallback(t *testing.T) {
	withSeams(t)
	renameExclusive = func(string, string) error { return errNoExclusiveRename }
	f := newFolder(t)
	data := []byte("linked bytes")
	if err := put(f, KindSegment, "ab/l.ccj", data); err != nil {
		t.Fatalf("PutNew by hard link: %v", err)
	}
	if got := mustRead(t, f, "log/ab/l.ccj"); !bytes.Equal(got, data) {
		t.Fatalf("file holds %q", got)
	}
	if err := put(f, KindSegment, "ab/l.ccj", data); err != nil {
		t.Fatalf("PutNew of equal bytes by hard link: %v", err)
	}
	if err := put(f, KindSegment, "ab/l.ccj", []byte("other bytes")); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("PutNew of other bytes by hard link: got %v, want ErrNameTaken", err)
	}
	if got := mustRead(t, f, "log/ab/l.ccj"); !bytes.Equal(got, data) {
		t.Fatalf("file changed to %q", got)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestPutNewRefusesWithoutCreateOnly checks that a file system with neither
// an exclusive rename nor hard links makes PutNew refuse with
// ErrCreateOnlyUnsupported, creating nothing and leaving no temporary file,
// while reading still works.
// A link that fails for another reason, such as EIO, gives that error.
// Rules: F-157.
// Break it by: in publish, fall back to os.Rename when linkFile is not
// supported.
func TestPutNewRefusesWithoutCreateOnly(t *testing.T) {
	withSeams(t)
	f := newFolder(t)
	if err := put(f, KindPack, "ab/before.ccp", []byte("b")); err != nil {
		t.Fatal(err)
	}
	renameExclusive = func(string, string) error { return errNoExclusiveRename }
	for _, e := range []error{syscall.EPERM, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS} {
		linkFile = func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: e} }
		err := put(f, KindPack, "ab/x.ccp", []byte("x"))
		if !errors.Is(err, ErrCreateOnlyUnsupported) {
			t.Fatalf("link error %v: got %v, want ErrCreateOnlyUnsupported", e, err)
		}
		if msg := "This folder's file system cannot make create-only writes"; !strings.Contains(err.Error(), msg) {
			t.Fatalf("error %q does not say %q", err, msg)
		}
	}
	// A real disk error from the link is returned as itself, not as the
	// lasting refusal of F-157.
	linkFile = func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.EIO} }
	if err := put(f, KindPack, "ab/x.ccp", []byte("x")); !errors.Is(err, syscall.EIO) || errors.Is(err, ErrCreateOnlyUnsupported) {
		t.Fatalf("link error EIO: got %v, want EIO and not ErrCreateOnlyUnsupported", err)
	}
	if _, err := os.Lstat(filepath.Join(f.Root(), "packs", "ab", "x.ccp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was created (%v)", err)
	}
	if left := tempFiles(t, f.Root()); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if _, err := f.Get(context.Background(), KindPack, "ab/before.ccp"); err != nil {
		t.Fatalf("reading stopped: %v", err)
	}
}

// TestGetRefusesLinksAndPipes checks that Get never follows a symbolic link
// and never waits on a named pipe planted at a file's name, and that List
// leaves both out.
// Rules: F-017.
// Break it by: in openRegular, drop the IsRegular check before the open and
// the O_NONBLOCK flag.
func TestGetRefusesLinksAndPipes(t *testing.T) {
	f := newFolder(t)
	ctx := context.Background()
	keys := filepath.Join(f.Root(), "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("not a vault file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(keys, "0-link.cck")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(keys, "0-pipe.cck"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0-link.cck", "0-pipe.cck"} {
		done := make(chan error, 1)
		go func() {
			rc, err := f.Get(ctx, KindKey, name)
			if err == nil {
				rc.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Fatalf("Get %s: got %v, want ErrNotRegular", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Get %s blocked", name)
		}
	}
	items, err := f.List(ctx, KindKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("List included %v", items)
	}
}
