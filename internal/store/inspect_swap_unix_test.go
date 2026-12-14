// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// inspPatience is how long a test waits for a call that must not wait on a
// named pipe. A call that returns at all returns within milliseconds.
const inspPatience = 10 * time.Second

// inspWaitFor runs call on another goroutine and fails t if it has not
// returned within inspPatience, as it would not if it opened a named pipe
// and waited for a writer. Before failing, it opens each of pipes for
// writing, so a call stuck on one of them returns and the test binary can
// end cleanly.
func inspWaitFor(t *testing.T, what string, pipes []string, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(inspPatience):
		for _, p := range pipes {
			go func() {
				if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
					f.Close()
				}
			}()
		}
		t.Fatalf("%s did not return within %v: it waits on a named pipe", what, inspPatience)
	}
}

// inspSwapForPipe replaces the folder or file rel of v with a named pipe.
func inspSwapForPipe(t *testing.T, v *inspVault, rel string) string {
	t.Helper()
	p := v.path(rel)
	if err := os.RemoveAll(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// inspSwapForLink replaces the folder or file rel of v with a symbolic
// link to target, a path relative to rel's folder.
func inspSwapForLink(t *testing.T, v *inspVault, rel, target string) {
	t.Helper()
	if err := os.RemoveAll(v.path(rel)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, v.path(rel)); err != nil {
		t.Fatal(err)
	}
}

// inspLstat returns what rel of v is, without following a link.
func inspLstat(t *testing.T, v *inspVault, rel string) fs.FileInfo {
	t.Helper()
	fi, err := os.Lstat(v.path(rel))
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// TestInspectNeverWaitsOnAPipe checks that doctor never waits on a named
// pipe (F-195): not when the vault folder it is given is one, and not when
// keys/, packs/, log/ or a shard folder is swapped for one after doctor
// looked at it and before it opened it. Each such open returns at once: the
// vault folder is refused as not a folder, and a swapped folder is listed
// as "could not be read" because it changed.
// Rules: F-017, F-195.
// Break it by: in inspector.openFolder, open the folder with
// in.vault.OpenRoot(rel) and list that root, as before this fix (an open
// that waits for a writer on a named pipe).
func TestInspectNeverWaitsOnAPipe(t *testing.T) {
	t.Run("the vault folder is a named pipe", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "vault")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		inspWaitFor(t, "Inspect of a named pipe", []string{p}, func() {
			_, err = Inspect(context.Background(), p, inspFloor)
		})
		if !errors.Is(err, errNotFolder) {
			t.Errorf("Inspect of a named pipe: %v, want an error that wraps errNotFolder", err)
		}
	})
	for _, rel := range []string{"keys", "packs", "log"} {
		t.Run(rel+" swapped for a named pipe", func(t *testing.T) {
			v := newInspVault(t)
			before := inspLstat(t, v, rel)
			pipe := inspSwapForPipe(t, v, rel)
			in, done := inspNewInspector(t, v.root)
			defer done()
			var ok bool
			inspWaitFor(t, "openFolder of "+rel, []string{pipe}, func() {
				_, ok = in.openFolder(rel, before)
			})
			if ok {
				t.Fatalf("openFolder of %s, a named pipe: listed it", rel)
			}
			want := []item{{path: rel + "/", verdict: vUnreadable, text: errChanged.Error()}}
			if len(in.items) != 1 || in.items[0] != want[0] {
				t.Errorf("items %+v, want %+v", in.items, want)
			}
		})
	}
	t.Run("a shard folder swapped for a named pipe", func(t *testing.T) {
		v := newInspVault(t)
		shard := filepath.ToSlash(filepath.Dir(v.segment))
		before := inspLstat(t, v, shard)
		pipe := inspSwapForPipe(t, v, shard)
		in, done := inspNewInspector(t, v.root)
		defer done()
		var ok bool
		inspWaitFor(t, "openFolder of "+shard, []string{pipe}, func() {
			_, ok = in.openFolder(shard, before)
		})
		if ok || len(in.items) != 1 || in.items[0].verdict != vUnreadable {
			t.Errorf("openFolder of %s, a named pipe: ok %v, items %+v; want one item that could not be read", shard, ok, in.items)
		}
	})
}

// TestInspectSwapGuards checks the guards against an entry swapped after
// doctor looked at it (F-017): a regular file swapped for a link to another
// file of its folder, or for a named pipe, is not read, and a folder
// swapped for a link to another folder is not listed. os.Root follows a
// link that stays inside the vault folder even with O_NOFOLLOW, so the
// identity check of each open is what refuses the link; O_NONBLOCK keeps
// the open of a swapped-in pipe from waiting (F-195).
// Rules: F-017, F-195.
// Break it by: in readRegular, drop the os.SameFile test, so the link is
// read and its target's bytes come back.
func TestInspectSwapGuards(t *testing.T) {
	t.Run("a file swapped for a link to another file", func(t *testing.T) {
		v := newInspVault(t)
		other := "keys/other.cck"
		v.write(other, []byte("the bytes of another file"))
		before := inspLstat(t, v, v.keyFile)
		inspSwapForLink(t, v, v.keyFile, "other.cck")
		in, done := inspNewInspector(t, v.root)
		defer done()
		b, err := readRegular(in.vault, v.keyFile, before, capOf(KindKey))
		if !errors.Is(err, errChanged) || b != nil {
			t.Errorf("readRegular through a swapped-in link: (%q, %v), want (nil, errChanged)", b, err)
		}
	})
	t.Run("a file swapped for a named pipe", func(t *testing.T) {
		v := newInspVault(t)
		before := inspLstat(t, v, v.pack)
		pipe := inspSwapForPipe(t, v, v.pack)
		in, done := inspNewInspector(t, v.root)
		defer done()
		var b []byte
		var err error
		inspWaitFor(t, "readRegular of a swapped-in named pipe", []string{pipe}, func() {
			b, err = readRegular(in.vault, v.pack, before, capOf(KindPack))
		})
		if !errors.Is(err, errChanged) || b != nil {
			t.Errorf("readRegular of a swapped-in named pipe: (%q, %v), want (nil, errChanged)", b, err)
		}
	})
	t.Run("a folder swapped for a link to another folder", func(t *testing.T) {
		v := newInspVault(t)
		before := inspLstat(t, v, "packs")
		inspSwapForLink(t, v, "packs", "log")
		in, done := inspNewInspector(t, v.root)
		defer done()
		if names, ok := in.openFolder("packs", before); ok || len(in.items) != 1 || in.items[0].text != errChanged.Error() {
			t.Errorf("openFolder of packs swapped for a link to log: names %q, ok %v, items %+v; want nothing listed and one item that says it changed", names, ok, in.items)
		}
	})
}
