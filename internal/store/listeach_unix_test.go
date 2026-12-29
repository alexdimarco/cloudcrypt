// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package store

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestListEachUnixEntries checks ListEach on the entries that Unix lets any
// user make. In keys/ and in a shard folder, a symbolic link to a key file,
// a named pipe and a file named Icon followed by a carriage return (F-236)
// are not handed over, nor is the file behind a shard folder of packs/ that
// is a symbolic link: ListEach hands over exactly what List returns (F-017),
// and never waits on the pipes. And keys/ swapped for a named pipe after
// ListEach looked at the vault folder makes the listing fail at once, with
// nothing handed over, never waiting on the pipe (F-195).
// Rules: F-017, F-195, F-236.
// Break it by: make openFolderToList open the folder with os.Open, an open
// that waits on a named pipe; or in ListEach, drop the isShardEntry test of
// the entries of packs/ and log/.
func TestListEachUnixEntries(t *testing.T) {
	v := newInspVault(t)
	ctx := context.Background()
	packShard := path.Dir(v.pack)
	var pipes []string
	for _, dir := range []string{"keys", packShard} {
		if err := os.Symlink(v.path(v.keyFile), v.path(dir+"/link.cck")); err != nil {
			t.Fatal(err)
		}
		pipe := v.path(dir + "/pipe")
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		pipes = append(pipes, pipe)
		v.write(dir+"/Icon\r", sysJunk)
	}
	elsewhere := t.TempDir()
	writeAt(t, filepath.Join(elsewhere, "y.ccp"), "behind a link")
	plantLink(t, v.path("packs/ef"), elsewhere)

	for _, c := range []struct {
		kind  Kind
		shard string
		want  []string
	}{
		{KindKey, "", []string{v.keyFile}},
		{KindPack, "", []string{v.pack}},
		{KindPack, path.Base(packShard), []string{v.pack}},
		{KindPack, "ef", nil},
	} {
		listed, err := v.folder.List(ctx, c.kind, c.shard)
		if err != nil {
			t.Fatalf("List %v %q: %v", c.kind, c.shard, err)
		}
		var got []Item
		inspWaitFor(t, "ListEach beside named pipes", pipes, func() {
			err = v.folder.ListEach(ctx, c.kind, c.shard, func(batch []Item) error {
				got = append(got, batch...)
				return nil
			})
		})
		if err != nil {
			t.Fatalf("ListEach %v %q: %v", c.kind, c.shard, err)
		}
		slices.SortFunc(got, func(a, b Item) int { return strings.Compare(a.Name, b.Name) })
		if i := firstDifference(got, listed); i >= 0 {
			t.Errorf("ListEach %v %q = %v, List = %v", c.kind, c.shard, got, listed)
		}
		var names []string
		for _, it := range got {
			names = append(names, c.kind.String()+"/"+it.Name)
		}
		if !slices.Equal(names, c.want) {
			t.Errorf("ListEach %v %q hands over %q, want %q", c.kind, c.shard, names, c.want)
		}
	}

	pipe := v.path("keys")
	open := openFolderToList
	t.Cleanup(func() { openFolderToList = open })
	swapped := false
	openFolderToList = func(dir string) (*os.File, error) {
		if !swapped && filepath.Clean(dir) == filepath.Clean(pipe) {
			swapped = true
			inspSwapForPipe(t, v, "keys")
		}
		return open(dir)
	}
	calls := 0
	var err error
	inspWaitFor(t, "ListEach of keys/ swapped for a named pipe after the look", []string{pipe}, func() {
		err = v.folder.ListEach(ctx, KindKey, "", func([]Item) error {
			calls++
			return nil
		})
	})
	if !swapped {
		t.Fatal("ListEach never opened keys/, so the pipe was never swapped in")
	}
	if err == nil || calls != 0 {
		t.Errorf("ListEach of keys/ swapped for a named pipe: %v after %d calls of fn; want an error and no call", err, calls)
	}
}
