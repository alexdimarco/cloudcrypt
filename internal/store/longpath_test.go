// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLongPathShardFolder checks that the folder store reaches a shard
// folder of log/ whose full path is longer than 260 characters, Windows'
// MAX_PATH, and a file there whose full path is longer than 300, on every
// system the tests run on: a reader considers every regular file of every
// shard folder (F-017), wherever the vault folder lies. In a vault folder
// made below folders of 100 characters each, as many as the test's
// temporary folder needs, the store writes a segment-shaped file into
// log/ab (PutNew); List, of every shard and of ab, and ListEach list it
// with its size; ShardTimesEach hands over ab; Get reads its bytes back.
// Then the test removes what it made and finds it gone. A scratch test of
// the same kind, run on Windows on the code of 7a25af0, reached a shard
// folder of 303 characters and a file of 372 with the system's long paths
// turned off [that run's output; that Go's own long-path handling is why
// is recall].
//
// Rules: F-017.
// Break it by: in openFolderToList, give an error for a folder whose path
// is longer than 260 characters, as a store limited to MAX_PATH would
// (ListEach and ShardTimesEach fail).
func TestLongPathShardFolder(t *testing.T) {
	ctx := t.Context()
	top := filepath.Join(t.TempDir(), strings.Repeat("d", 100))
	dir := top
	const shard, fileName = "ab", "ab0123456789abcdef0123456789abcd.ccj"
	// Past 263 characters, the shard folder's path makes the file's, 37
	// characters longer, past 300.
	for len(filepath.Join(dir, "vault", "log", shard)) <= 263 {
		dir = filepath.Join(dir, strings.Repeat("e", 100))
	}
	root := filepath.Join(dir, "vault")
	shardPath := filepath.Join(root, "log", shard)
	filePath := filepath.Join(shardPath, fileName)
	t.Logf("vault folder %d characters, shard folder log/%s %d, file %d", len(root), shard, len(shardPath), len(filePath))
	if len(shardPath) <= 260 || len(filePath) <= 300 {
		t.Fatalf("the paths are too short for this test: shard folder %d characters, file %d", len(shardPath), len(filePath))
	}
	// A store never makes the vault folder itself (OpenFolder).
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	name := shard + "/" + fileName
	content := bytes.Repeat([]byte("long path check "), 64)
	if err := f.PutNew(ctx, KindSegment, name, bytes.NewReader(content)); err != nil {
		t.Fatalf("PutNew log/%s: %v", name, err)
	}

	// one fails t unless items is the file alone, at its size.
	one := func(what string, items []Item, err error) {
		t.Helper()
		if err != nil || len(items) != 1 || items[0].Name != name || items[0].Size != int64(len(content)) {
			t.Errorf("%s gives %+v, %v; want %s alone, of %d bytes", what, items, err, name, len(content))
		}
	}
	items, err := f.List(ctx, KindSegment, "")
	one("List of every shard of log/", items, err)
	items, err = f.List(ctx, KindSegment, shard)
	one("List of the shard "+shard, items, err)
	items = nil
	err = f.ListEach(ctx, KindSegment, "", func(batch []Item) error {
		items = append(items, batch...)
		return nil
	})
	one("ListEach of every shard of log/", items, err)
	var shards []string
	err = f.ShardTimesEach(ctx, KindSegment, func(s string, _ time.Time) error {
		shards = append(shards, s)
		return nil
	})
	if err != nil || len(shards) != 1 || shards[0] != shard {
		t.Errorf("ShardTimesEach of log/ hands over %q, %v; want %s alone", shards, err, shard)
	}
	rc, err := f.Get(ctx, KindSegment, name)
	if err != nil {
		t.Fatalf("Get log/%s: %v", name, err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("Get log/%s read %d bytes, %v; want the %d bytes written", name, len(got), err, len(content))
	}

	if err := os.RemoveAll(top); err != nil {
		t.Fatalf("removing what the test made: %v", err)
	}
	if _, err := os.Lstat(top); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after the removal, the first folder the test made gives %v, want that it does not exist", err)
	}
}
