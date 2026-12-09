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
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// inspWithin inspects the vault folder at root with the test floor, as
// inspRun does, and fails t if Inspect has not returned within a minute, as
// it would not if it opened a named pipe and waited for a writer. Only
// Inspect runs on the other goroutine; t is used on the test's own.
func inspWithin(t *testing.T, root string) (string, Outcome) {
	t.Helper()
	type result struct {
		report *Report
		err    error
	}
	done := make(chan result, 1)
	go func() {
		r, err := Inspect(context.Background(), root, inspFloor)
		done <- result{r, err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Inspect: %v", res.err)
		}
		var out strings.Builder
		if _, err := res.report.WriteTo(&out); err != nil {
			t.Fatal(err)
		}
		return out.String(), res.report.Outcome()
	case <-time.After(time.Minute):
		t.Fatal("Inspect did not return within a minute")
	}
	return "", 0
}

// TestInspectSpecialFiles checks that only regular files are read (F-017):
// a symbolic link or a named pipe where a vault file should be is listed as
// not a regular file, never opened; packs/ as a link out of the vault folder
// is listed and not followed, so the pack it leads to is not listed; a link
// inside packs/ is not a shard folder; and doctor changes nothing (F-022).
// Rules: F-017, F-022.
// Break it by: in inspector.walkVault, walk keys/, packs/ and log/ when they
// are links too (drop the plainFolder test).
func TestInspectSpecialFiles(t *testing.T) {
	v := newInspVault(t)
	outside := newInspVault(t) // a second vault whose pack sits outside the first
	segShard := path.Dir(v.segment)
	keyLink := "keys/1-" + wire.ObjectIDOf(v.keyFileBytes).String() + ".cck"
	pipe := segShard + "/pipe.ccj"
	if err := os.Symlink(filepath.Base(v.keyFile), v.path(keyLink)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(v.path(pipe), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside.root, "keys"), v.path("log/keylink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside.root, v.path("elsewhere")); err != nil {
		t.Fatal(err)
	}
	// packs/ itself becomes a link to the other vault's packs folder.
	if err := os.RemoveAll(v.path("packs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside.root, "packs"), v.path("packs")); err != nil {
		t.Fatal(err)
	}

	before := inspSnapshot(t, v.root)
	got, outcome := inspWithin(t, v.root)
	inspSameSnapshot(t, before, inspSnapshot(t, v.root))
	want := inspSorted([]string{
		"elsewhere not part of the layout: a symbolic link; readers ignore everything but keys/, packs/ and log/",
		keyLink + " not a regular file: a symbolic link; readers read only regular files",
		v.keyFile + " ok: " + v.keyFacts(0),
		"log/keylink not part of the layout: a symbolic link; readers look only in the shard folders inside log/",
		v.segment + " ok: " + v.segmentFacts(),
		pipe + " not a regular file: a named pipe; readers read only regular files",
		"packs not a folder: a symbolic link, which doctor does not follow",
	}, "summary: 1 key file, 0 packs, 1 segment; 2 ok, 2 not a regular file, 1 not a folder, 2 not part of the layout; needs attention")
	if got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
	if outcome != OutcomeAttention {
		t.Errorf("outcome %d, want %d (needs attention)", outcome, OutcomeAttention)
	}
}

// TestInspectControlCharacters checks that names holding control
// characters, which a reader reads by content (F-019), are printed with
// those characters escaped, so a hostile name cannot drive the terminal: no
// line of the report holds a control character.
// Rules: F-019.
// Break it by: in quotePath, put a name that needs quotes between quotes
// without escaping it.
func TestInspectControlCharacters(t *testing.T) {
	v := newInspVault(t)
	shard := path.Dir(v.pack)
	lines := v.clean()
	for _, n := range []string{"\x1b[31mred.ccp", "line\nbreak.ccp", "bell\a.ccp", "back\\slash \"quote\".ccp", "tab\t.ccp", "del\x7f.ccp"} {
		v.write(shard+"/"+n, v.packBytes)
		lines = append(lines, strconv.Quote(shard+"/"+n)+" misnamed: an extra copy of "+v.pack+"; "+v.packFacts())
	}
	inspExpect(t, v.root, inspFloor, lines, "summary: 1 key file, 7 packs, 1 segment; 3 ok, 6 misnamed; needs attention", OutcomeAttention)
	got, _ := inspRun(t, v.root, inspFloor)
	inspPrintable(t, got)
}

// TestInspectUnreadable checks that a file or shard folder that cannot be
// read is still considered and listed (F-017), as "could not be read", and
// makes the outcome incomplete. It needs a user who cannot read a file of
// mode 000, as CI's is.
// Rules: F-017.
// Break it by: in inspector.readFile, skip a file whose read fails without
// an item.
func TestInspectUnreadable(t *testing.T) {
	v := newInspVault(t)
	segShard := path.Dir(v.segment)
	for _, rel := range []string{v.pack, segShard} {
		if err := os.Chmod(v.path(rel), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		os.Chmod(v.path(v.pack), 0o644)
		os.Chmod(v.path(segShard), 0o755)
	})
	if f, err := os.Open(v.path(v.pack)); err == nil {
		f.Close()
		t.Fatal("this user can read a file of mode 000; run the tests as one who cannot")
	}
	inspExpect(t, v.root, inspFloor, []string{
		v.keyFile + " ok: " + v.keyFacts(0),
		segShard + "/ could not be read: permission denied",
		v.pack + " could not be read: permission denied",
	}, "summary: 1 key file, 1 pack, 0 segments; 1 ok, 2 could not be read; doctor could not read everything", OutcomeIncomplete)
}
