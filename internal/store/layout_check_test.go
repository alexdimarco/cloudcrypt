// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestCheckLayout checks the probe the engine asks when it opens a vault
// (proposed F-198; design M2 5.2 step 1): a vault folder with no kind
// folder yet, or with the real ones, passes; a file named exactly "log"
// where the folder would be gives ErrLayout naming it, and PutNew of a
// segment then refuses with ErrLayout too, writing nothing; and with two
// kinds' folders stood in for at once, the error names both entries.
// Rules: F-198, F-011.
// Break it by: in CheckLayout, look at keys/ only (the stand-ins for
// packs/ and log/ are then not named).
func TestCheckLayout(t *testing.T) {
	ctx := context.Background()
	f := newFolder(t)
	if err := f.CheckLayout(ctx); err != nil {
		t.Fatalf("CheckLayout of an empty vault folder: %v, want nil", err)
	}
	for kind, names := range layoutFiles {
		if err := put(f, kind, names[0], []byte("real")); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.CheckLayout(ctx); err != nil {
		t.Fatalf("CheckLayout with the real folders: %v, want nil", err)
	}

	f = newFolder(t)
	writeAt(t, filepath.Join(f.Root(), "log"), "a file where log/ would be")
	err := f.CheckLayout(ctx)
	if !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote("log")) {
		t.Fatalf("CheckLayout with a file named log: %v, want ErrLayout naming it", err)
	}
	if err := put(f, KindSegment, "cd/y.ccj", []byte("new")); !errors.Is(err, ErrLayout) {
		t.Fatalf("PutNew of a segment with a file named log: %v, want ErrLayout", err)
	}
	if fi, err := os.Lstat(filepath.Join(f.Root(), "log")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the file named log changed: %v, %v", fi, err)
	}

	f = newFolder(t)
	if err := os.Mkdir(filepath.Join(f.Root(), "PACKS"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(f.Root(), "log"), "a file where log/ would be")
	err = f.CheckLayout(ctx)
	if !errors.Is(err, ErrLayout) || !strings.Contains(err.Error(), strconv.Quote("PACKS")) || !strings.Contains(err.Error(), strconv.Quote("log")) {
		t.Fatalf("CheckLayout with PACKS and a file named log: %v, want ErrLayout naming both", err)
	}
}
