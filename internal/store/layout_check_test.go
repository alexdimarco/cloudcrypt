// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"errors"
	"maps"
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
// kinds' folders stood in for at once, the error names both entries. The
// error joins a *LayoutError for each folder stood in for, which gives the
// kind whose folder it is and the entry, so that the engine tells which
// folders it can still list (the slice 4 plan's 3.2 step 0; the builder's
// open item of sub-step 7, which the fix round of the review of slice 4's
// part B1 closes).
// Rules: F-198, F-011.
// Break it by: in CheckLayout, look at keys/ only (the stand-ins for
// packs/ and log/ are then not named), or give each LayoutError the kind
// KindKey (the kinds are then wrong).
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
	if got, want := layoutErrors(t, err), map[Kind]string{KindSegment: "log"}; !maps.Equal(got, want) {
		t.Fatalf("CheckLayout with a file named log gives the LayoutErrors %v, want %v", got, want)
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
	if got, want := layoutErrors(t, err), map[Kind]string{KindPack: "PACKS", KindSegment: "log"}; !maps.Equal(got, want) {
		t.Fatalf("CheckLayout with PACKS and a file named log gives the LayoutErrors %v, want %v", got, want)
	}
}

// layoutErrors returns, by kind, the entry that each *LayoutError joined in
// err names, failing t when err joins anything else.
func layoutErrors(t *testing.T, err error) map[Kind]string {
	t.Helper()
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		t.Fatalf("CheckLayout's error %v joins nothing", err)
	}
	out := map[Kind]string{}
	for _, e := range joined.Unwrap() {
		var le *LayoutError
		if !errors.As(e, &le) {
			t.Fatalf("CheckLayout's error joins %v, not a *LayoutError", e)
		}
		if _, ok := out[le.Kind]; ok {
			t.Fatalf("CheckLayout's error names the folder of %v twice", le.Kind)
		}
		out[le.Kind] = le.Entry
	}
	return out
}
