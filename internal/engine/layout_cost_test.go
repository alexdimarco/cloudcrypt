// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"fmt"
	"testing"
)

// TestOpenCostOfFloodedVaultFolder checks the owner's decision on the slice
// 4 plan's Q30 (its choice (a), with its addition on a kind folder absent)
// at the scale of an Open: entries that a writer of the vault folder with
// no key puts beside keys/, packs/ and log/ cost an Open one reading of
// them, its layout check's, not one for each store call it makes (finding
// store-calls-read-vault-top-level-whole of the review of slice 4's part
// B1, where an Open of 300 merged segments read them 491 times, and its
// scratch test zz_adv_rootflood_test.go put 20,000 there), with log/ there
// and with log/ moved away, as such a writer or a sync client's rename of
// the folder can do (finding q30-choice-a-keeps-flood-when-kind-absent). An
// Open of 20 merged segments, each read again by the Open's rebuild, each
// Open made to rebuild the tree, the cache written under other Unicode
// tables (forceRebuild; the main Claude session's decision C7 of
// 2026-12-14), is measured with and without 3,000 empty files at the top
// level; packs/,
// which no commit made, is absent throughout. What the files add to an
// Open, in allocations, is below one and a half times what they add to one
// CheckLayout, which reads them once.
// Rules: F-198, F-011.
// Break it by: in lookKind, read the vault folder's entries (readLayout)
// where the exact name is absent, as choice (a) without its addition does
// (both cases fail, packs/ being absent).
func TestOpenCostOfFloodedVaultFolder(t *testing.T) {
	const segments, junk = 20, 3000
	lv := newListingVault(t, "flooded vault folder")
	o, _ := testOptions(t, "flooded vault folder")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	root := f.Root()
	for i := range segments {
		b := lv.tv.segmentOf(lv.k1, byte(i+1), 1, [32]byte{}, folderPut(byte(i+1), 1, 1))
		plantFile(t, root, "log/"+segName(b), b)
	}
	mustOpen(t, f, lv.u, o).Close()
	open := func() float64 {
		return testing.AllocsPerRun(2, func() { mustOpen(t, f, lv.u, forceRebuild(o)).Close() })
	}
	check := func() float64 {
		return testing.AllocsPerRun(2, func() {
			if err := f.CheckLayout(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
	type cost struct{ open, check float64 }
	measure := func() (there, away cost) {
		there = cost{open(), check()}
		rename(t, root, "log", "log, moved aside")
		away = cost{open(), check()}
		rename(t, root, "log, moved aside", "log")
		return there, away
	}
	thereBefore, awayBefore := measure()
	for i := range junk {
		plantFile(t, root, fmt.Sprintf("junk-%04d", i), nil)
	}
	thereAfter, awayAfter := measure()
	for _, c := range []struct {
		name          string
		before, after cost
	}{
		{"log/ there", thereBefore, thereAfter},
		{"log/ moved away", awayBefore, awayAfter},
	} {
		reading := c.after.check - c.before.check
		added := c.after.open - c.before.open
		t.Logf("%s: %d files at the top level add %.0f allocations to an Open and %.0f to one CheckLayout", c.name, junk, added, reading)
		if reading < junk {
			t.Fatalf("%s: one CheckLayout reads the %d files with %.0f allocations more; the measure is too coarse to tell one reading of them", c.name, junk, reading)
		}
		if added > 1.5*reading {
			t.Errorf("%s: the %d files add %.0f allocations to an Open, about %.1f readings of them; want one, the layout check's", c.name, junk, added, added/reading)
		}
	}
}
