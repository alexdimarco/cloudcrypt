// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// errCrash is the error of a write that a simulated crash stopped, and
// errFull that of a write that found the state volume full.
var (
	errCrash = errors.New("a simulated crash stopped this write")
	errFull  = errors.New("no space left on the state volume")
)

// faultyWriter replaces writeFileAtomic, and writeFileAtomicFunc, which
// writes the copies of a durable file whose body is streamed (accepted
// since the main Claude session's decision J55 of 2026-12-15, and keyfiles
// since its decision J80 of 2026-12-26), until restore or the test's end,
// with writers that ask fault about each call. name is the file's name
// relative to the state folder under root, with "/" separators, and n
// counts the writes of that name since faultyWriter was called, from 1.
// fault says whether to write the file and what to return: an error after
// a write is a rename that reached the disk before the folder flush
// failed, which platform.WriteFileAtomic can return.
func faultyWriter(t *testing.T, root string, fault func(name string, n int) (write bool, err error)) (restore func()) {
	t.Helper()
	orig, origFunc := writeFileAtomic, writeFileAtomicFunc
	counts := map[string]int{}
	ask := func(path string) (bool, error) {
		rel, err := filepath.Rel(vaultPath(root), path)
		if err != nil {
			return false, err
		}
		name := filepath.ToSlash(rel)
		counts[name]++
		return fault(name, counts[name])
	}
	writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		write, ferr := ask(path)
		if write {
			if err := orig(path, data, perm); err != nil {
				return err
			}
		}
		return ferr
	}
	writeFileAtomicFunc = func(path string, perm os.FileMode, w func(io.Writer) error) error {
		write, ferr := ask(path)
		if write {
			if err := origFunc(path, perm, w); err != nil {
				return err
			}
		}
		return ferr
	}
	restore = func() { writeFileAtomic, writeFileAtomicFunc = orig, origFunc }
	t.Cleanup(restore)
	return restore
}

// crashAt makes the k-th write from now, counting from 1, and every later
// one fail without writing, as a process that died at that write leaves the
// folder.
func crashAt(t *testing.T, root string, k int) (restore func()) {
	t.Helper()
	calls := 0
	return faultyWriter(t, root, func(string, int) (bool, error) {
		if calls++; calls >= k {
			return false, errCrash
		}
		return true, nil
	})
}

// removeBoth removes both copies of the durable file name under root.
func removeBoth(t *testing.T, root, name string) {
	t.Helper()
	for _, s := range []string{"", secondSuffix} {
		if err := os.Remove(statePath(root, name) + s); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
}

// sortedManifest opens the state folder under root again and returns its
// LoadManifest, sorted.
func sortedManifest(t *testing.T, root string) []string {
	t.Helper()
	names, err := reopen(t, root).LoadManifest()
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	slices.Sort(names)
	return names
}

// TestCrashInFirstSaveKeepsTheFileKnown crashes the first save of each
// durable kind at each of its writes in turn (that write and every later
// one fail, as when the process dies there), opens the folder again and
// loads the file, then removes both copies of it and opens the folder
// again. Whenever the load after the crash gave the saved value, the load
// after the loss is ErrDamaged, never empty: a file that was loaded, and so
// used, is never later taken for one never written (M2R-25). A load after
// the crash that found nothing stays empty after the loss. Each first save
// makes six writes, so each crashes at six points, each copy of the file
// among them, whether it is written whole or its body is streamed, as
// accepted's and keyfiles' are (writeFileAtomicFunc; the main Claude
// session's decisions J55 of 2026-12-15 and J80 of 2026-12-26).
// Break it by: in loadDurable, return a value it found without marking the
// file written in the manifest; or, in saveDurableStream, write each copy
// with platform.WriteFileAtomicFunc rather than writeFileAtomicFunc
// (keyfiles' first save, the first streamed one the test makes, then
// finishes after four crash points, and the test stops there).
func TestCrashInFirstSaveKeepsTheFileKnown(t *testing.T) {
	for _, c := range durableCases() {
		crashed := 0
		for k := 1; ; k++ {
			root := t.TempDir()
			d := reopen(t, root)
			restore := crashAt(t, root, k)
			saveErr := c.save(d)
			restore()
			if saveErr != nil && !errors.Is(saveErr, errCrash) {
				t.Fatalf("%s, crash at write %d: the save failed otherwise: %v", c.name, k, saveErr)
			}
			got, err := c.load(reopen(t, root))
			if err != nil {
				t.Fatalf("%s, crash at write %d: the load after the crash: %v", c.name, k, err)
			}
			loaded := reflect.DeepEqual(got, c.want)
			if !loaded && !reflect.DeepEqual(got, c.empty) {
				t.Fatalf("%s, crash at write %d: loaded %+v, neither the saved value nor empty", c.name, k, got)
			}
			removeBoth(t, root, c.name)
			got, err = c.load(reopen(t, root))
			switch {
			case loaded && !errors.Is(err, ErrDamaged):
				t.Errorf("%s, crash at write %d: the saved value loaded, and after the loss of both copies: %+v, %v; want ErrDamaged", c.name, k, got, err)
			case !loaded && (err != nil || !reflect.DeepEqual(got, c.empty)):
				t.Errorf("%s, crash at write %d: nothing loaded, and after the loss: %+v, %v; want empty", c.name, k, got, err)
			}
			if saveErr == nil {
				break // k is past the save's last write
			}
			crashed++
		}
		// A first save writes both copies of the manifest, to list the file
		// as being written, both copies of the file, and both copies of the
		// manifest again, to list it as written, so six crash points were
		// tried (decisions J55 and J80: the copies of a streamed body among
		// them).
		if crashed < 6 {
			t.Fatalf("%s: the first save finished after %d writes", c.name, crashed)
		}
	}
}

// TestFailedManifestWriteKeepsOtherMarks fails the manifest write that marks
// a new file written, in two ways: its second copy fails before its rename
// (a full disk), or its first copy reaches its name and the write then fails
// (a folder flush error after the rename). The session goes on and saves
// another new file, so the manifest is written again from the Dir's copy.
// That write must not undo a mark that reached a copy on disk: the next
// session lists the first file as written, and a loss of both its copies is
// ErrDamaged (M2R-25). Nothing loads the first file in between, which would
// mark it again.
// Break it by: in writeManifest, return the error without reading the
// manifest again.
func TestFailedManifestWriteKeepsOtherMarks(t *testing.T) {
	// SaveAnchors of a new file writes the manifest twice: to list anchors
	// as being written (n = 1), then as written (n = 2).
	for what, fault := range map[string]func(string, int) (bool, error){
		"the second copy fails before its rename": func(name string, n int) (bool, error) {
			return name != manifestName+secondSuffix || n != 2, nil
		},
		"the first copy is renamed, then the write fails": func(name string, n int) (bool, error) {
			if name == manifestName && n == 2 {
				return true, errFull
			}
			return true, nil
		},
	} {
		t.Run(what, func(t *testing.T) {
			d, root := openTest(t)
			if err := d.SaveSeenTags(sampleSeenTags()); err != nil {
				t.Fatal(err)
			}
			restore := faultyWriter(t, root, func(name string, n int) (bool, error) {
				write, err := fault(name, n)
				if !write {
					err = errFull
				}
				return write, err
			})
			err := d.SaveAnchors(sampleAnchors())
			restore()
			if !errors.Is(err, errFull) {
				t.Fatalf("SaveAnchors: %v, want the failed write", err)
			}
			if err := d.SaveRefused(sampleRefused()); err != nil {
				t.Fatalf("SaveRefused: %v", err)
			}
			want := []string{anchorsName, refusedName, seenTagsName}
			if got := sortedManifest(t, root); !slices.Equal(got, want) {
				t.Fatalf("the next session's manifest lists %q, want %q", got, want)
			}
			removeBoth(t, root, anchorsName)
			if got, err := reopen(t, root).LoadAnchors(); !errors.Is(err, ErrDamaged) {
				t.Fatalf("anchors lost in both copies: %+v, %v; want ErrDamaged", got, err)
			}
		})
	}
}

// TestFailedRebuildManifestKeepsLaterSavesListed fails RebuildManifest's
// write, after a manifest lost beside a durable file, in the same two ways,
// then saves a new file in the same session: the next session's manifest
// lists both files as written, so a loss of both copies of the new one is
// ErrDamaged, not empty (M2R-25).
// Break it by: in writeManifest, return the error without reading the
// manifest again.
func TestFailedRebuildManifestKeepsLaterSavesListed(t *testing.T) {
	for what, fault := range map[string]func(string, int) (bool, error){
		"the second copy fails before its rename": func(name string, n int) (bool, error) {
			if name == manifestName+secondSuffix {
				return false, errFull
			}
			return true, nil
		},
		"the first copy is renamed, then the write fails": func(name string, n int) (bool, error) {
			if name == manifestName {
				return true, errFull
			}
			return true, nil
		},
	} {
		t.Run(what, func(t *testing.T) {
			d, root := openTest(t)
			if err := d.SaveAnchors(sampleAnchors()); err != nil {
				t.Fatal(err)
			}
			removeBoth(t, root, manifestName)
			d = reopen(t, root)
			if _, err := d.LoadManifest(); !errors.Is(err, ErrDamaged) {
				t.Fatalf("a manifest lost beside anchors: %v, want ErrDamaged", err)
			}
			restore := faultyWriter(t, root, func(name string, n int) (bool, error) {
				if n > 1 {
					return true, nil // the reading back's repair goes through
				}
				return fault(name, n)
			})
			err := d.RebuildManifest()
			restore()
			if !errors.Is(err, errFull) {
				t.Fatalf("RebuildManifest: %v, want the failed write", err)
			}
			if err := d.SaveRefused(sampleRefused()); err != nil {
				t.Fatalf("SaveRefused: %v", err)
			}
			if got, want := sortedManifest(t, root), []string{anchorsName, refusedName}; !slices.Equal(got, want) {
				t.Fatalf("the next session's manifest lists %q, want %q", got, want)
			}
			removeBoth(t, root, refusedName)
			if got, err := reopen(t, root).LoadRefused(); !errors.Is(err, ErrDamaged) {
				t.Fatalf("refused lost in both copies: %+v, %v; want ErrDamaged", got, err)
			}
		})
	}
}

// TestManifestUnknownUntilReadAgain fails the manifest write that marks a
// new file written, at its second copy, and keeps failing that copy, so
// reading the manifest back after the failure fails too, as on a disk that
// stays full: the manifest is then unknown. While it is, a save of another
// durable file fails and writes nothing, the manifest's first copy (which
// holds the mark) included, and a load fails with the same cause, not
// ErrDamaged. Once the copy can be written, the next save reads the
// manifest from disk and goes on from it, so the mark stays.
// Break it by: in manifestKnown, return nil while the manifest is unknown.
func TestManifestUnknownUntilReadAgain(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveSeenTags(sampleSeenTags()); err != nil {
		t.Fatal(err)
	}
	full := true
	faultyWriter(t, root, func(name string, n int) (bool, error) {
		if full && name == manifestName+secondSuffix && n >= 2 {
			return false, errFull
		}
		return true, nil
	})
	if err := d.SaveAnchors(sampleAnchors()); !errors.Is(err, errFull) {
		t.Fatalf("SaveAnchors: %v, want the failed write", err)
	}
	mp := statePath(root, manifestName)
	marked := readFile(t, mp)
	if err := d.SaveRefused(sampleRefused()); !errors.Is(err, errFull) {
		t.Fatalf("SaveRefused while the manifest is unknown: %v, want the failed reading back", err)
	}
	if _, err := os.Stat(statePath(root, refusedName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("SaveRefused while the manifest is unknown wrote refused: %v", err)
	}
	if !bytes.Equal(readFile(t, mp), marked) {
		t.Fatal("SaveRefused while the manifest is unknown wrote the manifest's first copy")
	}
	if _, err := d.LoadSeenTags(); !errors.Is(err, errFull) || errors.Is(err, ErrDamaged) {
		t.Fatalf("LoadSeenTags while the manifest is unknown: %v, want the failed reading back, not ErrDamaged", err)
	}
	full = false
	if err := d.SaveRefused(sampleRefused()); err != nil {
		t.Fatalf("SaveRefused once the copy can be written: %v", err)
	}
	if got, want := sortedManifest(t, root), []string{anchorsName, refusedName, seenTagsName}; !slices.Equal(got, want) {
		t.Fatalf("the next session's manifest lists %q, want %q", got, want)
	}
}

// TestManifestDamagedInBothCopies damages the manifest beside every durable
// file, as 11.6 asks for each kind: one copy damaged is repaired from the
// other, and both copies damaged make LoadManifest ErrDamaged, in this
// session and the next. A file present still loads, and one missing in both
// copies is ErrDamaged, since nothing says it was never written (M2R-25). A
// save meanwhile writes its file and leaves the manifest damaged, until
// RebuildManifest ends it.
// Break it by: in loadManifest, take a manifest damaged in both copies as
// new.
func TestManifestDamagedInBothCopies(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	mp := statePath(root, manifestName)
	good := readFile(t, mp)
	damage(t, mp+secondSuffix)
	if names, err := reopen(t, root).LoadManifest(); err != nil || len(names) != len(durableCases()) {
		t.Fatalf("one manifest copy damaged: %q, %v", names, err)
	}
	if !bytes.Equal(readFile(t, mp+secondSuffix), good) {
		t.Fatal("the damaged manifest copy was not written again")
	}
	damage(t, mp)
	damage(t, mp+secondSuffix)
	d = reopen(t, root)
	if _, err := d.LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("both manifest copies damaged: %v, want ErrDamaged", err)
	}
	loadEqual(t, d, durableCases()[1], sampleKeyFiles())
	removeBoth(t, root, anchorsName)
	if got, err := d.LoadAnchors(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("anchors missing beside a damaged manifest: %+v, %v; want ErrDamaged", got, err)
	}
	if err := d.SaveAnchors(sampleAnchors()); err != nil {
		t.Fatal(err)
	}
	if _, err := reopen(t, root).LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("LoadManifest after a save: %v, want ErrDamaged", err)
	}
	if err := d.RebuildManifest(); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range durableCases() {
		want = append(want, c.name)
	}
	slices.Sort(want)
	if got := sortedManifest(t, root); !slices.Equal(got, want) {
		t.Fatalf("after RebuildManifest: %q, want %q", got, want)
	}
}

// TestManifestMissingBesideOwnFilesOnly removes both copies of the manifest
// when the only durable files are the own ones, own/chain and an own shard:
// the manifest is lost (ErrDamaged), not new, and RebuildManifest lists
// both files, so a later loss of both copies of either is ErrDamaged
// (M2R-25).
// Break it by: in durablePresent, drop "own" from the folders it lists.
func TestManifestMissingBesideOwnFilesOnly(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveOwnChain(sampleOwnChain()); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveOwnTag(testTag, testOwnN, sampleOwnShard()); err != nil {
		t.Fatal(err)
	}
	removeBoth(t, root, manifestName)
	d = reopen(t, root)
	if _, err := d.LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a manifest lost beside own files only: %v, want ErrDamaged", err)
	}
	if err := d.RebuildManifest(); err != nil {
		t.Fatal(err)
	}
	want := []string{ownShardName(testTag, testOwnN), ownChainName}
	slices.Sort(want)
	if got := sortedManifest(t, root); !slices.Equal(got, want) {
		t.Fatalf("after RebuildManifest: %q, want %q", got, want)
	}
	removeBoth(t, root, ownChainName)
	if got, err := reopen(t, root).LoadOwnChain(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("own/chain lost after RebuildManifest: %+v, %v; want ErrDamaged", got, err)
	}
}

// TestDurablePresentWithoutManifest checks DurablePresent while the
// manifest is damaged in both copies: it lists, in sorted order, the
// durable files of which a copy is present, a file missing in both copies
// left out and the manifest itself never listed, as RebuildManifest would
// name them, and it writes nothing, the manifest staying damaged. Accepting
// the folder reads it to find the own files then (the M2 slice 4 plan's
// 4.8 step 7, from its step7 prototype).
// Break it by: in DurablePresent, return the names the manifest lists.
func TestDurablePresentWithoutManifest(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	mp := statePath(root, manifestName)
	damage(t, mp)
	damage(t, mp+secondSuffix)
	removeBoth(t, root, anchorsName)
	d = reopen(t, root)
	got, err := d.DurablePresent()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range durableCases() {
		if c.name != anchorsName {
			want = append(want, c.name)
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("DurablePresent beside a damaged manifest gives %q, want %q", got, want)
	}
	if _, err := reopen(t, root).LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("LoadManifest after DurablePresent: %v, want ErrDamaged", err)
	}
}

// TestWriteOrder records the writes of a first and a second save of a
// durable file. The first lists the file in the manifest, both copies,
// before it writes the file, so a crash leaves no copy that the manifest
// does not cover, and marks it written once both copies are on disk; each
// file is written <name> first, then <name>.2, which is why <name> wins when
// the two differ (M2R-25). A second save writes only the file's two copies.
// Break it by: in writeTwo, write <name>.2 before <name>.
func TestWriteOrder(t *testing.T) {
	d, root := openTest(t)
	var got []string
	faultyWriter(t, root, func(name string, _ int) (bool, error) {
		got = append(got, name)
		return true, nil
	})
	m, m2, a, a2 := manifestName, manifestName+secondSuffix, anchorsName, anchorsName+secondSuffix
	for _, step := range []struct {
		what string
		want []string
	}{
		{"a first save", []string{m, m2, a, a2, m, m2}},
		{"a second save", []string{a, a2}},
	} {
		got = nil
		if err := d.SaveAnchors(sampleAnchors()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, step.want) {
			t.Fatalf("%s wrote %q, want %q", step.what, got, step.want)
		}
	}
}
