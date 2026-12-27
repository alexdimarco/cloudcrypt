// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"weak"

	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// copiesWatch wraps this device's state of a vault for
// TestKeyPassLetsGoOfCopiesBeforeAnchors: once armed, it takes a weak
// pointer to the bytes of each copy of a key file that a load of keyfiles
// gives or a save of keyfiles is given, names each save of keyfiles and of
// anchors in order, and, as each save of anchors begins, after two
// collections, counts how many of the copies watched are reachable. It
// keeps no copy itself.
type copiesWatch struct {
	stateDir
	mu        sync.Mutex
	armed     bool
	copies    []weak.Pointer[byte]
	saves     []string
	reachable []int
}

func (w *copiesWatch) arm() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.armed = true
}

// watch takes a weak pointer to the first byte of each of files.
func (w *copiesWatch) watch(files [][]byte) {
	for _, f := range files {
		if len(f) > 0 {
			w.copies = append(w.copies, weak.Make(&f[0]))
		}
	}
}

func (w *copiesWatch) LoadKeyFiles() (*state.KeyFiles, error) {
	kf, err := w.stateDir.LoadKeyFiles()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.armed && kf != nil {
		w.watch(kf.Files)
	}
	return kf, err
}

func (w *copiesWatch) SaveKeyFiles(k *state.KeyFiles) error {
	w.mu.Lock()
	if w.armed {
		w.watch(k.Files)
		w.saves = append(w.saves, "keyfiles")
	}
	w.mu.Unlock()
	return w.stateDir.SaveKeyFiles(k)
}

func (w *copiesWatch) SaveAnchors(a *state.Anchors) error {
	w.mu.Lock()
	armed := w.armed
	w.mu.Unlock()
	if armed {
		runtime.GC()
		runtime.GC()
		w.mu.Lock()
		n := 0
		for _, p := range w.copies {
			if p.Value() != nil {
				n++
			}
		}
		w.saves = append(w.saves, "anchors")
		w.reachable = append(w.reachable, n)
		w.mu.Unlock()
	}
	return w.stateDir.SaveAnchors(a)
}

// result returns the saves named, the copies reachable as each save of
// anchors began, and how many copies were watched.
func (w *copiesWatch) result() (saves []string, reachable []int, watched int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.saves), slices.Clone(w.reachable), len(w.copies)
}

// TestKeyPassLetsGoOfCopiesBeforeAnchors checks that a refresh's key-file
// pass that records key files holds no copy of a key file through its save
// of anchors (the slice 4 plan's 5.5; cause C2 of round 2's analysis of
// the keys/ flood, 5.82 MiB of copies at the flood's size; the main Claude
// session's decision J80 of 2026-12-26): the copies that the load of
// keyfiles gives and the new copies of the files the pass records are
// needed by the save of keyfiles alone, which comes first (the plan's
// 3.5). A session holds K1's one key file, and four more of K1 arrive; the
// refresh's pass records them, loads keyfiles, saves it with the five
// copies, then saves anchors: as that save begins, after two collections,
// none of the copies that the load gave or that the save of keyfiles was
// given is reachable. F-081 is the rule of what the pass records, the
// closest; no rule covers what local state holds in memory (decision Q7).
//
// Rules: F-081.
// Break it by: in addCopies, keep res.newCopies after the save of keyfiles
// (the four new copies stay reachable); or make addCopies' load and save
// of keyfiles in saveKeys itself, its locals set to nil before the save of
// anchors (all six do).
func TestKeyPassLetsGoOfCopiesBeforeAnchors(t *testing.T) {
	tv := newTestVault(t, "key pass lets go of copies")
	k1 := tv.newKey(0)
	const p1 = "the password"
	o, _ := testOptions(t, "key pass lets go of copies")
	var w *copiesWatch
	o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		w = &copiesWatch{stateDir: d}
		return w, nil
	}
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	const more = 4
	for gen := uint64(1); gen <= more; gen++ {
		putKeyFile(t, f, gen, tv.keyFile(k1, gen, p1))
	}
	w.arm()
	mustRefresh(t, v)
	saves, reachable, watched := w.result()
	// The load gives K1's first copy, and the save of keyfiles is given it
	// and the four new ones.
	if !slices.Equal(saves, []string{"keyfiles", "anchors"}) || watched != 1+(1+more) {
		t.Fatalf("the refresh saved %v, with %d copies watched; want keyfiles, then anchors, and %d copies, so this case does not hold", saves, watched, 1+(1+more))
	}
	if n := len(keyFileCopies(t, o.StateRoot, tv.ID)); n != 1+more {
		t.Fatalf("keyfiles holds %d copies; want %d, so this case does not hold", n, 1+more)
	}
	if reachable[0] != 0 {
		t.Errorf("as the save of anchors began, %d of the %d copies watched were reachable; want none", reachable[0], watched)
	}
}
