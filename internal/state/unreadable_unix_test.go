// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//go:build unix

package state

import (
	"errors"
	"io/fs"
	"os"
	"testing"
)

// makeUnreadable sets each path to mode 0 until the test ends, and reports
// whether the process then cannot read the first one: root can read such a
// file anyway.
func makeUnreadable(t *testing.T, paths ...string) bool {
	t.Helper()
	for _, p := range paths {
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p, 0o600) })
	}
	_, err := os.ReadFile(paths[0])
	return err != nil
}

// TestUnreadableCopiesAreNotDamage makes copies of each durable file
// unreadable (mode 0): both copies, or one beside a damaged or a missing
// other. The Load is then an error that wraps the cause, permission denied,
// and is not ErrDamaged: a copy that cannot be read now is not damage (6.1
// words the stop for copies that "cannot be decoded"), and the engine tries
// again. One unreadable copy beside a good one still loads. The same holds
// for facts files, whose error is then not ErrFactsDamaged, and for the
// manifest, whose Open fails with the cause instead of reading it as
// damaged. Where the process can read a file of mode 0 anyway, as root can,
// the test cannot make a copy unreadable and skips; the must-run check then
// fails the CI job, so the skip is seen.
// Break it by: in loadTwo, return ErrDamaged without checking whether a
// copy could not be read (unreadable).
func TestUnreadableCopiesAreNotDamage(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	for _, c := range durableCases() {
		p1 := statePath(root, c.name)
		p2 := p1 + secondSuffix
		good := readFile(t, p1)
		for _, k := range []struct {
			what       string
			unreadable []string
			other      func() // what happens to the other copy
		}{
			{"both copies unreadable", []string{p1, p2}, func() {}},
			{"<name> unreadable, <name>.2 damaged", []string{p1}, func() { damage(t, p2) }},
			{"<name> damaged, <name>.2 unreadable", []string{p2}, func() { damage(t, p1) }},
			{"<name> unreadable, <name>.2 missing", []string{p1}, func() { os.Remove(p2) }},
		} {
			k.other()
			if !makeUnreadable(t, k.unreadable...) {
				t.Skip("this process can read a file of mode 0, so no copy can be made unreadable")
			}
			if _, err := c.load(d); !errors.Is(err, fs.ErrPermission) || errors.Is(err, ErrDamaged) {
				t.Errorf("%s, %s: %v; want permission denied, not ErrDamaged", c.name, k.what, err)
			}
			for _, p := range []string{p1, p2} {
				os.Chmod(p, 0o600)
				writeFile(t, p, good)
			}
		}
		makeUnreadable(t, p2)
		loadEqual(t, d, c, c.want)
		os.Chmod(p2, 0o600)
	}

	own := statePath(root, factsName(ownFactsID))
	other := statePath(root, factsName(otherFactsID))
	for what, k := range map[string]struct {
		id    [16]byte
		paths []string
	}{
		"own facts, both copies unreadable": {ownFactsID, []string{own, own + secondSuffix}},
		"another device's facts unreadable": {otherFactsID, []string{other}},
	} {
		makeUnreadable(t, k.paths...)
		if _, err := d.LoadFacts(k.id); !errors.Is(err, fs.ErrPermission) || errors.Is(err, ErrFactsDamaged) {
			t.Errorf("%s: %v; want permission denied, not ErrFactsDamaged", what, err)
		}
	}

	mp := statePath(root, manifestName)
	makeUnreadable(t, mp, mp+secondSuffix)
	if d2, err := Open(root, testVault); !errors.Is(err, fs.ErrPermission) {
		if err == nil {
			_, err = d2.LoadManifest()
			d2.Close()
		}
		t.Errorf("Open with both manifest copies unreadable: %v; want Open to fail with permission denied", err)
	}
}
