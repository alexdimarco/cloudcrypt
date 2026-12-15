// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of sub-step 11's second part, the gaps that the port of its
// prototype left (the main Claude session's decisions J2, J9, J17 to J21
// and J23 of 2026-12-15).

import (
	"crypto/sha256"
	"testing"
)

// TestSetAsideKeyFilesRankLast checks the rank of a set-aside key file
// within S4-11's cap of rows of keys/ (keyKeeper; the main Claude session's
// decision J9 of 2026-12-15): with the cap lowered through Options to one
// row besides the key files this device records, a writer with no key
// plants two key files of the vault under a key of its own at fileGens 10
// and 11, which Lock the vault; accepting the folder sets both aside. The
// owner's password change made on another device then lands, a key file of
// the current key at fileGen 1: it ranks above both set-aside files,
// whatever their fileGens, so it takes the one row, the next refresh
// authenticates it under the session's key and records it, nothing Locks,
// and a fresh Open with the new password opens. A set-aside file is one the
// device cannot read and that Locks nothing (F-081), so ranking it last
// changes which files get a row, never which keys the device trusts.
//
// Rules: F-081, F-015.
// Break it by: in keyHeap.tier, rank a set-aside key file by its tier and
// fileGen as any other file.
func TestSetAsideKeyFilesRankLast(t *testing.T) {
	a := newAcceptFixture(t, "set-aside files rank last")
	a.v.Close()
	a.o.caps = &tableCaps{keyRows: 1, segBytes: 2 << 20, folderBytes: 128 << 10}
	a.open()
	k3 := a.tv.newKey(0)
	putKeyFile(t, a.f, 10, a.tv.keyFile(k3, 10, "a planter's password"))
	putKeyFile(t, a.f, 11, a.tv.keyFile(k3, 11, "a planter's password"))
	mustRefresh(t, a.v)
	if !hasStop(a.v.Status(), StopLockedNewKey) {
		t.Fatal("the planted key files do not Lock the vault, so this case does not hold")
	}
	a.accept(a.pw(a.p1))
	if n := len(loadAnchors(t, a.o.StateRoot, a.tv.ID).SetAside); n != 2 {
		t.Fatalf("accepting the folder set aside %d key files, want the 2 planted ones", n)
	}
	const changed = "the owner's new password"
	changedFile := a.tv.keyFile(a.k1, 1, changed)
	putKeyFile(t, a.f, 1, changedFile)
	a.clock.Advance(a.o.Limits.FullListing + 1)
	mustRefresh(t, a.v)
	st := a.v.Status()
	if len(st.Locked) > 0 {
		t.Errorf("after the owner's password change landed beside the set-aside files, Status.Locked is %+v; want the change authenticated within the one row, the set-aside files ranked below it", st.Locked)
	}
	if !recordedOf(loadAnchors(t, a.o.StateRoot, a.tv.ID)).sha[sha256.Sum256(changedFile)] {
		t.Error("anchors does not record the owner's password change, which the set-aside files kept from the one row")
	}
	a.v.Close()
	v, err := Open(t.Context(), a.s, a.pw(changed), a.o)
	if err != nil {
		t.Fatalf("Open with the owner's new password, the set-aside files still in keys/: %v", err)
	}
	v.Close()
}
