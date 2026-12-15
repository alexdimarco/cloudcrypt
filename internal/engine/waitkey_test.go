// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// waitingFor returns the entry of timers.WaitingForKey of the segment id in
// this device's state of vault under root, and whether it holds one.
func waitingFor(t *testing.T, root string, vault [16]byte, id wire.ObjectID) (state.WaitingSegment, bool) {
	t.Helper()
	for _, w := range loadTimers(t, root, vault).WaitingForKey {
		if w.ObjectID == id {
			return w, true
		}
	}
	return state.WaitingSegment{}, false
}

// wantKeyWait fails t unless w, a count of Status.Waiting, counts count
// segments, none past the grace, the oldest first seen at oldest (zero when
// count is 0).
func wantKeyWait(t *testing.T, when string, w WaitCount, count int, oldest time.Time) {
	t.Helper()
	if w.Count != count || w.PastGrace != 0 || !w.Oldest.Equal(oldest) {
		t.Fatalf("%s: Status counts %d segments, %d past the grace, the oldest first seen at %v; want %d, 0, at %v",
			when, w.Count, w.PastGrace, w.Oldest.UTC(), count, oldest)
	}
}

// TestWaitingForKey checks a segment and a pack under a key the device does
// not hold (F-187, F-023; design 5.5 step 2, 5.7 and 11.3; the slice 4
// plan's 6.5, built in its sub-step 10, part 10.5). The vault folder holds
// K1's key file, and a segment under K2 that puts a file whose one chunk is
// in a pack under K2. Opened with K1's password:
//   - the segment is not merged: the view lacks the file;
//   - Status.Waiting.ForKey counts it, first seen at Open, and timers keeps
//     that time, by its object id with K2's key id
//     (state.WaitingSegment), across a restart an hour later;
//   - a Read of an Entry that names the pack's chunk, which the test makes,
//     the view holding none, waits (wire.Waiting).
//
// K2's key file then arrives, of fileGen 1, its history block listing K1
// with K1's key, and Unlock with K2's password is a verified key
// replacement, not ErrStaleKey (B2 of the binding of a key id to its key,
// the owner's decision on question Q24 of the plan). After the next
// refresh:
//   - the segment merges, and the file reads through Entry and Read;
//   - the Entry made before the Unlock reads too, with the keys the Unlock
//     brought;
//   - Status.Waiting.ForKey counts none, and timers keeps no time for it.
//
// And a segment under K1, written after the replacement, opens under a key
// the device holds that is no longer current: it is not merged, and
// Status.Waiting.RetiredKey counts it from the refresh that first lists it,
// ForKey none (S4-2).
//
// Rules: F-187, F-023.
// Break it by: class a segment whose key id is not held as not authentic
// (ForKey counts none at Open; that class rests on the keys held too, so the
// segment is read again and merged once they change all the same); or, in
// Read, class a pack whose key id is not held as not delivered (the Read at
// Open fails); or give a waiting segment the time of each Open (the
// restart fails); or keep the time of a segment that merged (ForKey after
// the Unlock fails); or count a segment under a retired key as waiting for
// a key not held (the last step fails).
func TestWaitingForKey(t *testing.T) {
	tv := newTestVault(t, "waiting for key")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, clock := testOptions(t, "waiting for key")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	data := bytes.Repeat([]byte("under K2 "), 300)
	pack, refs := packOf(t, tv, k2, data)
	plantFile(t, f.Root(), format.PackPath(refs[0].Object), pack)
	node := format.NodeID{0x40, 1}
	s2 := tv.segmentOf(k2, 0x40, 1, [32]byte{}, filePut(node, "a file under K2", 1, refs))
	plantFile(t, f.Root(), "log/"+segName(s2), s2)
	id2 := wire.ObjectIDOf(s2)
	u1 := Unlocker{Password: []byte(p1), VaultID: tv.ID}

	t0 := clock.Now()
	v := mustOpen(t, f, u1, o)
	if _, ok := v.Snapshot().Node(node); ok {
		t.Fatal("at Open, the view shows the file of the segment under K2, whose key the session does not hold")
	}
	wantKeyWait(t, "at Open, waiting for K2", v.Status().Waiting.ForKey, 1, t0)
	if w, ok := waitingFor(t, o.StateRoot, tv.ID, id2); !ok || w.KeyID != k2.ID || w.FirstSeen != t0.UnixNano() {
		t.Errorf("at Open, timers gives the segment under K2 %+v (%v); want K2's key id, first seen at %v", w, ok, t0)
	}
	before := Entry{Size: uint64(len(data)), KeyID: k2.ID, Chunks: refs}
	if _, err := readAll(t, v, before); wire.ClassOf(err) != wire.Waiting {
		t.Errorf("at Open, a Read of the pack under K2 gives %v; want an error of class waiting (F-187)", err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	clock.Advance(time.Hour)
	v = mustOpen(t, f, u1, o)
	defer v.Close()
	wantKeyWait(t, "after a restart an hour later, waiting for K2", v.Status().Waiting.ForKey, 1, t0)

	putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1)))
	if err := v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K2's password: %v", err)
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(node); !ok {
		t.Fatal("after the Unlock and a refresh, the view lacks the file of the segment under K2")
	}
	if got, err := readAll(t, v, headEntry(t, v, node)); err != nil || !bytes.Equal(got, data) {
		t.Errorf("after the Unlock, the file under K2 reads %d bytes, %v; want its %d", len(got), err, len(data))
	}
	if got, err := readAll(t, v, before); err != nil || !bytes.Equal(got, data) {
		t.Errorf("after the Unlock, the Entry made before it reads %d bytes, %v; want its %d", len(got), err, len(data))
	}
	wantKeyWait(t, "after the Unlock and a refresh, waiting for a key", v.Status().Waiting.ForKey, 0, time.Time{})
	if w, ok := waitingFor(t, o.StateRoot, tv.ID, id2); ok {
		t.Errorf("after the Unlock and a refresh, timers keeps %+v for the segment that merged; want none", w)
	}

	s1 := tv.segmentOf(k1, 0x41, 1, [32]byte{}, folderPut(0x41, 1, 1))
	plantFile(t, f.Root(), "log/"+segName(s1), s1)
	clock.Advance(o.Limits.FullListing)
	t1 := clock.Now()
	mustRefresh(t, v)
	if _, ok := v.Snapshot().Node(format.NodeID{0x41, 1}); ok {
		t.Error("the view shows the folder of a segment under K1, written after K2 replaced it")
	}
	st := v.Status()
	wantKeyWait(t, "a segment under the retired K1, waiting under a retired key", st.Waiting.RetiredKey, 1, t1)
	wantKeyWait(t, "a segment under the retired K1, waiting for a key", st.Waiting.ForKey, 0, time.Time{})
}
