// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// PROTOTYPE tests of the "step7" prototype: the rest of accepting step 7
// (the slice 4 plan's 4.8 step 7 and design 7.7's table), the rows of
// TestAcceptWithDamagedState that the key half left, and the refusal of
// every durable file of a newer schema.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// spoilState makes both copies of the durable file name of this device's
// state of vault under root damaged.
func spoilState(tb testing.TB, root string, vault [16]byte, name string) {
	tb.Helper()
	dir := stateDirOf(root, vault)
	plantFile(tb, dir, name, []byte("damaged"))
	plantFile(tb, dir, name+".2", []byte("damaged too"))
}

// newerState rewrites both copies of the durable file name of this device's
// state of vault under root as a newer build would write them (newerSchema).
func newerState(tb testing.TB, root string, vault [16]byte, name string) {
	tb.Helper()
	dir := stateDirOf(root, vault)
	for _, n := range []string{name, name + ".2"} {
		plantFile(tb, dir, n, newerSchema(readFile(tb, dir, n)))
	}
}

// seenShardOf returns the name of the seen/xx file of the segment b.
func seenShardOf(b []byte) string { return fmt.Sprintf("seen/%02x", wire.ObjectIDOf(b)[0]) }

// ownShardOf returns the name of own/<tag>-<n>.
func ownShardOf(tag [16]byte, n uint32) string {
	return fmt.Sprintf("own/%s-%d", hex.EncodeToString(tag[:]), n)
}

// listsDamaged reports whether p lists the state file name as damaged, or,
// with newer, as of a newer schema.
func listsDamaged(p AcceptPlan, name string, newer bool) bool {
	return slices.Contains(p.Damaged, DamagedFile{Name: name, Newer: newer})
}

// openStateRO opens this device's state of vault under root read-only.
func openStateRO(tb testing.TB, root string, vault [16]byte) *state.Dir {
	tb.Helper()
	d, err := state.OpenReadOnly(root, vault)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { d.Close() })
	return d
}

// seenTagOf returns what seen/tags holds of tag in this device's state.
func seenTagOf(tb testing.TB, root string, vault [16]byte, tag [16]byte) (state.SeenTag, bool) {
	tb.Helper()
	st, err := openStateRO(tb, root, vault).LoadSeenTags()
	if err != nil {
		tb.Fatalf("seen/tags loads with %v", err)
	}
	for _, e := range st.Tags {
		if e.Tag == tag {
			return e, true
		}
	}
	return state.SeenTag{}, false
}

// entryOf returns the entry of id that this device's seen/xx file of id's
// shard holds.
func entryOf(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) (state.SeenEntry, bool) {
	tb.Helper()
	sh, err := openStateRO(tb, root, vault).LoadSeenShard(id[0])
	if err != nil {
		tb.Fatalf("seen/%02x loads with %v", id[0], err)
	}
	for _, e := range sh.Entries {
		if e.ObjectID() == [16]byte(id) {
			return e, true
		}
	}
	return state.SeenEntry{}, false
}

// inView reports whether v's view holds node.
func inView(v *Vault, node format.NodeID) bool {
	_, ok := v.Snapshot().Node(node)
	return ok
}

// ownSeg is an own segment of tag {9} that a test records in this device's
// state as slice 5's Commit will (plantOwn).
type ownFixtureSeg struct {
	b       []byte
	seq     uint64
	version [32]byte
	node    format.NodeID
}

// plantOwn records in this device's state, with the vault closed, the own
// chain of tag {9} with NextSeq next, a published line in its own shard for
// each segment of segs, and each segment's own facts file (two copies) naming
// its one version.
func plantOwn(t *testing.T, a *acceptFixture, next uint64, segs ...ownFixtureSeg) {
	t.Helper()
	d, err := state.Open(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tag := [16]byte{9}
	shards := map[uint32][]state.OwnLine{}
	var last [32]byte
	for _, s := range segs {
		sum := sha256.Sum256(s.b)
		n, _ := state.OwnShardOf(s.seq)
		shards[n] = append(shards[n], state.OwnLine{Seq: s.seq, SHA256: sum, KeyID: a.k1.ID, State: state.OwnPublished})
		if err := d.SaveFacts(wire.ObjectIDOf(s.b), &state.Facts{Own: true, Records: []state.RecordFact{{Version: s.version, Node: s.node, Kind: uint8(format.KindPut)}}}); err != nil {
			t.Fatal(err)
		}
		last = sum
	}
	for n, lines := range shards {
		if err := d.SaveOwnTag(tag, n, &state.OwnShard{Lines: lines}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SaveOwnChain(&state.OwnChain{Tag: tag, NextSeq: next, Prev: last}); err != nil {
		t.Fatal(err)
	}
}

// ownSegment returns an own segment of tag {9} at seq, after prev, putting
// the folder node {9, n}, with its version id as plantOwn records it.
func (a *acceptFixture) ownSegment(seq uint64, prev [32]byte, n byte) ownFixtureSeg {
	return ownFixtureSeg{
		b: a.tv.segmentOf(a.k1, 9, seq, prev, folderPut(9, n, int64(seq))), seq: seq,
		version: [32]byte{9, n}, node: format.NodeID{9, n},
	}
}

// acceptOK accepts the folder as the plan p shows it with the first
// password, and fails t on an error.
func (a *acceptFixture) acceptOK(p AcceptPlan) AcceptResult {
	a.t.Helper()
	r, err := a.v.AcceptFolder(a.t.Context(), a.pw(a.p1), p)
	if err != nil {
		a.t.Fatalf("AcceptFolder: %v", err)
	}
	return r
}

// settled fails t unless, after a refresh and after a reopen, no stop of
// local state is listed and the view is not report-only, and a new plan
// lists nothing as damaged.
func (a *acceptFixture) settled(when string) {
	a.t.Helper()
	mustRefresh(a.t, a.v)
	notStopped(a.t, when, a.v)
	a.v.Close()
	a.open()
	notStopped(a.t, when+", after a reopen", a.v)
	if p := a.plan(); len(p.Damaged) > 0 {
		a.t.Errorf("%s, after a reopen: the plan lists %+v as damaged", when, p.Damaged)
	}
}

// TestAcceptWithDamagedState checks the rest of step 7 of accepting the
// folder (the slice 4 plan's 4.8 step 7; design 7.7's table, its notes, and
// the dated notes the step7 prototype proposes beside them), one durable
// file damaged in both copies in each case, the key half being
// TestAcceptRebuildsKeyState's: the plan lists the file, accepting rebuilds
// it, lists what left the view, ends S4-7, and a reopen and a new plan find
// nothing damaged.
//   - seen/xx: the file of a segment still in the folder and that of one
//     that left. The row of the first comes back from its facts file and its
//     bytes, read and opened again, so its node is in the view right after
//     the acceptance (S4-2); the versions of the second are listed from its
//     facts file; seen/tags comes down to the rows kept.
//   - seen/tags: rebuilt from the rows kept, each tag's highest merged
//     sequence number with its SHA-256.
//   - own/chain: a fresh tag at sequence 1 with a zero previous hash, the
//     old tag kept in OldTags, the own shard kept, and the own version that
//     left the folder listed.
//   - an own shard older than the latest, which Open does not load (finding
//     damaged-older-own-shard-blocks-accepting): the plan loads every own
//     file the manifest names, so it lists the shard and S4-7 starts; the
//     shard is rewritten empty, a fresh tag drawn, and the own version of a
//     line it held is listed from its own facts file (finding
//     damaged-own-shard-loses-own-versions).
//   - the latest own shard, which Open loads: listed under its own name,
//     rewritten, and its own version listed from its facts file.
//   - refused: rebuilt empty, until slice 6 judges refused segments again.
//   - accepted: rebuilt from this acceptance's entries alone; the entries
//     pending before are lost, as the plan said by listing the file.
//   - the manifest: every durable file it cannot say was never written
//     counts as damaged; each is rebuilt, then the manifest, and the view
//     keeps the merged segment.
//   - the manifest beside a damaged older own shard: the plan finds the
//     own files among the files present (state.Dir.DurablePresent), so it
//     lists the shard, which is rewritten before the manifest names it
//     again, and own counts as damaged, so both own versions are listed.
//
// F-012 and F-014 (a row comes back only for bytes that hash to its object
// id, under its correct name), F-102 and F-104 (a fresh tag of 16 random
// bytes, sequence 1, a zero previous hash) and F-108 (seen/tags) are the
// rules these cases touch; no rule covers local state's own files (the
// plan's decision Q15). PROTOTYPE (step7).
//
// Rules: F-012, F-014, F-102, F-104, F-108.
// Break it by: refuse in AcceptFolder every damaged durable file but anchors
// and keyfiles, as the revision's prototype did (stateRefusal).
func TestAcceptWithDamagedState(t *testing.T) {
	t.Run("seen/xx", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds seen/xx")
		sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		sb := a.tv.segmentOf(a.k1, 2, 2, sha256.Sum256(sa), folderPut(2, 2, 2))
		for _, b := range [][]byte{sa, sb} {
			plantFile(t, a.f.Root(), "log/"+segName(b), b)
		}
		mustRefresh(t, a.v)
		a.v.Close()
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(sb)))); err != nil {
			t.Fatal(err)
		}
		spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sa))
		spoilState(t, a.o.StateRoot, a.tv.ID, seenShardOf(sb))
		a.open()
		p := a.plan()
		if !listsDamaged(p, seenShardOf(sa), false) || !listsDamaged(p, seenShardOf(sb), false) {
			t.Fatalf("the plan lists %+v as damaged, want %s and %s", p.Damaged, seenShardOf(sa), seenShardOf(sb))
		}
		r := a.acceptOK(p)
		if !listsVersion(r, versionOf(t, a, sb)) {
			t.Errorf("AcceptResult lists %+v, want the version of the segment that left the folder", r.Versions)
		}
		if listsVersion(r, versionOf(t, a, sa)) {
			t.Error("AcceptResult lists the version of the segment still in the folder")
		}
		if !inView(a.v, format.NodeID{2, 1}) {
			t.Error("right after accepting, the view does not hold the node of the segment still in the folder")
		}
		if inView(a.v, format.NodeID{2, 2}) {
			t.Error("right after accepting, the view holds the node of the segment that left")
		}
		if e, ok := entryOf(t, a.o.StateRoot, a.tv.ID, wire.ObjectIDOf(sa)); !ok || e.Gone || e.Seq != 1 || e.Tag != ([16]byte{2}) || e.SHA256 != sha256.Sum256(sa) {
			t.Errorf("the rebuilt %s holds %+v (%v) for the segment still in the folder, want its row", seenShardOf(sa), e, ok)
		}
		if tg, ok := seenTagOf(t, a.o.StateRoot, a.tv.ID, [16]byte{2}); !ok || tg.HighestSeq != 1 || tg.HighestHash != sha256.Sum256(sa) {
			t.Errorf("seen/tags holds %+v (%v) for tag 2, want sequence 1, the row kept", tg, ok)
		}
		a.settled("after accepting")
		if !inView(a.v, format.NodeID{2, 1}) {
			t.Error("after a reopen, the view does not hold the node of the segment still in the folder")
		}
	})

	t.Run("seen/tags", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds seen/tags")
		sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		sb := a.tv.segmentOf(a.k1, 2, 2, sha256.Sum256(sa), folderPut(2, 2, 2))
		sc := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 3))
		for _, b := range [][]byte{sa, sb, sc} {
			plantFile(t, a.f.Root(), "log/"+segName(b), b)
		}
		mustRefresh(t, a.v)
		a.v.Close()
		spoilState(t, a.o.StateRoot, a.tv.ID, "seen/tags")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "seen/tags", false) {
			t.Fatalf("the plan lists %+v as damaged, want seen/tags", p.Damaged)
		}
		a.acceptOK(p)
		for _, want := range []struct {
			tag byte
			seq uint64
			b   []byte
		}{{2, 2, sb}, {3, 1, sc}} {
			if tg, ok := seenTagOf(t, a.o.StateRoot, a.tv.ID, [16]byte{want.tag}); !ok || tg.HighestSeq != want.seq || tg.HighestHash != sha256.Sum256(want.b) {
				t.Errorf("the rebuilt seen/tags holds %+v (%v) for tag %d, want sequence %d and its SHA-256", tg, ok, want.tag, want.seq)
			}
		}
		a.settled("after accepting")
	})

	t.Run("own/chain", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds own/chain")
		a.v.Close()
		own := a.ownSegment(1, [32]byte{}, 1)
		plantOwn(t, a, 2, own)
		spoilState(t, a.o.StateRoot, a.tv.ID, "own/chain")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "own/chain", false) {
			t.Fatalf("the plan lists %+v as damaged, want own/chain", p.Damaged)
		}
		r := a.acceptOK(p)
		if !listsVersion(r, own.version) || !r.Versions[0].Own {
			t.Errorf("AcceptResult lists %+v, want the own version that left the folder, first", r.Versions)
		}
		c, err := openStateRO(t, a.o.StateRoot, a.tv.ID).LoadOwnChain()
		if err != nil {
			t.Fatalf("own/chain loads with %v", err)
		}
		if c.Tag == ([16]byte{}) || c.Tag == ([16]byte{9}) || c.NextSeq != 1 || c.Prev != ([32]byte{}) || !slices.Contains(c.OldTags, [16]byte{9}) {
			t.Errorf("the rebuilt own/chain is %+v, want a fresh tag at sequence 1, a zero previous hash and tag 9 among the old tags", c)
		}
		if sh, err := openStateRO(t, a.o.StateRoot, a.tv.ID).LoadOwnTag([16]byte{9}, 0); err != nil || len(sh.Lines) != 1 {
			t.Errorf("the own shard of tag 9 loads %v with %v, want its line kept", sh, err)
		}
		a.settled("after accepting")
		if err := a.v.AckAccepted([]format.VersionID{format.VersionID(own.version)}, nil); err != nil {
			t.Fatal(err)
		}
		if r := a.acceptOK(a.plan()); listsVersion(r, own.version) {
			t.Error("a later acceptance lists again the own version the caller confirmed")
		}
	})

	t.Run("an older own shard", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds an older own shard")
		a.v.Close()
		early := a.ownSegment(1, [32]byte{}, 1)
		late := a.ownSegment(257, sha256.Sum256(early.b), 2)
		plantOwn(t, a, 258, early, late)
		spoilState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 0))
		a.open()
		if hasStop(a.v.Status(), StopStateDamaged) {
			t.Fatal("Open loads the older own shard, so this case does not hold")
		}
		p := a.plan()
		if !listsDamaged(p, ownShardOf([16]byte{9}, 0), false) {
			t.Fatalf("the plan lists %+v as damaged, want %s", p.Damaged, ownShardOf([16]byte{9}, 0))
		}
		if !hasStop(a.v.Status(), StopStateDamaged) {
			t.Error("the damage the plan found does not stop the vault")
		}
		r := a.acceptOK(p)
		if !listsVersion(r, early.version) || !listsVersion(r, late.version) {
			t.Errorf("AcceptResult lists %+v, want both own versions, that of the damaged shard's line from its own facts file", r.Versions)
		}
		d := openStateRO(t, a.o.StateRoot, a.tv.ID)
		if sh, err := d.LoadOwnTag([16]byte{9}, 0); err != nil || len(sh.Lines) != 0 {
			t.Errorf("the damaged own shard loads %v with %v, want it rewritten empty", sh, err)
		}
		if sh, err := d.LoadOwnTag([16]byte{9}, 1); err != nil || len(sh.Lines) != 1 {
			t.Errorf("the whole own shard loads %v with %v, want its line kept", sh, err)
		}
		if c, err := d.LoadOwnChain(); err != nil || c.Tag == ([16]byte{9}) || c.NextSeq != 1 {
			t.Errorf("own/chain is %+v (%v) after accepting a damaged own shard, want a fresh tag", c, err)
		}
		a.settled("after accepting")
	})

	t.Run("the latest own shard", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds the latest own shard")
		a.v.Close()
		own := a.ownSegment(1, [32]byte{}, 1)
		plantOwn(t, a, 2, own)
		spoilState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 0))
		a.open()
		p := a.plan()
		if !listsDamaged(p, ownShardOf([16]byte{9}, 0), false) || len(p.Damaged) != 1 {
			t.Fatalf("the plan lists %+v as damaged, want %s alone", p.Damaged, ownShardOf([16]byte{9}, 0))
		}
		if r := a.acceptOK(p); !listsVersion(r, own.version) || !r.Versions[0].Own {
			t.Errorf("AcceptResult lists %+v, want the own version from its own facts file", r.Versions)
		}
		a.settled("after accepting")
	})

	t.Run("refused", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds refused")
		a.v.Close()
		d, err := state.Open(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SaveRefused(&state.Refused{Segments: []state.RefusedSegment{{SHA256: [32]byte{7}, Tag: [16]byte{7}, Seq: 1}}}); err != nil {
			t.Fatal(err)
		}
		d.Close()
		spoilState(t, a.o.StateRoot, a.tv.ID, "refused")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "refused", false) {
			t.Fatalf("the plan lists %+v as damaged, want refused", p.Damaged)
		}
		a.acceptOK(p)
		if f, err := openStateRO(t, a.o.StateRoot, a.tv.ID).LoadRefused(); err != nil || len(f.Segments) != 0 {
			t.Errorf("refused loads %+v with %v, want it rebuilt empty", f, err)
		}
		a.settled("after accepting")
	})

	t.Run("accepted", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds accepted")
		segs := a.dropChain(2)
		// The first acceptance drops both segments; their versions stay
		// pending. Then a third segment merges and leaves.
		a.acceptOK(a.plan())
		sc := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 3))
		plantFile(t, a.f.Root(), "log/"+segName(sc), sc)
		mustRefresh(t, a.v)
		a.v.Close()
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(sc)))); err != nil {
			t.Fatal(err)
		}
		spoilState(t, a.o.StateRoot, a.tv.ID, "accepted")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "accepted", false) {
			t.Fatalf("the plan lists %+v as damaged, want accepted", p.Damaged)
		}
		r := a.acceptOK(p)
		if len(r.Versions) != 1 || !listsVersion(r, versionOf(t, a, sc)) {
			t.Errorf("AcceptResult lists %+v, want the third segment's version alone, the pending ones being lost with accepted", r.Versions)
		}
		if listsVersion(r, versionOf(t, a, segs[0])) {
			t.Error("AcceptResult lists a version of the damaged accepted list")
		}
		if pend, err := a.v.PendingAccepted(); err != nil || len(pend.Versions) != 1 {
			t.Errorf("PendingAccepted gives %+v (%v), want the third segment's version", pend.Versions, err)
		}
		a.settled("after accepting")
	})

	t.Run("the manifest", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds the manifest")
		sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, a.f.Root(), "log/"+segName(sa), sa)
		mustRefresh(t, a.v)
		a.v.Close()
		spoilState(t, a.o.StateRoot, a.tv.ID, "manifest")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "the manifest", false) {
			t.Fatalf("the plan lists %+v as damaged, want the manifest", p.Damaged)
		}
		a.acceptOK(p)
		if names, err := openStateRO(t, a.o.StateRoot, a.tv.ID).LoadManifest(); err != nil || !slices.Contains(names, "anchors") || !slices.Contains(names, seenShardOf(sa)) {
			t.Errorf("the manifest names %v (%v), want anchors and %s among them", names, err, seenShardOf(sa))
		}
		if !inView(a.v, format.NodeID{2, 1}) {
			t.Error("right after accepting, the view does not hold the merged segment's node")
		}
		a.settled("after accepting")
		if !inView(a.v, format.NodeID{2, 1}) {
			t.Error("after a reopen, the view does not hold the merged segment's node")
		}
	})

	t.Run("the manifest beside a damaged older own shard", func(t *testing.T) {
		a := newAcceptFixture(t, "accept rebuilds the manifest beside own files")
		a.v.Close()
		early := a.ownSegment(1, [32]byte{}, 1)
		late := a.ownSegment(257, sha256.Sum256(early.b), 2)
		plantOwn(t, a, 258, early, late)
		spoilState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 0))
		spoilState(t, a.o.StateRoot, a.tv.ID, "manifest")
		a.open()
		p := a.plan()
		if !listsDamaged(p, "the manifest", false) || !listsDamaged(p, ownShardOf([16]byte{9}, 0), false) {
			t.Fatalf("the plan lists %+v as damaged, want the manifest and %s", p.Damaged, ownShardOf([16]byte{9}, 0))
		}
		r := a.acceptOK(p)
		if !listsVersion(r, early.version) || !listsVersion(r, late.version) {
			t.Errorf("AcceptResult lists %+v, want both own versions", r.Versions)
		}
		d := openStateRO(t, a.o.StateRoot, a.tv.ID)
		if sh, err := d.LoadOwnTag([16]byte{9}, 0); err != nil || len(sh.Lines) != 0 {
			t.Errorf("the damaged own shard loads %v with %v, want it rewritten empty", sh, err)
		}
		if names, err := d.LoadManifest(); err != nil || !slices.Contains(names, ownShardOf([16]byte{9}, 1)) {
			t.Errorf("the manifest names %v (%v), want the whole own shard among them", names, err)
		}
		a.settled("after accepting")
	})
}

// versionOf returns the version id of the first record of the segment b,
// a test segment sealed under K1.
func versionOf(t *testing.T, a *acceptFixture, b []byte) [32]byte {
	t.Helper()
	seg, err := format.OpenSegment(b, &a.k1.Key)
	if err != nil {
		t.Fatalf("opening a test segment: %v", err)
	}
	for _, rec := range seg.Records() {
		return [32]byte(rec.VersionID)
	}
	t.Fatal("a test segment holds no record")
	return [32]byte{}
}

// TestAcceptRefusesNewerState checks that accepting the folder refuses,
// with an error wrapping state.ErrNewer and nothing written, while any
// durable file of this device's state is of a newer schema, which only a
// newer build reads and which this build never writes (design 6.1; the
// accept-whole design's open item 3), whichever file it is: a seen/xx file,
// seen/tags, own/chain, the latest own shard, an older one, which Open does
// not load and the plan does (finding damaged-older-own-shard-blocks-
// accepting), refused, accepted, the manifest and anchors (keyfiles is
// TestAcceptRebuildsKeyState's); and that the plan lists the file as newer.
// F-108 is the closest rule (decision Q7; no rule covers local state's own
// files, the plan's decision Q15). PROTOTYPE (step7).
//
// Rules: F-108.
// Break it by: let stateRefusal pass a durable file of a newer schema.
func TestAcceptRefusesNewerState(t *testing.T) {
	setup := func(t *testing.T, name string) (*acceptFixture, []byte) {
		a := newAcceptFixture(t, "accept refuses newer "+name)
		sa := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
		plantFile(t, a.f.Root(), "log/"+segName(sa), sa)
		mustRefresh(t, a.v)
		a.v.Close()
		early := a.ownSegment(1, [32]byte{}, 1)
		late := a.ownSegment(257, sha256.Sum256(early.b), 2)
		plantOwn(t, a, 258, early, late)
		d, err := state.Open(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{
			d.SaveRefused(&state.Refused{}),
			d.SaveAccepted(&state.Accepted{Versions: []state.AcceptedVersion{{Version: [32]byte{5}}}}),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
		d.Close()
		return a, sa
	}
	// "seen/xx" stands for the seen/xx file of the merged segment.
	for _, name := range []string{"seen/xx", "seen/tags", "own/chain", ownShardOf([16]byte{9}, 1), ownShardOf([16]byte{9}, 0), "refused", "accepted", "manifest", "anchors"} {
		t.Run(name, func(t *testing.T) {
			a, sa := setup(t, name)
			if name == "seen/xx" {
				name = seenShardOf(sa)
			}
			newerState(t, a.o.StateRoot, a.tv.ID, name)
			a.open()
			p := a.plan()
			listed := name
			if name == "manifest" {
				listed = "the manifest"
			}
			if !listsDamaged(p, listed, true) {
				t.Errorf("the plan lists %+v, want %s as newer", p.Damaged, listed)
			}
			before, puts := a.protected(), a.puts()
			if _, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p); !errors.Is(err, state.ErrNewer) {
				t.Errorf("AcceptFolder with %s of a newer schema gives %v, want an error wrapping state.ErrNewer", name, err)
			}
			wantKept(t, "newer "+name, before, a.protected())
			if n := a.puts(); n != puts {
				t.Errorf("newer %s: %d PutNew calls, want none", name, n-puts)
			}
		})
	}
}

// TestAcceptKeepsPresentOwnSegment checks that accepting the folder while
// S4-7 holds judges an own segment that no seen row holds present when its
// file is delivered at its correct name, though the listing keeps no record
// of a segment it admits while S4-7 holds (lister.classify): such a segment
// is neither listed in AcceptResult nor given a gone entry, and it merges
// once S4-7 has ended. Before the step7 prototype, ownGone judged it gone, so
// the device listed its version and never merged it again (a finding of the
// step7 prototype, own-present-under-s4-7-judged-gone). F-012 and F-014 are
// the rules of a segment delivered at its correct name. PROTOTYPE (step7).
//
// Rules: F-012, F-014.
// Break it by: judge an own segment with no seen row from the listing's
// tables alone (ownGone's present before the step7 prototype).
func TestAcceptKeepsPresentOwnSegment(t *testing.T) {
	a := newAcceptFixture(t, "accept keeps a present own segment")
	a.v.Close()
	own := a.ownSegment(1, [32]byte{}, 1)
	plantOwn(t, a, 2, own)
	plantFile(t, a.f.Root(), "log/"+segName(own.b), own.b)
	spoilKeyFiles(t, a.o.StateRoot, a.tv.ID, false)
	a.open()
	if !hasStop(a.v.Status(), StopStateDamaged) {
		t.Fatal("damaged keyfiles does not stop the vault, so this case does not hold")
	}
	r := a.acceptOK(a.plan())
	if listsVersion(r, own.version) {
		t.Error("AcceptResult lists the version of an own segment delivered at its correct name")
	}
	if e, ok := entryOf(t, a.o.StateRoot, a.tv.ID, wire.ObjectIDOf(own.b)); ok && e.Gone {
		t.Error("the own segment delivered at its correct name got a gone entry")
	}
	mustRefresh(t, a.v)
	if !inView(a.v, own.node) {
		t.Error("after accepting and a refresh, the own segment's node is not in the view")
	}
}
