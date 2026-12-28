// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests first written for the "step7" prototype: the two MAJOR fixes of the
// checks of the revision of sub-steps 11 and 12 that the revision left
// (per-row-maps-break-q3 with accept-holds-every-dropped-seen-entry, and
// s4-7-carry-reachable-before-m7, the latter a case of
// TestAcceptRebuildsKeyState), and the rest of accepting step 7.

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// faultOpen opens the vault of a again, its state reached through a
// faultDir, which it returns.
func (a *acceptFixture) faultOpen() *faultDir {
	a.t.Helper()
	var fd *faultDir
	a.o.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := state.Open(root, vault)
		if err != nil {
			return nil, err
		}
		fd = newFaultDir(d)
		return fd, nil
	}
	a.open()
	return fd
}

// countOf returns how many of calls are call.
func countOf(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// dropChain merges n segments of one chain of tag 2 under K1, one folder put
// each, then removes their files from log/, so that the next full listing
// finds every one missing; it returns the segments' bytes.
func (a *acceptFixture) dropChain(n int) [][]byte {
	a.t.Helper()
	var segs [][]byte
	var prev [32]byte
	for seq := 1; seq <= n; seq++ {
		b := a.tv.segmentOf(a.k1, 2, uint64(seq), prev, folderPut(2, byte(seq), int64(seq)))
		plantFile(a.t, a.f.Root(), "log/"+segName(b), b)
		segs = append(segs, b)
		prev = sha256.Sum256(b)
	}
	mustRefresh(a.t, a.v)
	for _, b := range segs {
		if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(b)))); err != nil {
			a.t.Fatal(err)
		}
	}
	return segs
}

// TestAcceptReadsDroppedRowsFromMemory checks that planning and accepting
// take the tag and sequence number of each row they drop from the seen set
// in memory, and never load the seen entries of every dropped row, which
// held about 208 bytes a row, 40 MiB at 200,000 rows, past the room
// decision Q3 leaves (findings per-row-maps-break-q3 and
// accept-holds-every-dropped-seen-entry of the checks of the revision of
// sub-steps 11 and 12): PlanAcceptFolder loads no seen/xx file, and
// AcceptFolder loads each seen/xx file it changes once, for the seen
// reset, while the plan's Missing and AcceptResult's Unknown, for a dropped
// segment whose facts file is lost, carry each segment's tag and sequence
// number. F-103 and F-129 are the closest rules (decision Q7): the sequence
// numbers and version ids listed.
//
// Rules: F-103, F-129.
// Break it by: load the seen entries of the dropped rows again
// (seenEntries) in buildPlan or acceptedList.
func TestAcceptReadsDroppedRowsFromMemory(t *testing.T) {
	a := newAcceptFixture(t, "accept reads dropped rows from memory")
	segs := a.dropChain(6)
	a.v.Close()
	shards := map[byte]bool{}
	seqOf := map[wire.ObjectID]uint64{}
	for i, b := range segs {
		id := wire.ObjectIDOf(b)
		shards[id[0]] = true
		seqOf[id] = uint64(i + 1)
	}
	// The sixth segment's facts file is lost, so its versions are unknown.
	lost := wire.ObjectIDOf(segs[5])
	if err := os.Remove(filepath.Join(stateDirOf(a.o.StateRoot, a.tv.ID), filepath.FromSlash(factsName(segs[5])))); err != nil {
		t.Fatal(err)
	}
	fd := a.faultOpen()
	n0 := countOf(fd.Calls(), "LoadSeenShard")
	p := a.plan()
	if n := countOf(fd.Calls(), "LoadSeenShard") - n0; n != 0 {
		t.Errorf("PlanAcceptFolder loads %d seen/xx files, want none", n)
	}
	if len(p.Missing) != len(segs) {
		t.Fatalf("the plan lists %d segments as missing, want %d", len(p.Missing), len(segs))
	}
	for _, m := range p.Missing {
		if m.Tag != ([16]byte{2}) || m.Seq != seqOf[m.ObjectID] {
			t.Errorf("the plan lists %x at tag %x, sequence %d, want tag 2, sequence %d", m.ObjectID, m.Tag, m.Seq, seqOf[m.ObjectID])
		}
	}
	n0 = countOf(fd.Calls(), "LoadSeenShard")
	res, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
	if err != nil {
		t.Fatalf("AcceptFolder: %v", err)
	}
	if n := countOf(fd.Calls(), "LoadSeenShard") - n0; n != len(shards) {
		t.Errorf("AcceptFolder loads %d seen/xx files, want %d, each file the seen reset changes once", n, len(shards))
	}
	if len(res.Versions) != len(segs)-1 {
		t.Errorf("AcceptResult lists %d versions, want %d", len(res.Versions), len(segs)-1)
	}
	if len(res.Unknown) != 1 || res.Unknown[0].ObjectID != lost || res.Unknown[0].Tag != ([16]byte{2}) || res.Unknown[0].Seq != 6 {
		t.Errorf("AcceptResult's Unknown is %+v, want the sixth segment, tag 2, sequence 6", res.Unknown)
	}
}

// TestAcceptPlanHoldsBoundedNodes checks that planning keeps at most the
// plan's list of nodes in memory, never a set of every node that holds a
// version the acceptance drops (finding per-row-maps-break-q3: about 40
// bytes a node, 7.56 MiB at 200,000 nodes, past the room decision Q3
// leaves): two vaults whose dropped segments' facts files hold the same
// number of versions, of one node in the first and of a node each in the
// second, cost PlanAcceptFolder about the same allocations, under 16 bytes a
// node apart, measured with runtime.MemStats (allocations do not depend on
// the machine's load); the plan lists the 1,024 smallest nodes, NodesMore
// counting the versions of the others. F-129 is the closest rule (decision
// Q7).
//
// Rules: F-129.
// Break it by: collect the nodes of every dropped version in a map, as
// buildPlan did.
func TestAcceptPlanHoldsBoundedNodes(t *testing.T) {
	const segsN, perSeg = 16, 256
	measure := func(distinct bool) (uint64, AcceptPlan) {
		a := newAcceptFixture(t, fmt.Sprintf("accept plan holds bounded nodes %v", distinct))
		segs := a.dropChain(segsN)
		a.v.Close()
		d, err := state.Open(a.o.StateRoot, a.tv.ID)
		if err != nil {
			t.Fatal(err)
		}
		dir := stateDirOf(a.o.StateRoot, a.tv.ID)
		for s, b := range segs {
			// The facts file is replaced by one of perSeg versions, as a
			// segment of that many records gives (facts files are this
			// device's own state; a facts file is written once, so the old
			// one is removed first).
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(factsName(b)))); err != nil {
				t.Fatal(err)
			}
			f := &state.Facts{Records: make([]state.RecordFact, perSeg)}
			for i := range f.Records {
				node := [16]byte{0xee}
				if distinct {
					node = [16]byte{0xee, byte(s), byte(i), 1}
				}
				f.Records[i] = state.RecordFact{Version: [32]byte{byte(s), byte(i), 7}, Node: node, Kind: uint8(format.KindPut)}
			}
			if err := d.SaveFacts(wire.ObjectIDOf(b), f); err != nil {
				t.Fatal(err)
			}
		}
		d.Close()
		a.open()
		a.plan()
		// Two collections, not one. A collection moves what a sync.Pool
		// holds into the pool's victim cache and only the next one drops
		// it, so after one the measured call may take a buffer an earlier
		// call put back, or allocate it, by whether the runtime collected
		// in between. On Windows os.File.ReadDir takes a 64 KiB buffer
		// from such a pool: in CI on windows-latest with Go 1.26.x on
		// 2026-12-27, the measurement with one node took it and the one
		// with 4,096 allocated it, 65,608 bytes, 16 bytes a node apart.
		// After two collections, each measurement allocates it.
		runtime.GC()
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		p, err := a.v.PlanAcceptFolder(t.Context())
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Fatal(err)
		}
		return m1.TotalAlloc - m0.TotalAlloc, p
	}
	one, p1 := measure(false)
	many, pm := measure(true)
	nodes := uint64(segsN * perSeg)
	t.Logf("PlanAcceptFolder allocates %d bytes with one node, %d with %d nodes: %.1f bytes a node apart", one, many, nodes, (float64(many)-float64(one))/float64(nodes))
	if many > one && (many-one)/nodes >= 16 {
		t.Errorf("PlanAcceptFolder allocates %d bytes more with %d nodes than with one, %d bytes a node; want under 16", many-one, nodes, (many-one)/nodes)
	}
	if len(p1.Nodes) != 1 || p1.NodesMore != 0 {
		t.Errorf("with one node, the plan lists %d nodes and %d more, want 1 and 0", len(p1.Nodes), p1.NodesMore)
	}
	if len(pm.Nodes) != planListCap || pm.NodesMore != int(nodes)-planListCap {
		t.Errorf("with %d nodes, the plan lists %d nodes and %d more, want %d and %d", nodes, len(pm.Nodes), pm.NodesMore, planListCap, int(nodes)-planListCap)
	}
	for i := 1; i < len(pm.Nodes); i++ {
		if string(pm.Nodes[i-1][:]) >= string(pm.Nodes[i][:]) {
			t.Fatalf("the plan's nodes are not in ascending order at %d", i)
		}
	}
	if want := (format.NodeID{0xee, 0, 0, 1}); len(pm.Nodes) > 0 && pm.Nodes[0] != want {
		t.Errorf("the plan's first node is %x, want the smallest, %x", pm.Nodes[0], want)
	}
}
