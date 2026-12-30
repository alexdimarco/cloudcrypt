// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of this device's own record while its state is damaged or of
// a newer schema (S4-7), and of the own shard of own/chain's next number
// (the slice 5 plan's notes of 2026-12-30 beside S5-32: the main Claude
// session's decisions J93 and J94, on the adversarial check of J93).

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// plantOwnAt records in this device's state of a's vault, with the vault
// closed, own/chain of tag {9} at next; when next > 1, the published line
// of next-1 in its own shard, with an own facts file; with pending, the
// pending line of next in its own shard, with an own facts file, as a
// crash after that segment's PutNew leaves them, and returns that segment,
// which it does not put in the folder.
func plantOwnAt(t *testing.T, a *acceptFixture, next uint64, pending bool) []byte {
	t.Helper()
	d, err := state.Open(a.o.StateRoot, a.tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tag := [16]byte{9}
	var prev [32]byte
	lines := map[uint32][]state.OwnLine{}
	if next > 1 {
		var pp [32]byte // zero only at sequence 1 (F-104)
		if next-1 > 1 {
			pp = [32]byte{1}
		}
		s := a.tv.segmentOf(a.k1, 9, next-1, pp, folderPut(9, 1, int64(next-1)))
		prev = sha256.Sum256(s)
		n, _ := state.OwnShardOf(next - 1)
		must(d.SaveFacts(wire.ObjectIDOf(s), &state.Facts{Own: true, Records: []state.RecordFact{{Version: [32]byte{9, 1}, Node: format.NodeID{9, 1}, Kind: uint8(format.KindPut)}}}))
		lines[n] = append(lines[n], state.OwnLine{Seq: next - 1, SHA256: prev, KeyID: a.k1.ID, State: state.OwnPublished})
	}
	var seg []byte
	if pending {
		seg = a.tv.segmentOf(a.k1, 9, next, prev, folderPut(9, 2, int64(next)))
		n, _ := state.OwnShardOf(next)
		must(d.SaveFacts(wire.ObjectIDOf(seg), &state.Facts{Own: true, Records: []state.RecordFact{{Version: [32]byte{9, 2}, Node: format.NodeID{9, 2}, Kind: uint8(format.KindPut)}}}))
		lines[n] = append(lines[n], state.OwnLine{Seq: next, SHA256: sha256.Sum256(seg), KeyID: a.k1.ID, State: state.OwnPending})
	}
	for n, ls := range lines {
		must(d.SaveOwnTag(tag, n, &state.OwnShard{Lines: ls}))
	}
	must(d.SaveRefused(&state.Refused{}))
	must(d.SaveOwnChain(&state.OwnChain{Tag: tag, NextSeq: next, Prev: prev}))
	return seg
}

// loseState removes both copies of the durable file name of this device's
// state of vault under root, as a loss of both copies leaves it.
func loseState(tb testing.TB, root string, vault [16]byte, name string) {
	tb.Helper()
	p := filepath.Join(stateDirOf(root, vault), filepath.FromSlash(name))
	for _, c := range []string{p, p + ".2"} {
		if err := os.Remove(c); err != nil {
			tb.Fatal(err)
		}
	}
}

// stateHas reports whether a copy of the durable file name of this device's
// state of vault under root exists.
func stateHas(tb testing.TB, root string, vault [16]byte, name string) bool {
	tb.Helper()
	p := filepath.Join(stateDirOf(root, vault), filepath.FromSlash(name))
	for _, c := range []string{p, p + ".2"} {
		if _, err := os.Lstat(c); err == nil {
			return true
		} else if !errors.Is(err, os.ErrNotExist) {
			tb.Fatal(err)
		}
	}
	return false
}

// tagSeq is a segment's device tag and sequence number (F-102, F-103).
type tagSeq struct {
	tag [16]byte
	seq uint64
}

func (s tagSeq) String() string { return fmt.Sprintf("tag %x at %d", s.tag[:2], s.seq) }

// segmentNumbers returns the device tag and sequence number of each
// segment of a's vault folder, opened under K1, with those of extra,
// segments held back from the folder.
func segmentNumbers(t *testing.T, a *acceptFixture, extra ...[]byte) []tagSeq {
	t.Helper()
	var out []tagSeq
	add := func(b []byte, where string) {
		seg, err := format.OpenSegment(b, &a.k1.Key)
		if err != nil {
			t.Fatalf("opening the segment %s: %v", where, err)
		}
		out = append(out, tagSeq{seg.DeviceTag, seg.Seq})
	}
	for _, rel := range filesUnder(t, a.f.Root()) {
		if strings.HasPrefix(rel, "log/") && strings.HasSuffix(rel, ".ccj") {
			add(readFile(t, a.f.Root(), rel), rel)
		}
	}
	for _, b := range extra {
		add(b, "held back")
	}
	return out
}

// usedTwice returns the tags and sequence numbers that two of nums carry.
func usedTwice(nums []tagSeq) []tagSeq {
	seen, out := map[tagSeq]bool{}, []tagSeq(nil)
	for _, n := range nums {
		if seen[n] {
			out = append(out, n)
		}
		seen[n] = true
	}
	return out
}

// TestAcceptRebuildsOwnChainFirst checks the order in which accepting the
// folder rebuilds this device's own record (rebuildOwn; the slice 5 plan's
// note of 2026-12-30 beside S5-32 on the main Claude session's decision
// J94, from finding J93-1 of the adversarial check of decision J93):
// own/chain with its fresh tag is saved before any damaged own shard is
// written again, so that an acceptance cut short between the two saves
// leaves no whole state that goes on under the old tag at a number already
// used. Each case plants this device's own record of tag {9} at next, the
// published line of next-1 and the pending line of next, whose segment's
// PutNew succeeded, the pending line in own shard 1 (next 257: the pending
// line alone there; next 258: both lines), then loses own shard 1 in both
// copies with the manifest whole and naming it, which the plan of
// accepting lists damaged. The segment at next is in the folder, or held
// back from it, a stand-in for a place by the sentinel's rule D1 that holds
// it. Then an acceptance whose save of own/chain fails, a restart, and a
// commit: no two segments carry one tag and sequence number, the one held
// back counted (F-228: only a pending segment that never reached the
// folder gives its number up again; F-103). With slice 4's order the
// acceptance writes own shard 1 again empty before its failed save of
// own/chain, so the restart finds every file whole, own/chain at next
// under tag {9} and nothing that says next is used, and the commit seals a
// second segment at next.
//
// Rules: F-228, F-103.
// Break it by: write each damaged own shard again before own/chain's fresh
// tag, as slice 4's rebuildOwn did.
func TestAcceptRebuildsOwnChainFirst(t *testing.T) {
	for _, next := range []uint64{257, 258} {
		for _, inFolder := range []bool{false, true} {
			name := fmt.Sprintf("own/chain at %d, the segment at %d held back", next, next)
			if inFolder {
				name = fmt.Sprintf("own/chain at %d, the segment at %d in the folder", next, next)
			}
			t.Run(name, func(t *testing.T) {
				a := newAcceptFixture(t, "rebuild own chain first, "+name)
				a.v.Close()
				seg := plantOwnAt(t, a, next, true)
				lost := ownShardOf([16]byte{9}, 1)
				loseState(t, a.o.StateRoot, a.tv.ID, lost)
				var held [][]byte
				if inFolder {
					plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
				} else {
					held = append(held, seg)
				}
				fd := a.faultOpen()
				p := a.plan()
				if !listsDamaged(p, lost, false) {
					t.Fatalf("the plan lists %+v damaged; want %s among them", p.Damaged, lost)
				}
				fd.failCalls(func(call string) error {
					if call == "SaveOwnChain" {
						return errInjected
					}
					return nil
				})
				_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
				fd.failCalls(nil)
				if !errors.Is(err, errInjected) {
					t.Fatalf("AcceptFolder, its save of own/chain failing: %v; want that failure", err)
				}
				a.v.Close()
				a.o.openDir = nil
				a.open()
				r, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("after.txt", []byte("after the restart"), format.NodeID{})}})
				t.Logf("after the restart, Commit gives %v, %v", tagSeq{r.Tag, r.Seq}, err)
				if twice := usedTwice(segmentNumbers(t, a, held...)); len(twice) > 0 {
					t.Errorf("after the restart, Commit gives %+v (%v), and two segments carry %v; want no number used twice under one tag (F-228, F-103)", tagSeq{r.Tag, r.Seq}, err, twice)
				}
			})
		}
	}
}
