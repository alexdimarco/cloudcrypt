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

// ownWrites returns the calls of calls, a faultDir's, that save an own
// segment's facts file, an own shard or own/chain.
func ownWrites(calls []string) []string {
	var out []string
	for _, c := range calls {
		if c == "SaveFacts" || c == "SaveOwnTag" || c == "SaveOwnChain" {
			out = append(out, c)
		}
	}
	return out
}

// TestCommitWritesNothingUnderDamagedState checks that Commit writes
// nothing while S4-7 holds, a durable file of this device's state damaged
// in both copies or of a newer schema (the slice 4 plan's rule S4-7; the
// main Claude session's decision J94 of 2026-12-30, point 2 (a), on
// finding J93-2 of the adversarial check of its decision J93): checked
// after Commit's refresh and before its own lines, it gives an error that
// wraps state.ErrDamaged or state.ErrNewer and is not a *WriteStop, which
// the plan's sub-step 4 turns into the refusal of StopStateDamaged or
// StopStateNewer. While S4-7 holds no pending line is resolved (the plan's
// 2.4), so a commit would seal again at a number whose segment reached the
// folder. Each case plants own/chain of tag {9} at next, the published line
// of next-1 and the pending line of next in own shard 1, its segment in the
// folder (F-228: only a pending segment that never reached the folder
// gives its number up again): under a damaged manifest at 257, whose own
// shard 1 Open does not load, and at 258, whose own shard 1 Open holds
// whole; with the manifest whole and own shard 1, which it names written,
// lost in both copies, at 257; and under a newer manifest at 258. In each,
// Commit saves no facts file, no own line and no own/chain, makes no
// PutNew, and own shard 1 keeps what it held. That a commit writes nothing
// under S4-7 is no rule's (design 6.1; the slice 4 plan's decision Q15);
// F-228 is the rule its cases check, the number of a segment that reached
// the folder never sealed again.
//
// Rules: F-228.
// Break it by: let Commit write while S4-7 holds.
func TestCommitWritesNothingUnderDamagedState(t *testing.T) {
	for _, c := range []struct {
		name  string
		next  uint64
		spoil func(a *acceptFixture)
		lost  bool // own shard 1 is lost
		want  error
	}{
		{"a damaged manifest, own/chain at 257", 257, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrDamaged},
		{"a damaged manifest, own/chain at 258", 258, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrDamaged},
		{"a whole manifest, own shard 1 lost, own/chain at 257", 257, func(a *acceptFixture) {
			loseState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 1))
		}, true, state.ErrDamaged},
		{"a newer manifest, own/chain at 258", 258, func(a *acceptFixture) { newerState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrNewer},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "commit under damaged state, "+c.name)
			a.v.Close()
			seg := plantOwnAt(t, a, c.next, true)
			plantFile(t, a.f.Root(), "log/"+segName(seg), seg)
			shard := ownShardOf([16]byte{9}, 1)
			before, err := openStateRO(t, a.o.StateRoot, a.tv.ID).LoadOwnTag([16]byte{9}, 1)
			if err != nil {
				t.Fatal(err)
			}
			c.spoil(a)
			fd := a.faultOpen()
			calls, puts := len(fd.Calls()), a.puts()
			_, err = commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("under S4-7.txt", []byte("nothing is written"), format.NodeID{})}})
			t.Logf("Commit gives %v", err)
			var stop *WriteStop
			if !errors.Is(err, c.want) || errors.As(err, &stop) {
				t.Errorf("Commit: %v; want an error that wraps %v and is not a *WriteStop", err, c.want)
			}
			if got := ownWrites(fd.Calls()[calls:]); len(got) > 0 {
				t.Errorf("Commit saved %v; want no facts file, no own line and no own/chain", got)
			}
			if got := a.puts() - puts; got > 0 {
				t.Errorf("Commit made %d PutNew; want none", got)
			}
			a.v.Close()
			ro := openStateRO(t, a.o.StateRoot, a.tv.ID)
			if c.lost {
				if stateHas(t, a.o.StateRoot, a.tv.ID, shard) {
					t.Errorf("after Commit, a copy of %s, lost before it, is in this device's state; want none", shard)
				}
			} else if after, err := ro.LoadOwnTag([16]byte{9}, 1); err != nil || fmt.Sprint(after.Lines) != fmt.Sprint(before.Lines) {
				t.Errorf("after Commit, %s holds %+v (%v); want what it held before, %+v", shard, after, err, before.Lines)
			}
			if chain, err := ro.LoadOwnChain(); err != nil || chain.Tag != ([16]byte{9}) || chain.NextSeq != c.next {
				t.Errorf("after Commit, own/chain is %+v (%v); want tag {9} at %d, as planted", chain, err, c.next)
			}
		})
	}
}
