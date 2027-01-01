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
	"slices"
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
// wraps state.ErrDamaged or state.ErrNewer and is not a *WriteStop, until
// the plan's sub-step 4 turns it into the refusal of StopStateDamaged or
// StopStateNewer, which this test takes too, so that sub-step 4 changes it
// only to make it stricter. While S4-7 holds no pending line is resolved
// (the plan's 2.4), so a commit would seal again at a number whose segment
// reached the folder. Each case plants own/chain of tag {9} at next, the
// published line of next-1 and the pending line of next in own shard 1,
// its segment in the folder (F-228: only a pending segment that never
// reached the folder gives its number up again): under a damaged manifest
// at 257, whose own shard 1 Open does not load, and at 258, whose own
// shard 1 Open holds whole; with the manifest whole and own shard 1, which
// it names written, lost in both copies, at 257; under a newer manifest at
// 258; and with the manifest and the own record whole, S4-7 coming from
// another durable file damaged in both copies, refused or seen/tags, at
// 258. In each, Commit saves no facts file, no own line and no own/chain,
// makes no PutNew, and own shard 1 keeps what it held. Under a damaged or
// newer manifest, or with own shard 1 lost, step 6's resolution and its
// repair of own/chain would also stop the commit before any write, since
// each loads, after the manifest, an own shard the session does not hold
// (loadOwnShard), and that load fails: at 257 own shard 1, at 258 the
// repair's read forward into own shard 2. So the break shows in the cases
// of refused and seen/tags, in which every own shard the commit needs
// loads whole, and Commit would publish the line of 258 and save own
// shard 1 and own/chain while S4-7 holds. That a commit writes nothing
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
		stop  StopReason // sub-step 4's refusal
	}{
		{"a damaged manifest, own/chain at 257", 257, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrDamaged, StopStateDamaged},
		{"a damaged manifest, own/chain at 258", 258, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrDamaged, StopStateDamaged},
		{"a whole manifest, own shard 1 lost, own/chain at 257", 257, func(a *acceptFixture) {
			loseState(t, a.o.StateRoot, a.tv.ID, ownShardOf([16]byte{9}, 1))
		}, true, state.ErrDamaged, StopStateDamaged},
		{"a newer manifest, own/chain at 258", 258, func(a *acceptFixture) { newerState(t, a.o.StateRoot, a.tv.ID, "manifest") }, false, state.ErrNewer, StopStateNewer},
		{"refused damaged, the manifest whole, own/chain at 258", 258, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "refused") }, false, state.ErrDamaged, StopStateDamaged},
		{"seen/tags damaged, the manifest whole, own/chain at 258", 258, func(a *acceptFixture) { spoilState(t, a.o.StateRoot, a.tv.ID, "seen/tags") }, false, state.ErrDamaged, StopStateDamaged},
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
			if stopped := errors.As(err, &stop); !(errors.Is(err, c.want) && !stopped || stopped && stop.Reason == c.stop) {
				t.Errorf("Commit: %v; want an error that wraps %v and is not a *WriteStop, or the refusal of stop %d", err, c.want, c.stop)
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

// ownNoted returns the own files the session of v noted damaged or newer.
func ownNoted(v *Vault) []string {
	var out []string
	for _, n := range append(append([]string(nil), v.ss.damaged...), v.ss.newer...) {
		if strings.HasPrefix(n, "own/") {
			out = append(out, n)
		}
	}
	return out
}

// ownListed returns the own files the plan p lists damaged or newer.
func ownListed(p AcceptPlan) []string {
	var out []string
	for _, d := range p.Damaged {
		if strings.HasPrefix(d.Name, "own/") {
			out = append(out, d.Name)
		}
	}
	return out
}

// TestNextOwnShardLoad checks how this device's session loads the own
// shard of own/chain's next number, where the next pending line goes (the
// main Claude session's decision J93 of 2026-12-30, and its decision J94,
// points 2 (b), 3, 4 and 7, on the adversarial check of J93; the slice 5
// plan's notes of that date beside S5-32). Open loads it, when it is
// another file than the shard of own/chain's latest line, as at sequence
// 1 or 257, only while the manifest loaded whole: with own/chain at 1 and
// at 257, under a damaged manifest and under a newer one, Open notes no
// own shard, the plan of accepting lists none, and accepting writes no
// file at the next shard's name, under the newer manifest refusing with an
// error that names none, since under such a manifest a file missing in
// both copies loads damaged or newer whether or not it was ever written;
// and with the manifest whole, a next shard that the manifest names
// written and that is lost in both copies is noted damaged, so that a line
// of a number that reached disk is not taken for one never written
// (F-228), and so it is while S4-7 holds from another durable file,
// refused damaged in both copies, when Open's resolution and its repair
// of own/chain, which would load that shard too, do not run
// (resolveAtOpen), so that only this load notes it. Accepting under the
// damaged manifest draws a fresh tag, at 1 with an all-zero previous hash
// (F-102, F-104), and the session holds the
// fresh tag's shard 0 as loaded empty, since no file can exist under a tag
// just drawn: the next commit, while every load of an own shard fails,
// seals under it at 1 (point 3); so does a first commit whose fresh tag
// step 9 draws. In the session, a shard the session has not loaded is
// loaded when a step needs it, never taken for empty, the manifest loaded
// first: a commit at 256 moves own/chain into own shard 1, and the next
// commit loads the manifest, then shard 1 (points 3 and 4); with the
// manifest turned damaged or newer in the session, as state gives it once
// a failed write of the manifest reads it back so (a faultDir standing in
// for that turn), that commit notes the manifest, which starts S4-7,
// loads no own shard, and fails, writing nothing (points 2 (b) and 4).
// Which file Open loads under which manifest is no rule's: local state's
// own files are not in the specification (design 6.1; the slice 4 plan's
// decision Q15). F-228 is the rule of the whole-manifest case, F-102 and
// F-104 of the fresh tag.
//
// Rules: F-228, F-102, F-104.
// Break it by: load the next own shard at Open whatever the manifest, or
// never; or, in the session, load an own shard without loading the
// manifest first, or take one not loaded for empty; or hold no shard of a
// fresh tag as loaded empty.
func TestNextOwnShardLoad(t *testing.T) {
	tag9 := [16]byte{9}
	for _, next := range []uint64{1, 257} {
		k, _ := state.OwnShardOf(next)
		shard := ownShardOf(tag9, k)
		for _, kind := range []string{"damaged", "newer"} {
			t.Run(fmt.Sprintf("a %s manifest, own/chain at %d", kind, next), func(t *testing.T) {
				a := newAcceptFixture(t, fmt.Sprintf("next own shard, %s manifest at %d", kind, next))
				a.v.Close()
				plantOwnAt(t, a, next, false)
				if kind == "damaged" {
					spoilState(t, a.o.StateRoot, a.tv.ID, "manifest")
				} else {
					newerState(t, a.o.StateRoot, a.tv.ID, "manifest")
				}
				fd := a.faultOpen()
				if got := ownNoted(a.v); len(got) > 0 {
					t.Errorf("Open notes %v damaged or newer; want no own file", got)
				}
				p := a.plan()
				if got := ownListed(p); len(got) > 0 {
					t.Errorf("the plan lists %v; want no own file", got)
				}
				_, err := a.v.AcceptFolder(t.Context(), a.pw(a.p1), p)
				switch {
				case kind == "newer" && !errors.Is(err, state.ErrNewer):
					t.Errorf("AcceptFolder: %v; want its refusal of a newer manifest, state.ErrNewer", err)
				case kind == "newer" && strings.Contains(err.Error(), shard):
					t.Errorf("AcceptFolder's refusal names %s: %v", shard, err)
				case kind == "damaged" && err != nil:
					t.Fatalf("AcceptFolder: %v", err)
				}
				if stateHas(t, a.o.StateRoot, a.tv.ID, shard) {
					t.Errorf("after AcceptFolder, %s is in this device's state; want no file at its name", shard)
				}
				if kind == "newer" {
					return
				}
				chain := ownChainRead(t, a.o.StateRoot, a.tv.ID)
				if chain.Tag == tag9 || chain.Tag == ([16]byte{}) || chain.NextSeq != 1 || chain.Prev != ([32]byte{}) || len(chain.OldTags) != 1 || chain.OldTags[0] != tag9 {
					t.Fatalf("after AcceptFolder, own/chain is %+v; want a fresh tag at 1 after an all-zero hash, {9} its old tag (F-102, F-104)", chain)
				}
				fd.failCalls(func(call string) error {
					if call == "LoadOwnTag" {
						return errInjected
					}
					return nil
				})
				r, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("fresh.txt", []byte("under the fresh tag"), format.NodeID{})}})
				fd.failCalls(nil)
				if err != nil {
					t.Fatalf("Commit after accepting, every load of an own shard failing: %v; want the fresh tag's shard 0 held as loaded empty, no load (decision J94, point 3)", err)
				}
				if _, seg := committedSegment(t, a.f, a.k1, r); r.Tag != chain.Tag || r.Seq != 1 || seg.Prev != ([32]byte{}) {
					t.Errorf("after AcceptFolder, Commit seals %v after %x; want the fresh tag %x at 1 after an all-zero hash", tagSeq{r.Tag, r.Seq}, seg.Prev[:4], chain.Tag[:2])
				}
			})
		}
		t.Run(fmt.Sprintf("a whole manifest, own/chain at %d, the next shard lost", next), func(t *testing.T) {
			a := newAcceptFixture(t, fmt.Sprintf("next own shard, whole manifest at %d", next))
			a.v.Close()
			plantOwnAt(t, a, next, true)
			loseState(t, a.o.StateRoot, a.tv.ID, shard)
			a.open()
			if !slices.Contains(a.v.ss.damaged, shard) || !hasStop(a.v.Status(), StopStateDamaged) {
				t.Errorf("Open notes %v damaged, Status lists %+v; want %s noted damaged and StopStateDamaged, the manifest naming it written (F-228)", a.v.ss.damaged, a.v.Status().Stops, shard)
			}
		})
		t.Run(fmt.Sprintf("a whole manifest, own/chain at %d, the next shard lost, refused damaged", next), func(t *testing.T) {
			// S4-7 from another durable file: Open's resolution and repair
			// do not run (resolveAtOpen), so only loadState's load of the
			// next shard can note it.
			a := newAcceptFixture(t, fmt.Sprintf("next own shard, whole manifest at %d, refused damaged", next))
			a.v.Close()
			plantOwnAt(t, a, next, true)
			loseState(t, a.o.StateRoot, a.tv.ID, shard)
			spoilState(t, a.o.StateRoot, a.tv.ID, "refused")
			a.open()
			if !slices.Contains(a.v.ss.damaged, shard) || !slices.Contains(a.v.ss.damaged, "refused") {
				t.Errorf("Open notes %v damaged; want %s and refused, the manifest naming the shard written though Open's resolution does not run while S4-7 holds (F-228)", a.v.ss.damaged, shard)
			}
		})
	}
	t.Run("a first commit, its fresh tag drawn", func(t *testing.T) {
		a := newAcceptFixture(t, "next own shard, a first commit")
		a.v.Close()
		fd := a.faultOpen()
		fd.failCalls(func(call string) error {
			if call == "LoadOwnTag" {
				return errInjected
			}
			return nil
		})
		r, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("first.txt", []byte("the first"), format.NodeID{})}})
		fd.failCalls(nil)
		if err != nil {
			t.Fatalf("a first Commit, every load of an own shard failing: %v; want the drawn tag's shard 0 held as loaded empty, no load (decision J94, point 3)", err)
		}
		if _, seg := committedSegment(t, a.f, a.k1, r); r.Seq != 1 || seg.Prev != ([32]byte{}) {
			t.Errorf("a first Commit seals %v after %x; want a fresh tag at 1 after an all-zero hash (F-102, F-104)", tagSeq{r.Tag, r.Seq}, seg.Prev[:4])
		}
	})
	for _, c := range []struct {
		name string
		turn error // the manifest's load in the session gives it; nil: whole
		stop StopReason
	}{
		{"the manifest whole", nil, 0},
		{"the manifest turned damaged in the session", state.ErrDamaged, StopStateDamaged},
		{"the manifest turned newer in the session", state.ErrNewer, StopStateNewer},
	} {
		t.Run("a commit crossing into own shard 1, "+c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "next own shard, a crossing, "+c.name)
			a.v.Close()
			plantOwnAt(t, a, 256, false)
			fd := a.faultOpen()
			if r := mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("256.txt", []byte("at 256"), format.NodeID{})}}); r.Tag != tag9 || r.Seq != 256 {
				t.Fatalf("the commit before the crossing seals %v; want tag {9} at 256", tagSeq{r.Tag, r.Seq})
			}
			if c.turn != nil {
				// What state gives once its manifest turned damaged or newer in
				// the session: the manifest's load, and the load of a file
				// missing in both copies, with that error.
				fd.failCalls(func(call string) error {
					if call == "LoadManifest" || call == "LoadOwnTag" {
						return fmt.Errorf("%w: engine test: the manifest turned in the session", c.turn)
					}
					return nil
				})
			}
			calls, puts := len(fd.Calls()), a.puts()
			r, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{putFileOp("257.txt", []byte("at 257"), format.NodeID{})}})
			fd.failCalls(nil)
			var loads []string
			for _, call := range fd.Calls()[calls:] {
				if call == "LoadManifest" || call == "LoadOwnTag" {
					loads = append(loads, call)
				}
			}
			if c.turn == nil {
				if err != nil || r.Tag != tag9 || r.Seq != 257 {
					t.Fatalf("the commit at the crossing: %v, %v; want tag {9} at 257", tagSeq{r.Tag, r.Seq}, err)
				}
				if at := slices.Index(loads, "LoadOwnTag"); at < 0 || !slices.Contains(loads[:at], "LoadManifest") {
					t.Errorf("the commit at the crossing loads %v; want the manifest, then own shard 1, which it never took for empty (decision J94, points 3 and 4)", loads)
				}
				return
			}
			var stop *WriteStop
			if !errors.Is(err, c.turn) || errors.As(err, &stop) {
				t.Errorf("the commit at the crossing: %v; want an error that wraps %v and is not a *WriteStop", err, c.turn)
			}
			if !slices.Contains(loads, "LoadManifest") || slices.Contains(loads, "LoadOwnTag") {
				t.Errorf("the commit at the crossing loads %v; want the manifest, and no own shard (decision J94, point 4)", loads)
			}
			if !slices.Contains(append(append([]string(nil), a.v.ss.damaged...), a.v.ss.newer...), "the manifest") || !hasStop(a.v.Status(), c.stop) {
				t.Errorf("after it, the session notes %v damaged and %v newer, Status lists %+v; want the manifest noted, stop %d", a.v.ss.damaged, a.v.ss.newer, a.v.Status().Stops, c.stop)
			}
			if got := ownWrites(fd.Calls()[calls:]); len(got) > 0 || a.puts() != puts {
				t.Errorf("the commit at the crossing saved %v and made %d PutNew; want nothing written", got, a.puts()-puts)
			}
		})
	}
}
