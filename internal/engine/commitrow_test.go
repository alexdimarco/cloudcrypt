// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The tests of a commit's segment in the vault folder (the slice 5 plan's
// 6.2 rows of TestCommitOwnRowStaysPresent and TestCommitResealsOnNameTaken,
// sub-step 3): the listing that follows a commit, of its own row's shard
// folder (S5-23), and a segment's name already taken (F-156).

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// seenEntryRead returns the row of the segment id that the seen/xx file of
// its shard, in this device's state of vault under root, holds, read
// without writing.
func seenEntryRead(tb testing.TB, root string, vault [16]byte, id wire.ObjectID) state.SeenEntry {
	tb.Helper()
	sh, err := openStateRO(tb, root, vault).LoadSeenShard(id[0])
	if err != nil {
		tb.Fatal(err)
	}
	i := slices.IndexFunc(sh.Entries, func(e state.SeenEntry) bool { return e.ObjectID() == [16]byte(id) })
	if i < 0 {
		tb.Fatalf("the seen set holds no row of %v", id)
	}
	return sh.Entries[i]
}

// TestCommitOwnRowStaysPresent checks that the refresh after a commit lists
// the shard folder of log/ that holds the commit's segment, whatever the
// store gives as that folder's time (the slice 5 plan's S5-23): a commit's
// own row records no modification time (its 3.1 step 11.7), and only a
// listing that reads the segment at its correct name makes the row present
// (rowAtName), so without that listing the next refresh would judge the
// row missing, every view report-only until the next full listing. Each
// case's vault folder holds every shard folder of log/, empty, before the
// session opens, so that the segment's folder exists when the store's
// times are kept, and the session reads the folder through a store whose
// shard folders' times stay as they were then (stillFolder), with no full
// listing due: after a commit, a refresh leaves the view not report-only
// and Status.Stops empty, the own row present, its row recording the
// segment's time; and with that folder unlistable at the refresh, the view
// is not report-only either, the row waiting its grace, as a folder not
// ready leaves a seen row (design 5.4), until a listing reads it, which
// records its time.
//
// The sentinel's half, a view that a seen row judged missing makes
// report-only (F-222), is the plan's sub-step 4's to cite, F-222's line
// staying in ci/rules-later.txt until then (the plan's 6.2 row). F-228 is
// the rule its cases check, the own segment, recorded own before it was
// written, admitted and kept present by the listing of its folder; that
// the listing reads the folder is no rule's.
//
// Rules: F-228.
// Break it by: leave the own row's shard folder out of listSession.recheck.
func TestCommitOwnRowStaysPresent(t *testing.T) {
	for _, unlistable := range []bool{false, true} {
		name := map[bool]string{false: "listed", true: "unlistable"}[unlistable]
		t.Run(name, func(t *testing.T) {
			tv := newTestVault(t, "own row stays present, "+name)
			k1 := tv.newKey(0)
			const pw = "the password"
			f := newVaultFolder(t)
			putKeyFile(t, f, 0, tv.keyFile(k1, 0, pw))
			for b := range 256 {
				if err := os.MkdirAll(filepath.Join(f.Root(), "log", wire.ObjectID{byte(b)}.Shard()), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			s := newStillFolder(f)
			o, clock := testOptions(t, "own row stays present, "+name)
			v := mustOpen(t, s, Unlocker{Password: []byte(pw), VaultID: tv.ID}, o)
			t.Cleanup(func() { v.Close() })
			if err := s.still(t.Context()); err != nil {
				t.Fatal(err)
			}
			r := mustCommit(t, v, clock, &Batch{Ops: []Op{putFileOp("one.txt", []byte("one"), format.NodeID{})}})
			shard := r.Segment.Shard()
			if unlistable {
				s.failCalls(func(c storeCall) error {
					if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
						return errShardUnlistable
					}
					return nil
				})
			}
			lists := func() int {
				n := 0
				for _, c := range s.Calls() {
					if (c.Method == "List" || c.Method == "ListEach") && c.Kind == store.KindSegment && c.Name == shard {
						n++
					}
				}
				return n
			}
			before := lists()
			clock.Advance(time.Second)
			mustRefresh(t, v)
			if v.Snapshot().ReportOnly() || len(v.Status().Stops) > 0 {
				t.Errorf("after the refresh that follows the commit, the view is report-only %v, Status.Stops %v; want neither, the own row's folder listed (S5-23)", v.Snapshot().ReportOnly(), v.Status().Stops)
			}
			if lists() == before {
				t.Errorf("that refresh did not try to list the shard folder %s of the commit's segment; want it listed whatever its time (S5-23)", shard)
			}
			rel := format.SegmentPath(r.Segment)
			if unlistable {
				if e := seenEntryRead(t, o.StateRoot, tv.ID, r.Segment); e.ModTime != 0 {
					t.Errorf("with the folder unlistable, the own row records the time %d; want none yet, the row waiting its grace", e.ModTime)
				}
				s.failCalls(nil)
				clock.Advance(o.Limits.FullListing)
				mustRefresh(t, v)
				if v.Snapshot().ReportOnly() {
					t.Errorf("after the folder lists again, the view is report-only; want it not")
				}
			}
			info, err := os.Stat(filepath.Join(f.Root(), filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			if e := seenEntryRead(t, o.StateRoot, tv.ID, r.Segment); e.ModTime == 0 || e.ModTime != info.ModTime().UnixNano() {
				t.Errorf("the own row records the time %d; want the segment's, %d, read at its correct name (rowUpdate)", e.ModTime, info.ModTime().UnixNano())
			}
			if !inView(v, r.Nodes[0]) {
				t.Errorf("the view does not hold the committed node; want it merged")
			}
		})
	}
}

// takeNames makes the store find the name of each of the next n segments a
// commit puts taken, as F-156 has it: before the PutNew reaches the vault
// folder, other bytes are planted at its name, which the folder's PutNew
// then refuses with store.ErrNameTaken; after them, fail, when set, gives
// each segment's PutNew its error. It returns the names it took, relative
// to log/, as the calls gave them.
func (x *crashFixture) takeNames(t *testing.T, n int, fail error) *[]string {
	t.Helper()
	var taken []string
	x.s.failCalls(func(c storeCall) error {
		if c.Method != "PutNew" || c.Kind != store.KindSegment {
			return nil
		}
		if len(taken) == n {
			return fail
		}
		plantFile(t, x.f.Root(), "log/"+c.Name, otherBytes)
		taken = append(taken, c.Name)
		return nil
	})
	return &taken
}

// otherBytes are the bytes takeNames plants at a segment's name.
var otherBytes = []byte("other bytes at this name, which are not the segment")

// linesAt returns the own lines of sequence number seq of the fixture's
// tag, in their shard's order, as this device's state holds them.
func (x *crashFixture) linesAt(t *testing.T, seq uint64) []state.OwnLine {
	t.Helper()
	k, _ := state.OwnShardOf(seq)
	sh, err := openStateRO(t, x.o.StateRoot, x.tv.ID).LoadOwnTag(x.r1.Tag, k)
	if err != nil {
		t.Fatal(err)
	}
	var out []state.OwnLine
	for _, l := range sh.Lines {
		if l.Seq == seq {
			out = append(out, l)
		}
	}
	return out
}

// wantOtherBytesKept fails t unless each name of taken, relative to log/,
// still holds the bytes takeNames planted there (F-156: the existing file
// is left as it is), and then removes them, so that the test's later
// checks open every segment of the folder.
func (x *crashFixture) wantOtherBytesKept(t *testing.T, taken []string) {
	t.Helper()
	for _, n := range taken {
		if got := readFile(t, x.f.Root(), "log/"+n); !bytes.Equal(got, otherBytes) {
			t.Errorf("the file at the taken name %s holds %d other bytes; want the bytes planted there, left as they were (F-156)", n, len(got))
		}
		removeLogFile(t, x.f.Root(), "log/"+n)
	}
}

// TestCommitResealsOnNameTaken checks F-156 for a commit's segment (the
// slice 5 plan's 3.1 step 11.5 and its 6.2 row): when the segment's PutNew
// finds its name taken by other bytes, the commit seals the segment again
// with a fresh salt, which gives new bytes and a new name, saves the new
// object id's facts file, abandons the first line, which stays in its
// shard with its hash own (design 4.9), adds a new pending line and tries
// again, up to 4 times; the other bytes are left where they are. With the
// name taken once, the commit gives its receipt at the same number, after
// the same previous hash, for the second sealing, both facts files own,
// and the next commit takes the next number. With the name taken at each
// of its 5 tries, the commit fails with store.ErrNameTaken, its 5 lines
// all abandoned, since no segment of it reached the folder, so nothing is
// left for a listing to wait on, and the next commit takes the number
// again with the same previous hash (F-228: a pending segment that never
// reached the folder gives its number up again). From the plan's sub-step
// 7, the same for a pack's name (its 6.2 row).
//
// Rules: F-156, F-228.
// Break it by: return ErrNameTaken without sealing again.
func TestCommitResealsOnNameTaken(t *testing.T) {
	t.Run("the name taken once", func(t *testing.T) {
		x := newCrashFixture(t, "reseal on name taken, once")
		taken := x.takeNames(t, 1, nil)
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		x.s.failCalls(nil)
		if err != nil {
			t.Fatalf("Commit, the segment's name taken once: %v; want it sealed again and written (F-156)", err)
		}
		lines := x.linesAt(t, 2)
		if len(*taken) != 1 || len(lines) != 2 || lines[0].State != state.OwnAbandoned || lines[1].State != state.OwnPublished || lines[1].SHA256 != r.SHA256 {
			t.Fatalf("after the commit, %d names taken and the lines at 2 %+v; want one, the first line abandoned and kept, then the receipt's line published", len(*taken), lines)
		}
		firstID := wire.ObjectID(lines[0].ObjectID())
		if format.SegmentPath(firstID) != "log/"+(*taken)[0] || firstID == r.Segment {
			t.Errorf("the abandoned line names %v, the taken name was %s, the receipt names %v; want the abandoned line's the taken name, the receipt a new name", firstID, (*taken)[0], r.Segment)
		}
		if got := ownFactsIDs(t, x.acceptFixture); !slices.Contains(got, firstID) || !slices.Contains(got, r.Segment) {
			t.Errorf("the own facts files are %v; want both sealings', %v and %v, the first hash staying own (design 4.9)", got, firstID, r.Segment)
		}
		_, seg := committedSegment(t, x.f, x.k1, r)
		if r.Tag != x.r1.Tag || r.Seq != 2 || seg.Prev != x.r1.SHA256 {
			t.Errorf("the commit seals %v after %x; want tag %x at 2 after %x", tagSeq{r.Tag, r.Seq}, seg.Prev[:4], x.r1.Tag[:2], x.r1.SHA256[:4])
		}
		x.wantInView(t, "after the commit", 2)
		x.wantOtherBytesKept(t, *taken)
		x.after(t, 3, r.SHA256)
	})
	t.Run("the name taken at every try", func(t *testing.T) {
		x := newCrashFixture(t, "reseal on name taken, every try")
		taken := x.takeNames(t, 5, nil)
		r, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}})
		x.s.failCalls(nil)
		if !errors.Is(err, store.ErrNameTaken) || r.Segment != (wire.ObjectID{}) {
			t.Fatalf("Commit, the segment's name taken at every try: %v, %v; want store.ErrNameTaken and no receipt", tagSeq{r.Tag, r.Seq}, err)
		}
		lines := x.linesAt(t, 2)
		if len(*taken) != 5 || len(lines) != 5 || slices.ContainsFunc(lines, func(l state.OwnLine) bool { return l.State != state.OwnAbandoned }) {
			t.Errorf("after the commit, %d names taken and the lines at 2 %+v; want 5 tries, the first and 4 sealings again, every line abandoned", len(*taken), lines)
		}
		x.wantOtherBytesKept(t, *taken)
		x.after(t, 2, x.r1.SHA256)
	})
}

// TestContentChangedFailsBatch checks F-232's "one commit is one segment,
// written whole or not at all: if any change of a batch fails, no segment
// is written" for a file that changes while Commit reads it (design 4.4,
// M2R-10; the slice 5 plan's 4.1 and its 6.2 row): Commit counts the bytes
// it reads of each file put, and a count that ends below Op.Size, or that
// passes it, failing the batch at once, mid-read, or an Op.Stable that
// fails at the end of the read, as a check of a file's size and time
// would once its bytes changed, gives ErrContentChanged in an *OpError
// naming the op, the second of the batch, with no segment written, no
// facts file, own line or own/chain saved and no receipt; and the next
// commit takes the same number. Each case's session commits once, at
// sequence 1, with chunks of 1 to 16 KiB, so that a read of 1 MiB cuts
// many. From the plan's sub-step 7, a change early in a large read stops
// before the next pack (M2R-10), and from its sub-step 8 a retry within
// the hour writes only the changed chunks, its size the owner's question
// P-29 (the plan's 6.2 row).
//
// Rules: F-232.
// Break it by: skip the comparison of the byte count with Op.Size; or skip
// Op.Stable at the end of a read.
func TestContentChangedFailsBatch(t *testing.T) {
	content := chunkTestData(41, 1<<20)
	changed := slices.Clone(content)
	for i := len(changed) / 2; i < len(changed); i++ {
		changed[i] ^= 0x5a
	}
	cases := []struct {
		name string
		file func() (Op, *changingContent)
		// read is whether the whole content is read before the batch fails.
		read bool
	}{
		{"fewer bytes than Op.Size", func() (Op, *changingContent) {
			c := &changingContent{b: content, at: int64(len(content)) + 1}
			return Op{Kind: OpPutFile, Name: "f.bin", Content: c, Size: int64(len(content)) + 1}, c
		}, true},
		{"more bytes than Op.Size, the count past it mid-read", func() (Op, *changingContent) {
			c := &changingContent{b: content, at: int64(len(content)) + 1}
			return Op{Kind: OpPutFile, Name: "f.bin", Content: c, Size: 8 << 10}, c
		}, false},
		{"a Stable that fails at the end of the read", func() (Op, *changingContent) {
			c := &changingContent{b: content, then: changed, at: int64(len(content)) / 2}
			return Op{Kind: OpPutFile, Name: "f.bin", Content: c, Size: int64(len(content)), Stable: c.stable}, c
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "content changed fails batch, "+c.name)
			a.v.Close()
			a.o.Chunking = ChunkParams{MinSize: 1 << 10, AvgSize: 4 << 10, MaxSize: 16 << 10}
			x := &crashFixture{acceptFixture: a, fd: a.faultOpen()}
			x.r1 = mustCommit(t, a.v, a.clock, &Batch{Ops: []Op{crashOp(1)}})
			op, cc := c.file()
			op.Modified = fakeEpoch.UnixNano()
			calls, puts := len(x.fd.Calls()), x.puts()
			r, err := commitNow(t, a.v, a.clock, &Batch{Ops: []Op{{Kind: OpPutFolder, Name: "folder", Modified: fakeEpoch.UnixNano()}, op}})
			var oe *OpError
			if !errors.Is(err, ErrContentChanged) || !errors.As(err, &oe) || oe.Index != 1 || r.Segment != (wire.ObjectID{}) {
				t.Errorf("Commit gives %v, %v; want ErrContentChanged in an *OpError naming op 1, and no receipt (F-232)", tagSeq{r.Tag, r.Seq}, err)
			}
			if got := ownWrites(x.fd.Calls()[calls:]); len(got) > 0 || x.puts() != puts {
				t.Errorf("Commit saved %v and made %d PutNew; want no segment written and nothing pending (F-232)", got, x.puts()-puts)
			}
			if done := cc.pos >= int64(len(cc.bytesNow())); done != c.read {
				t.Errorf("the batch failed with %d of the file's %d bytes read; want the whole read %v (design 4.4: a count past Op.Size fails at once)", cc.pos, len(cc.bytesNow()), c.read)
			}
			x.after(t, 2, x.r1.SHA256)
		})
	}
}
