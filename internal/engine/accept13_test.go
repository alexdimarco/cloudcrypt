// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The test of sub-step 12.5's code change: the order of the plan's list of
// the seen segments an acceptance drops (the main Claude session's decision
// J28 of 2026-12-15).

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestAcceptPlanListsOldestMissingFirst checks the order of
// AcceptPlan.Missing (finding missing-doc-order of the checks of the
// revision of sub-steps 11 and 12; the main Claude session's decision J28
// of 2026-12-15): the seen segments the acceptance drops are listed oldest
// first, by the time this device first found each one missing, then by
// object id, as the sentinel's judge selects Status's report-only list, at
// most planListCap of them, MissingMore counting the rest. Each segment is
// a folder put of its own node, of one chain, merged by one refresh:
//   - three segments, their files removed a minute apart, the one of the
//     highest object id first: the plan lists the three in the order they
//     were removed, the opposite of their object ids';
//   - planListCap and two more, the files of all but the two of the lowest
//     object ids removed first, and those two a minute later: the plan
//     lists the planListCap removed first, in object-id order, and counts
//     the two in MissingMore, where a list taken in object-id order would
//     name the two newest and leave out the two oldest of the highest ids.
//
// F-188, by which this device keeps the time it first found a file of the
// vault folder not delivered and reports it after Limits.Grace, is the
// closest rule, a weak citation as decision Q7 allows: F-222, whose
// first-missing time of a seen segment the list orders by, keeps its line
// in ci/rules-later.txt until slice 5.
//
// Rules: F-188.
// Break it by: list the dropped rows in object-id order, as droppedRows
// gives them (the order before decision J28); or take the first
// planListCap of them in object-id order and sort only those by time.
func TestAcceptPlanListsOldestMissingFirst(t *testing.T) {
	// chain merges n segments of one chain of tag 3, a folder put each of
	// a node of its own, and returns them in ascending object id.
	chain := func(a *acceptFixture, n int) [][]byte {
		t.Helper()
		var segs [][]byte
		var prev [32]byte
		for seq := 1; seq <= n; seq++ {
			rec := format.Record{
				Kind: format.KindPut, NodeID: format.NodeID{3, byte(seq >> 8), byte(seq)}, Name: "folder",
				NodeKind: format.NodeFolder, Modified: int64(seq), Written: int64(seq),
			}
			b := a.tv.segmentOf(a.k1, 3, uint64(seq), prev, rec)
			plantFile(t, a.f.Root(), "log/"+segName(b), b)
			segs = append(segs, b)
			prev = sha256.Sum256(b)
		}
		mustRefresh(t, a.v)
		slices.SortFunc(segs, func(x, y []byte) int {
			i, j := wire.ObjectIDOf(x), wire.ObjectIDOf(y)
			return bytes.Compare(i[:], j[:])
		})
		return segs
	}
	remove := func(a *acceptFixture, segs ...[]byte) {
		t.Helper()
		for _, b := range segs {
			if err := os.Remove(filepath.Join(a.f.Root(), "log", filepath.FromSlash(segName(b)))); err != nil {
				t.Fatal(err)
			}
		}
	}
	listed := func(p AcceptPlan) []wire.ObjectID {
		var ids []wire.ObjectID
		for _, m := range p.Missing {
			ids = append(ids, m.ObjectID)
		}
		return ids
	}
	idsOf := func(segs ...[]byte) []wire.ObjectID {
		var ids []wire.ObjectID
		for _, b := range segs {
			ids = append(ids, wire.ObjectIDOf(b))
		}
		return ids
	}

	t.Run("three removed a minute apart", func(t *testing.T) {
		a := newAcceptFixture(t, "plan lists oldest missing first")
		segs := chain(a, 3)
		for i := len(segs) - 1; i >= 0; i-- {
			remove(a, segs[i])
			a.clock.Advance(time.Minute)
			mustRefresh(t, a.v)
		}
		p := a.plan()
		want := idsOf(segs[2], segs[1], segs[0])
		if got := listed(p); !slices.Equal(got, want) || p.MissingMore != 0 {
			t.Errorf("the plan lists %s, %d more; want %s, the order the files were removed in, none more", got, p.MissingMore, want)
		}
	})

	t.Run("past planListCap", func(t *testing.T) {
		a := newAcceptFixture(t, "plan lists oldest missing past the cap")
		segs := chain(a, planListCap+2)
		remove(a, segs[2:]...)
		a.clock.Advance(time.Minute)
		mustRefresh(t, a.v)
		remove(a, segs[:2]...)
		a.clock.Advance(time.Minute)
		mustRefresh(t, a.v)
		p := a.plan()
		want := idsOf(segs[2:]...)
		if got := listed(p); !slices.Equal(got, want) || p.MissingMore != 2 {
			t.Errorf("the plan lists %d segments, %d more, the first %s; want the %d removed first, in object-id order, and 2 more",
				len(got), p.MissingMore, got[:min(len(got), 2)], len(want))
		}
	})
}
