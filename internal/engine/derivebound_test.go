// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"crypto/sha256"
	"iter"
	"slices"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// folderChain returns n puts of the folder node, each naming the one
// before (F-172), written at from+1 to from+n, and their version ids
// (F-129), the first naming base unless base is zero.
func folderChain(tb testing.TB, node format.NodeID, from, n int, base format.VersionID) ([]format.Record, []format.VersionID) {
	tb.Helper()
	recs := make([]format.Record, 0, n)
	ids := make([]format.VersionID, 0, n)
	for k := range n {
		w := int64(from + k + 1)
		r := format.Record{Kind: format.KindPut, NodeID: node, Name: "chained", NodeKind: format.NodeFolder, Modified: w, Written: w}
		if base != (format.VersionID{}) {
			r.Base = []format.VersionID{base}
		}
		raw, err := format.EncodeRecord(&r)
		if err != nil {
			tb.Fatal(err)
		}
		base = format.VersionID(sha256.Sum256(raw))
		recs = append(recs, r)
		ids = append(ids, base)
	}
	return recs, ids
}

// TestHistoryDerivationsBoundedAcrossViews checks the engine's part of the
// bound on history queries (the slice 4 plan's note of 2026-12-11 beside
// 2.2; tree.DeriveBound): every view a session publishes, from Open's and
// each refresh step's, derives under the session's one bound, and a
// refresh's save and merge of a batch hold it, dropping the set a History
// of an earlier view keeps between its batches, which that History then
// derives again, giving every version of the folder once, in F-205's
// order. A folder of 600 versions, each naming the one before, merged by
// one refresh, is read by a History stopped after its first version; a
// second refresh merges 100 more.
//
// Rules: F-199, F-205.
// Break it by: in lister.holdBound, hold nothing; or, in Vault.rebuild,
// keep the Builder's tree unbound (v.tree = t).
func TestHistoryDerivationsBoundedAcrossViews(t *testing.T) {
	lv := newListingVault(t, "derive bound")
	o, _ := testOptions(t, "derive bound")
	vs := &views{}
	o = vs.watch(o)
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, lv.kf0)
	v := mustOpen(t, f, lv.u, o)
	defer v.Close()
	views := vs.take()
	node := format.NodeID{0x30, 1}
	first, ids := folderChain(t, node, 0, 600, format.VersionID{})
	more, moreIDs := folderChain(t, node, 600, 100, ids[len(ids)-1])
	b1 := lv.tv.segmentOf(lv.k1, 0x30, 1, [32]byte{}, first...)
	plantFile(t, f.Root(), "log/"+segName(b1), b1)
	mustRefresh(t, v)
	merged := vs.take()
	if len(merged) == 0 {
		t.Fatal("the refresh that merges the folder's 600 versions published no view")
	}
	views = append(views, merged...)
	view := merged[len(merged)-1]

	f0 := v.bound.Facts()
	next, stop := iter.Pull2(view.History(node, false))
	defer stop()
	got := []format.VersionID{}
	if h, err, ok := next(); !ok || err != nil {
		t.Fatalf("the History's first version: %v, %v", err, ok)
	} else {
		got = append(got, h.ID)
	}
	f1 := v.bound.Facts()
	if f1.Derives != f0.Derives+1 || f1.Kept == 0 {
		t.Fatalf("a History of the session's view, stopped after its first version: the session's bound counted %+v, from %+v; want one derivation under it, its set kept", f1, f0)
	}

	b2 := lv.tv.segmentOf(lv.k1, 0x31, 1, [32]byte{}, more...)
	plantFile(t, f.Root(), "log/"+segName(b2), b2)
	mustRefresh(t, v)
	views = append(views, vs.take()...)
	f2 := v.bound.Facts()
	if f2.Holds <= f1.Holds || f2.Drops != f1.Drops+1 || f2.Kept != 0 {
		t.Errorf("after a refresh merged 100 more versions, the session's bound counted %+v, from %+v; want the merge to have held it and dropped the History's kept set", f2, f1)
	}
	for {
		h, err, ok := next()
		if !ok {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, h.ID)
	}
	if !slices.Equal(got, ids) {
		t.Errorf("the History of the earlier view gave %d versions, want its 600 in F-205's order", len(got))
	}
	if f3 := v.bound.Facts(); f3.Derives != f2.Derives+1 {
		t.Errorf("the History derived %d times after its set was dropped, want once", f3.Derives-f2.Derives)
	}

	all := slices.Concat(ids, moreIDs)
	asked := 0
	for i, s := range append(views, v.Snapshot()) {
		if _, has := s.Node(node); !has {
			continue
		}
		asked++
		f := v.bound.Facts()
		if _, ok, err := s.Version(node, all[10]); err != nil || !ok {
			t.Errorf("view %d: Version of the folder's eleventh version: %v, %v", i, ok, err)
		}
		if g := v.bound.Facts(); g.Derives != f.Derives+1 {
			t.Errorf("view %d of the session's %d derived %d times under the session's bound for a Version, want once", i, len(views)+1, g.Derives-f.Derives)
		}
	}
	if asked < 2 {
		t.Errorf("%d views of the session hold the folder; want those of both refreshes", asked)
	}
}
