// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Tests of the smaller fixes after sub-step 11's build (the main Claude
// session's decisions J41 to J48, G30 and G31 of 2026-12-15) that extend
// no earlier test.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestOpenRefusesCacheFromBeforeAccept checks the two cases that the main
// Claude session's decision J11 of 2026-12-15 gives part 11.4 (finding
// j11-cases-unbuilt-gone-row-guard-untested of the review of sub-step 11;
// decision J45): folders 2-1 and 3-1 each have a segment, merged, and the
// cache Close writes names both; in the next session 2-1's segment leaves
// the folder and accepting the folder drops its row, which becomes a gone
// entry, listing its version. The cache is then not written again:
//   - a crash after the acceptance: every state write fails from then on,
//     as when the process ends before the next write of the cache, and the
//     vault is closed;
//   - a failed save of the cache: the session goes on, the next refresh's
//     write of the cache, which the acceptance's rebuild forces, fails, as
//     a later refresh's would, Status giving the failure, and so does
//     Close's.
//
// Either way the cache from before the acceptance stays, its key naming
// 2-1's segment, and the next Open refuses it, a key naming a gone row
// (loadCache), rebuilds from the rows kept, and shows 3-1 and not 2-1, the
// view not report-only, and the dropped version still pending. F-211 (the
// tree listing, here the rebuild's from the rows kept) is the closest rule
// (decision Q7), F-226 staying in ci/rules-later.txt.
//
// Rules: F-211.
// Break it by: in loadCache, take a cache whose key names a gone row (the
// clause r.flags&rowGone of usable dropped).
func TestOpenRefusesCacheFromBeforeAccept(t *testing.T) {
	stateWrite := func(call string) bool {
		return strings.HasPrefix(call, "Save") ||
			slices.Contains([]string{"RebuildManifest", "RemoveFacts", "CreateLog", "OpenLog", "RemoveLogs", "RemoveLog"}, call)
	}
	for _, c := range []struct {
		name string
		// goesOn says the session goes on after the acceptance, with a
		// refresh, before it closes.
		goesOn bool
		fail   func(call string) error
	}{
		{"a crash after the acceptance", false, func(call string) error {
			if stateWrite(call) {
				return fmt.Errorf("%w: the process ended before %s", errInjected, call)
			}
			return nil
		}},
		{"a failed save of the cache", true, func(call string) error {
			if call == "SaveCache" {
				return fmt.Errorf("%w: the cache cannot be saved", errInjected)
			}
			return nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAcceptFixture(t, "open refuses the cache from before an acceptance, "+c.name)
			s2 := a.tv.segmentOf(a.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1))
			s3 := a.tv.segmentOf(a.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
			plantFile(t, a.f.Root(), "log/"+segName(s2), s2)
			plantFile(t, a.f.Root(), "log/"+segName(s3), s3)
			mustRefresh(t, a.v)
			if err := a.v.Close(); err != nil {
				t.Fatal(err)
			}
			names := func(k tree.CacheKey) bool {
				return slices.Contains(k.Segments, wire.ObjectIDOf(s2)) && slices.Contains(k.Segments, wire.ObjectIDOf(s3))
			}
			if key, ok := cacheKeyOf(t, a.o.StateRoot, a.tv.ID); !ok || !names(key) {
				t.Fatalf("setup: the cache loads %v, naming both segments %v; want both named", ok, ok && names(key))
			}
			fd := a.faultOpen()
			removeFile(t, a.f.Root(), "log/"+segName(s2))
			a.clock.Advance(time.Minute)
			mustRefresh(t, a.v)
			res := a.acceptOK(a.plan())
			version := versionOf(t, a, s2)
			if inView(a.v, format.NodeID{2, 1}) || !listsVersion(res, version) {
				t.Fatalf("setup: after accepting, 2-1 shown %v, its version listed %v; want it dropped and listed", inView(a.v, format.NodeID{2, 1}), listsVersion(res, version))
			}
			fd.failCalls(c.fail)
			if c.goesOn {
				a.clock.Advance(time.Minute)
				mustRefresh(t, a.v)
				if f := a.v.Status().LastStateWriteFailure; f == nil || f.Class != StateWriteFailed {
					t.Fatalf("setup: after the refresh whose write of the cache failed, Status.LastStateWriteFailure is %+v, want a failed write", f)
				}
			}
			if err := a.v.Close(); !errors.Is(err, errInjected) {
				t.Fatalf("setup: Close gives %v, want its failed write of the cache", err)
			}
			if key, ok := cacheKeyOf(t, a.o.StateRoot, a.tv.ID); !ok || !names(key) {
				t.Fatalf("setup: after Close, the cache loads %v, naming both segments %v; want the cache from before the acceptance", ok, ok && names(key))
			}
			a.o.openDir = nil
			a.open()
			if inView(a.v, format.NodeID{2, 1}) || !inView(a.v, format.NodeID{3, 1}) {
				t.Errorf("after a reopen, the view shows 2-1 %v and 3-1 %v; want 3-1, and not 2-1, whose row the acceptance dropped", inView(a.v, format.NodeID{2, 1}), inView(a.v, format.NodeID{3, 1}))
			}
			if a.v.Snapshot().ReportOnly() {
				t.Error("after a reopen, the view is report-only")
			}
			if p, err := a.v.PendingAccepted(); err != nil || !listsVersion(p, version) {
				t.Errorf("after a reopen, PendingAccepted gives %+v (%v), want the dropped version pending", p.Versions, err)
			}
		})
	}
}
