// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"fmt"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestOverlayAtItsCap checks cut 4 of layout section 8: the overlay's cap,
// OverlayCap, which the engine spills at once a merge reaches it, is 1
// MiB, not the 4 MiB layout 2.2 first gave it, so an overlay at its cap
// holds about 3 MiB less. Files are put four to a merge, as a session's
// small segments come, until OverlayBytes reaches OverlayCap: the overlay
// then holds its rows in at most 1 MiB of pages and one page more, and its
// Spill empties it.
// Break it by: set OverlayCap to 4 << 20, its value before cut 4.
func TestOverlayAtItsCap(t *testing.T) {
	s := Empty(newMemStore())
	merges := 0
	for k := 0; s.OverlayBytes() < OverlayCap; merges++ {
		add := make([]Entry, 4)
		for i := range add {
			n := format.NodeID{0x4f, byte(k >> 16), byte(k >> 8), byte(k)}
			label := fmt.Sprint("at the cap ", k)
			add[i] = filePut(label, n, root, fmt.Sprint("f", k), int64(k), inline(label, 10))
			k++
		}
		var err error
		if s, _, err = Merge(s, Input{Add: add}); err != nil {
			t.Fatal(err)
		}
	}
	const most = 1<<20 + logPageSize
	if held := len(s.ov.log.pages) * logPageSize; held > most {
		t.Errorf("after %d merges the overlay at its cap holds %d bytes of rows in %d pages, %s; want at most %s",
			merges, s.OverlayBytes(), len(s.ov.log.pages), mib(uint64(held)), mib(most))
	}
	spilled, err := s.Spill()
	if err != nil {
		t.Fatal(err)
	}
	if spilled.OverlayBytes() != 0 || len(spilled.ov.log.pages) != 0 {
		t.Errorf("after Spill the overlay holds %d bytes in %d pages, want none", spilled.OverlayBytes(), len(spilled.ov.log.pages))
	}
}
