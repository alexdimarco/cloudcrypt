// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestCommitDefaultBounds checks the bounds of a commit that a session
// given none of the seams of Options keeps (the slice 5 plan's 2.1, and its
// 6.3 row for this test), a case for each, as TestSeenTagsDefaultBudget
// checks slice 4's budget of seen/tags: a seen list of at most 1,024 tags
// (F-108); a base of at most 256 version ids, the record field table's
// (F-172), so at most 8,192 bytes of ids, and so at most 255 discards added
// to a move, or to a discard of a member of a group, one less (F-230 and
// F-232; the plan's S5-15); a pack target of 4 MiB, within F-098's cap of
// 32 MiB (format.PackMaxSize; S5-17); the part limits of SplitBatch, 4 MiB
// estimated, 16,384 records and 16,384 chunk-list entries, the estimate
// within F-232's 14 MiB (S5-17); what one commit keeps of the packs and
// segments it verified, 4 MiB, and the retry map of M2R-10, 16,384 chunks
// (S5-6; F-096); and the largest segment whose inline chunk a commit
// reuses, 2 MiB (S5-8; F-114). It also checks that each seam, set, gives
// its own bound and changes no other.
//
// The numbers but F-108's and the field table's are the plan's judgement,
// which no rule gives. The case of the seams checks no rule. It cites
// F-098 and F-172 for the caps that its cases compare the defaults with,
// F-098's 32 MiB for the pack target and the 256 ids that F-172's field
// table allows a base, and F-232 for its 14 MiB, which a part's estimate
// is compared with, as TestSeenTagsDefaultBudget cites F-108 for its
// budget: it writes no pack, record or segment, and format's tests check
// F-098 and F-172 themselves, as TestContentChangedFailsBatch and the
// sizes' tests of the plan's sub-step 6 check F-232 (the slice 5 plan's
// P-16; the main Claude session's decision J93). The cases of the added
// discards, what a commit keeps verified, the retry map and the inline
// source check bounds of F-230, F-096 and F-114, whose lines stay in
// ci/rules-later.txt until the sub-steps that build those paths, so this
// test cites none of them yet: the plan's row gives F-230 to its citation
// in sub-step 4.
//
// Rules: F-098, F-108, F-172, F-232.
// Break it by: change one default, as the seen list's to 1,023 tags, under
// which that case fails; or let commitBounds keep the defaults whatever the
// seams say, under which the case of the seams fails.
func TestCommitDefaultBounds(t *testing.T) {
	var o Options
	b := o.commitBounds()
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"a seen list (F-108)", b.seenListMax, 1024},
		{"a base (F-172)", b.baseIDsMax, 256},
		{"the discards added to a move (S5-15)", b.addedDiscards(), 255},
		{"the pack target (S5-17)", b.packTarget, 4 << 20},
		{"a part's estimate (S5-17)", b.splitTarget, 4 << 20},
		{"a part's records (S5-17)", b.splitRecords, 16384},
		{"a part's chunk-list entries (S5-17)", b.splitEntries, 16384},
		{"what a commit keeps verified (S5-6)", b.verifiedBytes, 4 << 20},
		{"the retry map (S5-6)", b.retryChunks, 16384},
		{"the largest inline source (S5-8)", b.inlineSourceMax, 2 << 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.got != c.want {
				t.Errorf("with no seam set, the bound of %s is %d, want %d", c.name, c.got, c.want)
			}
		})
	}
	t.Run("within the caps", func(t *testing.T) {
		if b.packTarget > format.PackMaxSize {
			t.Errorf("the pack target of %d bytes is past F-098's cap of %d", b.packTarget, format.PackMaxSize)
		}
		if n := 32 * b.baseIDsMax; n > 8192 {
			t.Errorf("a base of %d ids holds %d bytes, past the field table's 8,192 (F-172)", b.baseIDsMax, n)
		}
		if b.splitTarget > 14<<20 {
			t.Errorf("a part's estimate of %d bytes is past F-232's 14 MiB for one commit", b.splitTarget)
		}
	})
	t.Run("the seams", func(t *testing.T) {
		seams := []struct {
			name  string
			set   func(o *Options, n int)
			bound func(b commitBounds) int
		}{
			{"packTarget", func(o *Options, n int) { o.packTarget = n }, func(b commitBounds) int { return b.packTarget }},
			{"splitTarget", func(o *Options, n int) { o.splitTarget = n }, func(b commitBounds) int { return b.splitTarget }},
			{"splitRecords", func(o *Options, n int) { o.splitRecords = n }, func(b commitBounds) int { return b.splitRecords }},
			{"splitEntries", func(o *Options, n int) { o.splitEntries = n }, func(b commitBounds) int { return b.splitEntries }},
			{"verifiedBytes", func(o *Options, n int) { o.verifiedBytes = n }, func(b commitBounds) int { return b.verifiedBytes }},
			{"retryChunks", func(o *Options, n int) { o.retryChunks = n }, func(b commitBounds) int { return b.retryChunks }},
			{"inlineSourceMax", func(o *Options, n int) { o.inlineSourceMax = n }, func(b commitBounds) int { return b.inlineSourceMax }},
			{"seenListMax", func(o *Options, n int) { o.seenListMax = n }, func(b commitBounds) int { return b.seenListMax }},
			{"baseIDsMax", func(o *Options, n int) { o.baseIDsMax = n }, func(b commitBounds) int { return b.baseIDsMax }},
		}
		for i, s := range seams {
			var o Options
			s.set(&o, 3+i)
			got := o.commitBounds()
			for j, other := range seams {
				want := other.bound(b)
				if j == i {
					want = 3 + i
				}
				if g := other.bound(got); g != want {
					t.Errorf("with the seam %s set to %d, the bound of %s is %d, want %d", s.name, 3+i, other.name, g, want)
				}
			}
		}
	})
}
