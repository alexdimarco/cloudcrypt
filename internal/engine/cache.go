// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
)

// rebuild builds the tree of the seen set's segments at Open (the slice 4
// plan's 3.1 step 7 and 3.4, "Rebuild"; layout section 5 and L-9), as Open
// does with no cache; loading the cache, and the cut of the history file
// back to its length, come with sub-step 9 of the plan. A tree.Builder over
// a new generation of the history file (sessionStore) is given the records
// of every row of the seen set, each segment read again at its correct
// name, which its row records (F-014; the slice 4 plan's question Q29,
// (b)), at most its length, which the row records, and one byte
// (loadSegment), and opened under its key, whatever that key is now (S4-2):
// one that cannot be read or opened now, as a segment that left the folder
// or whose file sits only under another name, is recorded as not merged,
// stays out of the tree and is merged once it is delivered again (layout
// LR-10): Open's listing, which follows and is full, reads its file under
// any name it lists, a copy under another name included, merges it if it is
// delivered, and otherwise gives it its first-seen time and back-off, so
// Open reads such a segment at most twice at its correct name, here and in
// the listing, and a copy of it under another name once, in the listing.
// Rows that accepting the folder dropped (M2R-8) are not merged. Then
// Finish derives every node once, with the
// refused-version map, empty until slice 6, and the release set of the
// orphan clock (orphans.go), the roots that the last whole full listing
// released (listSession.startOrphans). While S4-7 holds the tree is built
// so too, from the seen set as loaded (the plan's 2.5).
//
// The old generations of the history file are then removed (layout 4,
// "Generations"); one that cannot be removed now, as one another process
// holds open on Windows, is left for the next Open and counted in
// Status.StaleStoreFiles. Only the context's end and a failure of the
// history file stop the rebuild.
func (v *Vault) rebuild(ctx context.Context) error {
	b := tree.NewBuilder(v.hist)
	var err error
	v.seen.each(func(r *seenRow) {
		if err != nil || r.flags&rowGone != 0 {
			return
		}
		if err = ctx.Err(); err != nil {
			return
		}
		p := &pendingSeg{id: r.id, rel: format.SegmentPath(r.id), key: v.seen.keyID(r), size: r.size}
		ents, ok, lerr := v.loadEntries(ctx, p)
		switch {
		case lerr != nil:
			err = lerr
			return
		case !ok:
			return
		}
		if aerr := b.Add(ents); aerr != nil {
			err = fmt.Errorf("engine: rebuilding the tree: %w", aerr)
			return
		}
		r.flags &^= rowUnmerged
	})
	if err != nil {
		return err
	}
	t, err := b.Finish(nil, v.list.release)
	if err != nil {
		return fmt.Errorf("engine: rebuilding the tree: %w", err)
	}
	v.tree = t
	gen, _ := v.hist.made()
	if err := v.ss.dir.RemoveLogs(historyFile, gen); err != nil {
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			v.staleLogs = len(joined.Unwrap())
		}
	}
	return nil
}
