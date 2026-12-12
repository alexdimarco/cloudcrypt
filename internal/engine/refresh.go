// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"fmt"
	"time"
)

// Refresh reads the vault folder again (design 5.3; the slice 4 plan's
// 3.2). It takes the gate, writes local state and never the vault folder.
//
// Its first step reads keys/ before anything else (F-212, as slice 4 needs
// it): keys/ is listed in full, each key file that is new or changed is
// read, and so is each one not delivered or not ready whose wait has run
// out and, at each Limits.FullListing, each refused misnamed one (design
// 5.4; F-018, F-162, F-188); then the key-file pass runs as at Open, and
// what it recorded is saved, keyfiles before anchors, unless a durable
// state file loaded damaged or newer (S4-7).
//
// Its next steps list log/ and packs/ one shard folder at a time, every
// shard each Limits.FullListing and otherwise the shards whose time changed
// and those that hold a file of log/ whose next try has come, and read and
// identify the files of log/ that are new or changed, or not delivered or
// not ready and due again (listFolder; the plan's 3.2 steps 2 and 3; F-018,
// F-019, F-162, F-188). The classification of segments and the merge, the
// plan's 3.2 steps 4 to 9, come later in slice 4; until then the view
// changes only when the save of the first step loaded keyfiles and found it
// damaged or newer, which makes the view report-only (S4-7). changed says
// whether the view changed, also when a later step then gives an error.
func (v *Vault) Refresh(ctx context.Context) (changed bool, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return false, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now := v.o.Clock.Now()
	if changed, err = v.refreshKeys(ctx, now); err != nil {
		return changed, err
	}
	return changed, v.listFolder(ctx, now, false)
}

// refreshKeys is Refresh's first step, keys/ first (the slice 4 plan's 3.2
// step 1): the first-seen times of key files not delivered are saved as at
// Open, a failed save stops the refresh before it publishes anything, and
// the facts Status reports change only once state holds what they rest on
// (design 6.3). A pass whose save fails takes back what it proved and
// authenticated, as one that ends with an error does (keyPass.undo). It
// reports whether it published a view (publishKeys).
func (v *Vault) refreshKeys(ctx context.Context, now time.Time) (bool, error) {
	rows, err := v.keys.reread(ctx, v.s, v.o.Floor, now, v.o.Limits.FullListing)
	if err != nil {
		return false, fmt.Errorf("engine: reading keys/: %w", err)
	}
	if err := v.ss.noteKeyFiles(rows, now); err != nil {
		return false, err
	}
	res, err := v.runKeys(ctx, now, nil, nil)
	if err != nil {
		return false, err
	}
	if err := v.ss.saveKeys(v.keys, res); err != nil {
		res.undo()
		return false, err
	}
	return v.publishKeys(res), nil
}
