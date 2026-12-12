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
// state file loaded damaged or newer (S4-7). The listing of log/ and packs/
// and the merge, the plan's 3.2 steps 2 to 9, come later in slice 4; until
// then the view does not change, and changed is false.
func (v *Vault) Refresh(ctx context.Context) (changed bool, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return false, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := v.refreshKeys(ctx, v.o.Clock.Now()); err != nil {
		return false, err
	}
	return false, nil
}

// refreshKeys is Refresh's first step, keys/ first (the slice 4 plan's 3.2
// step 1): the first-seen times of key files not delivered are saved as at
// Open, a failed save stops the refresh before it publishes anything, and
// the facts Status reports change only once state holds what they rest on
// (design 6.3). A pass whose save fails takes back what it proved and
// authenticated, as one that ends with an error does (keyPass.undo).
func (v *Vault) refreshKeys(ctx context.Context, now time.Time) error {
	rows, err := v.keys.reread(ctx, v.s, v.o.Floor, now, v.o.Limits.FullListing)
	if err != nil {
		return fmt.Errorf("engine: reading keys/: %w", err)
	}
	if err := v.ss.noteKeyFiles(rows, now); err != nil {
		return err
	}
	res, err := v.runKeys(ctx, now, nil, nil)
	if err != nil {
		return err
	}
	if err := v.ss.saveKeys(v.keys, res); err != nil {
		res.undo()
		return err
	}
	v.publishKeys(res)
	return nil
}
