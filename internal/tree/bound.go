// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// DeriveBound bounds what the history queries hold at once (the slice 4
// plan's note of 2026-12-11 beside 2.2): the sets their chain derivations
// make and the batches of views History makes from them, across every
// snapshot that derives under it: the one Bind returns, and every snapshot
// Merge and Spill make from that one, older ones included, so that the
// engine's session counts its queries once whichever view they read.
//
// Its lock lets one derivation run at a time. A query that derives a node's
// chain from the Store (Version, Present and Descends; Heads and
// HeadSetDigest of a node that is not live; History) takes it for its
// derivation and its answer, and lets it go before it returns or yields: a
// caller may ask any query, History included, while it reads a History,
// and the lock is never held while a caller runs. A query of a node whose
// set a History of the same snapshot keeps reads that set, and History
// iterations of one node in one snapshot share one. The lock is handed on
// first come, first served, as a channel serves the goroutines waiting to
// send on it [read: Go 1.26.0's runtime/chan.go, whose waiting senders
// queue first in, first out, a receive from the full channel handing its
// slot to the first], so a query waits for one derivation or History
// batch for each query queued before it, each about 45 to 60 ms on the
// plan's largest chain [recorded: the layout's note of 2026-12-11 beside
// its section 4; the check of the history-limit design of 2026-12-14
// measured a query waiting behind 5 derivations], and for each of the
// engine's holds queued before it, each as long as the save, the merge
// step or the whole rebuild it is held for, the rebuild's reads of the
// seen segments included (the main Claude session's decision J58 of
// 2026-12-15, finding hold-wait-figure-ambiguous of the review of 12.3). A
// query asked through its Context form (VersionContext and the others)
// waits at most until its context ends, and then gives the context's
// error, and no answer (the main Claude session's decision H1 of
// 2026-12-14); the other forms wait as long as it takes.
//
// History keeps its derived set between its batches, counted in the
// bound, so that it reads the chain once, and the batch of views it has
// made and not yet all given is counted too, as bytes the bound cannot
// drop. A new batch takes at most the room the limit leaves beside the
// sets kept, the set it is made from and the other batches, and at least
// one view (historyRun.batch). A derivation that would hold, with the sets
// kept and the batches, more than the limit drops kept sets, the least
// recently used first, as it grows, block by block of its chain; the
// History whose set was dropped derives it again at its next batch and
// goes on after the version it gave last. A derivation that holds more
// than the limit with every kept set dropped runs alone. So the derived
// sets of the queries hold at most the limit, or one derivation's set when
// that is larger; and sets and batches together hold at most the limit and
// a view for each History in progress, besides a derivation that finds
// the batches leave it no room, which runs beside them, and besides a set
// larger than the limit.
//
// Hold keeps every derivation and batch out, once the running one and
// those queued before it end, and drops every kept set, until Release: the
// engine holds it while it saves, while it merges a step and spills, and
// while it rebuilds, beside which no derived set of the largest chain fits
// in the memory decision Q3 leaves (the plan's note of 2026-12-12 beside
// 2.2). The batches of views not yet given stay with their Histories.
// A DeriveBound is safe for concurrent use; a nil one bounds nothing.
type DeriveBound struct {
	// sem is the lock: a channel of one slot, so that a wait for it can end
	// with the waiter's context (lock).
	sem chan struct{}
	// waiting counts the goroutines waiting for the lock and cancelled the
	// waits a context ended, for Facts. batches is the bytes of the batches
	// of views that History iterations made and have not yet all given:
	// added under the lock as a batch is made, and taken off without it as
	// an iteration ends (historyRun.end). held says a Hold is in force.
	waiting, cancelled atomic.Int64
	batches            atomic.Int64
	held               atomic.Bool
	limit              int
	// What follows is read and changed only under the lock. kept holds the
	// derived sets of History iterations between their batches, the least
	// recently used first, and keptBytes their bytes; active is what the
	// derivation or the batch running under the lock holds of derived sets,
	// as last charged, and over says it held more than the limit alone.
	kept      []*keptSet
	keptBytes int
	active    int
	over      bool
	// fmu guards facts, which is changed under the lock too, so that Facts
	// reads it while the lock is held.
	fmu   sync.Mutex
	facts DeriveFacts
}

// DeriveFacts is what a DeriveBound has counted since it was made, for the
// engine's tests and its memory benchmark.
type DeriveFacts struct {
	Limit     int  // the limit, in bytes
	Kept      int  // bytes of the History sets kept now
	Batches   int  // bytes of the batches of views History iterations made and have not yet all given, now
	Peak      int  // the most bytes derived sets held at once, kept and running, by the bound's count
	PeakAll   int  // the most bytes derived sets and batches of views held at once, by the bound's count
	Derives   int  // derivations run under the bound
	Drops     int  // kept sets dropped, to make room or by Hold
	Alone     int  // derivations that held more than the limit with nothing kept
	Holds     int  // calls of Hold
	Held      bool // a Hold is in force now
	Waiting   int  // goroutines waiting for the bound now
	Cancelled int  // waits for the bound that the waiter's context ended
}

// keptSet is the derived set of node's chain in snap, with its versions in
// order (order), which the History iterations of that node in that
// snapshot share (users), and which a query of the node asked meanwhile
// reads rather than derive the chain again (derive); d is nil once the
// set is dropped or let go. users is changed without the lock as an
// iteration ends (historyRun.end); a kept set no iteration uses any more
// is let go by the next holder of the lock (sweep, keep).
type keptSet struct {
	d     *derived
	order []int32
	bytes int
	snap  *Snapshot
	node  format.NodeID
	users atomic.Int32
}

// find returns the kept set of node's chain in s, or nil.
func (b *DeriveBound) find(s *Snapshot, node format.NodeID) *keptSet {
	if b == nil {
		return nil
	}
	for _, k := range b.kept {
		if k.snap == s && k.node == node && k.d != nil {
			return k
		}
	}
	return nil
}

// NewDeriveBound returns a bound whose derived sets hold at most limit
// bytes at once, besides a single derivation larger than that.
func NewDeriveBound(limit int) *DeriveBound {
	b := &DeriveBound{sem: make(chan struct{}, 1), limit: max(0, limit)}
	b.facts.Limit = b.limit
	return b
}

// Bind returns a snapshot that shares every page of s and whose history
// queries derive under b, as do those of every snapshot Merge and Spill
// make from it. s itself is unchanged.
func (b *DeriveBound) Bind(s *Snapshot) *Snapshot {
	c := s.fork()
	c.bound = b
	return c
}

// Hold waits for the derivation or batch running under b, and for those
// queued before it, then drops every kept set and keeps every derivation
// and batch out until Release. The caller must not ask a history query of
// a snapshot bound to b, nor call Hold again, before it calls Release.
func (b *DeriveBound) Hold() {
	if b == nil {
		return
	}
	_ = b.lock(context.Background())
	for len(b.kept) > 0 {
		b.drop(b.kept[0], true)
	}
	b.held.Store(true)
	b.count(func(f *DeriveFacts) { f.Holds++ })
}

// Release ends a Hold.
func (b *DeriveBound) Release() {
	if b == nil {
		return
	}
	b.held.Store(false)
	b.unlock()
}

// Facts returns what b has counted.
func (b *DeriveBound) Facts() DeriveFacts {
	if b == nil {
		return DeriveFacts{}
	}
	b.fmu.Lock()
	f := b.facts
	b.fmu.Unlock()
	f.Batches = int(b.batches.Load())
	f.Held = b.held.Load()
	f.Waiting = int(b.waiting.Load())
	f.Cancelled = int(b.cancelled.Load())
	return f
}

// lock takes b's lock, waiting for it at most until ctx ends, and then
// returns ctx's error (waited). A lock that is free is taken whatever ctx
// says. Once taken, the kept sets no iteration uses any more are let go
// (sweep), as unlock lets them go too.
func (b *DeriveBound) lock(ctx context.Context) error {
	if b == nil {
		return nil
	}
	select {
	case b.sem <- struct{}{}:
		b.sweep()
		return nil
	default:
	}
	b.waiting.Add(1)
	defer b.waiting.Add(-1)
	select {
	case b.sem <- struct{}{}:
		b.sweep()
		return nil
	case <-ctx.Done():
		b.cancelled.Add(1)
		return waited(ctx)
	}
}

// tryLock takes b's lock if it is free, and reports whether it did.
func (b *DeriveBound) tryLock() bool {
	select {
	case b.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// unlock lets b's lock go, once the kept sets no iteration uses any more
// are let go (sweep): an iteration that ended while the lock was held left
// its set to the holder, or, ending after the holder's sweep here and
// before the lock is let go, to the next one to take the lock (lock), the
// set staying counted meanwhile (decision J58, finding end-sweep-window of
// the review of 12.3).
func (b *DeriveBound) unlock() {
	if b != nil {
		b.sweep()
		<-b.sem
	}
}

// waited returns the error of a query whose context ended while it waited
// for its snapshot's bound: ctx's error, wrapped, never ErrStore.
func waited(ctx context.Context) error {
	return fmt.Errorf("tree: waiting for the bound of history queries: %w", ctx.Err())
}

// sweep lets go the kept sets that no History iteration uses any more, as
// one that ended while another held the lock leaves its set (historyRun.end).
// The lock must be held; lock and unlock call it.
func (b *DeriveBound) sweep() {
	for i := 0; i < len(b.kept); {
		if k := b.kept[i]; k.users.Load() <= 0 {
			b.drop(k, false)
			continue
		}
		i++
	}
}

// count changes the facts; the lock must be held.
func (b *DeriveBound) count(fn func(f *DeriveFacts)) {
	b.fmu.Lock()
	fn(&b.facts)
	b.facts.Kept = b.keptBytes
	sets := b.keptBytes + b.active
	b.facts.Peak = max(b.facts.Peak, sets)
	b.facts.PeakAll = max(b.facts.PeakAll, sets+int(b.batches.Load()))
	b.fmu.Unlock()
}

// begin starts a derivation under b, whose lock the caller holds.
func (b *DeriveBound) begin() {
	if b == nil {
		return
	}
	b.active, b.over = 0, false
	b.count(func(f *DeriveFacts) { f.Derives++ })
}

// charge records that the derivation or batch running under b holds n
// bytes of derived sets, and drops kept sets, the least recently used
// first, until what is kept, n and the batches of views fit in the limit,
// or nothing is kept.
func (b *DeriveBound) charge(n int) {
	if b == nil {
		return
	}
	b.active = n
	for len(b.kept) > 0 && b.keptBytes+b.active+int(b.batches.Load()) > b.limit {
		b.drop(b.kept[0], true)
	}
	if b.active > b.limit {
		b.over = true
	}
	b.count(func(*DeriveFacts) {})
}

// room returns the bytes the limit leaves beside what is kept, what runs
// under b and the batches of views; with no bound, one whole batch.
func (b *DeriveBound) room() int {
	if b == nil {
		return historyBatchBytes
	}
	return b.limit - b.keptBytes - b.active - int(b.batches.Load())
}

// done ends what runs under b: it holds nothing more.
func (b *DeriveBound) done() {
	if b == nil {
		return
	}
	over := b.over
	b.active, b.over = 0, false
	b.count(func(f *DeriveFacts) {
		if over {
			f.Alone++
		}
	})
}

// keep moves k, the set of the History batch running under b, to the kept
// sets, as the most recently used, or lets it go when no iteration uses it
// any more; the batch then holds nothing more.
func (b *DeriveBound) keep(k *keptSet) {
	if b == nil {
		return
	}
	if k.users.Load() <= 0 {
		b.drop(k, false)
		b.done()
		return
	}
	k.bytes = b.active
	b.kept = append(b.kept, k)
	b.keptBytes += k.bytes
	b.done()
}

// take moves k from the kept sets to the batch running under b.
func (b *DeriveBound) take(k *keptSet) {
	if b == nil {
		return
	}
	if i := slices.Index(b.kept, k); i >= 0 {
		b.kept = slices.Delete(b.kept, i, i+1)
		b.keptBytes -= k.bytes
	}
	b.active, b.over = k.bytes, false
	b.count(func(*DeriveFacts) {})
}

// drop lets k's set go, counting a drop when dropped is set, and removes it
// from the kept sets if it is there.
func (b *DeriveBound) drop(k *keptSet, dropped bool) {
	k.d, k.order = nil, nil
	if b == nil {
		return
	}
	if i := slices.Index(b.kept, k); i >= 0 {
		b.kept = slices.Delete(b.kept, i, i+1)
		b.keptBytes -= k.bytes
	}
	b.count(func(f *DeriveFacts) {
		if dropped {
			f.Drops++
		}
	})
}

// addBatch counts n bytes more of the batches of views; the lock must be
// held when n is positive.
func (b *DeriveBound) addBatch(n int) {
	if b == nil || n == 0 {
		return
	}
	b.batches.Add(int64(n))
	if n > 0 {
		b.count(func(*DeriveFacts) {})
	}
}

// derive runs fn on the derived set of the chain c names (deriveChain),
// under s's bound: one derivation at a time, its wait for the bound ending
// with ctx (lock), the set charged to the bound as it grows and let go when
// fn returns, before the bound is. A set the bound keeps of that chain for
// a History of s serves in its place.
func (s *Snapshot) derive(ctx context.Context, c *nodeChain, views bool, fn func(d *derived) error) error {
	b := s.bound
	if err := b.lock(ctx); err != nil {
		return err
	}
	defer b.unlock()
	if k := b.find(s, c.id); k != nil {
		b.take(k)
		defer b.keep(k)
		return fn(k.d)
	}
	b.begin()
	defer b.done()
	d, err := s.deriveChain(c, views)
	if err != nil {
		return err
	}
	return fn(d)
}

// The bytes a chain read charges to the bound per row of the chain before
// step 1 has run [judgement: the working form's wrow of 56 bytes, 4 of
// step 1's index by id and 4 of History's order of versions, and with
// views the rowView of 24; a derived set of the history benchmark's
// autosaved file held 89.4 and 65.1 bytes a row, with and without views,
// the order apart, measured by allocation on darwin/arm64 with Go 1.26.0].
// deriveChain charges its set's own count once it is derived.
const (
	chargeRowBytes     = 64
	chargeRowViewBytes = 88
)

// chargeRead charges ws's bound, if any, for a block of n rows about to be
// read into ws.
func (ws *workSet) chargeRead(n int) {
	if ws.bound == nil {
		return
	}
	per := chargeRowBytes
	if ws.views != nil {
		per = chargeRowViewBytes
	}
	ws.bound.charge((ws.len()+n)*per + ws.rs.held())
}

// bytes estimates what d holds: its working set, its rowSet, the rowViews
// and what d itself holds.
func (d *derived) bytes() int {
	ws := d.ws
	n := ws.held() + ws.rs.held() + d.held()
	if ws.views != nil {
		for _, pg := range ws.views.pages {
			n += cap(pg) * 24
		}
	}
	return n
}
