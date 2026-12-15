// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// DeriveBound bounds what the chain derivations of history queries hold at
// once (the slice 4 plan's note of 2026-12-11 beside 2.2), across every
// snapshot that derives under it: the one Bind returns, and every snapshot
// Merge and Spill make from that one, older ones included, so that the
// engine's session counts its queries once whichever view they read.
//
// Its lock lets one derivation run at a time. A query that derives a node's
// chain from the Store (Version, Present and Descends; Heads and
// HeadSetDigest of a node that is not live; History) takes it for its
// derivation and its answer, and lets it go before it returns or yields: a
// caller may ask any query, History included, while it reads a History,
// and the lock is never held while a caller runs. Waiting for it is bounded
// by one derivation or History batch, or by one of the engine's holds. A
// query of a node whose set a History of the same snapshot keeps reads that
// set, and History iterations of one node in one snapshot share one.
//
// History keeps its derived set between its batches (historyBatch), counted
// in the bound, so that it reads the chain once. A derivation that would
// hold, with the sets kept, more than the limit drops kept sets, the least
// recently used first, as it grows, block by block of its chain; the
// History whose set was dropped derives it again at its next batch and
// goes on after the version it gave last. A derivation that holds more
// than the limit with every kept set dropped runs alone. So the derived
// sets of the queries hold at most the limit, or one derivation's set when
// that is larger, besides the batches of views not yet given.
//
// Hold keeps every derivation out, once the running one ends, and drops
// every kept set, until Release: the engine holds it while it saves and
// merges a batch of a listing, and while it rebuilds, beside which no
// derived set of the largest chain fits in the memory decision Q3 leaves
// (the plan's note of 2026-12-12 beside 2.2).
// A DeriveBound is safe for concurrent use; a nil one bounds nothing.
type DeriveBound struct {
	mu sync.Mutex
	// waiting counts the goroutines waiting for mu, for Facts.
	waiting atomic.Int64
	limit   int
	// What follows is read and changed only under mu. kept holds the
	// derived sets of History iterations between their batches, the least
	// recently used first, and keptBytes their bytes; active is what the
	// derivation or the batch running under mu holds, as last charged, and
	// over says it held more than the limit alone.
	kept      []*keptSet
	keptBytes int
	active    int
	over      bool
	// fmu guards facts, which is changed under mu too, so that Facts
	// reads it while mu is held.
	fmu   sync.Mutex
	facts DeriveFacts
}

// DeriveFacts is what a DeriveBound has counted since it was made, for the
// engine's tests and its memory benchmark.
type DeriveFacts struct {
	Limit   int // the limit, in bytes
	Kept    int // bytes of the History sets kept now
	Peak    int // the most bytes derived sets held at once, kept and running, by the bound's count
	Derives int // derivations run under the bound
	Drops   int // kept sets dropped, to make room or by Hold
	Alone   int // derivations that held more than the limit with nothing kept
	Holds   int // calls of Hold
	Waiting int // goroutines waiting for the bound now
}

// keptSet is the derived set of node's chain in snap, with its versions in
// order (order), which the History iterations of that node in that
// snapshot share (users), and which a query of the node asked meanwhile
// reads rather than derive the chain again (derive); d is nil once the
// set is dropped or let go.
type keptSet struct {
	d     *derived
	order []int32
	bytes int
	snap  *Snapshot
	node  format.NodeID
	users int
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
	b := &DeriveBound{limit: max(0, limit)}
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

// Hold waits for the derivation or batch running under b, if any, then
// drops every kept set and keeps every derivation out until Release. The
// caller must not ask a history query of a snapshot bound to b, nor call
// Hold again, before it calls Release.
func (b *DeriveBound) Hold() {
	if b == nil {
		return
	}
	b.lock()
	for len(b.kept) > 0 {
		b.drop(b.kept[0], true)
	}
	b.count(func(f *DeriveFacts) { f.Holds++ })
}

// Release ends a Hold.
func (b *DeriveBound) Release() { b.unlock() }

// Facts returns what b has counted.
func (b *DeriveBound) Facts() DeriveFacts {
	if b == nil {
		return DeriveFacts{}
	}
	b.fmu.Lock()
	f := b.facts
	b.fmu.Unlock()
	f.Waiting = int(b.waiting.Load())
	return f
}

func (b *DeriveBound) lock() {
	if b == nil {
		return
	}
	b.waiting.Add(1)
	b.mu.Lock()
	b.waiting.Add(-1)
}

func (b *DeriveBound) unlock() {
	if b != nil {
		b.mu.Unlock()
	}
}

// count changes the facts; mu must be held.
func (b *DeriveBound) count(fn func(f *DeriveFacts)) {
	b.fmu.Lock()
	fn(&b.facts)
	b.facts.Kept = b.keptBytes
	if t := b.keptBytes + b.active; t > b.facts.Peak {
		b.facts.Peak = t
	}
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
// bytes, and drops kept sets, the least recently used first, until what
// is kept and n fit in the limit, or nothing is kept.
func (b *DeriveBound) charge(n int) {
	if b == nil {
		return
	}
	b.active = n
	for len(b.kept) > 0 && b.keptBytes+b.active > b.limit {
		b.drop(b.kept[0], true)
	}
	if b.active > b.limit {
		b.over = true
	}
	b.count(func(*DeriveFacts) {})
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
// sets, as the most recently used; the batch then holds nothing more.
func (b *DeriveBound) keep(k *keptSet) {
	if b == nil {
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

// derive runs fn on the derived set of the chain c names (deriveChain),
// under s's bound: one derivation at a time, the set charged to the bound
// as it grows and let go when fn returns, before the bound is. A set the
// bound keeps of that chain for a History of s serves in its place.
func (s *Snapshot) derive(c *nodeChain, views bool, fn func(d *derived) error) error {
	b := s.bound
	b.lock()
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
