// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"context"
	"iter"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// The version queries that read a node's whole history from the Store
// (layout 3.2): they take the node, since a version id belongs to one node
// (layout decision L-2), and read a deleted node out of memory from its
// entry in the directory (layout section 8, cut 3; chainOf).

// Descends reports whether version h of node n descends from b (M2 design
// 3.4, design 7.2): h is b, or a chain of counted bases leads from h back
// to b with every version on it present. Counted bases name only present
// versions of n, after step 2's replacement through n's own refused
// versions (F-200, condition LR-6), so a refused version on the path is
// skipped, an absent one breaks the chain, and another node's version
// never counts. One chain is enough. It reads n's history from the Store;
// an error wraps ErrStore.
func (s *Snapshot) Descends(n format.NodeID, h, b format.VersionID) (bool, error) {
	return s.DescendsContext(context.Background(), n, h, b)
}

// DescendsContext is Descends, but its wait for the snapshot's bound
// (DeriveBound) ends when ctx ends, with ctx's error, wrapped, never
// ErrStore (the main Claude session's decision H1).
func (s *Snapshot) DescendsContext(ctx context.Context, n format.NodeID, h, b format.VersionID) (bool, error) {
	if h == b {
		return true, nil
	}
	c, ok := s.chainOf(n)
	if !ok {
		return false, nil
	}
	var yes bool
	err := s.derive(ctx, &c, false, func(d *derived) error {
		yes = d.descends(h, b)
		return nil
	})
	return yes, err
}

// descends is the walk of Descends over the node d holds derived, for h
// other than b: back through counted bases from h, until it meets b. It
// changes nothing in d, so that one derivation answers any number of
// pairs, as FuzzMerge's oracle asks them (descender, a test helper).
func (d *derived) descends(h, b format.VersionID) bool {
	from, ok1 := d.find(&h)
	to, ok2 := d.find(&b)
	if !ok1 || !ok2 || !d.version(from) || !d.version(to) {
		return false
	}
	seen := make([]bool, d.ws.len())
	seen[from] = true
	stack := []int32{from}
	var one [1]int32
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, y := range d.counted(x, &one) {
			if y == to {
				return true
			}
			if !seen[y] {
				seen[y] = true
				stack = append(stack, y)
			}
		}
	}
	return false
}

// History returns an iterator over every present version of node n, oldest
// first by written time and then version id (F-205's order), each with its
// counted bases and slot; a version carries its chunk list only when
// chunks is true. The caller holds one version at a time, not the whole
// history (layout condition LR-20). The iterator reads n's history from
// the Store each time it runs, keeping of each row, beside its working
// form (condition LR-17), the Home, size and modified time its view needs
// (rowView), and reads a block again only for a chunk list (workSet.peek);
// a failed read is yielded once, as an error wrapping ErrStore.
//
// It makes its views in batches of at most historyBatch versions and
// historyBatchBytes, each under the snapshot's bound (DeriveBound), whose
// lock it lets go before it yields any: so a caller may ask any query, this
// one included, inside its loop. Between batches the bound keeps its
// derived set, and may drop it to make room for another derivation, or for
// the engine's Hold; the next batch then derives the set again and goes on
// after the version given last, which F-205's order, a total one, finds.
// Beside the version the caller holds, the iterator holds the batch it made
// and has not yet given, which the bound counts: at most the room its limit
// leaves, and at least one view (historyRun.batch), so the iterator holds
// more than one version at a time, which the dated note of 2026-12-15
// beside the layout's LR-20 records. Breaking out of the loop never waits
// for the bound (historyRun.end).
//
// It can fail part-way: a failed read of the Store, as when the set the
// bound dropped between batches is derived again after the engine's Close
// closed the history file, is yielded once, after the versions given
// before it, and the iterator stops. The versions given stay true, none is
// given twice or out of order, and none after the failure is given, so a
// caller that lists versions, as M3's will, must show such a list as cut
// short, not as the node's whole history [judgement].
func (s *Snapshot) History(n format.NodeID, chunks bool) iter.Seq2[VersionView, error] {
	return s.HistoryContext(context.Background(), n, chunks)
}

// HistoryContext is History, but each of its waits for the snapshot's bound
// (DeriveBound), one before each batch, ends when ctx ends: the iterator
// then yields ctx's error, wrapped, never ErrStore, once, after the
// versions given before it, and stops (the main Claude session's decision
// H1).
func (s *Snapshot) HistoryContext(ctx context.Context, n format.NodeID, chunks bool) iter.Seq2[VersionView, error] {
	return func(yield func(VersionView, error) bool) {
		c, ok := s.chainOf(n)
		if !ok {
			return
		}
		h := &historyRun{s: s, c: c, chunks: chunks, ctx: ctx}
		defer h.end()
		for {
			batch, more, err := h.batch()
			if err != nil {
				yield(VersionView{}, err)
				return
			}
			for i := range batch {
				v := batch[i]
				batch[i] = VersionView{}
				if !yield(v, nil) {
					return
				}
			}
			if !more {
				return
			}
		}
	}
}

// historyBatch and historyBatchBytes bound one batch of History's views:
// what the iterator holds of them, which the bound counts beside the
// derived set, and how often a set dropped between batches is derived
// again [judgement: 512 views of 352 bytes, about 180 KiB, and a few
// hundred batches for the 125,000 versions of the layout's autosaved
// file]. A batch also takes at most the room the bound leaves, and holds at
// least one view, whatever its chunk list.
const (
	historyBatch      = 512
	historyBatchBytes = 256 << 10
	// viewBytes and chunkRefBytes are what a VersionView and an entry of
	// its chunk list take on a 64-bit system, as the batch counts them,
	// with 32 for each base id and the name's bytes [measured: 352 is
	// unsafe.Sizeof(VersionView{}) on darwin/arm64 with Go 1.26.0, a
	// scratch run of 2026-12-15; 72 is a judgement]. A batch counts its
	// array of views whole, slots not yet filled included.
	viewBytes     = 352
	chunkRefBytes = 72
)

// historyRun is one run of a History iterator: its node, its context, its
// derived set while the bound keeps it (set), and where it is in the set's
// order of versions (at), with the version it gave last (last,
// lastWritten), from which it goes on when the set was dropped; buf is its
// batch of views, and counted what that batch counts in the bound's
// batches until it is all given (DeriveBound.batches).
type historyRun struct {
	s      *Snapshot
	c      nodeChain
	chunks bool
	ctx    context.Context

	set         *keptSet
	at          int
	gave        bool
	last        format.VersionID
	lastWritten int64
	buf         []VersionView
	counted     int
}

// batch makes the run's next batch of views under the bound, its wait for
// the bound ending with the run's context, deriving its set first when it
// has none or the bound dropped it, and reports whether versions remain; it
// keeps the set for the next batch while they do. The batch it gave before
// is all given, and leaves the bound's count; the new one takes at most the
// room the limit leaves beside the sets kept, its own set and the other
// batches, and historyBatchBytes, counting its array of views whole and
// each view's bases, name and chunk list, and holds at least one view
// (decision J26, finding batches-outside-bound of the check of the
// history-limit design). So where the room is less than a view, beside a
// set larger than the limit or beside batches that fill it, each batch
// holds one view, and a run whose set another derivation dropped between
// two of its batches derives it again for each version it gives: a cost
// the dated notes of 2026-12-15 beside the slice 4 plan's note of
// 2026-12-11 under its 2.2 measure.
func (h *historyRun) batch() ([]VersionView, bool, error) {
	b := h.s.bound
	if err := b.lock(h.ctx); err != nil {
		return nil, false, err
	}
	defer b.unlock()
	b.addBatch(-h.counted)
	h.counted = 0
	if h.set != nil && h.set.d == nil {
		h.set.users.Add(-1)
		h.set = nil
	}
	if h.set == nil {
		if k := b.find(h.s, h.c.id); k != nil {
			k.users.Add(1)
			h.set = k
			h.at = h.resume(k)
		}
	}
	if h.set == nil {
		b.begin()
		d, err := h.s.deriveChain(&h.c, true)
		if err != nil {
			b.done()
			return nil, false, err
		}
		versions := 0
		for _, x := range d.ws.byID {
			if d.version(x) {
				versions++
			}
		}
		order := make([]int32, 0, versions)
		for _, x := range d.ws.byID {
			if d.version(x) {
				order = append(order, x)
			}
		}
		slices.SortFunc(order, d.later)
		k := &keptSet{d: d, order: order, snap: h.s, node: h.c.id}
		k.users.Store(1)
		h.set = k
		h.at = h.resume(k)
		b.charge(d.bytes() + 4*cap(order))
	} else {
		b.take(h.set)
	}
	set := h.set
	budget := min(historyBatchBytes, b.room())
	slots := min(historyBatch, max(1, budget/viewBytes))
	buf := h.buf[:0]
	if cap(buf) > slots {
		buf = nil
	}
	extra := 0
	for h.at < len(set.order) && len(buf) < historyBatch {
		if len(buf) == cap(buf) {
			// The array grows within the budget; past it, the batch ends.
			n := min(slots, max(16, 2*cap(buf)))
			if len(buf) > 0 && (n == cap(buf) || n*viewBytes+extra > budget) {
				break
			}
			grown := make([]VersionView, len(buf), n)
			copy(grown, buf)
			buf = grown
		}
		if len(buf) > 0 && cap(buf)*viewBytes+extra >= budget {
			break
		}
		v, err := h.s.versionView(h.c.id, set.d, set.order[h.at], h.chunks)
		if err != nil {
			h.buf = nil
			h.leave(b)
			return nil, false, err
		}
		buf = append(buf, v)
		extra += 32*len(v.Bases) + len(v.Name) + chunkRefBytes*len(v.Chunks)
		h.at++
		h.gave, h.last, h.lastWritten = true, v.ID, v.Written
	}
	h.buf = buf
	h.counted = cap(buf)*viewBytes + extra
	b.addBatch(h.counted)
	if h.at == len(set.order) {
		h.leave(b)
		return buf, false, nil
	}
	b.keep(set)
	return buf, true, nil
}

// resume returns where in k's order the run goes on: after the version it
// gave last, or at the start.
func (h *historyRun) resume(k *keptSet) int {
	if !h.gave {
		return 0
	}
	ws := k.d.ws
	i, found := slices.BinarySearchFunc(k.order, &h.last, func(x int32, last *format.VersionID) int {
		w := ws.row(x)
		return versionOrder(w.written, &w.id, h.lastWritten, last)
	})
	if found {
		i++
	}
	return i
}

// leave ends the run's use of its set, which the batch running under b
// holds: the set goes back to the kept sets while another run shares it,
// and is let go otherwise.
func (h *historyRun) leave(b *DeriveBound) {
	set := h.set
	h.set = nil
	if set.users.Add(-1) > 0 && b != nil {
		b.keep(set)
		return
	}
	b.drop(set, false)
	b.done()
}

// end ends the run when the iterator returns, without waiting for the
// bound (decision J26, finding hold-spans-folder-reads of the check of the
// history-limit design): its batch leaves the bound's count, and its set,
// unless another run shares it, is let go at once when the bound's lock is
// free, and otherwise by a holder of the lock as it lets go of the sets no
// iteration uses (DeriveBound.sweep): the one holding the lock, as it
// keeps the set or lets the lock go, or, when the run ends after that
// holder's last sweep and before it let the lock go, the next one to take
// the lock, a query, a History's batch or the engine's Hold; the set stays
// counted meanwhile (the main Claude session's decision J58 of 2026-12-15,
// finding end-sweep-window of the review of 12.3).
func (h *historyRun) end() {
	b := h.s.bound
	b.addBatch(-h.counted)
	h.counted, h.buf = 0, nil
	set := h.set
	h.set = nil
	if set == nil || set.users.Add(-1) > 0 || b == nil {
		return
	}
	if b.tryLock() {
		b.sweep()
		b.unlock()
	}
}
