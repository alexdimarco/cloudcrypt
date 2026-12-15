// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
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
	if h == b {
		return true, nil
	}
	c, ok := s.chainOf(n)
	if !ok {
		return false, nil
	}
	var yes bool
	err := s.derive(&c, false, func(d *derived) error {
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
func (s *Snapshot) History(n format.NodeID, chunks bool) iter.Seq2[VersionView, error] {
	return func(yield func(VersionView, error) bool) {
		c, ok := s.chainOf(n)
		if !ok {
			return
		}
		h := &historyRun{s: s, c: c, chunks: chunks}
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
// what the iterator holds of them, besides the derived set the bound
// counts, and how often a set dropped between batches is derived again
// [judgement: 512 views of 352 bytes, about 180 KiB, and a few hundred
// batches for the 125,000 versions of the layout's autosaved file]. A
// batch holds at least one view, whatever its chunk list.
const (
	historyBatch      = 512
	historyBatchBytes = 256 << 10
	// viewBytes and chunkRefBytes are what a VersionView and an entry of
	// its chunk list take on a 64-bit system [judgement], as the batch
	// counts them, with 32 for each base id and the name's bytes.
	viewBytes     = 352
	chunkRefBytes = 72
)

// historyRun is one run of a History iterator: its node, its derived set
// while the bound keeps it (set), and where it is in the set's order of
// versions (at), with the version it gave last (last, lastWritten), from
// which it goes on when the set was dropped.
type historyRun struct {
	s      *Snapshot
	c      nodeChain
	chunks bool

	set         *keptSet
	at          int
	gave        bool
	last        format.VersionID
	lastWritten int64
	buf         []VersionView
}

// batch makes the run's next batch of views under the bound, deriving its
// set first when it has none or the bound dropped it, and reports whether
// versions remain; it keeps the set for the next batch while they do.
func (h *historyRun) batch() ([]VersionView, bool, error) {
	b := h.s.bound
	b.lock()
	defer b.unlock()
	if h.set != nil && h.set.d == nil {
		h.set.users--
		h.set = nil
	}
	if h.set == nil {
		if k := b.find(h.s, h.c.id); k != nil {
			k.users++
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
		h.set = &keptSet{d: d, order: order, snap: h.s, node: h.c.id, users: 1}
		h.at = h.resume(h.set)
		b.charge(d.bytes() + 4*cap(order))
	} else {
		b.take(h.set)
	}
	set := h.set
	h.buf = h.buf[:0]
	size := 0
	for h.at < len(set.order) && len(h.buf) < historyBatch && (len(h.buf) == 0 || size < historyBatchBytes) {
		v, err := h.s.versionView(h.c.id, set.d, set.order[h.at], h.chunks)
		if err != nil {
			h.leave(b)
			return nil, false, err
		}
		h.buf = append(h.buf, v)
		size += viewBytes + 32*len(v.Bases) + len(v.Name) + chunkRefBytes*len(v.Chunks)
		h.at++
		h.gave, h.last, h.lastWritten = true, v.ID, v.Written
	}
	if h.at == len(set.order) {
		h.leave(b)
		return h.buf, false, nil
	}
	b.keep(set)
	return h.buf, true, nil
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
	set.users--
	if set.users > 0 && b != nil {
		b.keep(set)
		return
	}
	b.drop(set, false)
	b.done()
}

// end lets the run's set go, when the iterator returns, unless another
// run shares it.
func (h *historyRun) end() {
	if h.set == nil {
		return
	}
	b := h.s.bound
	b.lock()
	defer b.unlock()
	set := h.set
	h.set = nil
	set.users--
	if set.users <= 0 && set.d != nil {
		b.drop(set, false)
	}
}
