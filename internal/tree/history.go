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
	d, err := s.deriveChain(&c, false)
	if err != nil {
		return false, err
	}
	return d.descends(h, b), nil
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
func (s *Snapshot) History(n format.NodeID, chunks bool) iter.Seq2[VersionView, error] {
	return func(yield func(VersionView, error) bool) {
		c, ok := s.chainOf(n)
		if !ok {
			return
		}
		d, err := s.deriveChain(&c, true)
		if err != nil {
			yield(VersionView{}, err)
			return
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
		for _, x := range order {
			v, err := s.versionView(n, d, x, chunks)
			if err != nil {
				yield(VersionView{}, err)
				return
			}
			if !yield(v, nil) {
				return
			}
		}
	}
}
