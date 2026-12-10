// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import "sort"

// folderEntry is one entry of the folder index (layout 2.2), 16 bytes: a
// shown node, the folder it shows in (the root's row, Recovered's or a
// shown folder's), and the first 8 bytes of the SHA-256 of the collision
// key of the name it is shown under before any suffix. The index holds one
// entry per shown node, sorted by folder, hash and node id. There is no
// index by rendered name: a lookup goes by collision key (Snapshot.matches).
//
// The index is a table of full pages, rebuilt whole by place; the layout's
// pages that split in two when full belong to the incremental merge, which
// changes a few entries at a time.
type folderEntry struct {
	folder uint32
	node   uint32
	hash   uint64
}

// folderSpan returns the index range [lo, hi) of folder row f's entries.
func (s *Snapshot) folderSpan(f uint32) (lo, hi uint32) {
	n := int(s.folders.len())
	lo = uint32(sort.Search(n, func(i int) bool { return s.folders.at(uint32(i)).folder >= f }))
	hi = uint32(sort.Search(n, func(i int) bool { return s.folders.at(uint32(i)).folder > f }))
	return lo, hi
}

// hashSpan returns the index range [lo, hi) of folder row f's entries whose
// key hash is h.
func (s *Snapshot) hashSpan(f uint32, h uint64) (lo, hi uint32) {
	flo, fhi := s.folderSpan(f)
	n := int(fhi - flo)
	lo = flo + uint32(sort.Search(n, func(i int) bool { return s.folders.at(flo+uint32(i)).hash >= h }))
	hi = flo + uint32(sort.Search(n, func(i int) bool { return s.folders.at(flo+uint32(i)).hash > h }))
	return lo, hi
}
