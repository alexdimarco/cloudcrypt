// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The queries slice 4's engine asks of the tree (the slice 4 plan, section
// 2.6, decision Q12): the objects kept heads name, and the heads that use
// one, for the presence check of M2 design 5.7; and the folders with a
// losing placement, for the Status fact of condition M2R-28. Each reads
// only memory, and none depends on row numbers (layout 3.5).

// eachKeptHead calls fn with each kept head in memory (F-203), with its
// node row and its head row's number: a head of a live node that is not a
// delete and that no applied discard names. Only live nodes hold head rows
// (layout L-7), and a head row is marked discarded only while its node's
// discards are not void.
func (s *Snapshot) eachKeptHead(fn func(r, h uint32, hr *headRow)) {
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		for h := s.nodes.at(r).head; h != 0; h = s.heads.at(h).next {
			if hr := s.heads.at(h); hr.kind() != format.KindDelete && hr.sizeFlags&hfDiscarded == 0 {
				fn(r, h, hr)
			}
		}
	}
}

// namesObject reports whether chunk row cr names an object: a pack
// (location 0x01) or a segment's inline table (0x03). A location-0x02 row
// names none, and its object row is 0, which may be a real object's.
func namesObject(cr *chunkRow) bool {
	loc := cr.loc()
	return loc == format.InPack || loc == format.InlineElsewhere
}

// Objects calls fn with each object that a kept head's chunk list names
// (F-203, F-126): each pack, and each segment whose inline table a
// location-0x03 entry names (F-176), once, with the key id of the entries
// that name it and, for a pack, the end of the last frame they name. The
// engine checks each against the folder's listing at every full listing,
// so that data the tree shows is found missing even when nothing reads it
// (M2 design 5.7, "Missing data over time"). Objects goes in ascending
// order of location and then object id, and stops when fn returns false.
// A move head names what the put it takes its content from names (F-202).
// What only a head that an applied discard names, a deleted node, or a
// version that is no head names is not listed: the snapshot holds the
// chunk lists of heads only (layout 2.2). It reads only memory: what it
// needs of each entry is in memory, the chunk ids aside (layout section 8,
// cut 1).
func (s *Snapshot) Objects(fn func(ObjectUse) bool) {
	// One entry per object row and location: a pack and a segment of one
	// id, which only records written to do so give, are two objects.
	type use struct {
		end  uint64
		key  uint32 // the key id's number in the snapshot's table
		seen bool
	}
	n := s.objects.len()
	uses := make([]use, 2*n) // packs, then segments
	count := 0
	s.eachKeptHead(func(_, h uint32, hr *headRow) {
		if hr.nchunks == 0 {
			return
		}
		_, home, _ := s.contentOf(h)
		key := s.segs.at(home).key
		for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
			cr := s.chunks.at(c)
			if !namesObject(cr) {
				continue
			}
			u := &uses[cr.object]
			if cr.loc() == format.InlineElsewhere {
				u = &uses[n+cr.object]
			} else {
				u.end = max(u.end, uint64(cr.offset)+uint64(cr.plain())+sealOverhead)
			}
			if !u.seen || bytes.Compare(s.small.keys[key][:], s.small.keys[u.key][:]) < 0 {
				u.key = key
			}
			if !u.seen {
				u.seen = true
				count++
			}
		}
	})
	out := make([]ObjectUse, 0, count)
	for i, u := range uses {
		if !u.seen {
			continue
		}
		o := ObjectUse{Location: format.InPack, Object: *s.objects.at(uint32(i) % n), KeyID: s.small.keys[u.key], End: u.end}
		if uint32(i) >= n {
			o.Location = format.InlineElsewhere
		}
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b ObjectUse) int {
		return cmp.Or(cmp.Compare(a.Location, b.Location), bytes.Compare(a.Object[:], b.Object[:]))
	})
	for _, o := range out {
		if !fn(o) {
			return
		}
	}
}

// Using returns the kept heads (F-203) whose chunk lists name obj, as a
// pack or as the segment of a location-0x03 entry, by node and version, in
// ascending byte order of node id and then version id: the versions whose
// content obj holds, which Status lists when obj is missing and M3 heals
// (M2 design 5.7, 1.4). It gives some head exactly for each object Objects
// lists; a content home, which location-0x02 entries do not name, gives
// none. It reads every head row in memory, so it suits the few objects
// found missing, not every object Objects gives.
func (s *Snapshot) Using(obj wire.ObjectID) []VersionRef {
	o, ok := s.objIdx.find(hashBytes(obj[:]), func(r uint32) bool { return *s.objects.at(r) == obj })
	if !ok {
		return nil
	}
	var out []VersionRef
	s.eachKeptHead(func(r, _ uint32, hr *headRow) {
		for c := hr.chunks; c < hr.chunks+hr.nchunks; c++ {
			if cr := s.chunks.at(c); cr.object == o && namesObject(cr) {
				out = append(out, VersionRef{Node: s.nodes.at(r).id, Version: hr.id})
				return
			}
		}
	})
	slices.SortFunc(out, func(a, b VersionRef) int {
		return cmp.Or(bytes.Compare(a.Node[:], b.Node[:]), bytes.Compare(a.Version[:], b.Version[:]))
	})
	return out
}

// LosingFolders returns the folder nodes with a losing placement: a kept
// head in a group other than the winner's, which the tree does not show
// and keeps only in the node's history (F-205; M2-D6). They are condition
// M2R-28's warn-only fact, in ascending byte order of node id, exactly the
// nodes whose NodeView has Losing groups. A node whose winner's content
// waits has no kind yet, so its other groups are conflict heads, not
// losing ones. Only a node with two or more heads can have one, and the
// snapshot keeps a list of those, so it reads only them.
func (s *Snapshot) LosingFolders() []format.NodeID {
	var out []format.NodeID
	for _, r := range s.multi {
		n := s.nodes.at(r)
		if n.state() != StateLive || n.kind() != format.NodeFolder {
			continue
		}
		if lh := s.headsOf(r); slices.Contains(lh.slots, SlotLosingPlacement) {
			out = append(out, n.id)
		}
	}
	slices.SortFunc(out, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// ConflictCounts returns how many nodes Conflicts lists, the file nodes
// with conflict heads, and how many LosingFolders lists, the folder nodes
// with a losing placement (F-205; M2-D6; condition M2R-28), building
// neither list: the engine's Status counts both once for each view it
// publishes (the M2 slice 4 plan's sub-step 12, part 12.1). A live node has
// either only when its kept heads form two or more groups, as headsOf
// numbers them, and the winner's group is the one that holds its latest
// kept head (F-205's order, versionOrder): when that head is not a
// folder's, as when the winner's content waits, the node has conflict
// heads; when it is, a folder node has a losing placement. It reads, in
// memory, the head rows of the nodes with two or more heads only (multi),
// and allocates nothing.
func (s *Snapshot) ConflictCounts() (conflicts, losingFolders int) {
	for _, r := range s.multi {
		n := s.nodes.at(r)
		if n.state() != StateLive {
			continue
		}
		groups := 0
		var latest *headRow
		for h := n.head; h != 0; h = s.heads.at(h).next {
			hr := s.heads.at(h)
			if hr.kind() == format.KindDelete || hr.sizeFlags&hfDiscarded != 0 {
				continue
			}
			if hr.sizeFlags&hfGroupStart != 0 || groups == 0 {
				groups++
			}
			if latest == nil || versionOrder(hr.written, &hr.id, latest.written, &latest.id) > 0 {
				latest = hr
			}
		}
		switch {
		case groups < 2:
		case latest.nodeKind() != format.NodeFolder:
			conflicts++
		case n.kind() == format.NodeFolder:
			losingFolders++
		}
	}
	return conflicts, losingFolders
}
