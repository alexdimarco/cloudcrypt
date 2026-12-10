// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

// place runs 3.3 steps 7 to 9 over the whole snapshot, after every node's
// steps 1 to 6 are in its rows: node states (a deleted folder kept for its
// children becomes StateKept), placement (rendered parents, Recovered,
// orphan roots and their release by s.small.release, cycles) and the names
// in each folder (collision suffixes), filling each node row's rparent,
// suffix and placement flags (nf bits 0x0080 and above). It reads node
// rows, head rows, the kept placements of deleted folders (s.small.kept)
// and the release set, and never the Store (layout 3.1, 3.2).
//
// This is the seam of slice 2's second part, which writes steps 7 to 9
// here and their rules, F-206 to F-210. Until then it gives a temporary
// placement: every live node in its winner's stored parent, with no
// suffix; no folder kept for its children; nothing under Recovered.
func (s *Snapshot) place() error {
	for r := uint32(rowRecovered + 1); r < s.nodes.len(); r++ {
		n := s.nodes.at(r)
		var rp uint32
		if n.state() == StateLive && n.winner != 0 {
			rp = s.heads.at(n.winner).parent
		}
		if n.rparent != rp || n.suffix != 0 {
			m := s.nodes.mut(r)
			m.rparent, m.suffix = rp, 0
		}
	}
	return nil
}
