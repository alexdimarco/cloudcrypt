// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// Sealing a commit's segment (the M2 design's 4.7 and 4.9; the slice 5
// plan's 4.5): the body fields and the facts file of an own segment.

// segmentBody returns the body fields of the segment that seals a commit
// at sequence number chain.NextSeq of chain's tag (F-102, F-103), after
// the segment whose SHA-256 is chain.Prev, all zero at sequence 1 (F-104),
// at time at from the engine's clock (F-106, F-179), with the session's
// label (F-107) and the commit's inline table (F-110). The writer level is
// EncodeSegment's, this build's (F-101). Sub-step 3 of the plan writes the
// label as the caller gave it and an empty seen list; its sub-step 4 cuts
// the label at a rune boundary (S5-14) and fills the seen list (F-197,
// F-108).
func (v *Vault) segmentBody(chain *state.OwnChain, at int64, inline []format.InlineChunk) *format.Segment {
	return &format.Segment{DeviceTag: chain.Tag, Seq: chain.NextSeq, Prev: chain.Prev, Time: at, Label: v.o.Label, Inline: inline}
}

// ownFacts returns the facts file of an own segment whose records are recs,
// encoded as raws, with version ids versions (M2-D60, M2R-12; the plan's
// 4.5): Own, so state writes it in two copies, and one fact per record, in
// record order, its version id, node id and kind byte, with the record's
// exact bytes for a delete, a discard and a raise-min-writer (4.9 step 2).
func ownFacts(recs []format.Record, raws [][]byte, versions []format.VersionID) *state.Facts {
	f := &state.Facts{Own: true, Records: make([]state.RecordFact, len(recs))}
	for i := range recs {
		f.Records[i] = state.RecordFact{Version: versions[i], Node: recs[i].NodeID, Kind: uint8(recs[i].Kind)}
		switch recs[i].Kind {
		case format.KindDelete, format.KindDiscard, format.KindRaiseMinWriter:
			f.Records[i].Bytes = raws[i]
		}
	}
	return f
}
