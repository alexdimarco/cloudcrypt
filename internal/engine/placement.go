// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// A commit's placements (the M2 design's 4.4 and 4.5; the slice 5 plan's
// 2.1 and 4.1 to 4.4): each chunk of the files a batch puts, cut by the
// lending chunker, is placed by the first rule of design 4.4 that holds.
// Sub-step 3 of the plan builds the commit's own map, the first rule, and
// the inline table of the segment; packs, the retry map and the reuse of
// heads' chunks come with its sub-steps 7 and 8.

// inlineChunksMax is the most chunks a segment's inline table holds
// (F-110), beside format.MaxInlineSize, the most plain bytes it holds.
const inlineChunksMax = 4096

// errInlineFull: a new chunk would take the commit's inline chunks past
// F-110's caps, so by F-109 they all go to packs.
var errInlineFull = errors.New("engine: the commit's new chunks pass the inline caps")

// placements is what a commit placed of its chunks, by chunk id: the
// commit's own map (design 4.4 item 1), each placement's chunk-list entry,
// and the segment's inline table, its new chunks in the order placed, with
// their plain bytes.
type placements struct {
	at     map[format.ChunkID]int
	refs   []format.ChunkRef
	inline []format.InlineChunk
	bytes  int
}

// place returns the place in p.refs of the chunk-list entry of chunk, whose
// id idk gives (F-045): the one this commit placed before, the commit's own
// map (design 4.4 item 1), or a new entry of location 0x02, the chunk
// copied into the inline table, while the table stays within F-110's caps,
// and errInlineFull once it would not (F-109). chunk is lent: it is copied
// only into the table.
func (p *placements) place(idk *seal.Key, chunk []byte) (int, error) {
	sum, err := seal.ChunkID(idk, chunk)
	if err != nil {
		return 0, err
	}
	id := format.ChunkID(sum)
	if i, ok := p.at[id]; ok {
		return i, nil
	}
	if p.bytes+len(chunk) > format.MaxInlineSize || len(p.inline) == inlineChunksMax {
		return 0, errInlineFull
	}
	if p.at == nil {
		p.at = map[format.ChunkID]int{}
	}
	p.inline = append(p.inline, format.InlineChunk{ID: id, Data: bytes.Clone(chunk)})
	p.bytes += len(chunk)
	p.refs = append(p.refs, format.ChunkRef{Location: format.InlineHere, ChunkID: id, PlainLen: uint32(len(chunk))})
	p.at[id] = len(p.refs) - 1
	return len(p.refs) - 1, nil
}

// chunkFiles is step 7 of the slice 5 plan's 3.1 for the batch's puts of a
// file, in op order: each op's Content is read from its start (S5-1) with
// the lending chunker and the session's chunk sizes, and each chunk placed
// under idk, the chunk-id key of the sealing key (F-045). It returns, for
// each op, its chunk list as places in p.refs, and the bytes it read. The
// bytes read are counted against Op.Size: a count past it fails the batch
// at once, before the chunk that passes it is placed, and one below it at
// the end of the read fails it then; and Op.Stable, when set, is called at
// the end of each read; each gives ErrContentChanged in an *OpError naming
// the op, the error of Stable wrapped beside it, so that no segment is
// written for a batch one of whose files changed while it was read (F-232;
// design 4.4, M2-D62 and M2R-10; the plan's 4.1). A seek or read error
// fails the batch in an *OpError naming the op; a batch whose new chunks
// pass F-110's caps gives an error that says that writing packs is not
// built yet.
func (v *Vault) chunkFiles(ops []Op, idk *seal.Key, p *placements) (lists [][]int, sizes []uint64, err error) {
	lists, sizes = make([][]int, len(ops)), make([]uint64, len(ops))
	for i := range ops {
		op := &ops[i]
		if op.Kind != OpPutFile {
			continue
		}
		if _, err := op.Content.Seek(0, io.SeekStart); err != nil {
			return nil, nil, &OpError{Index: i, Err: err}
		}
		var read int64
		err := forEachChunkBorrowed(op.Content, v.o.Chunking, func(chunk []byte) error {
			if read += int64(len(chunk)); read > op.Size {
				return fmt.Errorf("%w: past its size of %d bytes", ErrContentChanged, op.Size)
			}
			at, err := p.place(idk, chunk)
			if err != nil {
				return err
			}
			lists[i] = append(lists[i], at)
			sizes[i] += uint64(len(chunk))
			return nil
		})
		switch {
		case errors.Is(err, errInlineFull):
			return nil, nil, notBuilt("writing packs")
		case err != nil:
			return nil, nil, &OpError{Index: i, Err: err}
		case read != op.Size:
			return nil, nil, &OpError{Index: i, Err: fmt.Errorf("%w: %d bytes read, its size %d", ErrContentChanged, read, op.Size)}
		case op.Stable != nil:
			if err := op.Stable(); err != nil {
				return nil, nil, &OpError{Index: i, Err: fmt.Errorf("%w: %w", ErrContentChanged, err)}
			}
		}
	}
	return lists, sizes, nil
}
