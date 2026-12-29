// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Reading the vault (design 5.1 and 5.7; the slice 4 plan's 2.1 and 2.2):
// what Read needs of a version (Entry), here since the slice 4 plan's
// sub-step 9, whose placeholder's Entry waits; and, from its sub-step 10,
// Content, which gives a version's key id and chunk list from the newest
// view, and Read, which reads a version's content chunk by chunk over a copy
// of the session's keys (readRing), with the session's caches of pack
// headers and of inline tables. None of them takes the gate (design 4.2).
//
// The keys Read uses are exactly those the merge uses, keyRing.held's, the
// proven ones first: a candidate key that opens a frame is used for it and
// never made proven, so reading changes no key the device trusts (the
// binding of a key id to its key as built, the owner's decision on question
// Q24 of the slice 4 plan, and its question Q32 (b), held until M7). The
// plan's 4.2 "segment half", in which such a candidate would become proven,
// is not built (the main Claude session's decision C1 of 2026-12-14).

var (
	// errContentWaiting: the content of a version waits, as a move's whose
	// put has not arrived (L-8; Entry.Chunks is nil).
	errContentWaiting = errors.New("engine: the content of this version is waiting for the put it takes it from")
	// errWaitingForKey: no key the device holds has the id that the header
	// of the pack or segment holding a chunk names (F-187).
	errWaitingForKey = errors.New("engine: waiting for the key that seals this file (F-187)")
	// errWaitingForData: the pack or segment that holds a chunk is not in
	// the vault folder (F-023).
	errWaitingForData = errors.New("engine: waiting for the file that holds this content (F-023)")
	// errRingReplaced: a copy of the keys that a reader took was replaced
	// and wiped meanwhile, so it takes the newest (Vault.withKeys).
	errRingReplaced = errors.New("engine: the copy of the keys was replaced")
	// errSegmentNotItsName: the segment that holds an inline chunk does not
	// hash to its name (F-012, F-018).
	errSegmentNotItsName = errors.New("engine: the segment holding the chunk does not hash to its name")
	// errSegmentHeld: the segment that holds an inline chunk holds an
	// unknown must-understand item (F-036), so the chunk waits (F-176).
	errSegmentHeld = errors.New("engine: the segment holding the chunk is held for a newer CloudCrypt (F-036)")
	// errPackShort: a pack ends before the frame a chunk-list entry names,
	// and does not hash to its name (F-163).
	errPackShort = errors.New("engine: the pack is shorter than the frame it is read for")
	// errNoKeyOpens: no key the device holds for the key id of the segment
	// that holds an inline chunk opens it, so the chunk waits for one that
	// does [judgement; F-176's reading, the dated note beside it].
	errNoKeyOpens = errors.New("engine: no key this device holds opens the segment holding the chunk")
)

// Entry is what Read needs of one version of a node (design 5.1, with the
// notes of L-2, L-8 and LR-13).
type Entry struct {
	// Version is the version's id.
	Version format.VersionID
	// Size is the content's size, the sum of its chunks' plain lengths.
	Size uint64
	// KeyID is the key id of the content home, the segment whose inline
	// table the chunk list's location-0x02 entries name, under which the
	// chunk ids were computed (F-045, F-126).
	KeyID [16]byte
	// ContentHome is that segment.
	ContentHome wire.ObjectID
	// Chunks is the chunk list. It is nil only while the content waits, as
	// for a move whose put has not arrived (L-8), and empty, not nil, for a
	// version that holds no content, a delete or a folder [judgement].
	Chunks []format.ChunkRef
	// ContentRecord is where the put whose chunk list the version uses was
	// read, the version itself for a put, found through moves for a move
	// (design 3.3 step 3; F-202).
	ContentRecord tree.Home
}

// Entry returns what Read needs of version v of node n, and false when v is
// not a version of n in this view (design 5.1). A kept head of a live node
// comes from tree.Snapshot.Heads, which reads one block of the history file
// for it; any other version from tree.Snapshot.Version, which derives n's
// chain from the history file (L-8), so a moved file whose put is no
// longer a head is read through that put. On the placeholder of a rebuild
// it waits: an error of class wire.Waiting (layout LR-13; Rebuilding). An
// error of the history file wraps tree.ErrStore, and asks the next refresh
// for a rebuild (the plan's 2.4). It never takes the gate (design 4.2).
// Its derivation of n's chain waits for the bound of history queries as
// long as it takes (Vault.bound); EntryContext's wait ends with its
// context.
func (s *Snapshot) Entry(n format.NodeID, v format.VersionID) (Entry, bool, error) {
	return s.EntryContext(context.Background(), n, v)
}

// EntryContext is Entry, but its wait for the bound of history queries,
// which the engine holds while it saves, merges a step and rebuilds
// (Vault.bound), ends when ctx ends: it then gives ctx's error, wrapped,
// never tree.ErrStore, and no entry (the main Claude session's decision
// H1, decision J26 of 2026-12-15).
func (s *Snapshot) EntryContext(ctx context.Context, n format.NodeID, v format.VersionID) (Entry, bool, error) {
	if s.rebuilding {
		return Entry{}, false, waiting(errRebuilding)
	}
	view, ok, err := s.version(ctx, n, v)
	if err != nil || !ok {
		return Entry{}, ok, err
	}
	e := Entry{Version: view.ID, ContentRecord: view.ContentHome}
	switch {
	case view.ContentWaiting:
	case view.Kind == format.KindDelete || view.NodeKind != format.NodeFile:
		e.Chunks = []format.ChunkRef{}
	default:
		e.Size, e.KeyID, e.ContentHome = view.Size, view.ContentHome.KeyID, view.ContentHome.Segment
		e.Chunks = view.Chunks
		if e.Chunks == nil {
			e.Chunks = []format.ChunkRef{}
		}
	}
	return e, true, nil
}

// version returns what the view shows of version v of node n: from Heads
// when n is live, for a kept head, and otherwise from Version, which
// derives n's chain, its wait for the bound of history queries ending with
// ctx.
func (s *Snapshot) version(ctx context.Context, n format.NodeID, v format.VersionID) (tree.VersionView, bool, error) {
	if nv, ok := s.Node(n); ok && nv.State == tree.StateLive {
		heads, err := s.HeadsContext(ctx, n)
		if err != nil {
			return tree.VersionView{}, false, err
		}
		for _, h := range heads {
			if h.ID == v {
				return h.VersionView, true, nil
			}
		}
	}
	return s.VersionContext(ctx, n, v)
}

// Content returns the key id and the chunk list of version ver of node n in
// the newest view (design 5.1; the slice 4 plan's 2.2), which M3 compares a
// mirror file with (MatchContent): those of Snapshot.Entry, so for a
// version that is not a head they come from the history file, also once
// the put's segment has left the vault folder (L-8), and a delete or a
// folder gives an empty chunk list (the main Claude session's decision C4
// of 2026-12-14). A version the view does not hold as a version of n gives
// ErrNoVersion (decision C3); content that waits, as a move's whose put
// has not arrived, or the placeholder of a rebuild, an error of class
// wire.Waiting; an error of the history file wraps tree.ErrStore, and asks
// the next refresh for a rebuild (the plan's 2.4). It gives ErrClosed from
// the moment Close begins, and never takes the gate (design 4.2). Its wait
// for the bound of history queries, which the engine holds while it saves,
// merges a step and rebuilds, ends when ctx ends, giving ctx's error,
// wrapped (EntryContext; the main Claude session's decision H1, decision
// J26 of 2026-12-15).
func (v *Vault) Content(ctx context.Context, n format.NodeID, ver format.VersionID) (keyID [16]byte, chunks []format.ChunkRef, err error) {
	if v.shut.Load() {
		return [16]byte{}, nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return [16]byte{}, nil, err
	}
	s := v.snap.Load()
	if s == nil {
		return [16]byte{}, nil, ErrClosed
	}
	e, ok, err := s.EntryContext(ctx, n, ver)
	switch {
	case err != nil:
		return [16]byte{}, nil, err
	case !ok:
		return [16]byte{}, nil, ErrNoVersion
	case e.Chunks == nil:
		return [16]byte{}, nil, waiting(errContentWaiting)
	}
	return e.KeyID, e.Chunks, nil
}

// readRing is a copy of the keys the session holds, for Read and
// MatchContent, which never take the gate (design 5.1 and 4.2; the slice 4
// plan's 2.3): for each key id, the keys keyRing.held gives, the proven ones
// first, in the order the merge tries them (openSegment). publishKeys
// replaces it whole when the ring changed. A reader holds its read lock
// only while it opens a frame or a segment, or derives the chunk-id keys of
// MatchContent, so a copy replaced, and the last one at Close, is wiped once
// no reader is doing so (best effort, design 5.3).
type readRing struct {
	mu    sync.RWMutex
	keys  map[[16]byte][]seal.Key
	wiped bool
}

// with calls fn with the keys of id, under the read lock, or reports that
// the copy was wiped (errRingReplaced). fn keeps none of them.
func (r *readRing) with(id [16]byte, fn func(keys []seal.Key) error) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.wiped {
		return errRingReplaced
	}
	return fn(r.keys[id])
}

// wipe overwrites every key of the copy, once no reader holds its read
// lock.
func (r *readRing) wipe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, ks := range r.keys {
		wipeKeys(ks)
		delete(r.keys, id)
	}
	r.wiped = true
}

// publishReadRing publishes a copy of the ring's keys for Read and
// MatchContent when the ring changed since the last copy (keyRing.order),
// and wipes the copy it replaces. It runs under the gate, from publishKeys,
// at Open, Unlock and each refresh's key-file pass, so an Entry taken
// before an Unlock reads with the keys that Unlock brought [judgement: the
// copy sits on the Vault, not in each Snapshot].
func (v *Vault) publishReadRing() {
	order := v.ring.order()
	if v.rkeys.Load() != nil && string(order) == string(v.rorder) {
		return
	}
	r := &readRing{keys: make(map[[16]byte][]seal.Key, len(v.ring.keys))}
	for id := range v.ring.keys {
		r.keys[id] = v.ring.inOrder(id)
	}
	v.rorder = order
	if old := v.rkeys.Swap(r); old != nil {
		old.wipe()
	}
}

// withKeys calls fn with the keys of the session's newest copy for id
// (readRing.with), taking the newest copy again when the one it read was
// replaced meanwhile. Once Close has begun it gives ErrClosed.
func (v *Vault) withKeys(id [16]byte, fn func(keys []seal.Key) error) error {
	for {
		r := v.rkeys.Load()
		if r == nil || v.shut.Load() {
			return ErrClosed
		}
		if err := r.with(id, fn); !errors.Is(err, errRingReplaced) {
			return err
		}
	}
}

// holdsKey reports whether the session holds a key of the id id for
// reading.
func (v *Vault) holdsKey(id [16]byte) (bool, error) {
	held := false
	err := v.withKeys(id, func(keys []seal.Key) error {
		held = len(keys) > 0
		return nil
	})
	return held, err
}

// Read returns a reader of the content of the version e names, and its
// size (design 5.1 and 5.7): e comes from Snapshot.Entry. It never takes
// the gate, and needs no view and no history file, so a Read of an Entry
// taken before a rebuild goes on while the rebuild runs (S4-5; question
// Q13 of the slice 4 plan). Its ReadAt reads, on ctx, only the chunks a
// call needs, each chunk's plaintext checked against its chunk id (F-045,
// F-095): a chunk in a pack by the offset and sealed length its entry
// gives (F-094), the pack's 42-byte header read once per session (design
// 5.7); an inline chunk from the inline table of its content home, for
// location 0x02, or of the segment its entry names, for 0x03 (F-126,
// F-176), read at the segment's correct name or, when that holds no file or
// not its bytes, from a copy under another name that the listing identified
// (F-019, F-021; segmentBytes), each table opened kept in the session's
// cache of at most 8 MiB (design 5.7). The reader keeps the last chunk it
// read, so that a caller reading in pieces smaller than a chunk, as
// io.Copy does, reads and decrypts each chunk once (finding
// readat-rereads-whole-chunk of the check of the design of the plan's
// sub-steps 9 and 10) [judgement: one chunk per reader, at most 16 MiB
// (F-092)]. Errors keep their class:
// wire.Waiting for a pack or segment not in the vault folder (F-023), whose
// key the device does not hold (F-187), or, for a segment, held, and for
// the segment of a location-0x03 entry also not delivered (F-176; the main
// Claude session's decision G14 of 2026-12-15); wire.NotDelivered for a
// pack whose bytes are not checked against its name (F-163), or a content
// home that does not hash to its name or cannot be read now; and a refused
// chunk, of class wire.Malformed wrapping format.ErrChunkIDMismatch (F-095,
// F-163, F-176). A nil chunk list waits (L-8), and plain lengths that do
// not add up to the size are an error. Read gives ErrClosed, and so does
// ReadAt, from the moment Close begins. It writes nothing to the vault
// folder.
func (v *Vault) Read(ctx context.Context, e Entry) (io.ReaderAt, int64, error) {
	if v.shut.Load() {
		return nil, 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if e.Chunks == nil {
		return nil, 0, waiting(errContentWaiting)
	}
	e.Chunks = append([]format.ChunkRef(nil), e.Chunks...)
	offs := make([]int64, len(e.Chunks)+1)
	for i := range e.Chunks {
		offs[i+1] = offs[i] + int64(e.Chunks[i].PlainLen)
	}
	if total := offs[len(e.Chunks)]; total < 0 || uint64(total) != e.Size {
		return nil, 0, fmt.Errorf("engine: the chunks of version %x hold %d bytes, not its size of %d", e.Version[:8], total, e.Size)
	}
	return &contentReader{ctx: ctx, v: v, e: e, offs: offs, last: -1}, int64(e.Size), nil
}

// contentReader reads the content of one version (Vault.Read).
type contentReader struct {
	ctx context.Context
	v   *Vault
	e   Entry
	// offs[i] is the offset in the content of chunk i, and offs[len] the
	// content's size.
	offs []int64
	// mu guards last, the index of the chunk whose plaintext plain holds,
	// -1 for none.
	mu    sync.Mutex
	last  int
	plain []byte
}

// ReadAt reads len(p) bytes of the content from off (io.ReaderAt). Calls
// may run at once.
func (r *contentReader) ReadAt(p []byte, off int64) (int, error) {
	if r.v.shut.Load() {
		return 0, ErrClosed
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	size := r.offs[len(r.offs)-1]
	switch {
	case off < 0:
		return 0, fmt.Errorf("engine: reading content at the negative offset %d", off)
	case off >= size:
		return 0, io.EOF
	}
	// The chunk that holds off.
	i := sort.Search(len(r.e.Chunks), func(i int) bool { return r.offs[i+1] > off })
	n := 0
	for ; n < len(p) && i < len(r.e.Chunks); i++ {
		b, err := r.chunk(i)
		if err != nil {
			return n, err
		}
		n += copy(p[n:], b[off+int64(n)-r.offs[i]:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// chunk returns the plaintext of chunk i, the one kept or read now.
func (r *contentReader) chunk(i int) ([]byte, error) {
	r.mu.Lock()
	if r.last == i {
		b := r.plain
		r.mu.Unlock()
		return b, nil
	}
	r.mu.Unlock()
	b, err := r.v.chunk(r.ctx, &r.e, i)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.last, r.plain = i, b
	r.mu.Unlock()
	return b, nil
}

// chunk returns the plaintext of chunk i of e, of its entry's plain length.
func (v *Vault) chunk(ctx context.Context, e *Entry, i int) ([]byte, error) {
	c := &e.Chunks[i]
	var b []byte
	var err error
	switch c.Location {
	case format.InPack:
		b, err = v.packChunk(ctx, c)
	case format.InlineHere:
		b, err = v.inlineChunk(ctx, e.ContentHome, c)
	case format.InlineElsewhere:
		b, err = v.inlineChunk(ctx, c.Object, c)
	default:
		err = refusedChunk(fmt.Errorf("location byte %#x", byte(c.Location)))
	}
	if err == nil && len(b) != int(c.PlainLen) {
		err = refusedChunk(fmt.Errorf("%d plain bytes, its entry giving %d", len(b), c.PlainLen))
	}
	return b, err
}

// notDelivered gives cause the class wire.NotDelivered (F-018, F-163): the
// file is retried later, never damage.
func notDelivered(cause error) error {
	return &wire.Error{Class: wire.NotDelivered, Offset: -1, Err: cause}
}

// refusedChunk gives a refused chunk (F-095, F-163, F-176): of class
// wire.Malformed, wrapping format.ErrChunkIDMismatch, with cause in its
// text. Only the content of the versions that name the chunk is
// unreadable; nothing else is made malformed.
func refusedChunk(cause error) error {
	if wire.ClassOf(cause) == wire.Malformed && errors.Is(cause, format.ErrChunkIDMismatch) {
		return cause
	}
	return &wire.Error{Class: wire.Malformed, Offset: -1, Err: fmt.Errorf("%w (%v)", format.ErrChunkIDMismatch, cause)}
}

// packName returns the name of the pack id as the store names it,
// relative to packs/ (F-013).
func packName(id wire.ObjectID) string { return strings.TrimPrefix(format.PackPath(id), "packs/") }

// packChunk reads chunk c of a pack (design 5.7; F-094, F-095, F-163,
// F-187): the pack's header, from the session's cache or read now
// (packHeader); a header naming a key id the device does not hold waits
// (F-187), the frame unread and the header not kept; then the frame, by its
// offset and sealed length, opened under the keys held for the header's key
// id, the proven ones first (openFrame). A frame that authenticates but
// whose plaintext does not hash to its chunk id is refused at once (F-095).
// A short read, or a frame that no key held opens, from a pack whose bytes
// are not checked against its name, has the whole pack checked
// (checkedChunk). A pack not in the vault folder waits (F-023). The header
// is kept once a frame opened under it, or once the pack hashed to its
// name, never from unchecked bytes alone (finding
// header-cache-poisoned-by-unchecked-bytes of the check of the design of
// the plan's sub-steps 9 and 10). A pack it finds missing, or shorter than
// the frame and not hashing to its name, it hands to the next refresh's
// presence check (readFound) [judgement: a short pack too, as the presence
// check counts a pack short of its last frame].
func (v *Vault) packChunk(ctx context.Context, c *format.ChunkRef) ([]byte, error) {
	plain, err := v.packFrame(ctx, c)
	if errors.Is(err, errWaitingForData) || errors.Is(err, errPackShort) {
		v.found.add(c.Object, readNeed{end: c.Offset + uint64(c.SealedLen)})
	}
	return plain, err
}

// packFrame reads chunk c of its pack, as packChunk says.
func (v *Vault) packFrame(ctx context.Context, c *format.ChunkRef) ([]byte, error) {
	name := packName(c.Object)
	h, kept, err := v.packHeader(ctx, c.Object, name)
	if err != nil {
		return nil, err
	}
	switch held, err := v.holdsKey(h.KeyID); {
	case err != nil:
		return nil, err
	case !held:
		return nil, waiting(errWaitingForKey)
	}
	frame, ferr := getRange(ctx, v.s, store.KindPack, name, int64(c.Offset), int64(c.SealedLen))
	var plain []byte
	if ferr == nil {
		plain, ferr = v.openFrame(&h, c, frame)
	}
	switch {
	case ferr == nil:
		if !kept {
			v.packs.put(c.Object, h)
		}
		return plain, nil
	case errors.Is(ferr, fs.ErrNotExist):
		return nil, waiting(errWaitingForData)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(ferr, ErrClosed), wire.ClassOf(ferr) == wire.Waiting:
		return nil, ferr
	case errors.Is(ferr, format.ErrChunkIDMismatch):
		// An authentic frame of other bytes than its chunk id names: the
		// header is right, and the chunk is refused (F-095).
		if !kept {
			v.packs.put(c.Object, h)
		}
		return nil, refusedChunk(ferr)
	case !errors.Is(ferr, store.ErrNotDelivered) && wire.ClassOf(ferr) != wire.NotAuthentic && wire.ClassOf(ferr) != wire.Malformed:
		// The pack cannot be read now: not delivered (design 5.4, "Read
		// errors").
		return nil, notDelivered(ferr)
	}
	return v.checkedChunk(ctx, c, name, ferr)
}

// checkedChunk reads chunk c of the pack name again after ferr, a short
// read or a frame that does not open, from bytes not checked against the
// pack's name (F-163): the whole pack is streamed through SHA-256, at most
// format.PackMaxSize and one byte, never held whole, keeping the header and
// the frame as they stream by (checkPack). A pack that does not hash to its
// name is not delivered, and its header leaves the cache. One that does
// gives its header to the cache, and the frame it streamed is opened: the
// same failure refuses the chunk (F-095), and a key id not held waits
// (F-187) [judgement: the frame is kept from the stream, not read again,
// so the check and the frame are of the same bytes].
func (v *Vault) checkedChunk(ctx context.Context, c *format.ChunkRef, name string, ferr error) ([]byte, error) {
	ok, hb, frame, err := v.checkPack(ctx, name, c.Object, int64(c.Offset), int64(c.SealedLen))
	if err != nil {
		return nil, err
	}
	if !ok {
		v.packs.drop(c.Object)
		if errors.Is(ferr, store.ErrNotDelivered) {
			ferr = fmt.Errorf("%w: %w", errPackShort, ferr)
		}
		return nil, notDelivered(ferr)
	}
	h, err := format.ReadPackHeader(hb)
	if err != nil {
		return nil, err
	}
	v.packs.put(c.Object, h)
	if len(frame) < int(c.SealedLen) {
		return nil, refusedChunk(fmt.Errorf("the pack ends %d bytes into the frame of %d", len(frame), c.SealedLen))
	}
	plain, err := v.openFrame(&h, c, frame)
	switch {
	case err == nil:
		return plain, nil
	case errors.Is(err, ErrClosed), wire.ClassOf(err) == wire.Waiting:
		return nil, err
	}
	return nil, refusedChunk(err)
}

// packHeader returns the header of the pack id, whose store name is name:
// from the session's cache, kept true, or read now with GetRange(0, 42) and
// format.ReadPackHeader (design 5.7). A pack not in the vault folder waits
// (F-023), and one that cannot be read now is not delivered. Any refusal of
// a header read from bytes not checked against the pack's name, a short
// file included, has the whole pack checked: one that does not hash to its
// name is not delivered, and one that does gives the header it streamed,
// kept, or that header's own refusal (the slice 1 note beside design 5.7:
// a zero-filled pack still arriving fails on its magic).
func (v *Vault) packHeader(ctx context.Context, id wire.ObjectID, name string) (h format.ObjectHeader, kept bool, err error) {
	if h, ok := v.packs.get(id); ok {
		return h, true, nil
	}
	b, err := getRange(ctx, v.s, store.KindPack, name, 0, format.ObjectHeaderSize)
	switch {
	case err == nil:
		if h, err = format.ReadPackHeader(b); err == nil {
			return h, false, nil
		}
	case errors.Is(err, fs.ErrNotExist):
		return h, false, waiting(errWaitingForData)
	case ctx.Err() != nil:
		return h, false, ctx.Err()
	case !errors.Is(err, store.ErrNotDelivered):
		return h, false, notDelivered(err)
	}
	ok, hb, _, cerr := v.checkPack(ctx, name, id, 0, 0)
	switch {
	case cerr != nil:
		return h, false, cerr
	case !ok && errors.Is(err, store.ErrNotDelivered):
		return h, false, notDelivered(fmt.Errorf("%w: %w", errPackShort, err))
	case !ok:
		return h, false, notDelivered(err)
	}
	h, herr := format.ReadPackHeader(hb)
	if herr != nil {
		return h, false, herr
	}
	v.packs.put(id, h)
	return h, true, nil
}

// openFrame opens frame, of chunk c, under the keys the session holds for
// h's key id, the proven ones first (format.OpenPackFrame, which
// authenticates it with its chunk id and checks that the plaintext hashes to
// it; F-048, F-094, F-095). A candidate key that opens it is used and not
// made proven (the main Claude session's decision C1 of 2026-12-14). No key
// held waits (F-187); a frame that no key opens gives the last refusal,
// not authentic; any other refusal decides.
func (v *Vault) openFrame(h *format.ObjectHeader, c *format.ChunkRef, frame []byte) ([]byte, error) {
	var plain []byte
	err := v.withKeys(h.KeyID, func(keys []seal.Key) error {
		if len(keys) == 0 {
			return waiting(errWaitingForKey)
		}
		var last error
		for i := range keys {
			p, err := format.OpenPackFrame(*h, &keys[i], c.ChunkID, c.SealedLen, frame)
			if err == nil {
				plain = p
				return nil
			}
			if wire.ClassOf(err) != wire.NotAuthentic {
				return err
			}
			last = err
		}
		return last
	})
	return plain, err
}

// getRange reads n bytes of the file name of kind from off (store.Store's
// GetRange): a file too short for them gives store.ErrNotDelivered.
func getRange(ctx context.Context, s store.Store, kind store.Kind, name string, off, n int64) ([]byte, error) {
	rc, err := s.GetRange(ctx, kind, name, off, n)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(rc, b); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("engine: reading %v %s: %w (%v)", kind, name, store.ErrNotDelivered, err)
	}
	return b, nil
}

// checkPack streams the pack name through SHA-256, at most
// format.PackMaxSize and one byte, and reports whether its bytes hash to
// the object id id (F-012), with the first 42 bytes it streamed, its
// header, and the n bytes from off, a frame, as far as the pack holds them
// (the slice 4 plan's 5.7: no pack held whole). A pack past its cap, or
// one that cannot be read now, does not hash to its name. A pack gone
// waits (F-023); only that and the end of ctx are errors.
func (v *Vault) checkPack(ctx context.Context, name string, id wire.ObjectID, off, n int64) (ok bool, header, frame []byte, err error) {
	rc, err := v.s.Get(ctx, store.KindPack, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil, nil, waiting(errWaitingForData)
	case err != nil && ctx.Err() != nil:
		return false, nil, nil, ctx.Err()
	case err != nil:
		return false, nil, nil, nil
	}
	defer rc.Close()
	sum := sha256.New()
	keep := &streamKeep{off: off, n: n}
	read, err := io.Copy(io.MultiWriter(sum, keep), io.LimitReader(rc, format.PackMaxSize+1))
	switch {
	case ctx.Err() != nil:
		return false, nil, nil, ctx.Err()
	case err != nil, read > format.PackMaxSize:
		return false, nil, nil, nil
	}
	return wire.ObjectID(sum.Sum(nil)[:wire.ObjectIDSize]) == id, keep.header, keep.frame, nil
}

// streamKeep keeps, of a file streamed through it, its first
// format.ObjectHeaderSize bytes, and the n bytes from off.
type streamKeep struct {
	off, n, at    int64
	header, frame []byte
}

func (k *streamKeep) Write(p []byte) (int, error) {
	start, end := k.at, k.at+int64(len(p))
	if start < format.ObjectHeaderSize {
		k.header = append(k.header, p[:min(end, format.ObjectHeaderSize)-start]...)
	}
	if lo, hi := max(start, k.off), min(end, k.off+k.n); lo < hi {
		if k.frame == nil {
			k.frame = make([]byte, 0, k.n)
		}
		k.frame = append(k.frame, p[lo-start:hi-start]...)
	}
	k.at = end
	return len(p), nil
}

// maxPackHeaders is the most pack headers the session keeps (design 5.7:
// "keeps it for the session") [judgement: the bound, the oldest dropped
// first; about 100 bytes each].
const maxPackHeaders = 4096

// packHeaders keeps the headers of the packs Read read, for the session, at
// most maxPackHeaders, the oldest dropped first. It is safe for concurrent
// use.
type packHeaders struct {
	mu  sync.Mutex
	m   map[wire.ObjectID]keptHeader
	q   []keptSlot
	seq uint64
}

// keptHeader is a header kept, with the number of its slot in the queue.
type keptHeader struct {
	h   format.ObjectHeader
	seq uint64
}

// keptSlot is one place in the queue of the headers kept, oldest first.
type keptSlot struct {
	id  wire.ObjectID
	seq uint64
}

func (p *packHeaders) get(id wire.ObjectID) (format.ObjectHeader, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, ok := p.m[id]
	return k.h, ok
}

func (p *packHeaders) put(id wire.ObjectID, h format.ObjectHeader) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[wire.ObjectID]keptHeader{}
	}
	p.seq++
	p.m[id] = keptHeader{h: h, seq: p.seq}
	p.q = append(p.q, keptSlot{id: id, seq: p.seq})
	for len(p.m) > maxPackHeaders || len(p.q) > 2*maxPackHeaders {
		s := p.q[0]
		p.q = p.q[1:]
		if k, ok := p.m[s.id]; ok && k.seq == s.seq {
			delete(p.m, s.id)
		}
	}
}

func (p *packHeaders) drop(id wire.ObjectID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, id)
}

// inlineChunk returns a copy of the plaintext of the inline chunk c in the
// inline table of the segment id (F-126, F-176): Entry.ContentHome for
// location 0x02, the segment c names for 0x03. The table comes from the
// session's cache, or from the segment read now (inlineTable); format's
// Segment.InlineData finds the chunk by its id and plain length, both
// checked under the segment's key when it was decoded (F-111), and an entry
// the table does not hold refuses the chunk (F-095, F-176). A segment that a
// location-0x03 entry names, not in the vault folder, it hands to the next
// refresh's presence check (readFound); and one not delivered leaves the
// chunk waiting, as F-176 has it while that segment is "missing, not
// delivered, or held" (the main Claude session's decision G14 of
// 2026-12-15), where a content home (0x02) not delivered keeps that class,
// as a pack not checked against its name does (F-163).
func (v *Vault) inlineChunk(ctx context.Context, id wire.ObjectID, c *format.ChunkRef) ([]byte, error) {
	t := v.inline.get(id)
	if t == nil {
		var err error
		if t, err = v.inlineTable(ctx, id); err != nil {
			if c.Location == format.InlineElsewhere {
				switch {
				case errors.Is(err, errWaitingForData):
					v.found.add(id, readNeed{seg: true})
				case wire.ClassOf(err) == wire.NotDelivered:
					err = waiting(err)
				}
			}
			return nil, err
		}
	}
	b, err := t.InlineData(*c)
	if err != nil {
		return nil, refusedChunk(err)
	}
	return bytes.Clone(b), nil
}

// inlineTable reads the segment id whole, within the segment cap, at its
// correct name or at the name of a copy the listing identified
// (segmentBytes), and returns a segment that holds its inline table alone,
// kept in the session's cache when the cache can hold it
// (inlineTables.keep), as F-176 resolves an entry only in a segment that is
// present, hashes to its id, and authenticated and decoded fully:
//   - missing, it waits (F-023); one that cannot be read now, past the cap,
//     or not hashing to its name, is not delivered, which inlineChunk makes
//     waiting for a location-0x03 entry (F-176);
//   - a header of another format minor or for a newer reader waits
//     [judgement: as a newer-format segment, which F-176 makes waiting];
//     any other refusal of the header refuses the chunk;
//   - it is opened with format.OpenSegmentChain under each key the session
//     holds for its header's key id, the proven ones first: none held, it
//     waits (F-187); held for an unknown must-understand item, it waits
//     (F-036, F-176); refused by a decoder past its seal, the chunk is
//     refused (F-008, F-176); and one that no key held opens waits for a key
//     that does [judgement: the merge reads such a segment again when the
//     keys held change, and a key held may be a wrong candidate; the note
//     beside F-176 gives this reading, by which packs, refused once they
//     hash to their names (F-163), answer otherwise].
//
// A candidate key that opens the segment is used and not made proven (the
// main Claude session's decision C1 of 2026-12-14).
func (v *Vault) inlineTable(ctx context.Context, id wire.ObjectID) (*format.Segment, error) {
	b, err := v.segmentBytes(ctx, id)
	if err != nil {
		return nil, err
	}
	h, _, err := format.ParseSegment(b)
	switch {
	case err != nil && headerClass(err) == segNewer:
		return nil, waiting(err)
	case err != nil:
		return nil, refusedChunk(err)
	}
	var seg *format.Segment
	err = v.withKeys(h.KeyID, func(keys []seal.Key) error {
		if len(keys) == 0 {
			return waiting(errWaitingForKey)
		}
		for i := range keys {
			s, held, err := format.OpenSegmentChain(b, &keys[i])
			switch {
			case wire.ClassOf(err) == wire.NotAuthentic:
				continue
			case err != nil:
				return refusedChunk(err)
			case held:
				return waiting(errSegmentHeld)
			}
			seg = s
			return nil
		}
		return waiting(errNoKeyOpens)
	})
	if err != nil {
		return nil, err
	}
	return v.inline.keep(id, seg), nil
}

// segmentBytes reads the segment id whole, within the segment cap: at its
// correct name (F-014), and, when no file is there or the file there does
// not hash to id, a file past the cap included, at the name of the copy of
// it that the listing identified (copyIndex), whose bytes must hash to id
// too (F-019: a misnamed file is used exactly as if it were correctly
// named; F-021: a reader uses any one of several files with the same object
// id; the main Claude session's decision G12 of 2026-12-15). A folder or a
// link at the correct name is no file there (F-017: a reader considers
// regular files only), as the listing, the sentinel and the presence check
// of location-0x03 entries have it, so it sends Read to the copy as a
// missing file does (store.ErrNotRegular; decision G22, finding
// notregular-at-name-blocks-copy-read of the review of sub-step 10's round
// 2). Otherwise it gives what the correct name gave: missing, it waits
// (F-023); a file there that does not hash to id, or that cannot be read
// now, is not delivered (F-018; design 5.4, "Read errors"), and a file
// there that cannot be read now sends Read to no copy [the decision's
// words: "missing or does not hash to its id"].
func (v *Vault) segmentBytes(ctx context.Context, id wire.ObjectID) ([]byte, error) {
	b, err := readSegment(ctx, v.s, trimLog(format.SegmentPath(id)), format.SegmentMaxSize)
	switch {
	case err == nil && wire.ObjectIDOf(b) == id:
		return b, nil
	case err == nil:
		err = notDelivered(errSegmentNotItsName)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, store.ErrNotRegular):
		err = waiting(errWaitingForData)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case wire.ClassOf(err) == wire.TooLarge:
		err = notDelivered(err)
	default:
		return nil, notDelivered(err)
	}
	if rel, ok := v.copies.Load().of(id); ok {
		cb, cerr := readSegment(ctx, v.s, trimLog(rel), format.SegmentMaxSize)
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case cerr == nil && wire.ObjectIDOf(cb) == id:
			return cb, nil
		}
	}
	return nil, err
}

// copyIndex is the index of the copies of segments under other names that
// the listing identified (listSession.misnamed), from object id to the name
// of one copy, which Read reads a segment from when its correct name holds
// no file or not its bytes (segmentBytes; the main Claude session's
// decision G12 of 2026-12-15): of several copies of one segment, the first
// in byte order of path, the one F-021 has doctor treat as the object when
// no file is correctly named. So Read reads one copy at most [judgement:
// should that one not give the segment's bytes while another would, as
// when its folder cannot be read now, Read waits until the listing's
// identifications change; a writer who changes a copy's bytes, keeping
// its size and time, costs a Read one read]. Vault.publishCopies publishes
// it whole, beside the copy of the keys (readRing), and nothing changes it
// after, so Read, which never takes the gate, reads it as it is.
type copyIndex struct {
	// copies holds, in ascending order of object id, each object id that
	// the session identified a copy of, once, with the name of that copy
	// relative to the vault folder.
	copies []segCopy
}

// segCopy is an identification of a misnamed file of log/: the object id
// its bytes hashed to when the listing read it, and its name relative to
// the vault folder.
type segCopy struct {
	id  wire.ObjectID
	rel string
}

// of returns the name of the copy of the segment id that x holds, relative
// to the vault folder, and false when it holds none, as a nil x does.
func (x *copyIndex) of(id wire.ObjectID) (string, bool) {
	if x == nil {
		return "", false
	}
	i, ok := slices.BinarySearchFunc(x.copies, id, func(c segCopy, id wire.ObjectID) int { return bytes.Compare(c.id[:], id[:]) })
	if !ok {
		return "", false
	}
	return x.copies[i].rel, true
}

// publishCopies publishes the index of the copies of segments under other
// names that the session identified (copyIndex), for Read, once a name or
// its object id came or went since the index it last published
// (listSession.copiesChanged): before each merge of a listing's batch,
// whose steps publish views (lister.mergeBatch), and once a listing of log/
// ends, so a view that shows a version whose content home or 0x03 segment
// is in the vault folder only under another name comes with an index that
// names it. It runs under the gate. The index holds what
// listSession.misnamed holds, which the budget of S4-11 bounds, with the
// identifications timers.Misnamed kept within S4-10's share of the kind
// across a restart (newListSession): its names are those strings, shared,
// and it adds at most 32 bytes an identification [arithmetic: a 16-byte
// object id and a string header].
func (v *Vault) publishCopies() {
	ls := v.list
	if ls == nil || !ls.copiesChanged {
		return
	}
	ls.copiesChanged = false
	x := &copyIndex{copies: make([]segCopy, 0, len(ls.misnamed))}
	for rel, m := range ls.misnamed {
		x.copies = append(x.copies, segCopy{id: m.id, rel: rel})
	}
	slices.SortFunc(x.copies, func(a, b segCopy) int {
		return cmp.Or(bytes.Compare(a.id[:], b.id[:]), strings.Compare(a.rel, b.rel))
	})
	x.copies = slices.CompactFunc(x.copies, func(a, b segCopy) bool { return a.id == b.id })
	v.copies.Store(x)
}

// inlineBudget is what the session's cache of inline tables holds at most
// (design 5.7: "at most 8 MiB", counted in the memory budget, 3.7), each
// table counting its chunks' bytes and inlineEntryCost for each chunk.
const (
	inlineBudget    = 8 << 20
	inlineEntryCost = 64
)

// inlineTables keeps the inline tables Read opened most recently, the least
// recently used dropped first, within inlineBudget. It is safe for
// concurrent use.
type inlineTables struct {
	mu    sync.Mutex
	lru   *list.List // of *inlineKept, the most recent first
	m     map[wire.ObjectID]*list.Element
	bytes int
}

// inlineKept is one table kept: its segment's id, a segment that holds that
// table alone, and what it counts toward inlineBudget.
type inlineKept struct {
	id    wire.ObjectID
	seg   *format.Segment
	bytes int
}

// get returns the table of the segment id, if kept, and makes it the most
// recent.
func (t *inlineTables) get(id wire.ObjectID) *format.Segment {
	t.mu.Lock()
	defer t.mu.Unlock()
	if el, ok := t.m[id]; ok {
		t.lru.MoveToFront(el)
		return el.Value.(*inlineKept).seg
	}
	return nil
}

// keep returns the inline table of seg, the opened segment id, to read a
// chunk from: a copy that holds the table alone, its chunks' bytes in one
// buffer, kept as the most recent table, when it counts no more than
// inlineBudget; seg itself otherwise, which is not kept, so that a table
// past the budget is never copied [judgement: F-110's 1 MiB of inline data
// in a segment of up to 16 MiB can come in hundreds of thousands of chunks].
func (t *inlineTables) keep(id wire.ObjectID, seg *format.Segment) *format.Segment {
	n, size := len(seg.Inline)*inlineEntryCost, 0
	for _, ic := range seg.Inline {
		size += len(ic.Data)
	}
	if n += size; n > inlineBudget {
		return seg
	}
	buf := make([]byte, 0, size)
	table := &format.Segment{Inline: make([]format.InlineChunk, len(seg.Inline))}
	for i, ic := range seg.Inline {
		buf = append(buf, ic.Data...)
		table.Inline[i] = format.InlineChunk{ID: ic.ID, Data: buf[len(buf)-len(ic.Data) : len(buf) : len(buf)]}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m, t.lru = map[wire.ObjectID]*list.Element{}, list.New()
	}
	if el, ok := t.m[id]; ok {
		t.lru.MoveToFront(el)
		return el.Value.(*inlineKept).seg
	}
	t.m[id] = t.lru.PushFront(&inlineKept{id: id, seg: table, bytes: n})
	for t.bytes += n; t.bytes > inlineBudget; {
		el := t.lru.Back()
		k := el.Value.(*inlineKept)
		t.lru.Remove(el)
		delete(t.m, k.id)
		t.bytes -= k.bytes
	}
	return table
}

// MatchContent splits r at the plain lengths of chunks, computes each
// piece's chunk id under the key keyID names, and reports whether every id
// and length matches, with nothing left over (design 5.1; M2-D29): M3
// compares a mirror file with a version at that version's own chunk
// boundaries, whatever chunk sizes its writer used (F-158), with Content's
// key id and chunk list. A chunk id is the HMAC-SHA256 of the plaintext
// under the chunk-id key of the vault key (F-045): under each key the
// session holds for keyID, the proven ones first, the chunk-id key is
// derived once, and only the keys under which every piece so far matched
// are kept. It holds one piece at a time, in one buffer of the largest
// plain length, so a short read, a piece that does not match, or a byte
// left over is a mismatch, not an error; a plain length that no chunk can
// have (0, or above 16 MiB, F-092) cannot match. No key held for keyID
// waits (F-187), but for an empty chunk list, a folder's, a delete's or an
// empty file's (F-135), which needs no key: it matches exactly when r is
// empty, whatever keyID is, so what Content gives of any version, a
// folder's or a delete's zero key id included, can be given to it (finding
// matchcontent-waits-for-folder-and-delete of the review of the slice 4
// plan's sub-step 10 and the main Claude session's decision G15 of
// 2026-12-15). A nil chunk list, which Entry gives while a version's
// content waits (L-8) and Content never gives, waits, as Read of it does
// (errContentWaiting; decision G28, finding
// matchcontent-nil-list-matches-empty of the review of sub-step 10's round
// 2), so an empty file is never taken to match a version whose content is
// not known yet. It stops when ctx ends, gives ErrClosed from the
// moment Close begins, and never takes the gate (design 4.2). A candidate
// key under which the pieces match is not made proven (the main Claude
// session's decision C1 of 2026-12-14).
func (v *Vault) MatchContent(ctx context.Context, keyID [16]byte, chunks []format.ChunkRef, r io.Reader) (bool, error) {
	if v.shut.Load() {
		return false, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if chunks == nil {
		return false, waiting(errContentWaiting)
	}
	var idKeys []seal.Key
	defer func() { wipeKeys(idKeys) }()
	if len(chunks) > 0 {
		err := v.withKeys(keyID, func(keys []seal.Key) error {
			for i := range keys {
				k, err := seal.ChunkIDKey(&keys[i])
				if err != nil {
					return err
				}
				idKeys = append(idKeys, k)
			}
			return nil
		})
		switch {
		case err != nil:
			return false, err
		case len(idKeys) == 0:
			return false, waiting(errWaitingForKey)
		}
	}
	var most uint32
	for _, c := range chunks {
		if c.PlainLen == 0 || c.PlainLen > format.MaxChunkSize {
			return false, nil
		}
		most = max(most, c.PlainLen)
	}
	buf := make([]byte, most)
	live := idKeys
	for _, c := range chunks {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if v.shut.Load() {
			return false, ErrClosed
		}
		piece := buf[:c.PlainLen]
		if _, err := io.ReadFull(r, piece); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return false, nil
			}
			return false, err
		}
		kept := live[:0]
		for i := range live {
			if id, err := seal.ChunkID(&live[i], piece); err == nil && format.ChunkID(id) == c.ChunkID {
				kept = append(kept, live[i])
			}
		}
		if live = kept; len(live) == 0 {
			return false, nil
		}
	}
	var one [1]byte
	n, err := io.ReadFull(r, one[:])
	switch {
	case n > 0:
		return false, nil
	case err != nil && !errors.Is(err, io.EOF):
		return false, err
	}
	return true, nil
}

// maxReadFound is the most packs and segments that Read hands to the next
// refresh as missing, and that the listing session keeps checking
// (listSession.readNeeds) [judgement: the bound; about 50 bytes each].
const maxReadFound = 1024

// readNeed is a pack or segment that Read found missing or, for a pack,
// short (readFound): a segment named by a location-0x03 entry, seg set, or
// a pack, whose length must reach end, the end of the frame Read read.
type readNeed struct {
	seg bool
	end uint64
}

// readFound holds what Read found missing since the last refresh took it,
// by object id, at most maxReadFound, under a mutex: a pack not in the
// vault folder, or shorter than the frame Read read and not hashing to its
// name, and a segment that a location-0x03 entry names, not in the vault
// folder; the content home of a location-0x02 entry is a seen segment,
// which the sentinel looks for (design 5.6). The next refresh hands it to
// the presence check (lister.takeFound; design 5.7: "as does a chunk that
// Read finds missing"), which gives each a first-seen time in
// timers.DataMissing, as for the packs and segments kept heads name, so a
// version that is not a kept head, read through Content or a history Entry,
// is found missing too (the slice 4 plan's 3.2 step 8).
type readFound struct {
	mu sync.Mutex
	m  map[wire.ObjectID]readNeed
}

// add notes that Read found id missing or short, as need says.
func (f *readFound) add(id wire.ObjectID, need readNeed) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[wire.ObjectID]readNeed{}
	}
	if old, ok := f.m[id]; ok {
		need.end = max(need.end, old.end)
	} else if len(f.m) >= maxReadFound {
		return
	}
	f.m[id] = need
}

// take returns what Read found since the last take, and forgets it.
func (f *readFound) take() map[wire.ObjectID]readNeed {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.m
	f.m = nil
	return m
}
