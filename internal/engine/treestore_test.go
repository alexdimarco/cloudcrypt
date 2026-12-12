// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestTreeStoreOverLog checks the history file under the tree (the slice 4
// plan's 2.4; layout 2.4 and decision L-6). The same merges, each spilled at
// once so that every later slow path, and a removal's scan, reads the
// store, give over a treeStore on a state.Log the tree listing (F-211) and
// the heads and histories, chunk lists included, that an in-memory store
// gives, and Scan hands over every block with the Ref that reads it back.
// A frame then damaged in the file fails the query that reads it with
// tree.ErrStore, carrying state.ErrLogDamaged, while another node still
// reads; and once the log is closed every history read fails with
// tree.ErrStore, carrying state.ErrClosed, while the listing, which is in
// memory, still answers.
//
// Rules: F-211.
// Break it by: in treeStore.Append, return each block's end instead of its frame start.
func TestTreeStoreOverLog(t *testing.T) {
	root := t.TempDir()
	vaultID, gen := [16]byte{0x76, 1}, [16]byte{0x67, 1}
	dir, err := state.Open(root, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	log, err := dir.CreateLog(historyFile, gen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		log.Close()
		dir.Close()
	})
	file, mem := &treeStore{log: log}, newMemTreeStore()
	onFile, inMemory := tree.Empty(file), tree.Empty(mem)

	steps := tsSteps()
	blocksBeforeLast := 0
	for i, st := range steps {
		if i == len(steps)-1 {
			blocksBeforeLast = tsBlocks(t, file)
		}
		onFile = tsMergeAndSpill(t, "over the history file", onFile, st)
		inMemory = tsMergeAndSpill(t, "in memory", inMemory, st)
		if got, want := tsListing(t, onFile), tsListing(t, inMemory); got != want {
			t.Fatalf("after step %d, the tree listing over the history file is\n%s\nwant, as in memory,\n%s", i+1, got, want)
		}
	}
	for _, n := range tsNodes() {
		tsSameHistory(t, onFile, inMemory, n)
	}
	n := 0
	err = file.Scan(func(r tree.Ref, block []byte) error {
		n++
		b, err := file.Read(r)
		if err != nil {
			return fmt.Errorf("block %d of the scan, at %+v: %w", n, r, err)
		}
		if !bytes.Equal(b, block) {
			return fmt.Errorf("block %d of the scan, at %+v: Read gives other bytes", n, r)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Scan of the history file: %v", err)
	}
	if want := mem.blockCount(); n != want {
		t.Fatalf("Scan of the history file gave %d blocks, want %d, as the in-memory store holds", n, want)
	}

	// The last step merged a version of node last only, so its spill
	// appended one block, the last frame of the file. Damage that frame's
	// CRC-32C.
	if got := tsBlocks(t, file); got != blocksBeforeLast+1 {
		t.Fatalf("the last step appended %d blocks, want 1", got-blocksBeforeLast)
	}
	path := filepath.Join(root, "vaults", hex.EncodeToString(vaultID[:]), historyFile+"-"+hex.EncodeToString(gen[:]))
	tsFlipByte(t, path, log.Len()-1)
	if _, err := tsHistory(onFile, tsLast); !errors.Is(err, tree.ErrStore) || !errors.Is(err, state.ErrLogDamaged) {
		t.Fatalf("history of node %x, whose newest block's frame is damaged: %v, want tree.ErrStore carrying state.ErrLogDamaged", tsLast, err)
	}
	tsSameHistory(t, onFile, inMemory, tsNode(tsFirstFile))

	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := tsHistory(onFile, tsNode(tsFirstFile)); !errors.Is(err, tree.ErrStore) || !errors.Is(err, state.ErrClosed) {
		t.Fatalf("history after the log was closed: %v, want tree.ErrStore carrying state.ErrClosed", err)
	}
	if got, want := tsListing(t, onFile), tsListing(t, inMemory); got != want {
		t.Fatalf("after the log was closed, the tree listing is\n%s\nwant\n%s", got, want)
	}
}

// The nodes of TestTreeStoreOverLog: folders 1 to 4 in the root, and files
// tsFirstFile to tsLastFile, file i in folder 1 + i%4.
const (
	tsFolders   = 4
	tsFirstFile = 10
	tsLastFile  = 49
)

// tsLast is the node whose version the last step merges.
var tsLast = tsNode(tsLastFile)

// tsStep is one merge of TestTreeStoreOverLog.
type tsStep struct {
	add    []tree.Entry
	remove []wire.ObjectID
}

// tsSteps returns the merges of TestTreeStoreOverLog, which segments 1 to 7
// hold: the folders; the files; an edit of each file; edits of files 10 to
// 29 from their first versions, which make conflicts and send those nodes
// down the slow path, reading their history; moves of files 30 to 39 to
// another folder; deletes of files 40 to 44 and of folder 4, which its other
// files keep (F-206); the removal of the conflicting edits' segment, which
// scans the store; and last one edit of node tsLast, so that the last block
// appended is that node's.
func tsSteps() []tsStep {
	var folders, files, edits, forks, moves, deletes []tree.Entry
	for f := 1; f <= tsFolders; f++ {
		folders = append(folders, tsPut(fmt.Sprintf("folder %d", f), tsNode(f), format.NodeID{}, fmt.Sprintf("folder-%d", f), true, 100, 1, len(folders)))
	}
	for i := tsFirstFile; i <= tsLastFile; i++ {
		n, parent, name := tsNode(i), tsFolderOf(i), fmt.Sprintf("file-%d.txt", i)
		put, edit := fmt.Sprintf("put %d", i), fmt.Sprintf("edit %d", i)
		files = append(files, tsPut(put, n, parent, name, false, int64(200+i), 2, len(files)))
		edits = append(edits, tsPut(edit, n, parent, name, false, int64(300+i), 3, len(edits), put))
		switch {
		case i < 30:
			forks = append(forks, tsPut(fmt.Sprintf("fork %d", i), n, parent, name, false, int64(400+i), 4, len(forks), put))
		case i < 40:
			moves = append(moves, tsMove(fmt.Sprintf("move %d", i), n, tsFolderOf(i+1), fmt.Sprintf("moved-%d.txt", i), int64(500+i), 5, len(moves), edit))
		case i < 45:
			deletes = append(deletes, tsDelete(fmt.Sprintf("delete %d", i), n, int64(600+i), 6, len(deletes), edit))
		}
	}
	deletes = append(deletes, tsDelete("delete folder 4", tsNode(4), 700, 6, len(deletes), "folder 4"))
	last := tsPut("edit again", tsLast, tsFolderOf(tsLastFile), fmt.Sprintf("file-%d.txt", tsLastFile), false, 800, 7, 0, fmt.Sprintf("edit %d", tsLastFile))
	return []tsStep{
		{add: folders}, {add: files}, {add: edits}, {add: forks}, {add: moves}, {add: deletes},
		{remove: []wire.ObjectID{tsSegment(4)}},
		{add: []tree.Entry{last}},
	}
}

// tsNodes returns every node of TestTreeStoreOverLog.
func tsNodes() []format.NodeID {
	var nodes []format.NodeID
	for f := 1; f <= tsFolders; f++ {
		nodes = append(nodes, tsNode(f))
	}
	for i := tsFirstFile; i <= tsLastFile; i++ {
		nodes = append(nodes, tsNode(i))
	}
	return nodes
}

// tsNode returns node i, never the root.
func tsNode(i int) format.NodeID { return format.NodeID{0x4e, byte(i)} }

// tsFolderOf returns the folder file i is put in.
func tsFolderOf(i int) format.NodeID { return tsNode(1 + i%tsFolders) }

// tsSegment returns segment i's object id.
func tsSegment(i int) wire.ObjectID { return wire.ObjectID{0x53, byte(i)} }

// tsVersion returns the version id of label.
func tsVersion(label string) format.VersionID {
	return format.VersionID(sha256.Sum256([]byte("version " + label)))
}

// tsHome returns the Home of record index of segment seg.
func tsHome(seg, index int) tree.Home {
	return tree.Home{
		Segment: tsSegment(seg), Index: index, KeyID: [16]byte{0x4b, 1}, Tag: [16]byte{0x54, byte(seg)},
		Label: fmt.Sprintf("device %d", seg), Time: 1000 * int64(seg),
	}
}

// tsPut returns the put v of node n, named name in parent, written at w and
// read at index of segment seg, with the given bases: a folder, or a file
// of one inline chunk made from v.
func tsPut(v string, n, parent format.NodeID, name string, folder bool, w int64, seg, index int, bases ...string) tree.Entry {
	e := tree.Entry{
		Version: tsVersion(v), Kind: format.KindPut, Node: n, Parent: parent, Name: name,
		Modified: w, Written: w, Home: tsHome(seg, index),
	}
	for _, b := range bases {
		e.Base = append(e.Base, tsVersion(b))
	}
	if folder {
		e.NodeKind = format.NodeFolder
		return e
	}
	size := uint32(10 + len(v))
	e.NodeKind, e.Size = format.NodeFile, uint64(size)
	e.Chunks = []format.ChunkRef{{Location: format.InlineHere, ChunkID: sha256.Sum256([]byte("chunk " + v)), PlainLen: size}}
	return e
}

// tsMove returns the move v of node n to name in parent, from base.
func tsMove(v string, n, parent format.NodeID, name string, w int64, seg, index int, base string) tree.Entry {
	return tree.Entry{
		Version: tsVersion(v), Kind: format.KindMove, Node: n, Parent: parent, Name: name,
		Base: []format.VersionID{tsVersion(base)}, Written: w, Home: tsHome(seg, index),
	}
}

// tsDelete returns the delete v of node n, from base.
func tsDelete(v string, n format.NodeID, w int64, seg, index int, base string) tree.Entry {
	return tree.Entry{
		Version: tsVersion(v), Kind: format.KindDelete, Node: n,
		Base: []format.VersionID{tsVersion(base)}, Written: w, Home: tsHome(seg, index),
	}
}

// tsMergeAndSpill merges st into s, then spills the result, failing the
// test on any error.
func tsMergeAndSpill(t *testing.T, where string, s *tree.Snapshot, st tsStep) *tree.Snapshot {
	t.Helper()
	s, _, err := tree.Merge(s, tree.Input{Add: st.add, Remove: st.remove})
	if err != nil {
		t.Fatalf("Merge %s: %v", where, err)
	}
	if s, err = s.Spill(); err != nil {
		t.Fatalf("Spill %s: %v", where, err)
	}
	return s
}

// tsListing returns s's tree listing (F-211).
func tsListing(t *testing.T, s *tree.Snapshot) string {
	t.Helper()
	var b strings.Builder
	if err := s.Canonical(&b); err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	return b.String()
}

// tsHistory renders node n's heads and its history, chunk lists included,
// with every field of each, as s reads them from its store.
func tsHistory(s *tree.Snapshot, n format.NodeID) (string, error) {
	var b strings.Builder
	heads, err := s.Heads(n)
	if err != nil {
		return "", err
	}
	for _, h := range heads {
		fmt.Fprintf(&b, "head %+v\n", h)
	}
	for v, err := range s.History(n, true) {
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "version %+v\n", v)
	}
	return b.String(), nil
}

// tsSameHistory fails the test unless node n's heads and history over the
// history file are those in memory.
func tsSameHistory(t *testing.T, onFile, inMemory *tree.Snapshot, n format.NodeID) {
	t.Helper()
	got, err := tsHistory(onFile, n)
	if err != nil {
		t.Fatalf("history of node %x over the history file: %v", n, err)
	}
	want, err := tsHistory(inMemory, n)
	if err != nil {
		t.Fatalf("history of node %x in memory: %v", n, err)
	}
	if got != want {
		t.Fatalf("history of node %x over the history file:\n%s\nwant, as in memory:\n%s", n, got, want)
	}
}

// tsBlocks returns how many blocks st holds, by Scan.
func tsBlocks(t *testing.T, st tree.Store) int {
	t.Helper()
	n := 0
	if err := st.Scan(func(tree.Ref, []byte) error { n++; return nil }); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return n
}

// tsFlipByte inverts the byte at off of the file at path, through a handle
// of its own.
func tsFlipByte(t *testing.T, path string, off int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b [1]byte
	if _, err := f.ReadAt(b[:], off); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b[:], off); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// memTreeStore is an in-memory tree.Store, as the tree's own tests use
// (layout 3.5): each block at the offset its frame would have in a
// state.Log, after a header's room, so no block is at offset 0. It is safe
// for concurrent use.
type memTreeStore struct {
	mu     sync.Mutex
	blocks []memBlock
	end    int64
}

// memBlock is one block of a memTreeStore and where its frame starts.
type memBlock struct {
	off   int64
	bytes []byte
}

// The room a memTreeStore leaves for a header, and a frame's bytes beside
// its block: a u32 length and a CRC-32C, as in a state.Log.
const (
	memTreeHeader = 32
	memTreeFrame  = 8
)

func newMemTreeStore() *memTreeStore { return &memTreeStore{end: memTreeHeader} }

func (m *memTreeStore) Read(r tree.Ref) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := slices.BinarySearchFunc(m.blocks, r.Off, func(b memBlock, off int64) int { return cmp.Compare(b.off, off) })
	if !ok || len(m.blocks[i].bytes) != int(r.Len) {
		return nil, fmt.Errorf("memTreeStore: no block of %d bytes at %d", r.Len, r.Off)
	}
	return bytes.Clone(m.blocks[i].bytes), nil
}

func (m *memTreeStore) Append(blocks [][]byte) ([]tree.Ref, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	refs := make([]tree.Ref, len(blocks))
	for i, b := range blocks {
		refs[i] = tree.Ref{Off: m.end, Len: uint32(len(b))}
		m.blocks = append(m.blocks, memBlock{off: m.end, bytes: bytes.Clone(b)})
		m.end += memTreeFrame + int64(len(b))
	}
	return refs, nil
}

func (m *memTreeStore) Scan(fn func(r tree.Ref, block []byte) error) error {
	m.mu.Lock()
	blocks := slices.Clone(m.blocks)
	m.mu.Unlock()
	for _, b := range blocks {
		if err := fn(tree.Ref{Off: b.off, Len: uint32(len(b.bytes))}, bytes.Clone(b.bytes)); err != nil {
			return err
		}
	}
	return nil
}

// blockCount returns how many blocks m holds.
func (m *memTreeStore) blockCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.blocks)
}
