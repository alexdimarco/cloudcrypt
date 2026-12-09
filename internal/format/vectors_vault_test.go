// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// vecVault writes the vault folder of a vault vector through
// store.Folder.PutNew, the real write path, so the golden bytes are the
// files a writer leaves on disk. Every draw comes from the vector's one
// source (F-151) and every time from its one clock (F-179), in the order
// the vector's generator calls these methods.
type vecVault struct {
	t       *testing.T
	src     vecSource
	clock   vecClock
	store   *store.Folder
	root    string
	vaultID [seal.IDSize]byte
	keys    []*vecKey
	devices []*vecDevice
}

// vecKey is one vault key of a vault vector and what its key file holds.
type vecKey struct {
	id       [seal.IDSize]byte
	gen      uint32
	fileGen  uint64
	vault    seal.Key
	recovery seal.Key
	password []byte // after NFC (F-044)
}

// vecDevice is one device of a vault vector: its tag, its label, its seen
// list, and the sequence number and hash of the last segment it wrote
// (F-103, F-104, F-108).
type vecDevice struct {
	tag   [seal.IDSize]byte
	label string
	seen  []format.SeenEntry
	seq   uint64
	prev  [sha256.Size]byte
}

// newVecVault makes the vault folder dir/vault, opens it as a store and
// draws the vault id.
func newVecVault(t *testing.T, vector, dir string) *vecVault {
	t.Helper()
	root := filepath.Join(dir, "vault")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := store.OpenFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	v := &vecVault{t: t, src: vecNewSource(t, vector), store: f, root: root}
	v.vaultID = v.src.id()
	return v
}

// put creates one file of the vault folder, create-only (F-154).
func (v *vecVault) put(kind store.Kind, name string, b []byte) {
	v.t.Helper()
	if err := v.store.PutNew(context.Background(), kind, name, bytes.NewReader(b)); err != nil {
		v.t.Fatal(err)
	}
}

// drawKey draws a key id, a vault key and a recovery key.
func (v *vecVault) drawKey(gen uint32, fileGen uint64, password string) *vecKey {
	k := &vecKey{id: v.src.id(), gen: gen, fileGen: fileGen, password: vecNFC(password)}
	k.vault = v.src.key()
	k.recovery = v.src.key()
	v.keys = append(v.keys, k)
	return k
}

// spec returns the key file spec of k for the vault vaultID.
func (k *vecKey) spec(vaultID [seal.IDSize]byte) *format.KeyFileSpec {
	return &format.KeyFileSpec{
		VaultID: vaultID, KeyID: k.id, KeyGen: k.gen, FileGen: k.fileGen, Argon: vecArgon,
		VaultKey: &k.vault, Password: k.password, RecoveryKey: &k.recovery,
	}
}

// putKeyFile encodes spec and writes it as keys/<fileGen>-<hash32>.cck
// (F-015).
func (v *vecVault) putKeyFile(spec *format.KeyFileSpec) {
	v.t.Helper()
	b, err := format.EncodeKeyFile(v.src.Source, vecFloor, spec)
	if err != nil {
		v.t.Fatal(err)
	}
	v.put(store.KindKey, fmt.Sprintf("%d-%s.cck", spec.FileGen, wire.ObjectIDOf(b)), b)
}

// firstKey creates the vault's first key, generation 0, and its key file,
// fileGen 0, with a password and a recovery key (design 8.1, F-054).
func (v *vecVault) firstKey(password string) *vecKey {
	k := v.drawKey(0, 0, password)
	v.putKeyFile(k.spec(v.vaultID))
	return k
}

// replaceKey replaces the vault key old as design 8.5 does: a new key of
// the next generation with a new password and recovery key, in a key file
// of the next fileGen whose history block holds old and whose one cutoff
// block, sealed under the new key, retires old and accepts runs (F-070).
func (v *vecVault) replaceKey(old *vecKey, password string, runs []format.CutoffRun) *vecKey {
	k := v.drawKey(old.gen+1, old.fileGen+1, password)
	spec := k.spec(v.vaultID)
	spec.History = []format.HistoryEntry{{KeyID: old.id, KeyGen: old.gen, Key: old.vault}}
	spec.Cutoffs = []format.Cutoff{{SealingKeyID: k.id, Retired: [][seal.IDSize]byte{old.id}, Runs: runs}}
	v.putKeyFile(spec)
	return k
}

// newDevice draws a device tag (F-102).
func (v *vecVault) newDevice(label string) *vecDevice {
	d := &vecDevice{tag: v.src.id(), label: label}
	v.devices = append(v.devices, d)
	return d
}

// node draws a node id (F-125).
func (v *vecVault) node() format.NodeID { return format.NodeID(v.src.id()) }

// putFolder returns a put of a folder, asking the clock for its modified
// and then its written time.
func (v *vecVault) putFolder(node, parent format.NodeID, name string) format.Record {
	r := format.Record{Kind: format.KindPut, NodeID: node, ParentID: parent, Name: name, NodeKind: format.NodeFolder}
	r.Modified = v.clock.next()
	r.Written = v.clock.next()
	return r
}

// putFile returns a put of a file whose content is chunks (F-135), asking
// the clock for its modified and then its written time.
func (v *vecVault) putFile(node, parent format.NodeID, name string, exec bool, chunks []format.ChunkRef, base ...format.VersionID) format.Record {
	r := format.Record{Kind: format.KindPut, NodeID: node, ParentID: parent, Name: name,
		NodeKind: format.NodeFile, Executable: exec, Chunks: chunks, Base: base}
	for _, c := range chunks {
		r.Size += uint64(c.PlainLen)
	}
	r.Modified = v.clock.next()
	r.Written = v.clock.next()
	return r
}

// move returns a move of node to name in parent, over the version base.
func (v *vecVault) move(node, parent format.NodeID, name string, base format.VersionID) format.Record {
	return format.Record{Kind: format.KindMove, NodeID: node, ParentID: parent, Name: name,
		Base: []format.VersionID{base}, Written: v.clock.next()}
}

// remove returns a delete of node over the version base.
func (v *vecVault) remove(node format.NodeID, base format.VersionID) format.Record {
	return format.Record{Kind: format.KindDelete, NodeID: node, Base: []format.VersionID{base}, Written: v.clock.next()}
}

// inline returns the chunk-list entry and the inline-table entry of data, a
// chunk stored inline in the segment that names it (F-110, F-126).
func (v *vecVault) inline(k *vecKey, data []byte) (format.ChunkRef, format.InlineChunk) {
	v.t.Helper()
	id, err := format.ChunkIDOf(&k.vault, data)
	if err != nil {
		v.t.Fatal(err)
	}
	return format.ChunkRef{Location: format.InlineHere, ChunkID: id, PlainLen: uint32(len(data))},
		format.InlineChunk{ID: id, Data: data}
}

// reuse returns a chunk-list entry of location 0x03 for data, a chunk
// inline in the segment seg, after checking as F-114 asks: the segment is
// present, its bytes hash to its id, it authenticates under k, and its
// inline table holds the chunk with that id and plain length.
func (v *vecVault) reuse(k *vecKey, seg wire.ObjectID, data []byte) format.ChunkRef {
	v.t.Helper()
	b, err := vecRead(v.store, store.KindSegment, strings.TrimPrefix(format.SegmentPath(seg), "log/"), format.SegmentMaxSize)
	if err != nil {
		v.t.Fatal(err)
	}
	if id, misnamed, err := format.IdentifySegment(format.SegmentPath(seg), b); err != nil || misnamed || id != seg {
		v.t.Fatalf("segment %s does not hash to its name: %v", seg, err)
	}
	s, err := format.OpenSegment(b, &k.vault)
	if err != nil {
		v.t.Fatal(err)
	}
	ref, _ := v.inline(k, data)
	ref.Location, ref.Object = format.InlineElsewhere, seg
	if got, err := s.InlineData(ref); err != nil || !bytes.Equal(got, data) {
		v.t.Fatalf("segment %s does not hold the chunk inline: %v", seg, err)
	}
	return ref
}

// pack writes chunks into one new pack under k, before the segment that
// names them (design 5.6), and returns their chunk-list entries (F-126).
func (v *vecVault) pack(k *vecKey, chunks ...[]byte) []format.ChunkRef {
	v.t.Helper()
	b, err := format.NewPackBuilder(v.src.Source, &k.vault, k.id)
	if err != nil {
		v.t.Fatal(err)
	}
	var entries []format.PackEntry
	for _, c := range chunks {
		e, err := b.Add(c)
		if err != nil {
			v.t.Fatal(err)
		}
		entries = append(entries, e)
	}
	file, err := b.Finish()
	if err != nil {
		v.t.Fatal(err)
	}
	id := wire.ObjectIDOf(file)
	v.put(store.KindPack, strings.TrimPrefix(format.PackPath(id), "packs/"), file)
	refs := make([]format.ChunkRef, len(entries))
	for i, e := range entries {
		refs[i] = format.ChunkRef{Location: format.InPack, ChunkID: e.ChunkID, Object: id,
			Offset: e.Offset, SealedLen: e.SealedLen, PlainLen: e.PlainLen}
	}
	return refs
}

// commit writes one segment, a whole commit of device d (design 6.5): the
// records and inline chunks, sealed under k, with d's next sequence number,
// the hash of its previous segment and its seen list. It asks the clock for
// the segment's time after the records' times.
func (v *vecVault) commit(d *vecDevice, k *vecKey, recs []format.Record, inline ...format.InlineChunk) wire.ObjectID {
	v.t.Helper()
	d.seq++
	s := &format.Segment{DeviceTag: d.tag, Seq: d.seq, Prev: d.prev, Time: v.clock.next(), Label: d.label, Seen: d.seen, Inline: inline}
	file, err := format.EncodeSegment(v.src.Source, &k.vault, k.id, s, recs)
	if err != nil {
		v.t.Fatal(err)
	}
	id := wire.ObjectIDOf(file)
	v.put(store.KindSegment, strings.TrimPrefix(format.SegmentPath(id), "log/"), file)
	d.prev = sha256.Sum256(file)
	return id
}

// files returns the vault vector's text files: inputs.txt, which states
// every drawn value a decoder needs (F-151), suffixed when there are
// several keys or devices, and expected.txt, the listing of F-180 that the
// reference code reads back from the vault folder as written.
func (v *vecVault) files() map[string][]byte {
	v.t.Helper()
	var in vecLines
	in.hex("vault_id", v.vaultID[:])
	keys := make(map[[seal.IDSize]byte]*seal.Key)
	for i, k := range v.keys {
		n := len(v.keys)
		in.hex(vecSuffixed("vault_key", i, n), k.vault[:])
		in.hex(vecSuffixed("key_id", i, n), k.id[:])
		in.num(vecSuffixed("key_generation", i, n), uint64(k.gen))
		in.num(vecSuffixed("file_gen", i, n), k.fileGen)
		in.hex(vecSuffixed("password", i, n), k.password)
		in.hex(vecSuffixed("recovery_key", i, n), k.recovery[:])
		keys[k.id] = &k.vault
	}
	vecArgonInputs(&in)
	for i, d := range v.devices {
		in.hex(vecSuffixed("device_tag", i, len(v.devices)), d.tag[:])
		in.hex(vecSuffixed("device_label", i, len(v.devices)), []byte(d.label))
	}
	in.num("clock_start", uint64(vecClockStart))
	in.num("clock_step", uint64(vecClockStep))
	listing, err := vecListing(v.root, keys)
	if err != nil {
		v.t.Fatal(err)
	}
	return map[string][]byte{"inputs.txt": in.inputs(v.t), "expected.txt": listing}
}

// vecBigFile returns the content of vault-small's large file: lines that
// each carry the planted content marker, cut to 1 MiB + 1 byte, so that the
// commit's new chunks total more than 1 MiB and go to a pack (F-109).
func vecBigFile() []byte {
	var b bytes.Buffer
	for n := 1; b.Len() <= format.MaxInlineSize; n++ {
		fmt.Fprintf(&b, "%s large file, line %07d\n", vecPlantContent, n)
	}
	return b.Bytes()[:format.MaxInlineSize+1]
}

// vecVaultSmall is the vault-small vector: one device and one key, three
// commits. Commit 1 puts a folder and two files in it: one whose content is
// two inline chunks, and an empty one. Commit 2 puts a file of 1 MiB + 1
// byte, whose two chunks go to a pack. Commit 3 moves the two-chunk file to
// the root under a new name, deletes the empty file, puts a copy of the
// first chunk that reuses it from commit 1's segment (location 0x03), and
// puts an executable script inline. Draws: vault_id, key_id, vault_key,
// recovery_key, the key file's, device_tag; then per commit its node ids,
// in record order, any pack's, and the segment's salt and nonce.
func vecVaultSmall(t *testing.T, dir string) map[string][]byte {
	v := newVecVault(t, "vault-small", dir)
	k := v.firstKey(vecPassword)
	d := v.newDevice(vecPlantLabel + " laptop")

	folder, notes, empty := v.node(), v.node(), v.node()
	notesA := []byte(vecPlantContent + " notes, the first chunk, inline in commit 1.\n")
	notesB := []byte(vecPlantContent + " notes, the second chunk.\n")
	refA, inA := v.inline(k, notesA)
	refB, inB := v.inline(k, notesB)
	putFolder := v.putFolder(folder, format.NodeID{}, vecPlantFolder+" Documents")
	putNotes := v.putFile(notes, folder, vecPlantFile+" café notes.txt", false, []format.ChunkRef{refA, refB})
	putEmpty := v.putFile(empty, folder, vecPlantFile+" empty.txt", false, nil)
	first := v.commit(d, k, []format.Record{putFolder, putNotes, putEmpty}, inA, inB)

	big := v.node()
	content := vecBigFile()
	refs := v.pack(k, content[:512<<10], content[512<<10:])
	v.commit(d, k, []format.Record{v.putFile(big, format.NodeID{}, vecPlantFile+" large.bin", false, refs)})

	cp, script := v.node(), v.node()
	scriptRef, scriptIn := v.inline(k, []byte("#!/bin/sh\necho "+vecPlantContent+"\n"))
	v.commit(d, k, []format.Record{
		v.move(notes, format.NodeID{}, vecPlantFile+" notes, moved.txt", vecVersion(t, putNotes)),
		v.remove(empty, vecVersion(t, putEmpty)),
		v.putFile(cp, format.NodeID{}, vecPlantFile+" first chunk copy.txt", false, []format.ChunkRef{v.reuse(k, first, notesA)}),
		v.putFile(script, format.NodeID{}, vecPlantFile+" run.sh", true, []format.ChunkRef{scriptRef}),
	}, scriptIn)
	return v.files()
}

// vecVaultConflict is the vault-conflict vector: one key and two devices
// that edit one file before they sync (design 7.1, SC-01). Device 1 puts a
// folder and the file in it; device 2, having merged that segment (its seen
// list names it), puts a new version over it; device 1, not having merged
// device 2's segment, puts another version over the same first version, so
// the file has two heads. Draws: vault_id, key_id, vault_key, recovery_key,
// the key file's, device_tag.1, device_tag.2; then per commit its node ids
// and the segment's salt and nonce.
func vecVaultConflict(t *testing.T, dir string) map[string][]byte {
	v := newVecVault(t, "vault-conflict", dir)
	k := v.firstKey(vecPassword)
	desk := v.newDevice(vecPlantLabel + " desk")
	phone := v.newDevice(vecPlantLabel + " phone")

	folder, plan := v.node(), v.node()
	name := vecPlantFile + " plan.txt"
	ref, in := v.inline(k, []byte(vecPlantContent+" plan, the first version.\n"))
	putFolder := v.putFolder(folder, format.NodeID{}, vecPlantFolder+" Shared")
	put := v.putFile(plan, folder, name, false, []format.ChunkRef{ref})
	v.commit(desk, k, []format.Record{putFolder, put}, in)
	first := vecVersion(t, put)

	phone.seen = []format.SeenEntry{{Tag: desk.tag, Seq: desk.seq}}
	ref, in = v.inline(k, []byte(vecPlantContent+" plan, as edited on the phone.\n"))
	v.commit(phone, k, []format.Record{v.putFile(plan, folder, name, false, []format.ChunkRef{ref}, first)}, in)

	ref, in = v.inline(k, []byte(vecPlantContent+" plan, as edited on the desk.\n"))
	v.commit(desk, k, []format.Record{v.putFile(plan, folder, name, false, []format.ChunkRef{ref}, first)}, in)
	return v.files()
}

// vecVaultReplacedKey is the vault-replaced-key vector: one device writes
// two segments under the first key, replaces the key (design 8.5) with a
// key file whose cutoff block accepts those two segments as one run, and
// writes its third segment under the new key, so the listing covers
// segments under both keys. Draws: vault_id, key_id.1, vault_key.1,
// recovery_key.1, the first key file's, device_tag, the first commit's two
// node ids and each commit's salt and nonce, then key_id.2, vault_key.2,
// recovery_key.2 and the second key file's, then the last commit's.
func vecVaultReplacedKey(t *testing.T, dir string) map[string][]byte {
	v := newVecVault(t, "vault-replaced-key", dir)
	k1 := v.firstKey(vecPassword)
	d := v.newDevice(vecPlantLabel + " laptop")

	folder, report := v.node(), v.node()
	name := vecPlantFile + " report.txt"
	ref, in := v.inline(k1, []byte(vecPlantContent+" report, the first draft.\n"))
	putFolder := v.putFolder(folder, format.NodeID{}, vecPlantFolder+" Reports")
	put := v.putFile(report, folder, name, false, []format.ChunkRef{ref})
	v.commit(d, k1, []format.Record{putFolder, put}, in)

	ref, in = v.inline(k1, []byte(vecPlantContent+" report, the second draft, under the first key.\n"))
	put = v.putFile(report, folder, name, false, []format.ChunkRef{ref}, vecVersion(t, put))
	v.commit(d, k1, []format.Record{put}, in)

	run := format.CutoffRun{DeviceTag: d.tag, Count: uint32(d.seq), NewestSeq: d.seq, NewestHash: d.prev}
	k2 := v.replaceKey(k1, vecReplacedPassword, []format.CutoffRun{run})

	ref, in = v.inline(k2, []byte(vecPlantContent+" report, the third draft, under the new key.\n"))
	v.commit(d, k2, []format.Record{v.putFile(report, folder, name, false, []format.ChunkRef{ref}, vecVersion(t, put))}, in)
	return v.files()
}
