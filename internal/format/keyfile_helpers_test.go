// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// The test-only Argon2id numbers of F-150 and a floor that accepts them
// (design D2).
var (
	kfTestArgon = seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	kfTestFloor = seal.TestOnlyFloor(64, 1)
)

// kfTestVault is one vault key with its ids, password and recovery key.
type kfTestVault struct {
	vaultID  [seal.IDSize]byte
	keyID    [seal.IDSize]byte
	keyGen   uint32
	vk, rk   seal.Key
	password []byte
}

// newKFTestVault draws a fresh vault key, ids and recovery key.
func newKFTestVault(t testing.TB) *kfTestVault {
	t.Helper()
	src := seal.SystemSource()
	v := &kfTestVault{password: []byte("correct horse battery staple")}
	var err error
	if v.vaultID, err = src.ID(); err != nil {
		t.Fatal(err)
	}
	v.draw(t)
	return v
}

// rotate replaces the vault key, key id and recovery key, keeping the vault
// id, and raises the key generation by one.
func (v *kfTestVault) rotate(t testing.TB) {
	t.Helper()
	v.draw(t)
	v.keyGen++
}

// draw draws a fresh key id, vault key and recovery key.
func (v *kfTestVault) draw(t testing.TB) {
	t.Helper()
	src := seal.SystemSource()
	var err error
	if v.keyID, err = src.ID(); err != nil {
		t.Fatal(err)
	}
	if v.vk, err = src.Key(); err != nil {
		t.Fatal(err)
	}
	if v.rk, err = src.Key(); err != nil {
		t.Fatal(err)
	}
}

// spec returns the spec of a key file for v's current key.
func (v *kfTestVault) spec(fileGen uint64) *KeyFileSpec {
	vk, rk := v.vk, v.rk
	return &KeyFileSpec{
		VaultID: v.vaultID, KeyID: v.keyID, KeyGen: v.keyGen, FileGen: fileGen,
		Argon: kfTestArgon, VaultKey: &vk, Password: v.password, RecoveryKey: &rk,
	}
}

// recovery returns v's recovery key as a person would type it.
func (v *kfTestVault) recovery(t testing.TB) *RecoveryKey {
	t.Helper()
	rk, err := ParseRecoveryKey(FormatRecoveryKey(&v.rk, v.vaultID))
	if err != nil {
		t.Fatal(err)
	}
	return rk
}

// kfTestEncode encodes spec with the test floor.
func kfTestEncode(t testing.TB, spec *KeyFileSpec) []byte {
	t.Helper()
	b, err := EncodeKeyFile(seal.SystemSource(), kfTestFloor, spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// kfTestParse parses b with the test floor.
func kfTestParse(t testing.TB, b []byte) *KeyFile {
	t.Helper()
	kf, err := ParseKeyFile(b, kfTestFloor)
	if err != nil {
		t.Fatal(err)
	}
	return kf
}

// kfTestReplaced is a vault after a key replacement: the first key file of
// the old key, and the replacing file of the new key with a history block
// and one cutoff block.
type kfTestReplaced struct {
	old, cur  *kfTestVault
	first     []byte
	replacing []byte
	run       CutoffRun
}

// newKFTestReplaced builds a kfTestReplaced.
func newKFTestReplaced(t testing.TB) *kfTestReplaced {
	t.Helper()
	old := newKFTestVault(t)
	first := kfTestEncode(t, old.spec(0))
	cur := *old
	cur.rotate(t)
	cur.password = []byte("a new password")
	run := CutoffRun{Count: 3, NewestSeq: 7}
	run.DeviceTag[0], run.NewestHash[0] = 0xd1, 0xa5
	spec := cur.spec(1)
	spec.History = []HistoryEntry{{KeyID: old.keyID, KeyGen: old.keyGen, Key: old.vk}}
	spec.Cutoffs = []Cutoff{{SealingKeyID: cur.keyID, Retired: [][seal.IDSize]byte{old.keyID}, Runs: []CutoffRun{run}}}
	return &kfTestReplaced{old: old, cur: &cur, first: first, replacing: kfTestEncode(t, spec), run: run}
}

// kfTestBlock is one framed block of a key file.
type kfTestBlock struct {
	typ  byte
	body []byte
}

// kfTestSplit splits a well-formed key file into its header and blocks,
// reading the framing by hand from the layout of F-051 and F-056.
func kfTestSplit(t testing.TB, b []byte) ([]byte, []kfTestBlock) {
	t.Helper()
	at := 83
	for range 2 { // the required list, then the optional list
		n := int(b[at])
		at++
		for range n {
			at += 1 + int(b[at])
		}
	}
	header := b[:at]
	var blocks []kfTestBlock
	for at < len(b) {
		n := int(binary.BigEndian.Uint32(b[at+1:]))
		blocks = append(blocks, kfTestBlock{b[at], b[at+5 : at+5+n]})
		at += 5 + n
	}
	return header, blocks
}

// kfTestJoin assembles a key file from a header and blocks.
func kfTestJoin(header []byte, blocks ...kfTestBlock) []byte {
	out := append([]byte(nil), header...)
	for _, bl := range blocks {
		out = append(out, bl.typ)
		out = binary.BigEndian.AppendUint32(out, uint32(len(bl.body)))
		out = append(out, bl.body...)
	}
	return out
}

// kfTestReseal replaces the last block of b, the keycheck block, with one
// sealed afresh under vk over every byte before it, as F-048 and F-072
// state, so a test can change earlier bytes and still authenticate.
func kfTestReseal(t testing.TB, b []byte, vk *seal.Key) []byte {
	t.Helper()
	header, blocks := kfTestSplit(t, b)
	prefix := kfTestJoin(header, blocks[:len(blocks)-1]...)
	key, err := seal.FileKey(vk, header[28:44], seal.PurposeKeycheck)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(prefix)
	ad := append([]byte("cc0/ad/keycheck"), sum[:]...)
	plain := append(append([]byte(nil), header[12:28]...), header[52:68]...)
	sealed, err := seal.Seal(seal.SystemSource(), &key, plain, ad)
	if err != nil {
		t.Fatal(err)
	}
	return kfTestJoin(prefix, kfTestBlock{kfBlockKeycheck, sealed})
}

// kfTestSealBlock seals plain under the per-file key of purpose p derived
// from vk and salt, with label || SHA-256(covered) as associated data.
func kfTestSealBlock(t testing.TB, vk *seal.Key, salt []byte, p seal.Purpose, plain []byte, label string, covered []byte) []byte {
	t.Helper()
	key, err := seal.FileKey(vk, salt, p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(covered)
	sealed, err := seal.Seal(seal.SystemSource(), &key, plain, append([]byte(label), sum[:]...))
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// kfTestCutoffBody seals a cutoff plaintext under sealingKey, as F-066 and
// F-048 state, and returns the block's body.
func kfTestCutoffBody(t testing.TB, vaultID, sealingID [seal.IDSize]byte, sealingKey *seal.Key, plain []byte) []byte {
	t.Helper()
	salt, err := seal.SystemSource().Salt()
	if err != nil {
		t.Fatal(err)
	}
	key, err := seal.FileKey(sealingKey, salt[:], seal.PurposeCutoff)
	if err != nil {
		t.Fatal(err)
	}
	ad := append([]byte("cc0/ad/cutoff"), vaultID[:]...)
	ad = append(ad, sealingID[:]...)
	sealed, err := seal.Seal(seal.SystemSource(), &key, plain, ad)
	if err != nil {
		t.Fatal(err)
	}
	body := append(append(sealingID[:], salt[:]...), sealed...)
	return body
}

// kfTestCutoffPlain writes a cutoff plaintext by hand (F-066 table).
func kfTestCutoffPlain(retired [][seal.IDSize]byte, runs []CutoffRun) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(retired)))
	for _, id := range retired {
		b = append(b, id[:]...)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(runs)))
	for _, r := range runs {
		b = append(b, r.DeviceTag[:]...)
		b = binary.BigEndian.AppendUint32(b, r.Count)
		b = binary.BigEndian.AppendUint64(b, r.NewestSeq)
		b = append(b, r.NewestHash[:]...)
	}
	return b
}

// kfTestHistoryPlain writes a history plaintext by hand (F-064).
func kfTestHistoryPlain(entries ...HistoryEntry) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(entries)))
	for _, e := range entries {
		b = append(b, e.KeyID[:]...)
		b = binary.BigEndian.AppendUint32(b, e.KeyGen)
		b = append(b, e.Key[:]...)
	}
	return b
}
