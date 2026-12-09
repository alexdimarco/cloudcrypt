// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// The passwords of the vectors, written with escapes so that they are NFC
// whatever the editor does; inputs.txt states their bytes after NFC
// (F-044).
const (
	vecPassword         = "CloudCrypt vector password, caf\u00e9"
	vecReplacedPassword = "CloudCrypt replaced-key password, na\u00efve"
)

// vecNFC returns the bytes of password after NFC, as a key file seals it
// and as inputs.txt states it (F-044).
func vecNFC(password string) []byte { return []byte(names.NFC(password)) }

// vecArgonInputs adds the Argon2id numbers of F-150 to in.
func vecArgonInputs(in *vecLines) {
	in.num("argon2_memory_kib", uint64(vecArgon.MemoryKiB))
	in.num("argon2_passes", uint64(vecArgon.Passes))
	in.num("argon2_lanes", uint64(vecArgon.Lanes))
}

// vecHKDF is the hkdf vector: the key of every label of F-041's table from
// a drawn vault key, salt and recovery key, one "label = value" line each in
// keys.txt, in the table's order. The password wrapping key has no label;
// it is the argon2id vector. Draws: vault_key, salt, recovery_key.
func vecHKDF(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "hkdf")
	vk, salt, rk := src.key(), src.salt(), src.key()
	var keys vecLines
	derive := func(p seal.Purpose) {
		k, err := seal.FileKey(&vk, salt[:], p)
		if err != nil {
			t.Fatal(err)
		}
		keys.hex("cc0/"+string(p), k[:])
	}
	for _, p := range []seal.Purpose{seal.PurposePack, seal.PurposeFooter, seal.PurposeLog,
		seal.PurposeHistory, seal.PurposeKeycheck, seal.PurposeCutoff} {
		derive(p)
	}
	idk, err := seal.ChunkIDKey(&vk)
	if err != nil {
		t.Fatal(err)
	}
	keys.hex("cc0/chunkid", idk[:])
	wk, err := seal.RecoveryWrappingKey(&rk, salt[:])
	if err != nil {
		t.Fatal(err)
	}
	keys.hex("cc0/recovery", wk[:])
	derive(seal.PurposeSnap)

	var in vecLines
	in.hex("vault_key", vk[:])
	in.hex("salt", salt[:])
	in.hex("recovery_key", rk[:])
	return map[string][]byte{"inputs.txt": in.inputs(t), "keys.txt": keys.file(t)}
}

// vecChunkID is the chunk-id vector (F-045). Draws: vault_key.
func vecChunkID(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "chunk-id")
	vk := src.key()
	chunk := []byte("CloudCrypt chunk-id vector: equal chunks have equal ids only inside one vault.\n")
	id, err := format.ChunkIDOf(&vk, chunk)
	if err != nil {
		t.Fatal(err)
	}
	var in, out vecLines
	in.hex("vault_key", vk[:])
	in.hex("chunk", chunk)
	out.hex("chunk_id", id[:])
	return map[string][]byte{"inputs.txt": in.inputs(t), "outputs.txt": out.file(t)}
}

// vecArgon2id is the argon2id vector: a password wrapping key with the test
// numbers of F-150, from seal.PasswordKey at the test floor (F-043). Draws:
// salt.
func vecArgon2id(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "argon2id")
	salt := src.salt()
	password := vecNFC(vecPassword)
	k, err := seal.PasswordKey(password, salt[:], vecArgon, vecFloor)
	if err != nil {
		t.Fatal(err)
	}
	var in, out vecLines
	in.hex("salt", salt[:])
	in.hex("password", password)
	vecArgonInputs(&in)
	out.hex("password_wrapping_key", k[:])
	return map[string][]byte{"inputs.txt": in.inputs(t), "outputs.txt": out.file(t)}
}

// vecSlot is the slot vector: the password slot (F-060), 88 bytes, of a
// first key file that EncodeKeyFile writes, in slot.bin; its inputs are
// the slot's own password salt and the key file header it binds (F-048,
// F-052). Draws: vault_id, key_id, vault_key, recovery_key, then the key
// file's draws (EncodeKeyFile).
func vecSlot(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "slot")
	vaultID, keyID := src.id(), src.id()
	vk, rk := src.key(), src.key()
	password := vecNFC(vecPassword)
	file, err := format.EncodeKeyFile(src.Source, vecFloor, &format.KeyFileSpec{
		VaultID: vaultID, KeyID: keyID, Argon: vecArgon, VaultKey: &vk, Password: password, RecoveryKey: &rk,
	})
	if err != nil {
		t.Fatal(err)
	}
	header, blocks := vecKeyFileParts(t, file)
	if len(blocks) == 0 || blocks[0].typ != 0x01 || len(blocks[0].body) != 88 {
		t.Fatal("the key file does not start with an 88-byte password slot (F-057, F-060)")
	}
	slot := blocks[0].body
	var in vecLines
	in.hex("vault_key", vk[:])
	in.hex("salt", slot[:seal.SaltSize])
	in.hex("header", header)
	in.hex("password", password)
	vecArgonInputs(&in)
	return map[string][]byte{"inputs.txt": in.inputs(t), "slot.bin": slot}
}

// vecBlock is one framed block of a key file (F-056).
type vecBlock struct {
	typ  byte
	body []byte
}

// vecKeyFileParts splits a key file the reference code wrote into its
// header (F-052) and its blocks, reading the layout of section 4 by hand.
func vecKeyFileParts(t testing.TB, b []byte) ([]byte, []vecBlock) {
	t.Helper()
	at := 83 // the required feature count (F-051)
	for range 2 {
		if at >= len(b) {
			t.Fatal("key file cut short in its feature lists")
		}
		n := int(b[at])
		at++
		for range n {
			if at >= len(b) {
				t.Fatal("key file cut short in its feature lists")
			}
			at += 1 + int(b[at])
		}
	}
	if at > len(b) {
		t.Fatal("key file cut short in its feature lists")
	}
	header := b[:at]
	var blocks []vecBlock
	for at < len(b) {
		if len(b)-at < 5 {
			t.Fatal("key file cut short in a block's framing")
		}
		n := int(binary.BigEndian.Uint32(b[at+1:]))
		if len(b)-at-5 < n {
			t.Fatal("key file cut short in a block's body")
		}
		blocks = append(blocks, vecBlock{b[at], b[at+5 : at+5+n]})
		at += 5 + n
	}
	return header, blocks
}

// vecKeyFile is the key-file vector: a vault's first key file (design 8.1),
// fileGen 0 and key generation 0, in key-file.cck. Draws: vault_id, key_id,
// vault_key, recovery_key, then the key file's draws.
func vecKeyFile(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "key-file")
	vaultID, keyID := src.id(), src.id()
	vk, rk := src.key(), src.key()
	password := vecNFC(vecPassword)
	file, err := format.EncodeKeyFile(src.Source, vecFloor, &format.KeyFileSpec{
		VaultID: vaultID, KeyID: keyID, Argon: vecArgon, VaultKey: &vk, Password: password, RecoveryKey: &rk,
	})
	if err != nil {
		t.Fatal(err)
	}
	var in vecLines
	in.hex("vault_key", vk[:])
	in.hex("vault_id", vaultID[:])
	in.hex("key_id", keyID[:])
	in.num("key_generation", 0)
	in.num("file_gen", 0)
	in.hex("password", password)
	vecArgonInputs(&in)
	in.hex("recovery_key", rk[:])
	return map[string][]byte{"inputs.txt": in.inputs(t), "key-file.cck": file}
}

// vecKeyFileCutoff is the key-file-cutoff vector: a vault's first key file
// (key-file.1.cck) and the file a key replacement writes after it
// (key-file.2.cck, design 8.5): a new key of the next generation, a new
// password and recovery key, the first key in its history block, and one
// cutoff block sealed under the new key that retires the first key (F-066
// to F-070). No device had written a segment, so the block holds no run;
// vault-replaced-key has one. Draws: vault_id, key_id.1, vault_key.1,
// recovery_key.1, the first file's draws, key_id.2, vault_key.2,
// recovery_key.2, the second file's draws.
func vecKeyFileCutoff(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "key-file-cutoff")
	vaultID := src.id()
	type key struct {
		id       [seal.IDSize]byte
		vk, rk   seal.Key
		password []byte
	}
	var keys []key
	files := make(map[string][]byte)
	for gen, pw := range []string{vecPassword, vecReplacedPassword} {
		k := key{id: src.id(), password: vecNFC(pw)}
		k.vk, k.rk = src.key(), src.key()
		spec := &format.KeyFileSpec{
			VaultID: vaultID, KeyID: k.id, KeyGen: uint32(gen), FileGen: uint64(gen),
			Argon: vecArgon, VaultKey: &k.vk, Password: k.password, RecoveryKey: &k.rk,
		}
		if gen == 1 {
			old := keys[0]
			spec.History = []format.HistoryEntry{{KeyID: old.id, KeyGen: 0, Key: old.vk}}
			spec.Cutoffs = []format.Cutoff{{SealingKeyID: k.id, Retired: [][seal.IDSize]byte{old.id}}}
		}
		b, err := format.EncodeKeyFile(src.Source, vecFloor, spec)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		files[vecSuffixed("key-file", gen, 2)+".cck"] = b
	}
	var in vecLines
	in.hex("vault_id", vaultID[:])
	for i, k := range keys {
		in.hex(vecSuffixed("vault_key", i, 2), k.vk[:])
		in.hex(vecSuffixed("key_id", i, 2), k.id[:])
		in.num(vecSuffixed("key_generation", i, 2), uint64(i))
		in.num(vecSuffixed("file_gen", i, 2), uint64(i))
		in.hex(vecSuffixed("password", i, 2), k.password)
		in.hex(vecSuffixed("recovery_key", i, 2), k.rk[:])
	}
	vecArgonInputs(&in)
	files["inputs.txt"] = in.inputs(t)
	return files
}

// vecPackChunks are the chunks of the pack vector: a line of text, every
// byte value once, and the smallest chunk, one byte (F-092).
func vecPackChunks() [][]byte {
	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	return [][]byte{[]byte("CloudCrypt pack vector, chunk one: a short line of text.\n"), every, {0x00}}
}

// vecPack is the pack vector: a pack of several chunks (section 5), in
// pack.ccp. Draws: key_id, vault_key, then the pack's salt, one nonce per
// frame and the footer's nonce (PackBuilder).
func vecPack(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "pack")
	keyID, vk := src.id(), src.key()
	b, err := format.NewPackBuilder(src.Source, &vk, keyID)
	if err != nil {
		t.Fatal(err)
	}
	var in vecLines
	in.hex("vault_key", vk[:])
	in.hex("key_id", keyID[:])
	for i, c := range vecPackChunks() {
		if _, err := b.Add(c); err != nil {
			t.Fatal(err)
		}
		in.hex(vecSuffixed("chunk", i, 3), c)
	}
	file, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"inputs.txt": in.inputs(t), "pack.ccp": file}
}

// vecVersion returns the version id rec will have: the SHA-256 of its
// encoded bytes (F-129).
func vecVersion(t testing.TB, rec format.Record) format.VersionID {
	t.Helper()
	raw, err := format.EncodeRecord(&rec)
	if err != nil {
		t.Fatal(err)
	}
	return format.VersionID(sha256.Sum256(raw))
}

// vecSegment is the segment vector: the first segment of one device, with
// two inline chunks and one record of every defined kind (section 7): a
// folder, an executable file in it whose content is the two chunks, a move
// of the file, its delete, a discard of its first version, and
// raise-min-writer, in segment.ccj. The times are asked for in record
// order, the modified time of a put before its written time, and the
// segment's time last. Draws: key_id, vault_key, device_tag, the folder's
// and the file's node ids, then the segment's salt and nonce.
func vecSegment(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "segment")
	keyID, vk, tag := src.id(), src.key(), src.id()
	folder, file := format.NodeID(src.id()), format.NodeID(src.id())
	chunks := [][]byte{
		[]byte("CloudCrypt segment vector, the first inline chunk.\n"),
		[]byte("The second inline chunk, écrit en UTF-8.\n"),
	}
	var clock vecClock
	var inline []format.InlineChunk
	var refs []format.ChunkRef
	var size uint64
	for _, c := range chunks {
		id, err := format.ChunkIDOf(&vk, c)
		if err != nil {
			t.Fatal(err)
		}
		inline = append(inline, format.InlineChunk{ID: id, Data: c})
		refs = append(refs, format.ChunkRef{Location: format.InlineHere, ChunkID: id, PlainLen: uint32(len(c))})
		size += uint64(len(c))
	}
	folderPut := format.Record{Kind: format.KindPut, NodeID: folder, Name: "segment vector folder", NodeKind: format.NodeFolder}
	folderPut.Modified = clock.next()
	folderPut.Written = clock.next()
	filePut := format.Record{Kind: format.KindPut, NodeID: file, ParentID: folder, Name: "café notes.txt",
		NodeKind: format.NodeFile, Size: size, Executable: true, Chunks: refs}
	filePut.Modified = clock.next()
	filePut.Written = clock.next()
	put := vecVersion(t, filePut)
	move := format.Record{Kind: format.KindMove, NodeID: file, Name: "moved notes.txt", Base: []format.VersionID{put}, Written: clock.next()}
	del := format.Record{Kind: format.KindDelete, NodeID: file, Base: []format.VersionID{vecVersion(t, move)}, Written: clock.next()}
	discard := format.Record{Kind: format.KindDiscard, NodeID: file, Target: put, Written: clock.next()}
	raise := format.Record{Kind: format.KindRaiseMinWriter, Level: 1}
	label := "segment vector device"
	seg := &format.Segment{DeviceTag: tag, Seq: 1, Time: clock.next(), Label: label, Inline: inline}
	out, err := format.EncodeSegment(src.Source, &vk, keyID, seg, []format.Record{folderPut, filePut, move, del, discard, raise})
	if err != nil {
		t.Fatal(err)
	}
	var in vecLines
	in.hex("vault_key", vk[:])
	in.hex("key_id", keyID[:])
	in.hex("device_tag", tag[:])
	in.hex("device_label", []byte(label))
	in.num("clock_start", uint64(vecClockStart))
	in.num("clock_step", uint64(vecClockStep))
	for i, c := range chunks {
		in.hex(vecSuffixed("chunk", i, len(chunks)), c)
	}
	return map[string][]byte{"inputs.txt": in.inputs(t), "segment.ccj": out}
}

// vecRecoveryKey is the recovery-key vector (Condition 11): the displayed
// form of a recovery key for a vault (F-137 to F-142), its four fingerprint
// characters, its check character, and the recovery slot's wrapping key for
// a slot salt (F-147), in outputs.txt. Draws: recovery_key, vault_id, salt.
func vecRecoveryKey(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "recovery-key")
	rk, vaultID, salt := src.key(), src.id(), src.salt()
	shown := format.FormatRecoveryKey(&rk, vaultID)
	parsed, err := format.ParseRecoveryKey(shown)
	if err != nil || parsed.Key != rk || !parsed.BelongsTo(vaultID) || len(shown) != format.RecoveryKeyLen+14 {
		t.Fatalf("the displayed form %q does not read back as the key of this vault: %v", shown, err)
	}
	wk, err := seal.RecoveryWrappingKey(&rk, salt[:])
	if err != nil {
		t.Fatal(err)
	}
	var in, out vecLines
	in.hex("vault_id", vaultID[:])
	in.hex("salt", salt[:])
	in.hex("recovery_key", rk[:])
	out.text("displayed", shown)
	out.text("fingerprint", shown[1:5])
	out.text("check_character", shown[len(shown)-1:])
	out.hex("wrapping_key", wk[:])
	return map[string][]byte{"inputs.txt": in.inputs(t), "outputs.txt": out.file(t)}
}

// vecAlphabet is the recovery key's character set in value order (section
// 8).
const vecAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// vecLuhn32 returns the check value of F-140 over the values vals.
func vecLuhn32(vals []int) int {
	sum, factor := 0, 2
	for i := len(vals) - 1; i >= 0; i-- {
		p := vals[i] * factor
		sum += p/32 + p%32
		factor = 3 - factor
	}
	return (32 - sum%32) % 32
}

// vecGroup writes a recovery key's 58 characters in the 15 groups of
// F-142.
func vecGroup(compact string) string {
	groups := []string{compact[:5]}
	for i := 5; i < 57; i += 4 {
		groups = append(groups, compact[i:i+4])
	}
	return strings.Join(append(groups, compact[57:]), "-")
}

// vecRecoveryKeyRefusals is the recovery-key-refusals vector: one typed
// input per refusal of F-143 to F-146, three for the three checks of
// F-144, each with the message the reference code gives (F-181), as
// message.1, message.2, … in outputs.txt. The texts are a valid key of the
// vault edited: a U (F-143); a first character 2 (F-145); one key character
// changed (F-144, check); one key character missing (F-144, length);
// padding bits that are not zero under a check character that fits (F-144,
// padding); and a valid key of another vault (F-146). Draws: vault_id, the
// recovery key, the other vault's id.
func vecRecoveryKeyRefusals(t *testing.T, _ string) map[string][]byte {
	src := vecNewSource(t, "recovery-key-refusals")
	vaultID := src.id()
	rk := src.key()
	other := src.id()
	shown := format.FormatRecoveryKey(&rk, vaultID)
	compact := strings.ReplaceAll(shown, "-", "")
	vals := make([]int, len(compact))
	for i := range compact {
		vals[i] = strings.IndexByte(vecAlphabet, compact[i])
	}
	if len(vals) != format.RecoveryKeyLen || vecLuhn32(vals[:57]) != vals[57] {
		t.Fatalf("vecLuhn32 does not reproduce the check character of %q", shown)
	}
	padded := append(vals[:56:56], vals[56]^0x01) // a low bit of the last key character (F-138)
	padded = append(padded, vecLuhn32(padded))
	var paddedText strings.Builder
	for _, v := range padded {
		paddedText.WriteByte(vecAlphabet[v])
	}
	const at = 8 // the third key character, in the second group of the displayed form
	next := vecAlphabet[(strings.IndexByte(vecAlphabet, shown[at])+1)%32]
	cases := []struct {
		text string
		want error
	}{
		{shown[:at] + "U" + shown[at+1:], format.ErrRecoveryKeyCharacters},
		{"2" + shown[1:], format.ErrRecoveryKeyNewer},
		{shown[:at] + string(next) + shown[at+1:], format.ErrRecoveryKeyTypo},
		{shown[:at] + shown[at+1:], format.ErrRecoveryKeyTypo},
		{vecGroup(paddedText.String()), format.ErrRecoveryKeyTypo},
		{format.FormatRecoveryKey(&rk, other), format.ErrRecoveryKeyOtherVault},
	}
	var in, out vecLines
	in.hex("vault_id", vaultID[:])
	for i, c := range cases {
		got := vecRefusal(t, c.text, vaultID)
		if !errors.Is(got, c.want) {
			t.Fatalf("recovery text %q gives %v, want %v", c.text, got, c.want)
		}
		in.text(vecSuffixed("recovery_text", i, len(cases)), c.text)
		out.text(vecSuffixed("message", i, len(cases)), got.Error())
	}
	return map[string][]byte{"inputs.txt": in.inputs(t), "outputs.txt": out.file(t)}
}

// vecRefusal returns the refusal the reference code gives the typed text
// for the vault vaultID, in the order of F-181: ParseRecoveryKey's, then
// the fingerprint's (F-146). It fails t on a text that is accepted.
func vecRefusal(t testing.TB, text string, vaultID [seal.IDSize]byte) error {
	t.Helper()
	rk, err := format.ParseRecoveryKey(text)
	if err == nil && !rk.BelongsTo(vaultID) {
		err = format.ErrRecoveryKeyOtherVault
	}
	for _, sentinel := range []error{format.ErrRecoveryKeyCharacters, format.ErrRecoveryKeyNewer,
		format.ErrRecoveryKeyTypo, format.ErrRecoveryKeyOtherVault} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	t.Fatalf("recovery text %q: %v, want one of the refusals of F-143 to F-146", text, err)
	return nil
}
