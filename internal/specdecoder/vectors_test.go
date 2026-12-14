// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

// TestGoldenOtherVectors recomputes the ten vectors of section 9 that are
// not vaults from their inputs.txt alone, as the specification describes
// each output, and fails on any difference (F-149, F-151): the nine HKDF
// keys in F-041's order (F-040, F-041); the chunk id (F-045); the password
// wrapping key with the test numbers (F-043, F-150); the password slot,
// whose salt is its own and which opens under the stated header (F-048,
// F-060, F-063); each key file, whose header holds the stated ids and
// numbers and whose two slots give the stated vault key (F-061, F-147),
// with the replacing key file's history and cutoff block (F-064, F-070);
// the pack and the segment, opened with the stated key, holding the stated
// chunks, device tag and label and only times on the stated clock, in the
// order of F-179; the recovery key's displayed form, fingerprint, check
// character and wrapping key (F-137 to F-142); and the message of each
// typed refusal (F-143 to F-146, F-181).
// Rules: F-040, F-041, F-043, F-045, F-060, F-061, F-063, F-064, F-070, F-137, F-138, F-139, F-140, F-142, F-143, F-144, F-145, F-146, F-147, F-149, F-150, F-151, F-179, F-181.
// Break it by: in displayKey, start the factor of F-140's sum at 1 instead
// of 2, so the check character differs.
func TestGoldenOtherVectors(t *testing.T) {
	t.Run("hkdf", func(t *testing.T) {
		in := vecInputs(t, "hkdf")
		vaultKey, salt, recoveryKey := vecHex(t, in, "vault_key"), vecHex(t, in, "salt"), vecHex(t, in, "recovery_key")
		var got []string
		for _, label := range []string{labelPack, labelFooter, labelLog, labelHistory, labelKeycheck, labelCutoff, labelChunkID, labelRecovery, "cc0/snap"} {
			secret, s := vaultKey, salt
			switch label {
			case labelChunkID:
				s = nil // F-041: the chunk-id key has no salt
			case labelRecovery:
				secret = recoveryKey
			}
			key, err := hkdf.Key(sha256.New, secret, s, label, 32)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, label+" = "+hex.EncodeToString(key))
		}
		if want := vecLinesOf(t, "hkdf", "keys.txt"); !slices.Equal(got, want) {
			t.Errorf("keys.txt:\n%s\nwant, computed from the inputs:\n%s", strings.Join(want, "\n"), strings.Join(got, "\n"))
		}
	})

	t.Run("chunk-id", func(t *testing.T) {
		in := vecInputs(t, "chunk-id")
		id, err := chunkID(vecHex(t, in, "vault_key"), vecHex(t, in, "chunk"))
		if err != nil {
			t.Fatal(err)
		}
		vecSame(t, "chunk_id", vecOutputs(t, "chunk-id")["chunk_id"], hex.EncodeToString(id))
	})

	t.Run("argon2id", func(t *testing.T) {
		in := vecInputs(t, "argon2id")
		key := argon2.IDKey(vecHex(t, in, "password"), vecHex(t, in, "salt"), vecTestNumbers(t, in, 1), vecTestNumbers(t, in, 0), uint8(vecTestNumbers(t, in, 2)), 32)
		vecSame(t, "password_wrapping_key", vecOutputs(t, "argon2id")["password_wrapping_key"], hex.EncodeToString(key))
	})

	t.Run("slot", func(t *testing.T) {
		in := vecInputs(t, "slot")
		slot := vecFile(t, "slot", "slot.bin")
		header := vecHex(t, in, "header")
		if len(slot) != 88 || !bytes.Equal(slot[:16], vecHex(t, in, "salt")) {
			t.Fatalf("slot.bin: %d bytes beginning %x; want 88 bytes beginning with the stated salt (F-060)", len(slot), slot[:min(16, len(slot))])
		}
		if len(header) < 83 || binary.BigEndian.Uint32(header[74:]) != vecTestNumbers(t, in, 0) ||
			binary.BigEndian.Uint32(header[78:]) != vecTestNumbers(t, in, 1) || uint32(header[82]) != vecTestNumbers(t, in, 2) {
			t.Fatalf("the stated header does not hold the stated Argon2id numbers (F-051)")
		}
		key := argon2.IDKey(vecHex(t, in, "password"), slot[:16], vecTestNumbers(t, in, 1), vecTestNumbers(t, in, 0), uint8(vecTestNumbers(t, in, 2)), 32)
		plain, err := openWith(key, slot[16:], cat([]byte(adPassword), sum(header)))
		if err != nil || !bytes.Equal(plain, vecHex(t, in, "vault_key")) {
			t.Errorf("the slot does not wrap the stated vault key under the stated password and header: %v", err)
		}
	})

	t.Run("key files", func(t *testing.T) {
		for _, c := range []struct{ vector, file, suffix string }{
			{"key-file", "key-file.cck", ""},
			{"key-file-cutoff", "key-file.1.cck", ".1"},
			{"key-file-cutoff", "key-file.2.cck", ".2"},
		} {
			in := vecInputs(t, c.vector)
			k, err := parseKeyFile(vecFile(t, c.vector, c.file))
			if err != nil {
				t.Fatalf("%s: %v", c.file, err)
			}
			for name, got := range map[string]string{
				"vault_id": hex.EncodeToString(k.vaultID), "key_id" + c.suffix: hex.EncodeToString(k.keyID),
				"key_generation" + c.suffix: strconv.FormatUint(k.keyGen, 10), "file_gen" + c.suffix: strconv.FormatUint(k.fileGen, 10),
			} {
				vecSame(t, c.file+" "+name, in[name], got)
			}
			vaultKey := vecHex(t, in, "vault_key"+c.suffix)
			if got := k.openRecovery([][]byte{vecHex(t, in, "recovery_key"+c.suffix)}); !bytes.Equal(got, vaultKey) {
				t.Errorf("%s: the stated recovery key does not give the stated vault key (F-061, F-147)", c.file)
			}
			if got, err := k.openPassword(vecHex(t, in, "password"+c.suffix)); err != nil || !bytes.Equal(got, vaultKey) {
				t.Errorf("%s: the stated password does not give the stated vault key: %v (F-043, F-060)", c.file, err)
			}
			ring := map[string][]byte{}
			if err := k.authenticate(vaultKey, ring); err != nil {
				t.Fatalf("%s: %v", c.file, err)
			}
			if c.suffix != ".2" {
				continue
			}
			oldID := string(vecHex(t, in, "key_id.1"))
			if !bytes.Equal(ring[oldID], vecHex(t, in, "vault_key.1")) || strconv.FormatUint(k.gens[oldID], 10) != in["key_generation.1"] {
				t.Errorf("%s: its history block does not hold the first key with its key generation (F-064)", c.file)
			}
			if len(k.blocks) != 1 || !bytes.Equal(k.blocks[0].sealing, k.keyID) || len(k.blocks[0].retired) != 1 ||
				string(k.blocks[0].retired[0]) != oldID || len(k.blocks[0].runs) != 0 {
				t.Errorf("%s: want one cutoff block, sealed under the new key, that retires the first key with no run (F-070)", c.file)
			}
		}
	})

	t.Run("pack", func(t *testing.T) {
		in := vecInputs(t, "pack")
		vaultKey := vecHex(t, in, "vault_key")
		chunks, err := decodePack(vecFile(t, "pack", "pack.ccp"), map[string][]byte{string(vecHex(t, in, "key_id")): vaultKey})
		if err != nil {
			t.Fatal(err)
		}
		stated := vecChunks(t, in)
		if len(chunks) != len(stated) {
			t.Errorf("the pack holds %d chunks, the inputs state %d", len(chunks), len(stated))
		}
		for i, c := range stated {
			id, err := chunkID(vaultKey, c)
			if got, ok := chunks[string(id)]; err != nil || !ok || !bytes.Equal(got.digest, sum(c)) {
				t.Errorf("chunk.%d is not in the pack under its chunk id (F-045, F-088)", i+1)
			}
		}
	})

	t.Run("segment", func(t *testing.T) {
		in := vecInputs(t, "segment")
		vaultKey := vecHex(t, in, "vault_key")
		s, err := decodeSegment(vecFile(t, "segment", "segment.ccj"), map[string][]byte{string(vecHex(t, in, "key_id")): vaultKey})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s.tag, vecHex(t, in, "device_tag")) || !bytes.Equal(s.label, vecHex(t, in, "device_label")) {
			t.Errorf("the segment's device tag %x or label %q is not the stated one", s.tag, s.label)
		}
		stated := vecChunks(t, in)
		if len(s.inline) != len(stated) {
			t.Errorf("the segment holds %d inline chunks, the inputs state %d", len(s.inline), len(stated))
		}
		for i, c := range stated {
			id, err := chunkID(vaultKey, c)
			if err != nil || !bytes.Equal(s.inline[string(id)], c) {
				t.Errorf("chunk.%d is not inline in the segment under its chunk id (F-110, F-111)", i+1)
			}
		}
		// F-179: the n-th time the reference code asks for is clock_start +
		// n × clock_step: each record's modified time, then its written
		// time, in record order, then the segment's time.
		start, step := vecNumber(t, in, "clock_start"), vecNumber(t, in, "clock_step")
		var times []int64
		var kinds []byte
		for _, r := range s.records {
			kinds = append(kinds, r.kind)
			for _, f := range r.fields {
				if f.tag == 0x06 || f.tag == 0x0a {
					times = append(times, int64(binary.BigEndian.Uint64(f.value)))
				}
			}
		}
		times = append(times, s.time)
		for n, got := range times {
			if want := start + int64(n)*step; got != want {
				t.Errorf("time %d of the segment is %d, want clock_start + %d × clock_step = %d (F-179)", n, got, n, want)
			}
		}
		for _, k := range []byte{0x01, 0x02, 0x03, 0x04, 0x85} {
			if !slices.Contains(kinds, k) {
				t.Errorf("the segment holds no record of the defined kind %02x", k)
			}
		}
	})

	t.Run("recovery-key", func(t *testing.T) {
		in := vecInputs(t, "recovery-key")
		out := vecOutputs(t, "recovery-key")
		displayed, fingerprint, check := displayKey(vecHex(t, in, "vault_id"), vecHex(t, in, "recovery_key"))
		vecSame(t, "displayed", out["displayed"], displayed)
		vecSame(t, "fingerprint", out["fingerprint"], fingerprint)
		vecSame(t, "check_character", out["check_character"], check)
		key, err := hkdf.Key(sha256.New, vecHex(t, in, "recovery_key"), vecHex(t, in, "salt"), labelRecovery, 32)
		if err != nil {
			t.Fatal(err)
		}
		vecSame(t, "wrapping_key", out["wrapping_key"], hex.EncodeToString(key))
	})

	t.Run("recovery-key-refusals", func(t *testing.T) {
		in := vecInputs(t, "recovery-key-refusals")
		out := vecOutputs(t, "recovery-key-refusals")
		vaultID := vecHex(t, in, "vault_id")
		texts := suffixes(in, "recovery_text")
		if len(texts) != 6 || len(out) != 6 {
			t.Fatalf("%d typed inputs and %d messages, want 6 of each", len(texts), len(out))
		}
		messages := map[string]bool{}
		for suffix, text := range texts {
			got := typedKeyMessage(text, vaultID)
			vecSame(t, "message"+suffix, out["message"+suffix], got)
			messages[got] = true
		}
		if len(messages) != 4 {
			t.Errorf("the six refusals give %d different messages, want each of the four of F-143 to F-146", len(messages))
		}
	})
}

// vecDir is the folder of the golden vectors, seen from this package's
// folder.
var vecDir = filepath.Join("..", "..", "testdata", "vectors")

// vecInputs reads a vector's inputs.txt.
func vecInputs(t *testing.T, vector string) map[string]string {
	t.Helper()
	in, err := readInputs(filepath.Join(vecDir, vector, "inputs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// vecOutputs reads a vector's outputs.txt, in the form of inputs.txt.
func vecOutputs(t *testing.T, vector string) map[string]string {
	t.Helper()
	out, err := readInputs(filepath.Join(vecDir, vector, "outputs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// vecFile reads a vector's output file.
func vecFile(t *testing.T, vector, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vecDir, vector, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vecLinesOf returns a vector's text file as its lines, in order, without
// their line feeds.
func vecLinesOf(t *testing.T, vector, name string) []string {
	t.Helper()
	text := string(vecFile(t, vector, name))
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("%s/%s does not end with a line feed (F-149)", vector, name)
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// vecHex returns the input name as the bytes its lower-case hex gives.
func vecHex(t *testing.T, in map[string]string, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(in[name])
	if err != nil || in[name] == "" || in[name] != strings.ToLower(in[name]) {
		t.Fatalf("input %s = %q is not lower-case hex", name, in[name])
	}
	return b
}

// vecNumber returns the input name as a decimal number.
func vecNumber(t *testing.T, in map[string]string, name string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(in[name], 10, 64)
	if err != nil {
		t.Fatalf("input %s = %q is not a decimal number", name, in[name])
	}
	return n
}

// vecTestNumbers returns the stated Argon2id memory in KiB (i = 0), passes
// (1) or lanes (2), each of which must be the test number of F-150.
func vecTestNumbers(t *testing.T, in map[string]string, i int) uint32 {
	t.Helper()
	name := []string{"argon2_memory_kib", "argon2_passes", "argon2_lanes"}[i]
	want := []int64{64, 1, 1}[i]
	if got := vecNumber(t, in, name); got != want {
		t.Fatalf("input %s = %d, want the test number %d (F-150)", name, got, want)
	}
	return uint32(want)
}

// vecChunks returns the inputs chunk.1, chunk.2 and so on, in order.
func vecChunks(t *testing.T, in map[string]string) [][]byte {
	t.Helper()
	var chunks [][]byte
	for i := 1; in["chunk."+strconv.Itoa(i)] != ""; i++ {
		chunks = append(chunks, vecHex(t, in, "chunk."+strconv.Itoa(i)))
	}
	if len(chunks) == 0 {
		t.Fatal("the inputs state no chunk")
	}
	return chunks
}

// vecSame fails t when an output differs from what the inputs give.
func vecSame(t *testing.T, what, stored, computed string) {
	t.Helper()
	if stored != computed {
		t.Errorf("%s: the vector stores %q, the inputs give %q", what, stored, computed)
	}
}

// alphabet is the character set of section 8, in value order.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// bits5 cuts b, most significant bit first and padded with zero bits, into
// n values of 5 bits (F-138, F-139).
func bits5(b []byte, n int) []int {
	var out []int
	for g := range n {
		v := 0
		for j := range 5 {
			bit, x := g*5+j, 0
			if bit/8 < len(b) {
				x = int(b[bit/8]>>(7-bit%8)) & 1
			}
			v = v<<1 | x
		}
		out = append(out, v)
	}
	return out
}

// luhnSum is the sum of F-140 and F-141: from the rightmost value leftward,
// each value times a factor that starts at first and alternates between 2
// and 1, each product reduced to (product div 32) + (product mod 32).
func luhnSum(values []int, first int) int {
	s, f := 0, first
	for i := len(values) - 1; i >= 0; i-- {
		p := values[i] * f
		s += p/32 + p%32
		f = 3 - f
	}
	return s
}

// displayKey returns the displayed form of a recovery key for a vault
// (F-137 to F-142), its fingerprint characters and its check character.
func displayKey(vaultID, key []byte) (displayed, fingerprint, check string) {
	values := append([]int{1}, bits5(vaultID, 4)...)
	values = append(values, bits5(key, 52)...)
	values = append(values, (32-luhnSum(values, 2)%32)%32)
	chars := make([]byte, len(values))
	for i, v := range values {
		chars[i] = alphabet[v]
	}
	s := string(chars)
	groups := []string{s[:5]}
	for i := 5; i < 57; i += 4 {
		groups = append(groups, s[i:i+4])
	}
	groups = append(groups, s[57:])
	return strings.Join(groups, "-"), s[1:5], s[57:]
}

// typedKeyMessage reads a typed recovery key for the vault vaultID and
// returns the message of the first check of F-181 that fails, or "" when
// every check passes.
func typedKeyMessage(text string, vaultID []byte) string {
	var values []int
	for _, r := range text {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'O', 'o':
			r = '0'
		case 'I', 'i', 'L', 'l':
			r = '1'
		}
		if 'a' <= r && r <= 'z' {
			r -= 'a' - 'A'
		}
		i := strings.IndexRune(alphabet, r)
		if i < 0 {
			return "This is not a CloudCrypt recovery key." // F-143
		}
		values = append(values, i)
	}
	if len(values) > 0 && values[0] != 1 {
		return "This recovery key was made by a newer CloudCrypt." // F-145
	}
	if len(values) != 58 || luhnSum(values, 1)%32 != 0 || values[56]&0xf != 0 {
		return "This recovery key has a typing mistake; check it and try again." // F-144
	}
	if !slices.Equal(values[1:5], bits5(vaultID, 4)) {
		return "This recovery key belongs to a different vault." // F-146
	}
	return ""
}
