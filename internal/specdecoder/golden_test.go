// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// goldenVaults are the vectors whose folder holds a vault folder, vault/,
// and its listing, expected.txt (section 9).
var goldenVaults = []string{"vault-small", "vault-conflict", "vault-replaced-key", "vault-merge"}

// TestGoldenVaultSmall reads the golden vault of vector vault-small with the
// recovery key of its inputs.txt, and checks that the listing of F-180
// equals the vector's expected.txt byte for byte (F-153). It fails, never
// skips, when any part of the vector is missing.
// Rules: F-012, F-045, F-048, F-129, F-153, F-180.
// Break it by: make decodeRecord hash only the record's body for the version id (F-129), so every record and field line differs from expected.txt.
func TestGoldenVaultSmall(t *testing.T) {
	checkGolden(t, "vault-small")
}

// TestGoldenVaults reads the golden vaults of vectors vault-conflict (two
// devices edited one file), vault-replaced-key (two keys, so packs and
// segments under each) and vault-merge (two devices' moves, deletes and
// discards, for the tree) the same way.
// Rules: F-042, F-180.
// Break it by: make listing number each segment's records from 1 instead of 0 (F-180).
func TestGoldenVaults(t *testing.T) {
	for _, name := range []string{"vault-conflict", "vault-replaced-key", "vault-merge"} {
		t.Run(name, func(t *testing.T) { checkGolden(t, name) })
	}
}

// TestGoldenReplacedKeyThroughHistory reads the golden vault of vector
// vault-replaced-key with only the newest key's recovery key. That key does
// not open the older key file's recovery slot, so the older key file, and
// the segments sealed under the older key, open only with the key that the
// newer key file's history block holds (F-064, F-079). TestGoldenVaults,
// given every recovery key, never needs that block. The listing must still
// equal expected.txt. That a key replacement draws a new recovery key
// (F-070) is what leaves the older key file closed to the newest one.
// Rules: F-042, F-064, F-070, F-079.
// Break it by: make authenticate put only the file's own key into ring, not its history's keys, so the older key file stays locked.
func TestGoldenReplacedKeyThroughHistory(t *testing.T) {
	g := loadGolden(t, "vault-replaced-key")
	newest, err := newestRecoveryKey(g.inputs)
	if err != nil {
		t.Fatalf("vector %s: %v", g.name, err)
	}
	v := g.decode(t, [][]byte{newest})
	if !slices.ContainsFunc(v.keyFiles, func(k *keyFile) bool { return k.openRecovery([][]byte{newest}) == nil }) {
		t.Errorf("vector %s: the newest key's recovery key opens every key file, so no key came from a history block (F-064)", g.name)
	}
}

// TestGoldenVaultsPasswordSlots opens the password slot of every key file of
// the golden vaults with the password its key has in the inputs and the
// test numbers, as a reader with the test floor does (F-150, F-153), and
// checks that the slot wraps the vault key the recovery slot wraps (F-063).
// The inputs must state the test numbers, 64 KiB, 1 pass and 1 lane.
// Rules: F-043, F-048, F-060, F-063, F-150.
// Break it by: make openPassword give argon2.IDKey the memory as its passes and the passes as its memory (F-043).
func TestGoldenVaultsPasswordSlots(t *testing.T) {
	for _, vector := range goldenVaults {
		t.Run(vector, func(t *testing.T) {
			g := loadGolden(t, vector)
			if got := g.inputs["argon2_memory_kib"] + "/" + g.inputs["argon2_passes"] + "/" + g.inputs["argon2_lanes"]; got != "64/1/1" {
				t.Fatalf("vector %s: the inputs state the Argon2id numbers %s, want 64/1/1 (F-150)", vector, got)
			}
			keys, err := recoveryKeys(g.inputs)
			if err != nil {
				t.Fatalf("vector %s: %v", vector, err)
			}
			ring, files, err := unlock(g.vault, keys)
			if err != nil {
				t.Fatalf("vector %s: the decoder refuses the key files: %v", vector, err)
			}
			for _, k := range files {
				suffix, ok := suffixOf(g.inputs, "key_id", hex.EncodeToString(k.keyID))
				password, err := hex.DecodeString(g.inputs["password"+suffix])
				if !ok || err != nil {
					t.Errorf("%s: the inputs give no password in hex for key id %x", k.name, k.keyID)
					continue
				}
				if got, err := k.openPassword(password); err != nil || !bytes.Equal(got, ring[string(k.keyID)]) {
					t.Errorf("%s: the password slot does not wrap the vault key the recovery slot wraps (F-043, F-048, F-060, F-063): %v", k.name, err)
				}
			}
		})
	}
}

// golden is one golden vault vector.
type golden struct {
	name     string
	inputs   map[string]string // inputs.txt
	expected []byte            // expected.txt
	vault    string            // the vault folder's path
}

// loadGolden reads a golden vault vector. It fails the test, never skips it,
// when any part is missing.
func loadGolden(t *testing.T, vector string) golden {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata", "vectors", vector)
	g := golden{name: vector, vault: filepath.Join(dir, "vault")}
	var err error
	if g.inputs, err = readInputs(filepath.Join(dir, "inputs.txt")); err == nil {
		g.expected, err = os.ReadFile(filepath.Join(dir, "expected.txt"))
	}
	if err == nil {
		_, err = os.Stat(g.vault)
	}
	if err != nil {
		t.Fatalf("vector %s is missing or unreadable: %v", vector, err)
	}
	return g
}

// decodeGolden reads a golden vault vector and decodes its vault with the
// recovery keys of its inputs.
func decodeGolden(t *testing.T, vector string) (golden, *vault) {
	t.Helper()
	g := loadGolden(t, vector)
	keys, err := recoveryKeys(g.inputs)
	if err != nil {
		t.Fatalf("vector %s: %v", vector, err)
	}
	v, err := decodeVault(g.vault, keys)
	if err != nil {
		t.Fatalf("vector %s: the decoder refuses the vault: %v", vector, err)
	}
	return g, v
}

// checkGolden decodes the vault of one golden vector with the recovery keys
// of its inputs.txt and compares the listing with its expected.txt.
func checkGolden(t *testing.T, vector string) {
	t.Helper()
	g := loadGolden(t, vector)
	keys, err := recoveryKeys(g.inputs)
	if err != nil {
		t.Fatalf("vector %s: %v", vector, err)
	}
	g.decode(t, keys)
}

// decode decodes the golden vault with the recovery keys and reports any
// difference between its listing and expected.txt.
func (g golden) decode(t *testing.T, recoveryKeys [][]byte) *vault {
	t.Helper()
	v, err := decodeVault(g.vault, recoveryKeys)
	var got []byte
	if err == nil {
		got, err = listing(v.segs, v.packs)
	}
	if err != nil {
		t.Fatalf("vector %s: the decoder refuses the vault: %v", g.name, err)
	}
	counts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSuffix(string(got), "\n"), "\n") {
		kind, _, _ := strings.Cut(line, " ")
		counts[kind]++
	}
	t.Logf("vector %s: the decoder lists %d segments, %d records, %d fields and %d chunks",
		g.name, counts["segment"], counts["record"], counts["field"], counts["chunk"])
	if !bytes.Equal(got, g.expected) {
		t.Errorf("vector %s: the listing differs from expected.txt (- expected, + decoded):\n%s", g.name, lineDiff(g.expected, got))
	}
	return v
}

// readInputs reads a vector's inputs.txt, one "name = value" line per input
// (F-149). Spaces around the name and the value are not part of them.
func readInputs(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	inputs := map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if _, dup := inputs[name]; !ok || name == "" || dup {
			return nil, fmt.Errorf("%s, line %d: not a name = value line with a new name", path, i+1)
		}
		inputs[name] = value
	}
	return inputs, nil
}

// suffixes returns the values of the input name, alone or with a suffix .1,
// .2 and so on (section 9), by suffix: "" for the name alone.
func suffixes(inputs map[string]string, name string) map[string]string {
	values := map[string]string{}
	for key, value := range inputs {
		if key == name {
			values[""] = value
		} else if n, ok := strings.CutPrefix(key, name+"."); ok {
			values["."+n] = value
		}
	}
	return values
}

// suffixOf returns the suffix under which the input name has value.
func suffixOf(inputs map[string]string, name, value string) (string, bool) {
	for suffix, v := range suffixes(inputs, name) {
		if v == value {
			return suffix, true
		}
	}
	return "", false
}

// recoveryKeys returns every recovery key the inputs give: recovery_key, or
// recovery_key.1, recovery_key.2 and so on in a vector with several (F-149),
// each 32 bytes of lower-case hex.
func recoveryKeys(inputs map[string]string) ([][]byte, error) {
	var names []string
	for name := range inputs {
		if name == "recovery_key" || strings.HasPrefix(name, "recovery_key.") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var keys [][]byte
	for _, name := range names {
		key, err := hex.DecodeString(inputs[name])
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("inputs.txt: %s is not 32 bytes of hex", name)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("inputs.txt gives no recovery_key")
	}
	return keys, nil
}

// newestRecoveryKey returns the recovery key of the key with the highest
// key generation in the inputs, the first suffix of equal ones.
func newestRecoveryKey(inputs map[string]string) ([]byte, error) {
	gens := suffixes(inputs, "key_generation")
	best, newest := "", -1
	for _, suffix := range slices.Sorted(maps.Keys(gens)) {
		gen, err := strconv.Atoi(gens[suffix])
		if err != nil {
			return nil, fmt.Errorf("inputs.txt: key_generation%s is not a number", suffix)
		}
		if gen > newest {
			best, newest = suffix, gen
		}
	}
	key, err := hex.DecodeString(inputs["recovery_key"+best])
	if newest < 0 || err != nil || len(key) != 32 {
		return nil, fmt.Errorf("inputs.txt: no recovery_key%s of 32 bytes for the newest key", best)
	}
	return key, nil
}

// lineDiff shows the lines only one listing has, at most 40 of them, each
// cut to 160 characters.
func lineDiff(want, got []byte) string {
	split := func(b []byte) []string { return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") }
	w, g := split(want), split(got)
	var out []string
	only := func(mark string, from, other []string) {
		in := map[string]bool{}
		for _, line := range other {
			in[line] = true
		}
		for _, line := range from {
			if !in[line] {
				if len(line) > 160 {
					line = line[:160] + "..."
				}
				out = append(out, mark+line)
			}
		}
	}
	only("- ", w, g)
	only("+ ", g, w)
	if len(out) == 0 {
		return "the same lines in other bytes: their order, a repeated line or the final line feed"
	}
	if len(out) > 40 {
		out = append(out[:40], fmt.Sprintf("... and %d more", len(out)-40))
	}
	return strings.Join(out, "\n")
}
