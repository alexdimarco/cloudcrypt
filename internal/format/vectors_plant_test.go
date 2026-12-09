// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
)

// The plaintext the vault vectors plant, for the walk of SC-21: a marker
// of at least 12 bytes in every file content, file name, folder name and
// device label they write.
const (
	vecPlantContent = "CCPLANT-file-content-M8XV"
	vecPlantFile    = "CCPLANT-file-name-W3KD"
	vecPlantFolder  = "CCPLANT-folder-name-Q7RZ"
	vecPlantLabel   = "CCPLANT-device-label-T2HN"
)

// vecPlants lists the planted markers.
var vecPlants = []string{vecPlantContent, vecPlantFile, vecPlantFolder, vecPlantLabel}

// vecPlantWindow is the length of the pieces of each marker the walk looks
// for, so a leak of part of a marker is found too.
const vecPlantWindow = 12

// vecPlantPieces returns every run of vecPlantWindow bytes of every
// marker, once each.
func vecPlantPieces() []string {
	var pieces []string
	for _, m := range vecPlants {
		for i := 0; i+vecPlantWindow <= len(m); i++ {
			if p := m[i : i+vecPlantWindow]; !slices.Contains(pieces, p) {
				pieces = append(pieces, p)
			}
		}
	}
	return pieces
}

// TestVectorsNoPlantedPlaintext walks every vault folder under
// testdata/vectors and fails if any marker the vectors planted, in file
// contents, file names, folder names and device labels, appears as raw
// bytes in the name of any file or folder or in the bytes of any file, or
// any run of 12 bytes of one does; it also looks for the raw bytes of
// every vault key, recovery key, password and device tag the vector's
// inputs.txt states, so a device tag written outside a sealed value, such
// as in a segment's header, is found (F-100). So that it cannot pass by
// having nothing to find, it also decodes each vault with the stated keys
// and fails unless every marker is in the plaintext the vault holds.
// Scenario: SC-21 (partial).
// Rules: F-093, F-100.
// Break it by: make seal.Seal store the plaintext in place of the
// ciphertext and seal.Open return it unchecked, then run make vectors.
func TestVectorsNoPlantedPlaintext(t *testing.T) {
	roots, err := filepath.Glob(filepath.Join(vecRoot, "*", "vault"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []string
	for _, root := range roots {
		vectors = append(vectors, filepath.Base(filepath.Dir(root)))
	}
	for _, name := range vecVaultNames {
		if !slices.Contains(vectors, name) {
			t.Errorf("testdata/vectors/%s/vault is missing (run make vectors)", name)
		}
	}
	for i, root := range roots {
		in := vecReadInputs(t, vectors[i])
		pieces := vecPlantPieces()
		secrets := make([][]byte, 0, len(pieces)+len(in))
		for _, p := range pieces {
			secrets = append(secrets, []byte(p))
		}
		for name := range in {
			switch {
			case strings.HasPrefix(name, "vault_key") || strings.HasPrefix(name, "recovery_key"):
				secrets = append(secrets, vecInputBytes(t, in, name, seal.KeySize))
			case strings.HasPrefix(name, "device_tag"):
				secrets = append(secrets, vecInputBytes(t, in, name, seal.IDSize))
			case strings.HasPrefix(name, "password"):
				secrets = append(secrets, vecInputBytes(t, in, name, -1))
			}
		}
		walked := 0
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, p := range pieces {
				if strings.Contains(rel, p) {
					t.Errorf("%s: the planted %q appears in the name %s", vectors[i], p, rel)
				}
			}
			if d.IsDir() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, s := range secrets {
				if bytes.Contains(b, s) {
					t.Errorf("%s: %s holds planted plaintext or a key in the clear: %q", vectors[i], rel, s)
				}
			}
			walked++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if walked == 0 {
			t.Errorf("%s: the vault folder holds no file", vectors[i])
		}
		plain := vecPlaintext(t, root, vecInputKeys(t, in))
		for _, m := range vecPlants {
			if !bytes.Contains(plain, []byte(m)) {
				t.Errorf("%s: %q is not in the vault's plaintext, so the walk could not have found it", vectors[i], m)
			}
		}
	}
}

// vecPlaintext decodes the vault folder at root with keys and returns its
// plaintext: every device label, every record's name and every chunk named
// by a chunk-list entry, each followed by a zero byte.
func vecPlaintext(t *testing.T, root string, keys map[[seal.IDSize]byte]*seal.Key) []byte {
	t.Helper()
	d, err := vecDecodeVault(root, keys)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, seg := range d.segs {
		b.WriteString(seg.Label)
		b.WriteByte(0)
		for _, rec := range seg.Records() {
			b.WriteString(rec.Name)
			b.WriteByte(0)
			for _, c := range rec.Chunks {
				plain, err := d.chunk(seg, c)
				if err != nil {
					t.Fatal(err)
				}
				b.Write(plain)
				b.WriteByte(0)
			}
		}
	}
	return b.Bytes()
}
