// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"errors"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// kfFuzzErr fails t unless err is nil or a refusal of exactly one class.
func kfFuzzErr(t *testing.T, err error) {
	t.Helper()
	var we *wire.Error
	if err != nil && (!errors.As(err, &we) || wire.ClassOf(err) == 0) {
		t.Fatalf("refusal without a class: %v", err)
	}
}

// FuzzParseKeyFile parses and range-checks any bytes as a key file, without
// deriving any key (F-074 steps 1 to 3, design D2): it never panics, every
// refusal has a class, and a file it accepts keeps its blocks inside the
// input.
// Rules: F-008, F-074, F-159, F-160, F-178.
// Break it by: in parseBlocks, drop the r.End check after the keycheck
// block.
func FuzzParseKeyFile(f *testing.F) {
	r := newKFTestReplaced(f)
	f.Add(r.first)
	f.Add(r.replacing)
	f.Add(r.replacing[:100])
	f.Add(append(bytes.Clone(r.replacing), 0))
	f.Add([]byte("CCKY"))
	f.Fuzz(func(t *testing.T, b []byte) {
		kf, err := ParseKeyFile(b, kfTestFloor)
		kfFuzzErr(t, err)
		if err != nil {
			if kf != nil {
				t.Fatal("a refusal with a partial result")
			}
			return
		}
		kfFuzzErr(t, kf.PasswordRefused())
		if kf.keycheckAt+5+len(kf.keycheck) != len(b) || !bytes.Equal(kf.raw, b) {
			t.Fatal("the keycheck block does not end the file")
		}
	})
}

// FuzzHistoryPlaintext decodes any bytes as a history plaintext (F-064,
// F-065) and checks that an accepted one encodes back to the same bytes.
// Rules: F-064, F-065, F-159, F-178.
// Break it by: in decodeHistoryPlain, skip the r.End check.
func FuzzHistoryPlaintext(f *testing.F) {
	var e HistoryEntry
	e.KeyID[0], e.KeyGen = 9, 2
	f.Add(kfTestHistoryPlain())
	f.Add(kfTestHistoryPlain(e))
	f.Add(append(kfTestHistoryPlain(e), 0))
	f.Add([]byte{0xff, 0xff})
	f.Fuzz(func(t *testing.T, pt []byte) {
		var header [seal.IDSize]byte
		header[0] = 1
		entries, err := decodeHistoryPlain(pt, header)
		kfFuzzErr(t, err)
		if err == nil && !bytes.Equal(kfTestHistoryPlain(entries...), pt) {
			t.Fatal("an accepted history plaintext does not encode back to itself")
		}
	})
}

// FuzzCutoffPlaintext decodes any bytes as a cutoff plaintext (F-066,
// F-068) and checks that an accepted one encodes back to the same bytes.
// Rules: F-066, F-068, F-159, F-178.
// Break it by: in decodeCutoffPlain, skip the r.End check.
func FuzzCutoffPlaintext(f *testing.F) {
	var id [seal.IDSize]byte
	id[0] = 3
	run := CutoffRun{Count: 1, NewestSeq: 1}
	f.Add(kfTestCutoffPlain([][seal.IDSize]byte{id}, nil))
	f.Add(kfTestCutoffPlain([][seal.IDSize]byte{id}, []CutoffRun{run}))
	f.Add(append(kfTestCutoffPlain([][seal.IDSize]byte{id}, nil), 0))
	f.Add([]byte{0, 1})
	f.Fuzz(func(t *testing.T, pt []byte) {
		retired, runs, err := decodeCutoffPlain(pt)
		kfFuzzErr(t, err)
		if err == nil && !bytes.Equal(kfTestCutoffPlain(retired, runs), pt) {
			t.Fatal("an accepted cutoff plaintext does not encode back to itself")
		}
	})
}

// FuzzKeycheckPlaintext checks any bytes as a keycheck plaintext (F-072):
// only the exact vault id and key id are accepted.
// Rules: F-072, F-073, F-159, F-178.
// Break it by: in decodeKeycheckPlain, compare only the vault id.
func FuzzKeycheckPlaintext(f *testing.F) {
	var vaultID, keyID [seal.IDSize]byte
	vaultID[0], keyID[0] = 1, 2
	want := append(vaultID[:], keyID[:]...)
	f.Add(want)
	f.Add(append(vaultID[:], vaultID[:]...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, pt []byte) {
		err := decodeKeycheckPlain(pt, vaultID, keyID)
		kfFuzzErr(t, err)
		if (err == nil) != bytes.Equal(pt, want) {
			t.Fatalf("keycheck plaintext %x: accepted = %v", pt, err == nil)
		}
	})
}
