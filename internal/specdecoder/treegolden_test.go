// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGoldenVaultTrees decodes each golden vault with the recovery keys of
// its inputs.txt, merges the records of every segment into the tree of
// section 7, with no refused version and no orphan root released, and
// checks that the tree listing equals the vector's expected-tree.txt byte
// for byte (F-211). It fails, never skips, when expected-tree.txt is
// missing, naming the file.
// Rules: F-211.
// Break it by: in tree_test.go, make listing write "-" for the kind of a
// node that is not live, so vault-small's deleted file differs.
func TestGoldenVaultTrees(t *testing.T) {
	for _, vector := range goldenVaults {
		t.Run(vector, func(t *testing.T) {
			_, v := decodeGolden(t, vector)
			path := filepath.Join(vecDir, vector, "expected-tree.txt")
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("vector %s has no tree listing to compare with (F-211): %v", vector, err)
			}
			got, err := vaultTree(v)
			if err != nil {
				t.Fatalf("vector %s: the decoder's merge refuses the records: %v", vector, err)
			}
			counts := map[string]int{}
			for _, line := range strings.Split(strings.TrimSuffix(string(got), "\n"), "\n") {
				kind, _, _ := strings.Cut(line, " ")
				counts[kind]++
			}
			t.Logf("vector %s: the decoder's tree lists %d nodes and %d conflict heads", vector, counts["node"], counts["conflict"])
			if !bytes.Equal(got, want) {
				t.Errorf("vector %s: the tree listing differs from expected-tree.txt (- expected, + decoded):\n%s", vector, lineDiff(want, got))
			}
		})
	}
}
