// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestVectorsRenamedCopyReadByContent checks, on a copy of vault-small's
// golden vault folder, that each pack and segment is named by the hash of
// its bytes and verified against that name, and that a renamed copy beside
// it, as a sync client makes ("<hash32> (conflicted copy).ccj" in the same
// shard folder), is listed, identified by the hash of its bytes as the same
// object, flagged as misnamed and opened like the original. Once the
// correctly named file's bytes change, that file is "not delivered", and
// the renamed copy still opens.
// Rules: F-012, F-013, F-014, F-017, F-018, F-019, F-021, F-161.
// Break it by: in identifyObject, return the id the name gives without
// comparing it with the hash of the bytes.
func TestVectorsRenamedCopyReadByContent(t *testing.T) {
	files, err := vecReadTree(filepath.Join(vecRoot, "vault-small", "vault"))
	if err != nil {
		t.Fatalf("%v (run make vectors)", err)
	}
	root := t.TempDir()
	for p, b := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f, err := store.OpenFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	vk := vecInputKey(t, vecReadInputs(t, "vault-small"), "vault_key")
	kinds := []struct {
		kind     store.Kind
		folder   string
		ext      string
		max      int
		identify func(string, []byte) (wire.ObjectID, bool, error)
		open     func([]byte) error
	}{
		{store.KindPack, "packs", ".ccp", format.PackMaxSize, format.IdentifyPack,
			func(b []byte) error { _, err := format.OpenPack(b, &vk); return err }},
		{store.KindSegment, "log", ".ccj", format.SegmentMaxSize, format.IdentifySegment,
			func(b []byte) error { _, err := format.OpenSegment(b, &vk); return err }},
	}
	ctx := context.Background()
	for _, k := range kinds {
		items, err := f.List(ctx, k.kind, "")
		if err != nil || len(items) == 0 {
			t.Fatalf("no file in %s/: %v", k.folder, err)
		}
		for _, it := range items {
			b, err := vecRead(f, k.kind, it.Name, k.max)
			if err != nil {
				t.Fatal(err)
			}
			rel := k.folder + "/" + it.Name
			id, misnamed, err := k.identify(rel, b)
			shard, _, _ := strings.Cut(it.Name, "/")
			if err != nil || misnamed || id != wire.ObjectIDOf(b) || it.Name != id.Shard()+"/"+id.String()+k.ext {
				t.Fatalf("%s = %v, misnamed %v, %v; want the file named by its hash", rel, id, misnamed, err)
			}

			copyName := shard + "/" + id.String() + " (conflicted copy)" + k.ext
			if err := os.WriteFile(filepath.Join(root, k.folder, filepath.FromSlash(copyName)), b, 0o644); err != nil {
				t.Fatal(err)
			}
			listed, err := f.List(ctx, k.kind, shard)
			if err != nil || !slices.ContainsFunc(listed, func(i store.Item) bool { return i.Name == copyName }) {
				t.Fatalf("the renamed copy %s is not listed: %v, %v", copyName, listed, err)
			}
			cb, err := vecRead(f, k.kind, copyName, k.max)
			if err != nil {
				t.Fatal(err)
			}
			cid, misnamed, err := k.identify(k.folder+"/"+copyName, cb)
			if err != nil || !misnamed || cid != id {
				t.Fatalf("renamed copy %s = %v, misnamed %v, %v; want the original's id %v, misnamed", copyName, cid, misnamed, err, id)
			}
			if err := k.open(cb); err != nil {
				t.Fatalf("renamed copy %s does not open: %v", copyName, err)
			}

			changed := slices.Clone(b)
			changed[len(changed)/2] ^= 0x01
			if err := os.WriteFile(filepath.Join(root, k.folder, filepath.FromSlash(it.Name)), changed, 0o644); err != nil {
				t.Fatal(err)
			}
			nb, err := vecRead(f, k.kind, it.Name, k.max)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := k.identify(rel, nb); !errors.Is(err, wire.NotDelivered) {
				t.Errorf("%s with one byte changed: %v, want not delivered (F-018)", rel, err)
			}
			if cb, err = vecRead(f, k.kind, copyName, k.max); err != nil || k.open(cb) != nil {
				t.Errorf("renamed copy %s no longer opens after the original changed: %v", copyName, err)
			}
		}
	}
}
