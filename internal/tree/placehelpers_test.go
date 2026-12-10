// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// Helpers for the tests of M2 design 3.3 steps 7 to 9 and the queries that
// show them.

// hexN returns the first n lower-case hex characters of node id n, as a
// collision suffix writes them (F-209).
func hexN(id format.NodeID, n int) string { return hex.EncodeToString(id[:])[:n] }

// pathOf returns where node n shows, in plain names, such as "/A/g.txt" or
// "/Recovered/x"; "-" when it is not shown. It walks up through Node, so it
// checks that every folder on the way shows too.
func pathOf(t *testing.T, s *Snapshot, n format.NodeID) string {
	t.Helper()
	v, ok := s.Node(n)
	if !ok || !v.Shown {
		return "-"
	}
	parts := []string{v.RenderedName}
	for range 1000 {
		if v.InRecovered {
			name, shown := s.RecoveredName()
			if !shown {
				t.Fatalf("node %x shows in Recovered, which RecoveredName says is not shown", n[:2])
			}
			parts = append(parts, name)
			break
		}
		if v.RenderedParent == root {
			break
		}
		p := v.RenderedParent
		if v, ok = s.Node(p); !ok || !v.Shown || v.Kind != format.NodeFolder {
			t.Fatalf("node %x shows in %x, which is not a shown folder: %+v", n[:2], p[:2], v)
		}
		parts = append(parts, v.RenderedName)
	}
	slices.Reverse(parts)
	return "/" + strings.Join(parts, "/")
}

// wantPath fails the test unless node n shows at want, as pathOf writes it.
func wantPath(t *testing.T, s *Snapshot, n format.NodeID, want string) {
	t.Helper()
	if got := pathOf(t, s, n); got != want {
		t.Errorf("node %x shows at %q, want %q", n[:2], got, want)
	}
}

// wantState fails the test unless node n's state is want.
func wantState(t *testing.T, s *Snapshot, n format.NodeID, want State) {
	t.Helper()
	v, ok := s.Node(n)
	if !ok {
		t.Errorf("node %x: not found, want state %d", n[:2], want)
		return
	}
	if v.State != want {
		t.Errorf("node %x: state %d, want %d", n[:2], v.State, want)
	}
}

// wantWaits fails the test unless node n waits for data under an orphan
// root whose missing parent id is missing.
func wantWaits(t *testing.T, s *Snapshot, n, missing format.NodeID) {
	t.Helper()
	v := node(t, s, n)
	if v.Shown || !v.Waiting || v.Missing != missing {
		t.Errorf("node %x: shown %v, waiting %v, missing %x; want waiting for %x", n[:2], v.Shown, v.Waiting, v.Missing[:2], missing[:2])
	}
}

// canonical returns s's tree listing (F-211).
func canonical(t *testing.T, s *Snapshot) string {
	t.Helper()
	var b bytes.Buffer
	if err := s.Canonical(&b); err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	return b.String()
}

// buildReleased makes the fresh merge of entries with the release set
// release, failing the test on any error.
func buildReleased(t *testing.T, release []format.NodeID, entries ...Entry) *Snapshot {
	t.Helper()
	b := NewBuilder(newMemStore())
	if err := b.Add(entries); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rel := make(map[format.NodeID]bool)
	for _, n := range release {
		rel[n] = true
	}
	s, err := b.Finish(nil, rel)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return s
}

// buildEachReleased is buildEach with the release set release.
func buildEachReleased(t *testing.T, release []format.NodeID, entries []Entry, check func(t *testing.T, s *Snapshot)) {
	t.Helper()
	rel := make(map[format.NodeID]bool)
	for _, n := range release {
		rel[n] = true
	}
	for name, calls := range orders(entries) {
		t.Run(name, func(t *testing.T) {
			b := NewBuilder(newMemStore())
			if name == "tiny buffers" {
				b.limit = 1
			}
			for _, call := range calls {
				if err := b.Add(call); err != nil {
					t.Fatalf("Add: %v", err)
				}
			}
			s, err := b.Finish(nil, rel)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			check(t, s)
		})
	}
}

// conflictOf returns Conflicts' entry for node n, failing the test when it
// has none.
func conflictOf(t *testing.T, s *Snapshot, n format.NodeID) Conflict {
	t.Helper()
	for _, c := range s.Conflicts() {
		if c.Node == n {
			return c
		}
	}
	t.Fatalf("node %x: no conflict heads", n[:2])
	return Conflict{}
}
