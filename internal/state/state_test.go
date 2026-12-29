// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/platform"
)

// testVault is the vault id of every test's state folder.
var testVault = [16]byte{0x0c, 0xc5, 0x7a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}

// fill16 and fill32 return ids and hashes whose bytes count up from b, so
// every field of a sample differs from every other and from zero.
func fill16(b byte) (v [16]byte) {
	for i := range v {
		v[i] = b + byte(i)
	}
	return v
}

func fill32(b byte) (v [32]byte) {
	for i := range v {
		v[i] = b + byte(i)
	}
	return v
}

// hashIn returns a SHA-256-sized value whose object id falls in seen shard
// shard.
func hashIn(shard, b byte) [32]byte {
	v := fill32(b)
	v[0] = shard
	return v
}

// allocatedBy returns how many bytes fn allocated on the heap. It is the
// idea of internal/format's helper of the same name, repeated here, since a
// test file of another package cannot be imported.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// fuzzAllocSlack is how many bytes a decode may allocate beyond its bound:
// room for error values, buffers of a fixed size and the runtime's noise,
// as in internal/format.
const fuzzAllocSlack = 1 << 20

// openTest opens the state folder of testVault in a new temporary root.
func openTest(t *testing.T) (*Dir, string) {
	t.Helper()
	root := t.TempDir()
	return reopen(t, root), root
}

// reopen opens the state folder of testVault under root again, as a new
// session would.
func reopen(t *testing.T, root string) *Dir {
	t.Helper()
	d, err := Open(root, testVault)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// vaultPath returns the state folder of testVault under root.
func vaultPath(root string) string {
	return filepath.Join(root, "vaults", hex.EncodeToString(testVault[:]))
}

// statePath returns the path of the state file name under root.
func statePath(root, name string) string {
	return filepath.Join(vaultPath(root), filepath.FromSlash(name))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// damage flips the last byte of a file, which is in its SHA-256, so only
// the hash check can tell.
func damage(t *testing.T, path string) {
	t.Helper()
	b := readFile(t, path)
	b[len(b)-1] ^= 0xff
	writeFile(t, path, b)
}

// withSchema returns a copy of the state file data with its schema
// version set to v and its hash computed again, so the file's framing and
// hash check out.
func withSchema(data []byte, v uint16) []byte {
	b := bytes.Clone(data)
	b[4], b[5] = byte(v>>8), byte(v)
	sum := sha256.Sum256(b[:len(b)-hashSize])
	copy(b[len(b)-hashSize:], sum[:])
	return b
}

const (
	testShard = 0x3c
	testOwnN  = 2
)

var (
	testTag      = fill16(0x71)
	ownFactsID   = fill16(0xab)
	otherFactsID = fill16(0xcd)
)

// The samples set every field to a value other than zero in at least one
// item, so a codec that drops or mixes up a field fails the round trip.

func sampleAnchors() *Anchors {
	return &Anchors{
		VaultID: testVault, MarkFileGen: 7, MarkKeyGen: 3,
		Entries: []KeyFileEntry{
			{
				SHA256: fill32(0xa1), FileGen: 7, KeyID: fill16(0x11), KeyGen: 3, MinWriter: 1,
				History: [][16]byte{fill16(0x12), fill16(0x13)},
				Cutoffs: []Cutoff{{
					BodyHash: fill32(0xb1), SealingKeyID: fill16(0x12), Retired: [][16]byte{fill16(0x13)},
					Runs:               []Run{{Tag: fill16(0x21), Count: 2, NewestSeq: 9, NewestHash: fill32(0xc1)}},
					RecordedDuringHold: true,
				}},
				FirstAuthenticated: 1_700_000_000_000_000_001, AcceptedGone: true,
			},
			{SHA256: fill32(0xa2), FileGen: 6, KeyID: fill16(0x12), KeyGen: 2, MinWriter: 1, FirstAuthenticated: 5},
		},
		Superseded: [][16]byte{fill16(0x13)},
		Retired:    [][16]byte{fill16(0x13), fill16(0x14)},
		SetAside: []SetAside{
			{ObjectID: objectIDOf(fill32(0xd1)), SHA256: fill32(0xd1), Reason: 2, Date: 42},
			{ObjectID: fill16(0xd2), Reason: 1, Date: 43, AbsentWhenSetAside: true},
		},
		Hold: &Hold{Since: 44, Triggers: []HoldTrigger{{ObjectID: fill16(0xd2)}, {ObjectID: objectIDOf(fill32(0xd3)), SHA256: fill32(0xd3)}}},
	}
}

func sampleKeyFiles() *KeyFiles {
	return &KeyFiles{Files: [][]byte{[]byte("CCKY: the first key file's bytes"), bytes.Repeat([]byte{0x5a}, 300)}}
}

func sampleSeenShard() *SeenShard {
	return &SeenShard{Entries: []SeenEntry{
		{SHA256: hashIn(testShard, 0x40), Size: 1234, ModTime: 1_700_000_300_000_000_007, Name: "3c/3c4142.ccj", Tag: fill16(0x21), Seq: 5, Prev: fill32(0x50), KeyID: fill16(0x11), Gone: true},
		{SHA256: hashIn(testShard, 0x60), Size: 99, ModTime: -1, Name: "3c/copy (conflict).ccj", Tag: fill16(0x22), Seq: 1, KeyID: fill16(0x11)},
	}}
}

func sampleSeenTags() *SeenTags {
	return &SeenTags{Tags: []SeenTag{
		{Tag: fill16(0x21), HighestSeq: 5, HighestHash: hashIn(testShard, 0x40), HighestNamed: 6},
		{Tag: fill16(0x22), HighestSeq: 1, HighestHash: hashIn(testShard, 0x60)},
	}}
}

func sampleOwnChain() *OwnChain {
	return &OwnChain{Tag: testTag, NextSeq: 515, Prev: fill32(0x81), OldTags: [][16]byte{fill16(0x72), fill16(0x73)}}
}

func sampleOwnShard() *OwnShard {
	return &OwnShard{Lines: []OwnLine{
		{Seq: 513, SHA256: fill32(0x81), KeyID: fill16(0x11), State: OwnPublished},
		{Seq: 514, SHA256: fill32(0x82), KeyID: fill16(0x11), State: OwnAbandoned},
		{Seq: 514, SHA256: fill32(0x83), KeyID: fill16(0x11), State: OwnPending},
	}}
}

func sampleRefused() *Refused {
	return &Refused{Segments: []RefusedSegment{
		{
			SHA256: fill32(0x91), KeyID: fill16(0x12), Tag: fill16(0x23), Seq: 7, Prev: fill32(0x92),
			Label: "desk ☕", Time: 1_700_000_000_123_456_789, Own: true, WhenRefused: 1_700_000_100_000_000_000,
			Acknowledged: true, Waiting: true, MergedBefore: true, VersionsKnown: true,
			Versions: []RefusedVersion{{Version: fill32(0x93), Node: fill16(0x31), Kind: 0x03, BaseKnown: true, Base: [][32]byte{fill32(0x94), fill32(0x95)}, Bytes: []byte{0x03, 0x05, 1, 2, 3, 4, 5}}},
		},
		{
			SHA256: fill32(0x96), KeyID: fill16(0x12), Tag: fill16(0x24), Seq: 3, Label: "phone", Time: 5, WhenRefused: 6, VersionsKnown: true,
			Versions: []RefusedVersion{
				// A first put, its bases known to be none.
				{Version: fill32(0x97), Node: fill16(0x32), Kind: 0x01, BaseKnown: true, ChunksKnown: true, Chunks: []ChunkFact{{ChunkID: fill32(0x98), PlainLen: 4096}}},
				// A put whose bases and chunk list are unknown.
				{Version: fill32(0x99), Node: fill16(0x33), Kind: 0x01},
			},
		},
		// A segment recorded past the budget of refused: its segment-level
		// facts only, its versions unknown.
		{SHA256: fill32(0x9a), KeyID: fill16(0x12), Tag: fill16(0x25), Seq: 4, Prev: fill32(0x9b), Label: "tablet", Time: 7, WhenRefused: 8},
	}}
}

func sampleAccepted() *Accepted {
	return &Accepted{
		Versions: []AcceptedVersion{{Version: fill32(0xe1), Node: fill16(0x41), Kind: 0x03, Own: true}, {Version: fill32(0xe3), Node: fill16(0x43), Kind: 0x02}},
		Unknown:  []AcceptedSegment{{ObjectID: fill16(0xcd), Tag: fill16(0x24), Seq: 4}},
		// Incomplete came with the main Claude session's decision J17 of
		// 2026-12-15, set so the sample still has every field set.
		Incomplete: true,
		// HeldUnlisted came with the main Claude session's decision J78 of
		// 2026-12-26, set for the same reason.
		HeldUnlisted: true,
	}
}

func sampleTimers() *Timers {
	return &Timers{
		LastFullListing:     1_700_000_200_000_000_000,
		NotDelivered:        []NotDeliveredFile{{Name: "keys/9-00112233445566778899aabbccddeeff.cck", FirstSeen: 11}},
		WaitingForKey:       []WaitingSegment{{ObjectID: fill16(0x51), KeyID: fill16(0x52), FirstSeen: 12}},
		WaitingRuns:         []WaitingRun{{BlockHash: fill32(0x53), Tag: fill16(0x54), NewestSeq: 30, Count: 4, StoppedAt: 28, Missing: fill32(0x55), FirstSeen: 13}},
		Withheld:            []WithheldTag{{Tag: fill16(0x56), Seq: 8, FirstSeen: 14}},
		DataMissing:         []MissingObject{{ObjectID: fill16(0x57), FirstSeen: 15}},
		OrphanRoots:         []OrphanRoot{{Node: fill16(0x58), Parent: fill16(0x59), FirstSeen: 16}},
		OrphanOverflowSince: 19,
		UnreadableKeyFiles:  []UnreadableKeyFile{{ObjectID: fill16(0x5a), FirstSeen: 17}},
		Misnamed:            []MisnamedFile{{Name: "log/ab/copy of segment.ccj", Size: 4000, ModTime: 18, ObjectID: fill16(0x5b)}},
	}
}

// sampleSentinelShard is a sentinel/xx of shard testShard: two rows, in
// ascending order of object id, one time before the Unix epoch.
func sampleSentinelShard() *SentinelShard {
	return &SentinelShard{Rows: []MissingRow{
		{ObjectID: objectIDOf(hashIn(testShard, 0x40)), Since: 1_700_000_400_000_000_009},
		{ObjectID: objectIDOf(hashIn(testShard, 0x60)), Since: -2},
	}}
}

func sampleOwnFacts() *Facts {
	return &Facts{Own: true, Records: []RecordFact{
		{Version: fill32(0xe1), Node: fill16(0x41), Kind: 0x03, Bytes: []byte{0x03, 0x04, 9, 9, 9, 9}},
		{Version: fill32(0xe2), Node: fill16(0x42), Kind: 0x01},
	}}
}

func sampleOtherFacts() *Facts {
	return &Facts{Records: []RecordFact{{Version: fill32(0xe3), Node: fill16(0x43), Kind: 0x02}}}
}

// durableCase is one durable file kind: its file name, a Save of its
// sample, a Load, the sample and the empty value.
type durableCase struct {
	name  string
	save  func(*Dir) error
	load  func(*Dir) (any, error)
	want  any
	empty any
}

func durableCases() []durableCase {
	return []durableCase{
		{anchorsName, func(d *Dir) error { return d.SaveAnchors(sampleAnchors()) }, func(d *Dir) (any, error) { return d.LoadAnchors() }, sampleAnchors(), &Anchors{}},
		{keyFilesName, func(d *Dir) error { return d.SaveKeyFiles(sampleKeyFiles()) }, func(d *Dir) (any, error) { return d.LoadKeyFiles() }, sampleKeyFiles(), &KeyFiles{}},
		{seenShardName(testShard), func(d *Dir) error { return d.SaveSeenShard(testShard, sampleSeenShard()) },
			func(d *Dir) (any, error) { return d.LoadSeenShard(testShard) }, sampleSeenShard(), &SeenShard{}},
		{seenTagsName, func(d *Dir) error { return d.SaveSeenTags(sampleSeenTags()) }, func(d *Dir) (any, error) { return d.LoadSeenTags() }, sampleSeenTags(), &SeenTags{}},
		{ownChainName, func(d *Dir) error { return d.SaveOwnChain(sampleOwnChain()) }, func(d *Dir) (any, error) { return d.LoadOwnChain() }, sampleOwnChain(), &OwnChain{}},
		{ownShardName(testTag, testOwnN), func(d *Dir) error { return d.SaveOwnTag(testTag, testOwnN, sampleOwnShard()) },
			func(d *Dir) (any, error) { return d.LoadOwnTag(testTag, testOwnN) }, sampleOwnShard(), &OwnShard{}},
		{refusedName, func(d *Dir) error { return d.SaveRefused(sampleRefused()) }, func(d *Dir) (any, error) { return d.LoadRefused() }, sampleRefused(), &Refused{}},
		{acceptedName, func(d *Dir) error { return d.SaveAccepted(sampleAccepted()) }, func(d *Dir) (any, error) { return d.LoadAccepted() }, sampleAccepted(), &Accepted{}},
	}
}

// saveAll saves the sample of every file kind but the log.
func saveAll(t *testing.T, d *Dir) {
	t.Helper()
	for _, c := range durableCases() {
		if err := c.save(d); err != nil {
			t.Fatalf("save %s: %v", c.name, err)
		}
	}
	if err := d.SaveTimers(sampleTimers()); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveFacts(otherFactsID, sampleOtherFacts()); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveCache(func(w io.Writer) error { _, err := w.Write([]byte("an opaque tree cache")); return err }); err != nil {
		t.Fatal(err)
	}
}

// loadEqual loads c and fails unless it gives want.
func loadEqual(t *testing.T, d *Dir, c durableCase, want any) {
	t.Helper()
	got, err := c.load(d)
	if err != nil {
		t.Fatalf("load %s: %v", c.name, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("load %s:\n got %+v\nwant %+v", c.name, got, want)
	}
}

// TestRoundTripEveryKind saves a sample of every file kind, each with every
// field set, and loads it back, from the same Dir and after a new Open.
// Break it by: in decodeAnchors, drop the value of AcceptedGone (read the
// flag into _).
func TestRoundTripEveryKind(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	if err := d.SaveSentinelShard(testShard, sampleSentinelShard()); err != nil {
		t.Fatal(err)
	}
	for _, dd := range []*Dir{d, reopen(t, root)} {
		for _, c := range durableCases() {
			loadEqual(t, dd, c, c.want)
		}
		if got, err := dd.LoadTimers(); err != nil || !reflect.DeepEqual(got, sampleTimers()) {
			t.Fatalf("timers: got %+v, %v", got, err)
		}
		if got, err := dd.LoadSentinelShard(testShard); err != nil || !reflect.DeepEqual(got, sampleSentinelShard()) {
			t.Fatalf("sentinel shard: got %+v, %v", got, err)
		}
		if got, err := dd.LoadFacts(ownFactsID); err != nil || !reflect.DeepEqual(got, sampleOwnFacts()) {
			t.Fatalf("own facts: got %+v, %v", got, err)
		}
		if got, err := dd.LoadFacts(otherFactsID); err != nil || !reflect.DeepEqual(got, sampleOtherFacts()) {
			t.Fatalf("other facts: got %+v, %v", got, err)
		}
		names, err := dd.LoadManifest()
		want := []string{anchorsName, keyFilesName, seenShardName(testShard), seenTagsName, ownChainName, ownShardName(testTag, testOwnN), refusedName, acceptedName}
		if err != nil || !slices.Equal(names, want) {
			t.Fatalf("manifest: got %q, %v; want %q", names, err, want)
		}
	}
}

// TestNeverWrittenLoadsEmpty checks that a durable file never written loads
// as empty, as does the manifest of a new state folder, and that the other
// kinds say there is nothing (6.1, M2R-25).
// Break it by: in loadDurable, return ErrDamaged for every file missing in
// both copies.
func TestNeverWrittenLoadsEmpty(t *testing.T) {
	d, _ := openTest(t)
	for _, c := range durableCases() {
		loadEqual(t, d, c, c.empty)
	}
	if names, err := d.LoadManifest(); err != nil || names != nil {
		t.Fatalf("manifest of a new folder: %q, %v", names, err)
	}
	if got, err := d.LoadTimers(); err != nil || !reflect.DeepEqual(got, &Timers{}) {
		t.Fatalf("timers: %+v, %v", got, err)
	}
	if _, err := d.LoadFacts(ownFactsID); !errors.Is(err, ErrFactsMissing) {
		t.Fatalf("facts: %v, want ErrFactsMissing", err)
	}
	if err := d.LoadCache(func(io.Reader) error { t.Fatal("read called"); return nil }); !errors.Is(err, ErrNoCache) {
		t.Fatalf("cache: %v, want ErrNoCache", err)
	}
	// Saving one durable file leaves the others never written.
	if err := d.SaveAnchors(sampleAnchors()); err != nil {
		t.Fatal(err)
	}
	for _, c := range durableCases()[1:] {
		loadEqual(t, d, c, c.empty)
	}
}

// TestDurableOneCopyDamagedIsRepaired damages, then removes, one copy of
// each durable file at a time: the load gives the value of the other copy
// and writes the bad copy again from it (6.1, M2-D56).
// Break it by: in repair, return before writing.
func TestDurableOneCopyDamagedIsRepaired(t *testing.T) {
	d, root := openTest(t)
	for _, c := range durableCases() {
		if err := c.save(d); err != nil {
			t.Fatal(err)
		}
		p1 := statePath(root, c.name)
		p2 := p1 + secondSuffix
		good := readFile(t, p1)
		for _, breakCopy := range []func(){
			func() { damage(t, p1) },
			func() { damage(t, p2) },
			func() { os.Remove(p1) },
			func() { os.Remove(p2) },
			func() { writeFile(t, p2, withSchema(good, 0)) }, // an older schema, which M2 cannot migrate
		} {
			breakCopy()
			loadEqual(t, d, c, c.want)
			if !bytes.Equal(readFile(t, p1), good) || !bytes.Equal(readFile(t, p2), good) {
				t.Fatalf("%s: a bad copy was not written again", c.name)
			}
		}
	}
}

// TestDurableBothCopiesDamaged checks that a durable file whose two copies
// are both damaged, or both of an older schema that M2 has no migration
// for (6.1), is ErrDamaged, and that neither copy is written over.
// Break it by: in decodeFrame, skip the SHA-256 comparison.
func TestDurableBothCopiesDamaged(t *testing.T) {
	d, root := openTest(t)
	for _, c := range durableCases() {
		if err := c.save(d); err != nil {
			t.Fatal(err)
		}
		p1 := statePath(root, c.name)
		p2 := p1 + secondSuffix
		good := readFile(t, p1)
		for what, bad := range map[string]func(p string){
			"damaged": func(p string) { damage(t, p) },
			"older":   func(p string) { writeFile(t, p, withSchema(good, 0)) },
		} {
			bad(p1)
			bad(p2)
			b1, b2 := readFile(t, p1), readFile(t, p2)
			if _, err := c.load(d); !errors.Is(err, ErrDamaged) {
				t.Fatalf("%s, both %s: %v, want ErrDamaged", c.name, what, err)
			}
			if !bytes.Equal(readFile(t, p1), b1) || !bytes.Equal(readFile(t, p2), b2) {
				t.Fatalf("%s, both %s: a copy was written over", c.name, what)
			}
		}
	}
}

// TestDurableCopiesDifferNameWins leaves each durable file as a crash
// between its two writes would: <name> new, <name>.2 old. Both decode, so
// <name> wins and <name>.2 is written again from it (M2R-25).
// Break it by: in loadTwo, when both copies decode and differ, return the
// value of <name>.2.
func TestDurableCopiesDifferNameWins(t *testing.T) {
	d, root := openTest(t)
	for _, c := range durableCases() {
		if err := c.save(d); err != nil {
			t.Fatal(err)
		}
		p1 := statePath(root, c.name)
		p2 := p1 + secondSuffix
		newer := readFile(t, p1)
		// An older value of the same kind: the empty one, saved through a
		// Dir of its own so this one's manifest stays as it is.
		other := t.TempDir()
		od := reopen(t, other)
		if err := saveEmpty(od, c.name); err != nil {
			t.Fatal(err)
		}
		older := readFile(t, statePath(other, c.name))
		if bytes.Equal(older, newer) {
			t.Fatalf("%s: the two values encode alike", c.name)
		}
		writeFile(t, p2, older)
		loadEqual(t, d, c, c.want)
		if !bytes.Equal(readFile(t, p2), newer) {
			t.Fatalf("%s: <name>.2 was not written again from <name>", c.name)
		}
	}
}

// saveEmpty saves the empty value of the durable file name.
func saveEmpty(d *Dir, name string) error {
	switch name {
	case anchorsName:
		return d.SaveAnchors(&Anchors{VaultID: testVault})
	case keyFilesName:
		return d.SaveKeyFiles(&KeyFiles{})
	case seenShardName(testShard):
		return d.SaveSeenShard(testShard, &SeenShard{})
	case seenTagsName:
		return d.SaveSeenTags(&SeenTags{})
	case ownChainName:
		return d.SaveOwnChain(&OwnChain{})
	case ownShardName(testTag, testOwnN):
		return d.SaveOwnTag(testTag, testOwnN, &OwnShard{})
	case refusedName:
		return d.SaveRefused(&Refused{})
	case acceptedName:
		return d.SaveAccepted(&Accepted{})
	}
	return fmt.Errorf("no durable file %s", name)
}

// TestManifestNamedFileMissingIsDamaged removes both copies of each durable
// file after it was written: the manifest names it, so it is ErrDamaged,
// not empty, in this session and the next (M2R-25), so a lost anchors
// never resets retirements and the hold in silence.
// Break it by: in loadDurable, load every file missing in both copies as
// empty, whatever the manifest says.
func TestManifestNamedFileMissingIsDamaged(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	for _, c := range durableCases() {
		os.Remove(statePath(root, c.name))
		os.Remove(statePath(root, c.name) + secondSuffix)
	}
	for _, dd := range []*Dir{d, reopen(t, root)} {
		for _, c := range durableCases() {
			if _, err := c.load(dd); !errors.Is(err, ErrDamaged) {
				t.Fatalf("%s: %v, want ErrDamaged", c.name, err)
			}
		}
	}
}

// TestManifestMissingBesideDurableFiles removes both copies of the manifest
// beside durable files: LoadManifest is ErrDamaged, a file that is present
// still loads, and a file missing in both copies is ErrDamaged, since
// nothing says it was never written (M2R-25). RebuildManifest ends it.
// Break it by: in loadManifest, take a manifest missing in both copies as
// new whatever else is present.
func TestManifestMissingBesideDurableFiles(t *testing.T) {
	d, root := openTest(t)
	cases := durableCases()
	for _, c := range cases[:3] {
		if err := c.save(d); err != nil {
			t.Fatal(err)
		}
	}
	os.Remove(statePath(root, manifestName))
	os.Remove(statePath(root, manifestName) + secondSuffix)
	d = reopen(t, root)
	if _, err := d.LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("LoadManifest: %v, want ErrDamaged", err)
	}
	for _, c := range cases[:3] {
		loadEqual(t, d, c, c.want)
	}
	for _, c := range cases[3:] {
		if _, err := c.load(d); !errors.Is(err, ErrDamaged) {
			t.Fatalf("%s: %v, want ErrDamaged", c.name, err)
		}
	}
	// A save while the manifest is lost writes its file and leaves the
	// manifest lost.
	if err := cases[3].save(d); err != nil {
		t.Fatal(err)
	}
	if _, err := reopen(t, root).LoadManifest(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("LoadManifest after a save: %v, want ErrDamaged", err)
	}
	if err := d.RebuildManifest(); err != nil {
		t.Fatal(err)
	}
	names, err := reopen(t, root).LoadManifest()
	want := []string{anchorsName, keyFilesName, seenShardName(testShard), seenTagsName}
	slices.Sort(want)
	if err != nil || !slices.Equal(names, want) {
		t.Fatalf("after RebuildManifest: %q, %v; want %q", names, err, want)
	}
	for _, c := range cases[4:] {
		loadEqual(t, d, c, c.empty)
	}
}

// TestManifestWrittenBeforeFile makes the first write of a durable file
// fail after the manifest is written: the manifest already lists the file,
// as being written (M2R-25: the manifest is written first), and that mark
// keeps the next session from reading the file as lost.
// Break it by: in saveDurable, list a new file in the manifest only after
// the file is written.
func TestManifestWrittenBeforeFile(t *testing.T) {
	d, root := openTest(t)
	// A folder at the file's name makes its write fail.
	if err := os.MkdirAll(statePath(root, acceptedName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveAccepted(sampleAccepted()); err == nil {
		t.Fatal("the save did not fail")
	}
	if e, ok := d.mf.lookup(acceptedName); !ok || e.written {
		t.Fatalf("the manifest lists accepted as %+v, %v; want it listed as being written", e, ok)
	}
	os.Remove(statePath(root, acceptedName))
	d = reopen(t, root)
	if got, err := d.LoadAccepted(); err != nil || !reflect.DeepEqual(got, &Accepted{}) {
		t.Fatalf("a file being written when the session ended: %+v, %v; want empty", got, err)
	}
	if names, err := d.LoadManifest(); err != nil || names != nil {
		t.Fatalf("LoadManifest: %q, %v; want no written file", names, err)
	}
	if err := d.SaveAccepted(sampleAccepted()); err != nil {
		t.Fatal(err)
	}
	if names, err := reopen(t, root).LoadManifest(); err != nil || !slices.Equal(names, []string{acceptedName}) {
		t.Fatalf("LoadManifest: %q, %v", names, err)
	}
}

// TestManifestBeingWrittenIsNotDamage leaves the manifest as a crash right
// after its write would: it lists a file as being written whose file was
// never written. That file loads as empty, not as damaged; one listed as
// written and missing is damaged.
// Break it by: in loadDurable, take a listed file as written whatever its
// mark.
func TestManifestBeingWrittenIsNotDamage(t *testing.T) {
	d, root := openTest(t)
	if err := d.writeManifest([]manifestEntry{{name: acceptedName}, {name: refusedName, written: true}}); err != nil {
		t.Fatal(err)
	}
	d = reopen(t, root)
	if got, err := d.LoadAccepted(); err != nil || !reflect.DeepEqual(got, &Accepted{}) {
		t.Fatalf("accepted: %+v, %v; want empty", got, err)
	}
	if _, err := d.LoadRefused(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("refused: %v, want ErrDamaged", err)
	}
}

// TestNewerSchemaIsNeverWritten gives each file kind a copy of a newer
// schema, whose framing and hash check out: its Load and its Save return
// ErrNewer and the file stays as it was, its other copy too (6.1). A copy
// whose header says newer but whose hash fails is only damaged.
// Break it by: in decodeFrame, refuse a newer schema as damage (a
// *DecodeError).
func TestNewerSchemaIsNeverWritten(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	check := func(what string, paths []string, load func() error, save func() error) {
		t.Helper()
		var before [][]byte
		for _, p := range paths {
			before = append(before, readFile(t, p))
		}
		if err := load(); !errors.Is(err, ErrNewer) {
			t.Fatalf("%s: load: %v, want ErrNewer", what, err)
		}
		if err := save(); !errors.Is(err, ErrNewer) {
			t.Fatalf("%s: save: %v, want ErrNewer", what, err)
		}
		for i, p := range paths {
			if !bytes.Equal(readFile(t, p), before[i]) {
				t.Fatalf("%s: %s was written", what, p)
			}
		}
	}
	for _, c := range durableCases() {
		p1 := statePath(root, c.name)
		p2 := p1 + secondSuffix
		newer := withSchema(readFile(t, p1), 2)
		writeFile(t, p2, newer) // one newer copy is enough
		check(c.name, []string{p1, p2}, func() error { _, err := c.load(d); return err }, func() error { return c.save(d) })
		writeFile(t, p1, newer)
		check(c.name+", both copies", []string{p1, p2}, func() error { _, err := c.load(d); return err }, func() error { return c.save(d) })
	}
	tp := statePath(root, timersName)
	writeFile(t, tp, withSchema(readFile(t, tp), 2))
	check(timersName, []string{tp}, func() error { _, err := d.LoadTimers(); return err }, func() error { return d.SaveTimers(sampleTimers()) })
	fp := statePath(root, factsName(ownFactsID))
	writeFile(t, fp, withSchema(readFile(t, fp), 2))
	check("facts", []string{fp, fp + secondSuffix}, func() error { _, err := d.LoadFacts(ownFactsID); return err },
		func() error { return d.SaveFacts(ownFactsID, sampleOwnFacts()) })

	// A newer manifest: no durable file can be written, and one missing in
	// both copies cannot be told from one never written.
	d2, root2 := openTest(t)
	if err := d2.SaveAnchors(sampleAnchors()); err != nil {
		t.Fatal(err)
	}
	mp := statePath(root2, manifestName)
	writeFile(t, mp, withSchema(readFile(t, mp), 2))
	d2 = reopen(t, root2)
	if _, err := d2.LoadManifest(); !errors.Is(err, ErrNewer) {
		t.Fatalf("manifest: %v, want ErrNewer", err)
	}
	if err := d2.SaveRefused(sampleRefused()); !errors.Is(err, ErrNewer) {
		t.Fatalf("save beside a newer manifest: %v, want ErrNewer", err)
	}
	if _, err := d2.LoadRefused(); !errors.Is(err, ErrNewer) {
		t.Fatalf("missing file beside a newer manifest: %v, want ErrNewer", err)
	}
	loadEqual(t, d2, durableCases()[0], sampleAnchors())

	// A header that says newer with a hash that fails is damage: the other
	// copy wins and the bad one is written again.
	d3, root3 := openTest(t)
	if err := d3.SaveAnchors(sampleAnchors()); err != nil {
		t.Fatal(err)
	}
	p1 := statePath(root3, anchorsName)
	good := readFile(t, p1)
	bad := withSchema(good, 2)
	bad[len(bad)-1] ^= 1
	writeFile(t, p1, bad)
	loadEqual(t, d3, durableCases()[0], sampleAnchors())
	if !bytes.Equal(readFile(t, p1), good) {
		t.Fatal("a damaged copy whose header says newer was not repaired")
	}
}

// TestRebuildableOlderOrDamagedLoadsEmpty checks that timers, a rebuildable
// file of one copy, loads as empty when it is of an older schema, damaged,
// cut short or empty, and that a Save then replaces it (6.1).
// TestCapsRefuseBeforeAllocating checks one larger than its cap.
// Break it by: in LoadTimers, return the decode error instead of an empty
// Timers.
func TestRebuildableOlderOrDamagedLoadsEmpty(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveTimers(sampleTimers()); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, timersName)
	good := readFile(t, p)
	for what, data := range map[string][]byte{
		"older":   withSchema(good, 0),
		"damaged": append(bytes.Clone(good[:len(good)-1]), good[len(good)-1]^1),
		"short":   good[:len(good)-1],
		"empty":   {},
	} {
		writeFile(t, p, data)
		if got, err := d.LoadTimers(); err != nil || !reflect.DeepEqual(got, &Timers{}) {
			t.Fatalf("%s: %+v, %v; want empty", what, got, err)
		}
	}
	if err := d.SaveTimers(sampleTimers()); err != nil {
		t.Fatal(err)
	}
	if got, err := d.LoadTimers(); err != nil || !reflect.DeepEqual(got, sampleTimers()) {
		t.Fatalf("after the save: %+v, %v", got, err)
	}
}

// TestSentinelShardIsRebuildable checks sentinel/xx, the first-missing
// times of the rows of one shard of the seen set (the slice 4 plan's
// sub-step 8, its question Q31's choice (a)), as a rebuildable file of one
// copy (6.1): a file of an older schema, damaged, cut short or empty, one
// that holds another shard, and one whose rows are of another shard, out of
// order or hold an object id twice, each loads as empty, and a Save then
// replaces it; a Save of such rows writes nothing; a file of a newer schema
// is ErrNewer at its Load and its Save and stays as it was; and the
// manifest, which names durable files only, names none of them.
// Break it by: in decodeSentinelShard, drop the check of the rows' order.
func TestSentinelShardIsRebuildable(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveSentinelShard(testShard, sampleSentinelShard()); err != nil {
		t.Fatal(err)
	}
	p := statePath(root, sentinelShardName(testShard))
	good := readFile(t, p)
	encode := func(b byte, rows ...MissingRow) []byte {
		t.Helper()
		data, err := encodeSentinelShard(b, &SentinelShard{Rows: rows})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	x, y := sampleSentinelShard().Rows[0], sampleSentinelShard().Rows[1]
	foreign := MissingRow{ObjectID: objectIDOf(hashIn(testShard+1, 0x40)), Since: 5}
	for what, data := range map[string][]byte{
		"older":                  withSchema(good, 0),
		"damaged":                append(bytes.Clone(good[:len(good)-1]), good[len(good)-1]^1),
		"short":                  good[:len(good)-1],
		"empty":                  {},
		"another shard":          encode(testShard+1, foreign),
		"rows out of order":      encode(testShard, y, x),
		"a row of another shard": encode(testShard, x, foreign),
		"one object id twice":    encode(testShard, x, x),
	} {
		writeFile(t, p, data)
		if got, err := d.LoadSentinelShard(testShard); err != nil || !reflect.DeepEqual(got, &SentinelShard{}) {
			t.Fatalf("%s: %+v, %v; want empty", what, got, err)
		}
	}
	writeFile(t, p, good)
	for what, rows := range map[string][]MissingRow{
		"rows out of order":      {y, x},
		"a row of another shard": {x, foreign},
		"one object id twice":    {x, x},
	} {
		if err := d.SaveSentinelShard(testShard, &SentinelShard{Rows: rows}); err == nil {
			t.Fatalf("a save of %s succeeded, want a refusal", what)
		}
		if !bytes.Equal(readFile(t, p), good) {
			t.Fatalf("a save of %s wrote the file", what)
		}
	}
	writeFile(t, p, good[:len(good)/2])
	if err := d.SaveSentinelShard(testShard, sampleSentinelShard()); err != nil {
		t.Fatal(err)
	}
	if got, err := d.LoadSentinelShard(testShard); err != nil || !reflect.DeepEqual(got, sampleSentinelShard()) {
		t.Fatalf("after the save: %+v, %v", got, err)
	}

	newer := withSchema(good, 2)
	writeFile(t, p, newer)
	if _, err := d.LoadSentinelShard(testShard); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer: load: %v, want ErrNewer", err)
	}
	if err := d.SaveSentinelShard(testShard, sampleSentinelShard()); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer: save: %v, want ErrNewer", err)
	}
	if !bytes.Equal(readFile(t, p), newer) {
		t.Fatal("a sentinel/xx file of a newer schema was written")
	}
	names, err := d.LoadManifest()
	if err != nil || slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "sentinel/") }) {
		t.Fatalf("the manifest names %q, %v; want no sentinel/xx file", names, err)
	}
}

// TestCrashBeforeRenameKeepsOldFile stops every write after its temporary
// file is written and before the rename, as a crash would: the old file
// stays whole and loads, and the next Open removes the temporary files.
// Break it by: in writeTwo, write each copy with os.WriteFile instead of
// writeFileAtomic.
func TestCrashBeforeRenameKeepsOldFile(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveAnchors(sampleAnchors()); err != nil {
		t.Fatal(err)
	}
	p1 := statePath(root, anchorsName)
	before := readFile(t, p1)
	crash := errors.New("crashed before the rename")
	orig := writeFileAtomic
	t.Cleanup(func() { writeFileAtomic = orig })
	writeFileAtomic = func(path string, data []byte, _ os.FileMode) error {
		tmp, err := os.CreateTemp(filepath.Dir(path), tempPrefix+"*")
		if err != nil {
			return err
		}
		tmp.Write(data[:len(data)/2])
		tmp.Close()
		return crash
	}
	changed := sampleAnchors()
	changed.MarkFileGen = 8
	if err := d.SaveAnchors(changed); !errors.Is(err, crash) {
		t.Fatalf("SaveAnchors: %v, want the crash", err)
	}
	writeFileAtomic = orig
	if !bytes.Equal(readFile(t, p1), before) || !bytes.Equal(readFile(t, p1+secondSuffix), before) {
		t.Fatal("the old file was changed")
	}
	if temps := stateTemps(t, root); len(temps) == 0 {
		t.Fatal("the simulated crash left no temporary file")
	}
	d = reopen(t, root)
	if temps := stateTemps(t, root); len(temps) != 0 {
		t.Fatalf("Open left %q", temps)
	}
	loadEqual(t, d, durableCases()[0], sampleAnchors())
}

// fileID returns the FileInfo of the file at path with the file's identity
// read now, so that os.SameFile tells it from a file put at that path later.
// It takes it from an open file's Stat, which records the identity at once.
// os.Stat would not do on Windows: there it keeps only the path, and
// os.SameFile reads the identity of the file at that path when it is
// called, so two os.Stat results of one path match even after the file was
// replaced (os/stat_windows.go, os/types_windows.go). The file is closed
// before fileID returns, so no handle is open while a save renames a new
// file over it.
func fileID(t *testing.T, path string) os.FileInfo {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// TestSaveReplacesFile saves anchors, timers and the cache, and a new
// durable file so the manifest is written again, then saves them all a
// second time: each second save put a new file at each name (os.SameFile of
// the two, each read with fileID, is false), both copies of anchors and of
// the manifest included, as the atomic writer's rename does, rather than
// writing the old file over in place, which a crash could tear (6.1).
// TestCrashBeforeRenameKeepsOldFile checks that writes go through
// writeFileAtomic; this checks what that writer does.
// Break it by: set writeFileAtomic to a function that writes the file in
// place with os.WriteFile.
func TestSaveReplacesFile(t *testing.T) {
	d, root := openTest(t)
	saveThree := func() {
		t.Helper()
		calls := 0
		for what, err := range map[string]error{
			"SaveAnchors": d.SaveAnchors(sampleAnchors()),
			"SaveTimers":  d.SaveTimers(sampleTimers()),
			"SaveCache":   d.SaveCache(writeInPieces(cacheBody(), &calls)),
		} {
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
	}
	names := []string{anchorsName, anchorsName + secondSuffix, manifestName, manifestName + secondSuffix, timersName, cacheName}
	stat := func() map[string]os.FileInfo {
		t.Helper()
		m := map[string]os.FileInfo{}
		for _, n := range names {
			m[n] = fileID(t, statePath(root, n))
		}
		return m
	}
	saveThree()
	before := stat()
	saveThree()
	if err := d.SaveKeyFiles(sampleKeyFiles()); err != nil { // a new file: the manifest is written again
		t.Fatal(err)
	}
	for n, fi := range stat() {
		if os.SameFile(before[n], fi) {
			t.Errorf("%s was written in place, not replaced", n)
		}
	}
}

// TestSeenTagsKeepTheirOrder saves seen/tags with its tags out of the order
// of their bytes and loads them back in the order saved: that order is the
// engine's, most recently merged last, so after a restart the engine can
// still keep in a seen list the 1,024 tags merged most recently (4.7).
// Break it by: in decodeSeenTags, sort the tags by their bytes.
func TestSeenTagsKeepTheirOrder(t *testing.T) {
	d, root := openTest(t)
	want := &SeenTags{Tags: []SeenTag{{Tag: fill16(0x30), HighestSeq: 1}, {Tag: fill16(0x10), HighestSeq: 2}, {Tag: fill16(0x20), HighestSeq: 3}}}
	if err := d.SaveSeenTags(want); err != nil {
		t.Fatal(err)
	}
	if got, err := reopen(t, root).LoadSeenTags(); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadSeenTags: %+v, %v; want %+v", got, err, want)
	}
}

// stateTemps lists the temporary files under the state folder.
func stateTemps(t *testing.T, root string) []string {
	t.Helper()
	var temps []string
	filepath.WalkDir(vaultPath(root), func(p string, e fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(e.Name(), tempPrefix) {
			temps = append(temps, p)
		}
		return nil
	})
	return temps
}

// TestOpenRemovesStaleTemps leaves temporary files in the state folder and
// in its subfolders, beside other files: Open removes the temporary files
// and nothing else, and OpenReadOnly removes nothing (6.1).
// Break it by: in open, skip removeStaleTemps.
func TestOpenRemovesStaleTemps(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	var temps []string
	for _, folder := range []string{"", "seen", "own", "facts/ab"} {
		p := filepath.Join(vaultPath(root), filepath.FromSlash(folder), tempPrefix+"12345")
		writeFile(t, p, []byte("half a file"))
		temps = append(temps, p)
	}
	keep := filepath.Join(vaultPath(root), "seen", "not.tmp-file")
	writeFile(t, keep, []byte("not a temporary file"))
	ro, err := OpenReadOnly(root, testVault)
	if err != nil {
		t.Fatal(err)
	}
	ro.Close()
	if got := stateTemps(t, root); len(got) != len(temps) {
		t.Fatalf("OpenReadOnly removed temporary files: %q left", got)
	}
	d = reopen(t, root)
	if got := stateTemps(t, root); len(got) != 0 {
		t.Fatalf("Open left %q", got)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("Open removed another file: %v", err)
	}
	for _, c := range durableCases() {
		loadEqual(t, d, c, c.want)
	}
}

// TestStaleTempPrefixIsPlatforms checks that the temporary files
// platform.WriteFileAtomicFunc makes begin with tempPrefix, which Open
// removes, so the two cannot drift apart.
// Break it by: setting tempPrefix to ".temp-".
func TestStaleTempPrefixIsPlatforms(t *testing.T) {
	var name string
	err := platform.WriteFileAtomicFunc(filepath.Join(t.TempDir(), "f"), 0o600, func(w io.Writer) error {
		f, ok := w.(interface{ Name() string })
		if !ok {
			return errors.New("the writer has no name")
		}
		name = filepath.Base(f.Name())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, tempPrefix) {
		t.Fatalf("the atomic writer's temporary file is %q, which does not begin with %q", name, tempPrefix)
	}
}

// folderState describes every entry under root: its mode, size and
// modification time, and a file's SHA-256. It reads each entry itself with
// os.Lstat, not its DirEntry's Info: on Windows that comes from the parent
// folder's listing (os/dir_windows.go), which can show a folder's time from
// before its last change until the folder is next opened, so a snapshot
// taken just after a write in a folder could differ from the next one with
// nothing changed. It returns once file times have moved on
// (waitFileClock), so a change made after it, even a file created and
// removed again, gives a folder a later time than the snapshot holds.
func folderState(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		s := fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		if fi.Mode().IsRegular() {
			s += fmt.Sprintf(" %x", sha256.Sum256(readFile(t, p)))
		}
		m[p] = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFileClock(t)
	return m
}

// waitFileClock returns once the clock that stamps file times has moved on
// since it was called, so a change after it stamps a later time than any
// read before. On Windows that clock steps by the system clock's tick:
// 15.6 ms by default [recall], 0.5 ms on a Windows 11 test run, where a
// file created and removed right after a folder's time was read left that
// time unchanged 364 times in 1,000. It creates files in a folder of its
// own until one gets a later time than the first.
func waitFileClock(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	stamp := func() time.Time {
		f, err := os.CreateTemp(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return fi.ModTime()
	}
	first, deadline := stamp(), time.Now().Add(10*time.Second)
	for !stamp().After(first) {
		if time.Now().After(deadline) {
			t.Fatal("file times did not move on within 10 seconds")
		}
	}
}

// TestReadOnlyWritesNothing opens, read-only, a state folder that holds
// every file kind, a damaged copy that a writable load would repair, a
// stale temporary file and a log longer than the length asked for. Every
// load works, every write returns ErrReadOnly, and the folder is the same
// before and after.
// Break it by: in repair, write even when the Dir is read-only.
func TestReadOnlyWritesNothing(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	gen := fill16(0xf0)
	l, err := d.CreateLog("tree.store", gen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([][]byte{[]byte("block one")}); err != nil {
		t.Fatal(err)
	}
	n := l.Len()
	if _, err := l.Append([][]byte{[]byte("block two, after the length the cache names")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	damage(t, statePath(root, anchorsName))
	writeFile(t, filepath.Join(vaultPath(root), tempPrefix+"999"), []byte("stale"))
	before := folderState(t, root)

	ro, err := OpenReadOnly(root, testVault)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	for _, c := range durableCases() {
		loadEqual(t, ro, c, c.want)
		if err := c.save(ro); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("save %s: %v, want ErrReadOnly", c.name, err)
		}
	}
	if _, err := ro.LoadTimers(); err != nil {
		t.Fatal(err)
	}
	if _, err := ro.LoadFacts(ownFactsID); err != nil {
		t.Fatal(err)
	}
	if _, err := ro.LoadManifest(); err != nil {
		t.Fatal(err)
	}
	if err := ro.LoadCache(func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }); err != nil {
		t.Fatal(err)
	}
	rl, err := ro.OpenLog("tree.store", gen, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.Scan(func(int64, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"SaveTimers":      ro.SaveTimers(sampleTimers()),
		"SaveFacts":       ro.SaveFacts(fill16(0x01), sampleOwnFacts()),
		"SaveCache":       ro.SaveCache(func(w io.Writer) error { return nil }),
		"RebuildManifest": ro.RebuildManifest(),
		"RemoveLogs":      ro.RemoveLogs("tree.store", fill16(0x02)),
		"Append":          func() error { _, err := rl.Append([][]byte{[]byte("x")}); return err }(),
		"CreateLog":       func() error { _, err := ro.CreateLog("tree.store", fill16(0x03)); return err }(),
	} {
		if !errors.Is(err, ErrReadOnly) {
			t.Fatalf("%s: %v, want ErrReadOnly", what, err)
		}
	}
	rl.Close()
	if after := folderState(t, root); !reflect.DeepEqual(after, before) {
		for p, s := range after {
			if before[p] != s {
				t.Errorf("%s: %q, before %q", p, s, before[p])
			}
		}
		for p := range before {
			if _, ok := after[p]; !ok {
				t.Errorf("%s was removed", p)
			}
		}
		t.Fatal("OpenReadOnly changed the state folder")
	}
}

// TestOpenReadOnlyMissingFolder checks that OpenReadOnly of a vault with no
// state folder creates nothing and says the folder does not exist.
// Break it by: in open, create the folder for a read-only Dir too.
func TestOpenReadOnlyMissingFolder(t *testing.T) {
	root := t.TempDir()
	if _, err := OpenReadOnly(root, testVault); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenReadOnly: %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(filepath.Join(root, "vaults")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenReadOnly created a folder: %v", err)
	}
}

// TestOpenRefusesBadArguments checks that Open refuses a relative state
// root, which would put state wherever the process runs, and an all-zero
// vault id, which no key file carries (F-053). It runs in a temporary
// folder, so its red step makes the relative root there, not in the
// package's source folder.
// Break it by: in open, drop the check that root is absolute.
func TestOpenRefusesBadArguments(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := Open("relative/state", testVault); err == nil {
		t.Fatal("a relative root was accepted")
	}
	if _, err := Open(t.TempDir(), [16]byte{}); err == nil {
		t.Fatal("an all-zero vault id was accepted")
	}
}

// TestClosedDirRefusesCalls checks that every method of Dir called after
// Close returns ErrClosed, and that a second Close does nothing.
// Break it by: in usable, ignore closed.
func TestClosedDirRefusesCalls(t *testing.T) {
	d, _ := openTest(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range durableCases() {
		if _, err := c.load(d); !errors.Is(err, ErrClosed) {
			t.Fatalf("load %s: %v", c.name, err)
		}
		if err := c.save(d); !errors.Is(err, ErrClosed) {
			t.Fatalf("save %s: %v", c.name, err)
		}
	}
	for what, err := range map[string]error{
		"LoadManifest":    func() error { _, err := d.LoadManifest(); return err }(),
		"RebuildManifest": d.RebuildManifest(),
		"LoadTimers":      func() error { _, err := d.LoadTimers(); return err }(),
		"SaveTimers":      d.SaveTimers(sampleTimers()),
		"LoadFacts":       func() error { _, err := d.LoadFacts(ownFactsID); return err }(),
		"SaveFacts":       d.SaveFacts(ownFactsID, sampleOwnFacts()),
		"FactsIDs":        d.FactsIDs(func([16]byte, bool) error { return nil }),
		"RemoveFacts":     d.RemoveFacts(ownFactsID),
		"LoadCache":       d.LoadCache(func(io.Reader) error { return nil }),
		"SaveCache":       d.SaveCache(func(io.Writer) error { return nil }),
		"CreateLog":       func() error { _, err := d.CreateLog("tree.store", fill16(1)); return err }(),
		"OpenLog":         func() error { _, err := d.OpenLog("tree.store", fill16(1), logHeaderSize); return err }(),
		"RemoveLogs":      d.RemoveLogs("tree.store", fill16(1)),
	} {
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("%s: %v, want ErrClosed", what, err)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
}

// TestFactsAreWriteOnce checks the facts files of M2R-9 and M2R-12: an own
// segment's in two copies and another device's in one; a second save of
// the same facts writes nothing; a save of other facts is ErrFactsDiffer
// and changes nothing; a missing file is ErrFactsMissing and a damaged one
// ErrFactsDamaged; an own file's damaged copy is repaired from the other,
// and a save of the same facts writes only the copy that is missing.
// Break it by: in SaveFacts, skip the comparison with the facts on disk.
func TestFactsAreWriteOnce(t *testing.T) {
	d, root := openTest(t)
	own := statePath(root, factsName(ownFactsID))
	other := statePath(root, factsName(otherFactsID))
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveFacts(otherFactsID, sampleOtherFacts()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, own), readFile(t, own+secondSuffix)) {
		t.Fatal("an own facts file's two copies differ")
	}
	if _, err := os.Stat(other + secondSuffix); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("another device's facts file has a second copy: %v", err)
	}
	i1, i2 := fileID(t, own), fileID(t, own+secondSuffix)
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatalf("a second save of the same facts: %v", err)
	}
	if !os.SameFile(i1, fileID(t, own)) || !os.SameFile(i2, fileID(t, own+secondSuffix)) {
		t.Fatal("a second save of the same facts wrote the file again")
	}
	changed := sampleOwnFacts()
	changed.Records[1].Kind = 0x02
	if err := d.SaveFacts(ownFactsID, changed); !errors.Is(err, ErrFactsDiffer) {
		t.Fatalf("a save of other facts: %v, want ErrFactsDiffer", err)
	}
	if err := d.SaveFacts(otherFactsID, sampleOwnFacts()); !errors.Is(err, ErrFactsDiffer) {
		t.Fatalf("a save of other facts: %v, want ErrFactsDiffer", err)
	}
	if got, err := d.LoadFacts(ownFactsID); err != nil || !reflect.DeepEqual(got, sampleOwnFacts()) {
		t.Fatalf("own facts: %+v, %v", got, err)
	}
	if _, err := d.LoadFacts(fill16(0x01)); !errors.Is(err, ErrFactsMissing) {
		t.Fatalf("missing facts: %v", err)
	}
	damage(t, own)
	good := readFile(t, own+secondSuffix)
	if got, err := d.LoadFacts(ownFactsID); err != nil || !reflect.DeepEqual(got, sampleOwnFacts()) {
		t.Fatalf("own facts with a damaged copy: %+v, %v", got, err)
	}
	if !bytes.Equal(readFile(t, own), good) {
		t.Fatal("the damaged copy was not written again")
	}
	os.Remove(own + secondSuffix)
	i1 = fileID(t, own)
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(i1, fileID(t, own)) || !bytes.Equal(readFile(t, own+secondSuffix), good) {
		t.Fatal("a save of the same facts did not write only the missing copy")
	}
	damage(t, other)
	if _, err := d.LoadFacts(otherFactsID); !errors.Is(err, ErrFactsDamaged) {
		t.Fatalf("a damaged one-copy facts file: %v, want ErrFactsDamaged", err)
	}
	damage(t, own)
	damage(t, own+secondSuffix)
	if _, err := d.LoadFacts(ownFactsID); !errors.Is(err, ErrFactsDamaged) {
		t.Fatalf("both copies of own facts damaged: %v, want ErrFactsDamaged", err)
	}
}

// TestFactsSecondCopyRepaired damages the second copy of an own facts file:
// LoadFacts gives the facts and writes that copy again from the first, as
// for a durable file, since SaveFacts is called once per segment and
// nothing else would write it again (M2R-12).
// Break it by: in LoadFacts, skip the rewrite of the second copy.
func TestFactsSecondCopyRepaired(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatal(err)
	}
	own := statePath(root, factsName(ownFactsID))
	good := readFile(t, own)
	damage(t, own+secondSuffix)
	if got, err := d.LoadFacts(ownFactsID); err != nil || !reflect.DeepEqual(got, sampleOwnFacts()) {
		t.Fatalf("own facts with a damaged second copy: %+v, %v", got, err)
	}
	if !bytes.Equal(readFile(t, own+secondSuffix), good) {
		t.Fatal("the damaged second copy was not written again")
	}
}

// TestFactsWriteOnceBesideDamagedFirstCopy damages the first copy of an own
// facts file and saves other facts for its object id, changed ones and ones
// marked not own, as an engine that lost its own state might offer: each
// SaveFacts compares them with the good second copy, returns
// ErrFactsDiffer and writes nothing, so the good copy is never written over
// and the damaged one is not written with other facts (M2R-9, M2R-12).
// Break it by: in SaveFacts, compare the facts saved with the first copy
// only.
func TestFactsWriteOnceBesideDamagedFirstCopy(t *testing.T) {
	d, root := openTest(t)
	if err := d.SaveFacts(ownFactsID, sampleOwnFacts()); err != nil {
		t.Fatal(err)
	}
	own := statePath(root, factsName(ownFactsID))
	damage(t, own)
	b1, b2 := readFile(t, own), readFile(t, own+secondSuffix)
	changed := sampleOwnFacts()
	changed.Records[1].Kind = 0x02
	for what, f := range map[string]*Facts{"changed facts": changed, "facts not own": sampleOtherFacts()} {
		if err := d.SaveFacts(ownFactsID, f); !errors.Is(err, ErrFactsDiffer) {
			t.Fatalf("%s beside a damaged first copy: %v, want ErrFactsDiffer", what, err)
		}
		if !bytes.Equal(readFile(t, own), b1) || !bytes.Equal(readFile(t, own+secondSuffix), b2) {
			t.Fatalf("%s beside a damaged first copy: a copy was written", what)
		}
	}
}

// TestLoadFactsDecodesEqualCopiesOnce loads an own facts file of 50,000
// records whose two copies are equal: LoadFacts decodes one of them, as
// loadTwo does, so it allocates the two copies it reads and one decode,
// within half a decode, rather than two decodes.
// Break it by: in LoadFacts, decode the second copy whether or not it
// differs from the first.
func TestLoadFactsDecodesEqualCopiesOnce(t *testing.T) {
	d, root := openTest(t)
	f := &Facts{Own: true, Records: make([]RecordFact, 50_000)}
	for i := range f.Records {
		f.Records[i] = RecordFact{Version: fill32(byte(i)), Node: fill16(byte(i >> 8)), Kind: 0x01}
	}
	if err := d.SaveFacts(ownFactsID, f); err != nil {
		t.Fatal(err)
	}
	file := readFile(t, statePath(root, factsName(ownFactsID)))
	body := bodyOf(file)
	decode := allocatedBy(func() { decodeFacts(body) })
	var err error
	load := allocatedBy(func() { _, err = d.LoadFacts(ownFactsID) })
	if err != nil {
		t.Fatal(err)
	}
	if limit := 2*uint64(len(file)) + decode + decode/2; load > limit {
		t.Fatalf("LoadFacts of two equal copies of %d bytes allocated %d, over %d: one decode allocates %d", len(file), load, limit, decode)
	}
}

// factsListed is one call of FactsIDs's fn.
type factsListed struct {
	id  [16]byte
	own bool
}

// listFacts returns what FactsIDs lists.
func listFacts(t *testing.T, d *Dir) []factsListed {
	t.Helper()
	var got []factsListed
	if err := d.FactsIDs(func(id [16]byte, own bool) error {
		got = append(got, factsListed{id, own})
		return nil
	}); err != nil {
		t.Fatalf("FactsIDs: %v", err)
	}
	return got
}

// TestFactsIDsAndRemoveFacts checks the listing and removal of facts files,
// which the engine needs to drop one that no own line and no seen entry
// names (M2R-12: one left by a crash, at the next fresh tag). FactsIDs lists
// each facts file once, in order of object id, as own when its second copy
// is present, and one whose first copy is lost by its second; it skips what
// is not a copy of a facts file at its own name. RemoveFacts removes both
// copies and nothing else, is nil for a file not present, and never removes
// a copy of a newer schema (6.1); a read-only Dir lists but does not remove,
// and an error of fn stops the listing.
// Break it by: in FactsIDs, report own as true for every file.
func TestFactsIDsAndRemoveFacts(t *testing.T) {
	d, root := openTest(t)
	lone := fill16(0xa0) // own facts whose first copy is lost
	for id, f := range map[[16]byte]*Facts{ownFactsID: sampleOwnFacts(), otherFactsID: sampleOtherFacts(), lone: sampleOwnFacts()} {
		if err := d.SaveFacts(id, f); err != nil {
			t.Fatal(err)
		}
	}
	lp := statePath(root, factsName(lone))
	if err := os.Remove(lp); err != nil {
		t.Fatal(err)
	}
	ab := filepath.Join(vaultPath(root), "facts", "ab")
	notShard := fill16(0x01)
	strays := []string{
		filepath.Join(ab, tempPrefix+"123"),
		filepath.Join(ab, "not a facts file"),
		filepath.Join(ab, hex.EncodeToString(otherFactsID[:])), // in another id's folder
		filepath.Join(vaultPath(root), "facts", "zz", hex.EncodeToString(notShard[:])),
	}
	for _, p := range strays {
		writeFile(t, p, []byte("not a facts file"))
	}
	folderAtName := fill16(0xab)
	folderAtName[15] = 0 // an id of shard ab whose name is a folder
	if err := os.MkdirAll(filepath.Join(ab, hex.EncodeToString(folderAtName[:])), 0o700); err != nil {
		t.Fatal(err)
	}
	want := []factsListed{{lone, true}, {ownFactsID, true}, {otherFactsID, false}}
	if got := listFacts(t, d); !slices.Equal(got, want) {
		t.Fatalf("FactsIDs: %v, want %v", got, want)
	}
	stop := errors.New("stop")
	calls := 0
	if err := d.FactsIDs(func([16]byte, bool) error { calls++; return stop }); err != stop || calls != 1 {
		t.Fatalf("an error of fn: FactsIDs returned %v after %d calls, want it after 1", err, calls)
	}

	ro, err := OpenReadOnly(root, testVault)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if got := listFacts(t, ro); !slices.Equal(got, want) {
		t.Fatalf("FactsIDs of a read-only Dir: %v, want %v", got, want)
	}
	if err := ro.RemoveFacts(ownFactsID); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("RemoveFacts of a read-only Dir: %v, want ErrReadOnly", err)
	}

	before := folderState(t, root)
	for _, id := range [][16]byte{ownFactsID, otherFactsID, fill16(0x01)} {
		if err := d.RemoveFacts(id); err != nil {
			t.Fatalf("RemoveFacts(%x): %v", id, err)
		}
	}
	after := folderState(t, root)
	for _, p := range []string{statePath(root, factsName(ownFactsID)), statePath(root, factsName(otherFactsID))} {
		for _, s := range []string{"", secondSuffix} {
			if _, ok := after[p+s]; ok {
				t.Fatalf("RemoveFacts left %s", p+s)
			}
			delete(before, p+s)
		}
	}
	for p, s := range before {
		if after[p] != s && !strings.HasSuffix(p, filepath.Join("facts", "ab")) && !strings.HasSuffix(p, filepath.Join("facts", "cd")) {
			t.Errorf("RemoveFacts changed %s", p)
		}
	}
	if got, want := listFacts(t, d), []factsListed{{lone, true}}; !slices.Equal(got, want) {
		t.Fatalf("FactsIDs after RemoveFacts: %v, want %v", got, want)
	}

	newer := withSchema(readFile(t, lp+secondSuffix), 2)
	writeFile(t, lp+secondSuffix, newer)
	if err := d.RemoveFacts(lone); !errors.Is(err, ErrNewer) {
		t.Fatalf("RemoveFacts of a newer facts file: %v, want ErrNewer", err)
	}
	if !bytes.Equal(readFile(t, lp+secondSuffix), newer) {
		t.Fatal("RemoveFacts removed or changed a newer facts file")
	}
}

// TestPathsAreAsSpecified saves every file kind and checks that each is at
// the path 6.1, 6.2 and the notes give, relative to the state root.
// Break it by: in seenShardName, write the shard byte in upper-case hex.
func TestPathsAreAsSpecified(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	l, err := d.CreateLog("tree.store", fill16(0xf0))
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	vault := "vaults/0cc57a0102030405060708090a0b0c0d/"
	var want []string
	for _, name := range []string{"manifest", "anchors", "keyfiles", "seen/3c", "seen/tags", "own/chain",
		"own/7172737475767778797a7b7c7d7e7f80-2", "refused", "accepted", "facts/ab/abacadaeafb0b1b2b3b4b5b6b7b8b9ba"} {
		want = append(want, vault+name, vault+name+".2")
	}
	want = append(want, vault+"facts/cd/cdcecfd0d1d2d3d4d5d6d7d8d9dadbdc", vault+"timers", vault+"tree.cache",
		vault+"tree.store-f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	var got []string
	filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			got = append(got, filepath.ToSlash(rel))
		}
		return nil
	})
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("files:\n got %q\nwant %q", got, want)
	}
	if n, ok := OwnShardOf(513); !ok || n != 2 {
		t.Fatalf("OwnShardOf(513) = %d, %v", n, ok)
	}
	for seq, want := range map[uint64]uint32{1: 0, 256: 0, 257: 1, 1 << 40: 1<<32 - 1} {
		if n, ok := OwnShardOf(seq); !ok || n != want {
			t.Fatalf("OwnShardOf(%d) = %d, %v; want %d", seq, n, ok, want)
		}
	}
	for _, seq := range []uint64{0, 1<<40 + 1} {
		if _, ok := OwnShardOf(seq); ok {
			t.Fatalf("OwnShardOf(%d) is ok", seq)
		}
	}
}

// TestNothingWrittenOutsideStateFolder fills a state root that also holds
// another vault's state folder and a file of its own, runs every write,
// and checks that only files under this vault's state folder changed.
// Break it by: in open, put the state folder at root/<vault id> instead of
// root/vaults/<vault id>.
func TestNothingWrittenOutsideStateFolder(t *testing.T) {
	root := t.TempDir()
	otherVault := filepath.Join(root, "vaults", "00112233445566778899aabbccddeeff")
	writeFile(t, filepath.Join(otherVault, "anchors"), []byte("another vault's anchors"))
	writeFile(t, filepath.Join(root, "registry"), []byte("not state"))
	before := folderState(t, root)
	d := reopen(t, root)
	saveAll(t, d)
	if err := d.RebuildManifest(); err != nil {
		t.Fatal(err)
	}
	l, err := d.CreateLog("tree.store", fill16(0xf0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([][]byte{[]byte("block")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := d.RemoveLogs("tree.store", fill16(0xf0)); err != nil {
		t.Fatal(err)
	}
	inside := vaultPath(root) + string(filepath.Separator)
	for p, s := range folderState(t, root) {
		if strings.HasPrefix(p, inside) {
			continue
		}
		if b, ok := before[p]; !ok {
			if p != vaultPath(root) {
				t.Errorf("%s was written outside the state folder", p)
			}
		} else if b != s && p != filepath.Join(root, "vaults") {
			t.Errorf("%s changed: %q, before %q", p, s, b)
		}
	}
}

// TestSaveRefusesWhatItCannotWrite checks that a Save over a cap, of a value
// that would not decode, or of another vault's anchors writes nothing.
// Break it by: in encoder.str, skip the check of the length against its
// cap.
func TestSaveRefusesWhatItCannotWrite(t *testing.T) {
	d, root := openTest(t)
	long := sampleRefused()
	long.Segments[0].Label = strings.Repeat("x", maxLabel+1)
	if err := d.SaveRefused(long); !errors.Is(err, ErrOverCap) {
		t.Fatalf("a label over 64 bytes: %v, want ErrOverCap", err)
	}
	other := sampleAnchors()
	other.VaultID[0] ^= 1
	elsewhere := sampleSeenShard()
	elsewhere.Entries[0].SHA256[0] = testShard + 1
	twice := sampleSeenTags()
	twice.Tags[1].Tag = twice.Tags[0].Tag
	outside := sampleOwnShard()
	outside.Lines[0].Seq = 1
	notOwn := sampleRefused()
	notOwn.Segments[0].Own = false
	for what, err := range map[string]error{
		"anchors of another vault":           d.SaveAnchors(other),
		"a seen entry of another shard":      d.SaveSeenShard(testShard, elsewhere),
		"a tag twice":                        d.SaveSeenTags(twice),
		"a line of another own file":         d.SaveOwnTag(testTag, testOwnN, outside),
		"record bytes of a segment not own":  d.SaveRefused(notOwn),
		"record bytes in another's facts":    d.SaveFacts(otherFactsID, &Facts{Records: sampleOwnFacts().Records}),
		"an empty key file":                  d.SaveKeyFiles(&KeyFiles{Files: [][]byte{nil}}),
		"a nil value":                        d.SaveTimers(nil),
		"a set-aside id not its SHA-256's":   d.SaveAnchors(&Anchors{VaultID: testVault, SetAside: []SetAside{{ObjectID: fill16(1), SHA256: fill32(2)}}}),
		"an own line in an unknown state":    d.SaveOwnTag(testTag, 0, &OwnShard{Lines: []OwnLine{{Seq: 1, State: 9}}}),
		"a chunk list unknown with entries":  d.SaveRefused(&Refused{Segments: []RefusedSegment{{VersionsKnown: true, Versions: []RefusedVersion{{Chunks: []ChunkFact{{}}}}}}}),
		"versions unknown with entries":      d.SaveRefused(&Refused{Segments: []RefusedSegment{{Versions: []RefusedVersion{{Version: fill32(1)}}}}}),
		"bases unknown with entries":         d.SaveRefused(&Refused{Segments: []RefusedSegment{{VersionsKnown: true, Versions: []RefusedVersion{{Base: [][32]byte{fill32(2)}}}}}}),
		"a key file over 4 MiB":              d.SaveKeyFiles(&KeyFiles{Files: [][]byte{make([]byte, maxKeyFileSize+1)}}),
		"two key files with one object id":   d.SaveKeyFiles(&KeyFiles{Files: [][]byte{[]byte("a"), []byte("a")}}),
		"two key file entries of one SHA256": d.SaveAnchors(&Anchors{VaultID: testVault, Entries: []KeyFileEntry{{}, {}}}),
	} {
		if err == nil {
			t.Fatalf("%s: saved", what)
		}
	}
	entries, err := os.ReadDir(vaultPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("a refused save wrote %v", entries)
	}
}

// TestIdentityMismatchIsDamage puts the copies of one file at another file's
// name: a seen shard at another shard's, an own file at another tag's, a
// facts file at another object id's and anchors in another vault's state
// folder. Each body names what it is, so each is damaged there.
// Break it by: in LoadSeenShard, skip the comparison of the shard byte.
func TestIdentityMismatchIsDamage(t *testing.T) {
	d, root := openTest(t)
	saveAll(t, d)
	move := func(from, to string) {
		for _, s := range []string{"", secondSuffix} {
			writeFile(t, statePath(root, to)+s, readFile(t, statePath(root, from)+s))
		}
	}
	move(seenShardName(testShard), seenShardName(testShard+1))
	if _, err := d.LoadSeenShard(testShard + 1); !errors.Is(err, ErrDamaged) {
		t.Fatalf("seen shard: %v, want ErrDamaged", err)
	}
	move(ownShardName(testTag, testOwnN), ownShardName(testTag, testOwnN+1))
	if _, err := d.LoadOwnTag(testTag, testOwnN+1); !errors.Is(err, ErrDamaged) {
		t.Fatalf("own file: %v, want ErrDamaged", err)
	}
	move(factsName(ownFactsID), factsName(fill16(0x01)))
	if _, err := d.LoadFacts(fill16(0x01)); !errors.Is(err, ErrFactsDamaged) {
		t.Fatalf("facts: %v, want ErrFactsDamaged", err)
	}
	otherVault := testVault
	otherVault[15] ^= 1
	od, err := Open(root, otherVault)
	if err != nil {
		t.Fatal(err)
	}
	defer od.Close()
	for _, s := range []string{"", secondSuffix} {
		writeFile(t, filepath.Join(root, "vaults", hex.EncodeToString(otherVault[:]), anchorsName+s), readFile(t, statePath(root, anchorsName)+s))
	}
	if _, err := od.LoadAnchors(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("anchors of another vault: %v, want ErrDamaged", err)
	}
}
