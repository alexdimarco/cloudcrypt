// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// wantRefusal fails t unless err is a *DecodeError whose reason holds
// reason.
func wantRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	var de *DecodeError
	if !errors.As(err, &de) || !strings.Contains(de.Reason, reason) {
		t.Fatalf("got %v, want a *DecodeError saying %q", err, reason)
	}
}

// TestCapsRefuseBeforeAllocating checks 6.1's rule that every count and
// length is checked against a cap of its kind and against the bytes left
// before anything is allocated: a count over its cap is refused even when
// the bytes to hold every item are there; a count under its cap that the
// bytes left cannot hold is refused; a length over its cap is refused; and
// a file larger than its kind's cap is not read. None of them allocates
// more than a little.
// Break it by: in reader.count, drop the comparison with max.
func TestCapsRefuseBeforeAllocating(t *testing.T) {
	const little = 64 << 10
	var err error

	// timers: LastFullListing, then a count of files not delivered one over
	// the cap, with 12 bytes (an empty name and a time) for each of them.
	body := binary.BigEndian.AppendUint64(nil, 0)
	body = binary.BigEndian.AppendUint32(body, maxTimers+1)
	body = append(body, make([]byte, (maxTimers+1)*12)...)
	n := allocatedBy(func() { _, err = decodeTimers(body) })
	wantRefusal(t, err, "over the cap")
	if n > little {
		t.Fatalf("a count over its cap allocated %d bytes", n)
	}

	// sentinel/xx: a count of rows one over the cap, seen/xx's, with 24
	// bytes (an object id and a time) for each of them.
	body = binary.BigEndian.AppendUint32([]byte{testShard}, maxSentinelRows+1)
	body = append(body, make([]byte, (maxSentinelRows+1)*missingRowSize)...)
	n = allocatedBy(func() { _, _, err = decodeSentinelShard(body) })
	wantRefusal(t, err, "over the cap")
	if n > little {
		t.Fatalf("a count of first-missing times over its cap allocated %d bytes", n)
	}

	// own/chain: a count of old tags at its cap, with no bytes for them.
	body = binary.BigEndian.AppendUint32(make([]byte, 16+8+32), maxOldTags)
	n = allocatedBy(func() { _, err = decodeOwnChain(body) })
	wantRefusal(t, err, "bytes left")
	if n > little {
		t.Fatalf("a count over the bytes left allocated %d bytes", n)
	}

	// keyfiles: one key file one byte over 4 MiB (F-086).
	body = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 1), maxKeyFileSize+1)
	body = append(body, make([]byte, maxKeyFileSize+1)...)
	n = allocatedBy(func() { _, err = decodeKeyFiles(body) })
	wantRefusal(t, err, "over the cap")
	if n > little {
		t.Fatalf("a length over its cap allocated %d bytes", n)
	}

	// A timers file larger than its kind's cap: only its header is read.
	d, root := openTest(t)
	f, err := os.Create(statePath(root, timersName))
	if err != nil {
		t.Fatal(err)
	}
	var h [headerSize]byte
	putHeader(h[:], kindTimers, schemaVersion, maxBodyTimers+1)
	f.Write(h[:])
	f.Truncate(frameSize + maxBodyTimers + 1)
	f.Close()
	var got *Timers
	n = allocatedBy(func() { got, err = d.LoadTimers() })
	if err != nil || !reflect.DeepEqual(got, &Timers{}) {
		t.Fatalf("an oversized timers file: %+v, %v; want empty", got, err)
	}
	if n > little {
		t.Fatalf("an oversized file allocated %d bytes", n)
	}

	// A sentinel/xx file larger than its kind's cap: the same.
	sp := statePath(root, sentinelShardName(testShard))
	if err := os.MkdirAll(filepath.Dir(sp), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err = os.Create(sp)
	if err != nil {
		t.Fatal(err)
	}
	putHeader(h[:], kindSentinelShard, schemaVersion, maxBodySentinelShard+1)
	f.Write(h[:])
	f.Truncate(frameSize + maxBodySentinelShard + 1)
	f.Close()
	var shard *SentinelShard
	n = allocatedBy(func() { shard, err = d.LoadSentinelShard(testShard) })
	if err != nil || !reflect.DeepEqual(shard, &SentinelShard{}) {
		t.Fatalf("an oversized sentinel/xx file: %+v, %v; want empty", shard, err)
	}
	if n > little {
		t.Fatalf("an oversized sentinel/xx file allocated %d bytes", n)
	}
}

// TestDecodeFrameRefusals checks each refusal of the framing every state
// file shares (6.1), and that each is a *DecodeError except a newer
// schema, which is ErrNewer.
// Break it by: in decodeFrame, skip the check of the byte after the file
// kind.
func TestDecodeFrameRefusals(t *testing.T) {
	good, err := encodeOwnChain(sampleOwnChain())
	if err != nil {
		t.Fatal(err)
	}
	if body, err := decodeFrame(kindOwnChain, good); err != nil || !bytes.Equal(body, good[headerSize:len(good)-hashSize]) {
		t.Fatalf("a good file: %v", err)
	}
	edit := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	rehash := func(b []byte) []byte { return withSchema(b, binary.BigEndian.Uint16(b[4:])) }
	for _, c := range []struct {
		what   string
		data   []byte
		reason string
	}{
		{"short", good[:frameSize-1], "shorter than a header"},
		{"magic", rehash(edit(func(b []byte) { b[0] = 'X' })), "CCST"},
		{"kind", rehash(edit(func(b []byte) { b[6] = byte(kindAnchors) })), "file kind"},
		{"reserved byte", rehash(edit(func(b []byte) { b[7] = 1 })), "after the file kind"},
		{"length", rehash(edit(func(b []byte) { b[15]++ })), "body length"},
		{"hash", edit(func(b []byte) { b[20] ^= 1 }), "SHA-256"},
		{"older", withSchema(good, 0), "older"},
		{"trailing", rehashBody(good, append(bodyOf(good), 0)), "after the last field"},
	} {
		_, err := decodeFrame(kindOwnChain, c.data)
		if err == nil {
			_, err = decodeOwnChain(c.data[headerSize : len(c.data)-hashSize])
		}
		wantRefusal(t, err, c.reason)
	}
	if _, err := decodeFrame(kindOwnChain, withSchema(good, 2)); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer: %v, want ErrNewer", err)
	}
	big := make([]byte, 0, frameSize+maxBodyOwnChain+1)
	big = append(big, good[:headerSize]...)
	big = append(big, make([]byte, maxBodyOwnChain+1)...)
	big = append(big, make([]byte, hashSize)...)
	wantRefusal(t, func() error { _, err := decodeFrame(kindOwnChain, rehashBody(big, bodyOf(big))); return err }(), "over the cap")
}

// TestUnknownMarksHoldNoEntries checks that a list marked unknown in
// refused holds nothing, on both sides: the encoder refuses a segment whose
// versions are marked unknown and that holds versions, a version whose
// bases are marked unknown and that holds bases, and one whose chunk list
// is marked unknown and that holds chunks; and the decoder refuses a body
// that holds any of them, so the two sides agree (7.5, M2-D60, and the
// notes of 2026-12-09 beside 6.2 on the budget of refused and beside 7.5
// on unknown bases).
// Break it by: in decodeRefused, drop the check that a segment whose
// versions are marked unknown holds none.
func TestUnknownMarksHoldNoEntries(t *testing.T) {
	version := func(chunksKnown, chunks bool) RefusedVersion {
		v := RefusedVersion{Version: fill32(0x93), Node: fill16(0x31), Kind: 0x01, ChunksKnown: chunksKnown}
		if chunks {
			v.Chunks = []ChunkFact{{ChunkID: fill32(0x98), PlainLen: 4096}}
		}
		return v
	}
	inSegment := func(v RefusedVersion) *Refused {
		return &Refused{Segments: []RefusedSegment{{SHA256: fill32(0x91), VersionsKnown: true, Versions: []RefusedVersion{v}}}}
	}
	for _, c := range []struct {
		what   string
		value  func(known, entries bool) *Refused // the list's mark, and whether it holds entries
		reason string
	}{
		{"a segment's versions", func(known, entries bool) *Refused {
			s := RefusedSegment{SHA256: fill32(0x91), VersionsKnown: known}
			if entries {
				s.Versions = []RefusedVersion{version(false, false)}
			}
			return &Refused{Segments: []RefusedSegment{s}}
		}, "versions marked unknown"},
		{"a version's bases", func(known, entries bool) *Refused {
			v := version(false, false)
			v.BaseKnown = known
			if entries {
				v.Base = [][32]byte{fill32(0x94)}
			}
			return inSegment(v)
		}, "bases marked unknown"},
		{"a put's chunk list", func(known, entries bool) *Refused {
			return inSegment(version(known, entries))
		}, "chunk list marked unknown"},
	} {
		if _, err := encodeRefused(c.value(false, true)); err == nil {
			t.Fatalf("%s: marked unknown and holding entries, it was encoded", c.what)
		}
		set, err1 := encodeRefused(c.value(true, false))
		unset, err2 := encodeRefused(c.value(false, false))
		full, err3 := encodeRefused(c.value(true, true))
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		// The mark is the first byte where the files of the empty list,
		// marked known and marked unknown, differ.
		off := 0
		for off < len(set) && off < len(unset) && set[off] == unset[off] {
			off++
		}
		if len(set) != len(unset) || off < headerSize || off >= len(set)-hashSize {
			t.Fatalf("%s: the mark is not one byte of the body", c.what)
		}
		bad := bodyOf(full)
		bad[off-headerSize] = 0
		_, err := decodeRefused(bad)
		wantRefusal(t, err, c.reason)
	}
}

// bodyOf returns the body of a state file.
func bodyOf(data []byte) []byte { return bytes.Clone(data[headerSize : len(data)-hashSize]) }

// rehashBody returns the file data with body as its body, its length and
// hash set to match.
func rehashBody(data, body []byte) []byte {
	b := append(bytes.Clone(data[:headerSize]), body...)
	binary.BigEndian.PutUint64(b[8:], uint64(len(body)))
	b = append(b, make([]byte, hashSize)...)
	return withSchema(b, binary.BigEndian.Uint16(b[4:]))
}
