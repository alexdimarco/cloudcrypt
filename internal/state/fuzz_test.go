// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

// fuzzKind is one file kind for FuzzDecode: its decoder of a body, which
// returns a value with whatever the body names itself by, and its encoder
// of that value.
type fuzzKind struct {
	k      fileKind
	decode func(body []byte) (any, error)
	encode func(v any) ([]byte, error)
}

// The values of the kinds whose body names what it is.
type (
	fuzzSeenShard struct {
		b byte
		s *SeenShard
	}
	fuzzOwnShard struct {
		tag [16]byte
		n   uint32
		s   *OwnShard
	}
	fuzzFacts struct {
		id [16]byte
		f  *Facts
	}
	fuzzSentinelShard struct {
		b byte
		s *SentinelShard
	}
)

var fuzzKinds = []fuzzKind{
	{kindManifest, func(b []byte) (any, error) { return decodeManifest(b) }, func(v any) ([]byte, error) { return encodeManifest(v.([]manifestEntry)) }},
	{kindAnchors, func(b []byte) (any, error) { return decodeAnchors(b) }, func(v any) ([]byte, error) { return encodeAnchors(v.(*Anchors)) }},
	{kindKeyFiles, func(b []byte) (any, error) { return decodeKeyFiles(b) }, func(v any) ([]byte, error) { return encodeKeyFiles(v.(*KeyFiles)) }},
	{kindSeenShard, func(b []byte) (any, error) {
		sb, s, err := decodeSeenShard(b)
		return fuzzSeenShard{sb, s}, err
	}, func(v any) ([]byte, error) { x := v.(fuzzSeenShard); return encodeSeenShard(x.b, x.s) }},
	{kindSeenTags, func(b []byte) (any, error) { return decodeSeenTags(b) }, func(v any) ([]byte, error) { return encodeSeenTags(v.(*SeenTags)) }},
	{kindOwnChain, func(b []byte) (any, error) { return decodeOwnChain(b) }, func(v any) ([]byte, error) { return encodeOwnChain(v.(*OwnChain)) }},
	{kindOwnShard, func(b []byte) (any, error) {
		tag, n, s, err := decodeOwnShard(b)
		return fuzzOwnShard{tag, n, s}, err
	}, func(v any) ([]byte, error) { x := v.(fuzzOwnShard); return encodeOwnShard(x.tag, x.n, x.s) }},
	{kindRefused, func(b []byte) (any, error) { return decodeRefused(b) }, func(v any) ([]byte, error) { return encodeRefused(v.(*Refused)) }},
	{kindAccepted, func(b []byte) (any, error) { return decodeAccepted(b) }, func(v any) ([]byte, error) { return encodeAccepted(v.(*Accepted)) }},
	{kindFacts, func(b []byte) (any, error) {
		id, f, err := decodeFacts(b)
		return fuzzFacts{id, f}, err
	}, func(v any) ([]byte, error) { x := v.(fuzzFacts); return encodeFacts(x.id, x.f) }},
	{kindTimers, func(b []byte) (any, error) { return decodeTimers(b) }, func(v any) ([]byte, error) { return encodeTimers(v.(*Timers)) }},
	{kindSentinelShard, func(b []byte) (any, error) {
		sb, s, err := decodeSentinelShard(b)
		return fuzzSentinelShard{sb, s}, err
	}, func(v any) ([]byte, error) { x := v.(fuzzSentinelShard); return encodeSentinelShard(x.b, x.s) }},
}

// frameBody returns body framed as a file of kind k of this build's
// schema, so the fuzzer's bytes reach the body decoders past the hash.
func frameBody(k fileKind, body []byte) []byte {
	b := make([]byte, headerSize, frameSize+len(body))
	putHeader(b, k, schemaVersion, uint64(len(body)))
	b = append(b, body...)
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

// fuzzFile decodes file as a whole file of fk's kind and checks that it
// never panics, that a refusal is a *DecodeError or ErrNewer, and that a
// file that decodes encodes back to exactly itself.
func fuzzFile(t *testing.T, fk fuzzKind, file []byte) {
	var v any
	body, err := decodeFrame(fk.k, file)
	if err == nil {
		v, err = fk.decode(body)
	}
	if err != nil {
		var de *DecodeError
		if !errors.As(err, &de) && !errors.Is(err, ErrNewer) {
			t.Fatalf("%s: untyped error %v", fk.k.name(), err)
		}
		return
	}
	again, err := fk.encode(v)
	if err != nil || !bytes.Equal(again, file) {
		t.Fatalf("%s: a file that decodes does not encode back (%v):\n got %x\nwant %x", fk.k.name(), err, again, file)
	}
}

// fuzzPart is one decode FuzzDecode makes of its input: what it is, how
// many bytes it gives the decoder, and the check.
type fuzzPart struct {
	what string
	size int
	run  func(*testing.T)
}

// fuzzParts returns every decode of data: as each kind's whole file and as
// each kind's framed body, as a cache, and as a log.
func fuzzParts(data []byte) []fuzzPart {
	var parts []fuzzPart
	for _, fk := range fuzzKinds {
		framed := frameBody(fk.k, data)
		parts = append(parts,
			fuzzPart{fk.k.name() + " as a file", len(data), func(t *testing.T) { fuzzFile(t, fk, data) }},
			fuzzPart{fk.k.name() + " as a body", len(framed), func(t *testing.T) { fuzzFile(t, fk, framed) }})
	}
	return append(parts,
		fuzzPart{"the cache", len(data), func(t *testing.T) { fuzzCache(t, data) }},
		fuzzPart{"the log", 2 * len(data), func(t *testing.T) { fuzzLog(t, data) }})
}

// partBound is the most a decode of size bytes may allocate: 16 times its
// bytes plus fuzzAllocSlack (design 11.2, 11.5).
func partBound(size int) uint64 { return 16*uint64(size) + fuzzAllocSlack }

// FuzzDecode decodes arbitrary bytes as every kind of state file: as a
// whole file, and as a body framed with a header and hash that check, so
// the body decoders see the fuzzer's bytes. It also gives them to the
// cache's stream check (fuzzCache) and to the log's frame reader
// (fuzzLog). Nothing panics; every refusal is typed; whatever is accepted
// encodes back to the same bytes; and each decode allocates at most its
// own bound (fuzzDecode).
// Break it by: building with -tags cloudcrypt_plant_state_bug, which drops
// the check of a count against the bytes left (plant_on.go).
func FuzzDecode(f *testing.F) {
	for _, data := range sampleFiles(f) {
		f.Add(data)
		if len(data) >= frameSize {
			f.Add(data[headerSize : len(data)-hashSize])
		}
	}
	f.Add([]byte{})
	f.Add([]byte("CCST"))
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Fuzz(fuzzDecode)
}

// fuzzDecode is FuzzDecode's check of one input: every part of fuzzParts,
// each decode held to its own bound, partBound of the bytes it was given
// (design 11.2). Each measure stops the world, so the decodes are first
// measured together: since each one allocates at most what all of them do,
// a total within the smallest part's bound shows every part within its
// own. Otherwise each is measured alone against its own bound, which names
// the one that passed it.
func fuzzDecode(t *testing.T, data []byte) {
	parts := fuzzParts(data)
	least := uint64(math.MaxUint64)
	for _, p := range parts {
		least = min(least, partBound(p.size))
	}
	if n := allocatedBy(func() {
		for _, p := range parts {
			p.run(t)
		}
	}); n <= least {
		return
	}
	for _, p := range parts {
		if m := allocatedBy(func() { p.run(t) }); m > partBound(p.size) {
			t.Fatalf("%s: decoding %d bytes allocated %d, over its bound of %d", p.what, p.size, m, partBound(p.size))
		}
	}
}

// TestEachDecodeHeldToItsOwnBound gives FuzzDecode's check an input of
// about 10 KB that, as a seen shard's body, claims as many entries as it
// has bytes. Were an entry's minimum size too small for the bytes left,
// that one decode would allocate over its own bound while all the decodes
// together stayed within the bound of their sum, which a check of the sum
// alone lets through. It is not one of FuzzDecode's seeds, which run
// before the 30-second run of the planted bug of design 11.5 and would
// find it without fuzzing.
// Break it by: in kinds.go, set minSeenEntry to 1.
func TestEachDecodeHeldToItsOwnBound(t *testing.T) {
	claim := binary.BigEndian.AppendUint32([]byte{testShard}, 10_000)
	fuzzDecode(t, append(claim, make([]byte, 10_000)...))
}

// sampleFiles returns a file of every kind with the samples' values, a
// cache and a log.
func sampleFiles(tb testing.TB) [][]byte {
	var files [][]byte
	add := func(b []byte, err error) {
		if err != nil {
			tb.Fatal(err)
		}
		files = append(files, b)
	}
	m, err := encodeManifest([]manifestEntry{{name: anchorsName, written: true}, {name: seenShardName(testShard)}})
	add(m, err)
	add(encodeAnchors(sampleAnchors()))
	add(encodeKeyFiles(sampleKeyFiles()))
	add(encodeSeenShard(testShard, sampleSeenShard()))
	add(encodeSeenTags(sampleSeenTags()))
	add(encodeOwnChain(sampleOwnChain()))
	add(encodeOwnShard(testTag, testOwnN, sampleOwnShard()))
	add(encodeRefused(sampleRefused()))
	add(encodeAccepted(sampleAccepted()))
	add(encodeFacts(ownFactsID, sampleOwnFacts()))
	add(encodeFacts(otherFactsID, sampleOtherFacts()))
	add(encodeTimers(sampleTimers()))
	files = append(files, withSchema(files[1], 2))
	add(encodeSentinelShard(testShard, sampleSentinelShard()))
	cache := frameBody(kindCache, []byte("an opaque tree cache"))
	files = append(files, cache)
	var h [logHeaderSize]byte
	putHeader(h[:], kindLog, schemaVersion, logGenSize)
	copy(h[headerSize:], testGen[:])
	log := appendFrame(appendFrame(h[:], []byte("first block")), nil)
	files = append(files, log, log[logHeaderSize:])
	return files
}
