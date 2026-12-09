// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// vectorSeedPrefix starts the seed of the test-vector stream (F-151).
const vectorSeedPrefix = "cc0/test-vectors/"

// Source is the one random source of the format: every nonce, salt, id,
// device tag, vault key and recovery key is drawn from a Source
// (docs/format-spec.md section 3). Production code obtains only the
// operating system's secure random source, from SystemSource; the zero
// Source is the same. The deterministic stream of the test vectors comes
// only from TestOnlySource (F-151, F-152).
//
// A Source from SystemSource is safe for concurrent use. One from
// TestOnlySource is not: the order of its draws is its meaning.
type Source struct {
	stream *vectorStream // nil means the operating system's source
}

// SystemSource returns the operating system's secure random source, the
// only Source production code uses.
func SystemSource() *Source {
	return &Source{}
}

// TestOnlySource returns the deterministic source of the test vector named
// vector (F-151): its seed is SHA-256 of "cc0/test-vectors/" || vector, and
// its bytes are SHA-256(seed || 0) || SHA-256(seed || 1) || …, each counter
// a big-endian u64. Each draw takes the next bytes of that stream.
//
// It is for tests and `make vectors` only (F-152, design D2). It stays in a
// non-test file so other packages' tests can use it; the internal/archtest
// rule fails any non-test file that refers to it.
func TestOnlySource(vector string) *Source {
	return &Source{stream: &vectorStream{
		seed: sha256.Sum256([]byte(vectorSeedPrefix + vector)),
		used: sha256.Size,
	}}
}

// Key draws a 32-byte key: a vault key or a recovery key (F-039, section 8).
func (s *Source) Key() (Key, error) {
	var k Key
	if err := s.read(k[:]); err != nil {
		return Key{}, err
	}
	return k, nil
}

// Salt draws a 16-byte salt: a key file's, pack's, segment's, slot's or
// `cutoff` block's.
func (s *Source) Salt() ([SaltSize]byte, error) {
	var salt [SaltSize]byte
	if err := s.read(salt[:]); err != nil {
		return [SaltSize]byte{}, err
	}
	return salt, nil
}

// ID draws a 16-byte id that is not all zero: a vault id, key id, device tag
// or node id (F-039, F-053, F-102, F-125). A draw of 16 zero bytes is
// discarded and the next 16 bytes are drawn; a second zero draw means the
// source is broken and is an error.
func (s *Source) ID() ([IDSize]byte, error) {
	return drawID(s.read)
}

// drawID draws an id through read, as ID describes.
func drawID(read func([]byte) error) ([IDSize]byte, error) {
	var id [IDSize]byte
	for range 2 {
		if err := read(id[:]); err != nil {
			return [IDSize]byte{}, err
		}
		if id != ([IDSize]byte{}) {
			return id, nil
		}
	}
	return [IDSize]byte{}, errors.New("seal: the random source gave an all-zero id twice")
}

// read fills p from the source.
func (s *Source) read(p []byte) error {
	if s == nil {
		return ErrNilSource
	}
	if s.stream != nil {
		s.stream.read(p)
		return nil
	}
	// crypto/rand.Read never returns an error in Go 1.24 and later; the check
	// stays in case that changes.
	if _, err := rand.Read(p); err != nil {
		return fmt.Errorf("seal: reading the system's random source: %w", err)
	}
	return nil
}

// vectorStream is the byte stream of F-151. It would repeat only after 2^64
// blocks, far beyond any test vector.
type vectorStream struct {
	seed    [sha256.Size]byte
	counter uint64            // number of the next block to make
	block   [sha256.Size]byte // the current block
	used    int               // bytes of block already drawn
}

// read fills p with the next bytes of the stream.
func (v *vectorStream) read(p []byte) {
	for len(p) > 0 {
		if v.used == len(v.block) {
			v.block = sha256.Sum256(binary.BigEndian.AppendUint64(v.seed[:], v.counter))
			v.counter++
			v.used = 0
		}
		n := copy(p, v.block[v.used:])
		v.used += n
		p = p[n:]
	}
}
