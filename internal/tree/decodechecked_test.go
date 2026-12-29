// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tree

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
	"testing/iotest"
)

// readCounter counts the bytes read through it.
type readCounter struct {
	r io.Reader
	n int
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestDecodeCheckedRefusesAtTheKey checks DecodeChecked (the main Claude
// session's decision G8 of 2026-12-15): its check is given the key, as
// Decode gives it, before any byte of the tables is read, and an error from
// it ends the decoding at once and is returned as it is, so the engine
// refuses a cache whose key it cannot use without decoding the snapshot.
// Read one byte at a time, a cache whose key the check refuses is read no
// further than the encoding of an empty snapshot under the same key, which
// is shorter than the cache; a check that accepts gives what Decode gives.
// Break it by: in DecodeChecked, call check once the tables are read.
func TestDecodeCheckedRefusesAtTheKey(t *testing.T) {
	_, st, key, enc := encodeSet(t, 3)
	var empty bytes.Buffer
	if err := Empty(st).Encode(&empty, key); err != nil {
		t.Fatal(err)
	}
	if empty.Len() >= len(enc) {
		t.Fatalf("setup: the cache holds %d bytes, an empty snapshot under its key %d; want more", len(enc), empty.Len())
	}
	key.Code = CodeVersion
	refused := errors.New("the key does not fit")
	var given CacheKey
	r := &readCounter{r: iotest.OneByteReader(bytes.NewReader(enc))}
	s, _, err := DecodeChecked(r, int64(len(enc)), st, func(k *CacheKey) error {
		given = *k
		return refused
	})
	if !errors.Is(err, refused) || s != nil || !reflect.DeepEqual(given, key) || r.n > empty.Len() {
		t.Errorf("DecodeChecked with a check that refuses gives %v, a snapshot %v, the check given the key %v, having read %d of %d bytes; want the check's error, none, the key, at most %d",
			err, s != nil, reflect.DeepEqual(given, key), r.n, len(enc), empty.Len())
	}
	want, wantKey, err := Decode(bytes.NewReader(enc), int64(len(enc)), st)
	if err != nil {
		t.Fatal(err)
	}
	got, gotKey, err := DecodeChecked(bytes.NewReader(enc), int64(len(enc)), st, func(*CacheKey) error { return nil })
	if err != nil {
		t.Fatalf("DecodeChecked with a check that accepts gives %v", err)
	}
	if !reflect.DeepEqual(gotKey, wantKey) || canonical(t, got) != canonical(t, want) {
		t.Errorf("DecodeChecked with a check that accepts gives another key or snapshot than Decode: key equal %v", reflect.DeepEqual(gotKey, wantKey))
	}
}
