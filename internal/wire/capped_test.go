// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

// countingReader yields an endless run of 'x' bytes and counts them.
type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	c.n += len(p)
	return len(p), nil
}

// TestReadCapped checks that a file at its cap is read whole, that one byte
// more is refused as too large with no partial result, that no more than
// cap + 1 bytes are taken from an endless source, and that a read error is
// returned wrapped and without a class.
// Rules: F-007, F-008.
// Break it by: in ReadCapped, return buf[:max], nil instead of refusing
// when more than max bytes arrive, so a file longer than its cap is
// returned cut short.
func TestReadCapped(t *testing.T) {
	data := bytes.Repeat([]byte{'d'}, 1000)
	got, err := ReadCapped(iotest.OneByteReader(bytes.NewReader(data)), 1000)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("ReadCapped at the cap = %d bytes, %v; want 1000", len(got), err)
	}
	got, err = ReadCapped(bytes.NewReader(data), 999)
	if got != nil {
		t.Errorf("refused ReadCapped returned %d bytes", len(got))
	}
	wantRefusal(t, err, TooLarge, ErrOverCap, 999)

	src := &countingReader{}
	_, err = ReadCapped(src, 5000)
	wantRefusal(t, err, TooLarge, ErrOverCap, 5000)
	if src.n > 5001 {
		t.Errorf("ReadCapped took %d bytes from an endless source, want at most 5001", src.n)
	}

	if got, err := ReadCapped(bytes.NewReader(nil), 0); err != nil || len(got) != 0 {
		t.Errorf("empty source = %q, %v; want empty", got, err)
	}
	if _, err := ReadCapped(bytes.NewReader([]byte{1}), 0); !errors.Is(err, TooLarge) {
		t.Errorf("one byte with cap 0 = %v, want too large", err)
	}

	boom := errors.New("disk gone")
	_, err = ReadCapped(iotest.ErrReader(boom), 10)
	if !errors.Is(err, boom) || ClassOf(err) != 0 {
		t.Errorf("read error = %v, want it wrapped with no class", err)
	}
	got, err = ReadCapped(iotest.DataErrReader(bytes.NewReader([]byte("abc"))), 3)
	if err != nil || string(got) != "abc" {
		t.Errorf("data with io.EOF = %q, %v; want \"abc\"", got, err)
	}
	if _, err := ReadCapped(bytes.NewReader(nil), -1); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("negative cap = %v, want ErrInvalidArgument", err)
	}
}

// stuckReader returns no bytes and no error, as io.Reader allows but
// discourages, until it has been called 1,000 times; then it says io.EOF.
type stuckReader struct{ calls int }

func (s *stuckReader) Read([]byte) (int, error) {
	s.calls++
	if s.calls > 1000 {
		return 0, io.EOF
	}
	return 0, nil
}

// TestReadCappedNoProgress checks that ReadCapped gives up on a source that
// keeps returning no bytes and no error, as bufio does, instead of looping
// for ever, and returns io.ErrNoProgress wrapped and without a class.
// Rules: F-007, F-159.
// Break it by: in ReadCapped, drop the count of empty reads.
func TestReadCappedNoProgress(t *testing.T) {
	src := &stuckReader{}
	got, err := ReadCapped(src, 10)
	if got != nil || !errors.Is(err, io.ErrNoProgress) || ClassOf(err) != 0 {
		t.Fatalf("ReadCapped = %q, %v; want io.ErrNoProgress with no class", got, err)
	}
	if src.calls > 100 {
		t.Fatalf("ReadCapped called Read %d times, want at most 100", src.calls)
	}
}
