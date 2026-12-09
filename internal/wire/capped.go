// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package wire

import (
	"errors"
	"fmt"
	"io"
	"math"
)

// firstRead is the buffer ReadCapped starts with, so a small cap or a small
// file costs little.
const firstRead = 512

// maxEmptyReads is how many reads in a row may return no bytes and no
// error before ReadCapped gives up.
const maxEmptyReads = 100

// ReadCapped reads all of src, a file of a type whose cap is max bytes
// (F-007: key file F-086, pack F-098, segment F-117). It takes at most
// max + 1 bytes from src, so a file that grows during the read is noticed,
// and refuses more than max bytes as TooLarge (ErrOverCap) with no partial
// result. Its buffer never holds more than max + 1 bytes. An error from src
// other than io.EOF is returned wrapped, with no class: the caller decides
// what a failed read means (F-161). A source that returns no bytes and no
// error 100 times in a row gives io.ErrNoProgress, wrapped the same way, as
// bufio does. A max that is negative or math.MaxInt is ErrInvalidArgument.
func ReadCapped(src io.Reader, max int) ([]byte, error) {
	if max < 0 || max == math.MaxInt {
		return nil, fmt.Errorf("%w: cap %d", ErrInvalidArgument, max)
	}
	limit := max + 1
	buf := make([]byte, 0, min(limit, firstRead))
	empty := 0 // reads in a row that returned no bytes and no error
	for {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), cap(buf)+min(cap(buf), limit-cap(buf)))
			copy(grown, buf)
			buf = grown
		}
		n, err := src.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > max {
			return nil, refuse(TooLarge, max, ErrOverCap)
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, fmt.Errorf("wire: read: %w", err)
		}
		if n > 0 {
			empty = 0
		} else if empty++; empty == maxEmptyReads {
			return nil, fmt.Errorf("wire: read: %w", io.ErrNoProgress)
		}
	}
}
