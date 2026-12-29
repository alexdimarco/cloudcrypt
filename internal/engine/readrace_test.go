// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
)

// TestReadBesideNewKeysAndClose checks Read and MatchContent beside a
// refresh that publishes a new copy of the session's keys, and beside Close
// (design 5.1 and 5.3: neither takes the gate; the slice 4 plan's 2.3,
// readRing, and its sub-step 12; the main Claude session's decision J29 of
// 2026-12-15, the reading round's open item). Four readers read, again and
// again, a file of three chunks of 50 KiB in a pack and a file of one inline
// chunk, each through Read, its reader read in pieces of 32 KiB (io.Copy),
// and MatchContent, while 12 refreshes each meet a new key file of K1 whose
// history block names a key of its own (F-064), a new candidate key, so that
// each refresh publishes a new copy of the keys and wipes the one it
// replaces (publishReadRing); then Close wipes the last copy while they
// read. Until Close begins, every read gives the file's bytes, every match
// is true and no call fails; from then on, each call gives those bytes and
// that match or ErrClosed, never another error; the copy is replaced at each
// refresh; each reader reads before Close; and each ends. Under the race
// detector, a read of a copy that its replacement or Close wipes at the same
// time is a data race, which fails the test.
//
// F-094 and F-045 are the closest rules (the plan's decision Q7): each chunk
// is read by its frame (F-094) and checked against its chunk id under the
// key (F-045), so a read under a key that a wipe overwrote is refused; the
// copy of the keys itself is no rule's.
//
// Rules: F-094, F-045.
// Break it by: in readRing.with, read the copy without its read lock; or,
// in readRing.wipe, wipe the copy without its write lock; either fails
// under the race detector.
func TestReadBesideNewKeysAndClose(t *testing.T) {
	tv := newTestVault(t, "read beside new keys")
	k1 := tv.newKey(0)
	const p1 = "the first password"
	o, clock := testOptions(t, "read beside new keys, the device")
	f := newVaultFolder(t)
	putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1))
	var big [][]byte
	for i := range 3 {
		big = append(big, bytes.Repeat([]byte{byte('p' + i)}, 50<<10))
	}
	pack, refs := packOf(t, tv, k1, big...)
	plantFile(t, f.Root(), format.PackPath(refs[0].Object), pack)
	small := []byte("a file of one inline chunk, read beside refreshes and Close")
	ic, iref := inlineOf(t, k1, small)
	packed, inline := format.NodeID{0x47, 1}, format.NodeID{0x47, 2}
	seg := tv.inlineSegmentOf(k1, 0x47, 1, [32]byte{}, []format.InlineChunk{ic},
		filePut(packed, "packed", 1, refs), filePut(inline, "inline", 1, []format.ChunkRef{iref}))
	plantFile(t, f.Root(), "log/"+segName(seg), seg)
	v := mustOpen(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	defer v.Close()
	files := []struct {
		e    Entry
		want []byte
	}{{headEntry(t, v, packed), bytes.Join(big, nil)}, {headEntry(t, v, inline), small}}

	const readers = 4
	var closing atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var problems []string
	reads := make([]int, readers)
	note := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if len(problems) < 20 {
			problems = append(problems, fmt.Sprintf(format, args...))
		}
	}
	// failed reports whether err fails a call: any error but ErrClosed, and
	// ErrClosed before Close begins. closing is set before Close is called,
	// so it is set by the time a call can give ErrClosed.
	failed := func(err error) bool {
		return err != nil && (!errors.Is(err, ErrClosed) || !closing.Load())
	}
	for g := range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				file := files[(g+n)%2]
				ra, size, err := v.Read(t.Context(), file.e)
				if failed(err) {
					note("reader %d: Read gives %v", g, err)
				}
				if err == nil {
					var out bytes.Buffer
					_, err = io.Copy(writerOnly{&out}, io.NewSectionReader(ra, 0, size))
					switch {
					case failed(err):
						note("reader %d: reading gives %v", g, err)
					case err == nil && !bytes.Equal(out.Bytes(), file.want):
						note("reader %d: reading gives %d other bytes", g, out.Len())
					}
				}
				ok, merr := v.MatchContent(t.Context(), file.e.KeyID, file.e.Chunks, bytes.NewReader(file.want))
				switch {
				case failed(merr):
					note("reader %d: MatchContent gives %v", g, merr)
				case merr == nil && !ok:
					note("reader %d: MatchContent finds no match", g)
				}
				if err == nil && merr == nil {
					reads[g]++
				}
			}
		}()
	}

	copies, before := 0, v.rkeys.Load()
	for i := range 12 {
		putKeyFile(t, f, uint64(i+1), tv.keyFile(k1, uint64(i+1), p1, withHistory(tv.newKey(0))))
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		if now := v.rkeys.Load(); now != before {
			copies++
			before = now
		}
	}
	closing.Store(true)
	if err := v.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	close(stop)
	wg.Wait()
	for _, p := range problems {
		t.Error(p)
	}
	if copies != 12 {
		t.Errorf("the 12 refreshes replaced the copy of the keys %d times; want 12, one each", copies)
	}
	for g, n := range reads {
		if n == 0 {
			t.Errorf("reader %d read nothing before Close; the test reads beside no refresh", g)
		}
	}
	t.Logf("the readers read %v times before Close; the copy of the keys was replaced %d times", reads, copies)
}
