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
	"slices"
	"strconv"
	"strings"
)

// The body of each file kind. Every encoder writes a whole file (encoder);
// every decoder reads one body, checks each count against its cap and the
// bytes left before allocating (reader), refuses a flag that is not 0 or
// 1, a repeated key where the type says keys are unique and any byte after
// the last field, and returns a *DecodeError on any refusal. So a value
// has exactly one encoding, and a body that decodes encodes back to itself
// (FuzzDecode checks it).
//
// Fixed-size fields are written as they are; counts and lengths are u32,
// times i64 and flags one byte; lists are a count and their items, in the
// order the value holds them.

// manifestEntry is one durable file the manifest names (6.1, M2R-25), and
// whether it is known to be written. A name is listed "being written"
// before the file's first write and "written" after both copies are on
// disk, so a crash between the two leaves no false damage behind
// [judgement: M2R-25 lists a file before its first write, and a crash
// right after would otherwise read as a lost file].
type manifestEntry struct {
	name    string
	written bool
}

// The names of the durable files, relative to the vault's state folder.
const (
	manifestName = "manifest"
	anchorsName  = "anchors"
	keyFilesName = "keyfiles"
	seenTagsName = "seen/tags"
	ownChainName = "own/chain"
	refusedName  = "refused"
	acceptedName = "accepted"
	timersName   = "timers"
	secondSuffix = ".2"
)

// fixedDurableNames are the durable files whose names do not vary.
var fixedDurableNames = []string{anchorsName, keyFilesName, seenTagsName, ownChainName, refusedName, acceptedName}

func seenShardName(b byte) string { return "seen/" + hex.EncodeToString([]byte{b}) }

// sentinelShardName is the name of the rebuildable file that holds the
// first-missing times of the rows of seen shard b (SentinelShard).
func sentinelShardName(b byte) string { return "sentinel/" + hex.EncodeToString([]byte{b}) }

func ownShardName(tag [16]byte, n uint32) string {
	return "own/" + hex.EncodeToString(tag[:]) + "-" + strconv.FormatUint(uint64(n), 10)
}

func factsName(id [16]byte) string {
	h := hex.EncodeToString(id[:])
	return "facts/" + h[:2] + "/" + h
}

// isLowerHex reports whether s is n lower-case hexadecimal characters.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isDecimalU32 reports whether s is a decimal number of at most 2^32 - 1
// with no leading zero, as ownShardName writes it.
func isDecimalU32(s string) bool {
	if s == "" || (s[0] == '0' && len(s) > 1) {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// isDurableName reports whether name is the name of a durable file other
// than the manifest, as this build writes it. The names are part of schema
// 1: decodeManifest refuses a name this function does not accept, so a
// build that added a durable file under schema 1 would write a manifest
// that this build reads as damaged, not as newer. Adding or changing a name
// needs a new schema version of the manifest.
func isDurableName(name string) bool {
	for _, f := range fixedDurableNames {
		if name == f {
			return true
		}
	}
	if b, ok := strings.CutPrefix(name, "seen/"); ok {
		return isLowerHex(b, 2)
	}
	if b, ok := strings.CutPrefix(name, "own/"); ok {
		tag, n, cut := strings.Cut(b, "-")
		return cut && isLowerHex(tag, 32) && isDecimalU32(n)
	}
	return false
}

// minDurableName is the length of the shortest durable name ("anchors",
// "refused", "seen/00").
const minDurableName = 7

func encodeManifest(m []manifestEntry) ([]byte, error) {
	e := newEncoder(kindManifest)
	writeList(e, m, maxManifestNames, "names", func(e *encoder, x manifestEntry) {
		e.str(x.name, maxManifestName, "name")
		e.flag(x.written)
	})
	return e.finish()
}

func decodeManifest(body []byte) ([]manifestEntry, error) {
	r := newReader(kindManifest, body)
	seen := map[string]bool{}
	m := readList(r, maxManifestNames, 4+minDurableName+1, "names", func(r *reader) manifestEntry {
		x := manifestEntry{name: r.str(maxManifestName, "name"), written: r.flag()}
		switch {
		case r.err != nil:
		case !isDurableName(x.name):
			r.fail(fmt.Sprintf("%q is not the name of a durable file", x.name))
		case seen[x.name]:
			r.fail(fmt.Sprintf("%q is listed twice", x.name))
		default:
			seen[x.name] = true
		}
		return x
	})
	if err := r.done(); err != nil {
		return nil, err
	}
	return m, nil
}

// Minimum encoded sizes of list items, for reader.count.
const (
	minKeyFileEntry   = 32 + 8 + 16 + 4 + 2 + 4 + 4 + 8 + 1
	minCutoff         = 32 + 16 + 4 + 4 + 1
	runSize           = 16 + 4 + 8 + 32
	setAsideSize      = 16 + 32 + 1 + 8 + 1
	triggerSize       = 16 + 32
	minKeyFile        = 4 + 1
	minSeenEntry      = 32 + 8 + 8 + 4 + 16 + 8 + 32 + 16 + 1
	seenTagSize       = 16 + 8 + 32 + 8
	ownLineSize       = 8 + 32 + 16 + 1
	minRefusedSegment = 32 + 16 + 16 + 8 + 32 + 4 + 8 + 1 + 8 + 1 + 1 + 1 + 1 + 4
	minRefusedVersion = 32 + 16 + 1 + 1 + 4 + 1 + 4 + 4
	chunkFactSize     = 32 + 4
	acceptedVerSize   = 32 + 16 + 1 + 1
	acceptedSegSize   = 16 + 16 + 8
	missingRowSize    = 16 + 8
	otherFactSize     = 32 + 16 + 1
	minOwnFact        = otherFactSize + 4
)

// checkObjectID refuses an entry whose SHA-256 is known and whose object id
// is not its first 16 bytes.
func checkObjectID(r *reader, id [16]byte, sum [32]byte, what string) {
	if sum != ([32]byte{}) && id != objectIDOf(sum) {
		r.fail(what + ": the object id is not the first 16 bytes of the SHA-256")
	}
}

func encodeAnchors(a *Anchors) ([]byte, error) {
	e := newEncoder(kindAnchors)
	e.raw(a.VaultID[:])
	e.u64(a.MarkFileGen)
	e.u32(a.MarkKeyGen)
	writeList(e, a.Entries, maxKeyFileEntries, "key file entries", func(e *encoder, x KeyFileEntry) {
		e.raw(x.SHA256[:])
		e.u64(x.FileGen)
		e.raw(x.KeyID[:])
		e.u32(x.KeyGen)
		e.u16(x.MinWriter)
		writeIDs(e, x.History, maxHistoryIDs, "history key ids")
		writeList(e, x.Cutoffs, maxCutoffs, "cutoff blocks", func(e *encoder, c Cutoff) {
			e.raw(c.BodyHash[:])
			e.raw(c.SealingKeyID[:])
			writeIDs(e, c.Retired, maxRetiredPerBlock, "retired key ids of a block")
			writeList(e, c.Runs, maxRuns, "runs", func(e *encoder, run Run) {
				e.raw(run.Tag[:])
				e.u32(run.Count)
				e.u64(run.NewestSeq)
				e.raw(run.NewestHash[:])
			})
			e.flag(c.RecordedDuringHold)
		})
		e.i64(x.FirstAuthenticated)
		e.flag(x.AcceptedGone)
	})
	writeIDs(e, a.Superseded, maxKeyIDs, "superseded key ids")
	writeIDs(e, a.Retired, maxKeyIDs, "retired key ids")
	writeList(e, a.SetAside, maxSetAside, "set-aside entries", func(e *encoder, s SetAside) {
		e.raw(s.ObjectID[:])
		e.raw(s.SHA256[:])
		e.u8(s.Reason)
		e.i64(s.Date)
		e.flag(s.AbsentWhenSetAside)
	})
	e.flag(a.Hold != nil)
	if a.Hold != nil {
		e.i64(a.Hold.Since)
		writeList(e, a.Hold.Triggers, maxTriggers, "hold triggers", func(e *encoder, t HoldTrigger) {
			e.raw(t.ObjectID[:])
			e.raw(t.SHA256[:])
		})
	}
	return e.finish()
}

func decodeAnchors(body []byte) (*Anchors, error) { return readAnchors(newReader(kindAnchors, body)) }

// checkAnchors reads body back as decodeAnchors does, with a check reader
// (newCheckReader): every read and every check that decodeAnchors makes,
// so it refuses exactly the bodies decodeAnchors refuses, with the same
// error, while it keeps none of the lists, and anchors has no field of
// bytes or text to copy. It is the check SaveAnchors makes of the file it
// is about to write (checkWritten), which therefore holds no decoded copy
// beside the file (the main Claude session's decision J80 of 2026-12-26;
// cause C1 of round 2's analysis of the keys/ flood: 6.23 MiB at the
// flood's size). It gives no value.
func checkAnchors(body []byte) (struct{}, error) {
	_, err := readAnchors(newCheckReader(kindAnchors, body))
	return struct{}{}, err
}

// readAnchors is decodeAnchors and checkAnchors. None of its checks reads a
// list readList gives, which is nil from a check reader: they read the
// fields of one item, and the map of the SHA-256s read so far.
func readAnchors(r *reader) (*Anchors, error) {
	a := &Anchors{VaultID: r.id16(), MarkFileGen: r.u64(), MarkKeyGen: r.u32()}
	seen := map[[32]byte]bool{}
	a.Entries = readList(r, maxKeyFileEntries, minKeyFileEntry, "key file entries", func(r *reader) KeyFileEntry {
		x := KeyFileEntry{SHA256: r.hash32(), FileGen: r.u64(), KeyID: r.id16(), KeyGen: r.u32(), MinWriter: r.u16()}
		x.History = readIDs(r, maxHistoryIDs, "history key ids")
		x.Cutoffs = readList(r, maxCutoffs, minCutoff, "cutoff blocks", func(r *reader) Cutoff {
			c := Cutoff{BodyHash: r.hash32(), SealingKeyID: r.id16()}
			c.Retired = readIDs(r, maxRetiredPerBlock, "retired key ids of a block")
			c.Runs = readList(r, maxRuns, runSize, "runs", func(r *reader) Run {
				return Run{Tag: r.id16(), Count: r.u32(), NewestSeq: r.u64(), NewestHash: r.hash32()}
			})
			c.RecordedDuringHold = r.flag()
			return c
		})
		x.FirstAuthenticated = r.i64()
		x.AcceptedGone = r.flag()
		if r.err == nil && seen[x.SHA256] {
			r.fail("two key file entries have one SHA-256")
		}
		seen[x.SHA256] = true
		return x
	})
	a.Superseded = readIDs(r, maxKeyIDs, "superseded key ids")
	a.Retired = readIDs(r, maxKeyIDs, "retired key ids")
	a.SetAside = readList(r, maxSetAside, setAsideSize, "set-aside entries", func(r *reader) SetAside {
		s := SetAside{ObjectID: r.id16(), SHA256: r.hash32(), Reason: r.u8(), Date: r.i64(), AbsentWhenSetAside: r.flag()}
		checkObjectID(r, s.ObjectID, s.SHA256, "a set-aside entry")
		return s
	})
	if r.flag() {
		a.Hold = &Hold{Since: r.i64()}
		a.Hold.Triggers = readList(r, maxTriggers, triggerSize, "hold triggers", func(r *reader) HoldTrigger {
			t := HoldTrigger{ObjectID: r.id16(), SHA256: r.hash32()}
			checkObjectID(r, t.ObjectID, t.SHA256, "a hold trigger")
			return t
		})
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return a, nil
}

// errEmptyKeyFile refuses a key file of no bytes, which no vault holds.
var errEmptyKeyFile = errors.New("state: keyfiles: a key file of 0 bytes")

// keyFilesOneID is decodeKeyFiles' refusal of a key file whose object id
// an earlier one has, which writeKeyFilesBody gives too.
const keyFilesOneID = "two key files have one object id"

// encodeKeyFiles returns the whole file of keyfiles k, as SaveKeyFiles
// streams it (writeKeyFilesBody) between the header and the hash.
func encodeKeyFiles(k *KeyFiles) ([]byte, error) {
	e := newEncoder(kindKeyFiles)
	writeList(e, k.Files, maxKeyFiles, "key files", func(e *encoder, f []byte) {
		if len(f) == 0 {
			e.refuse(errEmptyKeyFile)
		}
		e.bytes(f, maxKeyFileSize, "key file")
	})
	return e.finish()
}

// keyFilesBody returns the length of the body that encodeKeyFiles writes
// for k, or the error it gives for k, making its checks in its order
// without encoding anything: a count over maxKeyFiles; then the first key
// file, in order, that is empty or over maxKeyFileSize; then a body over the
// cap of keyfiles.
func keyFilesBody(k *KeyFiles) (int64, error) {
	e := &encoder{k: kindKeyFiles}
	if n := len(k.Files); n > maxKeyFiles {
		e.overCap("key files", n, maxKeyFiles)
		return 0, e.err
	}
	body := int64(4)
	for _, f := range k.Files {
		if len(f) == 0 {
			e.refuse(errEmptyKeyFile)
		}
		if len(f) > maxKeyFileSize {
			e.overCap("key file length", len(f), maxKeyFileSize)
		}
		body += 4 + int64(len(f))
	}
	if e.err != nil {
		return 0, e.err
	}
	return body, overBody(kindKeyFiles, body)
}

// writeKeyFilesBody writes to w the body of keyfiles k, the bytes
// encodeKeyFiles puts between the header and the hash, a key file at a time,
// so that the body is never held whole and no key file is copied to be
// checked (the main Claude session's decision J80 of 2026-12-26, as
// writeAcceptedBody writes accepted's since its decision J55 of 2026-12-15).
// Before anything is written it refuses what encodeKeyFiles refuses, with
// the same error (keyFilesBody). Then the count and each key file's length
// are encoded, read back with decodeKeyFiles' reader and written, and each
// key file is written from k itself once it passes the checks decodeKeyFiles
// makes of it: not empty and within maxKeyFileSize, which keyFilesBody
// checked, and of an object id no earlier key file has, refused with the
// error that checkWritten gives a file held whole. So no file this build
// could not read back is written, and a value is refused as encoding it
// whole and reading it back refused it.
func writeKeyFilesBody(w io.Writer, k *KeyFiles) error {
	if _, err := keyFilesBody(k); err != nil {
		return err
	}
	e := &encoder{k: kindKeyFiles, b: make([]byte, 0, 4)}
	// put writes n, a u32 the reader reads back first.
	put := func(n int, what string) error {
		e.u32(uint32(n))
		r := reader{k: kindKeyFiles, b: e.b}
		if c := r.u32(); r.err == nil && int64(c) != int64(n) {
			r.fail(fmt.Sprintf("%s: %d reads back as %d", what, n, c))
		}
		if err := r.done(); err != nil {
			return fmt.Errorf("state: refusing to write a file this build could not read back: %w", err)
		}
		_, err := w.Write(e.b)
		e.b = e.b[:0]
		return err
	}
	if err := put(len(k.Files), "the count of key files"); err != nil {
		return err
	}
	seen := make(map[[16]byte]bool, len(k.Files))
	// off is where decodeKeyFiles stands once it has read a key file.
	off := 4
	for _, f := range k.Files {
		off += 4 + len(f)
		id := objectIDOf(sha256.Sum256(f))
		if seen[id] {
			return fmt.Errorf("state: refusing to write a file this build could not read back: %w",
				&DecodeError{Kind: kindKeyFiles.name(), Offset: int64(headerSize + off), Reason: keyFilesOneID})
		}
		seen[id] = true
		if err := put(len(f), "a key file's length"); err != nil {
			return err
		}
		if _, err := w.Write(f); err != nil {
			return err
		}
	}
	return nil
}

func decodeKeyFiles(body []byte) (*KeyFiles, error) {
	r := newReader(kindKeyFiles, body)
	seen := map[[16]byte]bool{}
	files := readList(r, maxKeyFiles, minKeyFile, "key files", func(r *reader) []byte {
		f := r.bytes(maxKeyFileSize, "key file")
		if r.err != nil {
			return nil
		}
		if len(f) == 0 {
			r.fail("a key file of 0 bytes")
			return nil
		}
		id := objectIDOf(sha256.Sum256(f))
		if seen[id] {
			r.fail(keyFilesOneID)
		}
		seen[id] = true
		return f
	})
	if err := r.done(); err != nil {
		return nil, err
	}
	return &KeyFiles{Files: files}, nil
}

// A seen shard's body starts with its shard byte, so a file put under
// another shard's name does not decode as that shard.
func encodeSeenShard(b byte, s *SeenShard) ([]byte, error) {
	e := newEncoder(kindSeenShard)
	e.u8(b)
	writeList(e, s.Entries, maxSeenEntries, "seen entries", func(e *encoder, x SeenEntry) {
		e.raw(x.SHA256[:])
		e.u64(x.Size)
		e.i64(x.ModTime)
		e.str(x.Name, maxName, "name read")
		e.raw(x.Tag[:])
		e.u64(x.Seq)
		e.raw(x.Prev[:])
		e.raw(x.KeyID[:])
		e.flag(x.Gone)
	})
	return e.finish()
}

func decodeSeenShard(body []byte) (byte, *SeenShard, error) {
	r := newReader(kindSeenShard, body)
	b := r.u8()
	seen := map[[16]byte]bool{}
	entries := readList(r, maxSeenEntries, minSeenEntry, "seen entries", func(r *reader) SeenEntry {
		x := SeenEntry{SHA256: r.hash32(), Size: r.u64(), ModTime: r.i64(), Name: r.str(maxName, "name read"), Tag: r.id16(),
			Seq: r.u64(), Prev: r.hash32(), KeyID: r.id16(), Gone: r.flag()}
		switch id := x.ObjectID(); {
		case r.err != nil:
		case id[0] != b:
			r.fail(fmt.Sprintf("an entry of shard %02x in shard %02x", id[0], b))
		case seen[id]:
			r.fail("two entries have one object id")
		default:
			seen[id] = true
		}
		return x
	})
	if err := r.done(); err != nil {
		return 0, nil, err
	}
	return b, &SeenShard{Entries: entries}, nil
}

func encodeSeenTags(s *SeenTags) ([]byte, error) {
	e := newEncoder(kindSeenTags)
	writeList(e, s.Tags, maxSeenTags, "tags", func(e *encoder, x SeenTag) {
		e.raw(x.Tag[:])
		e.u64(x.HighestSeq)
		e.raw(x.HighestHash[:])
		e.u64(x.HighestNamed)
	})
	return e.finish()
}

func decodeSeenTags(body []byte) (*SeenTags, error) {
	r := newReader(kindSeenTags, body)
	seen := map[[16]byte]bool{}
	tags := readList(r, maxSeenTags, seenTagSize, "tags", func(r *reader) SeenTag {
		x := SeenTag{Tag: r.id16(), HighestSeq: r.u64(), HighestHash: r.hash32(), HighestNamed: r.u64()}
		if r.err == nil && seen[x.Tag] {
			r.fail("a tag is listed twice")
		}
		seen[x.Tag] = true
		return x
	})
	if err := r.done(); err != nil {
		return nil, err
	}
	return &SeenTags{Tags: tags}, nil
}

func encodeOwnChain(c *OwnChain) ([]byte, error) {
	e := newEncoder(kindOwnChain)
	e.raw(c.Tag[:])
	e.u64(c.NextSeq)
	e.raw(c.Prev[:])
	writeIDs(e, c.OldTags, maxOldTags, "old tags")
	return e.finish()
}

func decodeOwnChain(body []byte) (*OwnChain, error) {
	r := newReader(kindOwnChain, body)
	c := &OwnChain{Tag: r.id16(), NextSeq: r.u64(), Prev: r.hash32()}
	c.OldTags = readIDs(r, maxOldTags, "old tags")
	if err := r.done(); err != nil {
		return nil, err
	}
	return c, nil
}

// An own shard's body starts with its tag and number, so a file put under
// another name does not decode as that file.
func encodeOwnShard(tag [16]byte, n uint32, s *OwnShard) ([]byte, error) {
	e := newEncoder(kindOwnShard)
	e.raw(tag[:])
	e.u32(n)
	writeList(e, s.Lines, maxOwnLines, "lines", func(e *encoder, x OwnLine) {
		e.u64(x.Seq)
		e.raw(x.SHA256[:])
		e.raw(x.KeyID[:])
		e.u8(uint8(x.State))
	})
	return e.finish()
}

func decodeOwnShard(body []byte) ([16]byte, uint32, *OwnShard, error) {
	r := newReader(kindOwnShard, body)
	tag, n := r.id16(), r.u32()
	seen := map[[16]byte]bool{}
	lines := readList(r, maxOwnLines, ownLineSize, "lines", func(r *reader) OwnLine {
		x := OwnLine{Seq: r.u64(), SHA256: r.hash32(), KeyID: r.id16(), State: OwnState(r.u8())}
		got, ok := OwnShardOf(x.Seq)
		switch id := x.ObjectID(); {
		case r.err != nil:
		case !ok || got != n:
			r.fail(fmt.Sprintf("sequence number %d does not belong in file %d", x.Seq, n))
		case x.State < OwnPending || x.State > OwnAbandoned:
			r.fail(fmt.Sprintf("a line of state %d", x.State))
		case seen[id]:
			r.fail("two lines have one object id")
		default:
			seen[id] = true
		}
		return x
	})
	if err := r.done(); err != nil {
		return tag, n, nil, err
	}
	return tag, n, &OwnShard{Lines: lines}, nil
}

// errBytesNotOwn refuses record bytes kept for a segment this device did
// not seal: only own refused records keep their bytes (7.5).
var errBytesNotOwn = errors.New("state: record bytes are kept only for this device's own segments")

// errChunksUnknown refuses a chunk list marked unknown that holds entries.
var errChunksUnknown = errors.New("state: refused: a chunk list marked unknown holds entries")

// errBaseUnknown refuses a refused version whose bases are marked unknown
// and that holds bases.
var errBaseUnknown = errors.New("state: refused: a version with its bases marked unknown holds bases")

// errVersionsUnknown refuses a refused segment whose versions are marked
// unknown and that holds versions.
var errVersionsUnknown = errors.New("state: refused: a segment with its versions marked unknown holds versions")

func encodeRefused(f *Refused) ([]byte, error) {
	e := newEncoder(kindRefused)
	writeList(e, f.Segments, maxRefusedSegments, "refused segments", func(e *encoder, s RefusedSegment) {
		e.raw(s.SHA256[:])
		e.raw(s.KeyID[:])
		e.raw(s.Tag[:])
		e.u64(s.Seq)
		e.raw(s.Prev[:])
		e.str(s.Label, maxLabel, "label")
		e.i64(s.Time)
		e.flag(s.Own)
		e.i64(s.WhenRefused)
		e.flag(s.Acknowledged)
		e.flag(s.Waiting)
		e.flag(s.MergedBefore)
		e.flag(s.VersionsKnown)
		if !s.VersionsKnown && len(s.Versions) > 0 {
			e.refuse(errVersionsUnknown)
		}
		writeList(e, s.Versions, maxRecords, "refused versions", func(e *encoder, v RefusedVersion) {
			e.raw(v.Version[:])
			e.raw(v.Node[:])
			e.u8(v.Kind)
			e.flag(v.BaseKnown)
			if !v.BaseKnown && len(v.Base) > 0 {
				e.refuse(errBaseUnknown)
			}
			writeList(e, v.Base, maxBaseIDs, "base ids", func(e *encoder, b [32]byte) { e.raw(b[:]) })
			e.flag(v.ChunksKnown)
			if !v.ChunksKnown && len(v.Chunks) > 0 {
				e.refuse(errChunksUnknown)
			}
			writeList(e, v.Chunks, maxChunks, "chunk list", func(e *encoder, c ChunkFact) {
				e.raw(c.ChunkID[:])
				e.u32(c.PlainLen)
			})
			if !s.Own && len(v.Bytes) > 0 {
				e.refuse(errBytesNotOwn)
			}
			e.bytes(v.Bytes, maxRecordSize, "record bytes")
		})
	})
	return e.finish()
}

func decodeRefused(body []byte) (*Refused, error) {
	r := newReader(kindRefused, body)
	seen := map[[16]byte]bool{}
	segs := readList(r, maxRefusedSegments, minRefusedSegment, "refused segments", func(r *reader) RefusedSegment {
		s := RefusedSegment{SHA256: r.hash32(), KeyID: r.id16(), Tag: r.id16(), Seq: r.u64(), Prev: r.hash32(),
			Label: r.str(maxLabel, "label"), Time: r.i64(), Own: r.flag(), WhenRefused: r.i64(),
			Acknowledged: r.flag(), Waiting: r.flag(), MergedBefore: r.flag(), VersionsKnown: r.flag()}
		s.Versions = readList(r, maxRecords, minRefusedVersion, "refused versions", func(r *reader) RefusedVersion {
			v := RefusedVersion{Version: r.hash32(), Node: r.id16(), Kind: r.u8(), BaseKnown: r.flag()}
			v.Base = readList(r, maxBaseIDs, 32, "base ids", func(r *reader) [32]byte { return r.hash32() })
			v.ChunksKnown = r.flag()
			v.Chunks = readList(r, maxChunks, chunkFactSize, "chunk list", func(r *reader) ChunkFact {
				return ChunkFact{ChunkID: r.hash32(), PlainLen: r.u32()}
			})
			v.Bytes = r.bytes(maxRecordSize, "record bytes")
			switch {
			case r.err != nil:
			case !v.BaseKnown && len(v.Base) > 0:
				r.fail("a version with its bases marked unknown holds bases")
			case !v.ChunksKnown && len(v.Chunks) > 0:
				r.fail("a chunk list marked unknown holds entries")
			case !s.Own && len(v.Bytes) > 0:
				r.fail("record bytes kept for a segment this device did not seal")
			}
			return v
		})
		switch id := s.ObjectID(); {
		case r.err != nil:
		case !s.VersionsKnown && len(s.Versions) > 0:
			r.fail("a segment with its versions marked unknown holds versions")
		case seen[id]:
			r.fail("two refused segments have one object id")
		default:
			seen[id] = true
		}
		return s
	})
	if err := r.done(); err != nil {
		return nil, err
	}
	return &Refused{Segments: segs}, nil
}

// writeAcceptedVersion and writeAcceptedSegment encode one entry of each of
// accepted's lists, as readAcceptedVersion and readAcceptedSegment decode
// it; encodeAccepted, decodeAccepted and writeAcceptedBody share them.
func writeAcceptedVersion(e *encoder, v AcceptedVersion) {
	e.raw(v.Version[:])
	e.raw(v.Node[:])
	e.u8(v.Kind)
	e.flag(v.Own)
}

func writeAcceptedSegment(e *encoder, s AcceptedSegment) {
	e.raw(s.ObjectID[:])
	e.raw(s.Tag[:])
	e.u64(s.Seq)
}

func readAcceptedVersion(r *reader) AcceptedVersion {
	return AcceptedVersion{Version: r.hash32(), Node: r.id16(), Kind: r.u8(), Own: r.flag()}
}

func readAcceptedSegment(r *reader) AcceptedSegment {
	return AcceptedSegment{ObjectID: r.id16(), Tag: r.id16(), Seq: r.u64()}
}

// encodeAccepted returns the whole file of accepted, as SaveAccepted
// streams it (writeAcceptedBody) between the header and the hash.
func encodeAccepted(a *Accepted) ([]byte, error) {
	e := newEncoder(kindAccepted)
	writeList(e, a.Versions, maxAcceptedVersions, "versions", writeAcceptedVersion)
	writeList(e, a.Unknown, maxAcceptedSegments, "segments with versions unknown", writeAcceptedSegment)
	// The Incomplete mark ends the body (the main Claude session's decision
	// J17 of 2026-12-15). It came into schema 1's body of accepted before
	// any build that writes accepted left development, so no file without
	// it is read [judgement]. The HeldUnlisted mark follows it (the main
	// Claude session's decision J78 of 2026-12-26), on the same ground: no
	// build that writes accepted has left development, so schema 1's body
	// gains it, and a body without it reads as damaged [judgement]; a later
	// schema keeps the mark's meaning or migrates it.
	e.flag(a.Incomplete)
	e.flag(a.HeldUnlisted)
	return e.finish()
}

func decodeAccepted(body []byte) (*Accepted, error) {
	r := newReader(kindAccepted, body)
	a := &Accepted{}
	a.Versions = readList(r, maxAcceptedVersions, acceptedVerSize, "versions", readAcceptedVersion)
	a.Unknown = readList(r, maxAcceptedSegments, acceptedSegSize, "segments with versions unknown", readAcceptedSegment)
	a.Incomplete = r.flag()
	a.HeldUnlisted = r.flag()
	if err := r.done(); err != nil {
		return nil, err
	}
	return a, nil
}

// acceptedPiece is the most entries of one of accepted's lists that a piece
// of its streamed body holds (writeAcceptedBody) [judgement: 50 KiB of
// versions, or 40 KiB of segments].
const acceptedPiece = 1024

// writeAcceptedBody writes to w the body of accepted a, the bytes
// encodeAccepted puts between the header and the hash, a piece at a time,
// each piece at most acceptedPiece entries of a list, so the body is never
// held whole (the main Claude session's decision J55 of 2026-12-15): one
// buffer of a piece, reused. Each piece is read again with decodeAccepted's
// own readers before it is written, and must give back what was encoded,
// every byte of it read, as checkWritten reads back a file held whole, so
// that no file this build could not read back is written. A list over its
// cap is refused (ErrOverCap) before any of it is written.
func writeAcceptedBody(w io.Writer, a *Accepted) error {
	e := &encoder{k: kindAccepted, b: make([]byte, 0, acceptedPiece*acceptedVerSize)}
	// put checks the piece the encoder holds with check, then writes it.
	put := func(check func(r *reader)) error {
		if e.err != nil {
			return e.err
		}
		r := newReader(kindAccepted, e.b)
		check(r)
		if err := r.done(); err != nil {
			return fmt.Errorf("state: refusing to write a file this build could not read back: %w", err)
		}
		_, err := w.Write(e.b)
		e.b = e.b[:0]
		return err
	}
	// count writes a list's count, refusing one over max.
	count := func(n, max int, what string) error {
		e.count(n, max, what)
		return put(func(r *reader) {
			if c := r.u32(); r.err == nil && int64(c) != int64(n) {
				r.fail(fmt.Sprintf("%s: a count of %d reads back as %d", what, n, c))
			}
		})
	}
	if err := count(len(a.Versions), maxAcceptedVersions, "versions"); err != nil {
		return err
	}
	for vs := range slices.Chunk(a.Versions, acceptedPiece) {
		for _, v := range vs {
			writeAcceptedVersion(e, v)
		}
		if err := put(func(r *reader) {
			for _, v := range vs {
				if got := readAcceptedVersion(r); r.err == nil && got != v {
					r.fail("a version reads back otherwise")
				}
			}
		}); err != nil {
			return err
		}
	}
	if err := count(len(a.Unknown), maxAcceptedSegments, "segments with versions unknown"); err != nil {
		return err
	}
	for ss := range slices.Chunk(a.Unknown, acceptedPiece) {
		for _, x := range ss {
			writeAcceptedSegment(e, x)
		}
		if err := put(func(r *reader) {
			for _, x := range ss {
				if got := readAcceptedSegment(r); r.err == nil && got != x {
					r.fail("a segment with versions unknown reads back otherwise")
				}
			}
		}); err != nil {
			return err
		}
	}
	e.flag(a.Incomplete)
	e.flag(a.HeldUnlisted)
	return put(func(r *reader) {
		if got := r.flag(); r.err == nil && got != a.Incomplete {
			r.fail("the Incomplete mark reads back otherwise")
		}
		if got := r.flag(); r.err == nil && got != a.HeldUnlisted {
			r.fail("the HeldUnlisted mark reads back otherwise")
		}
	})
}

// A facts file's body starts with its object id, so a file put under
// another name does not decode as that file. Records of another device's
// segment have no bytes field at all, which saves 4 bytes on each of the
// many [judgement].
func encodeFacts(id [16]byte, f *Facts) ([]byte, error) {
	e := newEncoder(kindFacts)
	e.raw(id[:])
	e.flag(f.Own)
	writeList(e, f.Records, maxRecords, "records", func(e *encoder, x RecordFact) {
		e.raw(x.Version[:])
		e.raw(x.Node[:])
		e.u8(x.Kind)
		switch {
		case f.Own:
			e.bytes(x.Bytes, maxRecordSize, "record bytes")
		case len(x.Bytes) > 0:
			e.refuse(errBytesNotOwn)
		}
	})
	return e.finish()
}

func decodeFacts(body []byte) ([16]byte, *Facts, error) {
	r := newReader(kindFacts, body)
	id := r.id16()
	f := &Facts{Own: r.flag()}
	size := otherFactSize
	if f.Own {
		size = minOwnFact
	}
	f.Records = readList(r, maxRecords, size, "records", func(r *reader) RecordFact {
		x := RecordFact{Version: r.hash32(), Node: r.id16(), Kind: r.u8()}
		if f.Own {
			x.Bytes = r.bytes(maxRecordSize, "record bytes")
		}
		return x
	})
	if err := r.done(); err != nil {
		return id, nil, err
	}
	return id, f, nil
}

func encodeTimers(t *Timers) ([]byte, error) {
	e := newEncoder(kindTimers)
	e.i64(t.LastFullListing)
	writeList(e, t.NotDelivered, maxTimers, "files not delivered", func(e *encoder, x NotDeliveredFile) {
		e.str(x.Name, maxName, "name")
		e.i64(x.FirstSeen)
	})
	writeList(e, t.WaitingForKey, maxTimers, "segments waiting for a key", func(e *encoder, x WaitingSegment) {
		e.raw(x.ObjectID[:])
		e.raw(x.KeyID[:])
		e.i64(x.FirstSeen)
	})
	writeList(e, t.WaitingRuns, maxTimers, "waiting runs", func(e *encoder, x WaitingRun) {
		e.raw(x.BlockHash[:])
		e.raw(x.Tag[:])
		e.u64(x.NewestSeq)
		e.u32(x.Count)
		e.u64(x.StoppedAt)
		e.raw(x.Missing[:])
		e.i64(x.FirstSeen)
	})
	writeList(e, t.Withheld, maxTimers, "withheld tags", func(e *encoder, x WithheldTag) {
		e.raw(x.Tag[:])
		e.u64(x.Seq)
		e.i64(x.FirstSeen)
	})
	writeList(e, t.DataMissing, maxTimers, "missing data", func(e *encoder, x MissingObject) {
		e.raw(x.ObjectID[:])
		e.i64(x.FirstSeen)
	})
	writeList(e, t.OrphanRoots, maxTimers, "orphan roots", func(e *encoder, x OrphanRoot) {
		e.raw(x.Node[:])
		e.raw(x.Parent[:])
		e.i64(x.FirstSeen)
	})
	e.i64(t.OrphanOverflowSince)
	writeList(e, t.UnreadableKeyFiles, maxTimers, "unreadable key files", func(e *encoder, x UnreadableKeyFile) {
		e.raw(x.ObjectID[:])
		e.i64(x.FirstSeen)
	})
	writeList(e, t.Misnamed, maxTimers, "misnamed files", func(e *encoder, x MisnamedFile) {
		e.str(x.Name, maxName, "name")
		e.u64(x.Size)
		e.i64(x.ModTime)
		e.raw(x.ObjectID[:])
	})
	return e.finish()
}

func decodeTimers(body []byte) (*Timers, error) {
	r := newReader(kindTimers, body)
	t := &Timers{LastFullListing: r.i64()}
	t.NotDelivered = readList(r, maxTimers, 4+8, "files not delivered", func(r *reader) NotDeliveredFile {
		return NotDeliveredFile{Name: r.str(maxName, "name"), FirstSeen: r.i64()}
	})
	t.WaitingForKey = readList(r, maxTimers, 16+16+8, "segments waiting for a key", func(r *reader) WaitingSegment {
		return WaitingSegment{ObjectID: r.id16(), KeyID: r.id16(), FirstSeen: r.i64()}
	})
	t.WaitingRuns = readList(r, maxTimers, 32+16+8+4+8+32+8, "waiting runs", func(r *reader) WaitingRun {
		return WaitingRun{BlockHash: r.hash32(), Tag: r.id16(), NewestSeq: r.u64(), Count: r.u32(),
			StoppedAt: r.u64(), Missing: r.hash32(), FirstSeen: r.i64()}
	})
	t.Withheld = readList(r, maxTimers, 16+8+8, "withheld tags", func(r *reader) WithheldTag {
		return WithheldTag{Tag: r.id16(), Seq: r.u64(), FirstSeen: r.i64()}
	})
	t.DataMissing = readList(r, maxTimers, 16+8, "missing data", func(r *reader) MissingObject {
		return MissingObject{ObjectID: r.id16(), FirstSeen: r.i64()}
	})
	t.OrphanRoots = readList(r, maxTimers, 16+16+8, "orphan roots", func(r *reader) OrphanRoot {
		return OrphanRoot{Node: r.id16(), Parent: r.id16(), FirstSeen: r.i64()}
	})
	t.OrphanOverflowSince = r.i64()
	t.UnreadableKeyFiles = readList(r, maxTimers, 16+8, "unreadable key files", func(r *reader) UnreadableKeyFile {
		return UnreadableKeyFile{ObjectID: r.id16(), FirstSeen: r.i64()}
	})
	t.Misnamed = readList(r, maxTimers, 4+8+8+16, "misnamed files", func(r *reader) MisnamedFile {
		return MisnamedFile{Name: r.str(maxName, "name"), Size: r.u64(), ModTime: r.i64(), ObjectID: r.id16()}
	})
	if err := r.done(); err != nil {
		return nil, err
	}
	return t, nil
}

// A sentinel shard's body starts with its shard byte, so a file put under
// another shard's name does not decode as that shard, and holds its rows in
// ascending order of object id, so a value has one encoding and no object
// id is there twice.
func encodeSentinelShard(b byte, s *SentinelShard) ([]byte, error) {
	e := newEncoder(kindSentinelShard)
	// The whole file's room at once, so a save allocates the file once
	// rather than as it grows.
	if n := len(s.Rows); n <= maxSentinelRows {
		e.b = slices.Grow(e.b, 1+4+n*missingRowSize+hashSize)
	}
	e.u8(b)
	writeList(e, s.Rows, maxSentinelRows, "first-missing times", func(e *encoder, x MissingRow) {
		e.raw(x.ObjectID[:])
		e.i64(x.Since)
	})
	return e.finish()
}

func decodeSentinelShard(body []byte) (byte, *SentinelShard, error) {
	r := newReader(kindSentinelShard, body)
	b := r.u8()
	first, last := true, [16]byte{}
	rows := readList(r, maxSentinelRows, missingRowSize, "first-missing times", func(r *reader) MissingRow {
		x := MissingRow{ObjectID: r.id16(), Since: r.i64()}
		switch {
		case r.err != nil:
		case x.ObjectID[0] != b:
			r.fail(fmt.Sprintf("a row of shard %02x in shard %02x", x.ObjectID[0], b))
		case !first && bytes.Compare(x.ObjectID[:], last[:]) <= 0:
			r.fail("the rows are not in ascending order of object id")
		}
		first, last = false, x.ObjectID
		return x
	})
	if err := r.done(); err != nil {
		return 0, nil, err
	}
	return b, &SentinelShard{Rows: rows}, nil
}
