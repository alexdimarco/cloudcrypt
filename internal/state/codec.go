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
	"fmt"
)

// The framing every state file shares (6.1): the 4 bytes CCST, a u16
// schema version, a u8 file kind, a u8 that is 0 and a u64 body length;
// the body; then the SHA-256 of everything before it. Integers are
// big-endian. The framing is the same in every schema version, and a later
// version may change only the body, so a build can tell a file of a newer
// schema, whose framing and hash check out, from a damaged one
// [judgement]. A Log keeps the header but not the hash (log.go).
const (
	fileMagic     = "CCST"
	schemaVersion = 1
	headerSize    = 16
	hashSize      = sha256.Size
	frameSize     = headerSize + hashSize
)

// fileKind is the file kind byte of the header.
type fileKind uint8

// The file kinds. The tree cache (12) is in cache.go and the log (13) in
// log.go, so their code can change on its own. The sentinel's shards (14)
// came in M2's slice 4 (sub-step 8 of its plan) as a kind of its own, so no
// earlier file's body changed: a build of schema 1 without them never
// writes or reads one.
const (
	kindManifest      fileKind = 1
	kindAnchors       fileKind = 2
	kindKeyFiles      fileKind = 3
	kindSeenShard     fileKind = 4
	kindSeenTags      fileKind = 5
	kindOwnChain      fileKind = 6
	kindOwnShard      fileKind = 7
	kindRefused       fileKind = 8
	kindAccepted      fileKind = 9
	kindFacts         fileKind = 10
	kindTimers        fileKind = 11
	kindSentinelShard fileKind = 14
)

// Caps [judgement, each]. Every count and length is checked against the
// bytes left and against these caps before anything is allocated, so a
// damaged length allocates nothing beyond the file it came from. Each cap
// is far above what a correct device writes: a Save over a cap fails with
// ErrOverCap and writes nothing, which 6.3 makes stop the refresh or commit
// that asked for it. Where other writers or long use decide a file's size
// (refused, anchors, keyfiles, accepted, own shards), the engine keeps the
// file within a budget below its cap, so the cap is a backstop; the notes
// of 2026-12-09 beside design 6.2 and 4.9 set the budgets and name where
// one does not yet keep a cap out of reach. Bodies are read whole into
// memory, so the body caps also bound what one Load holds.
//
// The caps are part of schema 1, as the bodies are. A build that raised a
// cap would write files that this build reads as damaged, not as newer
// (ErrDamaged, whose way out is a rebuild, rather than ErrNewer, which
// writes nothing), so changing a cap needs a new schema version of the
// files it applies to.
const (
	// manifest: 6 fixed files, 256 seen shards and the own shards, one
	// per 256 commits of a tag; 2^18 names is about 67 million own
	// segments. The longest name, own/<32 hex>-<n>, is 47 bytes.
	maxBodyManifest  = 16 << 20
	maxManifestNames = 1 << 18
	maxManifestName  = 64

	// anchors: a key file per password change or key replacement, so 4,096
	// entries is decades of weekly changes; of a superseded key the engine
	// keeps at most 16 key files (the budget beside design 6.2). The
	// history, cutoff, retired and run caps are the key file's own
	// (internal/format, F-064, F-068), since an entry holds what one file
	// carried; a key file is at most 4 MiB (F-086), so 64 MiB holds the
	// readings of at least 16 key files of the largest size. Superseded and
	// retired ids, set-aside entries and hold triggers: 65,536 each, far
	// above any vault's key files.
	maxBodyAnchors     = 64 << 20
	maxKeyFileEntries  = 4096
	maxHistoryIDs      = 1024
	maxCutoffs         = 256
	maxRetiredPerBlock = 1024
	maxRuns            = 16384
	maxKeyIDs          = 1 << 16
	maxSetAside        = 1 << 16
	maxTriggers        = 1 << 16

	// keyfiles: as many files as anchors has entries, each at most F-086's
	// 4 MiB; in practice a key file is a few KiB.
	maxBodyKeyFiles = 64 << 20
	maxKeyFiles     = maxKeyFileEntries
	maxKeyFileSize  = 4 << 20

	// seen/xx: the design's 100,000 segments a year is about 400 per shard
	// a year; 2^18 per shard is 67 million segments. A name read is one
	// file name under a shard folder; 1,024 bytes is above 255 UTF-16
	// units in UTF-8 [recall: Windows' limit for one name].
	maxBodySeenShard = 64 << 20
	maxSeenEntries   = 1 << 18
	maxName          = 1024

	// seen/tags: each tag needs a merged segment; 2^19 tags is far above
	// the devices and fresh tags of any vault.
	maxBodySeenTags = 64 << 20
	maxSeenTags     = 1 << 19

	// own/chain: a fresh tag comes only with a fork or lost state (4.8).
	maxBodyOwnChain = 2 << 20
	maxOldTags      = 1 << 16

	// own/<tag>-<n>: 256 sequence numbers, each with its line and any
	// abandoned or re-sealed lines; under "provider full" one Commit every
	// 10 minutes may abandon a line (4.2, M2-D67), so 65,536 lines is over
	// a year of that at one sequence number; the engine keeps at most 16
	// abandoned lines per sequence number (the budget beside design 4.9).
	maxBodyOwnShard = 8 << 20
	maxOwnLines     = 1 << 16

	// refused: 65,536 refused segments. A segment's versions are capped
	// as a facts file's records (below); base ids at 256 (the field table
	// of the specification's section 7); a chunk list at 32,768 entries,
	// since a record of at most 1 MiB (F-119) holds about 30,000 of the
	// smallest; a record's bytes at F-119's 1 MiB; a label at F-107's 64
	// bytes. Its 64 MiB is memory one Load holds; the engine's budget, for
	// a hostile holder of a retired key, is in the note beside design 6.2.
	maxBodyRefused     = 64 << 20
	maxRefusedSegments = 1 << 16
	maxBaseIDs         = 256
	maxChunks          = 1 << 15
	maxRecordSize      = 1 << 20
	maxLabel           = 64

	// accepted: what left the view at one acceptance; 2^22 versions is
	// three years of the design's 1.2 million a year, and past it the
	// engine records the overflow in Accepted.Unknown (the budget beside
	// design 6.2).
	maxBodyAccepted     = 256 << 20
	maxAcceptedVersions = 1 << 22
	maxAcceptedSegments = 1 << 20

	// facts: every record of any segment the format admits: a 16 MiB body
	// (F-117) of records of at least 6 bytes (F-118's kind and length and
	// a raise-min-writer's one field) is at most 2,796,202 records, under
	// 2^22, at 49 to 53 bytes each.
	maxBodyFacts = 256 << 20
	maxRecords   = 1 << 22

	// timers: 2^20 of each kind of timer.
	maxBodyTimers = 64 << 20
	maxTimers     = 1 << 20

	// sentinel/xx: at most one first-missing time for each row of seen/xx,
	// so its cap is seen/xx's; 2^18 rows of 24 bytes is 6 MiB and 5 bytes.
	maxBodySentinelShard = 8 << 20
	maxSentinelRows      = maxSeenEntries
)

// The caps of anchors and keyfiles that the engine keeps every anchors and
// keyfiles it saves under, so that a save of either never fails with
// ErrOverCap (the slice 4 plan's 5.4 and 5.5), the cap of a name, and the
// cap of seen/tags (the plan's 5.7): the same constants as the caps above,
// which the encoders and decoders use, so the two cannot differ.
const (
	// MaxKeyFileEntries is the most entries anchors holds, and the most
	// copies keyfiles holds.
	MaxKeyFileEntries = maxKeyFileEntries
	// MaxKeyIDs is the most superseded key ids anchors holds, and the most
	// retired key ids.
	MaxKeyIDs = maxKeyIDs
	// MaxBodyAnchors and MaxBodyKeyFiles are the largest bodies of anchors
	// and of keyfiles, in bytes.
	MaxBodyAnchors  = maxBodyAnchors
	MaxBodyKeyFiles = maxBodyKeyFiles
	// MaxName is the longest name, in bytes, that a seen/xx entry or a
	// timers entry holds, so that the engine records no name a save would
	// refuse with ErrOverCap.
	MaxName = maxName
	// MaxSeenTags is the most tags seen/tags holds, so that the engine keeps
	// its budget of tags below it and no save of seen/tags fails with
	// ErrOverCap.
	MaxSeenTags = maxSeenTags
	// MaxSentinelRows is the most first-missing times a sentinel/xx file
	// holds, so that the engine keeps the times of each shard of the seen
	// set below it and no save of one fails with ErrOverCap (the slice 4
	// plan's 5.7: a protected clock that cannot be kept counts as past its
	// grace).
	MaxSentinelRows = maxSentinelRows
)

// kindInfo is the name and body cap of a file kind.
type kindInfo struct {
	name    string
	maxBody int64
}

var kindInfos = map[fileKind]kindInfo{
	kindManifest:  {"manifest", maxBodyManifest},
	kindAnchors:   {"anchors", maxBodyAnchors},
	kindKeyFiles:  {"keyfiles", maxBodyKeyFiles},
	kindSeenShard: {"seen shard", maxBodySeenShard},
	kindSeenTags:  {"seen/tags", maxBodySeenTags},
	kindOwnChain:  {"own/chain", maxBodyOwnChain},
	kindOwnShard:  {"own shard", maxBodyOwnShard},
	kindRefused:   {"refused", maxBodyRefused},
	kindAccepted:  {"accepted", maxBodyAccepted},
	kindFacts:     {"facts", maxBodyFacts},
	kindTimers:    {"timers", maxBodyTimers},

	kindSentinelShard: {"sentinel shard", maxBodySentinelShard},
}

func (k fileKind) name() string {
	if i, ok := kindInfos[k]; ok {
		return i.name
	}
	return fmt.Sprintf("file kind %d", k)
}

func (k fileKind) maxBody() int64 { return kindInfos[k].maxBody }

// DecodeError says why the bytes of one copy of a state file were refused.
// Every refusal of a decoder is a *DecodeError, except a file of a newer
// schema, which is ErrNewer.
type DecodeError struct {
	// Kind names the file kind.
	Kind string
	// Offset is the byte of the file where decoding stopped.
	Offset int64
	// Reason says what was wrong.
	Reason string
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("state: %s, byte %d: %s", e.Kind, e.Offset, e.Reason)
}

// putHeader writes a header into h, which holds headerSize bytes.
func putHeader(h []byte, k fileKind, version uint16, bodyLen uint64) {
	copy(h, fileMagic)
	binary.BigEndian.PutUint16(h[4:], version)
	h[6] = byte(k)
	h[7] = 0
	binary.BigEndian.PutUint64(h[8:], bodyLen)
}

// headerSaysNewer reports whether h, a file's first headerSize bytes,
// begins the header of a file of kind k of a schema newer than this
// build's. It checks nothing else: decodeFrame tells a newer file from a
// damaged one by its hash.
func headerSaysNewer(h []byte, k fileKind) bool {
	return len(h) >= headerSize && string(h[:4]) == fileMagic &&
		binary.BigEndian.Uint16(h[4:]) > schemaVersion && fileKind(h[6]) == k
}

// decodeFrame checks data as one whole file of kind k and returns its
// body. It refuses with a *DecodeError, or with ErrNewer for a file of a
// newer schema whose framing and hash check out. An older schema is a
// *DecodeError: no file of an older schema exists in M2, every file
// starting at 1 (6.1), so this build has no migration.
func decodeFrame(k fileKind, data []byte) ([]byte, error) {
	bad := func(off int, why string) ([]byte, error) {
		return nil, &DecodeError{Kind: k.name(), Offset: int64(off), Reason: why}
	}
	if len(data) < frameSize {
		return bad(0, fmt.Sprintf("%d bytes, shorter than a header and a hash", len(data)))
	}
	if string(data[:4]) != fileMagic {
		return bad(0, "does not begin with CCST")
	}
	version := binary.BigEndian.Uint16(data[4:])
	if got := fileKind(data[6]); got != k {
		return bad(6, fmt.Sprintf("file kind %d, not %d", got, k))
	}
	if data[7] != 0 {
		return bad(7, "the byte after the file kind is not 0")
	}
	if n := binary.BigEndian.Uint64(data[8:]); n != uint64(len(data)-frameSize) {
		return bad(8, fmt.Sprintf("body length %d, but the file holds %d", n, len(data)-frameSize))
	}
	end := len(data) - hashSize
	if sum := sha256.Sum256(data[:end]); !bytes.Equal(sum[:], data[end:]) {
		return bad(end, "the SHA-256 does not match")
	}
	switch {
	case version > schemaVersion:
		return nil, fmt.Errorf("%w: %s has schema %d, and this build knows %d", ErrNewer, k.name(), version, schemaVersion)
	case version < schemaVersion:
		return bad(4, fmt.Sprintf("schema %d is older than %d, and this build has no migration for it", version, schemaVersion))
	}
	if n := end - headerSize; int64(n) > k.maxBody() {
		return bad(8, fmt.Sprintf("a body of %d bytes, over the cap of %d", n, k.maxBody()))
	}
	return data[headerSize:end], nil
}

// encoder builds one state file: room for the header, the body, then
// finish writes the header and appends the hash. The first cap a value
// breaks is kept in err, and finish returns it.
type encoder struct {
	k   fileKind
	b   []byte
	err error
}

func newEncoder(k fileKind) *encoder {
	return &encoder{k: k, b: make([]byte, headerSize, 512)}
}

func (e *encoder) u8(v uint8)   { e.b = append(e.b, v) }
func (e *encoder) u16(v uint16) { e.b = binary.BigEndian.AppendUint16(e.b, v) }
func (e *encoder) u32(v uint32) { e.b = binary.BigEndian.AppendUint32(e.b, v) }
func (e *encoder) u64(v uint64) { e.b = binary.BigEndian.AppendUint64(e.b, v) }
func (e *encoder) i64(v int64)  { e.u64(uint64(v)) }
func (e *encoder) raw(p []byte) { e.b = append(e.b, p...) }

func (e *encoder) flag(v bool) {
	if v {
		e.u8(1)
	} else {
		e.u8(0)
	}
}

// refuse keeps err as the encoder's error unless one is kept already.
func (e *encoder) refuse(err error) {
	if e.err == nil {
		e.err = err
	}
}

func (e *encoder) overCap(what string, n, max int) {
	e.refuse(fmt.Errorf("%w: %s: %s %d, cap %d", ErrOverCap, e.k.name(), what, n, max))
}

// count writes a list's length, or refuses it when it is over max.
func (e *encoder) count(n, max int, what string) bool {
	if n > max {
		e.overCap(what, n, max)
		return false
	}
	e.u32(uint32(n))
	return true
}

func (e *encoder) bytes(p []byte, max int, what string) {
	if len(p) > max {
		e.overCap(what+" length", len(p), max)
		return
	}
	e.u32(uint32(len(p)))
	e.raw(p)
}

func (e *encoder) str(s string, max int, what string) {
	if len(s) > max {
		e.overCap(what+" length", len(s), max)
		return
	}
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
}

// finish returns the whole file: header, body and hash.
func (e *encoder) finish() ([]byte, error) {
	if e.err != nil {
		return nil, e.err
	}
	n := len(e.b) - headerSize
	if err := overBody(e.k, int64(n)); err != nil {
		return nil, err
	}
	putHeader(e.b[:headerSize], e.k, schemaVersion, uint64(n))
	sum := sha256.Sum256(e.b)
	return append(e.b, sum[:]...), nil
}

// overBody refuses a body of n bytes over the cap of file kind k, as
// finish does and as a body streamed a piece at a time is refused before
// any of it is written (keyFilesBody).
func overBody(k fileKind, n int64) error {
	if n > k.maxBody() {
		return fmt.Errorf("%w: %s: a body of %d bytes, cap %d", ErrOverCap, k.name(), n, k.maxBody())
	}
	return nil
}

// writeList writes a list's count and then each item.
func writeList[T any](e *encoder, list []T, max int, what string, item func(*encoder, T)) {
	if e.count(len(list), max, what) {
		for _, v := range list {
			item(e, v)
		}
	}
}

func writeIDs(e *encoder, ids [][16]byte, max int, what string) {
	writeList(e, ids, max, what, func(e *encoder, id [16]byte) { e.raw(id[:]) })
}

// reader decodes one body. The first refusal is kept in err; after it every
// read returns zero values and no list is allocated.
type reader struct {
	k   fileKind
	b   []byte
	off int
	err error
	// check: a check reader (newCheckReader), whose readList reads and
	// checks every item and keeps none.
	check bool
}

func newReader(k fileKind, body []byte) *reader { return &reader{k: k, b: body} }

// newCheckReader returns a reader of body that makes every read and every
// check a reader made by newReader makes, at the same offsets, so it
// refuses the same bodies with the same errors, but whose readList keeps no
// list: each list it reads is nil. A decoder may be given one only when
// none of its checks reads a list readList gave, and then reads a body back
// without holding a decoded copy of it (checkAnchors; the main Claude
// session's decision J80 of 2026-12-26).
func newCheckReader(k fileKind, body []byte) *reader { return &reader{k: k, b: body, check: true} }

// fail keeps a refusal at the current offset of the file (the body starts
// after the header).
func (r *reader) fail(why string) {
	if r.err == nil {
		r.err = &DecodeError{Kind: r.k.name(), Offset: int64(headerSize + r.off), Reason: why}
	}
}

func (r *reader) left() int { return len(r.b) - r.off }

// take returns the next n bytes, without copying them.
func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > r.left() {
		r.fail("the body ends inside a field")
		return nil
	}
	p := r.b[r.off : r.off+n : r.off+n]
	r.off += n
	return p
}

func (r *reader) u8() uint8 {
	if p := r.take(1); p != nil {
		return p[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if p := r.take(2); p != nil {
		return binary.BigEndian.Uint16(p)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if p := r.take(4); p != nil {
		return binary.BigEndian.Uint32(p)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if p := r.take(8); p != nil {
		return binary.BigEndian.Uint64(p)
	}
	return 0
}

func (r *reader) i64() int64 { return int64(r.u64()) }

// flag reads a byte that must be 0 or 1, so each value has one encoding.
func (r *reader) flag() bool {
	v := r.u8()
	if v > 1 {
		r.fail(fmt.Sprintf("a flag of %d, neither 0 nor 1", v))
	}
	return v == 1
}

func (r *reader) id16() (v [16]byte) {
	copy(v[:], r.take(16))
	return v
}

func (r *reader) hash32() (v [32]byte) {
	copy(v[:], r.take(32))
	return v
}

// count reads a list's u32 count and checks it against max, the cap of its
// kind, and against the bytes left, at minSize bytes per item, before the
// caller allocates the list. minSize is at least 1.
func (r *reader) count(max, minSize int, what string) int {
	c := r.u32()
	switch {
	case r.err != nil:
		return 0
	case uint64(c) > uint64(max):
		r.fail(fmt.Sprintf("%s: a count of %d, over the cap of %d", what, c, max))
		return 0
	case !plantedStateBug && uint64(c)*uint64(minSize) > uint64(r.left()):
		r.fail(fmt.Sprintf("%s: a count of %d, more than the %d bytes left can hold", what, c, r.left()))
		return 0
	}
	return int(c)
}

// bytes reads a u32 length and that many bytes, copied, at most max; an
// empty value is nil.
func (r *reader) bytes(max int, what string) []byte {
	p := r.lenPrefixed(max, what)
	if len(p) == 0 {
		return nil
	}
	return bytes.Clone(p)
}

func (r *reader) str(max int, what string) string { return string(r.lenPrefixed(max, what)) }

func (r *reader) lenPrefixed(max int, what string) []byte {
	n := r.u32()
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(max) {
		r.fail(fmt.Sprintf("%s: a length of %d, over the cap of %d", what, n, max))
		return nil
	}
	return r.take(int(n))
}

// done refuses bytes left after the last field and returns the first
// refusal.
func (r *reader) done() error {
	if r.err == nil && r.left() != 0 {
		r.fail(fmt.Sprintf("%d bytes after the last field", r.left()))
	}
	return r.err
}

// readList reads a list's count, allocates the list once the count has
// passed both checks, and reads each item. It returns nil for an empty list
// and on a refusal. A check reader reads and checks each item as the list
// would, stopping at the same refusal, and allocates no list: it returns
// nil.
func readList[T any](r *reader, max, minSize int, what string, item func(*reader) T) []T {
	c := r.count(max, minSize, what)
	if c == 0 {
		return nil
	}
	if r.check {
		for range c {
			item(r)
			if r.err != nil {
				break
			}
		}
		return nil
	}
	out := make([]T, c)
	for i := range out {
		out[i] = item(r)
		if r.err != nil {
			return nil
		}
	}
	return out
}

func readIDs(r *reader, max int, what string) [][16]byte {
	return readList(r, max, 16, what, func(r *reader) [16]byte { return r.id16() })
}

// errNotValue is the error of a nil value given to a Save.
var errNotValue = errors.New("state: nothing to save: the value is nil")
