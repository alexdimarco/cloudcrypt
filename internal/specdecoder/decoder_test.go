// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package specdecoder_test is a second, independent decoder of CloudCrypt's
// vault format (design 6.9 and 11.1; docs/format-spec.md F-153 and F-180).
// It was written from the format specification alone, imports nothing from
// this module, and is test-only, so nothing of it ships. It reads exactly
// the layouts of format 0, minor 1, and refuses everything else with an
// error that names the rule it breaks. Rule numbers are the specification's.
//
// It is stricter than a reader that syncs: a golden vault is complete and
// well formed, so a file it cannot read, a key it cannot find or a chunk it
// cannot resolve refuses the whole vault instead of waiting.
package specdecoder_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Format numbers, sizes and caps.
const (
	buildLevel = 1           // the format minor this decoder reads (F-026)
	overhead   = 24 + 16     // the nonce and tag around every sealed value (F-046)
	headerLen  = 42          // a pack's or a segment's header (F-087, F-099)
	keyFileCap = 4 << 20     // F-086
	packCap    = 32 << 20    // F-098
	segmentCap = 16<<20 + 42 // F-117
	recordCap  = 1 << 20     // F-119
	chunkCap   = 16 << 20    // F-092, F-127
	inlineCap  = 1 << 20     // F-110, F-127
	frameLimit = 33_554_336  // the furthest a frame may end in a pack (F-127)
)

// HKDF labels (F-041) and associated-data labels (F-048).
const (
	labelPack     = "cc0/pack"
	labelFooter   = "cc0/footer"
	labelLog      = "cc0/log"
	labelHistory  = "cc0/history"
	labelKeycheck = "cc0/keycheck"
	labelCutoff   = "cc0/cutoff"
	labelChunkID  = "cc0/chunkid"
	labelRecovery = "cc0/recovery"

	adPassword = "cc0/ad/password"
	adRecovery = "cc0/ad/recovery"
	adHistory  = "cc0/ad/history"
	adCutoff   = "cc0/ad/cutoff"
	adKeycheck = "cc0/ad/keycheck"
	adFrame    = "cc0/ad/frame"
	adFooter   = "cc0/ad/footer"
	adSegment  = "cc0/ad/segment"
)

// errNotAuthentic is the one error for a sealed value that does not
// authenticate, whatever the cause (F-009).
var errNotAuthentic = errors.New("not authentic (F-009)")

// cat concatenates its parts (the specification's ||).
func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// sum is the SHA-256 of its parts, concatenated.
func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// zero reports whether b holds only zero bytes.
func zero(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }

// objectID is a file's object id in its written form, hash32 (F-012).
func objectID(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:16])
}

// derive is HKDF-SHA256 with a 32-byte output; a nil salt is HKDF's
// default (F-040).
func derive(secret, salt []byte, label string) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, label, 32)
}

// openSealed derives a key from secret, salt and label, then opens a sealed
// value with it (F-040, F-046).
func openSealed(secret, salt []byte, label string, sealed, ad []byte) ([]byte, error) {
	key, err := derive(secret, salt, label)
	if err != nil {
		return nil, err
	}
	return openWith(key, sealed, ad)
}

// openWith opens a sealed value, nonce (24) || ciphertext || tag (16), under
// XChaCha20-Poly1305 with key and the associated data ad (F-046, F-048).
func openWith(key, sealed, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < overhead {
		return nil, errors.New("a sealed value shorter than 40 bytes (F-046)")
	}
	plain, err := aead.Open(nil, sealed[:24], sealed[24:], ad)
	if err != nil {
		return nil, errNotAuthentic
	}
	return plain, nil
}

// chunkID is the HMAC-SHA256 of a plaintext chunk under the chunk-id key of
// the vault key that seals the chunk (F-045).
func chunkID(vaultKey, plain []byte) ([]byte, error) {
	key, err := derive(vaultKey, nil, labelChunkID)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(plain)
	return m.Sum(nil), nil
}

// reader walks a byte slice. Every read checks the bytes that remain
// (F-006). The first failure sticks: later reads give zero values and later
// checks are ignored, so a parse reports its first error and never panics
// (F-159).
type reader struct {
	b   []byte
	err error
}

// need records the error that format describes unless ok, keeping any
// earlier one, and reports whether no error is recorded.
func (r *reader) need(ok bool, format string, a ...any) bool {
	if !ok && r.err == nil {
		r.err, r.b = fmt.Errorf(format, a...), nil
	}
	return r.err == nil
}

// take reads n bytes.
func (r *reader) take(n uint64) []byte {
	if !r.need(n <= uint64(len(r.b)), "runs past the end (F-008)") {
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

// num reads an unsigned big-endian integer of n bytes (F-001).
func (r *reader) num(n uint64) uint64 {
	var v uint64
	for _, c := range r.take(n) {
		v = v<<8 | uint64(c)
	}
	return v
}

// varint reads a minimal LEB128 varint of at most 9 bytes, so always below
// 2^63 (F-002 to F-004).
func (r *reader) varint() uint64 {
	var v uint64
	for i := 0; i < 9; i++ {
		c := r.num(1)
		v |= (c & 0x7f) << (7 * i)
		if c < 0x80 {
			r.need(c != 0 || i == 0, "a varint that is not minimal (F-003)")
			return v
		}
	}
	r.need(false, "a varint longer than 9 bytes (F-004)")
	return 0
}

// commonHeader checks the 10 bytes every vault file begins with, in the
// order of F-161 step 3.
func commonHeader(r *reader, magic string) {
	r.need(string(r.take(4)) == magic, "not a %s file (F-020)", magic)
	major, minor, minReader := r.num(2), r.num(2), r.num(2)
	r.need(major == 0, "unsupported: format major %d (F-025)", major)
	r.need(minReader >= 1 && minReader <= minor, "minReader %d with format minor %d (F-029)", minReader, minor)
	r.need(minReader <= buildLevel, "unsupported: minReader %d (F-030)", minReader)
	r.need(minor == buildLevel, "unsupported: format minor %d (F-027, F-028)", minor)
}

// readCapped reads a file of at most limit bytes, and reads at most limit+1
// so a file that grows during the read is noticed (F-007).
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err == nil && st.Size() > limit {
		err = errors.New("too large (F-007)")
	}
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = errors.New("too large (F-007)")
	}
	return raw, err
}

// readDir lists a folder; a missing folder holds nothing.
func readDir(path string) ([]fs.DirEntry, error) {
	entries, err := os.ReadDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

// namePatterns are the names that fit each type's pattern (F-013 to F-015):
// the first group is the shard folder (empty for a key file), the second
// the hash32.
var namePatterns = map[string]*regexp.Regexp{
	"keys":  regexp.MustCompile(`^keys/(?:0|[1-9][0-9]*)-()([0-9a-f]{32})\.cck$`),
	"packs": regexp.MustCompile(`^packs/([0-9a-f]{2})/([0-9a-f]{32})\.ccp$`),
	"log":   regexp.MustCompile(`^log/([0-9a-f]{2})/([0-9a-f]{32})\.ccj$`),
}

// skipped reports whether a reader skips a file of this name (F-236): "Icon"
// followed by the byte 0x0D, exactly, or "desktop.ini" or "thumbs.db" with
// only the letters A to Z taken as their lower-case forms.
func skipped(name string) bool {
	lower := []byte(name)
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c - 'A' + 'a'
		}
	}
	return name == "Icon\r" || string(lower) == "desktop.ini" || string(lower) == "thumbs.db"
}

// eachObject calls fn with the name, object id and bytes of every file a
// reader considers in one type's folder (F-017): keys/ itself, or each shard
// folder of packs/ or log/. Names starting with "." are skipped (F-016), as
// are the names that macOS and Windows write into folders (F-236). A name
// that fits its pattern but not the bytes is not delivered (F-018); any
// other name is read by content (F-019). A key file whose fileGen in the
// name differs from its header is misnamed, which changes nothing here.
func eachObject(dir, folder string, limit int64, fn func(name, id string, raw []byte) error) error {
	folders := []string{folder}
	if folder != "keys" {
		shards, err := readDir(filepath.Join(dir, folder))
		if err != nil {
			return err
		}
		folders = nil
		for _, e := range shards {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") { // IsDir is false for a link
				folders = append(folders, folder+"/"+e.Name())
			}
		}
	}
	for _, f := range folders {
		entries, err := readDir(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") || skipped(e.Name()) {
				continue
			}
			name := f + "/" + e.Name()
			raw, err := readCapped(filepath.Join(dir, filepath.FromSlash(name)), limit)
			id := objectID(raw)
			m := namePatterns[folder].FindStringSubmatch(name)
			if err == nil && m != nil && strings.HasPrefix(m[2], m[1]) && m[2] != id {
				err = errors.New("not delivered: the bytes do not hash to the name (F-018)")
			}
			if err == nil {
				err = fn(name, id, raw)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return nil
}

// keyFile is a key file as read before any key work (F-074 steps 1 to 3),
// then what authenticate learns from it.
type keyFile struct {
	name                        string
	raw, header                 []byte // the whole file, and its header (F-052)
	vaultID, salt, keyID        []byte
	keyGen, fileGen             uint64
	password, recovery, history []byte   // the slots' and the history block's bodies
	cutoffs                     [][]byte // the cutoff blocks' bodies
	keycheck                    []byte   // the keycheck block's body
	keycheckAt                  int      // the offset of the keycheck block's type byte

	gens   map[string]uint64 // the key generation of the header's key and of each history entry, by key id
	blocks []cutoffBlock     // the cutoff blocks, opened
}

// cutoffBlock is an opened cutoff block: its sealing key id, then its
// plaintext (F-066).
type cutoffBlock struct {
	sealing []byte
	retired [][]byte
	runs    []cutoffRun
}

// cutoffRun is one run of a cutoff block: a device tag, the run's segment
// count, its newest sequence number and that segment's SHA-256 (F-066).
type cutoffRun struct {
	tag           []byte
	count, newest uint64
	hash          []byte
}

// blockRules gives, for each known block type, its place in F-057's order
// and its smallest and largest body (F-060, F-061, F-064, F-066, F-072).
var blockRules = map[uint64]struct{ state, min, max int }{
	0x01: {0, 16 + 32 + overhead, 16 + 32 + overhead},
	0x02: {1, 16 + 32 + overhead, 16 + 32 + overhead},
	0x03: {2, 2 + overhead, 2 + 52*1024 + overhead},
	0x84: {3, 32 + 2 + 16 + 4 + overhead, 32 + 2 + 16*1024 + 4 + 60*16384 + overhead},
	0x05: {3, 32 + overhead, 32 + overhead},
}

// parseKeyFile reads a key file's header and block framing and checks every
// rule that needs no key (F-074 steps 1 to 3).
func parseKeyFile(raw []byte) (*keyFile, error) {
	r := &reader{b: raw}
	commonHeader(r, "CCKY")
	k := &keyFile{raw: raw}
	minWriter := r.num(2)
	k.vaultID, k.salt = r.take(16), r.take(16)
	k.fileGen = r.num(8)
	k.keyID, k.keyGen = r.take(16), r.num(4)
	profile := r.num(2)
	r.take(9) // the Argon2id numbers: only the password slot uses them (F-075, F-076)
	required, optional := features(r), features(r)
	k.header = raw[:len(raw)-len(r.b)]
	r.need(minWriter >= 1, "minWriter 0 (F-031)")
	r.need(!zero(k.vaultID) && !zero(k.keyID), "an all-zero vault id or key id (F-053)")
	r.need(k.fileGen < 1<<63, "a fileGen of 2^63 or more (F-166)")
	r.need(profile >= 1, "names profile id 0 (F-055)")
	r.need(!slices.Contains(optional, "cutoff"), "cutoff in the optional feature list (F-034)")
	for _, name := range required {
		r.need(!slices.Contains(optional, name), "feature %q in both lists (F-033)", name)
		r.need(name == "cutoff", "unsupported: required feature %q (F-032)", name)
	}
	// state counts the required blocks read, in F-057's order; 4 ends the file.
	for state := 0; state < 4 && r.err == nil; {
		at := len(raw) - len(r.b)
		typ := r.num(1)
		body := r.take(r.num(4))
		rule, known := blockRules[typ]
		if !known {
			r.need(typ&0x7f > 5, "invalid block type 0x%02x (F-059, F-174)", typ)
			r.need(typ&0x80 == 0, "unsupported: block type 0x%02x (F-038)", typ)
		}
		r.need((known && state == rule.state) || (!known && state == 3), "block type 0x%02x out of order or repeated (F-057, F-058)", typ)
		r.need(!known || (len(body) >= rule.min && len(body) <= rule.max), "block type 0x%02x with a body of %d bytes (F-060, F-061, F-064, F-066, F-072)", typ, len(body))
		switch typ { // an unknown optional block is skipped (F-038)
		case 0x01:
			k.password, state = body, 1
		case 0x02:
			k.recovery, state = body, 2
		case 0x03:
			k.history, state = body, 3
		case 0x84:
			k.cutoffs = append(k.cutoffs, body)
		case 0x05:
			k.keycheck, k.keycheckAt, state = body, at, 4
		}
	}
	r.need(len(r.b) == 0, "bytes after the keycheck block (F-057)")
	r.need(len(k.cutoffs) <= 256, "more than 256 cutoff blocks (F-058)")
	r.need(slices.Contains(required, "cutoff") == (len(k.cutoffs) > 0), "the cutoff feature and the cutoff blocks disagree (F-034)")
	for i := 1; i < len(k.cutoffs); i++ {
		r.need(bytes.Compare(sum(k.cutoffs[i-1]), sum(k.cutoffs[i])) < 0, "cutoff blocks not in ascending hash order (F-169)")
	}
	return k, r.err
}

// features reads one feature list (F-033).
func features(r *reader) []string {
	n := r.num(1)
	r.need(n <= 16, "too large: %d features (F-033)", n)
	var names []string
	for i := uint64(0); i < n && r.err == nil; i++ {
		size := r.num(1)
		r.need(size <= 32, "too large: a feature name of %d bytes (F-033)", size)
		name := string(r.take(size))
		r.need(size > 0 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" && (i == 0 || name > names[i-1]),
			"feature name %q breaks F-033", name)
		names = append(names, name)
	}
	return names
}

// unlock reads every key file, opens each with a key already held or else
// with one of the recovery keys (F-079), and returns every vault key it
// learned, by key id: each file's own key and the older keys of its history
// block (F-064); and the key files. The inputs give recovery keys as bytes,
// not typed text, so the checks of the typed form (section 8) do not apply.
func unlock(dir string, recoveryKeys [][]byte) (map[string][]byte, []*keyFile, error) {
	var files []*keyFile
	err := eachObject(dir, "keys", keyFileCap, func(name, _ string, raw []byte) error {
		k, err := parseKeyFile(raw)
		if err == nil {
			k.name = name
			files = append(files, k)
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		return nil, nil, errors.New("keys/ holds no key file")
	}
	ring := map[string][]byte{}
	done := make([]bool, len(files))
	for progress := true; progress; {
		progress = false
		for i, k := range files {
			if done[i] {
				continue
			}
			vaultKey := ring[string(k.keyID)] // a held key skips both slots (F-079)
			if vaultKey == nil {
				vaultKey = k.openRecovery(recoveryKeys)
			}
			if vaultKey == nil {
				continue
			}
			if err := k.authenticate(vaultKey, ring); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", k.name, err)
			}
			done[i], progress = true, true
		}
	}
	for i, k := range files {
		switch {
		case !done[i]:
			return nil, nil, fmt.Errorf("%s: no recovery key of the inputs opens it, and no other key file holds its key", k.name)
		case !bytes.Equal(k.vaultID, files[0].vaultID):
			return nil, nil, fmt.Errorf("%s: a second vault id (F-171)", k.name)
		}
	}
	return ring, files, nil
}

// openRecovery opens the recovery slot (F-061, F-147) with the first of the
// recovery keys that authenticates it, and returns the vault key it wraps
// (F-063), or nil.
func (k *keyFile) openRecovery(recoveryKeys [][]byte) []byte {
	ad := cat([]byte(adRecovery), sum(k.raw[0:4], k.raw[4:6], k.raw[12:28], k.raw[52:68]))
	for _, key := range recoveryKeys {
		if vaultKey, err := openSealed(key, k.recovery[:16], labelRecovery, k.recovery[16:], ad); err == nil {
			return vaultKey
		}
	}
	return nil
}

// openPassword opens the password slot under the Argon2id key of password
// (F-043, F-060) and returns the vault key it wraps (F-063). Before any
// Argon2id work it refuses numbers other than the test numbers of F-150,
// 64 KiB, 1 pass and 1 lane, so a test never does the work of the up to
// 1 GiB that F-075 allows.
func (k *keyFile) openPassword(password []byte) ([]byte, error) {
	memory, passes, lanes := binary.BigEndian.Uint32(k.raw[74:78]), binary.BigEndian.Uint32(k.raw[78:82]), k.raw[82]
	if memory != 64 || passes != 1 || lanes != 1 {
		return nil, fmt.Errorf("Argon2id with %d KiB, %d passes and %d lanes, not the test numbers (F-150)", memory, passes, lanes)
	}
	key := argon2.IDKey(password, k.password[:16], passes, memory, lanes, 32)
	return openWith(key, k.password[16:], cat([]byte(adPassword), sum(k.header)))
}

// authenticate opens the keycheck block with vaultKey (F-072, F-073), then
// the history block and every cutoff block (F-080), keeps the key
// generations and the opened blocks, and adds the file's key and its
// history's keys to ring.
func (k *keyFile) authenticate(vaultKey []byte, ring map[string][]byte) error {
	check, err := openSealed(vaultKey, k.salt, labelKeycheck, k.keycheck, cat([]byte(adKeycheck), sum(k.raw[:k.keycheckAt])))
	if err != nil {
		return fmt.Errorf("keycheck block: %w", err)
	}
	if !bytes.Equal(check, cat(k.vaultID, k.keyID)) {
		return errors.New("the keycheck plaintext is not the header's vault id and key id (F-072, F-073)")
	}
	keys := map[string][]byte{string(k.keyID): vaultKey}
	k.gens = map[string]uint64{string(k.keyID): k.keyGen}
	if err := k.openHistory(vaultKey, keys, k.gens); err != nil {
		return fmt.Errorf("history block: %w", err)
	}
	for i, body := range k.cutoffs {
		block, err := k.openCutoff(body, keys, k.gens)
		if err != nil {
			return fmt.Errorf("cutoff block %d: %w", i, err)
		}
		k.blocks = append(k.blocks, block)
	}
	for id, key := range keys {
		if held, ok := ring[id]; ok && !bytes.Equal(held, key) {
			return fmt.Errorf("a second vault key for key id %x", id)
		}
		ring[id] = key
	}
	return nil
}

// openHistory opens the history block and adds each older key and its key
// generation to keys and gens (F-064, F-065).
func (k *keyFile) openHistory(vaultKey []byte, keys map[string][]byte, gens map[string]uint64) error {
	plain, err := openSealed(vaultKey, k.salt, labelHistory, k.history, cat([]byte(adHistory), sum(k.header)))
	if err != nil {
		return err
	}
	r := &reader{b: plain}
	n := r.num(2)
	r.need(n <= 1024, "too large: %d entries (F-064)", n)
	var last []byte // the previous entry's key generation and key id, for F-065's order
	for i := uint64(0); i < n && r.err == nil; i++ {
		id, gen, key := r.take(16), r.num(4), r.take(32)
		order := cat(binary.BigEndian.AppendUint32(nil, uint32(gen)), id)
		_, dup := keys[string(id)] // keys starts with the header's key id
		r.need(!zero(id) && !dup && bytes.Compare(last, order) < 0, "entry %d breaks F-065", i)
		keys[string(id)], gens[string(id)], last = key, gen, order
	}
	r.need(len(r.b) == 0, "bytes after the last entry (F-010)")
	return r.err
}

// openCutoff opens one cutoff block under the key its sealing key id names
// and checks its plaintext (F-066 to F-068, F-168).
func (k *keyFile) openCutoff(body []byte, keys map[string][]byte, gens map[string]uint64) (cutoffBlock, error) {
	block := cutoffBlock{sealing: body[:16]}
	vaultKey, ok := keys[string(block.sealing)]
	if !ok {
		return block, errors.New("the sealing key id is neither the header's nor in the history block (F-067)")
	}
	plain, err := openSealed(vaultKey, body[16:32], labelCutoff, body[32:], cat([]byte(adCutoff), k.vaultID, block.sealing))
	if err != nil {
		return block, err
	}
	r := &reader{b: plain}
	n := r.num(2)
	r.need(n >= 1 && n <= 1024, "%d retired keys (F-066)", n)
	var last []byte
	for i := uint64(0); i < n && r.err == nil; i++ {
		id := r.take(16)
		gen, inHistory := gens[string(id)] // gens also holds the header's key, refused first
		r.need(!zero(id) && !bytes.Equal(id, k.keyID) && bytes.Compare(last, id) < 0, "retired key %d breaks F-068", i)
		r.need(!bytes.Equal(id, block.sealing) && inHistory && gen <= gens[string(block.sealing)], "retired key %d breaks F-168", i)
		block.retired, last = append(block.retired, id), id
	}
	runs := r.num(4)
	r.need(runs <= 16384, "too large: %d runs (F-066)", runs)
	last = nil // the previous run's device tag and newest sequence number, for F-068's order
	for i := uint64(0); i < runs && r.err == nil; i++ {
		run := cutoffRun{tag: r.take(16), count: r.num(4), newest: r.num(8), hash: r.take(32)}
		order := binary.BigEndian.AppendUint64(bytes.Clone(run.tag), run.newest)
		r.need(!zero(run.tag) && run.count >= 1 && run.newest >= run.count && bytes.Compare(last, order) < 0, "run %d breaks F-068", i)
		block.runs, last = append(block.runs, run), order
	}
	r.need(len(r.b) == 0, "bytes after the last run (F-010)")
	return block, r.err
}

// packChunk is one chunk of a pack as its footer lists it, with the SHA-256
// of its plaintext.
type packChunk struct {
	offset, sealed, plain uint64
	digest                []byte
}

// decodePack checks a pack's header, trailer and footer, opens every frame
// the footer lists and re-checks each chunk id (F-087 to F-093, F-095).
func decodePack(raw []byte, ring map[string][]byte) (map[string]packChunk, error) {
	r := &reader{b: raw}
	commonHeader(r, "CCPK")
	keyID, salt := r.take(16), r.take(16)
	vaultKey := ring[string(keyID)]
	switch {
	case !r.need(len(r.b) >= 4, "shorter than a header and a trailer (F-089)"):
		return nil, r.err
	case vaultKey == nil:
		return nil, fmt.Errorf("waiting: no key with id %x (F-023, F-042)", keyID)
	}
	n := uint64(binary.BigEndian.Uint32(raw[len(raw)-4:]))
	if n > uint64(len(raw)-headerLen-4) {
		return nil, fmt.Errorf("a footer of %d bytes does not fit (F-089)", n)
	}
	footerAt := uint64(len(raw)) - 4 - n
	plain, err := openSealed(vaultKey, salt, labelFooter, raw[footerAt:len(raw)-4], cat([]byte(adFooter), sum(raw[:headerLen])))
	if err != nil {
		return nil, fmt.Errorf("footer: %w", err)
	}
	f := &reader{b: plain}
	count := f.num(4)
	f.need(count >= 1 && count <= 65536, "a footer of %d entries (F-090, F-092)", count)
	chunks := map[string]packChunk{}
	next := uint64(headerLen)
	for i := uint64(0); i < count && f.err == nil; i++ {
		id, c := f.take(32), packChunk{offset: f.num(8), sealed: f.num(4), plain: f.num(4)}
		_, dup := chunks[string(id)]
		if !f.need(!dup && c.offset == next && c.plain >= 1 && c.plain <= chunkCap && c.sealed == c.plain+overhead && c.offset+c.sealed <= footerAt,
			"footer entry %d breaks F-089, F-091 or F-092", i) {
			break
		}
		frame, err := openSealed(vaultKey, salt, labelPack, raw[c.offset:c.offset+c.sealed], cat([]byte(adFrame), id))
		f.need(err == nil, "frame %d: %w", i, err)
		got, err := chunkID(vaultKey, frame)
		f.need(err == nil && bytes.Equal(got, id), "frame %d: the chunk id does not match (F-095)", i)
		c.digest, next = sum(frame), c.offset+c.sealed
		chunks[string(id)] = c
	}
	f.need(len(f.b) == 0 && next == footerAt, "the frames do not fill the pack up to its footer, or the footer has extra bytes (F-010, F-089)")
	return chunks, f.err
}

// segment is a segment that authenticated and decoded fully.
type segment struct {
	keyID, vaultKey []byte            // the key its header names (F-042)
	digest          []byte            // the SHA-256 of the file's exact bytes (F-104)
	tag             []byte            // the device tag (F-102)
	seq             uint64            // the sequence number (F-103)
	prev            []byte            // the previous-segment hash (F-104)
	time            int64             // the time, for display only (F-106)
	label           []byte            // the device label, for display only (F-107)
	seen            []seenEntry       // the seen list (F-108)
	inline          map[string][]byte // inline chunks by chunk id (F-110)
	records         []record
	refs            []chunkRef // every chunk-list entry of its records
}

// seenEntry is one entry of a segment's seen list (F-108).
type seenEntry struct {
	tag []byte
	seq uint64
}

// record is one record of a segment; its fields are kept only for a known
// kind, since an unknown kind's body is opaque (F-037).
type record struct {
	version []byte // the SHA-256 of the encoded record (F-129)
	kind    byte
	fields  []field
}

// field is one field of a record (F-120).
type field struct {
	tag   byte
	value []byte
}

// chunkRef is one chunk-list entry (F-126); in is the pack id or the
// segment id, nil for location 0x02.
type chunkRef struct {
	loc                   byte
	id, in                []byte
	offset, sealed, plain uint64
}

// decodeSegment checks a segment's header, opens its sealed block and
// decodes the body (F-099 to F-111, F-115 to F-117).
func decodeSegment(raw []byte, ring map[string][]byte) (*segment, error) {
	r := &reader{b: raw}
	commonHeader(r, "CCLG")
	keyID, salt := r.take(16), r.take(16)
	s := &segment{keyID: keyID, vaultKey: ring[string(keyID)], digest: sum(raw), inline: map[string][]byte{}}
	switch {
	case r.err != nil:
		return nil, r.err
	case s.vaultKey == nil:
		return nil, fmt.Errorf("waiting: no key with id %x (F-023, F-042)", keyID)
	}
	body, err := openSealed(s.vaultKey, salt, labelLog, r.b, cat([]byte(adSegment), sum(raw[:headerLen])))
	if err != nil {
		return nil, fmt.Errorf("sealed block: %w", err)
	}
	b := &reader{b: body}
	level, tag, seq, prev := b.num(2), b.take(16), b.num(8), b.take(32)
	s.tag, s.seq, s.prev, s.time = tag, seq, prev, int64(b.num(8))
	labelLen := b.num(1)
	b.need(labelLen <= 64, "too large: a device label of %d bytes (F-107)", labelLen)
	s.label = b.take(labelLen) // any bytes: a reader shows invalid UTF-8 as U+FFFD (F-107)
	b.need(level >= 1 && level <= buildLevel, "writer format level %d (F-101)", level)
	b.need(!zero(tag), "an all-zero device tag (F-102)")
	b.need(seq >= 1, "sequence number 0 (F-103)")
	b.need((seq == 1) == zero(prev), "the previous-segment hash does not fit the sequence number (F-104)")

	n := b.num(2) // the seen list
	b.need(n <= 1024, "too large: %d seen-list entries (F-108)", n)
	var last []byte
	for i := uint64(0); i < n && b.err == nil; i++ {
		e := seenEntry{tag: b.take(16), seq: b.num(8)}
		b.need(!zero(e.tag) && !bytes.Equal(e.tag, tag) && e.seq >= 1 && bytes.Compare(last, e.tag) < 0, "seen-list entry %d breaks F-108", i)
		s.seen, last = append(s.seen, e), e.tag
	}

	n = b.num(2) // the inline chunk table
	b.need(n <= 4096, "too large: %d inline chunks (F-110)", n)
	var total uint64
	for i := uint64(0); i < n && b.err == nil; i++ {
		id, size := b.take(32), b.num(4)
		total += size
		b.need(size <= inlineCap && total <= inlineCap, "too large: inline chunk %d (F-110)", i)
		plain := b.take(size)
		_, dup := s.inline[string(id)]
		b.need(size >= 1 && !dup, "inline chunk %d breaks F-110", i)
		got, err := chunkID(s.vaultKey, plain)
		b.need(err == nil && bytes.Equal(got, id), "inline chunk %d: the chunk id does not match (F-111)", i)
		s.inline[string(id)] = plain
	}

	for len(b.b) > 0 {
		s.decodeRecord(b, level)
	}
	b.need(len(s.records) > 0, "no record (F-115)")
	if b.err != nil {
		return nil, fmt.Errorf("body, after %d records: %w", len(s.records), b.err)
	}
	return s, nil
}

// decodeRecord reads one record (F-118, F-119, F-122, F-123) and keeps it.
func (s *segment) decodeRecord(b *reader, level uint64) {
	start := b.b
	kind, n := b.num(1), b.varint()
	head := uint64(len(start) - len(b.b))
	b.need(head+n <= recordCap, "too large: a record of %d bytes (F-119)", head+n)
	body := b.take(n) // a record past the end of the body breaks F-115
	if b.err != nil {
		return
	}
	rec := record{version: sum(start[:head+n]), kind: byte(kind)}
	switch kind {
	case 0x01, 0x02, 0x03, 0x04, 0x85:
		var err error
		rec.fields, err = s.fields(rec.kind, body, level)
		b.need(err == nil, "%w", err)
	default: // an unknown kind without the must-understand bit is opaque and kept (F-037)
		b.need(kind&0x7f > 5, "invalid record kind byte 0x%02x (F-122)", kind)
		b.need(kind&0x80 == 0, "held: record kind 0x%02x must be understood (F-036)", kind)
	}
	if b.err == nil {
		s.records = append(s.records, rec)
	}
}

// fieldRows gives, for each defined record kind, a letter for each field
// tag 0x01 to 0x0C: R required, O optional, - forbidden (section 7's table).
var fieldRows = map[string]string{
	"put file":         "RRRRRRRROR--",
	"put folder":       "RRRR-R--OR--",
	"move":             "RRR-----RR--",
	"delete":           "R-------RR--",
	"discard":          "R--------RR-",
	"raise-min-writer": "-----------R",
}

// fields reads and checks the fields of a record of a defined kind (F-120,
// F-121, F-125 to F-136, F-172 to F-175, F-184) and keeps its chunk-list
// entries. Unknown fields without the must-understand bit are kept for the
// listing (F-037).
func (s *segment) fields(kind byte, body []byte, level uint64) ([]field, error) {
	r := &reader{b: body}
	var fields []field
	value := map[byte][]byte{}
	for len(r.b) > 0 {
		tag := byte(r.num(1))
		f := field{tag: tag, value: r.take(r.varint())}
		r.need(tag != 0x00 && tag != 0x80, "invalid field tag 0x%02x (F-120)", tag)
		r.need(len(fields) == 0 || tag > fields[len(fields)-1].tag, "field tag 0x%02x out of order (F-121)", tag)
		r.need(tag < 0x81 || tag > 0x8c, "field tag 0x%02x: a defined field with the must-understand bit (F-173)", tag)
		r.need(tag&0x80 == 0, "held: field tag 0x%02x must be understood (F-036, F-175)", tag)
		fields, value[tag] = append(fields, f), f.value
	}
	row := map[byte]string{0x02: "move", 0x03: "delete", 0x04: "discard", 0x85: "raise-min-writer"}[kind]
	if kind == 0x01 {
		row = map[string]string{"\x01": "put file", "\x02": "put folder"}[string(value[0x04])]
		r.need(row != "", "a put whose node kind is not 0x01 or 0x02 (F-172)")
	}
	for i, want := range fieldRows[row] {
		_, ok := value[byte(i+1)]
		r.need((want != 'R' || ok) && (want != '-' || !ok), "%s: field 0x%02x is missing or forbidden (F-172)", row, i+1)
	}
	var size, listed uint64
	for _, f := range fields {
		v, ok := f.value, true
		switch f.tag {
		case 0x01: // a node id is never the root's all-zero id (F-125)
			ok = len(v) == 16 && !zero(v)
		case 0x02:
			ok = len(v) == 16
		case 0x03: // a name's bytes are used as they are (F-131, F-133, F-134)
			ok = len(v) >= 1 && len(v) <= 1024 && string(v) != "." && string(v) != ".." &&
				bytes.IndexByte(v, '/') < 0 && bytes.IndexByte(v, 0) < 0
		case 0x05:
			sr := &reader{b: v}
			size = sr.varint()
			ok = sr.err == nil && len(sr.b) == 0
		case 0x06, 0x0a:
			ok = len(v) == 8
		case 0x07:
			ok = len(v) == 1 && v[0] <= 1
		case 0x08:
			var err error
			listed, err = s.chunkList(v)
			r.need(err == nil, "%w", err)
		case 0x09: // 1 to 256 version ids, ascending; exactly one for a move
			ok = len(v) >= 32 && len(v) <= 8192 && len(v)%32 == 0 && (row != "move" || len(v) == 32)
			for i := 32; ok && i < len(v); i += 32 {
				ok = bytes.Compare(v[i-32:i], v[i:i+32]) < 0
			}
		case 0x0b:
			ok = len(v) == 32
		case 0x0c: // F-136, F-184
			ok = len(v) == 2 && binary.BigEndian.Uint16(v) >= 1 && uint64(binary.BigEndian.Uint16(v)) <= level
		}
		r.need(ok, "%s: field 0x%02x has a value the field table does not allow (F-172)", row, f.tag)
	}
	r.need(row != "put file" || size == listed, "the size is not the sum of the chunks' plain lengths (F-135)")
	return fields, r.err
}

// chunkList reads a chunk-list value (F-126, F-127), keeps its entries and
// returns the sum of their plain lengths.
func (s *segment) chunkList(v []byte) (uint64, error) {
	r := &reader{b: v}
	var total uint64
	for len(r.b) > 0 {
		c := chunkRef{loc: byte(r.num(1))}
		r.need(c.loc >= 1 && c.loc <= 3, "chunk-list location byte 0x%02x (F-126)", c.loc)
		c.id = r.take(32)
		if c.loc != 0x02 {
			c.in = r.take(16)
		}
		if c.loc == 0x01 {
			c.offset, c.sealed = r.varint(), r.varint()
		}
		c.plain = r.varint()
		inline, have := s.inline[string(c.id)]
		r.need(c.plain >= 1 && c.plain <= chunkCap && (c.loc == 0x01 || c.plain <= inlineCap), "a chunk-list plain length of %d (F-127)", c.plain)
		r.need(c.loc != 0x01 || (c.offset >= headerLen && c.sealed == c.plain+overhead && c.offset+c.sealed <= frameLimit),
			"a chunk-list entry with a pack offset or sealed length out of range (F-127)")
		r.need(c.loc != 0x02 || (have && uint64(len(inline)) == c.plain), "a chunk-list entry names no chunk of this segment's inline table (F-127)")
		total += c.plain
		s.refs = append(s.refs, c)
	}
	return total, r.err
}

// resolve finds the chunk a chunk-list entry names and returns the SHA-256
// of its plaintext (F-094, F-126, F-176). The pack's footer must list the
// entry's chunk with the same offset and lengths: a golden vault has no
// entry that only F-094's reading by offset would resolve.
func resolve(c chunkRef, s *segment, segs map[string]*segment, packs map[string]map[string]packChunk) ([]byte, error) {
	switch c.loc {
	case 0x01:
		pack, ok := packs[hex.EncodeToString(c.in)]
		if !ok {
			return nil, errors.New("waiting: the pack is not in the vault (F-023)")
		}
		e, ok := pack[string(c.id)]
		if !ok || e.offset != c.offset || e.sealed != c.sealed || e.plain != c.plain {
			return nil, errors.New("the pack's footer lists no such chunk at that offset (F-094)")
		}
		return e.digest, nil
	case 0x02:
		return sum(s.inline[string(c.id)]), nil
	default:
		other, ok := segs[hex.EncodeToString(c.in)]
		if !ok {
			return nil, errors.New("waiting: the segment is not in the vault (F-176)")
		}
		plain, ok := other.inline[string(c.id)]
		if !ok || uint64(len(plain)) != c.plain {
			return nil, errors.New("the named segment's inline table has no such chunk (F-176)")
		}
		return sum(plain), nil
	}
}

// listing writes the lines of F-180, sorted bytewise and each once.
func listing(segs map[string]*segment, packs map[string]map[string]packChunk) ([]byte, error) {
	var lines []string
	for id, s := range segs {
		lines = append(lines, fmt.Sprintf("segment %s %x %d", id, s.tag, s.seq))
		for i, rec := range s.records {
			lines = append(lines, fmt.Sprintf("record %x %s %d %02x", rec.version, id, i, rec.kind))
			for _, f := range rec.fields {
				value := hex.EncodeToString(f.value)
				if value == "" {
					value = "-"
				}
				lines = append(lines, fmt.Sprintf("field %x %02x %s", rec.version, f.tag, value))
			}
		}
		for _, c := range s.refs {
			digest, err := resolve(c, s, segs, packs)
			if err != nil {
				return nil, fmt.Errorf("segment %s, chunk %x: %w", id, c.id, err)
			}
			lines = append(lines, fmt.Sprintf("chunk %x %d %x", c.id, c.plain, digest))
		}
	}
	slices.Sort(lines)
	var out bytes.Buffer
	for _, line := range slices.Compact(lines) {
		out.WriteString(line + "\n")
	}
	return out.Bytes(), nil
}

// vault is a vault folder as the decoder read it.
type vault struct {
	keyFiles []*keyFile
	ring     map[string][]byte               // every vault key learned, by key id
	packs    map[string]map[string]packChunk // by object id
	segs     map[string]*segment             // by object id
}

// decodeVault decodes the vault folder dir, unlocking it with the recovery
// keys (F-153).
func decodeVault(dir string, recoveryKeys [][]byte) (*vault, error) {
	v := &vault{packs: map[string]map[string]packChunk{}, segs: map[string]*segment{}}
	var err error
	if v.ring, v.keyFiles, err = unlock(dir, recoveryKeys); err != nil {
		return nil, err
	}
	err = eachObject(dir, "packs", packCap, func(_, id string, raw []byte) (err error) {
		v.packs[id], err = decodePack(raw, v.ring)
		return err
	})
	if err == nil {
		err = eachObject(dir, "log", segmentCap, func(_, id string, raw []byte) (err error) {
			v.segs[id], err = decodeSegment(raw, v.ring)
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// readVault decodes the vault folder dir, unlocking it with the recovery
// keys, and returns its listing (F-153, F-180).
func readVault(dir string, recoveryKeys [][]byte) ([]byte, error) {
	v, err := decodeVault(dir, recoveryKeys)
	if err != nil {
		return nil, err
	}
	return listing(v.segs, v.packs)
}
