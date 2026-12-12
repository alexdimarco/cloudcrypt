// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// keyClass is what one read of a file of keys/ found, in the order of
// F-161 (the slice 4 plan's 2.3 and 4.1).
type keyClass uint8

const (
	// keyParsed: the file passed F-074 steps 1 to 3. Its header is
	// unverified: it may choose which files to try (F-077, F-146), never
	// give a number to record (F-081).
	keyParsed keyClass = iota + 1
	// keyNotDelivered: its name fits F-015 and its bytes do not hash to it
	// (F-018): it may be empty, truncated or still arriving, and is read
	// again later, never an error.
	keyNotDelivered
	// keyNotReady: it could not be read now, as an online-only placeholder
	// or a file another program holds; it is treated as not delivered
	// (design 5.4, "Read errors").
	keyNotReady
	// keyOtherBuild: refused for a format minor other than this build's
	// level (F-027), or for a minReader above it (F-030), whose minor then
	// differs too (F-029).
	keyOtherBuild
	// keyRefused: too large, malformed, of another format major, or with a
	// required feature this build does not know (F-007, F-008, F-025,
	// F-032).
	keyRefused
)

// keyRow is one file of keys/ that a reader considers (F-017), as one read
// of keys/ found it: the facts a decision reads, and none of its bytes (the
// slice 4 plan's 2.3).
type keyRow struct {
	// name is the file's name in keys/; size and modTime are as listed.
	name    string
	size    int64
	modTime time.Time
	// fits says that the name fits F-015's pattern; nameGen and nameID are
	// then the fileGen and object id it claims.
	fits    bool
	nameGen uint64
	nameID  wire.ObjectID
	class   keyClass
	// sha is the SHA-256 of the bytes read, for every class but
	// keyNotReady.
	sha [sha256.Size]byte
	// hdr is the unverified header of a keyParsed file, and pwRefused says
	// that F-076 refused its password slot.
	hdr       format.KeyFileHeader
	pwRefused bool
}

// id returns the object id of the bytes read (F-012).
func (r *keyRow) id() wire.ObjectID { return wire.ObjectID(r.sha[:wire.ObjectIDSize]) }

// arriving reports whether the file is listed and may still be on its way:
// not delivered, or not ready (F-018; design 5.4).
func (r *keyRow) arriving() bool { return r.class == keyNotDelivered || r.class == keyNotReady }

// readKeys lists keys/ and reads each file a reader considers (F-016,
// F-017, F-236) once, at most its cap and one byte (F-007, F-086), and
// classes it (F-161): a row of facts per file and none of its bytes, so a
// keys/ that someone filled costs time, not memory (the slice 4 plan's 2.3,
// R5 and R8). Through a store.BatchLister it never holds the listing whole
// (the plan's 2.6, decision Q21). A file that leaves keys/ between the
// listing and its read is not a row. The rows come in name order.
func readKeys(ctx context.Context, s store.Store, floor seal.Floor) ([]keyRow, error) {
	var rows []keyRow
	read := func(items []store.Item) error {
		for _, it := range items {
			if err := ctx.Err(); err != nil {
				return err
			}
			if row, ok := readKeyRow(ctx, s, it, floor); ok {
				rows = append(rows, row)
			}
		}
		return nil
	}
	if bl, ok := s.(store.BatchLister); ok {
		if err := bl.ListEach(ctx, store.KindKey, "", read); err != nil {
			return nil, err
		}
	} else {
		items, err := s.List(ctx, store.KindKey, "")
		if err != nil {
			return nil, err
		}
		if err := read(items); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(rows, func(a, b keyRow) int { return strings.Compare(a.name, b.name) })
	return rows, nil
}

// readKeyRow reads the file it and classes it in the order of F-161: the
// size cap; for a name that fits F-015, the bytes against the name; then
// the header and the block framing (format.ParseKeyFile). It reports false
// for a file no longer there.
func readKeyRow(ctx context.Context, s store.Store, it store.Item, floor seal.Floor) (keyRow, bool) {
	row := keyRow{name: it.Name, size: it.Size, modTime: it.ModTime}
	row.nameGen, row.nameID, row.fits = format.ParseKeyFilePath("keys/" + it.Name)
	b, err := getCapped(ctx, s, it.Name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return row, false
	case wire.ClassOf(err) == wire.TooLarge:
		row.class = keyRefused
		return row, true
	case err != nil:
		row.class = keyNotReady
		return row, true
	}
	row.sha = sha256.Sum256(b)
	if row.fits && row.id() != row.nameID {
		row.class = keyNotDelivered
		return row, true
	}
	kf, err := format.ParseKeyFile(b, floor)
	switch {
	case errors.Is(err, format.ErrKeyFileOtherBuild), errors.Is(err, format.ErrNewerReader):
		row.class = keyOtherBuild
	case err != nil:
		row.class = keyRefused
	default:
		row.class, row.hdr, row.pwRefused = keyParsed, kf.Unverified, kf.PasswordRefused() != nil
	}
	return row, true
}

// getCapped reads the key file name of s whole, at most its cap and one
// byte (F-007, F-086).
func getCapped(ctx context.Context, s store.Store, name string) ([]byte, error) {
	rc, err := s.Get(ctx, store.KindKey, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, format.KeyFileMaxSize)
}

// errKeyFileChanged: a key file's bytes changed between the listing and a
// later read in the same pass. The pass leaves it unauthenticated, and the
// next one reads it again.
var errKeyFileChanged = errors.New("engine: a key file changed while it was read")

// loadKeyFile reads the file of row again and parses it, for an unlock or
// an authentication: a pass keeps no key file's bytes between its reads (the
// slice 4 plan's 2.3). Bytes that differ from the first read give
// errKeyFileChanged.
func loadKeyFile(ctx context.Context, s store.Store, row *keyRow, floor seal.Floor) (*format.KeyFile, []byte, error) {
	b, err := getCapped(ctx, s, row.name)
	if err != nil {
		return nil, nil, err
	}
	if sha256.Sum256(b) != row.sha {
		return nil, nil, errKeyFileChanged
	}
	kf, err := format.ParseKeyFile(b, floor)
	if err != nil {
		return nil, nil, err
	}
	return kf, b, nil
}

// f077Order returns the rows at idx in the order F-077 tries key files:
// descending fileGen, then ascending object id, each object once however
// many copies hold it (F-021). Every row at idx is keyParsed.
func f077Order(rows []keyRow, idx []int) []int {
	out := slices.Clone(idx)
	slices.SortFunc(out, func(a, b int) int {
		if c := cmp.Compare(rows[b].hdr.FileGen, rows[a].hdr.FileGen); c != 0 {
			return c
		}
		ida, idb := rows[a].id(), rows[b].id()
		return bytes.Compare(ida[:], idb[:])
	})
	return slices.CompactFunc(out, func(a, b int) bool { return rows[a].sha == rows[b].sha })
}

// F-077's caps on one password attempt.
const (
	maxPasswordFiles = 8
	maxArgonSets     = 4
)

// tryBudget is F-077's caps over one password attempt: at most 8 files
// tried and 4 distinct sets of Argon2id numbers, files whose password slot
// F-076 refused not counting.
type tryBudget struct {
	files int
	sets  []seal.ArgonParams
}

// pick returns the rows of order, in F-077's order, that the attempt tries
// within what is left of b, and takes them from b.
func (b *tryBudget) pick(rows []keyRow, order []int) []int {
	var picked []int
	for _, i := range order {
		if b.files == maxPasswordFiles {
			break
		}
		r := &rows[i]
		if r.pwRefused {
			continue
		}
		if !slices.Contains(b.sets, r.hdr.Argon) {
			if len(b.sets) == maxArgonSets {
				continue
			}
			b.sets = append(b.sets, r.hdr.Argon)
		}
		b.files++
		picked = append(picked, i)
	}
	return picked
}

// keyRing holds the vault keys of one session, in memory only (design 6.4,
// 7.2): for each key id, each distinct key known for it, in the order first
// known. A key is proven once a key file of its id authenticated under it
// on this device; the others are candidates from history blocks (design
// 7.2, M2-D42). Close wipes it (design 5.3, best effort).
type keyRing struct {
	keys map[[16]byte][]ringKey
}

// ringKey is one key of a keyRing.
type ringKey struct {
	key    seal.Key
	proven bool
}

func newKeyRing() *keyRing { return &keyRing{keys: map[[16]byte][]ringKey{}} }

// add adds k for id, and returns its index among id's keys and whether it
// was new. A key known already is found by constant-time comparison
// (F-192), and made proven when proven is set.
func (r *keyRing) add(id [16]byte, k *seal.Key, proven bool) (int, bool) {
	ks := r.keys[id]
	for i := range ks {
		if seal.Equal(ks[i].key[:], k[:]) {
			ks[i].proven = ks[i].proven || proven
			return i, false
		}
	}
	r.keys[id] = append(ks, ringKey{key: *k, proven: proven})
	return len(ks), true
}

// wipe overwrites every key and empties the ring.
func (r *keyRing) wipe() {
	for id, ks := range r.keys {
		for i := range ks {
			ks[i].key.Wipe()
		}
		delete(r.keys, id)
	}
}

// passFile is one key file that a key-file pass may authenticate: a parsed
// file of keys/ of the vault, or a stored copy of a current key's file that
// is not in keys/ (design 7.2: history keys come from current keys' files
// "present or remembered").
type passFile struct {
	row   int    // the index of its keyRow, or -1 for a stored copy
	copy  []byte // a stored copy's bytes
	keyID [16]byte
	// tried counts the keys of its id that were tried on it, in the ring's
	// order.
	tried int
	auth  *authFile
}

// authFile is what a key-file pass keeps of a file that authenticated: the
// entry anchors would record, from the authenticated header only (F-081),
// and where each of its history keys is in the ring.
type authFile struct {
	entry   state.KeyFileEntry
	history []histRef
	present bool // a file of keys/, not a stored copy
	// bytes are a present file's bytes, kept only while keyfiles holds no
	// copy of them.
	bytes []byte
}

// histRef is one history entry of an authenticated file: the key id it
// lists, and the index of the key it gives among the ring's keys of that
// id.
type histRef struct {
	id  [16]byte
	idx int
}

// keyPass is one pass over the key files of a vault (design 7.1 and 7.2;
// the slice 4 plan's section 4): it authenticates every file whose key the
// ring holds, records an entry and a copy for each, and finds the
// superseded keys, the marks, an older vault and the key files that Lock
// the vault, with the first-seen times of the key files not delivered.
// Slice 4's later sub-steps add Locked by a new key, the key-file half of
// minWriter, retirements and the budget of anchors and keyfiles.
type keyPass struct {
	ctx     context.Context
	s       store.Store
	floor   seal.Floor
	now     time.Time
	grace   time.Duration
	vaultID [16]byte
	rows    []keyRow
	ring    *keyRing
	// anchors and copies are this device's state as loaded; firstSeen
	// holds, by name relative to the vault folder, the first-seen time of
	// each key file listed but not delivered or not ready (keyFileTimers).
	anchors   *state.Anchors
	copies    [][]byte
	firstSeen map[string]int64

	files []*passFile
	byID  map[[16]byte][]*passFile
}

// passResult is what a key-file pass decided.
type passResult struct {
	// anchors is anchors with the files that authenticated recorded and the
	// superseded keys added; anchorsChanged says it differs from the one
	// loaded.
	anchors        *state.Anchors
	anchorsChanged bool
	// copies are the keyfiles copies after the pass; copiesChanged says a
	// copy was added or dropped.
	copies        [][]byte
	copiesChanged bool
	// opened lists the key ids of the files that authenticated, present or
	// stored copies; superseded is the set of superseded key ids after the
	// pass.
	opened     map[[16]byte]bool
	superseded map[[16]byte]bool
	facts      keyFacts
}

// run runs the pass.
func (p *keyPass) run() (*passResult, error) {
	p.gather()
	if err := p.authenticate(); err != nil {
		return nil, err
	}
	res := &passResult{opened: map[[16]byte]bool{}}
	for _, f := range p.files {
		if f.auth != nil {
			res.opened[f.auth.entry.KeyID] = true
		}
	}
	res.superseded = p.supersession()
	p.record(res)
	p.olderVault(res)
	p.locked(res)
	for i := range p.rows {
		if r := &p.rows[i]; r.arriving() {
			res.facts.notDelivered = append(res.facts.notDelivered, time.Unix(0, p.firstSeen["keys/"+r.name]))
		}
	}
	return res, nil
}

// locked lists what Locks the vault (design 7.1): in this pass, each key
// file of keys/ of another build (F-027, F-030) that is not set aside,
// whatever its vault, since its vault id cannot be read (F-165). A session
// exists only once the device authenticated a key file of the vault, as
// F-165 asks. Each object counts once (F-021).
func (p *keyPass) locked(res *passResult) {
	seen := map[[sha256.Size]byte]bool{}
	for _, s := range res.anchors.SetAside {
		seen[s.SHA256] = true
	}
	for i := range p.rows {
		r := &p.rows[i]
		if r.class != keyOtherBuild || seen[r.sha] {
			continue
		}
		seen[r.sha] = true
		res.facts.locked = append(res.facts.locked, LockedFact{Reason: StopLockedOtherBuild, KeyFile: r.id()})
	}
}

// gather lists the files the pass may authenticate: the parsed files of
// keys/ of the vault (F-171), by unverified header, and the stored copies of
// current keys' files, by recorded entry, whose bytes no file of keys/ holds.
func (p *keyPass) gather() {
	p.byID = map[[16]byte][]*passFile{}
	present := map[[sha256.Size]byte]bool{}
	for i := range p.rows {
		r := &p.rows[i]
		if r.class != keyParsed || r.hdr.VaultID != p.vaultID || present[r.sha] {
			continue
		}
		present[r.sha] = true
		f := &passFile{row: i, keyID: r.hdr.KeyID}
		p.files = append(p.files, f)
		p.byID[f.keyID] = append(p.byID[f.keyID], f)
	}
	superseded := setOf(p.anchors.Superseded)
	current := map[[sha256.Size]byte][16]byte{}
	for _, e := range p.anchors.Entries {
		if !superseded[e.KeyID] {
			current[e.SHA256] = e.KeyID
		}
	}
	for _, c := range p.copies {
		sum := sha256.Sum256(c)
		id, ok := current[sum]
		if !ok || present[sum] {
			continue
		}
		f := &passFile{row: -1, copy: c, keyID: id}
		p.files = append(p.files, f)
		p.byID[id] = append(p.byID[id], f)
	}
}

// authenticate authenticates every gathered file whose key id the ring
// holds a key for, with UnlockWithVaultKey (F-073, F-079, F-080), each key
// of the id in the ring's order; a key under which a file authenticates
// becomes proven, and the file's history keys join the ring as candidates,
// whose ids are then tried too, until no file authenticates under a new
// key (design 7.2). A file that leaves keys/ or changes meanwhile stays
// unauthenticated.
func (p *keyPass) authenticate() error {
	queue := make([][16]byte, 0, len(p.ring.keys))
	for id := range p.ring.keys {
		queue = append(queue, id)
	}
	slices.SortFunc(queue, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, f := range p.byID[id] {
			added, err := p.tryFile(f)
			if err != nil {
				return err
			}
			queue = append(queue, added...)
		}
	}
	return nil
}

// tryFile tries on f the keys of its id that it was not tried with yet, and
// returns the key ids that gained a key in the ring when it authenticated.
func (p *keyPass) tryFile(f *passFile) ([][16]byte, error) {
	keys := p.ring.keys[f.keyID]
	if f.auth != nil || f.tried >= len(keys) {
		return nil, nil
	}
	var kf *format.KeyFile
	var b []byte
	var err error
	if f.row < 0 {
		b = f.copy
		kf, err = format.ParseKeyFile(b, p.floor)
	} else {
		kf, b, err = loadKeyFile(p.ctx, p.s, &p.rows[f.row], p.floor)
	}
	if err != nil {
		if ctxErr := p.ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		f.tried = len(keys)
		return nil, nil
	}
	for ; f.tried < len(keys); f.tried++ {
		o, err := kf.UnlockWithVaultKey(&keys[f.tried].key)
		if err != nil {
			continue
		}
		keys[f.tried].proven = true
		f.tried++
		return p.take(f, o, b), nil
	}
	return nil, nil
}

// take keeps what f's authenticated file o gives: its entry from the
// authenticated header (F-081), and its history keys, which join the ring
// as candidates. It wipes o, and returns the key ids that gained a key.
func (p *keyPass) take(f *passFile, o *format.OpenedKeyFile, b []byte) [][16]byte {
	defer o.Wipe()
	h := o.Header
	a := &authFile{present: f.row >= 0, entry: state.KeyFileEntry{
		SHA256: sha256.Sum256(b), FileGen: h.FileGen, KeyID: h.KeyID, KeyGen: h.KeyGen, MinWriter: h.MinWriter,
	}}
	var added [][16]byte
	for i := range o.History {
		he := &o.History[i]
		idx, isNew := p.ring.add(he.KeyID, &he.Key, false)
		if isNew {
			added = append(added, he.KeyID)
		}
		a.entry.History = append(a.entry.History, he.KeyID)
		a.history = append(a.history, histRef{id: he.KeyID, idx: idx})
	}
	for _, c := range o.Cutoffs {
		a.entry.Cutoffs = append(a.entry.Cutoffs, cutoffReading(c))
	}
	if a.present {
		a.bytes = b
	}
	f.auth = a
	return added
}

// cutoffReading is the reading of one cutoff block that anchors records,
// with its body hash (design 6.2; F-066, F-068).
func cutoffReading(c format.Cutoff) state.Cutoff {
	sum, _ := c.BodyHash()
	r := state.Cutoff{BodyHash: sum, SealingKeyID: c.SealingKeyID, Retired: slices.Clone(c.Retired)}
	for _, run := range c.Runs {
		r.Runs = append(r.Runs, state.Run{Tag: run.DeviceTag, Count: run.Count, NewestSeq: run.NewestSeq, NewestHash: run.NewestHash})
	}
	return r
}

// supersession returns the superseded key ids: those anchors records, which
// the device never drops (F-213), and each key id Y that an authenticated
// file of a key not recorded as superseded lists in its history block with
// a key under which a key file of Y authenticated on this device (F-167,
// F-213; design 7.2).
func (p *keyPass) supersession() map[[16]byte]bool {
	sup := setOf(p.anchors.Superseded)
	recorded := setOf(p.anchors.Superseded)
	for _, f := range p.files {
		if f.auth == nil || recorded[f.auth.entry.KeyID] {
			continue
		}
		for _, h := range f.auth.history {
			if p.ring.keys[h.id][h.idx].proven {
				sup[h.id] = true
			}
		}
	}
	return sup
}

// record records in anchors an entry for each file of keys/ that
// authenticated and that anchors does not hold yet, and in keyfiles a copy
// of each one keyfiles lacks (F-081; design 6.2), which also repairs an
// entry whose copy is missing while its file is present (the slice 4 plan's
// 3.5), and computes the marks over the entries whose key is not superseded
// and whose file was not accepted as gone, or is back (design 7.1).
func (p *keyPass) record(res *passResult) {
	a := cloneAnchors(p.anchors)
	if a.VaultID == ([16]byte{}) {
		a.VaultID = p.vaultID
	}
	recorded := map[[sha256.Size]byte]int{}
	for i, e := range a.Entries {
		recorded[e.SHA256] = i
	}
	copied := map[[sha256.Size]byte]bool{}
	for _, c := range p.copies {
		copied[sha256.Sum256(c)] = true
	}
	copies := slices.Clone(p.copies)
	present := map[[sha256.Size]byte]bool{}
	for _, f := range p.files {
		if f.auth == nil || !f.auth.present {
			continue
		}
		e := f.auth.entry
		present[e.SHA256] = true
		if _, ok := recorded[e.SHA256]; !ok {
			e.FirstAuthenticated = p.now.UnixNano()
			recorded[e.SHA256] = len(a.Entries)
			a.Entries = append(a.Entries, e)
			res.anchorsChanged = true
		}
		if !copied[e.SHA256] {
			copied[e.SHA256] = true
			copies = append(copies, f.auth.bytes)
			res.copiesChanged = true
		}
		f.auth.bytes = nil
	}
	// A copy that no entry records is left by a crash between the save of
	// keyfiles and that of anchors (the slice 4 plan's 3.5); it goes with
	// the next save of keyfiles.
	if res.copiesChanged {
		copies = slices.DeleteFunc(copies, func(c []byte) bool {
			_, ok := recorded[sha256.Sum256(c)]
			return !ok
		})
	}
	// An entry whose copy is missing, from damage or a crash of an earlier
	// build, got one above when its file is present; one whose file is gone
	// is counted (the slice 4 plan's 3.1 step 6 and 3.5).
	for _, e := range a.Entries {
		if !copied[e.SHA256] {
			res.facts.copiesMissing++
		}
	}
	for id := range res.superseded {
		if !slices.Contains(a.Superseded, id) {
			a.Superseded = append(a.Superseded, id)
			res.anchorsChanged = true
		}
	}
	var fileGen uint64
	var keyGen uint32
	for _, e := range a.Entries {
		if res.superseded[e.KeyID] || (e.AcceptedGone && !present[e.SHA256]) {
			continue
		}
		fileGen, keyGen = max(fileGen, e.FileGen), max(keyGen, e.KeyGen)
	}
	if fileGen != a.MarkFileGen || keyGen != a.MarkKeyGen {
		a.MarkFileGen, a.MarkKeyGen = fileGen, keyGen
		res.anchorsChanged = true
	}
	res.anchors, res.copies = a, copies
}

// keyFileTimers returns t with a first-seen time for each key file of rows
// listed but not delivered or not ready (F-018, F-188; design 5.4 and 6.2's
// timers, "key files included"): the time t holds, or now for a file first
// seen now or whose time is in the future after the clock went back (design
// 6.4). Key files no longer listed so lose theirs, and the times of other
// files are kept. It reports whether the key files' times changed.
func keyFileTimers(rows []keyRow, t *state.Timers, now time.Time) (*state.Timers, bool) {
	loaded := map[string]int64{}
	out := *t
	out.NotDelivered = nil
	for _, nd := range t.NotDelivered {
		if strings.HasPrefix(nd.Name, "keys/") {
			loaded[nd.Name] = nd.FirstSeen
		} else {
			out.NotDelivered = append(out.NotDelivered, nd)
		}
	}
	changed := false
	at := now.UnixNano()
	for i := range rows {
		r := &rows[i]
		if !r.arriving() {
			continue
		}
		name := "keys/" + r.name
		first, ok := loaded[name]
		if !ok || first > at {
			first, changed = at, true
		}
		delete(loaded, name)
		out.NotDelivered = append(out.NotDelivered, state.NotDeliveredFile{Name: name, FirstSeen: first})
	}
	return &out, changed || len(loaded) > 0
}

// olderVault decides whether an older vault is being served (F-223; design
// 7.1): while the highest fileGen or key generation among the
// authenticated key files of keys/ whose key is not superseded is below the
// recorded mark, or none such is there while an entry sets the marks. A
// recorded key file of such a key that is listed at its name but not
// delivered, or not ready, counts as present, with its entry's numbers,
// until Limits.Grace has passed since the device first saw it so, and as
// missing after that (M2-D64, M2R-33) [judgement: only a file whose name
// claims a recorded entry's object id counts so, since an unrecorded
// name's numbers are unverified; this is what keeps junk at the newest key
// file's name from hiding a rollback beyond the grace]. It also says
// whether the newest recorded key file of a current key counts as missing,
// so that accepting the folder would write it back (design 5.8, 7.7 step
// 2; M2R-6).
func (p *keyPass) olderVault(res *passResult) {
	a := res.anchors
	type gens struct {
		fileGen uint64
		keyGen  uint32
	}
	var folder []gens
	presentSHA := map[[sha256.Size]byte]bool{}
	for _, f := range p.files {
		if f.auth == nil || !f.auth.present || res.superseded[f.auth.entry.KeyID] {
			continue
		}
		presentSHA[f.auth.entry.SHA256] = true
		folder = append(folder, gens{f.auth.entry.FileGen, f.auth.entry.KeyGen})
	}
	byID := map[wire.ObjectID]*state.KeyFileEntry{}
	for i := range a.Entries {
		byID[a.Entries[i].ObjectID()] = &a.Entries[i]
	}
	for i := range p.rows {
		r := &p.rows[i]
		if !r.arriving() || !r.fits {
			continue
		}
		e := byID[r.nameID]
		if e == nil || res.superseded[e.KeyID] || e.AcceptedGone {
			continue
		}
		if p.now.Sub(time.Unix(0, p.firstSeen["keys/"+r.name])) < p.grace {
			presentSHA[e.SHA256] = true
			folder = append(folder, gens{e.FileGen, e.KeyGen})
		}
	}
	marked := false
	newest := map[[16]byte]*state.KeyFileEntry{}
	for i := range a.Entries {
		e := &a.Entries[i]
		if res.superseded[e.KeyID] {
			continue
		}
		if !e.AcceptedGone || presentSHA[e.SHA256] {
			marked = true
		}
		if n := newest[e.KeyID]; n == nil || e.FileGen > n.FileGen ||
			(e.FileGen == n.FileGen && bytes.Compare(e.SHA256[:], n.SHA256[:]) > 0) {
			newest[e.KeyID] = e
		}
	}
	if !marked {
		return
	}
	var top gens
	for _, g := range folder {
		top.fileGen, top.keyGen = max(top.fileGen, g.fileGen), max(top.keyGen, g.keyGen)
	}
	if len(folder) > 0 && top.fileGen >= a.MarkFileGen && top.keyGen >= a.MarkKeyGen {
		return
	}
	older := &OlderVaultFact{MarkFileGen: a.MarkFileGen, MarkKeyGen: a.MarkKeyGen, FolderFileGen: top.fileGen, FolderKeyGen: top.keyGen}
	for _, e := range newest {
		if !presentSHA[e.SHA256] {
			older.WriteBack = true
		}
	}
	res.facts.older = older
}

// setOf returns the ids as a set.
func setOf(ids [][16]byte) map[[16]byte]bool {
	m := make(map[[16]byte]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// cloneAnchors returns a copy of a whose lists can be appended to without
// changing a's.
func cloneAnchors(a *state.Anchors) *state.Anchors {
	c := *a
	c.Entries = slices.Clone(a.Entries)
	c.Superseded = slices.Clone(a.Superseded)
	c.Retired = slices.Clone(a.Retired)
	c.SetAside = slices.Clone(a.SetAside)
	return &c
}
