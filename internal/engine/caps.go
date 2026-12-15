// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"hash/maphash"

	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The caps of the slice 4 plan's S4-11 (its 2.3, 5.7 and R8) on the
// engine's per-file tables whose size a writer of the vault folder with no
// key decides: the rows of a reading of keys/ (keyRow), and what a listing
// of log/ keeps of the files that cannot merge (listSession's named,
// misnamed and misRefused, the plan's segClass, with the object ids by which
// the refusals of misnamed files are remembered, refused). Past a cap a file
// is counted in Status.Overflow, not kept. Its class still counts where a
// decision reads it: a key file of keys/ still Locks the vault (keyOverflow;
// design 7.1), and a segment still counts among the files of another build
// or the segments held for a newer format (shardOver). And it is read again
// at each full listing, and when the keys held change: for keys/ once the
// files that no row keeps in it have changed, as at an Unlock after a key
// file arrives, and for log/ once the keys held or current change, as a
// file whose row rests on them is. Between full listings, a file of keys/
// past the cap is read again only once the files that no row keeps in keys/
// have changed, which their count and a fingerprint of their names, sizes
// and times tell (sigPrint), as when a file is added to keys/
// (keySession.read; findings pastcap-log-files-reread-per-shard-listing and
// past-cap-files-reread-every-shard-listing of the review of slice 4's part
// B1, the main Claude session's decision, which the owner will confirm); a
// file of log/ past the budget is not read again, whatever changed in its
// shard folder, and a file new to that folder that no row keeps waits for
// the next full listing too, as a new segment of another device would
// (folderListing.stick; S4-11's rule as written, as the owner decided on the
// slice 4 plan's question Q28 on 2026-12-13, its option (b), for the shard
// folders of log/). So such a writer costs this device time, not memory.
//
// The caps are sized by what their rows cost in memory [judgement for both
// numbers, against the margin that decision Q3's limit leaves, which the
// plan's 5.5 already gives mostly to a flood of key files of a current key]:
//   - a row of keys/ costs about 265 bytes, and about 450 with a name of 255
//     bytes [measured by the review of slice 4's part A, its note beside the
//     plan's 5.7], so 4,096 rows cost about 1.0 to 1.8 MiB. The rows of the
//     key files this device records are kept besides them, and are at most
//     two for each anchors entry: one for the file, one for a file listed at
//     the entry's own name and not delivered (state.MaxKeyFileEntries);
//   - a row of log/ kept by object id costs about 117 bytes, and one kept by
//     name 197, 453 and 755 bytes with names of 60, 300 and 515 bytes
//     [measured once, darwin/arm64, Go 1.26.0, the live heap after two
//     collections, in a scratch test not kept], so the rows of log/ are kept
//     within a budget of bytes rather than a count: a row by object id counts
//     namedRowCost, and a row by name nameRowCost, more than each measured.
//     Since a refusal's row keeps the object id that the table of refused
//     ids holds while it names it, and rows are counted by shard folder
//     (rowsIn), a row by name costs up to 284, 539 and 795 bytes with those
//     names, each in a shard folder of its own [measured the same way, in the
//     fix round of the review of slice 4's part B1], so nameRowCost counts
//     320 bytes and nine eighths of the name, the eighth for the rounding of
//     a long name's allocation [judgement]. 2 MiB holds 16,384 rows by
//     object id, or about 2,300 to 5,400 by name with names of 515 to 60
//     bytes.
//
// The same writer can make any number of folders in log/ and packs/, each a
// shard folder (F-017), whose times a session keeps between listings so as
// to list only those whose time changed (design 5.4). It keeps the times of
// the folders whose names are shard names (F-013, F-014), at most 256 of
// each kind, and of the others within a budget of bytes for each kind
// (tableCaps.folderBytes, folderCost); the folders past it keep nothing,
// are listed only at full listings, and are counted in
// Status.Overflow.ShardFolders (the main Claude session's decision on
// finding shard-folder-flood-unbounded of the review of slice 4's part B1,
// which the owner will confirm). No folder is kept besides for the seen
// set's rows: a row records its segment's correct name only, so a writer
// with no key who moves merged rows' files under other names, in folders of
// their own and of up to state.MaxName bytes, adds nothing to what the
// session holds of the rows, and each Open reads such a file again to merge
// it (the slice 4 plan's question Q29, (b), as the owner decided on
// 2026-12-13, which ends finding seen-row-folders-cost-beyond-names of the
// third fix round of that review: before it, with 1,000 merged rows so
// moved, a row cost about 2,186 bytes more than at its correct name with
// folder names of 599 bytes, measured by the adversarial review of the
// second fix round).

// tableCaps holds the caps of S4-11.
type tableCaps struct {
	// keyRows is the most rows a reading of keys/ keeps besides those of
	// the key files this device records (keyKeeper), at least 1, so that
	// the file that ranks first keeps a row whenever keys/ holds a file.
	keyRows int
	// segBytes bounds what the rows a listing keeps of files of log/ that
	// cannot merge cost, as namedRowCost and nameRowCost count them.
	segBytes int
	// folderBytes bounds, for each of log/ and packs/, what the shard
	// folders whose names are not shard names cost that a session keeps
	// between listings, as folderCost counts them.
	folderBytes int
}

// folderCost is what a shard folder of the name name, not a shard name,
// counts toward tableCaps.folderBytes: more than what the session keeps of
// it between listings at most, its name, its time or, while it cannot be
// listed, its first-seen time and next try under its name in timers'
// form, and, of log/, what a listing counted past the budget of segBytes
// in it, its count of rows and its mark to be listed again [measured once,
// darwin/arm64, Go 1.26.0, the live heap after two collections, in a
// scratch test not kept: besides the name's own bytes, 223 bytes with its
// time and 303, 351, 575 and 1,183 bytes while it cannot be listed, with
// names of 10, 51, 255 and 765 bytes]. With the default budget, 128 KiB for
// each of log/ and packs/, that is about 210 to 250 folders of each kind
// with names of 51 to 10 bytes [judgement: a real vault has a few such
// folders, as a sync client's renamed copy of a shard folder]. Measured the
// same way, with 20,000 empty folders of 51-byte names planted in each of
// log/ and packs/, a session kept 143.1 bytes for each before this budget,
// 5.7 MB in all, and 62,304 bytes for all of them with the default budget,
// 214 kept of each kind.
func folderCost(name string) int { return 512 + 2*len(name) }

// defaultTableCaps returns the caps outside tests.
func defaultTableCaps() tableCaps {
	return tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: 128 << 10}
}

// tableCaps returns the caps this session keeps to.
func (o *Options) tableCaps() tableCaps {
	if o.caps != nil {
		return *o.caps
	}
	return defaultTableCaps()
}

// namedRowCost is what a row of a file of log/ kept by object id counts
// toward tableCaps.segBytes, and nameRowCost what one kept by its name
// counts, the name of a misnamed file with its object id when refused.
const namedRowCost = 128

func nameRowCost(rel string) int { return 320 + len(rel) + len(rel)/8 }

// chainCost is what a row of a file of log/ that keeps a segment's chain
// fields (segChain), held for a newer format or under a retired key,
// counts toward tableCaps.segBytes besides namedRowCost or nameRowCost:
// the chain fields' own allocation, which the rows of no other class make,
// the rows' own sizes staying in their allocation classes [measured once,
// darwin/arm64, Go 1.26.0, the live heap after two collections, in a
// scratch test not kept, in sub-step 8's part 6: 62.9 bytes more a row by
// object id, 111.3 against 174.2 with them, within namedRowCost and
// chainCost, 192; and 64.0 more a row by name, with names of 60, 300 and
// 515 bytes, in one shard folder or each in its own].
const chainCost = 64

// namedCost returns what the row n of a file of log/ kept by object id
// counts toward tableCaps.segBytes.
func namedCost(n *namedFile) int {
	if n.chain != nil {
		return namedRowCost + chainCost
	}
	return namedRowCost
}

// misnamedCost returns what the identification m of the misnamed file rel
// counts toward tableCaps.segBytes.
func misnamedCost(rel string, m *misnamedFile) int {
	if m.chain != nil {
		return nameRowCost(rel) + chainCost
	}
	return nameRowCost(rel)
}

// recordedKeys is what a reading of keys/ needs of this device's anchors:
// the SHA-256 of each key file it records, and the fileGen it records for
// each object id.
type recordedKeys struct {
	sha map[[sha256.Size]byte]bool
	gen map[wire.ObjectID]uint64
}

// recordedOf returns what a reading of keys/ needs of a; nil for nil.
func recordedOf(a *state.Anchors) *recordedKeys {
	if a == nil {
		return nil
	}
	rk := &recordedKeys{sha: map[[sha256.Size]byte]bool{}, gen: map[wire.ObjectID]uint64{}}
	for _, e := range a.Entries {
		rk.sha[e.SHA256] = true
		rk.gen[e.ObjectID()] = e.FileGen
	}
	return rk
}

// genOf returns the fileGen rk records for the key file of the object id
// id, and whether it records one; a nil rk records none.
func (rk *recordedKeys) genOf(id wire.ObjectID) (uint64, bool) {
	if rk == nil {
		return 0, false
	}
	g, ok := rk.gen[id]
	return g, ok
}

// setAsideOf returns the SHA-256 of each key file anchors a sets aside
// (F-225).
func setAsideOf(a *state.Anchors) map[[sha256.Size]byte]bool {
	m := map[[sha256.Size]byte]bool{}
	if a != nil {
		for _, s := range a.SetAside {
			m[s.SHA256] = true
		}
	}
	return m
}

// keyKeeper keeps the rows of one reading of keys/ within tableCaps.keyRows
// (S4-11), in the plan's order: first the rows of the key files this device
// records, which are not counted (one for each recorded key file that
// parses, and one for each listed at its recorded name and not delivered,
// which decide an older vault, F-223), and those it pins; then, within the
// cap, a key file of the vault that parses, then a set-aside key file, by
// name alone, then a file at a name that fits F-015, then the rest, each
// but the set-aside ones by descending fileGen, the header's of a key file
// that parses and the name's of one that does not, then by name
// (keyHeap.below; the main Claude session's decisions J9 and J41 of
// 2026-12-15) [judgement: the plan's "correctly named ones by
// descending fileGen" with a key file of the vault that parses first, since
// only such a file can be unlocked, authenticated or Lock the vault, and the
// key files of other vaults are ignored for each of these (F-171), while a
// file that does not parse is the cheapest to plant; before Open knows the
// vault, every key file that parses ranks so]. A row the cap leaves out is
// folded into keyOverflow.
type keyKeeper struct {
	max   int
	rec   *recordedKeys
	vault [16]byte
	// pinned holds the SHA-256 of key files kept whatever the cap, as the
	// file an unlocker opened at Open.
	pinned   map[[sha256.Size]byte]bool
	setAside map[[sha256.Size]byte]bool
	// authed reports whether the session authenticated a key file; nil
	// before a session.
	authed func(sum [sha256.Size]byte) bool

	kept   []keyRow
	keptBy map[[sha256.Size]byte]bool
	keptAt map[wire.ObjectID]bool
	others keyHeap
	over   keyOverflow
}

// newKeyKeeper returns a keeper of at most max rows besides those of the
// key files rec records, for a reading of keys/ of the vault vault (zero
// when it is not known yet), with the set-aside key files setAside and the
// test authed of the key files the session authenticated.
func newKeyKeeper(max int, rec *recordedKeys, vault [16]byte, setAside map[[sha256.Size]byte]bool, authed func([sha256.Size]byte) bool) *keyKeeper {
	return &keyKeeper{
		max: max, rec: rec, vault: vault, setAside: setAside, authed: authed, others: keyHeap{vault: vault, setAside: setAside},
		pinned: map[[sha256.Size]byte]bool{}, keptBy: map[[sha256.Size]byte]bool{}, keptAt: map[wire.ObjectID]bool{},
	}
}

// keyKeeper returns the keeper of a reading of keys/ in the session: the
// cap of S4-11, the key files the session's anchors record and set aside,
// and those the session authenticated.
func (v *Vault) keyKeeper() *keyKeeper {
	return newKeyKeeper(v.o.tableCaps().keyRows, recordedOf(v.anchors), v.vaultID, setAsideOf(v.anchors), v.keys.authenticated)
}

// exempt reports whether r is kept whatever the cap, and notes it: the
// first row of a recorded or pinned key file that parses, and the first row
// listed at a recorded key file's own name, fileGen included, that is not
// delivered or not ready.
func (k *keyKeeper) exempt(r *keyRow) bool {
	switch {
	case r.class == keyParsed && !k.keptBy[r.sha] && (k.pinned[r.sha] || (k.rec != nil && k.rec.sha[r.sha])):
		k.keptBy[r.sha] = true
		return true
	case r.arriving() && r.fits && k.rec != nil && !k.keptAt[r.nameID]:
		if g, ok := k.rec.gen[r.nameID]; ok && g == r.nameGen {
			k.keptAt[r.nameID] = true
			return true
		}
	}
	return false
}

// keep adds r to the reading: kept, or folded once the cap is full and r
// ranks below every row kept within it, or kept in place of the lowest one,
// which is then folded.
func (k *keyKeeper) keep(r keyRow) {
	switch {
	case k.exempt(&r):
		k.kept = append(k.kept, r)
	case len(k.others.rows) < k.max:
		heap.Push(&k.others, r)
	case k.max <= 0 || k.others.below(&r, &k.others.rows[0]):
		k.fold(&r)
	default:
		out := k.others.rows[0]
		k.others.rows[0] = r
		heap.Fix(&k.others, 0)
		k.fold(&out)
	}
}

// fold counts r past the cap, with its name, size and time in the
// fingerprint of the files the reading keeps no row of (sigPrint), and keeps
// of it what a decision reads (keyOverflow): which vault id its unverified
// header carries, the reading's or another, for the other-vault fact
// (keyPass.otherVault), whatever else it is; and the rest unless it is set
// aside (F-225) or the session authenticated it.
func (k *keyKeeper) fold(r *keyRow) {
	o := &k.over
	o.files++
	o.print ^= sigPrint(r.name, r.size, r.modTime.UnixNano())
	o.notOther = o.notOther || r.class != keyOtherBuild
	if r.class == keyParsed && k.vault != [16]byte{} {
		o.ours = o.ours || r.hdr.VaultID == k.vault
		o.foreign = o.foreign || r.hdr.VaultID != k.vault
	}
	if k.setAside[r.sha] || (k.authed != nil && k.authed(r.sha)) {
		return
	}
	f := foldedKey{sha: r.sha, fileGen: r.hdr.FileGen, keyGen: r.hdr.KeyGen}
	switch {
	case r.class == keyOtherBuild:
		if o.other == nil || lessSHA(f.sha, o.other.sha) {
			o.other = &f
		}
	case r.class == keyParsed && r.hdr.VaultID == k.vault:
		c := &o.newKey[boolIndex(r.pwRefused)]
		if c.byFileGen == nil || f.fileGen > c.byFileGen.fileGen {
			c.byFileGen = &f
		}
		if c.byKeyGen == nil || f.keyGen > c.byKeyGen.keyGen {
			c.byKeyGen = &f
		}
	}
}

// done returns the rows the reading kept, in name order, and what it
// counted past the cap.
func (k *keyKeeper) done() ([]keyRow, keyOverflow) {
	rows := make([]keyRow, 0, len(k.kept)+len(k.others.rows))
	rows = append(append(rows, k.kept...), k.others.rows...)
	sortRows(rows)
	return rows, k.over
}

// keyOverflow is what a reading of keys/ counted past the cap of S4-11, and
// keeps of those files what a decision reads: the key file of another build
// (F-027) of the smallest SHA-256, which Locks the vault (F-165's Locked
// state); for the key files of the vault that parse (F-171), those whose
// password slot F-076 refused apart (F-191), the one of the highest fileGen
// and the one of the highest key generation, which Lock the vault when the
// first is above the recorded mark or the second above the current key
// generation (F-082, F-224 without the hold); for Open, whether any is not
// of another build (F-164); and whether a key file that parses carries the
// reading's vault id (ours) or another (foreign), by its unverified header,
// for the other-vault fact (M2R-26; keyPass.otherVault). A file set aside,
// or one the session authenticated, Locks nothing and is not kept so.
type keyOverflow struct {
	files         int
	notOther      bool
	ours, foreign bool
	other         *foldedKey
	newKey        [2]struct{ byFileGen, byKeyGen *foldedKey }
	// print is the fingerprint of the files counted (sigPrint), which the
	// next reading compares with the files it finds no row of.
	print uint64
}

// foldedKey is what keyOverflow keeps of one key file.
type foldedKey struct {
	sha     [sha256.Size]byte
	fileGen uint64
	keyGen  uint32
}

func (f *foldedKey) id() wire.ObjectID { return wire.ObjectID(f.sha[:wire.ObjectIDSize]) }

// stick makes o count the files past the cap as the reading before, prev,
// counted them, and adds what prev kept of those that would Lock the vault,
// for a reading that left them unread, found as they were
// (keySession.reread), so that they Lock it until a reading reads them
// again.
func (o *keyOverflow) stick(prev keyOverflow) {
	o.files += prev.files
	o.print ^= prev.print
	o.ours, o.foreign = o.ours || prev.ours, o.foreign || prev.foreign
	if prev.other != nil && (o.other == nil || lessSHA(prev.other.sha, o.other.sha)) {
		o.other = prev.other
	}
	for i := range o.newKey {
		c, p := &o.newKey[i], prev.newKey[i]
		if p.byFileGen != nil && (c.byFileGen == nil || p.byFileGen.fileGen > c.byFileGen.fileGen) {
			c.byFileGen = p.byFileGen
		}
		if p.byKeyGen != nil && (c.byKeyGen == nil || p.byKeyGen.keyGen > c.byKeyGen.keyGen) {
			c.byKeyGen = p.byKeyGen
		}
	}
}

// keyHeap is the rows kept within the cap of a reading of keys/ of the
// vault vault, zero when it is not known yet, with the set-aside key files
// setAside, as a heap whose first row ranks lowest (container/heap).
type keyHeap struct {
	rows     []keyRow
	vault    [16]byte
	setAside map[[sha256.Size]byte]bool
}

// below reports whether a ranks below b among the rows the cap counts
// (keyKeeper): by tier, then fileGen, both of tier, then name.
func (h *keyHeap) below(a, b *keyRow) bool {
	ta, ga := h.tier(a)
	tb, gb := h.tier(b)
	switch {
	case ta != tb:
		return ta < tb
	case ga != gb:
		return ga < gb
	}
	return a.name > b.name
}

// tier returns r's tier and fileGen for below: 3 and the header's for a key
// file of the vault that parses, or of any vault while the vault is not
// known; 2 for a key file set aside, read whole, whatever its fileGen; 1
// and the name's for a file at a name that fits F-015; and 0 otherwise. A
// set-aside file so ranks below every other key file of the vault that
// parses, so that key files planted at high fileGens and set aside by
// accepting the folder keep none of those from a row, such as a later
// password change of a current key (the main Claude session's decision J9
// of 2026-12-15); and above every file that does not parse, which Locks
// nothing and can be planted by anyone who can write the folder, so that
// such files keep no set-aside file from the row that unlocking needs to
// try it (F-225), as the owner's password change set aside in J41's narrow
// cases, or, from M7, a set-aside key replacement (decision J41 of
// 2026-12-15, which narrows J9; notes j9-junk-outranks-set-aside-honest-file
// and set-aside-rank-hides-replacement-m7). A key file of another vault
// ranks with the files that do not parse, by its name [judgement: no
// decision of the vault reads it but the other-vault fact, which a fold
// keeps]. A set-aside file Locks nothing (F-225), so its rank decides only
// which files get a row, never which keys the device trusts.
func (h *keyHeap) tier(r *keyRow) (int, uint64) {
	switch {
	case !r.arriving() && h.setAside[r.sha]:
		return 2, 0
	case r.class == keyParsed && (h.vault == [16]byte{} || r.hdr.VaultID == h.vault):
		return 3, r.hdr.FileGen
	case r.fits:
		return 1, r.nameGen
	}
	return 0, 0
}

func (h *keyHeap) Len() int           { return len(h.rows) }
func (h *keyHeap) Less(i, j int) bool { return h.below(&h.rows[i], &h.rows[j]) }
func (h *keyHeap) Swap(i, j int)      { h.rows[i], h.rows[j] = h.rows[j], h.rows[i] }
func (h *keyHeap) Push(x any)         { h.rows = append(h.rows, x.(keyRow)) }
func (h *keyHeap) Pop() any {
	x := h.rows[len(h.rows)-1]
	h.rows = h.rows[:len(h.rows)-1]
	return x
}

// sigPrint returns a 64-bit hash of a file's name, size and modification
// time in nanoseconds; a fingerprint of a set of files is the XOR of theirs,
// whatever order they come in, so a set of files that is unchanged gives the
// same fingerprint, and a changed one another but for a chance of about
// 2^-64 [judgement: a file a writer of the folder keeps at its name, size
// and time while it changes its bytes is design 5.6's residual anyway].
func sigPrint(name string, size, mtime int64) uint64 {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], uint64(size))
	binary.BigEndian.PutUint64(buf[8:], uint64(mtime))
	var h maphash.Hash
	h.SetSeed(printSeed)
	h.WriteString(name)
	h.Write(buf[:])
	return h.Sum64()
}

// printSeed seeds sigPrint for the process, so that names chosen to share a
// fingerprint in one process do not in another.
var printSeed = maphash.MakeSeed()

// lessSHA reports whether a is below b, byte by byte.
func lessSHA(a, b [sha256.Size]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// boolIndex returns 1 for true and 0 for false.
func boolIndex(b bool) int {
	if b {
		return 1
	}
	return 0
}

// shardOver is what a listing of one shard folder of log/ counted past the
// budget of S4-11 (tableCaps.segBytes), or, for the shard folders past the
// budget of folders, what the last full listing counted in all of them
// (listSession.overFar): the files, those of another build (F-028, F-030)
// and those held for a newer format under a current key (F-036), which
// count toward Status as a row's do, but by file, not by object id; and
// whether any rests on the keys held (segClass.keyBound), with the keys
// epoch they were classed at, so the shard is listed again, and those files
// read, once those change; and timers, those of the files that S4-10's
// share of unknown names passed over (lister.passOver), which Status counts
// in Overflow.Timers too. Between full listings, a listing of the folder
// otherwise leaves them unread and counts them as p did
// (folderListing.stick).
type shardOver struct {
	files, newer, held, timers int
	keyBound                   bool
	keys                       uint64
}

// add counts in o what p counted too: the files past the budget that a
// listing left unread, as p counted them (lister.listShard).
func (o *shardOver) add(p *shardOver) {
	o.files += p.files
	o.newer += p.newer
	o.held += p.held
	o.timers += p.timers
	if p.keyBound {
		o.keyBound, o.keys = true, p.keys
	}
}

// rows returns how many rows the listing keeps of files of log/ that are
// not in the seen set.
func (ls *listSession) rows() int {
	n := len(ls.misnamed) + len(ls.misRefused)
	for _, m := range ls.named {
		n += len(m)
	}
	return n
}

// noteRow counts a row of the budget in the shard folder shard of log/,
// d being 1 for a row kept and -1 for a row dropped (listSession.rowsIn).
func (ls *listSession) noteRow(shard string, d int) {
	if n := ls.rowsIn[shard] + d; n > 0 {
		ls.rowsIn[shard] = n
	} else {
		delete(ls.rowsIn, shard)
	}
}

// putNamed sets the row of the file of log/ read under the name of id, and
// reports false when the row would pass the budget: a new row then sets
// nothing, and one in the place of a row that counts less, as a row that now
// keeps a segment's chain fields, drops the row it would replace, so the
// file is past the budget as a new one would be (namedCost).
func (ls *listSession) putNamed(id wire.ObjectID, n *namedFile) bool {
	old := ls.namedOf(id)
	cost := namedCost(n)
	if old != nil {
		cost -= namedCost(old)
	}
	if cost > 0 && ls.bytes+cost > ls.capBytes {
		ls.dropNamed(id)
		return false
	}
	if old == nil {
		ls.noteRow(shardNames[id[0]], 1)
	}
	ls.bytes += cost
	ls.setNamed(id, n)
	return true
}

// dropNamed drops the row of the file of log/ read under the name of id,
// noting a change of what a wait for a key rests on (noteWaitRow).
func (ls *listSession) dropNamed(id wire.ObjectID) {
	if n, ok := ls.named[id[0]][id]; ok {
		delete(ls.named[id[0]], id)
		ls.bytes -= namedCost(n)
		ls.noteRow(shardNames[id[0]], -1)
		ls.noteWaitRow(waitRowOf(id, n.class, n.key), keyWaitRow{})
	}
}

// putMisnamed sets the identification of the misnamed file rel, and reports
// false when the row would pass the budget, or rel is too long a name for
// timers, which keeps the identifications (state.MaxName; finding
// long-misnamed-path-over-state-name-cap of the review of slice 4's part
// B1): a new row then sets nothing, and one in the place of a row that
// counts less, as one that now keeps a segment's chain fields, drops the
// row it would replace (misnamedCost). A new name, or a new object id for
// one, changes the index of copies that Read uses (copiesChanged), and a
// change of what a wait for a key rests on is noted (noteWaitRow).
func (ls *listSession) putMisnamed(rel string, m *misnamedFile) bool {
	old := ls.misnamed[rel]
	cost := misnamedCost(rel, m)
	if old != nil {
		cost -= misnamedCost(rel, old)
	}
	if old == nil && len(rel) > state.MaxName || cost > 0 && ls.bytes+cost > ls.capBytes {
		ls.dropMisnamed(rel)
		return false
	}
	if old == nil {
		ls.noteRow(shardOf(rel), 1)
	}
	if old == nil || old.id != m.id {
		ls.copiesChanged = true
	}
	var was keyWaitRow
	if old != nil {
		was = waitRowOf(old.id, old.class, old.key)
	}
	ls.noteWaitRow(was, waitRowOf(m.id, m.class, m.key))
	ls.bytes += cost
	ls.misnamed[rel] = m
	return true
}

// dropMisnamed drops the identification of the misnamed file rel, which
// changes the index of copies that Read uses (copiesChanged), noting a
// change of what a wait for a key rests on (noteWaitRow).
func (ls *listSession) dropMisnamed(rel string) {
	if m := ls.misnamed[rel]; m != nil {
		delete(ls.misnamed, rel)
		ls.bytes -= misnamedCost(rel, m)
		ls.noteRow(shardOf(rel), -1)
		ls.copiesChanged = true
		ls.noteWaitRow(waitRowOf(m.id, m.class, m.key), keyWaitRow{})
	}
}

// putMisRefused sets the refusal of the misnamed file rel, and reports
// false, setting nothing, when a new row would pass the budget. The object
// id of the file's bytes, when the refusal knows it, is kept with it
// (refer).
func (ls *listSession) putMisRefused(rel string, r *misRefusal) bool {
	old := ls.misRefused[rel]
	if old == nil {
		if ls.bytes+nameRowCost(rel) > ls.capBytes {
			return false
		}
		ls.bytes += nameRowCost(rel)
		ls.noteRow(shardOf(rel), 1)
	} else {
		ls.unrefer(old)
	}
	ls.misRefused[rel] = r
	ls.refer(r)
	return true
}

// dropMisRefused drops the refusal of the misnamed file rel.
func (ls *listSession) dropMisRefused(rel string) {
	if r := ls.misRefused[rel]; r != nil {
		delete(ls.misRefused, rel)
		ls.bytes -= nameRowCost(rel)
		ls.noteRow(shardOf(rel), -1)
		ls.unrefer(r)
	}
}

// refer keeps the object id of the bytes that the refusal r was given for,
// when it knows them, among the ids refused (F-162), with r's class and keys
// epoch, for as long as a row of misRefused names it, so that the table of
// ids is within the budget of the rows that name them, each row's cost
// counting its id (nameRowCost; findings refused-ids-past-s4-11-budget and
// refused-ids-outside-budget of the review of slice 4's part B1).
func (ls *listSession) refer(r *misRefusal) {
	if !r.byID {
		return
	}
	e := ls.refused[r.id]
	if e == nil {
		e = &idRefusal{}
		ls.refused[r.id] = e
	}
	e.class, e.keys = r.class, r.keys
	e.rows++
}

// unrefer lets go of the object id that the refusal r named, which goes
// once no row names it.
func (ls *listSession) unrefer(r *misRefusal) {
	if !r.byID {
		return
	}
	if e := ls.refused[r.id]; e != nil {
		if e.rows--; e.rows <= 0 {
			delete(ls.refused, r.id)
		}
	}
}

// overflow counts a file of log/ of class c resting on the key id key past
// the budget of S4-11 in the shard folder being listed: it keeps no row,
// and is read again at each full listing and once the keys held change when
// its class rests on them, but not between full listings otherwise
// (folderListing.stick; S4-11's rule as written). A file that the listing
// reads under stick, as exempt marks it, is not counted: the folder's
// record carries what its last listing counted.
func (l *lister) overflow(c segClass, key [16]byte) {
	if l.exempt {
		return
	}
	o := l.over
	o.files++
	switch {
	case c == segNewer:
		o.newer++
	case c == segHeld && l.current[key]:
		o.held++
	}
	if c.keyBound() {
		o.keyBound, o.keys = true, l.ls.keys
	}
}

// overflowTimers counts a file of log/ not delivered or not ready that
// S4-10's share of unknown names passed over (lister.passOver): past the
// budget of S4-11, as overflow counts a file no row keeps, and past the
// share, but not when the listing reads it under stick (exempt), the
// folder's record carrying what its last listing counted.
func (l *lister) overflowTimers() {
	if l.exempt {
		return
	}
	l.overflow(segUnclassified, [16]byte{})
	l.over.timers++
}
