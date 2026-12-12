// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"maps"
	"slices"

	"github.com/alexdimarco/cloudcrypt/internal/state"
)

// keyBudget holds the numbers of the slice 4 plan's section 5.4, the budget
// of key files a device records in anchors and keyfiles (decision Q1)
// [judgement for every number, as the plan gives them]. Tests lower them
// through Options; the code's own numbers are defaultKeyBudget's.
type keyBudget struct {
	// Rule C: the recorded key files of keys that are not superseded are at
	// most files files and bytes bytes of key-file bytes; the history and
	// retired ids that the keys current now list are at most ids; and no
	// key file but a key replacement takes anchors' superseded or retired
	// ids past idList.
	files  int
	bytes  int64
	ids    int
	idList int
	// Rule D: of each superseded key, the entries and copies of its perKey
	// newest key files are kept, and of all superseded keys together at
	// most supFiles files and supBytes bytes.
	perKey   int
	supFiles int
	supBytes int64
}

// defaultKeyBudget returns the plan's numbers: 1,024 files and 4 MiB of
// key-file bytes of keys not superseded, 16,384 ids, state's 65,536 ids less
// a reserve of 16,400 for key replacements, 16 files of each superseded key,
// and 1,024 files and 2 MiB of all superseded keys.
func defaultKeyBudget() keyBudget {
	return keyBudget{
		files: 1024, bytes: 4 << 20, ids: 16384, idList: stateKeyIDs - 16400,
		perKey: 16, supFiles: 1024, supBytes: 2 << 20,
	}
}

// The caps of internal/state that every anchors and keyfiles the engine
// saves stays under, so a save never fails with state.ErrOverCap [repo:
// maxKeyFileEntries, maxKeyIDs, maxBodyAnchors and maxBodyKeyFiles in
// internal/state/codec.go]. A key replacement is checked against these
// alone (Rule C).
const (
	stateKeyFileEntries = 4096
	stateKeyIDs         = 1 << 16
	stateAnchorsBody    = 64 << 20
	stateKeyFilesBody   = 64 << 20
)

// recordPlan is what one key-file pass decided to record (the slice 4
// plan's 4.3 and 5.4).
type recordPlan struct {
	// order lists the files the pass records, in the order it chose them.
	order []*passFile
	// over holds the authenticated files left recorded nowhere whose key
	// ends not superseded: past Rule C's budget.
	over map[*passFile]bool
	// sup is the superseded keys once the files recorded nowhere are left
	// out (the plan's 4.3, point 3).
	sup map[[16]byte]bool
}

// plan decides which of the files that authenticated, and that anchors does
// not record yet, the pass records (the slice 4 plan's 4.3 and 5.4):
//
//  1. The rounds run over every file that authenticated (S4-8). A file whose
//     key they leave superseded, whether this device's state recorded it so
//     or a file present supersedes it now, is recorded nowhere (Rule A): no
//     decision reads it (the plan's 5.2).
//  2. A replacement, a file of a key the rounds leave not superseded that
//     supersedes a key current before the pass (the plan's 4.3), is recorded
//     first, whatever Rule C's budgets say, checked only against state's caps
//     (S4-9): the owner's key replacement always ends a flood of the old
//     key's files, and the stop it causes.
//  3. The other files are recorded in the order of recordOrder, each only
//     when the budget of Rule C holds with it (fitsBudget): reading and
//     merging go on with the files recorded, and while any file of a key
//     not superseded is left unrecorded, writes stop (StopKeyFilesOverBudget).
//     A file of a key that a replacement supersedes in this pass no longer
//     counts toward the budget.
//  4. A file left unrecorded by the budget supersedes nothing (the plan's
//     4.3, point 3): the superseded keys are those of the rounds' edges from
//     the other files. A file of step 1 whose key is then not superseded is
//     left over too, as past the budget, and its edges count no more.
//  5. A file left unrecorded by the budget proves nothing either: a key
//     first proven in this pass stays proven only when a file the pass may
//     use lists it (vouched). A file that authenticated in this pass under a
//     key nothing vouches for is not authenticated, and the steps above run
//     again without it, so that, for example, a key that only an unrecorded
//     file of an old key's holder gives can never become current once that
//     old key is superseded.
func (p *keyPass) plan() *recordPlan {
	for {
		pl := p.choose()
		bad, vouched := p.unvouched(pl)
		if len(bad) == 0 {
			for k := range p.newly {
				if !k.root && !vouched[k] {
					k.proven = false
				}
			}
			return pl
		}
		for _, f := range bad {
			f.st.auth, f.fresh = nil, false
		}
	}
}

// unvouched returns the files that authenticated in this pass under a key
// that nothing vouches for, and the keys first proven in this pass that a
// file vouches for. A key vouches for itself when the person's unlocker gave
// it, or when it was proven before this pass; any other key is vouched for
// by a history entry that gives it in a file whose key this device's state
// does not record as superseded, which the pass records or which recorded
// files supersede, and which itself authenticated under a key vouched for:
// the files whose history keys the pass tried (design 7.2), less those that
// the budget left unrecorded.
func (p *keyPass) unvouched(pl *recordPlan) ([]*passFile, map[*ringKey]bool) {
	recording := map[*passFile]bool{}
	for _, f := range pl.order {
		recording[f] = true
	}
	vouched := map[*ringKey]bool{}
	ok := func(k *ringKey) bool { return k != nil && (k.root || !p.newly[k] || vouched[k]) }
	for changed := true; changed; {
		changed = false
		for _, f := range p.files {
			a := f.st.auth
			switch {
			case a == nil, pl.over[f], p.sup0[f.keyID], f.fresh && !ok(a.via),
				!p.recorded[f.sha] && !recording[f] && !pl.sup[f.keyID]:
				continue
			}
			for _, h := range a.history {
				if p.newly[h.k] && !vouched[h.k] {
					vouched[h.k], changed = true, true
				}
			}
		}
	}
	var bad []*passFile
	for _, f := range p.files {
		if f.fresh && f.st.auth != nil && !ok(f.st.auth.via) {
			bad = append(bad, f)
		}
	}
	return bad, vouched
}

// choose is steps 1 to 4 of plan.
func (p *keyPass) choose() *recordPlan {
	pl := &recordPlan{over: map[*passFile]bool{}}
	sup1, counted := p.rounds(p.edges())
	byFile := map[*passFile][]edge{}
	for _, e := range counted {
		byFile[e.f] = append(byFile[e.f], e)
	}
	current0 := map[[16]byte]bool{}
	for _, e := range p.anchors.Entries {
		if !p.sup0[e.KeyID] {
			current0[e.KeyID] = true
		}
	}
	var news, replacements, rest []*passFile
	for _, f := range p.files {
		a := f.st.auth
		if a == nil || a.left != leftNone || p.recorded[f.sha] {
			continue
		}
		news = append(news, f)
		switch {
		case sup1[f.keyID]:
		case slices.ContainsFunc(byFile[f], func(e edge) bool { return current0[e.to] }):
			replacements = append(replacements, f)
		default:
			rest = append(rest, f)
		}
	}
	slices.SortFunc(replacements, p.recordOrder)
	slices.SortFunc(rest, p.recordOrder)
	t := p.newTally(sup1, counted, byFile)
	for _, f := range replacements {
		if t.fitsState(f) {
			t.add(f)
			pl.order = append(pl.order, f)
		} else {
			pl.over[f] = true
		}
	}
	for _, f := range rest {
		if t.fitsBudget(f) && t.fitsState(f) {
			t.add(f)
			pl.order = append(pl.order, f)
		} else {
			pl.over[f] = true
		}
	}
	for {
		pl.sup = maps.Clone(p.sup0)
		for _, e := range counted {
			if !pl.over[e.f] {
				pl.sup[e.to] = true
			}
		}
		changed := false
		for _, f := range news {
			if sup1[f.keyID] && !pl.sup[f.keyID] && !pl.over[f] {
				pl.over[f], changed = true, true
			}
		}
		if !changed {
			return pl
		}
	}
}

// tally is what anchors and keyfiles would hold, as a pass records files one
// at a time (the slice 4 plan's 5.4 and 5.5): the counts Rule C bounds, and
// the sizes state's caps bound.
type tally struct {
	b      keyBudget
	sup1   map[[16]byte]bool
	byFile map[*passFile][]edge
	// files and bytes count the recorded key files of keys sup1 leaves not
	// superseded; ids holds the history and retired ids their entries list,
	// and current their keys.
	files   int
	bytes   int64
	ids     map[[16]byte]bool
	current map[[16]byte]bool
	// sup and retired are what anchors' superseded and retired ids would
	// hold; entries, anchors and copies the number of entries and the
	// encoded sizes of anchors' and keyfiles' bodies.
	sup, retired map[[16]byte]bool
	entries      int
	anchors      int64
	copies       int64
}

// newTally returns the tally of what anchors records before the pass, with
// the superseded and retired ids that the files it does not decide on add:
// the files recorded before, and those superseded at first sight.
func (p *keyPass) newTally(sup1 map[[16]byte]bool, counted []edge, byFile map[*passFile][]edge) *tally {
	t := &tally{
		b: p.budget, sup1: sup1, byFile: byFile,
		ids: map[[16]byte]bool{}, current: map[[16]byte]bool{},
		sup: maps.Clone(p.sup0), retired: setOf(p.anchors.Retired),
	}
	for _, e := range counted {
		if p.recorded[e.f.sha] || sup1[e.f.keyID] {
			t.sup[e.to] = true
		}
	}
	for i := range p.anchors.Entries {
		e := &p.anchors.Entries[i]
		size := p.sizeOf(e.SHA256)
		t.entries++
		t.anchors += entrySize(e)
		t.copies += 4 + size
		if !sup1[e.KeyID] {
			t.files++
			t.bytes += size
			t.current[e.KeyID] = true
			for _, id := range idsOf(e) {
				t.ids[id] = true
			}
		}
	}
	for id := range t.ids {
		if !t.current[id] {
			t.retired[id] = true
		}
	}
	t.anchors += anchorsFixedSize(p.anchors) + 16*int64(len(t.sup)+len(t.retired))
	t.copies += 4
	return t
}

// gains returns what recording f would add: the ids its entry lists that no
// counted entry lists yet, and the superseded and retired ids that anchors
// would gain.
func (t *tally) gains(f *passFile) (newIDs, newSup, newRet int) {
	ids := idsOf(&f.st.auth.entry)
	for _, id := range ids {
		if !t.ids[id] {
			newIDs++
		}
		if !t.retired[id] && !t.current[id] && id != f.keyID {
			newRet++
		}
	}
	seen := map[[16]byte]bool{}
	for _, e := range t.byFile[f] {
		if !t.sup[e.to] && !seen[e.to] {
			seen[e.to] = true
			newSup++
		}
	}
	return newIDs, newSup, newRet
}

// fitsBudget reports whether recording f keeps Rule C: at most b.files
// recorded key files of keys not superseded and b.bytes of their bytes, at
// most b.ids history and retired ids that they list, and anchors' superseded
// and retired ids at most b.idList each, the rest of state's cap being the
// reserve for key replacements. A count already past its budget is not
// passed again by a file that adds nothing to it [judgement].
func (t *tally) fitsBudget(f *passFile) bool {
	newIDs, newSup, newRet := t.gains(f)
	within := func(n, add, max int) bool { return add == 0 || n+add <= max }
	return t.files+1 <= t.b.files && t.bytes+f.size <= t.b.bytes &&
		within(len(t.ids), newIDs, t.b.ids) &&
		within(len(t.sup), newSup, t.b.idList) && within(len(t.retired), newRet, t.b.idList)
}

// fitsState reports whether recording f keeps anchors and keyfiles under
// state's caps, so their saves never fail with state.ErrOverCap.
func (t *tally) fitsState(f *passFile) bool {
	_, newSup, newRet := t.gains(f)
	return t.entries+1 <= stateKeyFileEntries &&
		len(t.sup)+newSup <= stateKeyIDs && len(t.retired)+newRet <= stateKeyIDs &&
		t.anchors+entrySize(&f.st.auth.entry)+16*int64(newSup+newRet) <= stateAnchorsBody &&
		t.copies+4+f.size <= stateKeyFilesBody
}

// add counts f as recorded.
func (t *tally) add(f *passFile) {
	e := &f.st.auth.entry
	_, newSup, newRet := t.gains(f)
	t.entries++
	t.anchors += entrySize(e) + 16*int64(newSup+newRet)
	t.copies += 4 + f.size
	t.files++
	t.bytes += f.size
	t.current[f.keyID] = true
	for _, id := range idsOf(e) {
		t.ids[id] = true
		if !t.current[id] {
			t.retired[id] = true
		}
	}
	for _, ed := range t.byFile[f] {
		t.sup[ed.to] = true
	}
}

// entrySize is the encoded size of one anchors entry [repo: encodeAnchors in
// internal/state/kinds.go]: 79 bytes, 16 per history id, and 57 per cutoff
// block, with 16 per retired id and 60 per run (the slice 4 plan's 5.5).
func entrySize(e *state.KeyFileEntry) int64 {
	n := int64(79 + 16*len(e.History))
	for _, c := range e.Cutoffs {
		n += int64(57 + 16*len(c.Retired) + 60*len(c.Runs))
	}
	return n
}

// anchorsFixedSize is the encoded size of the parts of anchors' body that
// are not entries or ids [repo: encodeAnchors]: the vault id, the marks,
// the lists' counts, the set-aside entries and the hold.
func anchorsFixedSize(a *state.Anchors) int64 {
	n := int64(45 + 58*len(a.SetAside))
	if a.Hold != nil {
		n += int64(12 + 48*len(a.Hold.Triggers))
	}
	return n
}

// recordOrder is the order in which a pass records key files (the slice 4
// plan's Rule C, "Order") [judgement]: those whose password slot the
// person's password opened, then by ascending fileGen, then by object id. A
// keychain or recovery-key unlock opens no file of the first kind: a
// keychain key opens every file of its id, and a recovery slot can be
// copied byte for byte into a forged file of the same key (F-062).
func (p *keyPass) recordOrder(a, b *passFile) int {
	if pa, pb := p.ks.pwOpened[a.sha], p.ks.pwOpened[b.sha]; pa != pb {
		if pa {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.st.auth.entry.FileGen, b.st.auth.entry.FileGen); c != 0 {
		return c
	}
	return bytes.Compare(a.sha[:], b.sha[:])
}

// trimSuperseded applies Rule D of the slice 4 plan's 5.4 to a, and reports
// whether it dropped an entry: of each superseded key, the entries of its
// newest key files by fileGen are kept, ties broken by the larger SHA-256
// [judgement], up to b.perKey (the note of 2026-12-09 beside the M2
// design's 6.2); of all superseded keys together at most b.supFiles entries
// and b.supBytes of key-file bytes, the files of the oldest superseded keys
// going first: the lowest key generation, then the lowest fileGen
// [judgement]. No decision reads these entries (the plan's 5.2), and the
// superseded and retired ids stay recorded (F-213, F-214). Their copies
// leave keyfiles after anchors is saved (saveKeys). Entries of keys that are
// not superseded are never dropped (Rule B).
func (p *keyPass) trimSuperseded(a *state.Anchors, sup map[[16]byte]bool) bool {
	b := p.budget
	byKey := map[[16]byte][]int{}
	for i := range a.Entries {
		if k := a.Entries[i].KeyID; sup[k] {
			byKey[k] = append(byKey[k], i)
		}
	}
	drop := map[int]bool{}
	var kept []int
	for _, idx := range byKey {
		slices.SortFunc(idx, func(x, y int) int {
			ex, ey := &a.Entries[x], &a.Entries[y]
			if c := cmp.Compare(ey.FileGen, ex.FileGen); c != 0 {
				return c
			}
			return bytes.Compare(ey.SHA256[:], ex.SHA256[:])
		})
		for n, i := range idx {
			if n < b.perKey {
				kept = append(kept, i)
			} else {
				drop[i] = true
			}
		}
	}
	slices.SortFunc(kept, func(x, y int) int {
		ex, ey := &a.Entries[x], &a.Entries[y]
		if c := cmp.Compare(ex.KeyGen, ey.KeyGen); c != 0 {
			return c
		}
		if c := cmp.Compare(ex.FileGen, ey.FileGen); c != 0 {
			return c
		}
		return bytes.Compare(ex.SHA256[:], ey.SHA256[:])
	})
	n, total := len(kept), int64(0)
	for _, i := range kept {
		total += p.sizeOf(a.Entries[i].SHA256)
	}
	for _, i := range kept {
		if n <= b.supFiles && total <= b.supBytes {
			break
		}
		drop[i] = true
		n--
		total -= p.sizeOf(a.Entries[i].SHA256)
	}
	if len(drop) == 0 {
		return false
	}
	entries := a.Entries[:0:0]
	for i, e := range a.Entries {
		if !drop[i] {
			entries = append(entries, e)
		}
	}
	a.Entries = entries
	return true
}

// settle counts what the pass left recorded nowhere, and makes the session
// remember each such file by its SHA-256 and key id alone (the slice 4
// plan's 2.3 and Rule A): a file present in keys/ of a superseded key
// (SupersededKeyFiles, warn-only), which the session never authenticates
// again while it is listed, and one of a key not superseded
// (KeyFilesOverBudget, which stops writes). A file recorded nowhere that is
// no longer in keys/ is forgotten. When the pass superseded a key, a file
// that an earlier pass left past the budget, and whose key is still not
// superseded, is forgotten too, so the next pass authenticates and judges it
// again within the budget the supersession may have freed [judgement].
func (p *keyPass) settle(res *passResult) {
	recorded := map[[sha256.Size]byte]bool{}
	for _, e := range res.anchors.Entries {
		recorded[e.SHA256] = true
	}
	grew := len(res.superseded) > len(p.sup0)
	for _, f := range p.files {
		a := f.st.auth
		if a == nil || recorded[f.sha] {
			continue
		}
		if f.row < 0 {
			delete(p.ks.files, f.sha)
			continue
		}
		left := leftOver
		if res.superseded[f.keyID] {
			left = leftSuperseded
			res.facts.supersededFiles++
		} else {
			res.facts.overBudget++
		}
		if left == leftOver && a.left == leftOver && grew {
			f.st.auth = nil
			continue
		}
		f.st.auth = &authFile{entry: state.KeyFileEntry{SHA256: f.sha, KeyID: f.keyID}, left: left}
	}
}
