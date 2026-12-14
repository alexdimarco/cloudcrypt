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
// and 1,024 files and 2 MiB of all superseded keys. Every anchors and
// keyfiles the engine saves also stays under state's caps
// (state.MaxKeyFileEntries, state.MaxKeyIDs, state.MaxBodyAnchors and
// state.MaxBodyKeyFiles), so a save never fails with state.ErrOverCap; a key
// replacement is checked against those alone (Rule C).
func defaultKeyBudget() keyBudget {
	return keyBudget{
		files: 1024, bytes: 4 << 20, ids: 16384, idList: state.MaxKeyIDs - 16400,
		perKey: 16, supFiles: 1024, supBytes: 2 << 20,
	}
}

// recordPlan is what one key-file pass decided to record (the slice 4
// plan's 4.3 and 5.4).
type recordPlan struct {
	// order lists the files the pass records, in the order it chose them.
	order []*passFile
	// over holds the authenticated files left recorded nowhere whose key
	// ends not superseded: past Rule C's budget.
	over map[*passFile]bool
	// refused holds the key files that no new entry records, recorded
	// before or of a key the rounds leave superseded, whose supersessions
	// would take anchors' superseded ids past Rule C's reserve or state's
	// caps: their edges supersede nothing and vouch for no key (finding
	// superseded-ids-bypass-reserve-and-state-cap of the review of slice
	// 4's part A).
	refused map[*passFile]bool
	// stale holds the key files of a key that anchors records as retired,
	// with no key file of it recorded and no supersession, or of a key it
	// records nothing of while it records a current key (keyPass.unrecorded;
	// B2 of the binding of a key id to its key, the owner's decision on
	// question Q24 of the slice 4 plan), that are no key replacement while
	// no replacement this pass records makes their key current, and those
	// that supersede a key current before the pass but are not verified
	// replacements (plan, step 2): recorded nowhere, they
	// supersede, retire and prove nothing (F-213, as draft 7 amends its last
	// sentence, with the main Claude session's decisions on findings
	// retired-refusal-blocks-owner-replacement and
	// old-recovery-key-forged-pair-one-step of the second and fourth fix
	// rounds of the review of slice 4's part A). Such a file stops nothing
	// unless this pass records a verified replacement of its key, which
	// makes its key current: settle then counts it past the budget
	// (StopKeyFilesOverBudget). And a key first proven in this pass that only
	// such a file's listing gives is unvouched (plan, step 6), so a key file
	// under that key is one this device cannot read, which Locks the vault
	// when its fileGen is above the recorded mark or its key generation above
	// the current one (locked; finding
	// stale-replacement-stops-writes-despite-comments of the fifth fix round).
	stale map[*passFile]bool
	// replacedBy holds the keys of the key replacements pl records that
	// authenticated under a key the person's unlocker gave, and that list a
	// key current before the pass with the key under which a key file of it
	// that this device records authenticated (keyPass.refused).
	replacedBy map[[16]byte]bool
	// newBound holds, for each key this pass may record key files of for
	// the first time, one recorded as retired alone or one recorded nothing
	// of (keyPass.unrecorded), the ring's key under which the first key
	// replacement of it that pl records authenticated: every other file of
	// that key pl records is under that key (B1' of the binding of a key id
	// to its key, the owner's decision on question Q24 of the slice 4 plan),
	// and unbound holds those under another key, left stale and forgotten
	// (keyPass.settle), so that the next pass judges them under B1.
	newBound map[[16]byte]*ringKey
	unbound  map[*passFile]bool
	// edges holds, by file, the edges that counted in the rounds.
	edges map[*passFile][]edge
	// sup is the superseded keys once the files recorded nowhere, and the
	// supersessions refused, are left out (the plan's 4.3, point 3).
	sup map[[16]byte]bool
}

// plan decides which of the files that authenticated, and that anchors does
// not record yet, the pass records, and which supersessions it records (the
// slice 4 plan's 4.3 and 5.4):
//
//  1. The rounds run over every file that authenticated (S4-8). A file whose
//     key they leave superseded, whether this device's state recorded it so
//     or a file present supersedes it now, is recorded nowhere (Rule A): no
//     decision reads it (the plan's 5.2).
//  2. A replacement, a file of a key the rounds leave not superseded that
//     supersedes a key current before the pass (the plan's 4.3), is recorded
//     first, whatever Rule C's budgets say, checked only against state's caps
//     (S4-9): the owner's key replacement always ends a flood of the old
//     key's files, and the stop it causes. A replacement of a key that
//     anchors records as retired, with no key file of it recorded and no
//     supersession, is recorded only when it is verified: it authenticated
//     under a key the person's unlocker gave, and its listing of a key
//     current before the pass gives the key under which a key file of that
//     key this device records authenticated. Any other replacement of such a
//     key is left stale, whether or not the pass refuses the unlocker
//     (keyPass.refused): a holder of the old key's recovery key could
//     otherwise plant a key file bearing the current key's id under a key of
//     its own, whose recovery slot wraps that recovery key, beside a key file
//     of the old key that lists that id with that key, and the recovery key,
//     opening both, would make the old key current in one step (F-213, as
//     draft 7 amends its last sentence, with the main Claude session's
//     decision on finding old-recovery-key-forged-pair-one-step of the fourth
//     fix round of the review of slice 4's part A). Like a file that step 4
//     leaves stale, it stops nothing unless this pass also records a
//     verified replacement of its key (settle); and a key first proven in
//     this pass that only its listing gives is unvouched (step 6), so a key
//     file under that key Locks the vault as one this device cannot read
//     when it claims a newer fileGen or key generation (locked; finding
//     stale-replacement-stops-writes-despite-comments of the fifth fix
//     round). A replacement of a key this device records nothing of, while
//     it records a current key, is recorded only when it is verified in the
//     same way, and is left stale otherwise (B2 of the binding of a key id
//     to its key, the owner's decision on question Q24 of the slice 4 plan,
//     as the reviewer worded it: "checked against a recorded key file", the
//     second change of the forgery check of its design). Every file this
//     pass records of a key it records for the first time, retired alone or
//     recorded nothing of, is under the key of its first replacement
//     recorded (B1'); one under another key is left stale and forgotten
//     (unbound), so the next pass judges it under B1.
//  3. Then the supersessions of the files that no new entry records: those
//     recorded before, then those of step 1, each in the order of
//     recordOrder [judgement]. A file's supersessions are counted whole or
//     not at all, and only while they keep Rule C's reserve and state's
//     caps (fitsSupersede): no file but a replacement takes anchors'
//     superseded ids past the reserve, and no save of anchors passes a cap
//     (the plan's 5.4 and 5.5; finding
//     superseded-ids-bypass-reserve-and-state-cap of the review of slice
//     4's part A). A file whose supersessions do not fit is refused.
//  4. The other files are recorded in the order of recordOrder, each only
//     when the budget of Rule C holds with it (fitsBudget): reading and
//     merging go on with the files recorded, and while any file of a key
//     not superseded is left unrecorded, writes stop (StopKeyFilesOverBudget).
//     A file of a key that the supersessions of this pass leave superseded
//     no longer counts toward the budget. A key that anchors records as
//     retired, with no key file of it recorded and no supersession, becomes
//     current only through a replacement (F-213, as draft 7 amends its last
//     sentence, with the main Claude session's decision on finding
//     retired-refusal-blocks-owner-replacement of the second fix round of
//     the review of slice 4's part A): while no replacement recorded in step
//     2 is of that key, its other files are left stale, recorded nowhere,
//     with no stop. So a key that a current key's key file lists with bytes
//     that are not its key, as a holder of the key being replaced lists the
//     new key's id, still becomes current through the owner's replacement,
//     and a key file such a listing leaves unreadable, opened by a recovery
//     key beside a current key's (F-083), does not make its key current, nor
//     does a key file of it that step 2 leaves stale. A key this device
//     records nothing of, while it records a current key, becomes current
//     only so too (B2): while no replacement of it is recorded in step 2,
//     its other files are left stale, with no stop, so a key file that a
//     writer of the folder made under a fresh key, which an old password or
//     an old recovery key opens, makes nothing current; and its files
//     recorded with its replacement are those under that replacement's key
//     (B1').
//  5. A file left unrecorded by the budget, a file left stale, and a file
//     refused supersede nothing (the plan's 4.3, point 3): the superseded
//     keys are those of the rounds' edges from the other files (cascade). A
//     file of step 1 whose key is then not superseded is left over too, as
//     past the budget, and its edges count no more. When that leaves a key
//     not superseded that the budget counted as superseded, steps 2 to 5 run
//     again, the files left over, stale and refused staying so, until the
//     budget counts the keys that end superseded.
//  6. A file left unrecorded by the budget, or stale, proves nothing
//     either, and an edge the budget refused proves nothing: a key first
//     proven in this pass stays proven only when a file the pass may use
//     lists it (vouched) in a listing the budget did not refuse. A file that
//     authenticated in this pass under a key nothing vouches for is not
//     authenticated, and the steps above run again without it, so that, for
//     example, a key that only an unrecorded file of an old key's holder
//     gives, or a listing past the reserve, can never become current once
//     the key that listed it is superseded.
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
// the budget left unrecorded, less those left stale, and less the entries
// of a refused file that list a key its refused edges would have
// superseded. It works from a list, each file's history read once its own
// key is vouched for, so a chain of such files costs it the chain's length,
// not its square.
func (p *keyPass) unvouched(pl *recordPlan) ([]*passFile, map[*ringKey]bool) {
	recording := map[*passFile]bool{}
	for _, f := range pl.order {
		recording[f] = true
	}
	vouched := map[*ringKey]bool{}
	ok := func(k *ringKey) bool { return k != nil && (k.root || !p.newly[k] || vouched[k]) }
	var ready []*passFile
	waiting := map[*ringKey][]*passFile{}
	for _, f := range p.files {
		a := f.st.auth
		switch {
		case a == nil, pl.over[f], pl.stale[f], p.sup0[f.keyID],
			!p.recorded[f.sha] && !recording[f] && !pl.sup[f.keyID]:
			// It vouches for nothing.
		case f.fresh && !ok(a.via):
			waiting[a.via] = append(waiting[a.via], f)
		default:
			ready = append(ready, f)
		}
	}
	for len(ready) > 0 {
		f := ready[0]
		ready = ready[1:]
		var refused map[[16]byte]bool
		if pl.refused[f] {
			refused = map[[16]byte]bool{}
			for _, e := range pl.edges[f] {
				refused[e.to] = true
			}
		}
		history := f.st.auth.history
		p.counts.scans += len(history)
		for _, h := range history {
			if refused[h.id] || !p.newly[h.k] || vouched[h.k] {
				continue
			}
			vouched[h.k] = true
			ready = append(ready, waiting[h.k]...)
			delete(waiting, h.k)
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

// choose is steps 1 to 5 of plan.
func (p *keyPass) choose() *recordPlan {
	sup1, counted := p.rounds(p.edges())
	pl := &recordPlan{over: map[*passFile]bool{}, refused: map[*passFile]bool{}, stale: map[*passFile]bool{}, edges: map[*passFile][]edge{}, unbound: map[*passFile]bool{}}
	for _, e := range counted {
		pl.edges[e.f] = append(pl.edges[e.f], e)
	}
	current0 := p.current0
	var news, replacements, rest, before, ruleA []*passFile
	for _, f := range p.files {
		a := f.st.auth
		if a == nil || a.left != leftNone {
			continue
		}
		if p.recorded[f.sha] {
			if len(pl.edges[f]) > 0 {
				before = append(before, f)
			}
			continue
		}
		news = append(news, f)
		switch {
		case sup1[f.keyID]:
			if len(pl.edges[f]) > 0 {
				ruleA = append(ruleA, f)
			}
		case slices.ContainsFunc(pl.edges[f], func(e edge) bool { return current0[e.to] }):
			replacements = append(replacements, f)
		default:
			rest = append(rest, f)
		}
	}
	for _, files := range [][]*passFile{replacements, before, ruleA, rest} {
		slices.SortFunc(files, p.recordOrder)
	}
	sources := slices.Concat(before, ruleA)
	// opens holds, by key current before the pass, the keys under which a key
	// file of it that this device records authenticated: its file in keys/,
	// its stored copy, or its file that left keys/ in this session. verified
	// holds the replacements that authenticated under a key the person's
	// unlocker gave and whose listing of a key they supersede, one current
	// before the pass, gives one of those keys, not merely a key under which
	// some key file bearing its id authenticates (keyPass.refused; finding
	// retired-replacement-forged-pair-goes-back of the third fix round of the
	// review of slice 4's part A). Each such file's history is read once. A
	// replacement of a key that anchors records as retired alone that is not
	// verified is left stale (plan, step 2; finding
	// old-recovery-key-forged-pair-one-step of the fourth fix round).
	opens := map[[16]byte]map[*ringKey]bool{}
	for _, g := range p.files {
		if a := g.st.auth; a != nil && a.via != nil && p.recorded[g.sha] && current0[g.keyID] {
			if opens[g.keyID] == nil {
				opens[g.keyID] = map[*ringKey]bool{}
			}
			opens[g.keyID][a.via] = true
		}
	}
	verified := map[*passFile]bool{}
	for _, f := range replacements {
		if via := f.st.auth.via; via == nil || !via.root {
			continue
		}
		into := map[[16]byte]bool{}
		for _, e := range pl.edges[f] {
			into[e.to] = true
		}
		history := f.st.auth.history
		p.counts.scans += len(history)
		verified[f] = slices.ContainsFunc(history, func(h histRef) bool { return into[h.id] && opens[h.id][h.k] })
	}
	// fresh reports whether the pass may record key files of id for the
	// first time: id is recorded as retired alone, or recorded nothing of
	// (B1').
	fresh := func(id [16]byte) bool { return p.retiredOnly[id] || p.unrecorded(id) }
	// unboundTo reports whether f is a file of such a key under another key
	// than the one its first replacement recorded authenticated under.
	unboundTo := func(f *passFile) bool {
		b := pl.newBound[f.keyID]
		return fresh(f.keyID) && b != nil && b != f.st.auth.via
	}
	for assumed := sup1; ; {
		pl.order, pl.replacedBy, pl.newBound = nil, map[[16]byte]bool{}, map[[16]byte]*ringKey{}
		replaced := map[[16]byte]bool{}
		t := p.newTally(assumed, pl.edges)
		for _, f := range replacements {
			if pl.stale[f] || (fresh(f.keyID) && !verified[f]) {
				pl.stale[f] = true
				continue
			}
			if unboundTo(f) {
				pl.stale[f], pl.unbound[f] = true, true
				continue
			}
			if !pl.over[f] && t.fitsState(f) {
				t.add(f)
				pl.order = append(pl.order, f)
				replaced[f.keyID] = true
				if verified[f] {
					pl.replacedBy[f.keyID] = true
				}
				if fresh(f.keyID) && pl.newBound[f.keyID] == nil {
					pl.newBound[f.keyID] = f.st.auth.via
				}
			} else {
				pl.over[f] = true
			}
		}
		for _, f := range sources {
			if !pl.refused[f] && t.fitsSupersede(f) {
				t.supersede(f)
			} else {
				pl.refused[f] = true
			}
		}
		for _, f := range rest {
			if pl.stale[f] || (fresh(f.keyID) && !replaced[f.keyID]) {
				pl.stale[f] = true
				continue
			}
			if unboundTo(f) {
				pl.stale[f], pl.unbound[f] = true, true
				continue
			}
			if !pl.over[f] && t.fitsBudget(f) && t.fitsState(f) {
				t.add(f)
				pl.order = append(pl.order, f)
			} else {
				pl.over[f] = true
			}
		}
		pl.sup = p.cascade(sup1, news, pl)
		// pl.sup is within assumed, since files left over, stale or refused
		// stay so: the steps run again only while it shrinks.
		if len(pl.sup) == len(assumed) {
			return pl
		}
		assumed = pl.sup
	}
}

// cascade returns the superseded keys of pl (step 5 of plan): those this
// device's state records, and the targets of the edges of the files neither
// left over, stale nor refused. It leaves over each file of step 1, of news,
// whose key no such edge supersedes, whose own edges then count no more, in
// turn.
// Each file is left over once and each edge uncounted once, so a chain of
// such files costs it the chain's length, not its square.
func (p *keyPass) cascade(sup1 map[[16]byte]bool, news []*passFile, pl *recordPlan) map[[16]byte]bool {
	counts := func(f *passFile) bool { return !pl.over[f] && !pl.refused[f] && !pl.stale[f] }
	into := map[[16]byte]int{}
	for f, edges := range pl.edges {
		if counts(f) {
			p.counts.visits += len(edges)
			for _, e := range edges {
				into[e.to]++
			}
		}
	}
	byKey := map[[16]byte][]*passFile{}
	for _, f := range news {
		if sup1[f.keyID] && !pl.over[f] {
			byKey[f.keyID] = append(byKey[f.keyID], f)
		}
	}
	var lost [][16]byte
	queued := map[[16]byte]bool{}
	check := func(id [16]byte) {
		if into[id] == 0 && len(byKey[id]) > 0 && !p.sup0[id] && !queued[id] {
			queued[id] = true
			lost = append(lost, id)
		}
	}
	for _, f := range news {
		check(f.keyID)
	}
	for len(lost) > 0 {
		id := lost[0]
		lost = lost[1:]
		for _, f := range byKey[id] {
			counting := counts(f)
			pl.over[f] = true
			if !counting {
				continue
			}
			p.counts.visits += len(pl.edges[f])
			for _, e := range pl.edges[f] {
				into[e.to]--
				check(e.to)
			}
		}
	}
	sup := maps.Clone(p.sup0)
	for id, n := range into {
		if n > 0 {
			sup[id] = true
		}
	}
	return sup
}

// tally is what anchors and keyfiles would hold, as a pass records files and
// supersessions one at a time (the slice 4 plan's 5.4 and 5.5): the counts
// Rule C bounds, and the sizes state's caps bound.
type tally struct {
	b      keyBudget
	byFile map[*passFile][]edge
	// files and bytes count the recorded key files of keys that plan
	// assumes end not superseded; ids holds the history and retired ids
	// their entries list, and current their keys.
	files   int
	bytes   int64
	ids     map[[16]byte]bool
	current map[[16]byte]bool
	// sup and retired are what anchors' superseded and retired ids would
	// hold at most; entries, anchors and copies the number of entries and
	// the encoded sizes of anchors' and keyfiles' bodies.
	sup, retired map[[16]byte]bool
	entries      int
	anchors      int64
	copies       int64
}

// newTally returns the tally of what anchors records before the pass, with
// Rule C's counts taken over the entries of the keys that sup, the keys plan
// assumes end superseded, leaves not superseded. Its retired ids are every
// one the pass's save could hold: those recorded, and each id that an entry
// of a key current before the pass lists, but the keys certain to stay
// current, since a device retires ids only from current keys' entries
// (F-214) [judgement: counted so whichever keys the pass supersedes in the
// end, which may count a few ids that are never retired].
func (p *keyPass) newTally(sup map[[16]byte]bool, byFile map[*passFile][]edge) *tally {
	t := &tally{
		b: p.budget, byFile: byFile,
		ids: map[[16]byte]bool{}, current: map[[16]byte]bool{},
		sup: maps.Clone(p.sup0), retired: setOf(p.anchors.Retired),
	}
	listed := map[[16]byte]bool{}
	for i := range p.anchors.Entries {
		e := &p.anchors.Entries[i]
		size := p.sizeOf(e.SHA256)
		t.entries++
		t.anchors += entrySize(e)
		t.copies += 4 + size
		if p.sup0[e.KeyID] {
			continue
		}
		ids := idsOf(e)
		for _, id := range ids {
			listed[id] = true
		}
		if !sup[e.KeyID] {
			t.files++
			t.bytes += size
			t.current[e.KeyID] = true
			for _, id := range ids {
				t.ids[id] = true
			}
		}
	}
	for id := range listed {
		if !t.current[id] {
			t.retired[id] = true
		}
	}
	t.anchors += anchorsFixedSize(p.anchors) + 16*int64(len(t.sup)+len(t.retired))
	t.copies += 4
	return t
}

// supersedes returns how many keys that the tally does not yet count as
// superseded f's edges supersede.
func (t *tally) supersedes(f *passFile) int {
	seen := map[[16]byte]bool{}
	for _, e := range t.byFile[f] {
		if !t.sup[e.to] {
			seen[e.to] = true
		}
	}
	return len(seen)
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
	return newIDs, t.supersedes(f), newRet
}

// within reports whether a count of n, with add more, stays within max. A
// count already past it is not passed again by a file that adds nothing to
// it [judgement].
func within(n, add, max int) bool { return add == 0 || n+add <= max }

// fitsBudget reports whether recording f keeps Rule C: at most b.files
// recorded key files of keys not superseded and b.bytes of their bytes, at
// most b.ids history and retired ids that they list, and anchors' superseded
// and retired ids at most b.idList each, the rest of state's cap being the
// reserve for key replacements.
func (t *tally) fitsBudget(f *passFile) bool {
	newIDs, newSup, newRet := t.gains(f)
	return t.files+1 <= t.b.files && t.bytes+f.size <= t.b.bytes &&
		within(len(t.ids), newIDs, t.b.ids) &&
		within(len(t.sup), newSup, t.b.idList) && within(len(t.retired), newRet, t.b.idList)
}

// fitsSupersede reports whether the supersessions of f, a key file that no
// new entry records (step 3 of plan), keep Rule C's reserve and state's
// caps: anchors' superseded ids at most b.idList, since only a replacement
// may take them past it, and the save of anchors under state's caps.
func (t *tally) fitsSupersede(f *passFile) bool {
	n := t.supersedes(f)
	return within(len(t.sup), n, t.b.idList) && len(t.sup)+n <= state.MaxKeyIDs &&
		t.anchors+16*int64(n) <= state.MaxBodyAnchors
}

// supersede counts the supersessions of f.
func (t *tally) supersede(f *passFile) {
	t.anchors += 16 * int64(t.supersedes(f))
	for _, e := range t.byFile[f] {
		t.sup[e.to] = true
	}
}

// fitsState reports whether recording f keeps anchors and keyfiles under
// state's caps, so their saves never fail with state.ErrOverCap.
func (t *tally) fitsState(f *passFile) bool {
	_, newSup, newRet := t.gains(f)
	return t.entries+1 <= state.MaxKeyFileEntries &&
		len(t.sup)+newSup <= state.MaxKeyIDs && len(t.retired)+newRet <= state.MaxKeyIDs &&
		t.anchors+entrySize(&f.st.auth.entry)+16*int64(newSup+newRet) <= state.MaxBodyAnchors &&
		t.copies+4+f.size <= state.MaxBodyKeyFiles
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
//
// A file that pl leaves recorded nowhere as a file of a key recorded as
// retired alone, which no key replacement makes current (plan, step 4), or
// as a replacement of such a key that is not verified (plan, step 2), is
// remembered so too, and judged again only once its key is recorded as
// current, by a key replacement in another key file, or as superseded: it
// stops nothing and is counted in no fact [judgement] (the main Claude
// session's decision on finding retired-refusal-blocks-owner-replacement of
// the second fix round of the review of slice 4's part A). The pass that
// records its key as current forgets it without counting it, so it stops
// nothing then either, and the next pass authenticates it again and judges
// it within the budget: the budget has not judged it, and no budget was
// lowered (the main Claude session's decision on finding
// left-retired-file-counted-over-budget of the third fix round). The
// exception is a replacement left stale in a pass that also records a
// verified replacement of its key: its key is current when the pass ends,
// so it is counted past the budget, with StopKeyFilesOverBudget, until a
// later pass supersedes a key or a new session judges it again
// [judgement: only a holder of that key can write both, and such a holder
// can already stop writes through Rule C; reported to the main Claude
// session as open].
//
// A file left stale as a file of a key this device records nothing of,
// while it records a current key (B2 of the binding of a key id to its key,
// the owner's decision on question Q24 of the slice 4 plan), is remembered
// in the same way as leftUnbound, stopping nothing and counted in no fact,
// and forgotten once its key is recorded, as current or as superseded, so
// that the next pass judges it under B1; one left stale as a file of a key
// this pass records for the first time under another key than its
// replacement's (B1') is forgotten at once, for the same reason.
func (p *keyPass) settle(res *passResult, pl *recordPlan) {
	recorded := map[[sha256.Size]byte]bool{}
	keyRecorded := map[[16]byte]bool{}
	for _, e := range res.anchors.Entries {
		recorded[e.SHA256], keyRecorded[e.KeyID] = true, true
	}
	retired := setOf(res.anchors.Retired)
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
		switch {
		case pl.unbound[f]:
			// A file of a key this pass records for the first time, under
			// another key than its recorded replacement's (B1'): forgotten,
			// so the next pass judges it under B1.
			f.st.auth = nil
			continue
		case res.superseded[f.keyID]:
			left = leftSuperseded
			res.facts.supersededFiles++
		case (pl.stale[f] || a.left == leftRetired) && retired[f.keyID] && !keyRecorded[f.keyID]:
			left = leftRetired
		case a.left == leftRetired:
			// Its key is current now: forgotten, and counted in no fact.
			f.st.auth = nil
			continue
		case (pl.stale[f] || a.left == leftUnbound) && !keyRecorded[f.keyID]:
			// Its key is still one this device records nothing of (B2).
			left = leftUnbound
		case a.left == leftUnbound:
			// Its key is recorded now: forgotten, and counted in no fact, so
			// the next pass judges it under B1.
			f.st.auth = nil
			continue
		default:
			res.facts.overBudget++
		}
		if left == leftOver && a.left == leftOver && grew {
			f.st.auth = nil
			continue
		}
		f.st.auth = &authFile{entry: state.KeyFileEntry{SHA256: f.sha, KeyID: f.keyID}, left: left}
	}
}
