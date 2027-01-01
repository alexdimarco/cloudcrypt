// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// Sub-step 11 of the slice 4 plan (accepting the folder, its 4.8 and design
// 7.7), from its prototype, revised (revise-11-12) on a scratch copy of
// 8f26e92, sub-step 8 part 3, with the findings of the two checks of the
// accept-whole design folded in: the plan and its digest, steps 0 to 6 and
// 9, step 1 against anchors as saved or seeded from the stored copies with
// M2R-5, the key half of step 7 (anchors and keyfiles rebuilt), the
// accepted list within its budget with PendingAccepted and AckAccepted; and
// the step7 prototype's two fixes of the revision, the per-row maps and
// S4-7's session trust (the main Claude session's decisions J14 and J16 of
// 2026-12-15); and the rest of step 7 (accept7.go). Ported onto sub-steps
// 8 to 10 on 2026-12-15: the other-vault fact is the session's
// (Vault.otherVault); planNow rebuilds before it lists when a failure of
// the history file asks for it, as a refresh does, and waits while that
// rebuild waits; stateRefusal lets sub-step 9's cache and history file of
// a newer schema pass, as timers; and the swap of rings publishes the copy
// that Read uses again (sub-step 10). AcceptFolder rebuilds the tree as a
// rebuild during the session does, unpublishing first (rebuildInSession;
// decision J31). The gaps the port left, closed since: set-aside key files
// rank last within S4-11's cap of keys/ (J9, caps.go); the accepted list
// keeps its Incomplete mark (J17); the sentinel's verdict is judged again
// after the seen reset (J18); while anchors must be rebuilt, the plan's
// write-back is computed over anchors seeded from the stored copies (J19);
// the dependency on sub-step 9's rebuild, which leaves a row it cannot read
// unmerged, is stated and checked (J20); step 1 tries this device's
// recorded key files first, and a file that would Lock is not set aside
// when the session's bound key of its key id authenticates it (J21); of
// J23, Open's repair lowers a tag none of whose rows is kept, with a
// crash-order test of step 7, and the own versions of own segments with
// gone rows are listed again when accepted is damaged (decision S7); a
// dropped segment that comes back merges again (J2; listing.go, seen.go).
// Decision J22, which builds no code, and the notes the decisions ask for
// are dated notes beside the plan, the format specification and the M2
// design. Not here yet: J11's two cases of 11.4. The fixes after the
// build's reviews (the main Claude session's decisions J34 to J40 of
// 2026-12-15): step 6 lets go of the tree before the seen reset, and the
// closing key-file pass follows the rebuild (J34); a kept row whose
// versions the view showed and that the rebuild cannot read keeps the view
// report-only until it is read again or dropped (J35; rowHidden); a
// candidate step 5 kept that step 6 cannot restore is listed, accepted
// saved again before its seen/xx file (J36; listLost); step 1's pass
// result is dropped before step 6, so no stored copy of a key file is held
// through the rebuild (J37); once the list is saved, AcceptFolder gives it
// with any later error (J38); while anchors must be rebuilt, the plan's
// write-back counts the key files the session authenticated under the key
// the copies bind, as step 2 counts them (J39; plannedAnchors); while S4-7
// holds, the plan judges key files against anchors as stored, with no trust
// of the session's (J40). Since decision J49 of 2026-12-15, a row the tree
// holds that is not delivered when the plan is made is dropped and listed,
// not kept while it arrives (droppedRows); and since decision J59 of
// 2026-12-19, a row the tree held that the acceptance kept and its rebuild
// cannot read, its bytes changed with its size and time kept or unreadable
// since the plan, is listed in accepted before the rebuilt view is
// published (listUnread), J35's mark staying as a second guard; since
// decisions J65 and J66 of 2026-12-19, while S4-7 holds that listing saves
// nothing and the rebuilt view is published all the same, report-only, the
// row keeping J35's mark until the acceptance that ends S4-7 drops it and
// lists its versions. Since decision J78 of 2026-12-26 (the owner's answer
// of that day), what a restart lost of those marks, held in memory only,
// accepted keeps on disk: step 5 saves its HeldUnlisted mark before the
// seen set changes whenever the tree holds a row or a row is hidden
// (anyHeld); the listing of a rebuild during the session clears it in the
// save that lists the rows, or in a save of its own, whose failure is given
// after the rebuilt view is published (listUnread, errHeldMarkKept); and an
// Open that finds it set lists each row of the seen set its tree does not
// hold before it publishes, or, while S4-7 holds, hides each such row and
// saves nothing (relistAtOpen).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// AcceptPlan is what accepting the folder would do (design 7.7; the slice
// 4 plan's 4.8), which M4 shows before the person types the phrase.
type AcceptPlan struct {
	// Digest covers every fact below and every item behind the counts of
	// the lists cut short; AcceptFolder computes it again (ErrPlanChanged).
	Digest [32]byte
	// Marks are the recorded marks and the folder's (7.1).
	Marks MarksView
	// Missing lists the seen segments the acceptance drops: missing, or not
	// delivered for Limits.Grace (F-222), at most planListCap, oldest first,
	// MissingMore counting the rest [judgement: the cap of Status's list];
	// and, within their grace, those not delivered whose records the
	// session's tree holds, or whose versions an earlier acceptance's
	// rebuild could not show again (rowHidden), so that their versions are
	// listed in accepted rather than leave a view that is not report-only
	// unlisted, after a restart too (the main Claude session's decision J49
	// of 2026-12-15, finding j35-hidden-mark-lost-at-restart). Such a
	// segment that comes back whole merges again (decision J2). Oldest
	// first is by the time this device first found each segment missing or
	// not delivered, then by object id, as Status's report-only list
	// (oldestDropped; decision J28 of 2026-12-15).
	Missing     []SegmentRef
	MissingMore int
	// StillArriving counts the seen segments not delivered for less than
	// Limits.Grace whose records the session's tree does not hold, which
	// the acceptance keeps (decision J49 narrows to them the rows within
	// their 24 hours that decision J3 keeps), and StillArrivingUntil is
	// when the first of their graces ends, after which the view may turn
	// report-only again (finding plan-hides-what-comes-back) [judgement:
	// the names].
	StillArriving      int
	StillArrivingUntil time.Time
	// Unreadable lists the key files that cannot be authenticated and would
	// Lock, each with its reason: the files the acceptance sets aside, those
	// past S4-11's cap of rows of keys/ included, at most planListCap of
	// them, UnreadableMore counting the rest [judgement: the name]. While
	// this device's state must be rebuilt (S4-7), they are judged against
	// anchors as stored, with no trust of the session's, so the list may
	// name a file that step 1's own pass then authenticates, which the
	// acceptance keeps (readKeysForAccept; decision J40); but not one the
	// session authenticated under the key step 1's binding binds to its key
	// id, which step 1's pass authenticates too, as the owner's password
	// change made on another device (stepAuthenticates; decision J53).
	Unreadable     []KeyFileIssue
	UnreadableMore int
	// WriteBack lists, for each current key, its newest recorded key file
	// when it left the folder or counts as missing (M2R-6).
	WriteBack []WriteBackItem
	// Damaged lists the durable state files that loaded damaged in both
	// copies, or of a newer schema, with what accepting rebuilds.
	Damaged []DamagedFile
	// Nodes lists the nodes that hold a version the acceptance drops, any
	// of which may show an older version again as a conflict copy (M2R-48),
	// the smallest planListCap of them, NodesMore counting the dropped
	// versions of the nodes not listed [judgement: versions, not nodes, so
	// that planning holds no set of every node (step7 prototype; finding
	// per-row-maps-break-q3)].
	Nodes     []format.NodeID
	NodesMore int
}

// planListCap is the most segments and nodes a plan lists [judgement:
// Status's report-only list of sub-step 8].
const planListCap = 1024

// MarksView is the recorded marks and the folder's (7.1, 7.7).
type MarksView struct {
	MarkFileGen   uint64
	MarkKeyGen    uint32
	FolderFileGen uint64
	FolderKeyGen  uint32
}

// KeyFileIssue is a key file that cannot be authenticated and would Lock,
// and why (F-082, F-165, F-191, F-224).
type KeyFileIssue struct {
	KeyFile wire.ObjectID
	Reason  StopReason
}

// WriteBackItem is a current key's newest key file that step 2 writes back
// (M2R-6): OtherName when its correct name holds other bytes past the
// grace, so it goes under a restored name; NoCopy when keyfiles holds no
// copy of it, so it cannot be written back [judgement].
type WriteBackItem struct {
	KeyID     [16]byte
	FileGen   uint64
	KeyFile   wire.ObjectID
	OtherName bool
	NoCopy    bool
}

// DamagedFile is a durable state file that loaded damaged in both copies
// (Rebuilt: accepting rebuilds it, as design 7.7's table says) or of a
// newer schema (Newer: accepting refuses, only a newer build reads it)
// [judgement: the prototype names the state file, never a vault file].
type DamagedFile struct {
	Name  string
	Newer bool
}

// AcceptResult lists the versions that left the view, own versions first
// (M2-D47, M2R-9), and the segments whose versions are unknown: the
// accepted list as saved, which AcceptFolder gives also together with an
// error that comes after the list's save (decision J38), and
// PendingAccepted gives until the caller confirms it.
type AcceptResult struct {
	Versions []AcceptedVersion
	Unknown  []AcceptedSegment
	// Incomplete: since the caller last confirmed the whole list, an entry
	// of an acceptance found no room within the list's budget
	// (acceptedBudget), or an acceptance found accepted damaged in both
	// copies, its entries not yet confirmed lost (decision J43), so
	// segments that left the view may be named nowhere; M3 then compares
	// the whole mirror with the view before it confirms anything
	// [judgement: the name, and the rule, are the owner's to confirm with
	// the budget]. The mark is kept in accepted,
	// after a restart and a partial AckAccepted too, and is cleared only
	// once the caller confirms the whole list (the main Claude session's
	// decision J17 of 2026-12-15; findings incomplete-cleared-by-ack and
	// incomplete-not-durable).
	Incomplete bool
}

// acceptedBudget is what the accepted list holds at most (the slice 4 plan's
// 5.7, lowered to fit decision Q3; finding accepted-list-memory-over-q3):
// versions, and segments with their versions unknown. Past the versions, a
// segment's versions go whole into Unknown, own segments first; past the
// segments, the list is marked Incomplete (decision J17).
type acceptedBudget struct {
	versions, unknown int
}

// AcceptedVersion is one version that left the view (M2R-9).
type AcceptedVersion struct {
	Version format.VersionID
	Node    format.NodeID
	Kind    format.RecordKind
	Own     bool
}

// AcceptedSegment is a segment whose versions left the view, listed by its
// tag and sequence number rather than version by version: its facts file
// was damaged while it was gone (M2R-9's residual); its versions found no
// room within the list's budget of versions (acceptedBudget); or an
// acceptance kept its row, whose records the tree held, and a rebuild
// could not read it (Vault.listUnread; the main Claude session's decision
// J59 of 2026-12-19), a segment that may come back whole and merge again,
// its entry staying until the caller confirms it.
type AcceptedSegment struct {
	ObjectID wire.ObjectID
	Tag      [16]byte
	Seq      uint64
}

// ErrUncheckable: AcceptFolder cannot check the unlocker against this
// device's records of its keys: they are damaged and no recorded key file
// of a current key can be read (keyBinding.blind), or a key-file pass of
// this session ran so (keyPass.blind), so accepting would record what was
// never checked (the main Claude session's decision (3) of 2026-12-14).
// The accept-whole design's open item 1, as the main Claude session's
// decisions J1 and J33 of 2026-12-15 confirm it: the error that wraps it
// names the way out of each case (acceptUnlock), this text neither.
var ErrUncheckable = errors.New("engine: this device cannot check the key against its own records of the vault's keys")

// errPlanAwaitsRebuild: a rebuild of the tree during the session failed on
// the history file, and the next try waits until Limits.FullListing has
// passed since (rebuildInSession; the main Claude session's decision G6 of
// 2026-12-15), so no tree stands for the plan's listing to merge into
// (planNow), given as an error of class wire.Waiting.
var errPlanAwaitsRebuild = errors.New("engine: accepting the folder waits for the tree's rebuild after a failure of this device's state; try again later")

// maxSetAside is Rule E's budget of set-aside entries (the plan's 5.4).
var maxSetAside = 16384

// The reason codes of a set-aside entry (state.SetAside.Reason).
const (
	asideNewKey  uint8 = 1
	asideWeaker  uint8 = 2
	asideOther   uint8 = 3
	writeBackTry       = 4
)

// planned is what one look at the folder gives an acceptance: the plan
// and what its steps act on.
type planned struct {
	plan       AcceptPlan
	otherVault bool
	// dropped: the rows the acceptance makes gone, by object id, ascending.
	dropped []wire.ObjectID
	// aside: the key files to set aside, by SHA-256, with their reason:
	// every file of keys/ that would Lock, past S4-11's cap of rows too, up
	// to Rule E's budget and one more (readKeysForAccept).
	aside map[[sha256.Size]byte]uint8
	// left: the set-aside entries whose file has left the folder (S4-12).
	left map[[sha256.Size]byte]bool
	// gone: the anchors entries whose file is gone or counts as missing.
	gone map[[sha256.Size]byte]bool
	// lockCount counts every file of keys/ that would Lock, aside's and
	// those past Rule E's budget.
	lockCount int
	// copies are the keyfiles copies as step 0 loaded them, nil when
	// keyfiles loaded damaged or newer (noted then, S4-7): the binding's
	// stored copies, step 2's bytes and, when anchors is lost, the anchors
	// step 1 seeds.
	copies [][]byte
}

// PlanAcceptFolder looks at the folder as a refresh with a full listing
// does, and returns what accepting it would do (design 7.7). It writes
// nothing to the vault folder; it refuses with ErrOtherVault when the
// folder holds another vault (M2R-26); and it gives an error of class
// wire.Waiting while a rebuild of the tree that a failure of the history
// file ended waits out its time, as a refresh then lists nothing (planNow;
// the main Claude session's decisions G6 and J32 of 2026-12-15). A failed
// save of that rebuild that would only have cleared accepted's HeldUnlisted
// mark gives the plan no error: it is recorded, and the plan is made
// (keptMark; decision J79 of 2026-12-26).
func (v *Vault) PlanAcceptFolder(ctx context.Context) (p AcceptPlan, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return AcceptPlan{}, ErrClosed
	}
	defer func() { v.noteFailure(err) }()
	if err := ctx.Err(); err != nil {
		return AcceptPlan{}, err
	}
	live, stop := v.living(ctx)
	defer stop()
	pl, err := v.planNow(live)
	if err != nil {
		return AcceptPlan{}, err
	}
	if pl.otherVault {
		return AcceptPlan{}, ErrOtherVault
	}
	return pl.plan, nil
}

// planNow refreshes with a full reading of keys/ and a full listing of
// log/ and packs/, a rebuild of the tree first when one is due, as Refresh
// makes it, then builds the plan from what the session holds. Its refresh
// failing before its listing ends leaves Status.Merged false, as a
// refresh does (the main Claude session's decision J62 of 2026-12-19); the
// listing sets it as it ends (refreshFolder).
func (v *Vault) planNow(ctx context.Context) (pl *planned, err error) {
	listed := false
	defer func() {
		if err != nil && !listed {
			v.merged.Store(false)
		}
	}()
	now := v.o.Clock.Now()
	aside, err := v.layoutStoodIn(ctx)
	if err != nil {
		return nil, err
	}
	if len(aside) > 0 {
		return nil, fmt.Errorf("%w: accepting needs every folder of the vault", ErrLayout)
	}
	v.keys.lastFull = time.Time{}
	v.list.fullNext = true
	if _, err := v.refreshKeys(ctx, now); err != nil {
		return nil, err
	}
	// A failure of the history file asks for a rebuild, which a refresh
	// makes before it lists (Refresh, rebuildDue): a rebuild during the
	// session that failed left no tree, which no merge can take (ported
	// onto sub-step 9; the main Claude session's decision J32 of
	// 2026-12-15). As at a refresh, a rebuild that a failure of the history
	// file ended waits out its time, no tree standing meanwhile (decisions
	// G6 and G26); a refresh then lists nothing, and the plan, which needs
	// its listing, waits too.
	if v.rebuildDue() {
		_, _, err := v.rebuildInSession(ctx, now, true)
		if err := v.keptMark(err); err != nil {
			return nil, err
		}
		if v.tree == nil {
			return nil, waiting(errPlanAwaitsRebuild)
		}
	}
	if _, err := v.refreshFolder(ctx, now, false, nil); err != nil {
		return nil, err
	}
	listed = true
	return v.buildPlan(ctx, now)
}

// buildPlan builds the plan from the session's state after planNow's
// refresh.
func (v *Vault) buildPlan(ctx context.Context, now time.Time) (*planned, error) {
	pl := &planned{aside: map[[sha256.Size]byte]uint8{}, left: map[[sha256.Size]byte]bool{}, gone: map[[sha256.Size]byte]bool{}}
	f := v.facts.Load()
	pl.otherVault = v.otherVault
	p := &pl.plan
	p.Marks = MarksView{MarkFileGen: v.anchors.MarkFileGen, MarkKeyGen: v.anchors.MarkKeyGen}
	if f != nil && f.older != nil {
		p.Marks.FolderFileGen, p.Marks.FolderKeyGen = f.older.FolderFileGen, f.older.FolderKeyGen
	} else {
		p.Marks.FolderFileGen, p.Marks.FolderKeyGen = v.anchors.MarkFileGen, v.anchors.MarkKeyGen
	}
	// The durable files the plan reads (4.8: the damaged durable files,
	// accepted included) are loaded now, so damage found here is noted,
	// listed and stops the vault (S4-7) before the person types anything
	// (finding keyfiles-damage-found-by-accept); keyfiles first, whose
	// copies the reading of keys/ needs while S4-7 holds (decision J40).
	kf, err := v.ss.dir.LoadKeyFiles()
	if err := v.noteLoad("keyfiles", err); err != nil {
		return nil, err
	}
	if kf != nil && err == nil {
		pl.copies = kf.Files
	}
	kr, err := v.readKeysForAccept(ctx, pl.copies)
	if err != nil {
		return nil, err
	}
	pl.aside, pl.lockCount = kr.lock, kr.count
	for i, sum := range sortedSHAs(mapsBool(kr.lock)) {
		if i == planListCap {
			break
		}
		p.Unreadable = append(p.Unreadable, KeyFileIssue{KeyFile: wire.ObjectID(sum[:wire.ObjectIDSize]), Reason: stopOf(kr.lock[sum])})
	}
	p.UnreadableMore = kr.count - len(p.Unreadable)
	for _, s := range kr.judged.SetAside {
		if !s.AbsentWhenSetAside && !kr.present[s.SHA256] {
			pl.left[s.SHA256] = true
		}
	}
	if _, err := v.ss.dir.LoadAccepted(); err != nil {
		if err := v.noteLoad("accepted", err); err != nil {
			return nil, err
		}
	}
	if err := v.loadOwnAndRefused(); err != nil {
		return nil, err
	}
	// The write-back items and the entries gone are computed over the
	// anchors step 2 acts on: while anchors must be rebuilt, those step 1's
	// pass leaves, seeded from the stored copies (decision J19), with the
	// key files of keys/ the pass records (plannedAnchors; decision J39),
	// not the session's, which record only what Open found in keys/, so the
	// plan shows the write-back the acceptance makes (findings
	// write-back-not-in-plan-anchors-lost of the checks of the revision of
	// sub-steps 11 and 12 and j19-plan-shows-write-back-step2-skips of the
	// review of sub-step 11's gaps; the main Claude session's decisions J19
	// and J39 of 2026-12-15).
	planAnchors := v.anchors
	if v.ss.anchorsLost {
		planAnchors = v.plannedAnchors(ctx, pl.copies)
	}
	present := v.presentKeySHAs()
	wb, gone := v.writeBackItems(now, planAnchors, present, pl.copies)
	p.WriteBack, pl.gone = wb, gone
	for _, n := range v.ss.damaged {
		p.Damaged = append(p.Damaged, DamagedFile{Name: n})
	}
	for _, n := range v.ss.newer {
		p.Damaged = append(p.Damaged, DamagedFile{Name: n, Newer: true})
	}
	missing := v.droppedRows()
	pl.dropped = missing
	p.StillArriving, p.StillArrivingUntil = v.stillArriving()
	if len(missing) > 0 {
		p.Missing = v.oldestDropped(max(now.UnixNano(), 1))
	}
	p.MissingMore = len(missing) - len(p.Missing)
	nl := newNodeList(planListCap)
	for _, id := range missing {
		fs, err := v.ss.dir.LoadFacts(id)
		if err != nil || fs == nil {
			continue
		}
		for _, r := range fs.Records {
			nl.add(format.NodeID(r.Node))
		}
	}
	p.Nodes, p.NodesMore = nl.nodes, nl.more
	p.Digest = planDigest(v.vaultID, pl)
	return pl, nil
}

// nodeList keeps the smallest distinct nodes it is given, at most n of them,
// in ascending order, with how many versions name each, and counts in more
// the versions whose node it does not keep, so planning holds no set of
// every node of the dropped versions (step7 prototype; finding
// per-row-maps-break-q3: about 40 bytes a node, 7.56 MiB at 200,000
// nodes) [judgement: NodesMore counts versions, not nodes, since counting
// distinct nodes needs them all].
type nodeList struct {
	n      int
	nodes  []format.NodeID
	counts []int
	more   int
}

func newNodeList(n int) *nodeList {
	return &nodeList{n: n, nodes: make([]format.NodeID, 0, n+1), counts: make([]int, 0, n+1)}
}

// add counts one version of node id.
func (l *nodeList) add(id format.NodeID) {
	i, found := slices.BinarySearchFunc(l.nodes, id, func(a, b format.NodeID) int { return bytes.Compare(a[:], b[:]) })
	switch {
	case found:
		l.counts[i]++
		return
	case len(l.nodes) == l.n && i == l.n:
		l.more++
		return
	case len(l.nodes) == l.n:
		l.more += l.counts[l.n-1]
		l.nodes, l.counts = l.nodes[:l.n-1], l.counts[:l.n-1]
	}
	l.nodes = slices.Insert(l.nodes, i, id)
	l.counts = slices.Insert(l.counts, i, 1)
}

// keysReading is what an acceptance's own reading of keys/ finds (the slice
// 4 plan's 4.8 step 3 and S4-12; the revision of sub-step 11,
// findings flood-past-key-cap-never-clears,
// folded-locking-files-never-set-aside and
// set-aside-entry-dropped-while-not-delivered of the checks of the
// accept-whole design): lock holds, by SHA-256 and with its reason code,
// every file of keys/ that would Lock by locked()'s rule, past S4-11's cap
// of rows too, at most Rule E's budget and one more, count counting them
// all; present holds the set-aside entries whose file is still in keys/,
// delivered with that SHA-256, or listed at a name that fits F-015 and
// claims its object id while not delivered or not ready (F-018).
type keysReading struct {
	lock    map[[sha256.Size]byte]uint8
	count   int
	present map[[sha256.Size]byte]bool
	// judged are the anchors the files were judged against: the
	// session's, or while S4-7 holds the stored ones (decision J40).
	judged *state.Anchors
}

// readKeysForAccept reads every file of keys/ once, one at a time, as
// readKeys does (the cost is time, not memory: R5, R8), and judges each by
// locked()'s rule with the session's knowledge: a file of another build
// (F-027, F-030), whatever its vault, Locks; a parsed key file of the vault
// that this device does not record and the session did not authenticate
// Locks when its unverified fileGen is above the recorded mark or its key
// generation above the current key generation (F-082, F-224 without the
// hold), with the weaker-settings reason when F-076 refused its password
// slot (F-191), unless the session's own key of its key id authenticates it
// under the binding of a key id to its key as built (sessionOpens; the main
// Claude session's decision J21 of 2026-12-15): such a file, which Locks
// only because no reading of keys/ gave it a row, as when files planted at
// higher fileGens fill S4-11's cap, is one the device can authenticate,
// and is not set aside (finding honest-file-set-aside-behind-flood). A
// set-aside file Locks nothing (F-225). It holds at most Rule E's budget
// and one more SHA-256s of such files, and the set-aside entries found, so
// a keys/ that someone filled costs no more memory than the list it may
// give [judgement]. It stops between two files once ctx or the session has
// ended (Vault.ended).
//
// While S4-7 holds, the files are judged against the anchors step 1 checks
// the unlocker against (storedAnchors: as last saved, or seeded from the
// stored copies, with marks over their entries, when anchors must be
// rebuilt, or the session's while anchors is of a newer schema, which
// accepting refuses), and neither what the session's passes authenticated
// nor its keys (sessionOpens) exempt a file: the swap of step 1's key
// session and ring throws that trust away (decision J16), so a file only the
// session trusted, as one planted under a current key's id with a key of the
// planter's that an old password opened, would Lock right after the
// acceptance had the plan not listed it (finding
// s4-7-accept-leaves-planted-file-locking of the review of sub-step 11's
// gaps; the main Claude session's decision J40 of 2026-12-15). Each such
// file is a candidate, which step 3 sets aside unless step 1's own pass
// records or authenticates it (setAsideFrom), so the plan may list a file
// that accepting then keeps [judgement]. This narrows trust and widens none.
// But the plan leaves out a file that step 1's pass then authenticates, as
// setAsideFrom does (stepAuthenticates; the main Claude session's decision
// J53 of 2026-12-15, note j40-plan-lists-owner-current-key-file): one the
// session authenticated under the key that step 1's binding, over the
// anchors it checks against and the stored copies, binds to its key id, as
// the owner's password change made on another device while anchors is
// lost, which the session opened with the new password. A file the session
// authenticated under another key, as decision J16's planted file, is still
// listed.
func (v *Vault) readKeysForAccept(ctx context.Context, copies [][]byte) (*keysReading, error) {
	stop := func() error { return v.ended(ctx) }
	a, session := v.anchors, !v.ss.durableBad
	if !session {
		stored, seeded, err := v.storedAnchors(copies)
		switch {
		case errors.Is(err, state.ErrNewer):
			// anchors of a newer schema, which accepting refuses before step
			// 1 (stateRefusal): the plan judges against the session's
			// anchors, with no trust of the session's either.
			stored = v.anchors
		case err != nil:
			return nil, err
		case seeded:
			stored = cloneAnchors(stored)
			marks(stored, setOf(stored.Superseded), nil)
		}
		a = stored
	}
	var bind *keyBinding
	if session {
		bind = newKeyBinding(ctx, v.s, v.o.Floor, a, v.keys.rows, nil, v.sessionKeyOf, v.ss.durableBad)
	} else {
		// Step 1's binding, over the anchors it checks against and the stored
		// copies, as acceptUnlock makes it, with no key of the session
		// (decision J53).
		bind = newKeyBinding(ctx, v.s, v.o.Floor, a, v.keys.rows, copies, nil, v.ss.durableBad)
	}
	rec := recordedOf(a)
	aside := setAsideOf(a)
	byID := map[wire.ObjectID][sha256.Size]byte{}
	for _, s := range a.SetAside {
		if s.SHA256 != ([sha256.Size]byte{}) {
			byID[wire.ObjectID(s.ObjectID)] = s.SHA256
		}
	}
	mark, cur := a.MarkFileGen, curKeyGenOf(a)
	kr := &keysReading{lock: map[[sha256.Size]byte]uint8{}, present: map[[sha256.Size]byte]bool{}, judged: a}
	err := listKeys(ctx, stop, v.s, func(it store.Item) error {
		row, ok, err := readKeyRow(ctx, stop, v.s, it, v.o.Floor)
		if err != nil || !ok {
			return err
		}
		if row.arriving() {
			if sum, ok := byID[row.nameID]; ok && row.fits {
				kr.present[sum] = true
			}
			return nil
		}
		if aside[row.sha] {
			kr.present[row.sha] = true
			return nil
		}
		var reason uint8
		switch {
		case row.class == keyOtherBuild:
			reason = asideOther
		case row.class == keyParsed && row.hdr.VaultID == v.vaultID && !rec.sha[row.sha] && !(session && v.keys.authenticated(row.sha)) &&
			(row.hdr.FileGen > mark || row.hdr.KeyGen > cur):
			reason = asideNewKey
			if row.pwRefused {
				reason = asideWeaker
				break
			}
			if !session {
				if v.stepAuthenticates(&row, bind) {
					return nil
				}
				break
			}
			if ok, err := v.sessionOpens(ctx, stop, &row, bind); err != nil || ok {
				return err
			}
		default:
			return nil
		}
		if _, ok := kr.lock[row.sha]; ok {
			return nil
		}
		kr.count++
		if len(kr.lock) <= maxSetAside {
			kr.lock[row.sha] = reason
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("engine: reading keys/: %w", err)
	}
	return kr, nil
}

// sessionOpens reports whether the session's own key of the key id of row, a
// parsed key file of the vault that would Lock, authenticates it under the
// binding of a key id to its key as built (keyBinding.opens): a proven key
// the session's ring holds for that id, which for a current key is the key
// that opens a key file of it this device records (B1 and B3 of the owner's
// decision on question Q24 of the slice 4 plan), tried with
// UnlockWithVaultKey as a key-file pass tries it (F-073, F-079, F-080;
// keyPass.tryFile). This adds no trust: a pass that gave the file a row
// would authenticate it under the same key (the main Claude session's
// decision J21 of 2026-12-15). A session whose key-file pass ran blind, or
// a binding that is blind, binds nothing, and no file is tried so; a file
// whose password slot F-076 refused is authenticated only through the
// recovery key (F-083), and is not tried here. The file is read again, one
// at a time; one that cannot be read now, or that changed since, is judged
// as before. Only the end of ctx or of the session is an error.
func (v *Vault) sessionOpens(ctx context.Context, stop func() error, row *keyRow, bind *keyBinding) (bool, error) {
	id := row.hdr.KeyID
	if v.blind || v.ring.provenKey(id) == nil || bind.blind() {
		return false, nil
	}
	if err := stop(); err != nil {
		return false, err
	}
	kf, _, err := loadKeyFile(ctx, v.s, row, v.o.Floor)
	if err != nil {
		return false, stop()
	}
	for _, k := range v.ring.keys[id] {
		if !k.proven || k.dropped {
			continue
		}
		o, err := kf.UnlockWithVaultKey(&k.key)
		if err != nil {
			continue
		}
		o.Wipe()
		if bind.opens(id, &k.key) {
			return true, nil
		}
	}
	return false, nil
}

// stepAuthenticates reports, while S4-7 holds, whether step 1's pass of
// accepting the folder authenticates the key file of row, a parsed key file
// of the vault that would Lock against the anchors step 1 checks against,
// whose password slot F-076 did not refuse: the session authenticated it,
// as its authenticated header gives it (F-081), under the key that bind,
// step 1's binding over those anchors and the stored copies, binds to its
// key id, a key id those anchors record (keyBinding.opens), as
// plannedAnchors counts a file step 1's pass records (decision J39). Step
// 1's pass, rooted at the key the unlocker opens, which must be a current
// key's, then authenticates the file under that same key and records it,
// so setAsideFrom keeps it, and the plan leaves it out (the main Claude
// session's decision J53 of 2026-12-15, note
// j40-plan-lists-owner-current-key-file) [judgement: before M7 a vault has
// one key, so the unlocker's key is the file's; from M7, with two current
// keys, an unlocker that opens only the other key's files may leave such a
// file unauthenticated, neither the plan nor step 3 setting it aside, so
// that it may Lock after the acceptance, a case for M7's design of
// question Q32 (b)]. A file the session
// authenticated under another key, as one planted under a current key's id
// with a key of the planter's that an old password opened (decision J16),
// is not left out, nor is one while the binding is blind or a key-file pass
// of the session ran blind. This narrows nothing step 1 trusts: the
// binding is step 1's own, and the session's trust only names the file.
func (v *Vault) stepAuthenticates(row *keyRow, bind *keyBinding) bool {
	st := v.keys.files[row.sha]
	if v.blind || st == nil || st.auth == nil || st.auth.left != leftNone || st.auth.via == nil || st.auth.via.dropped {
		return false
	}
	id := st.auth.entry.KeyID
	if _, ok := bind.recorded[id]; !ok || bind.blind() {
		return false
	}
	return bind.opens(id, &st.auth.via.key)
}

// curKeyGenOf returns the current key generation that a records (F-221):
// the smallest key generation among its entries of keys not superseded, as
// keyPass.decide computes it.
func curKeyGenOf(a *state.Anchors) uint32 {
	sup := setOf(a.Superseded)
	var cur uint32
	first := true
	for _, e := range a.Entries {
		if sup[e.KeyID] {
			continue
		}
		if first || e.KeyGen < cur {
			cur, first = e.KeyGen, false
		}
	}
	return cur
}

// stopOf returns the Locked reason of a set-aside reason code.
func stopOf(code uint8) StopReason {
	switch code {
	case asideWeaker:
		return StopLockedWeakerSettings
	case asideOther:
		return StopLockedOtherBuild
	}
	return StopLockedNewKey
}

// presentKeySHAs returns the SHA-256 of each file of keys/ that the last
// reading read whole: parsed, of another build, or refused.
func (v *Vault) presentKeySHAs() map[[sha256.Size]byte]bool {
	m := map[[sha256.Size]byte]bool{}
	for i := range v.keys.rows {
		if r := &v.keys.rows[i]; !r.arriving() {
			m[r.sha] = true
		}
	}
	return m
}

// writeBackItems returns, for each current key, its newest recorded key
// file when it neither is in keys/ nor counts as present while it arrives
// (olderVault's rule, M2-D64), and the anchors entries whose file is gone
// from the folder or counts as missing (step 4).
func (v *Vault) writeBackItems(now time.Time, a *state.Anchors, present map[[sha256.Size]byte]bool, copies [][]byte) ([]WriteBackItem, map[[sha256.Size]byte]bool) {
	copied := map[[sha256.Size]byte]bool{}
	for _, c := range copies {
		copied[sha256.Sum256(c)] = true
	}
	sup := setOf(a.Superseded)
	first := v.ss.firstSeen()
	arriving := map[wire.ObjectID]bool{}
	atName := map[string]bool{}
	for i := range v.keys.rows {
		r := &v.keys.rows[i]
		atName[r.name] = true
		if r.arriving() && r.fits && now.Sub(time.Unix(0, first["keys/"+r.name])) < v.o.Limits.Grace {
			arriving[r.nameID] = true
		}
	}
	counts := func(e *state.KeyFileEntry) bool { return present[e.SHA256] || arriving[e.ObjectID()] }
	gone := map[[sha256.Size]byte]bool{}
	newest := map[[16]byte]*state.KeyFileEntry{}
	for i := range a.Entries {
		e := &a.Entries[i]
		if !counts(e) {
			gone[e.SHA256] = true
		}
		if sup[e.KeyID] {
			continue
		}
		if n := newest[e.KeyID]; n == nil || e.FileGen > n.FileGen || (e.FileGen == n.FileGen && bytes.Compare(e.SHA256[:], n.SHA256[:]) > 0) {
			newest[e.KeyID] = e
		}
	}
	var items []WriteBackItem
	for id, e := range newest {
		if counts(e) {
			continue
		}
		name := strings.TrimPrefix(format.KeyFilePath(e.FileGen, wire.ObjectID(e.ObjectID())), "keys/")
		items = append(items, WriteBackItem{KeyID: id, FileGen: e.FileGen, KeyFile: wire.ObjectID(e.ObjectID()), OtherName: atName[name], NoCopy: !copied[e.SHA256]})
	}
	slices.SortFunc(items, func(a, b WriteBackItem) int { return bytes.Compare(a.KeyID[:], b.KeyID[:]) })
	return items, gone
}

// planRows calls fn with each row of the seen set that is not gone, as
// planNow's full listing has just judged it (sub-step 8's judge), with
// first, the first-missing time the sentinel keeps for the row, or 0, and
// arriving: that time when the verdict found the row not delivered within
// Limits.Grace of it and does not count it, else 0.
func (v *Vault) planRows(fn func(r *seenRow, arriving, first int64)) {
	for b := range v.seen.shards {
		sh := &v.seen.shards[b]
		for i := range sh.rows {
			r := &sh.rows[i]
			if r.flags&rowGone != 0 {
				continue
			}
			first, arriving := v.sent.timeOf(byte(b), i), int64(0)
			if r.flags&rowCounts == 0 {
				arriving = first
			}
			fn(r, arriving, first)
		}
	}
}

// oldestDropped returns the rows accepting the folder drops (dropsRow), the
// oldest first, by the first-missing time the sentinel keeps for each, then
// by object id, at most planListCap of them, through the bounded selection
// with which the sentinel's judge makes Status's report-only list
// (verdictList): so AcceptPlan.Missing lists the oldest, as its doc says,
// where the first planListCap by object id were listed before (the main
// Claude session's decision J28 of 2026-12-15; finding missing-doc-order of
// the checks of the revision of sub-steps 11 and 12). A row that keeps no
// time, one past its shard's times (the plan's 5.7), takes the time at of
// the listing that judged it, as judge gives it. Each row's tag and
// sequence number come from the seen set in memory, as judge takes them,
// never from the seen entries of every dropped row (step7 prototype;
// findings per-row-maps-break-q3 and accept-holds-every-dropped-seen-entry).
func (v *Vault) oldestDropped(at int64) []SegmentRef {
	vl := newVerdictList(planListCap)
	v.planRows(func(r *seenRow, arriving, first int64) {
		if !dropsRow(r, arriving) {
			return
		}
		if first == 0 {
			first = at
		}
		vl.add(pick{first: first, ref: SegmentRef{Tag: v.seen.tag(r), Seq: r.seq, ObjectID: r.id}})
	})
	return vl.oldest()
}

// heldByTree reports whether the view lacks row r's versions while r is
// not delivered, were accepting the folder to keep it: the session's tree
// holds its records, merged, so the acceptance's rebuild could not read
// them again; or an earlier acceptance kept it and its rebuild could not
// read it again (rowHidden), its versions out of a view that the mark holds
// report-only only until a restart (the main Claude session's decision J49
// of 2026-12-15), that rebuild having listed its segment in accepted
// (listUnread; decision J59 of 2026-12-19), or, while S4-7 held, listed
// nothing, so that the acceptance that ends S4-7 lists its versions here
// (decisions J65 and J66 of 2026-12-19); or an Open that found accepted's
// HeldUnlisted mark while S4-7 held hid it, as a row its tree does not
// hold (relistAtOpen; decision J78 of 2026-12-26) [judgement: a hidden
// row counts as held, so a later acceptance lists its versions within its
// grace too, rather than keep the view report-only until it counts].
func heldByTree(r *seenRow) bool {
	return r.flags&rowUnmerged == 0 || r.flags&rowHidden != 0
}

// dropsRow reports whether accepting the folder drops row r, which
// planRows gives with arriving: a row the sentinel's last verdict counts
// toward report-only (rowCounts), a segment missing or not delivered for
// Limits.Grace since its first-missing time; or a row not delivered within
// its grace that the tree holds (heldByTree), which, kept, would leave its
// versions out of a view that is not report-only, listed nowhere, after a
// restart, so it is dropped and its versions listed in accepted (decision
// J49, finding j35-hidden-mark-lost-at-restart; its segment merges again
// if it comes back whole, decision J2). A row within its grace that the
// tree does not hold is kept, so its segment merges if it arrives whole
// (the accept-whole design's open item 8, which decision J49 narrows to
// such rows).
func dropsRow(r *seenRow, arriving int64) bool {
	return r.flags&rowCounts != 0 || arriving != 0 && heldByTree(r)
}

// droppedRows returns the rows of the seen set that accepting the folder
// drops (dropsRow), in ascending object id. The list, 16 bytes a row, is
// counted first and allocated once, so it never holds twice that while it
// grows (step7 prototype; finding per-row-maps-break-q3).
func (v *Vault) droppedRows() []wire.ObjectID {
	n := 0
	v.planRows(func(r *seenRow, arriving, _ int64) {
		if dropsRow(r, arriving) {
			n++
		}
	})
	out := make([]wire.ObjectID, 0, n)
	v.planRows(func(r *seenRow, arriving, _ int64) {
		if dropsRow(r, arriving) {
			out = append(out, r.id)
		}
	})
	slices.SortFunc(out, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// stillArriving counts the seen rows the sentinel's last verdict found
// not delivered and does not count yet, within Limits.Grace of their
// first-missing time, which the acceptance keeps, those the tree holds
// being dropped (dropsRow; decision J49), and returns when the first of
// their graces ends.
func (v *Vault) stillArriving() (n int, until time.Time) {
	var first int64
	v.planRows(func(r *seenRow, arriving, _ int64) {
		if arriving == 0 || dropsRow(r, arriving) {
			return
		}
		n++
		if first == 0 || arriving < first {
			first = arriving
		}
	})
	if n > 0 {
		until = time.Unix(0, first).Add(v.o.Limits.Grace).UTC()
	}
	return n, until
}

// planDigest is the SHA-256 of a canonical encoding of the plan's facts and
// of every item behind its cut lists: the vault id, the marks, each dropped
// row, each key file to set aside with its reason, each set-aside entry
// that left, each entry gone, each write-back item, each damaged file, and
// the nodes listed with the count of the other versions. The nodes behind
// that count come from the facts files of the dropped rows, which are
// written once (M2R-9), so the dropped rows cover them (step7 prototype;
// finding per-row-maps-break-q3) [judgement].
func planDigest(vault [16]byte, pl *planned) [32]byte {
	h := sha256.New()
	var b [8]byte
	u64 := func(x uint64) { binary.BigEndian.PutUint64(b[:], x); h.Write(b[:]) }
	h.Write([]byte("cloudcrypt accept plan 1\x00"))
	h.Write(vault[:])
	p := &pl.plan
	u64(p.Marks.MarkFileGen)
	u64(uint64(p.Marks.MarkKeyGen))
	u64(p.Marks.FolderFileGen)
	u64(uint64(p.Marks.FolderKeyGen))
	u64(uint64(len(pl.dropped)))
	for _, id := range pl.dropped {
		h.Write(id[:])
	}
	shas := func(m map[[sha256.Size]byte]bool) {
		keys := make([][sha256.Size]byte, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
		u64(uint64(len(keys)))
		for _, k := range keys {
			h.Write(k[:])
		}
	}
	asideKeys := map[[sha256.Size]byte]bool{}
	for k := range pl.aside {
		asideKeys[k] = true
	}
	shas(asideKeys)
	for _, k := range sortedSHAs(asideKeys) {
		h.Write([]byte{pl.aside[k]})
	}
	u64(uint64(pl.lockCount))
	shas(pl.left)
	shas(pl.gone)
	u64(uint64(len(p.WriteBack)))
	for _, w := range p.WriteBack {
		h.Write(w.KeyID[:])
		u64(w.FileGen)
		h.Write(w.KeyFile[:])
		h.Write([]byte{boolByte(w.OtherName), boolByte(w.NoCopy)})
	}
	u64(uint64(len(p.Damaged)))
	for _, d := range p.Damaged {
		h.Write([]byte(d.Name))
		h.Write([]byte{0, boolByte(d.Newer)})
	}
	u64(uint64(len(p.Nodes)))
	for _, n := range p.Nodes {
		h.Write(n[:])
	}
	u64(uint64(p.NodesMore))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func sortedSHAs(m map[[sha256.Size]byte]bool) [][sha256.Size]byte {
	keys := make([][sha256.Size]byte, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	return keys
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// noteLoad notes, once, that an acceptance's own load of the durable state
// file name gave err (sessionState.note): a file damaged in both copies or
// of a newer schema starts S4-7 then, and the stop is the session's at once
// (noteStateBad), so the plan lists it and Status shows it (finding
// keyfiles-damage-found-by-accept). Any other error stops the call.
func (v *Vault) noteLoad(name string, err error) error {
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, state.ErrDamaged) && !errors.Is(err, state.ErrNewer):
		return failed(fmt.Errorf("engine: loading %s of this device's state: %w", name, err), true)
	case slices.Contains(v.ss.damaged, name), slices.Contains(v.ss.newer, name):
		return nil
	}
	if err := v.ss.note(name, true, err); err != nil {
		return err
	}
	if name == "anchors" && errors.Is(err, state.ErrDamaged) {
		v.ss.anchorsLost = true
	}
	// accepted's HeldUnlisted mark cannot be read now, so it is taken as set
	// (sessionState.heldUnlisted; the main Claude session's decision J78 of
	// 2026-12-26).
	if name == "accepted" {
		v.ss.heldUnlisted = true
	}
	v.noteStateBad(false)
	return nil
}

// keyStateFiles are the durable files the key half of step 7 rebuilds
// (keyStateRebuild); the rest of step 7 rebuilds the others
// (rebuildRest, resetSeen, acceptedList).
var keyStateFiles = []string{"anchors", "keyfiles"}

// stateRefusal refuses an acceptance before step 1 when this device's state
// holds what accepting cannot rebuild: a durable file of a newer schema,
// which only a newer build reads and this build never writes (design 6.1;
// the accept-whole design's open item 3), with an error wrapping
// state.ErrNewer; and a damaged file step 7 has no row for, which none is
// expected to be. Every damaged durable file of the plan's 4.8 step 7 is
// rebuilt (step7 prototype).
func (v *Vault) stateRefusal() error {
	var newer []string
	for _, n := range v.ss.newer {
		if !rebuildableState(n) {
			newer = append(newer, n)
		}
	}
	if len(newer) > 0 {
		return fmt.Errorf("engine: accepting the folder: %s of this device's state needs a newer CloudCrypt: %w", strings.Join(newer, ", "), state.ErrNewer)
	}
	if d := v.damageOf(); len(d.unknown) > 0 {
		return fmt.Errorf("engine: accepting the folder cannot rebuild %s of this device's state: %w", strings.Join(d.unknown, ", "), state.ErrDamaged)
	}
	return nil
}

// rebuildableState reports whether the state file name is a rebuildable
// one, which S4-7 does not guard: timers, sentinel/xx, and sub-step 9's
// cache and history file, which a session never writes while they are of
// a newer schema (loadCache, openHistory; ported onto sub-step 9).
func rebuildableState(name string) bool {
	return name == "timers" || strings.HasPrefix(name, "sentinel/") || name == cacheFile || name == historyFile
}

// AcceptFolder accepts the folder as plan p showed it (design 7.7; the
// slice 4 plan's 4.8; F-226), with a fresh unlock u, in the plan's order:
// step 0 refuses a saved key (ErrFreshUnlock), plans again (ErrOtherVault,
// ErrPlanChanged), and refuses state it cannot rebuild (stateRefusal);
// step 1 authenticates u as Open does, against anchors as last saved, or
// seeded from the stored copies when anchors must be rebuilt, under the
// binding of a key id to its key as built (acceptUnlock); steps 3 to 6 are
// computed and checked before anything is written; then step 2 writes back
// the current keys' newest key files (ErrWriteBack, nothing else changed),
// and state is saved in the order of the plan's 3.5: when anchors or
// keyfiles must be rebuilt (S4-7), the key half of step 7 rebuilds both
// before anything else is saved (keyStateRebuild); the rest of step 7
// rebuilds the other durable files that loaded damaged: accepted with step
// 5's list, seen/xx and seen/tags with step 6's reset (resetSeen), then
// own, refused and the manifest (rebuildRest). Step 6 begins by publishing
// a placeholder and letting go of the tree from before the acceptance
// (unpublishTree; layout LR-13), so an error from then on leaves the
// placeholder and no tree, the rebuild due at the next refresh with no wait
// (the main Claude session's decision J34 of 2026-12-15). The sentinel's
// verdict is then judged again over the rows kept (rejudge; decision J18),
// so no view published after it is report-only for a dropped row. Then
// step 6's rebuild of the tree from the rows kept (rebuildInSession, with
// no wait; decision J31), which lists in accepted each row the tree from
// before the acceptance held that it cannot read, as a segment of unknown
// versions, and saves the list before it publishes its view (listUnread;
// the main Claude session's decision J59 of 2026-12-19), but lists and
// saves nothing while S4-7 holds, as when accepted itself loads damaged
// then, each such row keeping J35's mark until the acceptance that ends
// S4-7 drops it and lists its versions (decisions J65 and J66 of
// 2026-12-19); a rebuild that fails, or whose listing fails, gives its
// error, what was saved staying, and the placeholder stays the view until
// a refresh rebuilds. Step 5's save carries accepted's HeldUnlisted mark
// whenever the tree from before the acceptance holds a row, or a row is
// hidden, and is made for the mark alone when the acceptance adds nothing
// to the list, so that the mark is on disk before the seen set changes;
// the rebuild's listing clears it, and an Open after a Close, the end of
// the caller's context or a crash before that lists each row its tree does
// not hold (relistAtOpen; the main Claude session's decision J78 of
// 2026-12-26). A failed save that would only have cleared the mark leaves
// the rebuilt view published, and is given once the closing key-file pass
// has run (errHeldMarkKept). Last, the
// session's own key-file pass on the anchors accepted (refreshKeys), after
// the rebuild (decision J34).
//
// Once step 5 has saved the accepted list, or found nothing to add to it,
// AcceptFolder gives that list, filled, with what the rebuild then listed
// (decision J59), together with any later error, such as a failed write of
// step 6 or 7, a failed rebuild or a failed closing key-file pass: the
// list is saved, so PendingAccepted gives the same list, after a restart
// too, and the caller need not ask it. An error before that comes with an
// empty result, nothing having been listed (the main Claude session's
// decision J38 of 2026-12-15; notes error-after-commit-hides-result and
// accept-failed-rebuild-empty-result).
func (v *Vault) AcceptFolder(ctx context.Context, u Unlocker, p AcceptPlan) (res AcceptResult, err error) {
	if err := u.check(); err != nil {
		return AcceptResult{}, err
	}
	if u.VaultKey != nil {
		return AcceptResult{}, ErrFreshUnlock
	}
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return AcceptResult{}, ErrClosed
	}
	defer func() { v.noteFailure(err) }()
	if err := ctx.Err(); err != nil {
		return AcceptResult{}, err
	}
	switch {
	case u.VaultID != ([16]byte{}) && u.VaultID != v.vaultID:
		return AcceptResult{}, errUnlockOtherVault
	case u.RecoveryKey != nil && !u.RecoveryKey.BelongsTo(v.vaultID):
		return AcceptResult{}, format.ErrRecoveryKeyOtherVault
	}
	live, stop := v.living(ctx)
	defer stop()
	// Step 0.
	pl, err := v.planNow(live)
	if err != nil {
		return AcceptResult{}, err
	}
	if pl.otherVault {
		return AcceptResult{}, ErrOtherVault
	}
	if pl.plan.Digest != p.Digest {
		return AcceptResult{}, ErrPlanChanged
	}
	if err := v.stateRefusal(); err != nil {
		return AcceptResult{}, err
	}
	// Step 1.
	now := v.o.Clock.Now()
	ap, err := v.acceptUnlock(ctx, live, u, now, pl.copies)
	if err != nil {
		return AcceptResult{}, err
	}
	// The pass's ring is its own: it is wiped as AcceptFolder returns, and
	// on success u's key joins the session's ring, as at a successful Unlock.
	defer func() { ap.ring.wipe(); ap.key.Wipe() }()
	pass := ap.res
	rebuild := v.ss.durableBad
	// What step 7 rebuilds beyond its key half, and the facts files it reads
	// again for it (step7 prototype).
	dmg := v.damageOf()
	if err := v.notePresent(dmg); err != nil {
		return AcceptResult{}, err
	}
	cands, err := v.factsCands(dmg)
	if err != nil {
		return AcceptResult{}, err
	}
	copies := v.copyNames()
	// Steps 3 and 4, computed from the pass, then checked.
	a := cloneAnchors(pass.anchors)
	if ap.seeded {
		a = rebuiltAnchors(a, ap.ks, pass, now)
	}
	keep, aside, err := v.setAsideFrom(ap, pl, now)
	if err != nil {
		return AcceptResult{}, err
	}
	a.SetAside = append(keep, aside...)
	for i := range a.Entries {
		if pl.gone[a.Entries[i].SHA256] {
			a.Entries[i].AcceptedGone = true
		}
	}
	// Step 5's list, computed before anything is written.
	acc, err := v.acceptedList(live, pl.dropped, now, dmg, cands, copies)
	if err != nil {
		return AcceptResult{}, err
	}
	// Step 2: the write-back, before any state write. From here on what was
	// written stays, and the next Open repairs a crash between two writes
	// (the plan's 3.5).
	written, err := v.writeBack(live, now, pass, pl.copies)
	if err != nil {
		return AcceptResult{}, err
	}
	for i := range a.Entries {
		if written[a.Entries[i].SHA256] {
			a.Entries[i].AcceptedGone = false
		}
	}
	marks(a, setOf(a.Superseded), v.presentAfter(written))
	// Persist (the plan's 3.5): keyfiles copies, then anchors. The session's
	// own key session is the one told what keyfiles now holds, so its next
	// pass gathers no copy twice (finding accept-new-key-wedges-session).
	if rebuild {
		// After an acceptance in a session where S4-7 held, the session goes
		// on with step 1's key session and ring alone, and its own ring is
		// wiped as AcceptFolder returns, so nothing that a pass of the
		// session trusted while anchors was lost, or keyfiles could not
		// check, is recorded by its next pass or given for the keychain
		// (step7 prototype; finding s4-7-carry-reachable-before-m7). The
		// swap comes before the rebuild's saves, so the key session that
		// goes on is the one told what keyfiles holds.
		v.keys, v.ring, ap.ring = ap.ks, ap.ring, v.ring
		// The copy of the ring that Read and MatchContent use (readRing) is
		// taken again from the ring that goes on, and the old ring's copy
		// wiped, at the swap: keyRing.order numbers each ring's keys from
		// 1, so the two rings can share a fingerprint, and publishReadRing
		// would then keep the old ring's copy (ported onto sub-step 10).
		v.rorder = nil
		v.publishReadRing()
		if err := v.keyStateRebuild(live, a, pl.copies); err != nil {
			return AcceptResult{}, err
		}
	} else {
		pass.anchors, pass.anchorsChanged = a, true
		if err := v.saveKeys(pass); err != nil {
			return AcceptResult{}, err
		}
	}
	v.anchors = a
	v.ring.root(ap.keyID, &ap.key)
	// keyfiles' copies, up to about 10 MiB (the plan's 5.5), are held only
	// while they are used (its 2.5), not through the tree's rebuild: the
	// plan's, and step 1's pass result, whose undo holds the pass, with the
	// copies and the bytes of the key file u opened, and which the deferred
	// wipe would otherwise keep reachable through ap until AcceptFolder
	// returns (the main Claude session's decision J37 of 2026-12-15,
	// finding keyfiles-copies-held-through-rebuild).
	pl.copies = nil
	ap.res, pass = nil, nil
	// accepted, two copies, before the seen set changes; written when this
	// acceptance adds to it [judgement: no empty durable file], when it
	// loaded damaged, which step 7 rebuilds from this acceptance's entries
	// alone (the plan's 4.8 steps 5 and 7), or when it sets the HeldUnlisted
	// mark: the tree from before the acceptance holds a row, or a row is
	// hidden (heldRow), which the rebuild of step 6 may not read, so the
	// mark is on disk before the seen set changes, and an Open after a quit,
	// a cancel or a crash before the rebuild has listed such rows lists
	// each row it cannot read (relistAtOpen). The mark is set early and
	// cleared late: only a save that lists the rows a rebuild during the
	// session could not read, held or hidden, clears it (listUnread), or the
	// next Open's (relistAtOpen; the main Claude session's decisions J78 and
	// J79 of 2026-12-26).
	anyHeld := v.anyHeld()
	mark := anyHeld && !acc.HeldUnlisted
	acc.HeldUnlisted = acc.HeldUnlisted || anyHeld
	if acc.added || dmg.accepted || mark {
		if err := v.ss.dir.SaveAccepted(&acc.Accepted); err != nil {
			return AcceptResult{}, failed(fmt.Errorf("engine: saving accepted: %w", err), false)
		}
	}
	v.ss.heldUnlisted = acc.HeldUnlisted
	// From here on, the list is saved, and an error comes with it, as
	// PendingAccepted gives it (the main Claude session's decision J38 of
	// 2026-12-15).
	// Step 6 lets go of the tree first (the plan's 3.4, "Unpublish first",
	// and 4.8 step 6; layout LR-13): the placeholder is published, and the
	// session holds no tree from before the acceptance, which holds the
	// records of the rows the seen reset drops, so an error from here on
	// leaves the placeholder, no cache is written over that tree, and the
	// next refresh rebuilds at once (unpublishTree; the main Claude
	// session's decision J34 of 2026-12-15, findings
	// failed-accept-keeps-dropped-tree and
	// accept-error-after-seen-reset-keeps-dropped-versions).
	v.unpublishTree()
	// The rows that tree held are marked, so that the rebuild lists each it
	// cannot read in accepted before it publishes its view (listUnread; the
	// main Claude session's decision J59 of 2026-12-19) and leaves it
	// hidden, holding the session's views report-only until it is read
	// again or a later acceptance drops it (markHeld; decision J35). Those
	// not delivered when the plan was made are among the rows dropped
	// (droppedRows; decision J49); a row the plan found delivered may still
	// be one the rebuild cannot read, as when a writer changed its bytes
	// and kept its size and time, which the listing takes unread (F-222;
	// finding j49-same-size-time-change-hidden-lost-at-restart), or when it
	// became unreadable between the plan and the rebuild.
	held := v.markHeld()
	// The seen reset, with the damaged seen/xx files and seen/tags of step
	// 7, then seen/tags.
	if err := v.resetSeen(live, pl.dropped, acc, dmg, cands, copies); err != nil {
		return resultOf(&acc.Accepted), err
	}
	cands = nil
	// The rest of step 7: own, refused, then the manifest; S4-7 ends.
	if rebuild {
		if err := v.rebuildRest(dmg); err != nil {
			return resultOf(&acc.Accepted), err
		}
	}
	// The sentinel's verdict of step 0's listing is judged again over the
	// rows kept before any view is published from them, so the views and
	// Status no longer show report-only for the rows the acceptance dropped
	// (rejudge; the main Claude session's decision J18 of 2026-12-15).
	v.rejudge(now)
	// Until the rebuild has shown which rows the tree held it cannot read,
	// the views it publishes are report-only, as a listing's provisional
	// verdict makes them, the verdict being judged again after it
	// (decision J35).
	if held && v.sent != nil {
		v.sent.provisional = true
		v.provisional.Store(true)
	}
	// The result is made once, and the list in state's form dropped, before
	// the tree is rebuilt (finding accept-memory-past-q3).
	result := resultOf(&acc.Accepted)
	acc = nil
	// The tree is rebuilt from the rows kept, the rows step 7 restored
	// among them, as a rebuild during the session is, with no wait
	// (rebuildInSession; the plan's 3.4, "Unpublish first", and 4.8 step 6;
	// the main Claude session's decision J31 of 2026-12-15): the
	// placeholder, Rebuilding and report-only, was published as step 6
	// began, and the session let go of the old tree then (unpublishTree;
	// decisions G19 and J34), so the old and the new tree are never held
	// together (layout LR-13); the rebuild goes into a new generation of the
	// history file, the old one staying open for the views still held; the
	// rows it cannot read stay unmerged, since Vault.rebuild marks each row
	// unmerged before it reads it, a dependency of this step on sub-step
	// 9's rebuild (decision J20), their shard folders listed again, and the
	// next listing is full (decision G5), so a later refresh merges them
	// once they are delivered; those of them whose records the tree from
	// before the acceptance held are listed in accepted, each as a segment
	// of unknown versions, the list saved before the rebuilt view is
	// published (listUnread; decision J59), unless S4-7 holds, as when the
	// rest of step 7 did not end it or accepted loads damaged now, which
	// lists and saves nothing (decisions J65 and J66), and hidden
	// (rowHidden; decision J35); the rebuilt view's release state is
	// settled before it is published (decision G1), report-only while any
	// row is held; and the next write of the cache is forced. What that
	// listing adds joins the result, as the list saved holds it (decision
	// J38). A rebuild that fails, or whose listing cannot load accepted for
	// another reason than damage or a newer schema, or cannot save it, gives
	// its error,
	// what the acceptance saved staying, and leaves the placeholder, which
	// shows no version the acceptance dropped; the next refresh tries again,
	// at once after the end of the context, a failed listing or another
	// error, and once Limits.FullListing has passed after a failure of the
	// history file (decisions G6, G26 and J59), its rebuild listing and
	// hiding the held rows it cannot read.
	_, listed, err := v.rebuildInSession(live, now, false)
	// A failed save that would only have cleared the HeldUnlisted mark left
	// the rebuilt view published; the acceptance goes on, and gives that
	// error once its closing pass has run (errHeldMarkKept; decision J78).
	var kept error
	if errors.Is(err, errHeldMarkKept) {
		kept, err = err, nil
	}
	if err != nil {
		return result, err
	}
	result.Unknown = append(result.Unknown, listed.Unknown...)
	result.Incomplete = result.Incomplete || listed.Incomplete
	// The verdict is judged again with the rows the rebuild left hidden:
	// while any is, the view stays report-only and Status names each; else
	// the rebuilt view is published again, not report-only for them
	// (decision J35).
	v.rejudge(now)
	v.republish()
	// The session's own key-file pass, on the anchors accepted, gives the
	// facts Status reports (Locked, an older vault, the set-aside list). It
	// comes after the rebuild, so a pass that fails, as when keys/ cannot be
	// listed now, leaves the rebuilt tree, and the next refresh's pass gives
	// those facts (decision J34).
	if _, err := v.refreshKeys(live, now); err != nil {
		return result, err
	}
	return result, kept
}

// acceptPass is step 1's result: the pass, on a key session and a ring of
// its own, the key u opened, and its id; seeded says the pass began with
// anchors seeded from the stored copies, anchors being lost.
type acceptPass struct {
	res    *passResult
	ks     *keySession
	ring   *keyRing
	keyID  [16]byte
	key    seal.Key
	seeded bool
}

// storedAnchors returns the anchors step 1 checks the unlocker against
// (finding step1-anchors-not-as-saved): the session's while no durable
// file is damaged or newer, every pass's anchors being saved before it is
// the session's; else anchors as last saved, loaded now, whatever Open
// loaded and whenever S4-7 began; and when anchors must be rebuilt (M2R-25),
// anchors seeded from the keyfiles copies, each copy's entry taken from its
// header, which is trusted local state that may only refuse (design 6.4),
// so that the copies bind their key ids before the unlocker is tried (the
// note of 2026-12-14 beside the plan's 4.8 step 1; finding
// step1-binding-before-seeding). With keyfiles lost too, the seeded anchors
// record nothing.
func (v *Vault) storedAnchors(copies [][]byte) (a *state.Anchors, seeded bool, err error) {
	if !v.ss.durableBad {
		return v.anchors, false, nil
	}
	if !v.ss.anchorsLost {
		loaded, err := v.ss.dir.LoadAnchors()
		if err == nil {
			if loaded == nil {
				loaded = &state.Anchors{}
			}
			return loaded, false, nil
		}
		if err := v.noteLoad("anchors", err); err != nil {
			return nil, false, err
		}
		if !v.ss.anchorsLost {
			return nil, false, fmt.Errorf("engine: loading anchors: %w", err)
		}
	}
	return seededAnchors(v.vaultID, copies, v.o.Floor), true, nil
}

// plannedAnchors returns the anchors over which the plan computes step 2's
// write-back and step 4's entries gone while anchors must be rebuilt: those
// seeded from the stored copies, as step 1 seeds them (seededAnchors;
// decision J19), with the entry of each key file of keys/ that the session
// authenticated, as its authenticated header gives it (F-081), under the
// key that the copies bind to its key id (keyBinding.opens), a key id the
// copies record: such a file is one step 1's pass records, which step 2
// then counts, so the plan's newest key file of each key is step 2's, as
// when the owner's password change, made on another device, is only in
// keys/ (finding j19-plan-shows-write-back-step2-skips of the review of
// sub-step 11's gaps; the main Claude session's decision J39 of
// 2026-12-15). A file the session authenticated under another key, as one
// planted under a key id with a key of the planter's that an old password
// opened (decision J16's case), is not added, the binding refusing that key,
// nor one the session leaves recorded nowhere [judgement: step 1's pass,
// under the binding, would record neither]. The binding parses the copies
// only, so no key file is read.
func (v *Vault) plannedAnchors(ctx context.Context, copies [][]byte) *state.Anchors {
	a := seededAnchors(v.vaultID, copies, v.o.Floor)
	bind := newKeyBinding(ctx, v.s, v.o.Floor, a, v.keys.rows, copies, nil, v.ss.durableBad)
	have := map[[sha256.Size]byte]bool{}
	for _, e := range a.Entries {
		have[e.SHA256] = true
	}
	for i := range v.keys.rows {
		r := &v.keys.rows[i]
		if r.arriving() || r.class != keyParsed || have[r.sha] {
			continue
		}
		st := v.keys.files[r.sha]
		if st == nil || st.auth == nil || st.auth.left != leftNone || st.auth.via == nil || st.auth.via.dropped {
			continue
		}
		id := st.auth.entry.KeyID
		if _, ok := bind.recorded[id]; !ok || !bind.opens(id, &st.auth.via.key) {
			continue
		}
		have[r.sha] = true
		a.Entries = append(a.Entries, st.auth.entry)
	}
	return a
}

// seededAnchors returns anchors of vault seeded from the keyfiles copies,
// one entry each, taken from its header, a copy that does not parse or is of
// another vault left out: what step 1 checks the unlocker against when
// anchors must be rebuilt (storedAnchors), and what the plan's anchors start
// from then (plannedAnchors; decisions J19 and J39). With no copies, it
// records nothing.
func seededAnchors(vault [16]byte, copies [][]byte, floor seal.Floor) *state.Anchors {
	a := &state.Anchors{VaultID: vault}
	for _, c := range copies {
		kf, err := format.ParseKeyFile(c, floor)
		if err != nil || kf.Unverified.VaultID != vault {
			continue
		}
		h := &kf.Unverified
		a.Entries = append(a.Entries, state.KeyFileEntry{SHA256: sha256.Sum256(c), FileGen: h.FileGen, KeyID: h.KeyID, KeyGen: h.KeyGen, MinWriter: h.MinWriter})
	}
	return a
}

// acceptUnlock is step 1, as Open runs it, never as the session holds its
// keys: u is tried on the key files of keys/ of the vault, then on the
// stored copies of the current keys' key files that keys/ does not hold,
// under the binding of a key id to its key as built (keyBinding,
// opener.unlockOwn), against the anchors step 1 checks against
// (storedAnchors), with no key of the session; then a key-file pass runs on
// a key session and a ring of its own, rooted at u's key alone, as at Open
// (opener.start), so that nothing the session trusted, a saved key or what
// a blind pass took, is recorded by accepting. u must open a key file of a
// key current after the pass. It refuses with ErrUncheckable when the
// session's own pass ran blind, until the vault is opened again (finding
// blind-refusal-sticky), and when the binding is blind, S4-7 holding while
// no recorded key file of a current key can be read: accepting never
// records what such a pass trusts (the note of 2026-12-14 beside the plan's
// 4.8 step 1). When the stored anchors record nothing, as with anchors and
// keyfiles both lost, there is nothing to check against, and u is checked
// as at a first Open (design 13.1 item 7's residual; the main Claude
// session's decision J7 of 2026-12-15). When anchors must be rebuilt, a
// stored copy that the pass did not authenticate, whose header key
// generation is above that of every key file the pass authenticated, gives
// ErrStaleKey (M2R-5; F-226).
func (v *Vault) acceptUnlock(ctx, live context.Context, u Unlocker, now time.Time, copies [][]byte) (*acceptPass, error) {
	if v.blind {
		return nil, fmt.Errorf("%w: a key-file pass of this session could not check its keys; close and open the vault again, then accept", ErrUncheckable)
	}
	stored, seeded, err := v.storedAnchors(copies)
	if err != nil {
		return nil, err
	}
	rows := v.keys.rows
	bind := newKeyBinding(live, v.s, v.o.Floor, stored, rows, copies, nil, v.ss.durableBad)
	if len(stored.Entries) > 0 && bind.blind() {
		return nil, fmt.Errorf("%w: no key file of a current key that this device records can be read; put it back in keys/, or remove this device's state of the vault", ErrUncheckable)
	}
	op := &opener{ctx: live, life: v.life, s: v.s, u: &u, o: &v.o, now: now, rows: rows, over: v.keys.over, bind: bind, first: map[[sha256.Size]byte]bool{}}
	for _, sums := range currentRecorded(stored) {
		for _, sum := range sums {
			op.first[sum] = true
		}
	}
	opened, sum, err := op.unlockOwn(&sessionState{anchors: stored, keyFiles: &state.KeyFiles{Files: copies}}, v.vaultID)
	if err != nil {
		if errors.Is(err, ErrStaleKey) {
			return nil, err
		}
		if op.arriving(rows, v.vaultID, v.ss.timers, stored) {
			return nil, waiting(errKeyFileArriving)
		}
		if u.RecoveryKey != nil && errors.Is(err, format.ErrRecoveryKeyOtherVault) {
			_, err = format.UnlockWithPassword(nil, nil)
		}
		return nil, err
	}
	ap := &acceptPass{keyID: opened.Header.KeyID, key: opened.VaultKey, ring: newKeyRing(), seeded: seeded}
	ap.ring.root(ap.keyID, &opened.VaultKey)
	opened.Wipe()
	ap.ks = newKeySession(v.vaultID, ap.keyID, rows, v.keys.over, now, v.o.Limits.FullListing, copies)
	switch {
	case u.Password != nil:
		ap.ks.pwOpened[sum] = true
	case u.RecoveryKey != nil:
		ap.ks.recOpened[sum] = true
	}
	p := &keyPass{
		ctx: ctx, s: v.s, floor: v.o.Floor, now: now, grace: v.o.Limits.Grace,
		ks: ap.ks, ring: ap.ring, anchors: stored, copies: copies, pinned: map[[sha256.Size]byte][]byte{sum: op.opened},
		firstSeen: v.ss.firstSeen(), rk: u.RecoveryKey, given: setOf([][16]byte{ap.keyID}), noCopies: v.ss.durableBad,
		budget: v.o.keyBudget(), countPass: v.o.countPass, stop: func() error { return v.ended(ctx) },
	}
	res, err := p.run()
	if err == nil && (res.blind || !res.current[ap.keyID]) {
		err = ErrStaleKey
	}
	if err == nil && v.ss.anchorsLost {
		err = m2r5(ap.ks, copies, v.o.Floor)
	}
	if err != nil {
		var pu passUndone
		if errors.As(err, &pu) {
			err = pu.error
		}
		ap.ring.wipe()
		ap.key.Wipe()
		return nil, err
	}
	ap.res = res
	return ap, nil
}

// unlockRecordedFirst is unlockOwn's order for step 1 of accepting the
// folder, which F-077's last sentence suggests (finding
// junk-blocks-password-at-accept of the checks of the revision of sub-steps
// 11 and 12; the main Claude session's decision J21 of 2026-12-15, and the
// note of that date beside F-077): u is tried first on the key files of
// keys/ of the current keys that this device records (opener.first), in
// F-077's order and, for a password, within F-077's caps; then on this
// device's stored copies of its current keys' key files that are not in
// keys/, within their own caps (unlockStored); then on the other key files
// of keys/, in F-077's order, within what the first tries left of the caps.
// So key files planted at higher fileGens no longer use up a password's
// tries before the device's own key file is tried. Only the order changes:
// a file opens and counts as at unlockOwn, under the binding as built, and
// it returns, as unlockOwn does, the first file that opens of a key that
// stale does not report, or else the first key file of a stale key that u
// opened, with its bytes in opener.opened; when none opens, an error of a
// file u was tried on, as unlockOwn gives it. Open and Unlock keep F-077's
// order as written [judgement: the decision names step 1 only].
func (op *opener) unlockRecordedFirst(ss *sessionState, vault [16]byte, stale func(id [16]byte) bool) (*format.OpenedKeyFile, [sha256.Size]byte, error) {
	var none [sha256.Size]byte
	budget := &tryBudget{}
	recorded := func(r *keyRow) bool { return op.first[r.sha] }
	other := func(r *keyRow) bool { return !op.first[r.sha] }
	// held is the first file that opened of a stale key, with its SHA-256
	// and bytes.
	var held *format.OpenedKeyFile
	var heldSum [sha256.Size]byte
	var heldBytes []byte
	done := func(o *format.OpenedKeyFile, sum [sha256.Size]byte) bool {
		switch {
		case o == nil:
			return false
		case !stale(o.Header.KeyID):
			if held != nil {
				held.Wipe()
			}
			return true
		case held == nil:
			held, heldSum, heldBytes = o, sum, op.opened
		default:
			o.Wipe()
		}
		return false
	}
	stopped := func() error {
		err := op.stopped()
		if err != nil && held != nil {
			held.Wipe()
		}
		return err
	}
	o, sum, err := op.unlockPresentOf(vault, budget, stale, recorded)
	if done(o, sum) {
		return o, sum, nil
	}
	if serr := stopped(); serr != nil {
		return nil, none, serr
	}
	presentErr := err
	if held != nil {
		presentErr = ErrStaleKey
	}
	o, sum, serr := op.unlockStored(ss, presentErr)
	if serr == nil {
		if held != nil {
			held.Wipe()
		}
		return o, sum, nil
	}
	if serr := stopped(); serr != nil {
		return nil, none, serr
	}
	o, sum, oerr := op.unlockPresentOf(vault, budget, stale, other)
	if done(o, sum) {
		return o, sum, nil
	}
	if held != nil {
		op.opened = heldBytes
		return held, heldSum, nil
	}
	// No file opened: the error of a file u was tried on, as unlockOwn
	// gives it, before one that no file's vault id matched.
	for _, e := range []error{oerr, serr, err} {
		if e != nil && !errors.Is(e, format.ErrRecoveryKeyOtherVault) && !errors.Is(e, ErrStaleKey) {
			return nil, none, e
		}
	}
	return nil, none, oerr
}

// m2r5 is M2R-5's check when anchors must be rebuilt (F-226): a stored copy
// that step 1's pass did not authenticate, under any key the unlocker
// yields, whose header key generation is above that of every key file the
// pass authenticated, gives ErrStaleKey, so an old password or old recovery
// key cannot make an older key current once anchors is lost.
func m2r5(ks *keySession, copies [][]byte, floor seal.Floor) error {
	var top uint32
	for _, st := range ks.files {
		if st.auth != nil {
			top = max(top, st.auth.entry.KeyGen)
		}
	}
	for _, c := range copies {
		if ks.authenticated(sha256.Sum256(c)) {
			continue
		}
		kf, err := format.ParseKeyFile(c, floor)
		if err == nil && kf.Unverified.KeyGen > top {
			return ErrStaleKey
		}
	}
	return nil
}

// rebuiltAnchors returns the anchors the key half of step 7 rebuilds from
// the pass of step 1 that began with anchors seeded from the stored copies
// (design 7.7's table, the anchors row: "each authenticated again"): each
// seeded entry the pass authenticated again, as its authenticated header
// gives it (F-081), the others dropped; the pass's new entries; the
// superseded keys the pass found; the retirements the current keys'
// entries list (F-214); and marks over what is left (design 7.1).
func rebuiltAnchors(a *state.Anchors, ks *keySession, pass *passResult, now time.Time) *state.Anchors {
	out := cloneAnchors(a)
	out.Entries = out.Entries[:0]
	for _, e := range a.Entries {
		st := ks.files[e.SHA256]
		if st == nil || st.auth == nil {
			continue
		}
		ne := st.auth.entry
		ne.FirstAuthenticated = e.FirstAuthenticated
		if ne.FirstAuthenticated == 0 {
			ne.FirstAuthenticated = now.UnixNano()
		}
		ne.AcceptedGone = e.AcceptedGone
		out.Entries = append(out.Entries, ne)
	}
	sup := setOf(out.Superseded)
	cur := map[[16]byte]bool{}
	for _, e := range out.Entries {
		if !sup[e.KeyID] {
			cur[e.KeyID] = true
		}
	}
	retired := setOf(out.Retired)
	for i := range out.Entries {
		e := &out.Entries[i]
		if !cur[e.KeyID] {
			continue
		}
		for _, id := range idsOf(e) {
			if !cur[id] && !retired[id] {
				retired[id] = true
				out.Retired = append(out.Retired, id)
			}
		}
	}
	return out
}

// keyStateRebuild is the key half of step 7 (design 7.7's table; the plan's
// 4.8 step 7 and its keyfiles row), when anchors or keyfiles must be
// rebuilt: keyfiles is saved holding exactly a copy of each key file anchors
// a records, from the copies kept or else from keys/, a file found in
// neither being lost (the table's keyfiles row); then a. Both then leave the
// damaged list, S4-7 ends when nothing else is damaged or newer, and
// KeyForKeychain gives a key again after the next pass (anchorsLost). When
// S4-7 ends here, the session takes it at once, as the rest of step 7 does
// (endStop): Status and the view no longer show the stop, and the next
// listing is full, so that an acceptance that stops before the rest of step
// 7, as at a failed save of its step 5, leaves neither stale (finding
// keystate-end-status-stale of the check of the durable mark; the main
// Claude session's decision J79 of 2026-12-26).
func (v *Vault) keyStateRebuild(ctx context.Context, a *state.Anchors, copies [][]byte) error {
	have := map[[sha256.Size]byte][]byte{}
	for _, c := range copies {
		have[sha256.Sum256(c)] = c
	}
	rows := rowsBySHA(v.keys.rows)
	var files [][]byte
	for _, e := range a.Entries {
		b := have[e.SHA256]
		if b == nil {
			if r := rows[e.SHA256]; r != nil {
				if _, rb, err := loadKeyFile(ctx, v.s, r, v.o.Floor); err == nil {
					b = rb
				} else if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
			}
		}
		if b != nil {
			files = append(files, b)
		}
	}
	if err := v.ss.saveKeyFiles(v.keys, files); err != nil {
		return err
	}
	if err := v.ss.dir.SaveAnchors(a); err != nil {
		return failed(fmt.Errorf("engine: saving anchors: %w", err), false)
	}
	v.ss.damaged = slices.DeleteFunc(v.ss.damaged, func(n string) bool { return slices.Contains(keyStateFiles, n) })
	v.ss.anchors, v.ss.anchorsLost = a, false
	if v.ss.durableBad = len(v.ss.damaged) > 0; !v.ss.durableBad {
		v.endStop()
	}
	return nil
}

// setAsideFrom is step 3, from the pass of step 1: the entries kept, those
// not flagged absent whose file is still in the folder and that the pass
// did not record (F-225; S4-12), and the new entries: each key file the
// plan showed as unreadable that the pass neither recorded nor
// authenticated, by SHA-256, with the date and its reason (the plan
// showed what Locks the session; a file the pass alone cannot read, as a
// fork branch's that the session holds, is left for a later acceptance)
// [judgement]. ErrSetAsideFull past Rule E's budget.
func (v *Vault) setAsideFrom(ap *acceptPass, pl *planned, now time.Time) (keep, add []state.SetAside, err error) {
	recorded := map[[sha256.Size]byte]bool{}
	for _, e := range ap.res.anchors.Entries {
		recorded[e.SHA256] = true
	}
	have := map[[sha256.Size]byte]bool{}
	for _, s := range ap.res.anchors.SetAside {
		if pl.left[s.SHA256] || recorded[s.SHA256] {
			continue
		}
		keep = append(keep, s)
		have[s.SHA256] = true
	}
	for _, sum := range sortedSHAs(mapsBool(pl.aside)) {
		if have[sum] || recorded[sum] || ap.ks.authenticated(sum) {
			continue
		}
		have[sum] = true
		add = append(add, state.SetAside{ObjectID: [16]byte(sum[:16]), SHA256: sum, Reason: pl.aside[sum], Date: now.UnixNano()})
	}
	if len(keep)+len(add) > maxSetAside || pl.lockCount > len(pl.aside) {
		return nil, nil, ErrSetAsideFull
	}
	return keep, add, nil
}

// mapsBool returns the keys of m as a set.
func mapsBool[V any](m map[[sha256.Size]byte]V) map[[sha256.Size]byte]bool {
	out := make(map[[sha256.Size]byte]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// writeBack is step 2 (finding write-back-ignores-arriving-rule): it
// writes back exactly the items writeBackItems gives for the anchors step
// 1's pass left, by the rule the plan's items follow (olderVault's, M2-D64):
// each current key's newest recorded key file that keys/ neither holds nor
// lists at its name while it arrives within Limits.Grace. Its bytes come
// from its stored copy, with PutNew at its correct name, or, when that name
// holds other bytes, under "<fileGen>-<hash32>-restored-<16 hex>.cck",
// drawn from Options.Source (decision Q19), up to writeBackTry names; an
// item with no stored copy gives ErrWriteBack (F-226, the accept-whole
// design's open item on NoCopy as recommended). It returns the SHA-256 of
// the files written back.
func (v *Vault) writeBack(ctx context.Context, now time.Time, pass *passResult, copies [][]byte) (map[[sha256.Size]byte]bool, error) {
	copyOf := map[[sha256.Size]byte][]byte{}
	for _, c := range copies {
		copyOf[sha256.Sum256(c)] = c
	}
	items, _ := v.writeBackItems(now, pass.anchors, v.presentKeySHAs(), copies)
	bySHA := map[wire.ObjectID][sha256.Size]byte{}
	for _, e := range pass.anchors.Entries {
		bySHA[wire.ObjectID(e.ObjectID())] = e.SHA256
	}
	written := map[[sha256.Size]byte]bool{}
	for _, it := range items {
		sum := bySHA[it.KeyFile]
		b := copyOf[sum]
		if b == nil {
			return nil, fmt.Errorf("%w: no stored copy of the key file", ErrWriteBack)
		}
		name := strings.TrimPrefix(format.KeyFilePath(it.FileGen, it.KeyFile), "keys/")
		err := v.s.PutNew(ctx, store.KindKey, name, bytes.NewReader(b))
		for try := 0; errors.Is(err, store.ErrNameTaken) && try < writeBackTry; try++ {
			id, ierr := v.o.Source.ID()
			if ierr != nil {
				return nil, ierr
			}
			restored := strings.TrimSuffix(name, ".cck") + "-restored-" + hex.EncodeToString(id[:8]) + ".cck"
			err = v.s.PutNew(ctx, store.KindKey, restored, bytes.NewReader(b))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWriteBack, err)
		}
		written[sum] = true
	}
	return written, nil
}

// presentAfter returns the SHA-256 of the key files of keys/ after the
// write-back.
func (v *Vault) presentAfter(written map[[sha256.Size]byte]bool) map[[sha256.Size]byte]bool {
	m := v.presentKeySHAs()
	for k := range written {
		m[k] = true
	}
	return m
}

// marks sets a's marks over the entries whose key is not superseded and
// whose file was not accepted as gone, or is back (design 7.1).
func marks(a *state.Anchors, sup map[[16]byte]bool, present map[[sha256.Size]byte]bool) {
	var fg uint64
	var kg uint32
	for _, e := range a.Entries {
		if sup[e.KeyID] || (e.AcceptedGone && !present[e.SHA256]) {
			continue
		}
		fg, kg = max(fg, e.FileGen), max(kg, e.KeyGen)
	}
	a.MarkFileGen, a.MarkKeyGen = fg, kg
}

// acceptedList is step 5: the entries still pending, then this
// acceptance's, own versions first: those of this device's published own
// segments no longer in the folder, from the own lines and their facts
// files (decision Q9); then the versions of the dropped segments, from
// their facts files. One entry per version id and one Unknown entry per
// segment.
// newAccepted is the list step 5 saves, and whether this acceptance
// changed the list pending: added to its entries, or marked it Incomplete.
type newAccepted struct {
	state.Accepted
	added bool
	// own holds the gone entries of the own segments no seen row held
	// (ownGone), which step 6 saves.
	own []state.SeenEntry
}

// acceptBudget returns the budget of the accepted list [judgement, for the
// owner: 2^15 versions and 2^13 segments in Unknown, the owner's cap, and
// the list holds about 1.9 MiB (50 and 40 bytes)]. One SaveAccepted of a
// full list allocates about 0.19 MiB, 198,288 bytes, the smallest of eight
// runs and the same in each [measured: the review's probe, darwin/arm64,
// Go 1.26.0], since it streams its body a piece at a time (state's
// writeAcceptedBody; the main Claude session's decision J55 of 2026-12-15,
// note accepted-save-measure-noise); holding the body whole and decoding it
// again to check it had allocated about 12.0 MiB, 12,574,192 to 12,584,944
// bytes in eight runs, at the 12 MiB (12,582,912 bytes) the main Claude
// session took as its threshold for one save (the note of 2026-12-14
// beside the slice 4 plan's question Q31), and over it in one. Sub-step
// 12.4's benchmark pins one save at the cap, the smallest of several runs
// (decisions J48 and J55).
func (o *Options) acceptBudget() acceptedBudget {
	if o.acceptCaps != nil {
		return *o.acceptCaps
	}
	return acceptedBudget{versions: 1 << 15, unknown: 1 << 13}
}

func (v *Vault) acceptedList(ctx context.Context, dropped []wire.ObjectID, now time.Time, dmg *stateDamage, cands []factsCand, copies map[wire.ObjectID]string) (*newAccepted, error) {
	// accepted damaged in both copies is rebuilt from this acceptance's
	// entries alone; the entries not yet confirmed are lost, which the plan
	// said by listing it (the plan's 4.8 step 5), so the list is marked
	// Incomplete, as when an entry finds no room: the versions they named
	// may have left the view, and are now named nowhere (the main Claude
	// session's decision J43 of 2026-12-15, note
	// j17-damaged-accepted-not-marked-incomplete).
	var pending *state.Accepted
	if !dmg.accepted {
		var err error
		if pending, err = v.ss.dir.LoadAccepted(); err != nil {
			if errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer) {
				return nil, v.foundDamaged("accepted", err)
			}
			return nil, failed(fmt.Errorf("engine: loading accepted: %w", err), true)
		}
	}
	res := &newAccepted{}
	if pending != nil {
		res.Versions = slices.Clone(pending.Versions)
		res.Unknown = slices.Clone(pending.Unknown)
		res.Incomplete = pending.Incomplete
		res.HeldUnlisted = pending.HeldUnlisted
	}
	if dmg.accepted {
		res.Incomplete, res.added = true, true
		// The mark the damaged list held cannot be read, so it is taken as
		// set (sessionState.heldUnlisted; decision J78).
		res.HeldUnlisted = v.ss.heldUnlisted
	}
	ad := v.newAdder(res)
	addFacts := ad.add
	ownGone, err := v.ownGone(ctx, dropped, now, dmg, cands, copies)
	if err != nil {
		return nil, err
	}
	for _, o := range ownGone {
		addFacts(o.id, true, o.tag, o.seq)
		if o.entry != nil {
			res.own = append(res.own, *o.entry)
		}
	}
	// The facts files of what step 7 rebuilds (step7 prototype): a segment of
	// a damaged seen/xx file's range, or, while own is damaged, an own
	// segment, that no seen row holds and no whole own line records, is
	// listed from its facts file when it is neither delivered nor arriving
	// (presentNow), own ones first (findings damaged-own-shard-loses-own-
	// versions and, for seen/xx, design 7.7's table). Its tag and sequence
	// number died with its row or line, so an Unknown entry carries none
	// [judgement]. An own one whose row an earlier acceptance dropped is
	// listed again when accepted loaded damaged (relist), with its row's
	// tag and sequence number.
	for _, own := range []bool{true, false} {
		for i := range cands {
			c := &cands[i]
			// A row of a damaged seen/xx file leaves the session with the
			// file (clearShard), so it is judged as a candidate too (finding
			// step7-row-dropped-named-nowhere of the step 7 check; decision
			// J23).
			if c.own != own || c.lined || holds(dropped, c.id) {
				continue
			}
			r := v.seen.row(c.id)
			if r != nil && !dmg.seen[c.id[0]] {
				// accepted lost the list that named an own segment's
				// versions an earlier acceptance dropped: listed again
				// (relist).
				if relist(r, c.own, dmg) {
					addFacts(c.id, true, v.seen.tag(r), r.seq)
				}
				continue
			}
			here, err := v.presentNow(ctx, c.id, copies, now, true)
			if err != nil {
				return nil, err
			}
			if !here {
				c.absent = true
				addFacts(c.id, c.own, [16]byte{}, 0)
			}
		}
	}
	// Tag and sequence number from the row in memory (step7 prototype;
	// finding accept-holds-every-dropped-seen-entry).
	for _, id := range dropped {
		var tag [16]byte
		var seq uint64
		if r := v.seen.row(id); r != nil {
			tag, seq = v.seen.tag(r), r.seq
		}
		addFacts(id, false, tag, seq)
	}
	res.ownFirst()
	return res, nil
}

// ownFirst sorts the versions of the list own versions first, keeping the
// order within each (the plan's 4.8 step 5; M2-D47).
func (res *newAccepted) ownFirst() {
	slices.SortStableFunc(res.Versions, func(a, b state.AcceptedVersion) int {
		switch {
		case a.Own == b.Own:
			return 0
		case a.Own:
			return -1
		}
		return 1
	})
}

// acceptedAdder adds segments to an accepted list (add), with the id sets
// of what the list holds, bounded by its budget [judgement: about 2 MiB at
// 2^15 versions].
type acceptedAdder struct {
	v      *Vault
	res    *newAccepted
	budget acceptedBudget
	seenV  map[[32]byte]bool
	seenS  map[[16]byte]bool
}

// newAdder returns an adder to res, its id sets taken from what res holds.
func (v *Vault) newAdder(res *newAccepted) *acceptedAdder {
	ad := &acceptedAdder{v: v, res: res, budget: v.o.acceptBudget(), seenV: map[[32]byte]bool{}, seenS: map[[16]byte]bool{}}
	for _, x := range res.Versions {
		ad.seenV[x.Version] = true
	}
	for _, x := range res.Unknown {
		ad.seenS[x.ObjectID] = true
	}
	return ad
}

// add lists the versions of the segment of object id id whole from its
// facts file, within the versions budget, own ones marked so when own is
// set or the facts file says so, or else the segment in Unknown with tag
// and seq, within that budget, or else marks the list Incomplete, a mark
// the list keeps until the caller confirms all of it (decision J17); a
// missing or damaged facts file puts the segment in Unknown (M2R-9's
// residual). What the list holds already is not added again; res.added
// says whether anything was.
func (ad *acceptedAdder) add(id wire.ObjectID, own bool, tag [16]byte, seq uint64) {
	out, res := &ad.res.Accepted, ad.res
	fs, err := ad.v.ss.dir.LoadFacts(id)
	if err == nil && fs != nil {
		fresh := 0
		for _, r := range fs.Records {
			if !ad.seenV[r.Version] {
				fresh++
			}
		}
		if fresh == 0 {
			return
		}
		if len(out.Versions)+fresh <= ad.budget.versions {
			for _, r := range fs.Records {
				if ad.seenV[r.Version] {
					continue
				}
				ad.seenV[r.Version] = true
				res.added = true
				out.Versions = append(out.Versions, state.AcceptedVersion{Version: r.Version, Node: r.Node, Kind: r.Kind, Own: own || fs.Own})
			}
			return
		}
	}
	switch {
	case ad.seenS[id]:
	case len(out.Unknown) < ad.budget.unknown:
		ad.seenS[id] = true
		res.added = true
		out.Unknown = append(out.Unknown, state.AcceptedSegment{ObjectID: id, Tag: tag, Seq: seq})
	case !out.Incomplete:
		out.Incomplete, res.added = true, true
	}
}

type ownSeg struct {
	id  wire.ObjectID
	tag [16]byte
	seq uint64
	// entry is, for an own segment no seen row holds, the gone entry step 6
	// saves for it (M2R-8), so that a later acceptance does not list it
	// again once the caller confirmed it (finding
	// own-versions-relisted-after-ack).
	entry *state.SeenEntry
}

// ownGone returns this device's published own segments that are not in
// the folder, every own shard the manifest names read (the plan's 4.8;
// question Q9), each once (finding own-versions-relisted-after-ack): one
// whose seen row this acceptance drops; and one no seen row holds that
// does not count as present as F-222 judges a seen segment (presentNow;
// finding own-version-behind-bytes-at-its-name), its file read again at its
// correct name when the listing keeps no record of it, as for a segment
// admitted while S4-7 holds (step7 prototype, finding
// own-present-under-s4-7-judged-gone). One whose seen row an earlier
// acceptance dropped was listed then, and is not listed again, but when
// accepted loaded damaged, which lost that list (relist; decision S7 of
// J23). An own shard the plan noted damaged is skipped, its lines lost,
// its own versions listed from their facts files (acceptedList); while the
// manifest is damaged the own shards present are read (ownNames). Each
// candidate of cands that a line read records is marked lined. A shard
// that loads damaged or newer now, which the plan did not list, stops the
// acceptance before any write (foundDamaged).
func (v *Vault) ownGone(ctx context.Context, dropped []wire.ObjectID, now time.Time, dmg *stateDamage, cands []factsCand, copies map[wire.ObjectID]string) ([]ownSeg, error) {
	names, err := v.ownNames()
	if err != nil {
		return nil, err
	}
	var out []ownSeg
	for _, n := range names {
		tag, k, ok := parseOwnShardName(n)
		if !ok || slices.Contains(dmg.ownShards, n) {
			continue
		}
		sh, err := v.ss.dir.LoadOwnTag(tag, k)
		if err != nil {
			if errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer) {
				return nil, v.foundDamaged(n, err)
			}
			return nil, failed(fmt.Errorf("engine: loading %s: %w", n, err), true)
		}
		for _, l := range sh.Lines {
			id := wire.ObjectID(l.ObjectID())
			markLined(cands, id)
			if l.State != state.OwnPublished {
				continue
			}
			r := v.seen.row(id)
			switch {
			case r != nil && holds(dropped, id), r != nil && relist(r, true, dmg):
				out = append(out, ownSeg{id: id, tag: tag, seq: l.Seq})
				continue
			case r != nil:
				// Present by the sentinel's verdict, or dropped by an
				// earlier acceptance, which listed it in an accepted list
				// that loaded whole.
				continue
			}
			here, err := v.presentNow(ctx, id, copies, now, false)
			if err != nil {
				return nil, err
			}
			if here {
				continue
			}
			prev, err := v.ownPrev(tag, l.Seq, dmg)
			if err != nil {
				return nil, err
			}
			e := &state.SeenEntry{SHA256: l.SHA256, Name: format.SegmentPath(id), Tag: tag, Seq: l.Seq, Prev: prev, KeyID: l.KeyID, Gone: true}
			out = append(out, ownSeg{id: id, tag: tag, seq: l.Seq, entry: e})
		}
	}
	slices.SortFunc(out, func(a, b ownSeg) int { return bytes.Compare(a.id[:], b.id[:]) })
	return out, nil
}

// relist reports whether the versions of the segment of the seen row r,
// this device's own when own is set, are listed again by this acceptance
// although an earlier one dropped the row (decision S7 of the main Claude
// session's decision J23 of 2026-12-15): when accepted loaded damaged, the
// entries it held that the caller had not confirmed are lost (the slice 4
// plan's 4.8 step 5), so the own versions of every own segment whose row
// is gone are listed again, from their facts files, within the list's
// budget, so that no own version that left the view is named nowhere. It is
// a superset: a version the caller confirmed before is listed again
// [the main Claude session's choice]. Other devices' versions of gone rows
// are not: their rows were dropped and listed once, and they are lost with
// accepted, as the plan says.
func relist(r *seenRow, own bool, dmg *stateDamage) bool {
	return own && dmg.accepted && r.flags&rowGone != 0
}

// ownPrev returns the previous-segment hash of this device's own segment of
// tag at sequence number seq (F-104): the SHA-256 its own line of seq-1
// records, or zero for sequence number 1 and for a line no own file holds,
// a damaged own shard's included [judgement: a walk then stops there, as at
// a segment never seen].
func (v *Vault) ownPrev(tag [16]byte, seq uint64, dmg *stateDamage) ([32]byte, error) {
	if seq <= 1 {
		return [32]byte{}, nil
	}
	n, ok := state.OwnShardOf(seq - 1)
	if !ok || slices.Contains(dmg.ownShards, ownShardName(tag, n)) {
		return [32]byte{}, nil
	}
	sh, err := v.ss.dir.LoadOwnTag(tag, n)
	if err != nil {
		if errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer) {
			return [32]byte{}, v.foundDamaged(ownShardName(tag, n), err)
		}
		return [32]byte{}, failed(fmt.Errorf("engine: loading an own shard: %w", err), true)
	}
	for _, l := range sh.Lines {
		if l.Seq == seq-1 && l.State == state.OwnPublished {
			return l.SHA256, nil
		}
	}
	return [32]byte{}, nil
}

// resetSeen is step 6: each dropped row becomes a gone entry that keeps its
// chain fields (M2R-8), in its seen/xx file, then in memory; then seen/tags
// is brought to the rows kept: each tag's highest merged sequence number,
// and its SHA-256, over the rows not gone, the highest named kept
// [judgement]. With it, the seen half of step 7 (step7 prototype; design
// 7.7's table): each damaged seen/xx file is written again, never loaded,
// holding the rows restoreShard restores and the own gone entries of its
// range, the session's rows of its shard dropped first (clearShard); and
// when seen/tags or a seen/xx file was damaged, seen/tags is rebuilt from
// the rows kept (rebuiltTags) rather than lowered. A candidate that step 5
// found present, so did not list, and that restoreShard cannot restore is
// listed in acc, which is saved again before its seen/xx file is written
// (listLost; the main Claude session's decision J36 of 2026-12-15). The
// seen/xx files go one at a time, each held only while it is changed. A
// whole seen/xx file that loads damaged or newer now stops the acceptance
// (foundDamaged), what was saved before staying, as after a crash.
func (v *Vault) resetSeen(ctx context.Context, dropped []wire.ObjectID, acc *newAccepted, dmg *stateDamage, cands []factsCand, copies map[wire.ObjectID]string) error {
	own := acc.own
	if len(dropped) == 0 && len(own) == 0 && !dmg.anySeen && !dmg.tags {
		return nil
	}
	// The seen/xx files to write: those of the dropped rows, whose ids are
	// in ascending order, so each file's are a run of dropped (runOf), those
	// of the own gone entries, and the damaged ones; no set of every dropped
	// row is held (step7 prototype; finding per-row-maps-break-q3).
	var touched [256]bool
	for _, id := range dropped {
		touched[id[0]] = true
	}
	ownBy := map[byte][]state.SeenEntry{}
	for _, e := range own {
		id := e.ObjectID()
		ownBy[id[0]] = append(ownBy[id[0]], e)
		touched[id[0]] = true
	}
	for b := range dmg.seen {
		touched[b] = touched[b] || dmg.seen[b]
	}
	// lower holds, by the seen set's number, the tags of the rows dropped,
	// taken before a damaged shard's rows leave the session.
	lower := map[uint32]bool{}
	for _, id := range dropped {
		if r := v.seen.row(id); r != nil {
			lower[r.tag] = true
		}
	}
	var fold tagFold
	// ad adds to acc what step 6 cannot restore, made once it is needed.
	var ad *acceptedAdder
	for i := range touched {
		if !touched[i] {
			continue
		}
		b := byte(i)
		name := fmt.Sprintf("seen/%02x", b)
		var out *state.SeenShard
		var restored []state.SeenEntry
		// prior holds the rows of a damaged shard that the tree from before
		// the acceptance held (rowHeld), whose mark a row restored for the
		// same segment takes (decision J35).
		var prior map[wire.ObjectID]bool
		if dmg.seen[b] {
			prior = v.heldIn(b)
			v.clearShard(b)
			var lost []factsCand
			var err error
			if restored, lost, err = v.restoreShard(ctx, b, cands, copies, &fold, dropped); err != nil {
				return err
			}
			if len(lost) > 0 {
				if ad == nil {
					ad = v.newAdder(acc)
				}
				if err := v.listLost(ad, lost); err != nil {
					return err
				}
			}
			out = &state.SeenShard{Entries: slices.Clone(restored)}
		} else {
			sh, err := v.ss.dir.LoadSeenShard(b)
			if err != nil {
				if errors.Is(err, state.ErrDamaged) || errors.Is(err, state.ErrNewer) {
					return v.foundDamaged(name, err)
				}
				return failed(fmt.Errorf("engine: loading %s: %w", name, err), true)
			}
			out = &state.SeenShard{Entries: slices.Clone(sh.Entries)}
			run := runOf(dropped, b)
			for i := range out.Entries {
				if holds(run, out.Entries[i].ObjectID()) {
					out.Entries[i].Gone = true
				}
			}
		}
		held := map[[16]byte]bool{}
		for i := range out.Entries {
			held[out.Entries[i].ObjectID()] = true
		}
		for _, e := range ownBy[b] {
			if !held[e.ObjectID()] {
				out.Entries = append(out.Entries, e)
			}
		}
		if !dmg.seen[b] || len(out.Entries) > 0 || dmg.present == nil || dmg.present[name] {
			if err := v.ss.dir.SaveSeenShard(b, out); err != nil {
				return failed(fmt.Errorf("engine: saving %s: %w", name, err), false)
			}
		}
		for i := range restored {
			id := wire.ObjectID(restored[i].ObjectID())
			r := v.seen.add(&restored[i], rowUnmerged)
			if r.flags&rowGone == 0 && (prior[id] || holds(v.cache.only, id)) {
				r.flags |= rowHeld
			}
			v.list.dropNamed(id)
		}
	}
	for _, id := range dropped {
		if r := v.seen.row(id); r != nil {
			r.flags = r.flags&^(rowHeld|rowHidden) | rowGone
		}
	}
	for i := range own {
		v.seen.add(&own[i], rowUnmerged)
	}
	// seen/tags: rebuilt from the rows kept when it or a seen/xx file was
	// damaged; else the tags of the rows dropped come down to the rows kept
	// (lowerTags), every other tag left as it is (finding
	// seen-tags-lowering-not-crash-safe).
	var tags *state.SeenTags
	if dmg.tags || dmg.anySeen {
		old := v.ss.seenTags
		if dmg.tags {
			old = &state.SeenTags{}
		}
		t, dropped, err := v.rebuiltTags(old, &fold)
		if err != nil {
			return err
		}
		tags = t
		v.tagsDropped.Add(int64(dropped))
	} else {
		t, err := v.lowerTags(v.ss.seenTags, lower)
		if err != nil {
			return err
		}
		tags = t
	}
	if err := v.ss.dir.SaveSeenTags(tags); err != nil {
		return failed(fmt.Errorf("engine: saving seen/tags: %w", err), false)
	}
	v.ss.seenTags = tags
	return nil
}

// listLost lists in the accepted list of ad, from their facts files, as
// step 5 lists a candidate it finds neither delivered nor arriving, the
// candidates of a damaged seen/xx file that step 5 found present, and so
// did not list, and that step 6 could not restore (restoreShard), as when a
// writer removed one between the two reads; and saves the list again, two
// copies, before that seen/xx file is written, so that their versions are
// named somewhere whatever comes after (finding
// step7-present-at-step5-gone-at-step6 of the review of sub-step 11's
// landing; the main Claude session's decision J36 of 2026-12-15, its option
// 1). A failed save stops the acceptance before the file is written, which
// stays damaged, S4-7 holding, so the next acceptance judges the segment
// again, and leaves the list as last saved, which AcceptFolder gives with
// the error (decision J38). Nothing is saved when the list holds them all
// already.
func (v *Vault) listLost(ad *acceptedAdder, lost []factsCand) error {
	saved := ad.res.Accepted
	saved.Versions, saved.Unknown = slices.Clone(saved.Versions), slices.Clone(saved.Unknown)
	was := ad.res.added
	ad.res.added = false
	for _, c := range lost {
		ad.add(c.id, c.own, [16]byte{}, 0)
	}
	added := ad.res.added
	ad.res.added = was || added
	if !added {
		return nil
	}
	ad.res.ownFirst()
	if err := v.ss.dir.SaveAccepted(&ad.res.Accepted); err != nil {
		// The list stays as last saved, which AcceptFolder gives with the
		// error (decision J38).
		ad.res.Accepted = saved
		return failed(fmt.Errorf("engine: saving accepted: %w", err), false)
	}
	return nil
}

// rejudge judges the sentinel's verdict again over the rows the seen set
// keeps, with no listing, once accepting the folder has dropped the rows
// that counted (step 6, resetSeen) and step 7 has restored rows (finding
// report-only-right-after-accept of the checks of the revision of
// sub-steps 11 and 12; the main Claude session's decision J18 of
// 2026-12-15): a gone row never counts and keeps no first-missing time, as
// judge has it (M2R-8); a row the last verdict counted (rowCounts) still
// counts, with the time it keeps, or now when its shard kept none; a row
// an acceptance kept and could not read again (rowHidden; the main Claude
// session's decision J35 of 2026-12-15) holds the verdict report-only, as
// judge has it, without counting; any other row, a restored one among
// them, counts no more than the last verdict said, the next listing, which
// is full after S4-7, judging it. Status and every view published from now
// take the verdict, as after a listing (showVerdict); the sentinel/xx files
// whose times changed are saved at the next listing's save.
func (v *Vault) rejudge(now time.Time) {
	s := v.sent
	if s == nil {
		return
	}
	at := max(now.UnixNano(), 1)
	vl := newVerdictList(s.listCap)
	for b := range v.seen.shards {
		sh := &v.seen.shards[b]
		for i := range sh.rows {
			r := &sh.rows[i]
			if r.flags&rowGone != 0 {
				r.flags &^= rowCounts
				s.clear(byte(b), i)
				continue
			}
			first := s.timeOf(byte(b), i)
			if first == 0 {
				first = at
			}
			pk := pick{first: first, ref: SegmentRef{Tag: v.seen.tag(r), Seq: r.seq, ObjectID: r.id}}
			if r.flags&rowCounts != 0 {
				vl.add(pk)
			} else {
				vl.addHidden(r, pk)
			}
		}
	}
	vl.done(s)
	v.sfacts.Store(s.facts())
	v.provisional.Store(false)
}

// heldRow reports whether row r is one whose versions the view showed and
// an acceptance's rebuild could leave out: not gone, and its records held by
// the session's tree, merged, or hidden by an earlier acceptance's rebuild
// or by an Open that found the HeldUnlisted mark while S4-7 held, its
// versions out of the view (rowHidden; heldByTree).
func heldRow(r *seenRow) bool {
	return r.flags&rowGone == 0 && heldByTree(r)
}

// anyHeld reports whether the session's tree holds a row of the seen set or
// a segment of the loaded cache that the seen set lacks (cacheState.only),
// or a row is hidden (heldRow): what markHeld would mark, without marking
// it, so that step 5 knows before its save whether to set the HeldUnlisted
// mark (the main Claude session's decision J78 of 2026-12-26).
func (v *Vault) anyHeld() bool {
	held := len(v.cache.only) > 0
	v.seen.each(func(r *seenRow) {
		held = held || heldRow(r)
	})
	return held
}

// markHeld marks rowHeld on each row of the seen set that heldRow reports,
// not gone, whose records the tree from before the acceptance holds,
// merged, or that is hidden, as step 6 begins, so that the acceptance's
// rebuild lists in accepted each of them it cannot read (listUnread; the
// main Claude session's decision J59 of 2026-12-19) and leaves it rowHidden
// (rebuildInSession; decision J35 of 2026-12-15); a row step 7 restores in
// a damaged seen/xx file takes the mark of the row it replaces, or of a
// segment of the loaded cache that the seen set lacked (resetSeen). A
// hidden row counts, as heldByTree counts it, so that a row an earlier
// rebuild could not read, or that an Open hid while S4-7 held, and that this
// acceptance keeps, is listed if this rebuild cannot read it either (the
// main Claude session's decision J78 of 2026-12-26) [judgement: it holds no
// records, but its versions left the view all the same]. It reports
// whether the tree held any row or such a segment, or a row was hidden.
// The rows of the plan that were not delivered when it was made are
// dropped by step 6 (droppedRows; the main Claude session's decision J49 of
// 2026-12-15), which clears their mark, so the rows left marked were taken
// as present then, which a file whose bytes a writer changed while keeping
// its size and time also is (F-222; finding
// j49-same-size-time-change-hidden-lost-at-restart), and a row may become
// unreadable between the plan and the rebuild, as after a passing read
// error. The mark is held in memory until a rebuild during the session
// ends; one that fails, or whose listing fails, leaves it for the next, and
// one under S4-7 lists nothing, the row keeping J35's mark instead, in
// memory too (decisions J65 and J66 of 2026-12-19). What a restart loses of
// both marks, accepted's HeldUnlisted mark keeps: step 5 saves it before
// the seen set changes, and the Open after a Close or the end of the
// acceptance's context before its rebuild ends, a crash, or a restart while
// S4-7 holds, lists each row its tree does not hold, or hides it while S4-7
// holds (relistAtOpen; findings j59-mark-lost-on-cancel-or-close of the
// review of the fix6 round, j59-quit-during-accept-rebuild-unlisted of the
// fitness review of 2026-12-19 and j65-s47-restart-unlisted of the review
// of the fix7 round; decision J78).
func (v *Vault) markHeld() bool {
	held := len(v.cache.only) > 0
	v.seen.each(func(r *seenRow) {
		if heldRow(r) {
			r.flags |= rowHeld
			held = true
		}
	})
	return held
}

// listUnread lists in accepted, each as a segment of unknown versions with
// its tag and sequence number, the rows of the seen set marked rowHeld, the
// tree from before an acceptance having held their records (markHeld),
// that the rebuild during the session that has just ended could not read,
// whatever the cause: bytes a writer changed while keeping the file's size
// and time, which the plan took as delivered (F-222), a passing read error,
// or a file gone between the plan and the rebuild; and saves the list
// again, two copies, before the rebuilt view is published
// (rebuildInSession), so that their versions never leave a view that is
// not report-only without being named somewhere, after a restart too
// (finding j49-same-size-time-change-hidden-lost-at-restart of the review
// of the accept fixes of 2026-12-15; the main Claude session's decision
// J59 of 2026-12-19). The same save clears accepted's HeldUnlisted mark,
// every row the acceptance held being read or listed now, and a save is
// made for that alone when the mark is set and no row is to be listed
// (the main Claude session's decision J78 of 2026-12-26). While the mark
// is set, the rows it lists are also those hidden (rowHidden) that it
// could not read, rowHeld or not: an Open that found the mark while S4-7
// held hid each row its tree did not hold without marking it held, and
// S4-7 can end inside the next acceptance before its step 6 marks it, in
// the key half of step 7 (keyStateRebuild), so that a rebuild during the
// session after that acceptance stopped, which is not an acceptance's,
// would otherwise clear the mark without listing such a row (finding
// mark-cleared-outside-acceptance-keystate-s47 of the mark's check;
// decision J79 of 2026-12-26). Any rebuild during the session that ends
// clears the mark so, the acceptance's own or a later one. Each such row
// stays, not gone, so its segment merges again once a listing finds it
// delivered, and its entry stays until the caller confirms it
// (AckAccepted). J35's in-memory mark (rowHidden), which holds the
// session's views report-only meanwhile, is kept as a second guard
// [judgement: it holds writes back while a passing read error lasts, and
// the list names the row from the first view without it]. A segment the
// list holds already is not added again, and one that finds no room within
// the list's budget marks it Incomplete (decision J17). It returns what it
// added, with that mark when it set it. While S4-7 holds it saves nothing,
// accepted included, as question Q17 has it, and adds nothing, with no
// error, the HeldUnlisted mark staying as saved, and so when the list loads
// damaged or newer, which starts S4-7 (noteLoad) and takes the mark as set:
// rebuildInSession then publishes its view, report-only through S4-7, and
// each such row keeps J35's mark, which holds the views report-only once
// S4-7 ends too, until a later acceptance, the one that ends S4-7 among
// them, drops the row and lists its versions (dropsRow) or a merge reads
// it, so the session never locks on the placeholder (findings
// listunread-damaged-accepted-locks-session and
// listunread-saves-accepted-under-s4-7 of the review of the fix6 round; the
// main Claude session's decisions J65 and J66 of 2026-12-19); after a
// restart, the mark has the Open hide the row again (relistAtOpen;
// decision J78). Any other failed load, and a failed save that would have
// listed a row, is returned with nothing added; rebuildInSession then
// leaves the placeholder, and the rebuild is due at the next refresh. A
// failed save that only clears the mark is given wrapped in
// errHeldMarkKept: every row the acceptance held was read, so the rebuilt
// view leaves none out, rebuildInSession publishes it, and the mark, still
// set, has the next Open list each row it cannot read, a superset
// [judgement: no rebuild again for a mark that can only list more]. The
// list is loaded whole while it is changed, under the bound of history
// queries (holdBound), and only when such a row is found or the mark is
// set: at the owner's cap one call allocated 6.22 MiB, 5.64 MiB of it the
// load [measured: a scratch probe, not kept, darwin/arm64, Go 1.26.0], and
// one that only clears the mark 6.10 MiB, the smallest of five runs
// [measured: the mark design's probe zz_cost_cap_test.go, not kept,
// darwin/arm64, Go 1.26.0], the decoded list holding about 1.9 MiB
// (acceptBudget).
func (v *Vault) listUnread() (AcceptResult, error) {
	if v.ss.durableBad {
		return AcceptResult{}, nil
	}
	// While the mark is set, a hidden row not merged is owed too, as an
	// Open under S4-7 leaves it without rowHeld (relistAtOpen), so that the
	// save that clears the mark lists it (finding
	// mark-cleared-outside-acceptance-keystate-s47 of the mark's check; the
	// main Claude session's decision J79 of 2026-12-26).
	unread := func(r *seenRow) bool {
		return r.unmerged() && (r.flags&rowHeld != 0 || v.ss.heldUnlisted && r.flags&rowHidden != 0)
	}
	if !v.anyRow(unread) && !v.ss.heldUnlisted {
		return AcceptResult{}, nil
	}
	defer v.holdBound()()
	acc, err := v.ss.dir.LoadAccepted()
	if err != nil {
		// A list damaged or newer starts S4-7, and noteLoad gives no error
		// then, taking the mark as set: nothing is saved, as above.
		return AcceptResult{}, v.noteLoad("accepted", err)
	}
	res := v.listRows(acc, unread)
	if len(res.Unknown) == 0 && !res.Incomplete && !acc.HeldUnlisted {
		v.ss.heldUnlisted = false
		return AcceptResult{}, nil
	}
	acc.HeldUnlisted = false
	if err := v.ss.dir.SaveAccepted(acc); err != nil {
		err = failed(fmt.Errorf("engine: saving accepted: %w", err), false)
		if len(res.Unknown) == 0 && !res.Incomplete {
			// Only the mark failed to clear (decision J78) [judgement].
			return AcceptResult{}, fmt.Errorf("%w: %w", errHeldMarkKept, err)
		}
		return AcceptResult{}, err
	}
	v.ss.heldUnlisted = false
	return res, nil
}

// errHeldMarkKept wraps a failed save of accepted that would only have
// cleared its HeldUnlisted mark (listUnread): every row the acceptance held
// was read, or is listed already, so the rebuilt view leaves none out
// unlisted, and rebuildInSession publishes it all the same, giving the
// error after it, as AcceptFolder does once its closing pass has run; the
// mark stays set, and the next Open lists each row its tree does not hold,
// a superset [judgement: no rebuild again for a mark that can only list
// more] (the main Claude session's decision J78 of 2026-12-26). Refresh and
// PlanAcceptFolder record it and go on (keptMark).
var errHeldMarkKept = errors.New("engine: the mark of the rows an acceptance held could not be cleared")

// keptMark records err when it is a failed save that would only have
// cleared accepted's HeldUnlisted mark (errHeldMarkKept) as Status's
// LastStateWriteFailure, and returns nil, so that the refresh or the plan
// whose rebuild during the session met it goes on from the rebuilt view,
// published already, the mark staying set; any other error it returns as
// it is (finding kept-mark-error-from-refresh-and-plan of the mark's check;
// the main Claude session's decision J79 of 2026-12-26) [judgement: as a
// failed write of the cache stops no refresh, giving it no error (Refresh),
// since nothing rests on the save; given as the error, it would leave the
// caller no plan, and a refresh Status.Merged false after its listing
// ended].
func (v *Vault) keptMark(err error) error {
	if errors.Is(err, errHeldMarkKept) {
		v.noteFailure(err)
		return nil
	}
	return err
}

// anyRow reports whether a row of the seen set is one pick reports.
func (v *Vault) anyRow(pick func(r *seenRow) bool) bool {
	found := false
	v.seen.each(func(r *seenRow) {
		found = found || pick(r)
	})
	return found
}

// listRows adds to acc, as segments of unknown versions with their tags
// and sequence numbers, the rows of the seen set that pick reports and acc
// does not list yet, in the seen set's order, within the list's budget of
// segments, past which it marks acc Incomplete (decision J17), and returns
// what it added, with that mark when it set it (listUnread, relistAtOpen).
// It walks the seen set, holding no list of every such row: what it holds
// beside acc is a set of the segments acc lists, at most the budget's 8,192
// and those it adds, and what it adds [judgement: so an Open whose tree
// holds none of the seen set's rows holds no more than the budget].
func (v *Vault) listRows(acc *state.Accepted, pick func(r *seenRow) bool) AcceptResult {
	listed := make(map[[16]byte]bool, len(acc.Unknown))
	for _, x := range acc.Unknown {
		listed[x.ObjectID] = true
	}
	var res AcceptResult
	budget := v.o.acceptBudget()
	v.seen.each(func(r *seenRow) {
		if !pick(r) || listed[r.id] {
			return
		}
		switch {
		case len(acc.Unknown) < budget.unknown:
			listed[r.id] = true
			u := state.AcceptedSegment{ObjectID: r.id, Tag: v.seen.tag(r), Seq: r.seq}
			acc.Unknown = append(acc.Unknown, u)
			res.Unknown = append(res.Unknown, AcceptedSegment{ObjectID: r.id, Tag: u.Tag, Seq: u.Seq})
		case !acc.Incomplete:
			acc.Incomplete, res.Incomplete = true, true
		}
	})
	return res
}

// relistAtOpen is what Open does, once its tree is made and its listing has
// merged what it could, when accepted's HeldUnlisted mark is set, or
// accepted cannot be read, damaged or newer, which takes the mark as set
// (sessionState.heldUnlisted): an acceptance began to reset the seen set
// and no rebuild has listed the rows its tree held that it could not read,
// because a Close or the end of the acceptance's context cut it short, the
// process stopped, or S4-7 held; or a save that would only have cleared the
// mark failed (errHeldMarkKept; note superset-after-failed-clear-unnoted of
// the review of the mark's build). Open knows no longer which rows the tree
// from before the acceptance held, so it takes every row of the seen set,
// not gone, that its own tree does not hold (seenRow.unmerged), a superset:
// besides the rows the acceptance held, it takes the rows that a rebuild or
// a merge could not read before it, which a rebuild leaves out of the view
// as question Q26's residual has it [judgement: listing those too names
// segments whose versions are out of the view, and loses nothing]. While
// S4-7 holds, nothing is saved (question Q17): each such row is hidden
// (rowHidden), so that the verdict holds every view report-only and Status
// names it, the mark staying set, and the acceptance that ends S4-7 drops
// each hidden row not delivered and lists its versions (dropsRow), or marks
// it held and lists it if its rebuild cannot read it (markHeld,
// listUnread). Otherwise each such row is listed in accepted as a segment
// of unknown versions, with its tag and sequence number, within the list's
// budget (listRows), and the mark cleared, in one save, two copies, before
// Open publishes its view. A failed save does not stop Open, where it would
// keep the vault from opening at all for as long as accepted cannot be
// saved, as when accepted alone cannot be written, or a volume nearly full
// takes small files but not accepted's two copies [judgement]; on a full
// volume, an Open whose rebuild leaves a row unmerged fails before this, at
// its save of the sentinel, as it did before the mark (finding
// fix2-full-volume-claim-overstated of the review of the mark's build;
// decision J80). Each such row is hidden then, as while S4-7 holds, the
// mark staying set, and the failure is recorded
// (Status.LastStateWriteFailure), so that Open publishes its view
// report-only, Status naming each such row; the listing of the next rebuild
// during the session, which lists a hidden row while the mark is set
// (listUnread), or the next Open whose save succeeds, lists them (finding
// open-fails-while-accepted-unsaveable of the mark's check; the main Claude
// session's decision J79 of 2026-12-26). A load of the list that fails
// stops Open, as loadState's loads do (design 6.3). A row listed so stays,
// not gone: it merges again once a listing finds its segment delivered, and
// its entry stays until the caller confirms it (the main Claude session's
// decision J78 of 2026-12-26; findings j59-mark-lost-on-cancel-or-close,
// j59-quit-during-accept-rebuild-unlisted and j65-s47-restart-unlisted).
func (v *Vault) relistAtOpen(now time.Time) error {
	if !v.ss.heldUnlisted {
		return nil
	}
	if v.ss.durableBad {
		v.hideUnmerged(now)
		return nil
	}
	defer v.holdBound()()
	acc, err := v.ss.dir.LoadAccepted()
	if err != nil {
		return failed(fmt.Errorf("engine: loading accepted: %w", err), true)
	}
	v.listRows(acc, (*seenRow).unmerged)
	acc.HeldUnlisted = false
	if err := v.ss.dir.SaveAccepted(acc); err != nil {
		v.noteFailure(failed(fmt.Errorf("engine: saving accepted: %w", err), false))
		v.hideUnmerged(now)
		return nil
	}
	v.ss.heldUnlisted = false
	return nil
}

// hideUnmerged marks hidden (rowHidden) each row of the seen set, not gone,
// whose records the tree does not hold, and judges the verdict again when it
// hid one, so that the views are report-only and Status names each such row
// (relistAtOpen).
func (v *Vault) hideUnmerged(now time.Time) {
	hid := false
	v.seen.each(func(r *seenRow) {
		if r.unmerged() {
			r.flags |= rowHidden
			hid = true
		}
	})
	if hid {
		v.rejudge(now)
	}
}

// heldIn returns the object ids of the rows of shard b of the seen set
// marked rowHeld (markHeld), held only while step 7 writes that shard's
// damaged seen/xx file again (resetSeen).
func (v *Vault) heldIn(b byte) map[wire.ObjectID]bool {
	m := map[wire.ObjectID]bool{}
	sh := &v.seen.shards[b]
	for i := range sh.rows {
		if r := &sh.rows[i]; r.flags&rowHeld != 0 {
			m[r.id] = true
		}
	}
	return m
}

// lowerTags returns t with the entry of each tag of lower, by the seen set's
// number of the tag, brought down to the rows the seen set keeps of it (the
// accept-whole design's open item 9 as recommended): its highest sequence
// number among the rows not gone, the smaller object id at a tie, as a
// refresh keeps it (tagTouch), with that row's SHA-256, read from its
// seen/xx file; or no merged number when none is kept, an entry with no
// merged number and no named number leaving the file. HighestNamed is kept
// [judgement]. The order of t, which the budget reads as recency, is kept.
func (v *Vault) lowerTags(t *state.SeenTags, lower map[uint32]bool) (*state.SeenTags, error) {
	if len(lower) == 0 {
		return t, nil
	}
	top := map[uint32]*seenRow{}
	v.seen.each(func(r *seenRow) {
		if !lower[r.tag] || r.flags&rowGone != 0 {
			return
		}
		if x := top[r.tag]; x == nil || r.seq > x.seq || (r.seq == x.seq && bytes.Compare(r.id[:], x.id[:]) < 0) {
			top[r.tag] = r
		}
	})
	ids := make([]wire.ObjectID, 0, len(top))
	for _, r := range top {
		ids = append(ids, r.id)
	}
	entries, err := v.ss.seenEntries(ids)
	if err != nil {
		return nil, err
	}
	out := &state.SeenTags{Tags: make([]state.SeenTag, 0, len(t.Tags))}
	for _, e := range t.Tags {
		if i, ok := v.seen.tagAt[e.Tag]; ok && lower[i] {
			if r := top[i]; r != nil {
				e.HighestSeq, e.HighestHash = r.seq, entries[r.id].SHA256
			} else {
				e.HighestSeq, e.HighestHash = 0, [32]byte{}
			}
			if e.HighestSeq == 0 && e.HighestNamed == 0 {
				continue
			}
		}
		out.Tags = append(out.Tags, e)
	}
	return out, nil
}

// holds reports whether ids, in ascending order, holds id.
func holds(ids []wire.ObjectID, id wire.ObjectID) bool {
	_, ok := slices.BinarySearchFunc(ids, id, func(a, b wire.ObjectID) int { return bytes.Compare(a[:], b[:]) })
	return ok
}

// runOf returns the ids of ids, in ascending order, that begin with b.
func runOf(ids []wire.ObjectID, b byte) []wire.ObjectID {
	i, _ := slices.BinarySearchFunc(ids, b, func(a wire.ObjectID, b byte) int { return int(a[0]) - int(b) })
	j := i
	for j < len(ids) && ids[j][0] == b {
		j++
	}
	return ids[i:j]
}

func mapsKeys[K comparable, V any](m map[K]V) func(func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// resultOf returns the stored list as an AcceptResult, with the list's
// Incomplete mark (decision J17).
func resultOf(a *state.Accepted) AcceptResult {
	r := AcceptResult{Incomplete: a.Incomplete}
	for _, x := range a.Versions {
		r.Versions = append(r.Versions, AcceptedVersion{Version: format.VersionID(x.Version), Node: format.NodeID(x.Node), Kind: format.RecordKind(x.Kind), Own: x.Own})
	}
	for _, s := range a.Unknown {
		r.Unknown = append(r.Unknown, AcceptedSegment{ObjectID: wire.ObjectID(s.ObjectID), Tag: s.Tag, Seq: s.Seq})
	}
	return r
}

// PendingAccepted returns the stored list of versions that left the view
// and that the caller has not confirmed (M2R-9), also after a restart.
func (v *Vault) PendingAccepted() (res AcceptResult, err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return AcceptResult{}, ErrClosed
	}
	defer func() { v.noteFailure(err) }()
	a, err := v.ss.dir.LoadAccepted()
	if err != nil {
		return AcceptResult{}, failed(fmt.Errorf("engine: loading accepted: %w", err), true)
	}
	return resultOf(a), nil
}

// AckAccepted removes from the stored list the versions and segments the
// caller confirms (M2R-9). Ids the list does not hold are ignored. The
// list's Incomplete mark is cleared once no entry is left, the caller
// having confirmed the whole list, and kept while any is (decision J17;
// finding incomplete-cleared-by-ack). While
// S4-7 holds nothing is saved, and it refuses with an error wrapping
// state.ErrDamaged, or state.ErrNewer when no file is damaged, so the
// caller knows the confirmation was not kept (the accept-whole design's
// open item 5 as recommended) [judgement].
func (v *Vault) AckAccepted(versions []format.VersionID, unknown []wire.ObjectID) (err error) {
	v.gate.Lock()
	defer v.gate.Unlock()
	if v.closed {
		return ErrClosed
	}
	defer func() { v.noteFailure(err) }()
	if v.ss.durableBad {
		cause := state.ErrDamaged
		if len(v.ss.damaged) == 0 {
			cause = state.ErrNewer
		}
		return fmt.Errorf("engine: nothing is saved while this device's state must be rebuilt; accept the folder first: %w", cause)
	}
	a, err := v.ss.dir.LoadAccepted()
	if err != nil {
		return failed(fmt.Errorf("engine: loading accepted: %w", err), true)
	}
	drop := map[[32]byte]bool{}
	for _, x := range versions {
		drop[x] = true
	}
	dropS := map[[16]byte]bool{}
	for _, x := range unknown {
		dropS[x] = true
	}
	n := len(a.Versions) + len(a.Unknown)
	a.Versions = slices.DeleteFunc(a.Versions, func(x state.AcceptedVersion) bool { return drop[x.Version] })
	a.Unknown = slices.DeleteFunc(a.Unknown, func(x state.AcceptedSegment) bool { return dropS[x.ObjectID] })
	left := len(a.Versions) + len(a.Unknown)
	cleared := a.Incomplete && left == 0
	if left == n && !cleared {
		return nil
	}
	if cleared {
		a.Incomplete = false
	}
	if err := v.ss.dir.SaveAccepted(a); err != nil {
		return failed(fmt.Errorf("engine: saving accepted: %w", err), false)
	}
	return nil
}

// forgetRecordedAside drops from the anchors a key-file pass leaves each
// set-aside entry of a key file the pass records (F-225: "one that
// authenticates leaves the list", read as "is recorded" [judgement; the
// accept-whole design's open item 4]), after the pass, at its one caller
// (Vault.runKeys, which Open, Unlock and a refresh run), so the key code
// itself is unchanged (finding key-code-edits). A file the binding leaves
// recorded nowhere stays set aside, and Locks no more than before.
func forgetRecordedAside(res *passResult) {
	a := res.anchors
	if len(a.SetAside) == 0 {
		return
	}
	rec := map[[sha256.Size]byte]bool{}
	for _, e := range a.Entries {
		rec[e.SHA256] = true
	}
	n := len(a.SetAside)
	kept := slices.DeleteFunc(slices.Clone(a.SetAside), func(s state.SetAside) bool { return rec[s.SHA256] })
	if len(kept) != n {
		c := *a
		c.SetAside = kept
		res.anchors, res.anchorsChanged = &c, true
	}
}
