// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The rest of step 7 of accepting the folder (the slice 4 plan's 4.8 step
// 7; design 7.7's table, with the dated notes the step7 prototype proposes
// beside them), which the revision of sub-steps 11 and 12 left refused:
// seen/xx, seen/tags, own, refused, accepted and the manifest, each damaged
// in both copies; from the step7 prototype, with the three fixes of its
// check (the main Claude session's decision J23 of 2026-12-15). A durable
// file of a newer schema is still refused, since this build never writes
// one (stateRefusal).

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// stateDamage is what step 7 rebuilds beyond its key half, read from the
// durable files noted damaged (sessionState.damaged).
type stateDamage struct {
	// seen marks the damaged seen/xx files, by shard.
	seen    [256]bool
	anySeen bool
	tags    bool
	// own: own/chain or an own shard is damaged, or the manifest, which
	// alone says which own files were written; chain: own/chain is;
	// ownShards names the damaged own shards.
	own, chain bool
	ownShards  []string
	refused    bool
	accepted   bool
	manifest   bool
	// present holds, while the manifest is damaged, the durable files of
	// which a copy is present (state.Dir.DurablePresent): a damaged seen/xx
	// file with nothing to hold and no copy present is not written, since
	// the rebuilt manifest does not name it and it then loads as empty
	// [judgement: so a manifest lost beside the 256 seen/xx files, of which
	// most were never written, costs no 512 synced writes, about 12.5 s on
	// darwin/arm64 in TestAcceptWithDamagedState].
	present map[string]bool
	// unknown names a damaged file step 7 has no row for; none is expected.
	unknown []string
}

// notePresent fills d.present while the manifest is damaged.
func (v *Vault) notePresent(d *stateDamage) error {
	if !d.manifest {
		return nil
	}
	names, err := v.ss.dir.DurablePresent()
	if err != nil {
		return failed(fmt.Errorf("engine: listing this device's state: %w", err), true)
	}
	d.present = map[string]bool{}
	for _, n := range names {
		d.present[n] = true
	}
	return nil
}

// damageOf returns what step 7 rebuilds, from the files noted damaged.
func (v *Vault) damageOf() *stateDamage {
	d := &stateDamage{}
	for _, n := range v.ss.damaged {
		switch {
		case n == "anchors", n == "keyfiles":
			// The key half (keyStateRebuild).
		case n == "seen/tags":
			d.tags = true
		case strings.HasPrefix(n, "seen/"):
			b, err := hex.DecodeString(n[len("seen/"):])
			if err != nil || len(b) != 1 {
				d.unknown = append(d.unknown, n)
				continue
			}
			d.seen[b[0]], d.anySeen = true, true
		case n == "own/chain":
			d.own, d.chain = true, true
		case strings.HasPrefix(n, "own/"):
			if _, _, ok := parseOwnShardName(n); !ok {
				d.unknown = append(d.unknown, n)
				continue
			}
			d.own = true
			d.ownShards = append(d.ownShards, n)
		case n == "refused":
			d.refused = true
		case n == "accepted":
			d.accepted = true
		case n == "the manifest":
			d.manifest, d.own = true, true
		default:
			d.unknown = append(d.unknown, n)
		}
	}
	return d
}

// ownShardName returns the name of the own shard own/<tag>-<n>, as the state
// folder names it (state's ownShardName).
func ownShardName(tag [16]byte, n uint32) string {
	return "own/" + hex.EncodeToString(tag[:]) + "-" + strconv.FormatUint(uint64(n), 10)
}

// parseOwnShardName returns the tag and number of the own shard name.
func parseOwnShardName(name string) (tag [16]byte, n uint32, ok bool) {
	rest, ok := strings.CutPrefix(name, "own/")
	if !ok {
		return tag, 0, false
	}
	tagHex, num, ok := strings.Cut(rest, "-")
	tb, err := hex.DecodeString(tagHex)
	if !ok || err != nil || len(tb) != len(tag) {
		return tag, 0, false
	}
	k, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return tag, 0, false
	}
	copy(tag[:], tb)
	return tag, uint32(k), true
}

// ownNames returns the names of the own files of this device's state: those
// the manifest names, or, while the manifest is damaged and cannot name
// them, those of which a copy is present (state.Dir.DurablePresent); none
// while the manifest is of a newer schema, which accepting refuses
// (stateRefusal).
func (v *Vault) ownNames() ([]string, error) {
	names, err := v.ss.dir.LoadManifest()
	switch {
	case err == nil:
	case errors.Is(err, state.ErrDamaged):
		if names, err = v.ss.dir.DurablePresent(); err != nil {
			return nil, failed(fmt.Errorf("engine: listing this device's state: %w", err), true)
		}
	case errors.Is(err, state.ErrNewer):
		return nil, nil
	default:
		return nil, failed(fmt.Errorf("engine: loading the manifest: %w", err), true)
	}
	return slices.DeleteFunc(names, func(n string) bool { return !strings.HasPrefix(n, "own/") }), nil
}

// loadOwnAndRefused loads, for the plan, every own file the manifest names,
// own/chain and each own shard, and refused, one at a time, and notes the
// damaged or newer ones (noteLoad), so that the plan lists them and S4-7
// starts before the person types anything: Open loads only the own shard of
// own/chain's latest line, and nothing after Open reads refused again (the
// plan's 4.8, "for which it loads every own file the manifest names";
// finding damaged-older-own-shard-blocks-accepting).
func (v *Vault) loadOwnAndRefused() error {
	names, err := v.ownNames()
	if err != nil {
		return err
	}
	for _, n := range names {
		var lerr error
		if n == "own/chain" {
			_, lerr = v.ss.dir.LoadOwnChain()
		} else if tag, k, ok := parseOwnShardName(n); ok {
			_, lerr = v.ss.dir.LoadOwnTag(tag, k)
		} else {
			continue
		}
		if err := v.noteLoad(n, lerr); err != nil {
			return err
		}
	}
	_, err = v.ss.dir.LoadRefused()
	return v.noteLoad("refused", err)
}

// foundDamaged notes that accepting found the durable file name damaged or
// newer (loadErr) after the plan, which did not list it, and returns the
// error that stops the acceptance, wrapping loadErr, so state.ErrDamaged or
// state.ErrNewer: the next plan lists the file, and the next acceptance
// rebuilds it, or refuses one of a newer schema. Found before step 2,
// nothing is written; later, what was saved stays, as after a crash (the
// plan's 3.5) [judgement: not ErrPlanChanged, whose text speaks of the
// vault folder]. Any other load error is returned as noteLoad gives it.
func (v *Vault) foundDamaged(name string, loadErr error) error {
	if err := v.noteLoad(name, loadErr); err != nil {
		return err
	}
	return fmt.Errorf("engine: %s of this device's state was found damaged or newer while accepting; plan again: %w", name, loadErr)
}

// factsCand is a facts file that step 5 and step 7 read again: one of the
// range of a damaged seen/xx file, or an own one while own is damaged.
// lined: an own line of an own shard that loaded whole records it, so
// ownGone judges it; absent: step 5 found it neither delivered nor arriving,
// and listed it.
type factsCand struct {
	id                 wire.ObjectID
	own, lined, absent bool
}

// factsCands returns, in ascending order of object id, the facts files of
// the ranges of the damaged seen/xx files, and, while own is damaged, every
// own facts file (state.Dir.FactsIDs): the segments this device admitted or
// sealed whose rows or lines it may have lost [judgement: a facts file is
// written before its segment's row or line, so one may also name a segment
// a crash kept from them, which is then listed or restored too]. It holds an
// object id and three flags a file, 19 bytes, in a list sized by a first
// listing that only counts, so it never holds twice that while it grows
// [judgement: 3.8 MB at 200,000 facts files, when every seen/xx file is
// damaged and the seen set in memory, which would hold about 40 bytes a
// row, is empty], and reads no facts file.
func (v *Vault) factsCands(d *stateDamage) ([]factsCand, error) {
	if !d.anySeen && !d.own {
		return nil, nil
	}
	want := func(id [16]byte, own bool) bool { return d.seen[id[0]] || own && d.own }
	n := 0
	err := v.ss.dir.FactsIDs(func(id [16]byte, own bool) error {
		if want(id, own) {
			n++
		}
		return nil
	})
	if err != nil {
		return nil, failed(fmt.Errorf("engine: listing the facts files: %w", err), true)
	}
	out := make([]factsCand, 0, n)
	err = v.ss.dir.FactsIDs(func(id [16]byte, own bool) error {
		if want(id, own) && len(out) < n {
			out = append(out, factsCand{id: wire.ObjectID(id), own: own})
		}
		return nil
	})
	if err != nil {
		return nil, failed(fmt.Errorf("engine: listing the facts files: %w", err), true)
	}
	return out, nil
}

// markLined marks the candidate of object id id, if any, as recorded by a
// whole own line.
func markLined(cands []factsCand, id wire.ObjectID) {
	i, ok := slices.BinarySearchFunc(cands, id, func(c factsCand, id wire.ObjectID) int { return bytes.Compare(c.id[:], id[:]) })
	if ok {
		cands[i].lined = true
	}
}

// copyNames returns, by object id, a name under which the listing
// identified a copy of the segment (listSession.misnamed), within S4-11's
// budget.
func (v *Vault) copyNames() map[wire.ObjectID]string {
	m := map[wire.ObjectID]string{}
	for name, f := range v.list.misnamed {
		m[f.id] = name
	}
	return m
}

// deliveredBytes returns the segment of object id id when it is delivered
// now, read again at its correct name, or under the name copies gives, and
// hashing to id (F-012, F-014, F-019); nil otherwise. It reads at most the
// segment cap and one byte (readSegment). Only the context's end is an
// error.
func (v *Vault) deliveredBytes(ctx context.Context, id wire.ObjectID, copies map[wire.ObjectID]string) ([]byte, error) {
	names := []string{format.SegmentPath(id)}
	if c, ok := copies[id]; ok {
		names = append(names, c)
	}
	for _, rel := range names {
		b, err := readSegment(ctx, v.s, trimLog(rel), format.SegmentMaxSize)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			continue
		}
		if wire.ObjectIDOf(b) == id {
			return b, nil
		}
	}
	return nil, nil
}

// presentNow reports whether the segment of object id id, which no seen row
// holds, counts as present as F-222 judges a seen segment: delivered at its
// correct name (a file the listing keeps by object id, listSession.named),
// identified under another name (copies), or listed at its correct name
// while it arrives within Limits.Grace of its first-seen time (F-018,
// F-188); or delivered at its correct name now, read again and identified,
// since a listing keeps no record of a segment it admits while S4-7 holds
// (lister.classify), which then has no row either (a finding of the step7
// prototype, own-present-under-s4-7-judged-gone).
func (v *Vault) presentNow(ctx context.Context, id wire.ObjectID, copies map[wire.ObjectID]string, now time.Time, rowLost bool) (bool, error) {
	if m := v.list.named[id[0]]; m != nil && m[id] != nil {
		return true, nil
	}
	if _, ok := copies[id]; ok {
		return true, nil
	}
	// A segment whose row step 7 lost has no grace left to wait in: bytes at
	// its name that do not hash yet do not keep it unlisted (finding
	// step7-row-dropped-named-nowhere of the step 7 check; decision J23).
	if a := v.list.arriving[format.SegmentPath(id)]; !rowLost && a != nil && now.Sub(time.Unix(0, a.firstSeen)) < v.o.Limits.Grace {
		return true, nil
	}
	b, err := v.deliveredBytes(ctx, id, nil)
	return b != nil, err
}

// clearShard drops from the session the rows of shard b of the seen set and
// their first-missing times, before step 7 writes its damaged seen/xx file
// again, so the seen set in memory is what the rebuilt file holds; rows that
// a session added before the damage was found are among them.
func (v *Vault) clearShard(b byte) {
	v.seen.shards[b] = seenShard{}
	if v.sent != nil {
		v.sent.first[b], v.sent.kept[b], v.sent.dirty[b] = nil, 0, true
	}
}

// restoreShard returns the rows step 7 writes in the damaged seen/xx file of
// shard b (design 7.7's table, the seen/xx row, "the accepted segments
// present"): for each candidate of b's range (factsCands) that step 5 did
// not find absent, the row of its segment when it is delivered now, at its
// correct name or as a copy, read again, hashing to its object id, and
// opening under a key the ring holds, whatever that key is now, as a row
// of the seen set merges (S4-2): the row records its correct name, its
// length, no modification time, so the next listing reads it once and
// records one (rowUpdate) [judgement], and its chain fields; the sentinel
// finds it at the next listing, which is full (endStop). What the seen
// lists of those segments name is folded into fold, for seen/tags. A
// segment that cannot be read or opened now gets no row, and is classed by
// the next listing as any segment the seen set does not hold [judgement:
// its row was lost with the file]; it is returned in lost, unless this
// acceptance drops it, which step 5 listed, so that step 6 lists it before
// it writes the file (resetSeen; finding step7-present-at-step5-gone-at-step6
// of the review of sub-step 11's landing, the main Claude session's
// decision J36 of 2026-12-15). Each segment is read once, held only while
// its row is made. Only the context's end is an error.
func (v *Vault) restoreShard(ctx context.Context, b byte, cands []factsCand, copies map[wire.ObjectID]string, fold *tagFold, dropped []wire.ObjectID) (out []state.SeenEntry, lost []factsCand, err error) {
	for i := range cands {
		c := &cands[i]
		if c.id[0] != b || c.absent {
			continue
		}
		seg, err := v.deliveredBytes(ctx, c.id, copies)
		if err != nil {
			return nil, nil, err
		}
		var opened *format.Segment
		class := segRefused
		if seg != nil {
			if h, _, herr := format.ParseSegment(seg); herr == nil {
				opened, class = openSegment(v.ring, h.KeyID, seg)
			}
		}
		if class != segAdmitted {
			if !holds(dropped, c.id) {
				lost = append(lost, *c)
			}
			continue
		}
		e := seenEntryOf(seg, c.id, opened, 0)
		// A row this acceptance drops stays a gone entry, with its chain
		// fields, though its file came back meanwhile (finding
		// dropped-row-restored-gone-only-in-memory of the step 7 check;
		// decision J23).
		if holds(dropped, c.id) {
			e.Gone = true
			out = append(out, e)
			continue
		}
		out = append(out, e)
		fold.add(c.id, &e, opened.Seen)
	}
	return out, lost, nil
}

// rebuiltTags returns seen/tags rebuilt from the rows the seen set keeps
// (design 7.7's table, the seen/tags row), after step 6 when seen/tags or
// a seen/xx file was damaged: for each tag of a row not gone, its highest
// sequence number, the smaller object id at a tie, as a refresh keeps it
// (tagTouch), with that row's SHA-256, read from its seen/xx file one file
// at a time; each tag in seen/tags' order when it loaded whole, the others
// after it in the seen set's order; the highest sequence numbers named that
// seen/tags held when it loaded whole; and what the seen lists of the rows
// step 7 restored name (fold), within the budget of seen/tags, past which
// tags are dropped and counted as a refresh drops them (tagFold.apply). A
// tag left with no merged number and no named number leaves the file.
// While seen/tags was damaged, the numbers named by the seen lists of the
// rows kept are lost, until later segments' seen lists name them again
// [judgement: only withholding, warn-only (F-233), and slice 5's seen list
// read them].
func (v *Vault) rebuiltTags(old *state.SeenTags, fold *tagFold) (*state.SeenTags, int, error) {
	top := map[uint32]*seenRow{}
	v.seen.each(func(r *seenRow) {
		if r.flags&rowGone != 0 {
			return
		}
		if x := top[r.tag]; x == nil || r.seq > x.seq || (r.seq == x.seq && bytes.Compare(r.id[:], x.id[:]) < 0) {
			top[r.tag] = r
		}
	})
	hashes, err := v.topHashes(top)
	if err != nil {
		return nil, 0, err
	}
	out := &state.SeenTags{Tags: make([]state.SeenTag, 0, len(top))}
	done := map[uint32]bool{}
	put := func(e state.SeenTag, i uint32, ok bool) {
		if r := top[i]; ok && r != nil {
			e.HighestSeq, e.HighestHash = r.seq, hashes[r.id]
			done[i] = true
		} else {
			e.HighestSeq, e.HighestHash = 0, [32]byte{}
		}
		if e.HighestSeq != 0 || e.HighestNamed != 0 {
			out.Tags = append(out.Tags, e)
		}
	}
	for _, e := range old.Tags {
		i, ok := v.seen.tagAt[e.Tag]
		put(e, i, ok)
	}
	for i, tag := range v.seen.tags {
		if !done[uint32(i)] && top[uint32(i)] != nil {
			put(state.SeenTag{Tag: tag}, uint32(i), true)
		}
	}
	tags, dropped := fold.apply(out, v.o.seenTagsBudget())
	return tags, dropped, nil
}

// topHashes returns the SHA-256 of each row of top, read from the seen/xx
// files, each loaded once and dropped before the next.
func (v *Vault) topHashes(top map[uint32]*seenRow) (map[wire.ObjectID][32]byte, error) {
	byShard := map[byte][]wire.ObjectID{}
	for _, r := range top {
		byShard[r.id[0]] = append(byShard[r.id[0]], r.id)
	}
	out := make(map[wire.ObjectID][32]byte, len(top))
	for _, b := range slices.Sorted(mapsKeys(byShard)) {
		name := fmt.Sprintf("seen/%02x", b)
		sh, err := v.ss.dir.LoadSeenShard(b)
		if err != nil {
			return nil, v.foundDamaged(name, err)
		}
		want := byShard[b]
		for _, e := range sh.Entries {
			if id := wire.ObjectID(e.ObjectID()); slices.Contains(want, id) {
				out[id] = e.SHA256
			}
		}
	}
	return out, nil
}

// rebuildOwn is the own row of step 7 (design 7.7's table; the plan's 4.8
// step 7): own/chain with a fresh tag from Options.Source, not all zero and
// not one sealed under before, at sequence 1 with a zero previous hash
// (F-102 to F-104), the tags this device sealed under before kept in
// OldTags (R7-1, step 8's "keep every own record"): own/chain's, with its
// tag, when it loaded whole, else those the own shards name [judgement];
// then each damaged own shard written again with no line, its lines being
// lost, so that no later load of it stops the vault again.
//
// own/chain comes first (the main Claude session's decision J94 of
// 2026-12-30, on finding J93-1 of the adversarial check of its decision
// J93; the slice 5 plan's note of that date beside S5-32). A damaged shard
// can be the one that holds own/chain's next number, whose line can name a
// segment that reached the folder; written again empty before own/chain, a
// crash or a failed save between the two would leave a whole state that
// goes on under the old tag at that number, and the next commit would seal
// a second segment at it. Slice 4 wrote the shards first, judging that a
// crash before own/chain left a whole state that continued the old tag,
// which held while no own line was real. With own/chain first, a crash
// between the two leaves a damaged shard of an old tag, which Open does
// not load, since it loads only the current tag's shards, and which the
// next plan of accepting finds and lists (loadOwnAndRefused); no number
// can be used twice meanwhile, the tag being fresh. The session's own
// record is set right after own/chain's save (ownSession; the slice 5
// plan's S5-32): it is what was saved, the fresh tag's shard 0 held as
// loaded empty, since no file can exist under a tag just drawn (decision
// J94, point 3). Only the segments of this session in the folder that the
// view does not hold (ownSession.written), which no file records, are
// kept from the record it replaces, as a draw keeps them (drawn): an
// acceptance is none of the ends of the slice 5 plan's S5-24, and a retry
// of a batch whose segment the view does not hold would otherwise write
// the change twice under the fresh tag.
func (v *Vault) rebuildOwn(d *stateDamage) error {
	var old [][16]byte
	if !d.chain {
		c, err := v.ss.dir.LoadOwnChain()
		if err != nil {
			return v.foundDamaged("own/chain", err)
		}
		old = slices.Clone(c.OldTags)
		if c.Tag != ([16]byte{}) {
			old = append(old, c.Tag)
		}
	} else {
		names, err := v.ownNames()
		if err != nil {
			return err
		}
		for _, n := range names {
			if tag, _, ok := parseOwnShardName(n); ok && !slices.Contains(old, tag) {
				old = append(old, tag)
			}
		}
		slices.SortFunc(old, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	}
	// The draw that the fork rule shares (freshTag; the slice 5 plan's S5-3).
	fresh, err := freshTag(v.o.Source, old)
	if err != nil {
		return err
	}
	chain := &state.OwnChain{Tag: fresh, NextSeq: 1, OldTags: old}
	if err := v.ss.dir.SaveOwnChain(chain); err != nil {
		return failed(fmt.Errorf("engine: saving own/chain: %w", err), false)
	}
	// The fresh tag, at sequence 1, has no own shard yet: its shard 0 is
	// held as loaded empty (decision J94, point 3). The written segments
	// still wait (S5-24).
	own := &ownSession{}
	if v.ss.own != nil {
		own.written = v.ss.own.written
	}
	v.ss.own = own
	v.ss.own.drawn(chain)
	// The record replaced, only its written segments still wait
	// (Status.Waiting.Own; the slice 5 plan's S5-33).
	v.publishOwnWaits()
	for _, n := range d.ownShards {
		tag, k, _ := parseOwnShardName(n)
		if err := v.ss.dir.SaveOwnTag(tag, k, &state.OwnShard{}); err != nil {
			return failed(fmt.Errorf("engine: saving %s: %w", n, err), false)
		}
	}
	return nil
}

// rebuildRest is the rest of step 7 after the seen reset (design 7.7's
// table; the plan's 4.8 step 7): own (rebuildOwn); refused, saved empty
// until slice 6 judges the refused segments present again [judgement, as
// the plan says]; then, when the manifest was damaged, RebuildManifest,
// which names every durable file present now, once each damaged one is
// written [judgement: with the manifest whole, each save of step 7 marks
// its file written, and RebuildManifest would only drop the name of a file
// missing in both copies, which the plan noted and step 7 wrote]. Then
// S4-7 ends (endStop).
func (v *Vault) rebuildRest(d *stateDamage) error {
	if d.own {
		if err := v.rebuildOwn(d); err != nil {
			return err
		}
	}
	if d.refused {
		if err := v.ss.dir.SaveRefused(&state.Refused{}); err != nil {
			return failed(fmt.Errorf("engine: saving refused: %w", err), false)
		}
	}
	if d.manifest {
		if err := v.ss.dir.RebuildManifest(); err != nil {
			return failed(fmt.Errorf("engine: rebuilding the manifest: %w", err), false)
		}
	}
	v.endStop()
	return nil
}

// endStop ends S4-7 once step 7 has written every durable file noted
// damaged, at the end of the rest of step 7 (rebuildRest), or as its key
// half ends when only anchors and keyfiles were (keyStateRebuild; the main
// Claude session's decision J79 of 2026-12-26): none is damaged any more,
// none of a newer schema is durable
// (stateRefusal refused it), anchors no longer has to be rebuilt, and Status
// and the view take it (noteStateBad). The next listing is full (fullNext),
// since a listing kept no record of a segment it admitted while S4-7 held
// (lister.classify), and reads one again only when it lists its folder.
func (v *Vault) endStop() {
	v.ss.damaged, v.ss.durableBad, v.ss.anchorsLost = nil, false, false
	v.list.fullNext = true
	v.noteStateBad(false)
}
