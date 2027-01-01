// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"bytes"
	"container/heap"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The sentinel of the seen set (F-222; design 5.6; the slice 4 plan's 3.2
// steps 3 and 8, built in its sub-step 8). It keeps one first-missing time
// for each seen row (the owner's choice (a) on the plan's question Q31):
// set when the sentinel first finds the row's segment missing or not
// delivered, under any name and whether or not its folder can be listed,
// and cleared only once it finds the segment present, so that no rename,
// shard folder that cannot be listed, or restart starts it again. The times
// are kept in this device's state in one rebuildable file for each shard of
// the seen set (state.SentinelShard, sentinel/xx), each written only when
// its times changed.
//
// Once a listing of log/ ends, each seen row that accepting the folder did
// not drop (gone rows, M2R-8, never count) is, by the narrow rule of the
// main Claude session's decision D1 of 2026-12-14 (verdict):
//   - present: its file at its correct name, as the last listing that listed
//     its shard folder whole found it, delivered or at the size and time the
//     row records, whatever the row's merge state or key (F-222: "a file at
//     its correct name ... has its recorded size"), that folder still
//     listable; or a copy that a listing identified by its object id under
//     another name (F-019, F-021) in a folder it can list, or past the budget
//     of S4-11 at the last full listing, which keeps no identification;
//   - not delivered, waiting its 24 hours (Limits.Grace) from its
//     first-missing time, only when a place that could hold that very
//     segment cannot be read: its own place (its shard folder cannot be
//     listed now, or its file at its correct name is not delivered or not
//     ready); a file of log/ under another name, not ready, whose file name
//     begins with its object id in lower-case hexadecimal, as every sync
//     client's conflict or rename name keeps it; a sync client's placeholder
//     whose file name wraps its file name, visible, as "<name>.icloud",
//     whatever the placeholder reads as (placeholderOf); a shard folder
//     of log/ that cannot be listed now (not ready, or past the budget of
//     folders and failed at the last full listing) whose name begins with its
//     shard name, as a sync client's "<xx> (1)" does; a copy the session
//     identified in a folder that cannot be listed now; or one of those
//     files that a listing passed over, past S4-10's share of unknown names,
//     since the last full listing (rowOver; lister.passOver);
//   - missing otherwise: report-only at once.
//
// The name hints only grant the wait, and fail closed: a copy renamed to a
// name without its object id, a file moved into another shard's folder, a
// placeholder past the budget of S4-11, and a placeholder whose name begins
// with ".", iCloud's own stub among them, count as missing (the dated notes
// beside F-222 and beside the plan's sub-step 8; the main Claude session's
// decision E2 of 2026-12-14). A listing now names a hidden file
// (store.HiddenLister), but counts a hidden placeholder as a place only for
// this device's own segments (lister.hiddenOwn; the owner's answer to the
// slice 5 plan's question P-35, its addition, decision J98), so for a seen
// row the residual stands by decision E2 alone, which the main Claude
// session's decision J99 of 2026-12-31, point 5, keeps.
//
// While a listing goes, each shard folder of log/ that it lists whole, or
// finds gone, is folded (lister.foldShard): a row of it that the same rule
// finds missing, with what the listing knows by then, sets the provisional
// verdict, so every view published after it in that refresh is report-only
// (the plan's 3.2 step 3); its folders found gone are folded before the
// first batch, but those beside which another folder's name begins with
// their shard name, as a sync client's rename gives, which are folded once
// every folder is listed (decision D4). The view is report-only while a
// row is missing, or has been not delivered for Limits.Grace since its
// first-missing time; Status lists the oldest of them, at most listCap,
// with a count of the rest (decision D5).

// The flags of a seenRow that the sentinel keeps, beside rowGone and
// rowUnmerged.
const (
	// rowAtName: the last listing that listed the row's shard folder whole
	// found its file at its correct name, delivered or at the size and time
	// the row records (rowHere at that listing's end).
	rowAtName uint16 = 1 << (iota + 2)
	// rowHere: this listing found it so; foldShard makes it rowAtName once
	// the folder's listing ends whole, and each listing starts with none
	// (listFolder), so what a listing that stopped or failed part way found
	// counts for no later one.
	rowHere
	// rowCopy: a listing identified a file of the row's object id under
	// another name and kept no identification of it, past the budget of
	// S4-11, since the last full listing; rowCopyNow: this full listing did.
	// A full listing's end makes rowCopyNow the new rowCopy, and each full
	// listing starts with none.
	rowCopy
	rowCopyNow
	// rowOver: a listing passed over, past S4-10's share of unknown names, a
	// file not delivered or not ready that could hold the row, which it
	// keeps no entry of (lister.passOver), since the last full listing;
	// rowOverNow: this full listing did. The row then waits its 24 hours, as
	// for such a file the listing keeps. Folded as rowCopy is.
	rowOver
	rowOverNow
	// rowCounts: the sentinel's last verdict (judge) counts the row toward
	// report-only, missing or not delivered for Limits.Grace since its
	// first-missing time, or past the times its shard keeps; accepting the
	// folder drops exactly these rows (the slice 4 plan's 4.8 steps 5 and 6;
	// the revision of sub-step 11, finding
	// sentinel-gives-no-full-verdict).
	rowCounts
	// rowHidden: accepting the folder kept the row, whose records the tree
	// from before the acceptance held, and the tree's rebuild could not read
	// it, so its versions left the view (finding
	// kept-arriving-hidden-after-accept of the review of sub-step 11's
	// landing; the main Claude session's decision J35 of 2026-12-15, its
	// option 1). Until a merge or a rebuild reads it again (Vault.merge,
	// rebuildInSession), or a later acceptance drops it (resetSeen), the
	// verdict holds the view report-only for it and Status names it, though
	// it does not count toward what accepting drops (judge, rejudge). Since
	// decision J49 of 2026-12-15 a later acceptance drops it once it is not
	// delivered, within its grace or past it, or counts (dropsRow), and an
	// acceptance drops every row the tree holds that is not delivered when
	// its plan is made; a row the plan took as delivered can still be one
	// the rebuild cannot read, as when a writer changed its bytes and kept
	// its size and time, or it became unreadable between the plan and the
	// rebuild. Since decision J59 of 2026-12-19 the rebuild lists each such
	// row in accepted, as a segment of unknown versions, before it
	// publishes its view (Vault.listUnread), so the mark, held in memory
	// only and lost at a restart, is a second guard of the session's views;
	// while S4-7 holds the rebuild lists nothing, and the mark is then what
	// has the acceptance that ends S4-7 drop the row and list its versions
	// (decisions J65 and J66 of 2026-12-19). Since decision J78 of
	// 2026-12-26 accepted's HeldUnlisted mark keeps on disk what a restart
	// loses of it: an Open that finds that mark lists each row its tree does
	// not hold, or, while S4-7 holds, marks each such row hidden, so that
	// the views stay report-only and Status names it until the acceptance
	// that ends S4-7 (Vault.relistAtOpen); and an acceptance counts a hidden
	// row among the rows its tree held (heldRow), so its rebuild lists one
	// it cannot read.
	rowHidden
	// rowHeld: the tree from before an acceptance held the row's records,
	// or the row was hidden (heldRow; decision J78), marked as the
	// acceptance's step 6 begins (Vault.markHeld); the next rebuild during
	// the session that ends lists in accepted a row it could not read
	// (Vault.listUnread; decision J59), unless S4-7 holds (decisions J65 and
	// J66), makes it rowHidden, and clears the mark (rebuildInSession). A
	// rebuild that fails, or whose listing fails, leaves the mark for the
	// next; a restart loses it, and accepted's HeldUnlisted mark, which step
	// 5 saved, has the next Open list the row (Vault.relistAtOpen).
	rowHeld
)

// here marks that this listing found the row's file at its correct name,
// delivered or as the row records it (F-222), whatever the row's merge
// state or key, unless accepting the folder dropped the row (M2R-8).
func (r *seenRow) here() {
	if r.flags&rowGone == 0 {
		r.flags |= rowHere
	}
}

// defaultReportOnlyList is the most seen segments Status.ReportOnly lists,
// the oldest first-missing first; the rest are counted in More (decision
// D5 of the main Claude session) [judgement].
const defaultReportOnlyList = 1024

// sentinelCaps lowers the sentinel's bounds, so a test reaches them with a
// few rows: the length of Status.ReportOnly.Segments (list), and the
// first-missing times kept for one shard of the seen set (rows).
type sentinelCaps struct {
	list, rows int
}

// sentinelList returns the most seen segments Status.ReportOnly lists.
func (o *Options) sentinelList() int {
	if o.sentCaps != nil && o.sentCaps.list > 0 {
		return o.sentCaps.list
	}
	return defaultReportOnlyList
}

// sentinelRows returns the most first-missing times the session keeps for
// one shard of the seen set: state's cap of a sentinel/xx file, which is
// seen/xx's, outside tests.
func (o *Options) sentinelRows() int {
	if o.sentCaps != nil && o.sentCaps.rows > 0 {
		return o.sentCaps.rows
	}
	return state.MaxSentinelRows
}

// sentinel is what the session keeps of the seen set's check. It is read and
// changed only under the gate.
type sentinel struct {
	// first holds, for each shard of the seen set, the first-missing time of
	// each of its rows by the row's place (seenShard.rows, to which rows are
	// only ever added), in nanoseconds since the Unix epoch, 0 for none:
	// plain arrays, not a map, allocated only while a row of the shard has a
	// time. kept counts the times each holds, at most capRows (the slice 4
	// plan's 5.7: a protected clock that cannot be kept counts as past its
	// grace); dirty marks the shards whose times changed since their
	// sentinel/xx file was saved, and newer those whose file is of a newer
	// schema, never written (design 6.1).
	first        [256][]int64
	kept         [256]int
	dirty, newer [256]bool
	capRows      int
	// reportOnly, segs and more are the last verdict (judge): report-only
	// while a seen segment is missing, or not delivered for Limits.Grace;
	// segs the oldest of them by first-missing time, at most listCap, and
	// more the count of the rest. provisional is set during a listing once a
	// row of a shard folder it listed whole, or found gone, is missing by
	// the same rule, so the views published after it are report-only.
	// hidden counts the rows of the verdict that hold it report-only only
	// as rows an acceptance kept and could not read again (rowHidden;
	// decision J35).
	reportOnly, provisional bool
	segs                    []SegmentRef
	more, listCap, hidden   int
}

// newSentinel returns the sentinel of a session whose options are o and
// whose state ss loaded: the first-missing times that ss's sentinel/xx files
// hold for rows the seen set holds, not gone, at most capRows a shard, those
// it drops marking their shard for a save.
func newSentinel(o *Options, ss *sessionState) *sentinel {
	s := &sentinel{capRows: o.sentinelRows(), listCap: o.sentinelList()}
	for b := range ss.sentinel {
		s.newer[b] = ss.sentinelNewer[b]
		sh := &ss.seen.shards[b]
		for _, m := range ss.sentinel[b] {
			i := sh.find(m.ObjectID)
			if i < 0 || sh.rows[i].flags&rowGone != 0 || s.kept[b] >= s.capRows {
				s.dirty[b] = true
				continue
			}
			// A time at or before the Unix epoch, which no clock of this
			// device gives, is kept as the earliest the session can.
			s.put(byte(b), i, max(m.Since, 1), len(sh.rows))
		}
		ss.sentinel[b] = nil
	}
	return s
}

// timeOf returns the first-missing time of row i of shard b, or 0.
func (s *sentinel) timeOf(b byte, i int) int64 {
	if f := s.first[b]; i < len(f) {
		return f[i]
	}
	return 0
}

// put gives row i of shard b, whose rows are n, the time t, which is not 0.
func (s *sentinel) put(b byte, i int, t int64, n int) {
	f := s.first[b]
	if len(f) < n {
		f = append(f, make([]int64, n-len(f))...)
		s.first[b] = f
	}
	if f[i] == 0 {
		s.kept[b]++
	}
	f[i] = t
}

// set gives row i of shard b, whose rows are n, the time t, and marks the
// shard for a save.
func (s *sentinel) set(b byte, i int, t int64, n int) {
	s.put(b, i, t, n)
	s.dirty[b] = true
}

// clear drops the time of row i of shard b, if it has one.
func (s *sentinel) clear(b byte, i int) {
	f := s.first[b]
	if i >= len(f) || f[i] == 0 {
		return
	}
	f[i] = 0
	s.dirty[b] = true
	if s.kept[b]--; s.kept[b] == 0 {
		s.first[b] = nil
	}
}

// save writes the sentinel/xx file of each shard whose times changed, but
// one of a newer schema (design 6.1), as timers is saved: with each batch of
// a listing and once it ends (Vault.saveTimers), and as the verdict is
// judged, before packs/ is listed (Vault.showVerdict). A failed save stops
// the refresh (design 6.3), and the shard is saved at the next save.
func (s *sentinel) save(d stateDir, set *seenSet) error {
	for b := range s.dirty {
		if !s.dirty[b] || s.newer[b] {
			continue
		}
		if err := d.SaveSentinelShard(byte(b), &state.SentinelShard{Rows: s.rowsOf(byte(b), set)}); err != nil {
			return failed(fmt.Errorf("engine: saving sentinel/%02x: %w", b, err), false)
		}
		s.dirty[b] = false
	}
	return nil
}

// rowsOf returns the first-missing times of shard b as its sentinel/xx file
// keeps them, in ascending order of object id.
func (s *sentinel) rowsOf(b byte, set *seenSet) []state.MissingRow {
	rows := make([]state.MissingRow, 0, s.kept[b])
	for i, t := range s.first[b] {
		if t != 0 {
			rows = append(rows, state.MissingRow{ObjectID: set.shards[b].rows[i].id, Since: t})
		}
	}
	slices.SortFunc(rows, func(x, y state.MissingRow) int { return bytes.Compare(x.ObjectID[:], y.ObjectID[:]) })
	return rows
}

// logFolders holds the name of the shard folder of log/ of each first byte
// of an object id, relative to the vault folder with a final "/", as the
// session keeps a folder that is not ready (listSession.unlisted), so the
// sentinel looks a row's own folder up without building its name.
var logFolders = func() (names [256]string) {
	for b := range names {
		names[b] = "log/" + shardNames[b] + "/"
	}
	return names
}()

// places is what one listing of log/ knows of the places of log/ that it
// could not read and that could hold a given seen segment (the narrow rule,
// decision D1), beside the row's own place, which the verdict looks up in
// the listing state at once: it is built from the session's listing state
// the first time the listing needs it, and added to as the listing goes
// (lister.places), not built again at each fold. Each entry names a
// candidate only, and the verdict reads the listing state it names again
// (lister.copyOf, lister.namedOut, lister.foldersOut): an entry whose file
// the listing has since read, refused, dropped or found gone counts no
// more, nor does one of a file that a shard folder listed whole in this
// listing no longer holds, which the listing sweeps only once that kind is
// listed (lister.stale).
type places struct {
	// copies holds, by object id, the names of the identifications of
	// misnamed files of log/ with that object id (listSession.misnamed).
	copies map[wire.ObjectID][]string
	// named holds, by object id, the names of the files of log/ under
	// another name that could hold that segment: one not ready
	// (listSession.arriving) whose file name begins with the object id, and
	// a placeholder whose file name wraps the segment's (placeholderOf),
	// not ready or refused (listSession.misRefused).
	named map[wire.ObjectID][]string
	// folders holds, for each first byte of an object id, the names of the
	// shard folders of log/ that could not be listed (listSession.unlisted),
	// relative to the vault folder with a final "/", whose names begin with
	// that byte's shard name and are not it.
	folders [256][]string
}

// places returns what the listing knows of the places of log/ it could not
// read, built once.
func (l *lister) places() *places {
	if l.idx != nil {
		return l.idx
	}
	p := &places{copies: map[wire.ObjectID][]string{}, named: map[wire.ObjectID][]string{}}
	l.idx = p
	for rel, m := range l.ls.misnamed {
		l.addCopy(rel, m.id)
	}
	for rel := range l.ls.arriving {
		l.addArriving(rel)
	}
	for rel := range l.ls.misRefused {
		l.addRefused(rel)
	}
	for name := range l.ls.unlisted {
		l.addFolder(name)
	}
	return p
}

// addCopy notes, once the places are built, the identification of the
// misnamed file rel of log/ as a copy of id.
func (l *lister) addCopy(rel string, id wire.ObjectID) {
	if p := l.idx; p != nil {
		p.copies[id] = append(p.copies[id], rel)
	}
}

// addArriving notes, once the places are built, the file rel of log/ not
// delivered or not ready: under another name, as one that could hold the
// segment whose object id its file name begins with, or that its file name
// wraps as a placeholder's.
func (l *lister) addArriving(rel string) {
	p := l.idx
	if p == nil {
		return
	}
	if _, fits := segmentNamed(rel); fits {
		return
	}
	id, ok := idPrefix(rel)
	if !ok {
		id, ok = placeholderOf(rel)
	}
	if ok {
		p.named[id] = append(p.named[id], rel)
	}
}

// addRefused notes, once the places are built, the misnamed file rel of
// log/ that a listing refused: a placeholder of the segment whose file name
// its name wraps.
func (l *lister) addRefused(rel string) {
	if p := l.idx; p != nil {
		if id, ok := placeholderOf(rel); ok {
			p.named[id] = append(p.named[id], rel)
		}
	}
}

// addFolder notes, once the places are built, the shard folder of log/
// name, relative to the vault folder with a final "/", that cannot be
// listed: one whose name begins with a shard name and is not it.
func (l *lister) addFolder(name string) {
	p := l.idx
	if p == nil {
		return
	}
	folder, ok := strings.CutPrefix(name, "log/")
	if !ok {
		return
	}
	folder = strings.TrimSuffix(folder, "/")
	if b, ok := shardPrefix(folder); ok && !isShardName(folder) {
		p.folders[b] = append(p.folders[b], name)
	}
}

// stale reports whether an entry of the file rel of log/, marked with the
// listing epoch epoch, names a file that a shard folder listed whole in this
// listing no longer holds: the listing drops such entries once every shard
// folder is listed (sweep), and the sentinel counts them gone at once.
func (l *lister) stale(rel string, epoch uint64) bool {
	return epoch != l.ls.epoch && (l.allWhole || l.whole[shardOf(rel)])
}

// folderOut reports whether the shard folder of log/ shard cannot be listed
// now: not ready (listSession.unlisted), or past the budget of folders and
// failed at the last full listing (listSession.farFailed).
func (l *lister) folderOut(shard string) bool {
	l.nameBuf = append(append(append(l.nameBuf[:0], "log/"...), shard...), '/')
	return l.ls.unlisted[string(l.nameBuf)] != nil || l.ls.farFailed[shard]
}

// copyOf reports whether the listing holds an identification of a copy of
// id in a folder it can list now (present), and whether it holds one in a
// folder that it cannot list now (out).
func (l *lister) copyOf(p *places, id wire.ObjectID) (present, out bool) {
	for _, rel := range p.copies[id] {
		m := l.ls.misnamed[rel]
		if m == nil || m.id != id || l.stale(rel, m.epoch) {
			continue
		}
		if !l.folderOut(shardOf(rel)) {
			return true, out
		}
		out = true
	}
	return false, out
}

// namedOut reports whether a file of log/ under another name that could
// hold the segment id cannot be read now (places.named).
func (l *lister) namedOut(p *places, id wire.ObjectID) bool {
	for _, rel := range p.named[id] {
		if a := l.ls.arriving[rel]; a != nil && !l.stale(rel, a.epoch) {
			return true
		}
		if _, ok := placeholderOf(rel); !ok {
			continue
		}
		if r := l.ls.misRefused[rel]; r != nil && !l.stale(rel, r.epoch) {
			return true
		}
	}
	return false
}

// foldersOut reports whether a shard folder of log/ whose name begins with
// the shard name of b, and is not it, cannot be listed now: one not ready,
// or one past the budget of folders that the last full listing could not
// list (listSession.farFailedPrefix).
func (l *lister) foldersOut(p *places, b byte) bool {
	if l.ls.farFailedPrefix[b] {
		return true
	}
	for _, name := range p.folders[b] {
		if l.ls.unlisted[name] != nil {
			return true
		}
	}
	return false
}

// ownArriving reports whether the file at the correct name of the segment
// id, in its shard folder b, was not delivered or not ready when the
// listing last read it, and is still there as far as the listing knows.
func (l *lister) ownArriving(id wire.ObjectID) bool {
	// log/<xx>/<32 hexadecimal characters>.ccj, built in place.
	l.nameBuf = append(l.nameBuf[:0], logFolders[id[0]]...)
	l.nameBuf = hex.AppendEncode(l.nameBuf, id[:])
	l.nameBuf = append(l.nameBuf, ".ccj"...)
	a := l.ls.arriving[string(l.nameBuf)]
	return a != nil && !(a.epoch != l.ls.epoch && (l.allWhole || l.whole[shardNames[id[0]]]))
}

// rowVerdict is what the sentinel finds of a seen row.
type rowVerdict uint8

const (
	rowPresent rowVerdict = iota
	rowWaiting
	rowMissing
)

// verdict gives the seen row r of shard b, not gone, by the narrow rule
// (the sentinel's comment above), with what the listing knows now: present,
// not delivered (waiting) or missing. own says whether the row's shard
// folder cannot be listed now (listSession.unlisted).
func (l *lister) verdict(r *seenRow, b byte, own bool) rowVerdict {
	if r.flags&rowCopy != 0 || r.flags&rowAtName != 0 && !own {
		return rowPresent
	}
	p := l.places()
	present, out := l.copyOf(p, r.id)
	switch {
	case present:
		return rowPresent
	case own, out, r.flags&rowOver != 0, l.ownArriving(r.id), l.namedOut(p, r.id), l.foldersOut(p, b):
		return rowWaiting
	}
	return rowMissing
}

// foldShard ends this listing's look at the rows of shard b, whose
// correct-name folder it listed whole (whole) or found gone (gone), or
// could not list (neither): rowHere becomes rowAtName, or no row keeps
// rowAtName in a folder gone; a folder the listing could not list keeps
// rowAtName, nothing in it counting as gone, though the verdict then counts
// its rows not delivered. The rows are then marked (markShard).
func (l *lister) foldShard(b byte, whole, gone bool) {
	sh := &l.set.shards[b]
	for i := range sh.rows {
		r := &sh.rows[i]
		switch {
		case whole && r.flags&rowHere != 0:
			r.flags |= rowAtName
		case whole, gone:
			r.flags &^= rowAtName
		}
		r.flags &^= rowHere
	}
	l.markShard(b)
}

// markShard sets the provisional verdict, so that the views published
// after it in this refresh are report-only (the plan's 3.2 step 3), when a
// row of shard b counts toward report-only by the verdict's own rule, with
// what the listing knows by now: missing, or not delivered past its grace
// at the listing's time as judge counts it (clock), its first-missing time
// Limits.Grace old or more, or none kept while its shard holds capRows
// times. The listing marks each shard folder of log/ of seen rows as it
// passes it in name order: once its listing ends whole or fails, as it
// finds it gone, or as it leaves it unlisted now, its time unchanged and
// its next try not come (lister.list), so a row whose grace ends at this
// refresh holds the views published after its folder, as a row found
// missing does (finding grace-expiry-views-not-report-only of the reviews
// of the plan's sub-step 8, parts 1 to 4). A view published before the
// row's folder is passed is not report-only, the residual decision D4
// records; and a shard at its cap of times can be marked where judge then
// finds room, as a row present frees it [judgement: fail closed]. Nothing
// is marked while the last verdict already makes every view report-only.
func (l *lister) markShard(b byte) {
	s := l.v.sent
	if s.provisional || s.reportOnly {
		return
	}
	sh := &l.set.shards[b]
	own := len(sh.rows) > 0 && l.ls.unlisted[logFolders[b]] != nil
	at, grace := max(l.now.UnixNano(), 1), int64(l.v.o.Limits.Grace)
	for i := range sh.rows {
		r := &sh.rows[i]
		if r.flags&(rowGone|rowCopy) != 0 || r.flags&rowAtName != 0 && !own {
			continue
		}
		vd := l.verdict(r, b, own)
		if vd == rowPresent {
			continue
		}
		first, _, past := s.clock(b, i, at)
		if vd == rowMissing || past || at-first >= grace {
			s.provisional = true
			l.v.provisional.Store(true)
			return
		}
	}
}

// admitted returns the sentinel's flags of the row of p, a segment this
// listing admitted now: one read at its correct name is found there
// (rowHere), which the end of its shard folder's listing makes rowAtName;
// one read from a copy under another name counts through that copy's
// identification, which the listing keeps, or, past the budget of S4-11,
// keeps none of (rowCopy, and rowCopyNow at a full listing, so that it
// counts until the next full listing, as for a row's copy found past that
// budget in read), not up to the next full listing whatever became of a
// copy that the listing identified (finding copy-admission-delays-deletion
// of the check of the revised design of sub-step 8).
func (l *lister) admitted(p *pendingSeg) uint16 {
	switch m := l.ls.misnamed[p.rel]; {
	case p.rel == format.SegmentPath(p.id):
		return rowHere
	case m != nil && m.id == p.id:
		return 0
	case l.full:
		return rowCopy | rowCopyNow
	}
	return rowCopy
}

// endCopies makes, at the end of a full listing of log/, the copies past the
// budget of S4-11 that it identified (rowCopyNow) the ones that count until
// the next (rowCopy), and so the files past S4-10's share of unknown names
// that it passed over (rowOverNow, rowOver), for the seen rows. This
// device's own marks keep what this listing gave again, or what stands in a
// folder it did not list whole, and drop the rest (ownSession.endFull;
// ownWhole, logWhole): a mark lasts until the next full listing that reads
// its folder whole (the main Claude session's decision J99 of 2026-12-31,
// point 2, on findings P37-2 and H-3 of the adversarial checks of the
// owner's answers to the slice 5 plan's questions P-37 and P-35's
// addition); a seen row's rowOver and rowCopy still last only to the next
// full listing, as slice 4 built them.
func (l *lister) endCopies() {
	l.v.ss.own.endFull(l.ownWhole, l.logWhole())
	l.set.each(func(r *seenRow) {
		f := r.flags &^ (rowCopy | rowCopyNow | rowOver | rowOverNow)
		if r.flags&rowCopyNow != 0 {
			f |= rowCopy
		}
		if r.flags&rowOverNow != 0 {
			f |= rowOver
		}
		r.flags = f
	})
}

// ownWhole reports whether this full listing listed the shard folder shard
// of log/ whole or found it gone, so that nothing in it that an own mark
// records stands unread: every shard at once (listWhole), or by the test by
// which list sweeps a folder's entries, which also tells a folder past the
// budget of folders that this listing could not list, since the own marks'
// folders are among those it keeps track of (newFolderListing).
func (l *lister) ownWhole(shard string) bool {
	return l.allWhole || l.markWhole != nil && l.markWhole(shard)
}

// logWhole reports whether this full listing listed every shard folder of
// log/ whole: at once (listWhole), or with no folder of log/ left not ready
// (listSession.unlisted), which every folder it could not list is now, and
// none past the budget of folders that it could not list (farUnread).
func (l *lister) logWhole() bool {
	if l.allWhole {
		return true
	}
	if l.farUnread {
		return false
	}
	for name := range l.ls.unlisted {
		if strings.HasPrefix(name, "log/") {
			return false
		}
	}
	return true
}

// pick is a seen segment behind report-only with its first-missing time.
type pick struct {
	first int64
	ref   SegmentRef
}

// before orders picks: the older first-missing time first, then by object
// id.
func (a pick) before(b pick) bool {
	if a.first != b.first {
		return a.first < b.first
	}
	return bytes.Compare(a.ref.ObjectID[:], b.ref.ObjectID[:]) < 0
}

// picks keeps the oldest picks, at most listCap of them: a heap whose top is
// the newest, so a selection never holds a list of every row.
type picks []pick

func (h picks) Len() int           { return len(h) }
func (h picks) Less(i, j int) bool { return h[j].before(h[i]) }
func (h picks) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *picks) Push(x any)        { *h = append(*h, x.(pick)) }
func (h *picks) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// judge is the sentinel's verdict once a listing of log/ ends (the plan's
// 3.2 steps 3 and 8; F-222; Q31 (a)), by verdict's rule: a row present loses
// its first-missing time; any other keeps the one it has, or takes the
// listing's time now, unless its shard holds capRows times already, when it
// counts as past the grace (the plan's 5.7); a time ahead of now, after the
// clock went back, is set to now (design 6.4). A gone row (M2R-8) never
// counts and keeps no time. The view is report-only while a row is
// missing, or not delivered for Limits.Grace since its first-missing time,
// and while a row an acceptance kept could not be read again (rowHidden;
// the main Claude session's decision J35 of 2026-12-15), which does not
// count toward what accepting drops, with its first-missing time, or the
// listing's time when it keeps none; the oldest listCap of those rows are
// kept for Status, by a bounded selection, and the rest counted.
func (l *lister) judge() {
	s := l.v.sent
	at := max(l.now.UnixNano(), 1)
	grace := int64(l.v.o.Limits.Grace)
	vl := newVerdictList(s.listCap)
	for b := range l.set.shards {
		sh := &l.set.shards[b]
		own := len(sh.rows) > 0 && l.ls.unlisted[logFolders[b]] != nil
		for i := range sh.rows {
			r := &sh.rows[i]
			r.flags &^= rowCounts
			if r.flags&rowGone != 0 {
				s.clear(byte(b), i)
				continue
			}
			ref := SegmentRef{Tag: l.set.tag(r), Seq: r.seq, ObjectID: r.id}
			vd := l.verdict(r, byte(b), own)
			if vd == rowPresent {
				s.clear(byte(b), i)
				vl.addHidden(r, pick{first: at, ref: ref})
				continue
			}
			first, fresh, past := s.clock(byte(b), i, at)
			if fresh {
				s.set(byte(b), i, at, len(sh.rows))
			}
			if vd == rowWaiting && !past && at-first < grace {
				vl.addHidden(r, pick{first: first, ref: ref})
				continue
			}
			r.flags |= rowCounts
			vl.add(pick{first: first, ref: ref})
		}
	}
	vl.done(s)
}

// verdictList is a verdict's selection while it is judged (judge, and
// rejudge after accepting the folder): the oldest picks, at most cap of
// them, in a heap whose top is the newest, and the count of every row that
// counts toward report-only.
type verdictList struct {
	h      picks
	total  int
	cap    int
	hidden int
}

func newVerdictList(listCap int) *verdictList {
	return &verdictList{h: make(picks, 0, min(listCap, 64)), cap: listCap}
}

// add counts the row of pk toward report-only, and keeps it while it is
// among the oldest cap.
func (vl *verdictList) add(pk pick) {
	vl.total++
	switch {
	case len(vl.h) < vl.cap:
		heap.Push(&vl.h, pk)
	case pk.before(vl.h[0]):
		vl.h[0] = pk
		heap.Fix(&vl.h, 0)
	}
}

// addHidden adds the row r of pk, which does not count toward what
// accepting drops, as add does when an acceptance kept it and could not
// read it again (rowHidden; decision J35), and counts it in hidden.
func (vl *verdictList) addHidden(r *seenRow, pk pick) {
	if r.flags&rowHidden == 0 {
		return
	}
	vl.hidden++
	vl.add(pk)
}

// done makes the selection s's verdict: report-only while a row counts, or
// is hidden (addHidden), the oldest of them for Status, and the count of
// the rest.
func (vl *verdictList) done(s *sentinel) {
	s.segs = vl.oldest()
	s.more = vl.total - len(vl.h)
	s.reportOnly, s.provisional, s.hidden = vl.total > 0, false, vl.hidden
}

// oldest returns the picks the selection kept, the oldest first (before):
// Status's report-only list, and the plan's list of the segments accepting
// the folder drops (oldestDropped).
func (vl *verdictList) oldest() []SegmentRef {
	slices.SortFunc(vl.h, func(a, b pick) int {
		switch {
		case a.before(b):
			return -1
		case b.before(a):
			return 1
		}
		return 0
	})
	refs := make([]SegmentRef, len(vl.h))
	for i, pk := range vl.h {
		refs[i] = pk.ref
	}
	return refs
}

// showVerdict makes the sentinel's verdict, judged once a listing of log/
// ends (judge), the session's at once, before packs/ is listed (the plan's
// 3.2 step 3): the sentinel/xx files whose first-missing times changed are
// saved (sentinel.save; timers waits for the listing's end, its save being
// the costly one), the view is published again when its report-only
// changed, but at Open, which publishes once at its end, and Status takes
// the verdict. So a refresh that fails after it, as when packs/ cannot be
// listed, has kept the times and shows the verdict, and the next key-file
// pass publishes no verdict that Status does not give (findings
// verdict-unsaved-when-refresh-fails-after-judge and
// packs-failure-hides-verdict of the reviews of the plan's sub-step 8,
// parts 1 to 4). A failed save is returned once the view and Status show
// the verdict, and its shards are saved at the next save [judgement: a
// view turned report-only acts on nothing, and one turned back rests on
// the listing that found the segments, not on state]. It reports whether
// it published a view. The sentinel's files are saved under one hold of
// the bound of history queries (holdBound; the main Claude session's
// decision J26 of 2026-12-15).
func (v *Vault) showVerdict(atOpen bool) (published bool, err error) {
	release := v.holdBound()
	err = v.sent.save(v.ss.dir, v.seen)
	release()
	if !atOpen {
		published = v.republish()
	}
	v.sfacts.Store(v.sent.facts())
	v.provisional.Store(v.sent.provisional)
	return published, err
}

// facts returns what s's last verdict gives Status.
func (s *sentinel) facts() *sentFacts {
	return &sentFacts{segs: s.segs, more: s.more, reportOnly: s.reportOnly, hidden: s.hidden}
}

// clock returns the first-missing time of row i of shard b, not present,
// at the listing's time at, by judge's rule: the time the row keeps; or at,
// for a row that keeps none, or one ahead of at after the clock went back
// (design 6.4), which judge then gives it (fresh); or, for a row that keeps
// none while its shard holds capRows times, at with past set, the row then
// counting as past its grace (the plan's 5.7).
func (s *sentinel) clock(b byte, i int, at int64) (first int64, fresh, past bool) {
	switch first = s.timeOf(b, i); {
	case first != 0 && first <= at:
		return first, false, false
	case first != 0 || s.kept[b] < s.capRows:
		return at, true, false
	}
	return at, false, true
}

// sentFacts is what the sentinel's last verdict gives Status: the oldest
// seen segments behind report-only, how many more there are, and whether
// it holds the view report-only, for StopReportOnly (the main Claude
// session's decision E5 of 2026-12-14); hidden counts those of them that
// an acceptance kept and could not read again (rowHidden; decision J35).
type sentFacts struct {
	segs       []SegmentRef
	more       int
	reportOnly bool
	hidden     int
}

// shardPrefix returns the first byte of the object ids whose shard name the
// folder name begins with: two lower-case hexadecimal characters.
func shardPrefix(folder string) (byte, bool) {
	if len(folder) < 2 || !isShardName(folder[:2]) {
		return 0, false
	}
	return shardByte(folder[:2]), true
}

// shardByte returns the first byte of the object ids of the shard name
// shard (isShardName).
func shardByte(shard string) byte {
	nibble := func(c byte) byte {
		if c <= '9' {
			return c - '0'
		}
		return c - 'a' + 10
	}
	return nibble(shard[0])<<4 | nibble(shard[1])
}

// idPrefix returns the object id that the file name of rel, a name of log/
// relative to the vault folder, begins with, in lower-case hexadecimal.
func idPrefix(rel string) (wire.ObjectID, bool) {
	base := rel[strings.LastIndexByte(rel, '/')+1:]
	if len(base) < 32 {
		return wire.ObjectID{}, false
	}
	return wire.ParseHash32(base[:32])
}

// placeholderOf returns the object id of the segment whose file name
// "<32 lower-case hexadecimal characters>.ccj" the file name of rel, a name
// of log/ relative to the vault folder, wraps as a sync client's placeholder
// that renames the file, "<name>.icloud", with or without a leading "."
// (the main Claude session's decision D1). iCloud's own stub is the hidden
// form (docs/sync-root-markers.md, iCloud Drive on macOS: "a hidden stub
// whose name ends in .icloud" [recall, as that file marks it]). The store
// gives a listing no name that begins with "." as an Item (F-016, F-017;
// store.Store.List), so a seen row is judged on the visible form alone,
// which is not known to be iCloud's: a residual that decision E2 of
// 2026-12-14 keeps. The hidden form reaches the engine only through
// store.HiddenLister, for this device's own segments (hiddenPlaceholderOf).
func placeholderOf(rel string) (wire.ObjectID, bool) {
	base := rel[strings.LastIndexByte(rel, '/')+1:]
	inner, ok := strings.CutSuffix(strings.TrimPrefix(base, "."), ".icloud")
	if !ok {
		return wire.ObjectID{}, false
	}
	hash, ok := strings.CutSuffix(inner, ".ccj")
	if !ok || len(hash) != 32 {
		return wire.ObjectID{}, false
	}
	return wire.ParseHash32(hash)
}

// hiddenPlaceholderOf is placeholderOf for a hidden name alone: the object
// id of the segment whose file name the file name of rel wraps as
// ".<name>.icloud", iCloud's own stub of a file it keeps only online
// [recall, as docs/sync-root-markers.md marks it], which a listing meets
// only through store.HiddenLister (lister.hiddenOwn, Vault.listLine; the
// owner's answer to the slice 5 plan's question P-35, its addition).
func hiddenPlaceholderOf(rel string) (wire.ObjectID, bool) {
	if !strings.HasPrefix(rel[strings.LastIndexByte(rel, '/')+1:], ".") {
		return wire.ObjectID{}, false
	}
	return placeholderOf(rel)
}
