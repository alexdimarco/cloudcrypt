// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The listing of log/ and packs/, and the identification of the files of
// log/ (design 5.4; the slice 4 plan's 3.2 steps 2 and 3). Open lists every
// shard folder of both, and a refresh lists the shards whose time changed,
// those that hold a file whose next try has come, and every shard again
// each Limits.FullListing. Each shard is listed and handled before the
// next, so a listing holds about one shard's files, and through a
// store.BatchLister at most one batch of them (layout condition LR-18; the
// plan's R8).
//
// A file of log/ that is new, or whose size or time changed, is read whole
// and identified (format.IdentifySegment): under a name that fits F-014 its
// bytes must hash to that name, or it is not delivered (F-018); under any
// other name it is read by content (F-019). A delivered file whose header
// format.ParseSegment refuses is refused; the classification of the
// segments delivered, and what refuses them past their header, comes with
// sub-step 7 of the plan. The listing keeps what a later listing needs to
// tell a file it read before from one that changed: by object id, the size
// and time of each file read under its own name; by name, the
// identifications of misnamed files (timers.Misnamed), the misnamed files
// refused since the last full listing, and the files not delivered or not
// ready, with their first-seen times (timers.NotDelivered) and their next
// tries. A refusal of a misnamed file is remembered only by its object id
// past a full listing (F-162): each such file is read again at each full
// listing, whatever its size and time. packs/ is listed by name and size
// only (design 5.4.1), for the presence check of the plan's 3.2 step 8,
// which comes with sub-step 8.

// listedKinds are the kinds a listing walks, in its order.
var listedKinds = [...]store.Kind{store.KindSegment, store.KindPack}

// fileSig is a file's change signal as a listing gives it (design 5.4): its
// size and its modification time in nanoseconds since the Unix epoch.
type fileSig struct {
	size, mtime int64
}

// sigOf returns the change signal of the listed file it.
func sigOf(it store.Item) fileSig { return fileSig{size: it.Size, mtime: it.ModTime.UnixNano()} }

// listSession is what a vault session keeps about log/ and packs/ from one
// listing to the next (the slice 4 plan's 2.3 and 3.2 steps 2 and 3). It is
// read and changed only under the gate. Each entry carries the epoch of the
// last listing that listed its file, so a listing drops the entries of the
// files that the shards it listed no longer hold.
//
// Until sub-step 7 of the plan merges segments into the seen set, named
// holds an entry for every segment file read under its own name, so it
// grows with log/ [judgement: about 70 bytes a segment]; the seen set and
// the capped table of segments that cannot merge (the plan's segClass,
// S4-11) take its place then.
type listSession struct {
	// shardTimes holds, for each kind, the time the store gave each shard
	// folder when it was last listed (store.ShardTimer).
	shardTimes map[store.Kind]map[string]time.Time
	// lastFull is when every shard of both kinds was last listed: at Open,
	// then each Limits.FullListing.
	lastFull time.Time
	// epoch counts the listings.
	epoch uint64
	// named holds, by object id and in a map for each first byte, so for
	// each shard folder of a correct name, each file of log/ read under its
	// own name (F-014) whose bytes hash to it: its size and time as listed,
	// and whether its header was refused.
	named [256]map[wire.ObjectID]*namedFile
	// arriving holds, by name relative to the vault folder, each file of
	// log/ that was not delivered (F-018) or not ready (design 5.4, "Read
	// errors") when last read, and when it is read again.
	arriving map[string]*arrival
	// misnamed holds the identifications of misnamed files of log/, by
	// name relative to the vault folder: what timers.Misnamed keeps across
	// restarts (design 5.4).
	misnamed map[string]*misnamedFile
	// misRefused holds, by name relative to the vault folder, each
	// misnamed file of log/ refused since the last full listing: its size
	// and time, so it is not read again before the next full listing while
	// they stay the same (design 5.4; M2-D45).
	misRefused map[string]*misRefusal
	// refused holds the object ids of the misnamed files refused, with the
	// epoch of the listing that last found one: a file whose bytes hash to
	// one is not decoded again (F-162). It is cut at each full listing to
	// the ids that listing found.
	refused map[wire.ObjectID]uint64
}

// namedFile is a file of log/ read under its own name.
type namedFile struct {
	sig     fileSig
	refused bool
	epoch   uint64
}

// arrival is a file of log/ not delivered or not ready.
type arrival struct {
	sig fileSig
	// firstSeen is when this device first saw it not delivered, in
	// nanoseconds since the Unix epoch (F-188).
	firstSeen int64
	// next is when it is read again at an unchanged size and time, and
	// wait the wait that gave next (design 5.4's back-off).
	next  time.Time
	wait  time.Duration
	epoch uint64
}

// misnamedFile is the identification of a misnamed file of log/: its size
// and time as listed when it was read, and its object id.
type misnamedFile struct {
	sig   fileSig
	id    wire.ObjectID
	epoch uint64
}

// misRefusal is a misnamed file of log/ refused since the last full
// listing.
type misRefusal struct {
	sig   fileSig
	epoch uint64
}

// newListSession returns the listing state of a session whose timers, as
// loaded, hold t: the identifications of misnamed files survive a restart,
// so an unchanged copy is not read again (design 5.4).
func newListSession(t *state.Timers) *listSession {
	ls := &listSession{
		shardTimes: map[store.Kind]map[string]time.Time{},
		arriving:   map[string]*arrival{},
		misnamed:   map[string]*misnamedFile{},
		misRefused: map[string]*misRefusal{},
		refused:    map[wire.ObjectID]uint64{},
	}
	for _, m := range t.Misnamed {
		if strings.HasPrefix(m.Name, "log/") {
			ls.misnamed[m.Name] = &misnamedFile{sig: fileSig{size: int64(m.Size), mtime: m.ModTime}, id: m.ObjectID}
		}
	}
	return ls
}

// namedOf returns the entry of the file of log/ read under the name of the
// object id id, or nil.
func (ls *listSession) namedOf(id wire.ObjectID) *namedFile { return ls.named[id[0]][id] }

// setNamed sets the entry of the file of log/ read under the name of id.
func (ls *listSession) setNamed(id wire.ObjectID, n *namedFile) {
	if ls.named[id[0]] == nil {
		ls.named[id[0]] = map[wire.ObjectID]*namedFile{}
	}
	ls.named[id[0]][id] = n
}

// shardNames holds the name of the shard folder of each first byte of an
// object id (F-013, F-014).
var shardNames = func() (names [256]string) {
	for b := range names {
		names[b] = wire.ObjectID{byte(b)}.Shard()
	}
	return names
}()

// listFacts is what the last listing found that Status reports (design
// 5.8); it is published whole and never changed.
type listFacts struct {
	// notDelivered holds the first-seen times of the files of log/ listed
	// but not delivered or not ready (F-018, F-188).
	notDelivered []time.Time
}

// listFolder lists log/ and packs/ and identifies the files of log/ that
// are new, changed, or due to be read again (the slice 4 plan's 3.2 steps 2
// and 3): every shard at Open (atOpen) and at each full listing, otherwise
// the shards whose time changed and those that hold a file whose next try
// has come. It then saves timers, when what it holds of log/ changed and
// it is not of a newer schema (design 6.1; S4-7 leaves timers written), and
// publishes what Status reports. A store error, or a failed save of timers,
// stops it before it publishes anything (design 6.3); what it read is kept,
// and the next listing saves it.
//
// A listing is full at Open, once Limits.FullListing has passed since the
// last full one, and when the clock has gone back behind it, so a clock
// that went back does not put off the next full listing (design 6.4).
func (v *Vault) listFolder(ctx context.Context, now time.Time, atOpen bool) error {
	ls := v.list
	full := atOpen || now.Before(ls.lastFull) || !now.Before(ls.lastFull.Add(v.o.Limits.FullListing))
	ls.epoch++
	l := &lister{ctx: ctx, s: v.s, ls: ls, now: now, full: full, fullEvery: v.o.Limits.FullListing, seen: v.ss.firstSeenOf("log/")}
	l.due = ls.dueShards(now)
	for _, kind := range listedKinds {
		if err := l.list(kind); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return fmt.Errorf("engine: listing %v/: %w", kind, err)
		}
	}
	if full {
		ls.lastFull = now
		maps.DeleteFunc(ls.refused, func(_ wire.ObjectID, epoch uint64) bool { return epoch != ls.epoch })
	}
	t, changed := ls.timers(v.ss.timers)
	if changed && !v.ss.timersNewer {
		if err := v.ss.dir.SaveTimers(t); err != nil {
			return fmt.Errorf("engine: saving timers: %w", err)
		}
	}
	v.ss.timers = t
	v.lfacts.Store(ls.facts())
	return nil
}

// dueShards returns, by name, the shards of log/ that hold a file not
// delivered or not ready whose next try has come at now. A first-seen time
// ahead of now, and a next try more than its wait ahead of now, are first
// set back to now: the clock went back (design 6.4).
func (ls *listSession) dueShards(now time.Time) map[string]bool {
	due := map[string]bool{}
	for rel, a := range ls.arriving {
		if a.firstSeen > now.UnixNano() {
			a.firstSeen = now.UnixNano()
		}
		if a.next.Sub(now) > a.wait {
			a.next = now
		}
		if !now.Before(a.next) {
			due[shardOf(rel)] = true
		}
	}
	return due
}

// timers returns t with what the listing keeps of log/: a first-seen time
// for each file not delivered or not ready, and the identification of each
// misnamed file, each in name order after the entries of other folders,
// which are kept as t holds them. It returns t itself, and false, when the
// entries of log/ are those t holds.
func (ls *listSession) timers(t *state.Timers) (*state.Timers, bool) {
	inLog := func(name string) bool { return strings.HasPrefix(name, "log/") }
	var nd []state.NotDeliveredFile
	for _, rel := range slices.Sorted(maps.Keys(ls.arriving)) {
		nd = append(nd, state.NotDeliveredFile{Name: rel, FirstSeen: ls.arriving[rel].firstSeen})
	}
	var mis []state.MisnamedFile
	for _, rel := range slices.Sorted(maps.Keys(ls.misnamed)) {
		m := ls.misnamed[rel]
		mis = append(mis, state.MisnamedFile{Name: rel, Size: uint64(m.sig.size), ModTime: m.sig.mtime, ObjectID: m.id})
	}
	if slices.Equal(nd, slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return !inLog(f.Name) })) &&
		slices.Equal(mis, slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return !inLog(m.Name) })) {
		return t, false
	}
	out := *t
	out.NotDelivered = append(slices.DeleteFunc(slices.Clone(t.NotDelivered), func(f state.NotDeliveredFile) bool { return inLog(f.Name) }), nd...)
	out.Misnamed = append(slices.DeleteFunc(slices.Clone(t.Misnamed), func(m state.MisnamedFile) bool { return inLog(m.Name) }), mis...)
	return &out, true
}

// facts returns what Status reports of the listing.
func (ls *listSession) facts() *listFacts {
	f := &listFacts{}
	for _, a := range ls.arriving {
		f.notDelivered = append(f.notDelivered, time.Unix(0, a.firstSeen))
	}
	return f
}

// firstSeenOf returns the first-seen times that timers holds for the files
// whose names begin with prefix, by name relative to the vault folder.
func (ss *sessionState) firstSeenOf(prefix string) map[string]int64 {
	m := map[string]int64{}
	for _, nd := range ss.timers.NotDelivered {
		if strings.HasPrefix(nd.Name, prefix) {
			m[nd.Name] = nd.FirstSeen
		}
	}
	return m
}

// lister is one listing of log/ and packs/.
type lister struct {
	ctx       context.Context
	s         store.Store
	ls        *listSession
	now       time.Time
	full      bool
	fullEvery time.Duration
	// due holds the shards of log/ that hold a file whose next try has
	// come, and seen the first-seen times timers holds for files of log/.
	due  map[string]bool
	seen map[string]int64
}

// list lists the shard folders of kind that this listing lists, one at a
// time (layout condition LR-18): their names are the store's shard times'
// keys, taken now, so every folder F-017 makes a shard folder is listed. A
// store without store.ShardTimer cannot name its shards, so it gets one
// listing of every shard at once, as design 5.4 gives it a full listing
// each refresh, a listing held whole unless the store lists in batches. The
// entries of the files that the shards listed no longer hold are then
// dropped, and so are those of shard folders that have gone.
func (l *lister) list(kind store.Kind) error {
	st, ok := l.s.(store.ShardTimer)
	if !ok {
		if err := l.listShard(kind, ""); err != nil {
			return err
		}
		l.sweep(kind, nil)
		return nil
	}
	times, err := st.ShardTimes(l.ctx, kind)
	if err != nil {
		return err
	}
	last := l.ls.shardTimes[kind]
	listed := map[string]bool{}
	for _, shard := range slices.Sorted(maps.Keys(times)) {
		if old, ok := last[shard]; ok && old.Equal(times[shard]) && !l.full && !(kind == store.KindSegment && l.due[shard]) {
			continue
		}
		if err := l.ctx.Err(); err != nil {
			return err
		}
		if err := l.listShard(kind, shard); err != nil {
			return err
		}
		listed[shard] = true
	}
	l.ls.shardTimes[kind] = times
	if l.full {
		// Every shard folder there is was listed, so an entry the listing
		// did not list is of a file gone, also in a shard folder that went
		// while the device was off.
		l.sweep(kind, nil)
		return nil
	}
	for shard := range last {
		if _, ok := times[shard]; !ok {
			listed[shard] = true
		}
	}
	l.sweep(kind, listed)
	return nil
}

// listShard lists the shard folder shard of kind, "" for every shard at
// once, and handles each file it holds as it comes: through a
// store.BatchLister a batch at a time, so a shard folder that someone filled
// with very many files costs time, not memory (the plan's R8), and
// otherwise with List.
func (l *lister) listShard(kind store.Kind, shard string) error {
	handle := l.segment
	if kind == store.KindPack {
		handle = l.pack
	}
	each := func(items []store.Item) error {
		for _, it := range items {
			if err := handle(it); err != nil {
				return err
			}
		}
		return nil
	}
	if bl, ok := l.s.(store.BatchLister); ok {
		return bl.ListEach(l.ctx, kind, shard, each)
	}
	items, err := l.s.List(l.ctx, kind, shard)
	if err != nil {
		return err
	}
	return each(items)
}

// pack handles a file of packs/ as a listing finds it. Packs are listed by
// name and size only (design 5.4.1), for the presence check of the slice 4
// plan's 3.2 step 8, which sub-step 8 adds here; until then a listing reads
// nothing of them.
func (l *lister) pack(store.Item) error { return nil }

// segment handles a file of log/ as a listing finds it: one it read before
// at the same size and time is not read again, but for a file not
// delivered or not ready whose next try has come, and a misnamed file
// refused before the listing is full (F-162). Any other is read and
// identified.
func (l *lister) segment(it store.Item) error {
	rel := "log/" + it.Name
	sig := sigOf(it)
	id, fits := segmentNamed(rel)
	cur := l.ls.epoch
	if a := l.ls.arriving[rel]; a != nil {
		a.epoch = cur
		if a.sig == sig && l.now.Before(a.next) {
			return nil
		}
		return l.read(it, rel, sig, id, fits)
	}
	if fits {
		if n := l.ls.namedOf(id); n != nil {
			n.epoch = cur
			if n.sig == sig {
				return nil
			}
		}
		return l.read(it, rel, sig, id, fits)
	}
	if m := l.ls.misnamed[rel]; m != nil {
		m.epoch = cur
		if m.sig == sig {
			return nil
		}
	}
	if r := l.ls.misRefused[rel]; r != nil {
		r.epoch = cur
		if r.sig == sig && !l.full {
			return nil
		}
	}
	return l.read(it, rel, sig, id, fits)
}

// read reads the file of log/ it, of name rel and change signal sig, and
// identifies it (the slice 4 plan's 3.2 step 3; F-161 steps 1 to 3): claimed
// is the object id its name claims when the name fits F-014 (fits). A file
// gone since the listing is forgotten; one the store cannot read now is not
// ready, as one not delivered is (design 5.4, "Read errors"), never
// refused; one past the segment cap, or whose header format.ParseSegment
// refuses, is refused. A misnamed file is read by content, its object id
// the hash of its bytes (F-019), and a file whose object id is one of a
// file refused, or delivered under its own name, is not decoded again
// (F-021, F-162).
func (l *lister) read(it store.Item, rel string, sig fileSig, claimed wire.ObjectID, fits bool) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	b, err := readSegment(l.ctx, l.s, it.Name)
	switch {
	case err == nil:
	case l.ctx.Err() != nil:
		return l.ctx.Err()
	case errors.Is(err, fs.ErrNotExist):
		l.ls.forget(rel, claimed, fits)
		return nil
	case wire.ClassOf(err) == wire.TooLarge:
		l.refuse(rel, sig, claimed, fits, nil)
		return nil
	default:
		l.arrive(rel, sig, claimed, fits)
		return nil
	}
	id, _, err := format.IdentifySegment(rel, b)
	switch {
	case wire.ClassOf(err) == wire.NotDelivered:
		l.arrive(rel, sig, claimed, fits)
		return nil
	case err != nil:
		l.refuse(rel, sig, claimed, fits, nil)
		return nil
	}
	delete(l.ls.arriving, rel)
	if !l.decodes(id, b) {
		l.refuse(rel, sig, id, fits, &id)
		return nil
	}
	cur := l.ls.epoch
	if fits {
		l.ls.setNamed(id, &namedFile{sig: sig, epoch: cur})
		return nil
	}
	delete(l.ls.misRefused, rel)
	l.ls.misnamed[rel] = &misnamedFile{sig: sig, id: id, epoch: cur}
	return nil
}

// decodes reports whether the delivered segment b, of object id id, is not
// refused by its header (F-161 step 3; format.ParseSegment). The bytes of
// an object id are the object's (F-012), so a file whose object id is one
// of a file delivered under its own name answers as that file did, and one
// of a misnamed file refused is refused again, without decoding (F-021,
// F-162).
func (l *lister) decodes(id wire.ObjectID, b []byte) bool {
	if n := l.ls.namedOf(id); n != nil {
		return !n.refused
	}
	if _, ok := l.ls.refused[id]; ok {
		l.ls.refused[id] = l.ls.epoch
		return false
	}
	_, _, err := format.ParseSegment(b)
	return err == nil
}

// arrive records that the file rel is not delivered or not ready (design
// 5.4): its first-seen time is the one timers holds, or now, and it is read
// again once its size or time changes, or else after its wait, which is
// 1 minute after a read that found it changed or new, and twice the last
// one after a read at the same size and time, up to Limits.FullListing.
func (l *lister) arrive(rel string, sig fileSig, claimed wire.ObjectID, fits bool) {
	a := l.ls.arriving[rel]
	if a == nil {
		first := l.now.UnixNano()
		if t, ok := l.seen[rel]; ok && t <= first {
			first = t
		}
		a = &arrival{firstSeen: first}
		l.ls.arriving[rel] = a
	}
	w := retryFirst
	if a.wait > 0 && a.sig == sig {
		w = 2 * a.wait
	}
	w = min(w, l.fullEvery)
	a.sig, a.wait, a.next, a.epoch = sig, w, l.now.Add(w), l.ls.epoch
	delete(l.ls.misnamed, rel)
	delete(l.ls.misRefused, rel)
	if fits {
		delete(l.ls.named[claimed[0]], claimed)
	}
}

// refuse records that the file rel is refused: under its own name by its
// object id with its size and time, misnamed by its name only until the
// next full listing, and by the object id of its bytes, when known (id),
// past it (F-162).
func (l *lister) refuse(rel string, sig fileSig, claimed wire.ObjectID, fits bool, id *wire.ObjectID) {
	cur := l.ls.epoch
	delete(l.ls.arriving, rel)
	if fits {
		l.ls.setNamed(claimed, &namedFile{sig: sig, refused: true, epoch: cur})
		return
	}
	delete(l.ls.misnamed, rel)
	l.ls.misRefused[rel] = &misRefusal{sig: sig, epoch: cur}
	if id != nil {
		l.ls.refused[*id] = cur
	}
}

// forget drops what the listing keeps of the file rel, gone from log/.
func (ls *listSession) forget(rel string, claimed wire.ObjectID, fits bool) {
	delete(ls.arriving, rel)
	delete(ls.misnamed, rel)
	delete(ls.misRefused, rel)
	if fits {
		delete(ls.named[claimed[0]], claimed)
	}
}

// sweep drops the entries of the files of log/ in the shards listed, nil
// for every shard, that the listing did not list.
func (l *lister) sweep(kind store.Kind, listed map[string]bool) {
	if kind != store.KindSegment {
		return
	}
	cur := l.ls.epoch
	gone := func(rel string, epoch uint64) bool {
		return epoch != cur && (listed == nil || listed[shardOf(rel)])
	}
	maps.DeleteFunc(l.ls.arriving, func(rel string, a *arrival) bool { return gone(rel, a.epoch) })
	maps.DeleteFunc(l.ls.misnamed, func(rel string, m *misnamedFile) bool { return gone(rel, m.epoch) })
	maps.DeleteFunc(l.ls.misRefused, func(rel string, r *misRefusal) bool { return gone(rel, r.epoch) })
	for b, named := range l.ls.named {
		if listed == nil || listed[shardNames[b]] {
			maps.DeleteFunc(named, func(_ wire.ObjectID, n *namedFile) bool { return n.epoch != cur })
		}
	}
}

// shardOf returns the shard folder of rel, a name of log/ or packs/
// relative to the vault folder: its second part.
func shardOf(rel string) string {
	_, rest, _ := strings.Cut(rel, "/")
	shard, _, _ := strings.Cut(rest, "/")
	return shard
}

// segmentNamed returns the object id that rel, a name of log/ relative to
// the vault folder, names when rel fits a segment's pattern exactly (F-014,
// F-018): log/<xx>/<hash32>.ccj, the hash32 in lower-case hexadecimal and
// <xx> its first two characters. Any other name is misnamed (F-019).
func segmentNamed(rel string) (wire.ObjectID, bool) {
	hash, ok := strings.CutSuffix(rel[strings.LastIndexByte(rel, '/')+1:], ".ccj")
	if !ok {
		return wire.ObjectID{}, false
	}
	id, ok := wire.ParseHash32(hash)
	if !ok || format.SegmentPath(id) != rel {
		return wire.ObjectID{}, false
	}
	return id, true
}

// readSegment reads the segment file name of s whole, at most its cap and
// one byte (F-007, F-117).
func readSegment(ctx context.Context, s store.Store, name string) ([]byte, error) {
	rc, err := s.Get(ctx, store.KindSegment, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return wire.ReadCapped(rc, format.SegmentMaxSize)
}
