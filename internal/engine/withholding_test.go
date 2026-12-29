// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"crypto/sha256"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
)

// The device tags of withholding's test: A writes a segment whose seen list
// names B's 13, and B wrote 1 to 13.
const (
	tagA byte = 0x0a
	tagB byte = 0x0b
)

// withFix is a vault folder holding B's segments 1 to 12 under K1, each
// naming the one before as its previous segment (F-104), and A's segment 1,
// whose seen list names B's 13 (F-108), with a session of it once opened.
type withFix struct {
	t     *testing.T
	lv    *listingVault
	o     Options
	clock *fakeClock
	f     *store.Folder
	root  string
	prev  [32]byte // the SHA-256 of B's 12
	v     *Vault
}

// newWithFix returns the fixture, its folder planted, not opened.
func newWithFix(t *testing.T, name string) *withFix {
	x := &withFix{t: t, lv: newListingVault(t, name)}
	x.o, x.clock = testOptions(t, name)
	x.f = newVaultFolder(t)
	x.root = x.f.Root()
	putKeyFile(t, x.f, 0, x.lv.kf0)
	for seq := uint64(1); seq <= 12; seq++ {
		b := x.lv.tv.segmentOf(x.lv.k1, tagB, seq, x.prev, folderPut(tagB, byte(seq), 1))
		x.plant(b)
		x.prev = sha256.Sum256(b)
	}
	x.plant(segmentSeen(x.lv.tv, x.lv.k1, tagA, 1, [32]byte{}, []format.SeenEntry{{Tag: [16]byte{tagB}, Seq: 13}}, folderPut(tagA, 1, 1)))
	return x
}

// plant puts the segment b at its correct name in log/ and returns that
// name, relative to the vault folder.
func (x *withFix) plant(b []byte) string {
	rel := "log/" + segName(b)
	plantFile(x.t, x.root, rel, b)
	return rel
}

// open opens a session of the fixture with u, closing the one it had.
func (x *withFix) open(u Unlocker) {
	x.t.Helper()
	if x.v != nil {
		x.v.Close()
	}
	x.v = mustOpen(x.t, x.f, u, x.o)
	v := x.v
	x.t.Cleanup(func() { v.Close() })
}

// at sets the clock to x.clock's epoch and d, and refreshes.
func (x *withFix) at(d time.Duration) {
	x.t.Helper()
	x.clock.Set(fakeEpoch.Add(d))
	mustRefresh(x.t, x.v)
}

// withheld fails unless Status counts n withheld tags, past of them past
// the grace, the oldest first seen at oldest when n > 0, and unless the
// view is not report-only (F-233: warn-only) and timers keeps n first-seen
// times of withheld tags, the oldest at oldest.
func (x *withFix) withheld(when string, n, past int, oldest time.Time) {
	x.t.Helper()
	w := x.v.Status().Waiting.Withheld
	x.t.Logf("%s: Status counts %d withheld, %d past the grace, the oldest first seen at %v; the view report-only %v", when, w.Count, w.PastGrace, w.Oldest.UTC(), x.v.Snapshot().ReportOnly())
	if w.Count != n || w.PastGrace != past || n > 0 && !w.Oldest.Equal(oldest) {
		x.t.Errorf("%s: Status counts %d withheld, %d past the grace, the oldest first seen at %v; want %d, %d, at %v", when, w.Count, w.PastGrace, w.Oldest.UTC(), n, past, oldest)
	}
	if x.v.Snapshot().ReportOnly() {
		x.t.Errorf("%s: the view is report-only; withholding is warn-only (F-233)", when)
	}
	tm := loadTimers(x.t, x.o.StateRoot, x.lv.tv.ID)
	if len(tm.Withheld) != n || n > 0 && (tm.Withheld[0].Tag != [16]byte{tagB} || tm.Withheld[0].Seq != 13 || tm.Withheld[0].FirstSeen != oldest.UnixNano()) {
		x.t.Errorf("%s: timers keeps the withheld tags %+v; want %d, B's 13 first seen at %v", when, tm.Withheld, n, oldest)
	}
}

// shows fails unless the view shows the folder of B's segment seq as want
// says.
func (x *withFix) shows(when string, seq byte, want bool) {
	x.t.Helper()
	if _, ok := x.v.Snapshot().Node(format.NodeID{tagB, seq}); ok != want {
		x.t.Errorf("%s: the view shows the folder of B's %d: %v; want %v", when, seq, ok, want)
	}
}

// TestWithholdingWarnOnly checks withholding (F-233; design 5.6 and 11.6;
// the slice 4 plan's 3.2 step 8, built in its sub-step 8): merged seen lists
// name B's 13 while B's 1 to 12 are delivered, merged here, so B is
// withheld: Status counts it at once and past the grace only 24 hours after
// this device first found it so, a time kept in timers across a restart,
// and the view is never report-only, since this device never saw B's 13
// (design 6.6, C7; M2-D33). Its cases:
//   - B's 13 merged once it arrives ends it, and timers keeps no time;
//   - B's 13 held under F-036 counts as delivered: its records are not
//     merged and it stops writes (StopNewerFormat), and B is not withheld
//     while it is there, from the chain fields the listing keeps of it (the
//     slice 4 plan's 2.3 and 4.9); once it is gone B is withheld, from then;
//   - B's 13 waiting under a retired key counts as delivered: after a key
//     replacement that makes K2 current and K1 superseded, unlocked with K2's
//     password, B's 13 sealed under K1 waits for slice 6 (S4-2), unmerged,
//     and B is not withheld;
//   - B's 13 waiting for its key does not count: sealed under a key this
//     device does not hold, its tag cannot be read, so B is withheld, and so
//     it is once this device reads it: no unreadable segment of log/ counts
//     for a tag it might be of;
//   - many tags, 20,000 that seen lists only name, each withheld (finding
//     withheld-share-allocs-every-refresh): with S4-10's share of the kind
//     at its default each keeps a time, and with the share lowered to 100
//     the 100 least by their bytes keep one, the rest counted past it;
//     either way the next refresh, which finds nothing new, allocates under
//     4 KiB for withholding and the listing's facts together
//     (runtime.MemStats.TotalAlloc, which does not depend on the machine's
//     load).
//
// The rules it cites are the rules it checks besides withholding itself:
// F-233 stays in ci/rules-later.txt until slice 6, which builds its hold and
// refused clauses (the slice 4 plan's decision Q6; M2R-15), so the test
// cites F-108, the seen list that names B's 13, which the merge folds into
// seen/tags, and F-036, the held segment that is not merged and stops
// writes yet counts as delivered.
//
// Rules: F-108, F-036.
// Break it by: make a withheld tag turn the view report-only (every step
// of the first four cases at which a tag is withheld fails); or keep no
// chain fields in the rows of held and retired segments (the held and
// retired cases fail); or count a segment waiting for its key as one that
// may reach any tag (the key case fails); or give a withheld tag the time
// of each listing that finds it so (the first case's steps from a minute
// before 24 hours to the Open after the restart, the key case's at 24
// hours, and the many tags' case at the default share, whose next refresh
// allocates over 4 KiB, fail); or keep a tag withheld once a delivered
// segment reaches it (the merged step and the retired case fail); or build
// the facts' list of first-seen times at every refresh, or a map of every
// tag withheld at every run (the many tags' case: the next refresh
// allocates over 4 KiB); or let the greatest tags take the room of the
// share (the many tags' case with a share of 100 keeps others than the
// least).
func TestWithholdingWarnOnly(t *testing.T) {
	t.Run("warned after 24 hours, never report-only", withholdingWarned)
	t.Run("B's 13 held under F-036 counts as delivered", withholdingHeld)
	t.Run("B's 13 waiting under a retired key counts as delivered", withholdingRetired)
	t.Run("B's 13 waiting for its key does not count", withholdingNoKey)
	t.Run("many tags, a refresh that finds nothing new", withholdingCost)
}

// withholdingCost is the case of many tags withheld (finding
// withheld-share-allocs-every-refresh of the reviews of the plan's sub-step
// 8, parts 6 and 7): seen/tags holds 20,000 tags that seen lists only name,
// each withheld. With S4-10's share of the kind at its default, each keeps
// a time; with the share lowered to 100, the 100 least tags by their bytes
// keep one and the others are counted past it. Either way the next refresh,
// which finds nothing new, allocates under 4 KiB for withholding and the
// listing's facts together (runtime.MemStats.TotalAlloc, which does not
// depend on the machine's load), where a list of every tag would take 20,000
// entries.
func withholdingCost(t *testing.T) {
	const n = 20_000
	tags := &state.SeenTags{Tags: make([]state.SeenTag, n)}
	for i := range n {
		tags.Tags[i] = state.SeenTag{Tag: [16]byte{0x77, byte(i >> 8), byte(i)}, HighestNamed: 5}
	}
	for _, share := range []int{0, 100} {
		o, _ := testOptions(t, "withholding cost")
		if share > 0 {
			o.shares = lowShares(&o, func(sh *timerShares) { sh.withheld = share })
		}
		ls := newListSession(&state.Timers{}, o.tableCaps().segBytes, o.timerShares(), shareUse{})
		l := &lister{v: &Vault{o: o}, ls: ls, ss: &sessionState{seenTags: tags}, now: fakeEpoch}
		l.withhold()
		ls.facts(nil)
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		l.now = fakeEpoch.Add(time.Minute)
		l.withhold()
		f := ls.facts(nil)
		runtime.ReadMemStats(&m1)
		kept := min(n, o.timerShares().withheld)
		least := true
		for tag := range ls.withheld {
			least = least && int(tag[1])<<8|int(tag[2]) < kept
		}
		t.Logf("a share of %d: %d tags keep a time, %d past the share; the next refresh allocated %d bytes", o.timerShares().withheld, len(ls.withheld), ls.withheldOver, m1.TotalAlloc-m0.TotalAlloc)
		if len(ls.withheld) != kept || ls.withheldOver != n-kept || len(f.withheld) != kept || !least {
			t.Errorf("a share of %d: %d tags keep a time, the least %v, %d past the share, %d times in the facts; want %d, the least, %d and %d", o.timerShares().withheld, len(ls.withheld), least, ls.withheldOver, len(f.withheld), kept, n-kept, kept)
		}
		if got := m1.TotalAlloc - m0.TotalAlloc; got > 4<<10 {
			t.Errorf("a share of %d: a refresh that finds nothing new allocated %d bytes for withholding and the facts; want under 4 KiB", o.timerShares().withheld, got)
		}
	}
}

func withholdingWarned(t *testing.T) {
	x := newWithFix(t, "withholding warned")
	x.open(x.lv.u)
	t0 := fakeEpoch
	for seq := byte(1); seq <= 12; seq++ {
		x.shows("at Open", seq, true)
	}
	x.withheld("at Open, B's 1 to 12 merged and B's 13 named", 1, 0, t0)
	x.at(x.o.Limits.Grace - time.Minute)
	x.withheld("a minute before 24 hours", 1, 0, t0)
	x.at(x.o.Limits.Grace)
	x.withheld("at 24 hours", 1, 1, t0)
	x.clock.Set(t0.Add(x.o.Limits.Grace + time.Hour))
	x.open(x.lv.u)
	x.withheld("at the Open after a restart, 25 hours on", 1, 1, t0)
	x.plant(x.lv.tv.segmentOf(x.lv.k1, tagB, 13, x.prev, folderPut(tagB, 13, 1)))
	x.at(x.o.Limits.Grace + 2*time.Hour)
	x.shows("once B's 13 is merged", 13, true)
	x.withheld("once B's 13 is merged", 0, 0, time.Time{})
}

func withholdingHeld(t *testing.T) {
	x := newWithFix(t, "withholding held")
	held := x.plant(x.lv.tv.held(x.lv.k1, tagB, 13, x.prev, folderPut(tagB, 13, 1)))
	x.open(x.lv.u)
	st := x.v.Status()
	if st.NeedsNewer.NewerFormat != 1 || !slices.ContainsFunc(st.Stops, func(s WriteStop) bool { return s.Reason == StopNewerFormat }) {
		t.Errorf("B's 13 held: Status counts %d held segments with stops %+v; want 1 and StopNewerFormat (F-036)", st.NeedsNewer.NewerFormat, st.Stops)
	}
	x.shows("B's 13 held", 13, false)
	x.withheld("B's 13 held under F-036", 0, 0, time.Time{})
	x.at(x.o.Limits.Grace)
	x.withheld("B's 13 held, 24 hours on", 0, 0, time.Time{})
	removeFile(t, x.root, held)
	x.at(x.o.Limits.Grace + time.Minute)
	x.withheld("B's 13 gone", 1, 0, fakeEpoch.Add(x.o.Limits.Grace+time.Minute))
}

func withholdingRetired(t *testing.T) {
	x := newWithFix(t, "withholding retired")
	tv, k1 := x.lv.tv, x.lv.k1
	k2 := tv.newKey(1)
	rec2 := tv.newKey(0).Key
	const p2 = "the second password"
	x.open(x.lv.u)
	x.withheld("at Open, K1 current", 1, 0, fakeEpoch)
	putKeyFile(t, x.f, 1, tv.keyFile(k2, 1, p2, withHistory(k1), withRecovery(&rec2)))
	x.clock.Set(fakeEpoch.Add(time.Minute))
	if err := x.v.Unlock(t.Context(), Unlocker{Password: []byte(p2), VaultID: tv.ID}); err != nil {
		t.Fatalf("Unlock with K2's password: %v", err)
	}
	if a := loadAnchors(t, x.o.StateRoot, tv.ID); !slices.Contains(a.Superseded, k1.ID) || !recordsKey(a, k2) {
		t.Fatalf("after K2's key replacement, anchors records superseded %x and K2's key file %v; want K1 superseded and K2's key file", a.Superseded, recordsKey(a, k2))
	}
	x.plant(tv.segmentOf(k1, tagB, 13, x.prev, folderPut(tagB, 13, 1)))
	x.at(2 * time.Minute)
	x.shows("B's 13 under the retired K1", 13, false)
	x.withheld("B's 13 waiting under the retired K1", 0, 0, time.Time{})
	x.at(x.o.Limits.Grace + time.Minute)
	x.withheld("B's 13 waiting under the retired K1, 24 hours on", 0, 0, time.Time{})
}

func withholdingNoKey(t *testing.T) {
	x := newWithFix(t, "withholding no key")
	k3 := x.lv.tv.newKey(0)
	x.plant(x.lv.tv.segmentOf(k3, tagB, 13, x.prev, folderPut(tagB, 13, 1)))
	x.open(x.lv.u)
	x.shows("B's 13 under a key this device does not hold", 13, false)
	x.withheld("B's 13 waiting for its key", 1, 0, fakeEpoch)
	x.at(x.o.Limits.Grace)
	x.withheld("B's 13 waiting for its key, 24 hours on", 1, 1, fakeEpoch)
}
