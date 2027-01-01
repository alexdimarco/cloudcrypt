// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/tree"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// statusSeen is what one arrangement of TestStatusFacts gives the checks
// that every arrangement shares: each Status it read, and the names, each
// relative to the vault folder, of the files it planted there, none of
// which a string of Status may hold (design 5.8).
type statusSeen struct {
	statuses []Status
	names    []string
}

// take reads v's Status, keeps it for the shared checks, and returns it in
// the form the cases compare (statusNormal).
func (s *statusSeen) take(v *Vault) Status {
	st := v.Status()
	s.statuses = append(s.statuses, st)
	return statusNormal(st)
}

// statusNormal returns st with each of its times in UTC and each of its
// empty lists nil, so that reflect.DeepEqual compares instants and lists,
// not locations and how a list was made. Status gives copies, so st's
// lists and pointers are its own.
func statusNormal(st Status) Status {
	utc := func(t *time.Time) {
		if !t.IsZero() {
			*t = t.UTC()
		}
	}
	w := &st.Waiting
	for _, c := range []*WaitCount{&w.NotDelivered, &w.ForKey, &w.RetiredKey, &w.Withheld, &w.DataMissing, &w.Own} {
		utc(&c.Oldest)
	}
	for i := range st.MissingData {
		utc(&st.MissingData[i].Since)
		if len(st.MissingData[i].Versions) == 0 {
			st.MissingData[i].Versions = nil
		}
	}
	for i := range st.SetAside {
		utc(&st.SetAside[i].Date)
	}
	if st.LastStateWriteFailure != nil {
		utc(&st.LastStateWriteFailure.Time)
	}
	if len(st.Locked) == 0 {
		st.Locked = nil
	}
	if len(st.ReportOnly.Segments) == 0 {
		st.ReportOnly.Segments = nil
	}
	if len(st.Stops) == 0 {
		st.Stops = nil
	}
	if len(st.MissingData) == 0 {
		st.MissingData = nil
	}
	if len(st.SetAside) == 0 {
		st.SetAside = nil
	}
	return st
}

// planted keeps rel, a file planted in the vault folder, for the check that
// no string of Status names it.
func (s *statusSeen) planted(rel ...string) { s.names = append(s.names, rel...) }

// statusCase is one arrangement of TestStatusFacts: the facts of Status it
// checks, by their paths (statusFacts), and the run that makes the
// arrangement and checks them.
type statusCase struct {
	name   string
	covers []string
	run    func(t *testing.T, seen *statusSeen)
}

// statusFacts returns the path of each fact of Status: each field, and each
// field of a field that is a struct of facts (ReportOnly, NeedsNewer,
// Waiting, Overflow), a slice, a pointer or a time being one fact.
func statusFacts() []string {
	var out []string
	st := reflect.TypeFor[Status]()
	for i := range st.NumField() {
		f := st.Field(i)
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeFor[time.Time]() {
			for j := range f.Type.NumField() {
				out = append(out, f.Name+"."+f.Type.Field(j).Name)
			}
			continue
		}
		out = append(out, f.Name)
	}
	return out
}

// statusStrings returns every string a Status holds, through its slices,
// pointers and structs, a time excepted, which holds none of a file.
func statusStrings(v reflect.Value) []string {
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return statusStrings(v.Elem())
	case reflect.Slice, reflect.Array:
		var out []string
		for i := range v.Len() {
			out = append(out, statusStrings(v.Index(i))...)
		}
		return out
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return nil
		}
		var out []string
		for i := range v.NumField() {
			out = append(out, statusStrings(v.Field(i))...)
		}
		return out
	}
	return nil
}

// wantStatus fails t, at when, unless got equals want, as reflect.DeepEqual
// compares them.
func wantStatus[T any](t *testing.T, when, fact string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: Status.%s is %+v, want %+v", when, fact, got, want)
	}
}

// stopReasons returns the reasons st.Stops lists, in its order.
func stopReasons(st Status) []StopReason {
	var out []StopReason
	for _, w := range st.Stops {
		out = append(out, w.Reason)
	}
	return out
}

// TestStatusFacts checks every fact of Status (design 5.8; the slice 4
// plan's 2.2 and 6.10, its sub-step 12, part 12.1; the main Claude session's
// decisions J4 and J24 of 2026-12-15), one arrangement for each, or for a
// few that one arrangement gives at once, each at 23 and at 24 hours from
// its first sight where a grace of 24 hours applies (Limits.Grace; F-188,
// F-222, F-223, F-233, design 5.7): Locked, by its three reasons; ReportOnly
// with its Segments, More and OtherVault; OlderVault; NeedsNewer by its
// three states; NewerFiles, warn-only, with no stop; Stops; the six kinds
// of Waiting, Own among them, this device's own segments that Commit waits
// for (the slice 5 plan's S5-33): a pending own line that no listing
// resolves, counted from the commit that first found it so and past the
// grace as well, since it waits with no time limit, and a segment of the
// session in the vault folder that the view does not hold, counted until
// the grace, when its wait ends; MissingData; SetAside; Conflicts and
// LosingFolders, which
// Status counts once for each published view, by the first Status that
// reads it, through tree's count (Snapshot.ConflictCounts), a new view
// counting again; OrphansReleasedUnread; SupersededKeyFiles;
// KeyFilesOverBudget; the six counts of Overflow, Candidates among them,
// the candidate keys that Rule E's cap of 8 drops (keyRing.dropped);
// KeyFileCopiesMissing; LastStateWriteFailure by its three classes, each on
// a key-file path (a refresh's save of keyfiles or anchors, and its load
// of keyfiles); Rebuilding; StaleStoreFiles; and Merged, true while the last
// listing found no file of log/ not delivered or not ready, within S4-10's
// share of unknown names or past it, no segment waiting for its key or
// under a retired key, within S4-10's share of that kind or past it, no
// file past the caps of S4-11, which keeps no row, though refused, in a
// shard folder the session keeps or in one past the budget of folders, no
// shard folder of log/ that cannot be listed, within the budget of folders
// or past it, no folder stood in for, keys/ or log/, no segment held for a
// newer format (F-036), no delivered segment that S4-7 keeps out of the
// merge, since S4-7 began, and no seen segment whose records the tree does
// not hold, while the listing did not fail, nor the refresh or the plan
// before it, as when keys/ cannot be read, and no rebuild has unpublished
// the tree since: false for each of those alone (the main Claude session's
// decision J62 of 2026-12-19 adds the held and kept-out segments, the
// failed reading of keys/, and the cases of the two conditions no case
// had), and true for a seen segment that is missing while the tree holds
// its records (report-only), a tag withheld, data missing, files of
// another build within the caps, which wait for no segment, and a session
// under S4-7 that keeps nothing out.
// It also fails unless the arrangements cover every fact of Status, as
// reflection lists them (statusFacts), and unless no string of any Status
// they read holds the name of a file they planted, its base name, or its
// object id in hex: Status holds counts, reason codes, ids and times, never
// a file name (design 5.8).
//
// Rules: F-028, F-030, F-188.
// Break it by: count a file refused by F-030 as a write stop (the case of
// files of another build fails); or count a folder node's losing placement
// as a conflict too (the case of conflicts fails); or give Merged from the
// last listing alone, whatever the seen set's rows (the case of a seen
// segment the tree does not hold fails); or leave the candidates past Rule
// E's cap out of Overflow (the case of candidates fails); or leave out of
// Merged a segment held for a newer format, a segment S4-7 keeps out of
// the merge, a segment waiting for its key past S4-10's share, or a file
// past the caps of S4-11 in a shard folder past the budget of folders (the
// case of what else Merged counts as waiting fails, in the sub-case of
// each); or leave Merged as it was after a refresh, or a plan, that fails
// before it lists log/ (the same case fails, in its sub-case of a failed
// reading of keys/); or count a view's conflicts at each Status call (the
// case of conflicts fails, at the same view's counts changed by hand); or
// count a segment of the session in Waiting.Own past Limits.Grace, when its
// wait has ended (the case of own segments Commit waits for fails).
func TestStatusFacts(t *testing.T) {
	cases := []statusCase{
		{"a vault merged whole", []string{"Merged"}, statusMergedWhole},
		{"Locked by its three reasons", []string{"Locked", "Stops"}, statusLocked},
		{"a seen segment missing", []string{"ReportOnly.Segments", "Stops"}, statusSeenMissing},
		{"a seen segment not delivered for 24 hours", []string{"ReportOnly.Segments", "Waiting.NotDelivered", "Merged"}, statusSeenNotDelivered},
		{"seen segments missing past the list's bound", []string{"ReportOnly.Segments", "ReportOnly.More"}, statusSeenMore},
		{"keys/ holding another vault's key files alone", []string{"ReportOnly.OtherVault", "Stops"}, statusOtherVault},
		{"an older vault", []string{"OlderVault", "Waiting.NotDelivered", "Stops"}, statusOlderVault},
		{"needs a newer CloudCrypt", []string{"NeedsNewer.MinWriter", "NeedsNewer.NewerFormat", "NeedsNewer.StateNewer", "Stops"}, statusNeedsNewer},
		{"files of another build", []string{"NewerFiles", "Stops"}, statusNewerFiles},
		{"a segment waiting for its key", []string{"Waiting.ForKey", "Merged"}, statusForKey},
		{"a segment under a retired key", []string{"Waiting.RetiredKey", "Merged"}, statusRetiredKey},
		{"a tag withheld", []string{"Waiting.Withheld", "Merged"}, statusWithheld},
		{"a pack missing", []string{"Waiting.DataMissing", "MissingData", "Merged"}, statusDataMissing},
		{"a key file set aside", []string{"SetAside", "Locked"}, statusSetAside},
		{"conflicts and a losing folder", []string{"Conflicts", "LosingFolders"}, statusConflicts},
		{"orphan roots released while a folder cannot be read", []string{"OrphansReleasedUnread", "Waiting.NotDelivered", "Merged"}, statusOrphansUnread},
		{"a superseded key's key file", []string{"SupersededKeyFiles"}, statusSuperseded},
		{"a key file past the budget", []string{"KeyFilesOverBudget", "Stops"}, statusOverBudget},
		{"files and folders past the caps of S4-11", []string{"Overflow.KeyFiles", "Overflow.Segments", "Overflow.ShardFolders", "Merged"}, statusPastCaps},
		{"files past S4-10's share of unknown names", []string{"Overflow.Timers", "Waiting.NotDelivered"}, statusPastShare},
		{"tags past the budget of seen/tags", []string{"Overflow.SeenTags"}, statusSeenTags},
		{"candidate keys past Rule E's cap", []string{"Overflow.Candidates"}, statusCandidates},
		{"a key file copy missing", []string{"KeyFileCopiesMissing"}, statusCopyMissing},
		{"failed accesses to state on key-file paths", []string{"LastStateWriteFailure"}, statusStateFailure},
		{"a rebuild that failed", []string{"Rebuilding", "Merged"}, statusRebuilding},
		{"a generation of the history file left", []string{"StaleStoreFiles"}, statusStaleStore},
		{"a seen segment the tree does not hold", []string{"Merged", "ReportOnly.Segments"}, statusUnmergedRow},
		{"keys/ or log/ stood in for", []string{"Merged", "Stops"}, statusStoodIn},
		{"what else Merged counts as waiting", []string{"Merged"}, statusMergedWaiting},
		{"own segments Commit waits for", []string{"Waiting.Own"}, statusOwnWaits},
	}

	facts := statusFacts()
	covered := map[string]bool{}
	for _, c := range cases {
		for _, f := range c.covers {
			if !slices.Contains(facts, f) {
				t.Errorf("the case %q covers %q, which is not a fact of Status (%q)", c.name, f, facts)
			}
			covered[f] = true
		}
	}
	for _, f := range facts {
		if !covered[f] {
			t.Errorf("no case covers the fact %s of Status", f)
		}
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seen := &statusSeen{}
			c.run(t, seen)
			if len(seen.statuses) == 0 {
				t.Fatal("the case read no Status")
			}
			var banned []string
			for _, rel := range seen.names {
				banned = append(banned, rel, path.Base(rel))
				if id, ok := objectIDOfName(rel); ok {
					banned = append(banned, hex.EncodeToString(id[:]))
				}
			}
			for i, st := range seen.statuses {
				for _, s := range statusStrings(reflect.ValueOf(st)) {
					for _, b := range banned {
						if strings.Contains(s, b) {
							t.Errorf("Status %d holds %q, which names the planted file %q", i, s, b)
						}
					}
				}
			}
		})
	}
}

// objectIDOfName returns the object id that the name rel of a file of the
// vault folder holds, of a key file (F-015), a pack (F-013) or a segment
// (F-014), at its last "-" or after its shard folder, before its extension.
func objectIDOfName(rel string) (wire.ObjectID, bool) {
	base := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
	if i := strings.LastIndex(base, "-"); i >= 0 {
		base = base[i+1:]
	}
	b, err := hex.DecodeString(base)
	if err != nil || len(b) < wire.ObjectIDSize {
		return wire.ObjectID{}, false
	}
	return wire.ObjectID(b[:wire.ObjectIDSize]), true
}

// statusVault returns a vault folder whose keys/ holds K1's key file and
// whose log/ holds the segments segs of the listing vault lv, and the
// options and clock of a session of it, the files kept in seen.
func statusVault(t *testing.T, lv *listingVault, seen *statusSeen, name string, segs ...[]byte) (*store.Folder, Options, *fakeClock) {
	t.Helper()
	o, clock := testOptions(t, name)
	f := newVaultFolder(t)
	seen.planted("keys/" + putKeyFile(t, f, 0, lv.kf0))
	for _, b := range segs {
		rel := "log/" + segName(b)
		plantFile(t, f.Root(), rel, b)
		seen.planted(rel)
	}
	return f, o, clock
}

// openFor opens the vault of s with u for the test, closing it when the
// test ends.
func openFor(t *testing.T, s store.Store, u Unlocker, o Options) *Vault {
	t.Helper()
	v := mustOpen(t, s, u, o)
	t.Cleanup(func() { v.Close() })
	return v
}

func statusMergedWhole(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status merged whole")
	f, o, clock := statusVault(t, lv, seen, "status merged whole", lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1)))
	v := openFor(t, f, lv.u, o)
	wantStatus(t, "at Open", "", seen.take(v), Status{Merged: true})
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	wantStatus(t, "a minute on", "", seen.take(v), Status{Merged: true})
}

func statusLocked(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status locked")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2, weak = "the first password", "the second password", "a password under weak settings"
	o, _ := testOptions(t, "status locked")
	f := newVaultFolder(t)
	newer := tv.keyFile(k2, 1, p2, withHistory(k1))
	low := tv.keyFileAt(lowFloor, 1, k1, 2, weak, func(s *format.KeyFileSpec) { s.Argon = belowFloor })
	other := patchU16(tv.keyFile(tv.newKey(0), 3, "another build's password"), 6, 2)
	for gen, b := range [][]byte{tv.keyFile(k1, 0, p1), newer, low, other} {
		seen.planted("keys/" + putKeyFile(t, f, uint64(gen), b))
	}
	v := openFor(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	st := seen.take(v)
	want := []LockedFact{
		{Reason: StopLockedNewKey, KeyFile: wire.ObjectIDOf(newer)},
		{Reason: StopLockedWeakerSettings, KeyFile: wire.ObjectIDOf(low)},
		{Reason: StopLockedOtherBuild, KeyFile: wire.ObjectIDOf(other)},
	}
	if !sameLocked(st.Locked, want) {
		t.Errorf("Status.Locked is %+v, want %+v", st.Locked, want)
	}
	wantStatus(t, "at Open", "Stops' reasons", stopReasons(st), []StopReason{StopLockedNewKey, StopLockedWeakerSettings, StopLockedOtherBuild})
	for _, w := range st.Stops {
		if w.Detail == "" {
			t.Errorf("the stop %d has no Detail", w.Reason)
		}
	}
}

func statusSeenMissing(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status seen missing")
	b := lv.tv.segmentOf(lv.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	f, o, clock := statusVault(t, lv, seen, "status seen missing", b)
	v := openFor(t, f, lv.u, o)
	removeFile(t, f.Root(), "log/"+segName(b))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	st := seen.take(v)
	wantStatus(t, "the segment's file gone", "ReportOnly", st.ReportOnly, ReportOnlyFact{Segments: []SegmentRef{{Tag: [16]byte{3}, Seq: 1, ObjectID: wire.ObjectIDOf(b)}}})
	wantStatus(t, "the segment's file gone", "Stops' reasons", stopReasons(st), []StopReason{StopReportOnly})
	// The tree holds the missing segment's records: report-only, and merged.
	wantStatus(t, "the segment's file gone", "Merged", st.Merged, true)
}

func statusSeenNotDelivered(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status seen not delivered")
	b := lv.tv.segmentOf(lv.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	f, o, clock := statusVault(t, lv, seen, "status seen not delivered", b)
	v := openFor(t, f, lv.u, o)
	// Cut short in place, its shard folder's time unchanged: the next full
	// listing finds it so.
	plantFile(t, f.Root(), "log/"+segName(b), b[:len(b)/2])
	clock.Advance(o.Limits.FullListing)
	t0 := clock.Now()
	for _, step := range []struct {
		at   time.Duration
		past bool
	}{{0, false}, {23 * time.Hour, false}, {24 * time.Hour, true}} {
		clock.Set(t0.Add(step.at))
		mustRefresh(t, v)
		st := seen.take(v)
		when := fmt.Sprintf("%v after the file was first found cut short", step.at)
		var segs []SegmentRef
		if step.past {
			segs = []SegmentRef{{Tag: [16]byte{3}, Seq: 1, ObjectID: wire.ObjectIDOf(b)}}
		}
		wantStatus(t, when, "ReportOnly.Segments", st.ReportOnly.Segments, segs)
		wantStatus(t, when, "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{Count: 1, Oldest: t0, PastGrace: boolInt(step.past)})
		wantStatus(t, when, "Merged", st.Merged, false)
	}
}

// boolInt returns 1 for true and 0 for false.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func statusSeenMore(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status seen more")
	b1 := lv.tv.segmentOf(lv.k1, 3, 1, [32]byte{}, folderPut(3, 1, 1))
	b2 := lv.tv.segmentOf(lv.k1, 4, 1, [32]byte{}, folderPut(4, 1, 1))
	f, o, clock := statusVault(t, lv, seen, "status seen more", b1, b2)
	o.sentCaps = &sentinelCaps{list: 1}
	v := openFor(t, f, lv.u, o)
	removeFile(t, f.Root(), "log/"+segName(b1))
	removeFile(t, f.Root(), "log/"+segName(b2))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	st := seen.take(v)
	if len(st.ReportOnly.Segments) != 1 || st.ReportOnly.More != 1 {
		t.Errorf("with room for one segment in the list, Status.ReportOnly lists %+v and %d more; want one and 1 more", st.ReportOnly.Segments, st.ReportOnly.More)
	}
}

func statusOtherVault(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status other vault")
	nb := newTestVault(t, "status other vault, a neighbour")
	f, o, clock := statusVault(t, lv, seen, "status other vault")
	v := openFor(t, f, lv.u, o)
	removeFile(t, f.Root(), seen.names[0])
	seen.planted("keys/" + putKeyFile(t, f, 9, nb.keyFile(nb.newKey(0), 9, "the neighbour's password")))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	st := seen.take(v)
	wantStatus(t, "keys/ holding another vault's key file alone", "ReportOnly", st.ReportOnly, ReportOnlyFact{OtherVault: true})
	// The vault's own key file has left keys/ too: an older vault (F-223).
	wantStatus(t, "keys/ holding another vault's key file alone", "Stops' reasons", stopReasons(st), []StopReason{StopReportOnly, StopOlderVault})
}

func statusOlderVault(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status older vault")
	k1 := tv.newKey(0)
	const p0, p1 = "the first password", "the changed password"
	o, clock := testOptions(t, "status older vault")
	f := newVaultFolder(t)
	seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p0)))
	newest := tv.keyFile(k1, 1, p1)
	name := putKeyFile(t, f, 1, newest)
	seen.planted("keys/" + name)
	v := openFor(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	plantFile(t, f.Root(), "keys/"+name, newest[:len(newest)/2])
	clock.Advance(time.Minute)
	t0 := clock.Now()
	for _, step := range []struct {
		at    time.Duration
		older bool
	}{{0, false}, {23 * time.Hour, false}, {24 * time.Hour, true}} {
		clock.Set(t0.Add(step.at))
		mustRefresh(t, v)
		st := seen.take(v)
		when := fmt.Sprintf("%v after the newest key file was first found cut short", step.at)
		var older *OlderVaultFact
		var stops []StopReason
		if step.older {
			older = &OlderVaultFact{MarkFileGen: 1, MarkKeyGen: 0, FolderFileGen: 0, FolderKeyGen: 0, WriteBack: true}
			stops = []StopReason{StopOlderVault}
		}
		wantStatus(t, when, "OlderVault", st.OlderVault, older)
		wantStatus(t, when, "Stops' reasons", stopReasons(st), stops)
		wantStatus(t, when, "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{Count: 1, Oldest: t0, PastGrace: boolInt(step.older)})
	}
}

func statusNeedsNewer(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status needs newer")
	k1 := tv.newKey(0)
	const p1 = "the first password"
	u := Unlocker{Password: []byte(p1), VaultID: tv.ID}

	t.Run("a key file of minWriter 2", func(t *testing.T) {
		o, _ := testOptions(t, "status needs newer min writer")
		f := newVaultFolder(t)
		seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFileAt(testFloor, 2, k1, 0, p1)))
		st := seen.take(openFor(t, f, u, o))
		wantStatus(t, "at Open", "NeedsNewer", st.NeedsNewer, NeedsNewerFact{MinWriter: 2})
		wantStatus(t, "at Open", "Stops' reasons", stopReasons(st), []StopReason{StopNeedsNewerWriter})
	})
	t.Run("a segment held for a newer format", func(t *testing.T) {
		o, _ := testOptions(t, "status needs newer format")
		f := newVaultFolder(t)
		seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)))
		held := tv.held(k1, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(held), held)
		seen.planted("log/" + segName(held))
		st := seen.take(openFor(t, f, u, o))
		wantStatus(t, "at Open", "NeedsNewer", st.NeedsNewer, NeedsNewerFact{NewerFormat: 1})
		wantStatus(t, "at Open", "Stops' reasons", stopReasons(st), []StopReason{StopNewerFormat})
	})
	t.Run("a state file of a newer schema", func(t *testing.T) {
		o, _ := testOptions(t, "status needs newer state")
		f := newVaultFolder(t)
		seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)))
		openFor(t, f, u, o).Close()
		dir := filepath.Join(o.StateRoot, "vaults", hex.EncodeToString(tv.ID[:]))
		for _, name := range []string{"anchors", "anchors.2"} {
			plantFile(t, dir, name, newerSchema(readFile(t, dir, name)))
		}
		st := seen.take(openFor(t, f, u, o))
		wantStatus(t, "at Open", "NeedsNewer", st.NeedsNewer, NeedsNewerFact{StateNewer: true})
		wantStatus(t, "at Open", "Stops' reasons", stopReasons(st), []StopReason{StopStateNewer})
	})
}

func statusNewerFiles(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status newer files")
	// The header's format minor is at offset 6 and minReader at 8: minor 2
	// with minReader 1 is of another build (F-028); minReader 2 is for a
	// newer reader (F-030).
	otherMinor := patchU16(lv.tv.segment(lv.k1, 3), 6, 2)
	newerReader := patchU16(patchU16(lv.tv.segment(lv.k1, 4), 6, 2), 8, 2)
	f, o, _ := statusVault(t, lv, seen, "status newer files", otherMinor, newerReader)
	st := seen.take(openFor(t, f, lv.u, o))
	wantStatus(t, "at Open", "NewerFiles", st.NewerFiles, 2)
	wantStatus(t, "at Open", "Stops", st.Stops, []WriteStop(nil))
	wantStatus(t, "at Open", "NeedsNewer", st.NeedsNewer, NeedsNewerFact{})
	// Refused within the caps of S4-11, they wait for nothing.
	wantStatus(t, "at Open", "Merged", st.Merged, true)
}

func statusForKey(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status for key")
	k2 := lv.tv.newKey(1)
	f, o, clock := statusVault(t, lv, seen, "status for key", lv.tv.segmentOf(k2, 0x40, 1, [32]byte{}, folderPut(0x40, 1, 1)))
	t0 := clock.Now()
	v := openFor(t, f, lv.u, o)
	for _, at := range []time.Duration{0, 23 * time.Hour, 24 * time.Hour} {
		clock.Set(t0.Add(at))
		mustRefresh(t, v)
		st := seen.take(v)
		when := fmt.Sprintf("%v after Open", at)
		wantStatus(t, when, "Waiting.ForKey", st.Waiting.ForKey, WaitCount{Count: 1, Oldest: t0, PastGrace: boolInt(at == 24*time.Hour)})
		wantStatus(t, when, "Merged", st.Merged, false)
	}
}

func statusRetiredKey(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status retired key")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, clock := testOptions(t, "status retired key")
	f := newVaultFolder(t)
	seen.planted("keys/"+putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)), "keys/"+putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1))))
	b := tv.segmentOf(k1, 0x41, 1, [32]byte{}, folderPut(0x41, 1, 1))
	plantFile(t, f.Root(), "log/"+segName(b), b)
	seen.planted("log/" + segName(b))
	t0 := clock.Now()
	v := openFor(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	for _, at := range []time.Duration{0, 23 * time.Hour, 24 * time.Hour} {
		clock.Set(t0.Add(at))
		mustRefresh(t, v)
		st := seen.take(v)
		when := fmt.Sprintf("%v after Open", at)
		wantStatus(t, when, "Waiting.RetiredKey", st.Waiting.RetiredKey, WaitCount{Count: 1, Oldest: t0, PastGrace: boolInt(at == 24*time.Hour)})
		wantStatus(t, when, "Waiting.ForKey", st.Waiting.ForKey, WaitCount{})
		wantStatus(t, when, "Merged", st.Merged, false)
	}
}

func statusWithheld(t *testing.T, seen *statusSeen) {
	x := newWithFix(t, "status withheld")
	x.open(x.lv.u)
	t0 := fakeEpoch
	for _, at := range []time.Duration{0, 23 * time.Hour, 24 * time.Hour} {
		x.at(at)
		st := seen.take(x.v)
		when := fmt.Sprintf("%v after Open", at)
		wantStatus(t, when, "Waiting.Withheld", st.Waiting.Withheld, WaitCount{Count: 1, Oldest: t0, PastGrace: boolInt(at == 24*time.Hour)})
		// B's 13, which seen lists name, is not in the folder: nothing there
		// waits, and the tag's warning is Withheld's (F-233, warn-only).
		wantStatus(t, when, "Merged", st.Merged, true)
	}
}

func statusDataMissing(t *testing.T, seen *statusSeen) {
	x := newPackFix(t, "status data missing")
	seen.planted(x.pack(0))
	removeFile(t, x.root, x.pack(0))
	x.bump(x.packs[0].Shard())
	t1 := fakeEpoch.Add(time.Minute)
	view, _ := x.v.Snapshot().Node(x.nodes[0])
	for _, at := range []time.Duration{0, 23 * time.Hour, 24 * time.Hour} {
		x.at(time.Minute + at)
		st := seen.take(x.v)
		when := fmt.Sprintf("%v after the pack was first found missing", at)
		past := at == 24*time.Hour
		var listed []MissingDataFact
		if past {
			listed = []MissingDataFact{{Object: x.packs[0], Since: t1, Versions: []tree.VersionRef{{Node: x.nodes[0], Version: view.Winner.Representative}}}}
		}
		wantStatus(t, when, "Waiting.DataMissing", st.Waiting.DataMissing, WaitCount{Count: 1, Oldest: t1, PastGrace: boolInt(past)})
		wantStatus(t, when, "MissingData", st.MissingData, listed)
		// Packs are not segments: data missing leaves the folder merged.
		wantStatus(t, when, "Merged", st.Merged, true)
	}
}

func statusSetAside(t *testing.T, seen *statusSeen) {
	a := newAcceptFixture(t, "status set aside")
	seen.planted("keys/" + a.n1)
	planted := a.tv.keyFile(a.tv.newKey(5), 7, "a planter's password")
	seen.planted("keys/" + putKeyFile(t, a.f, 7, planted))
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	st := seen.take(a.v)
	wantStatus(t, "before accepting", "Locked", st.Locked, []LockedFact{{Reason: StopLockedNewKey, KeyFile: wire.ObjectIDOf(planted)}})
	wantStatus(t, "before accepting", "SetAside", st.SetAside, []SetAsideFact(nil))
	a.clock.Advance(time.Minute)
	at := a.clock.Now()
	a.accept(a.pw(a.p1))
	a.clock.Advance(time.Minute)
	mustRefresh(t, a.v)
	st = seen.take(a.v)
	wantStatus(t, "after accepting", "SetAside", st.SetAside, []SetAsideFact{{KeyFile: wire.ObjectIDOf(planted), Date: at}})
	wantStatus(t, "after accepting", "Locked", st.Locked, []LockedFact(nil))
}

func statusConflicts(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status conflicts")
	file, folder := format.NodeID{0x60, 1}, format.NodeID{0x60, 2}
	s1 := lv.tv.segmentOf(lv.k1, 0x60, 1, [32]byte{}, filePut(file, "file from A", 1, nil), folderPut(0x60, 2, 1))
	f, o, clock := statusVault(t, lv, seen, "status conflicts", s1)
	v := openFor(t, f, lv.u, o)
	put := oneHead(t, v.Snapshot(), folder)
	st := seen.take(v)
	wantStatus(t, "at Open", "Conflicts", st.Conflicts, 0)
	wantStatus(t, "at Open", "LosingFolders", st.LosingFolders, 0)
	moveTo := func(name string, written int64) format.Record {
		return format.Record{Kind: format.KindMove, NodeID: folder, Name: name, Written: written, Base: []format.VersionID{put}}
	}
	s2 := lv.tv.segmentOf(lv.k1, 0x60, 2, sha256.Sum256(s1), moveTo("moved by A", 10))
	s3 := lv.tv.segmentOf(lv.k1, 0x61, 1, [32]byte{}, filePut(file, "file from B", 2, nil), moveTo("moved by B", 20))
	for _, b := range [][]byte{s2, s3} {
		plantFile(t, f.Root(), "log/"+segName(b), b)
		seen.planted("log/" + segName(b))
	}
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if c, l := len(v.Snapshot().Conflicts()), len(v.Snapshot().LosingFolders()); c != 1 || l != 1 {
		t.Fatalf("setup: the view lists %d conflicts and %d losing folders; want the file's and the folder's", c, l)
	}
	st = seen.take(v)
	wantStatus(t, "the file put twice, the folder moved twice", "Conflicts", st.Conflicts, 1)
	wantStatus(t, "the file put twice, the folder moved twice", "LosingFolders", st.LosingFolders, 1)
	// A refresh a minute on merges nothing new and publishes no new view,
	// so Status gives the counts of the view it keeps (finding
	// conflicts-republish-claim-false of the review of 12.1, which found
	// that this step's comment claimed a view published again; the main
	// Claude session's decision J62 of 2026-12-19).
	before := v.Snapshot()
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if v.Snapshot() != before {
		t.Fatal("setup: the refresh a minute on published a new view")
	}
	st = seen.take(v)
	wantStatus(t, "a refresh on, the same view", "Conflicts", st.Conflicts, 1)
	wantStatus(t, "a refresh on, the same view", "LosingFolders", st.LosingFolders, 1)
	// The counts are taken once for each view, by the first Status that
	// reads it (decision J4): with the counts that view keeps changed by
	// hand, Status gives them, not a count made again.
	before.conflicts, before.losingFolders = 7, 5
	st = seen.take(v)
	wantStatus(t, "the same view, its kept counts changed by hand", "Conflicts", st.Conflicts, 7)
	wantStatus(t, "the same view, its kept counts changed by hand", "LosingFolders", st.LosingFolders, 5)
	// A new view counts again: an unrelated segment arrives, so the refresh
	// publishes a new view, and Status gives that view's own counts.
	s4 := lv.tv.segmentOf(lv.k1, 0x62, 1, [32]byte{}, folderPut(0x62, 1, 1))
	plantFile(t, f.Root(), "log/"+segName(s4), s4)
	seen.planted("log/" + segName(s4))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	if v.Snapshot() == before || !inView(v, format.NodeID{0x62, 1}) {
		t.Fatal("setup: the refresh that merged an unrelated segment published no new view showing it")
	}
	st = seen.take(v)
	wantStatus(t, "a new view, the unrelated segment merged", "Conflicts", st.Conflicts, 1)
	wantStatus(t, "a new view, the unrelated segment merged", "LosingFolders", st.LosingFolders, 1)
}

func statusOrphansUnread(t *testing.T, seen *statusSeen) {
	x := newOrphanFix(t, "status orphans unread", nil)
	folder := wire.ObjectIDOf(x.parent).Shard()
	x.mu.Lock()
	x.closed[folder] = true
	x.mu.Unlock()
	rel := "log/" + folder + "/" + wire.ObjectIDOf(x.parent).String() + ".ccj"
	plantFile(t, x.root, rel, x.parent)
	seen.planted(rel)
	t1 := fakeEpoch.Add(time.Minute)
	x.at(time.Minute)
	st := seen.take(x.v)
	wantStatus(t, "a minute on", "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{Count: 1, Oldest: t1})
	wantStatus(t, "a minute on", "Merged", st.Merged, false)
	for _, at := range []time.Duration{23 * time.Hour, x.o.Limits.Grace - 10*time.Minute} {
		x.at(at)
		st = seen.take(x.v)
		wantStatus(t, fmt.Sprintf("%v on, at a full listing", at), "OrphansReleasedUnread", st.OrphansReleasedUnread, 0)
	}
	x.at(x.o.Limits.Grace)
	st = seen.take(x.v)
	wantStatus(t, "24 hours on, at a full listing", "OrphansReleasedUnread", st.OrphansReleasedUnread, 2)
	wantStatus(t, "24 hours on, at a full listing", "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{Count: 1, Oldest: t1, PastGrace: 0})
	wantStatus(t, "24 hours on, at a full listing", "Merged", st.Merged, false)
	x.mu.Lock()
	x.closed[folder] = false
	x.mu.Unlock()
	x.at(x.o.Limits.Grace + x.o.Limits.FullListing)
	st = seen.take(x.v)
	wantStatus(t, "the folder listed whole at a full listing", "OrphansReleasedUnread", st.OrphansReleasedUnread, 0)
	wantStatus(t, "the folder listed whole at a full listing", "Merged", st.Merged, true)
}

func statusSuperseded(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status superseded")
	k1, k2 := tv.newKey(0), tv.newKey(1)
	const p1, p2 = "the first password", "the second password"
	o, _ := testOptions(t, "status superseded")
	f := newVaultFolder(t)
	seen.planted("keys/"+putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)), "keys/"+putKeyFile(t, f, 1, tv.keyFile(k2, 1, p2, withHistory(k1))))
	st := seen.take(openFor(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o))
	wantStatus(t, "at Open", "SupersededKeyFiles", st.SupersededKeyFiles, 1)
	wantStatus(t, "at Open", "Stops", st.Stops, []WriteStop(nil))
}

func statusOverBudget(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status over budget")
	k1 := tv.newKey(0)
	const p1 = "the first password"
	o, clock := testOptions(t, "status over budget")
	o = withBudget(o, func(b *keyBudget) { b.files = 1 })
	f := newVaultFolder(t)
	seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)))
	v := openFor(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
	st := seen.take(v)
	wantStatus(t, "at Open", "KeyFilesOverBudget", st.KeyFilesOverBudget, 0)
	seen.planted("keys/" + putKeyFile(t, f, 1, tv.keyFile(k1, 1, p1)))
	clock.Advance(time.Minute)
	mustRefresh(t, v)
	st = seen.take(v)
	wantStatus(t, "a second key file of K1, past a budget of one", "KeyFilesOverBudget", st.KeyFilesOverBudget, 1)
	wantStatus(t, "a second key file of K1, past a budget of one", "Stops' reasons", stopReasons(st), []StopReason{StopKeyFilesOverBudget})
}

func statusPastCaps(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status past caps")
	k2 := lv.tv.newKey(1)
	f, o, _ := statusVault(t, lv, seen, "status past caps",
		lv.tv.segmentOf(k2, 0x50, 1, [32]byte{}, folderPut(0x50, 1, 1)),
		lv.tv.segmentOf(k2, 0x51, 1, [32]byte{}, folderPut(0x51, 1, 1)))
	o.caps = &tableCaps{keyRows: 1, segBytes: namedRowCost, folderBytes: 0}
	for i := range 2 {
		b := []byte(fmt.Sprintf("planted, no key file %d", i))
		rel := "keys/" + keyFileName(b, uint64(10+i))
		plantFile(t, f.Root(), rel, b)
		seen.planted(rel)
	}
	plantFolder(t, f.Root(), "log/!junk")
	// At this first Open the vault's key file, recorded only once the pass
	// has run, takes the one row of keys/, so both planted files are past
	// the cap.
	st := seen.take(openFor(t, f, lv.u, o))
	wantStatus(t, "at Open", "Overflow.KeyFiles", st.Overflow.KeyFiles, 2)
	wantStatus(t, "at Open", "Overflow.Segments", st.Overflow.Segments, 1)
	wantStatus(t, "at Open", "Overflow.ShardFolders", st.Overflow.ShardFolders, 1)
	wantStatus(t, "at Open", "Merged", st.Merged, false)
}

func statusPastShare(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status past share")
	f, o, clock := statusVault(t, lv, seen, "status past share")
	o.shares = lowShares(&o, func(sh *timerShares) { sh.names = 1 })
	seen.planted(plantJunk(t, f.Root(), "", "status past share", false, 3)...)
	t0 := clock.Now()
	v := openFor(t, f, lv.u, o)
	st := seen.take(v)
	wantStatus(t, "at Open", "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{Count: 1, Oldest: t0})
	wantStatus(t, "at Open", "Overflow.Timers", st.Overflow.Timers, 2)
}

func statusSeenTags(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status seen tags")
	var segs [][]byte
	for tag := byte(1); tag <= 3; tag++ {
		segs = append(segs, lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1)))
	}
	f, o, _ := statusVault(t, lv, seen, "status seen tags", segs...)
	o.tagBudget = 2
	st := seen.take(openFor(t, f, lv.u, o))
	wantStatus(t, "at Open, three tags merged under a budget of two", "Overflow.SeenTags", st.Overflow.SeenTags, 1)
}

func statusCandidates(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status candidates")
	k2, y := tv.newKey(1), tv.newKey(0)
	const p2 = "the second password"
	o, _ := testOptions(t, "status candidates")
	f := newVaultFolder(t)
	// Nine key files of K2 each give another key for Y's id, which no key
	// file has to try them on: the ring keeps 8 and drops the ninth.
	for gen := uint64(1); gen <= 9; gen++ {
		wrong := testKey{ID: y.ID, Key: tv.newKey(0).Key}
		seen.planted("keys/" + putKeyFile(t, f, gen, tv.keyFile(k2, gen, p2, withHistory(wrong))))
	}
	v := openFor(t, f, Unlocker{Password: []byte(p2), VaultID: tv.ID}, o)
	if v.ring.dropped != 1 {
		t.Fatalf("setup: the ring counts %d candidates past the cap; want 1", v.ring.dropped)
	}
	wantStatus(t, "at Open", "Overflow.Candidates", seen.take(v).Overflow.Candidates, 1)
}

func statusCopyMissing(t *testing.T, seen *statusSeen) {
	tv := newTestVault(t, "status copy missing")
	k1 := tv.newKey(0)
	const p0, p1 = "the first password", "the changed password"
	o, _ := testOptions(t, "status copy missing")
	f := newVaultFolder(t)
	first := tv.keyFile(k1, 0, p0)
	n0 := putKeyFile(t, f, 0, first)
	seen.planted("keys/"+n0, "keys/"+putKeyFile(t, f, 1, tv.keyFile(k1, 1, p1)))
	u := Unlocker{Password: []byte(p1), VaultID: tv.ID}
	st := seen.take(openFor(t, f, u, o))
	wantStatus(t, "at the first Open", "KeyFileCopiesMissing", st.KeyFileCopiesMissing, 0)
	removeKeyFiles(t, f.Root(), n0)
	dropKeyFileCopy(t, o.StateRoot, tv.ID, first)
	st = seen.take(openFor(t, f, u, o))
	wantStatus(t, "with the first key file gone from keys/ and from keyfiles", "KeyFileCopiesMissing", st.KeyFileCopiesMissing, 1)
}

func statusStateFailure(t *testing.T, seen *statusSeen) {
	for _, c := range []struct {
		name  string
		call  string
		err   error
		class StateFailureClass
	}{
		{"a failed save of anchors", "SaveAnchors", errInjected, StateWriteFailed},
		{"a failed load of keyfiles", "LoadKeyFiles", errInjected, StateReadFailed},
		{"a save of keyfiles over its cap", "SaveKeyFiles", fmt.Errorf("%w: injected", state.ErrOverCap), StateOverCap},
	} {
		t.Run(c.name, func(t *testing.T) {
			tv := newTestVault(t, "status state failure "+c.name)
			k1 := tv.newKey(0)
			const p1 = "the first password"
			o, clock := testOptions(t, "status state failure "+c.name)
			o, dir := withFaultDir(o)
			f := newVaultFolder(t)
			seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)))
			v := openFor(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o)
			wantStatus(t, "at Open", "LastStateWriteFailure", seen.take(v).LastStateWriteFailure, (*StateWriteFailure)(nil))
			// A new key file of K1 that the refresh's key-file pass records,
			// saving its copy in keyfiles and its entry in anchors.
			seen.planted("keys/" + putKeyFile(t, f, 1, tv.keyFile(k1, 1, p1)))
			dir().failCalls(func(call string) error {
				if call == c.call {
					return c.err
				}
				return nil
			})
			clock.Advance(time.Minute)
			if _, err := v.Refresh(t.Context()); !errors.Is(err, c.err) {
				t.Fatalf("the refresh gives %v, want the injected failure", err)
			}
			wantStatus(t, "after the refresh", "LastStateWriteFailure", seen.take(v).LastStateWriteFailure, &StateWriteFailure{Time: clock.Now(), Class: c.class})
		})
	}
}

func statusRebuilding(t *testing.T, seen *statusSeen) {
	cv := newCacheVault(t, "status rebuilding")
	o, clock := testOptions(t, "status rebuilding")
	disk := &diskFull{}
	o.histFault = disk.fault
	for _, name := range cv.plant(t, 2, 0) {
		seen.planted("log/" + name)
	}
	openFor(t, cv.f, cv.u, o).Close()
	v := openFor(t, cv.f, cv.u, forceRebuild(o))
	st := seen.take(v)
	wantStatus(t, "at Open", "Rebuilding", st.Rebuilding, false)
	wantStatus(t, "at Open", "Merged", st.Merged, true)
	disk.reads.failRead(t, v.Snapshot(), format.NodeID{1, 1}, oneHead(t, v.Snapshot(), format.NodeID{1, 1}))
	disk.full.Store(true)
	clock.Advance(time.Minute)
	if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
		t.Fatalf("the refresh whose rebuild fails gives %v, want the failed append", err)
	}
	st = seen.take(v)
	wantStatus(t, "after the failed rebuild", "Rebuilding", st.Rebuilding, true)
	wantStatus(t, "after the failed rebuild", "Merged", st.Merged, false)
	disk.full.Store(false)
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	st = seen.take(v)
	wantStatus(t, "after the rebuild that succeeds", "Rebuilding", st.Rebuilding, false)
	wantStatus(t, "after the rebuild that succeeds", "Merged", st.Merged, true)
}

func statusStaleStore(t *testing.T, seen *statusSeen) {
	lv := newListingVault(t, "status stale store")
	f, o, _ := statusVault(t, lv, seen, "status stale store",
		lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1)),
		lv.tv.segmentOf(lv.k1, 2, 1, [32]byte{}, folderPut(2, 1, 1)))
	openFor(t, f, lv.u, forceRebuild(o)).Close()
	openFor(t, f, lv.u, forceRebuild(o)).Close()
	o3 := forceRebuild(o)
	o3, dir := withFaultDir(o3)
	failing := o3.openDir
	o3.openDir = func(root string, vault [16]byte) (stateDir, error) {
		d, err := failing(root, vault)
		if err == nil {
			dir().failCalls(func(call string) error {
				if call == "RemoveLogs" {
					// One error for each generation left, joined, as
					// state.Dir.RemoveLogs gives it.
					return errors.Join(fmt.Errorf("%w: removing a generation, left for the next Open", errInjected))
				}
				return nil
			})
		}
		return d, err
	}
	v3 := openFor(t, f, lv.u, o3)
	st := seen.take(v3)
	wantStatus(t, "an Open whose removal of the older generation fails", "StaleStoreFiles", st.StaleStoreFiles, 1)
	// The third session is closed first: on Windows a file another handle
	// holds open cannot be removed, so the next Open would leave the third
	// session's generation and count it, as it should, and its removal would
	// not succeed (the Windows run of 2026-12-19 at 714b200; the main Claude
	// session's decision J73 of 2026-12-19).
	v3.Close()
	st = seen.take(openFor(t, f, lv.u, forceRebuild(o)))
	wantStatus(t, "an Open whose removal succeeds", "StaleStoreFiles", st.StaleStoreFiles, 0)
}

func statusUnmergedRow(t *testing.T, seen *statusSeen) {
	cv := newCacheVault(t, "status unmerged row")
	o, clock := testOptions(t, "status unmerged row")
	names := cv.plant(t, 2, 0)
	for _, name := range names {
		seen.planted("log/" + name)
	}
	openFor(t, cv.f, cv.u, o).Close()
	b := readFile(t, cv.f.Root(), "log/"+names[1])
	removeFile(t, cv.f.Root(), "log/"+names[1])
	// Made to rebuild, the Open cannot read the second segment, whose row the
	// tree then does not hold, and its listing finds it missing.
	v := openFor(t, cv.f, cv.u, forceRebuild(o))
	if r := v.seen.row(wire.ObjectIDOf(b)); r == nil || !r.unmerged() {
		t.Fatal("setup: the second segment's row is not one whose records the tree lacks")
	}
	st := seen.take(v)
	wantStatus(t, "at Open, the second segment's file gone", "ReportOnly.Segments", st.ReportOnly.Segments, []SegmentRef{{Tag: [16]byte{2}, Seq: 1, ObjectID: wire.ObjectIDOf(b)}})
	wantStatus(t, "at Open, the second segment's file gone", "Merged", st.Merged, false)
	plantFile(t, cv.f.Root(), "log/"+names[1], b)
	clock.Advance(o.Limits.FullListing)
	mustRefresh(t, v)
	st = seen.take(v)
	wantStatus(t, "once the file is back and merged", "ReportOnly.Segments", st.ReportOnly.Segments, []SegmentRef(nil))
	wantStatus(t, "once the file is back and merged", "Merged", st.Merged, true)
}

func statusStoodIn(t *testing.T, seen *statusSeen) {
	x := newOrphanFix(t, "status stood in", nil)
	// The parent of C1 arrives, which leaves nothing waiting in log/.
	rel := "log/" + segName(x.parent)
	plantFile(t, x.root, rel, x.parent)
	seen.planted(rel)
	x.at(x.o.Limits.FullListing)
	st := seen.take(x.v)
	wantStatus(t, "every folder listed", "Merged", st.Merged, true)
	x.mu.Lock()
	x.aside[store.KindSegment] = true
	x.mu.Unlock()
	x.at(x.o.Limits.FullListing + time.Minute)
	st = seen.take(x.v)
	wantStatus(t, "log/ stood in for", "Stops' reasons", stopReasons(st), []StopReason{StopLayout})
	wantStatus(t, "log/ stood in for", "Merged", st.Merged, false)
	x.mu.Lock()
	x.aside = map[store.Kind]bool{store.KindKey: true}
	x.mu.Unlock()
	x.at(x.o.Limits.FullListing + 2*time.Minute)
	st = seen.take(x.v)
	wantStatus(t, "keys/ stood in for", "Stops' reasons", stopReasons(st), []StopReason{StopLayout})
	wantStatus(t, "keys/ stood in for", "Merged", st.Merged, false)
	x.mu.Lock()
	x.aside = map[store.Kind]bool{}
	x.mu.Unlock()
	x.at(2 * x.o.Limits.FullListing)
	st = seen.take(x.v)
	wantStatus(t, "no folder stood in for", "Stops", st.Stops, []WriteStop(nil))
	wantStatus(t, "no folder stood in for", "Merged", st.Merged, true)
}

// statusMergedWaiting is the case of what else Merged counts as waiting, each
// alone: a file past the caps of S4-11, which keeps no row, though refused,
// in a shard folder the session keeps and in one past the budget of
// folders; a file not delivered past S4-10's share of unknown names, which
// keeps no time; a segment waiting for its key past S4-10's share of that
// kind, which keeps no time; a listing that fails, and a refresh, or an
// acceptance's plan, that fails before it lists log/, its reading of keys/
// failing; a shard folder of log/ past the budget of folders that cannot be
// listed; a segment held for a newer format (F-036); and a delivered
// segment that S4-7 keeps out of the merge, which counts until S4-7 ends,
// not S4-7 alone (the main Claude session's decision J62 of 2026-12-19,
// findings merged-true-while-held-or-s47, merged-waitover-overfar-unguarded
// and merged-kept-after-failed-keys-step).
func statusMergedWaiting(t *testing.T, seen *statusSeen) {
	t.Run("a file of another build past the caps of S4-11", func(t *testing.T) {
		lv := newListingVault(t, "status merged past caps")
		f, o, _ := statusVault(t, lv, seen, "status merged past caps", patchU16(lv.tv.segment(lv.k1, 3), 6, 2))
		o.caps = &tableCaps{keyRows: 4096, segBytes: 0, folderBytes: 128 << 10}
		st := seen.take(openFor(t, f, lv.u, o))
		wantStatus(t, "at Open, no room for a row of log/", "Overflow.Segments", st.Overflow.Segments, 1)
		wantStatus(t, "at Open, no room for a row of log/", "NewerFiles", st.NewerFiles, 1)
		wantStatus(t, "at Open, no room for a row of log/", "Merged", st.Merged, false)
	})
	t.Run("a file of another build past the caps of S4-11 in a shard folder past the budget of folders", func(t *testing.T) {
		lv := newListingVault(t, "status merged far past caps")
		f, o, _ := statusVault(t, lv, seen, "status merged far past caps")
		o.caps = &tableCaps{keyRows: 4096, segBytes: 0, folderBytes: 0}
		b := patchU16(lv.tv.segment(lv.k1, 3), 6, 2)
		rel := "log/" + wire.ObjectIDOf(b).Shard() + " (1)/" + wire.ObjectIDOf(b).String() + ".ccj"
		plantFile(t, f.Root(), rel, b)
		seen.planted(rel)
		st := seen.take(openFor(t, f, lv.u, o))
		wantStatus(t, "at Open, a full listing, no room for a row or a folder", "Overflow.Segments", st.Overflow.Segments, 1)
		wantStatus(t, "at Open, a full listing, no room for a row or a folder", "NewerFiles", st.NewerFiles, 1)
		wantStatus(t, "at Open, a full listing, no room for a row or a folder", "Merged", st.Merged, false)
	})
	t.Run("a segment waiting for its key past S4-10's share", func(t *testing.T) {
		lv := newListingVault(t, "status merged wait past share")
		k2 := lv.tv.newKey(1)
		f, o, _ := statusVault(t, lv, seen, "status merged wait past share", lv.tv.segmentOf(k2, 0x40, 1, [32]byte{}, folderPut(0x40, 1, 1)))
		o.shares = lowShares(&o, func(sh *timerShares) { sh.waitingForKey = 0 })
		st := seen.take(openFor(t, f, lv.u, o))
		wantStatus(t, "at Open, no room in the share", "Waiting.ForKey", st.Waiting.ForKey, WaitCount{})
		wantStatus(t, "at Open, no room in the share", "Overflow.Timers", st.Overflow.Timers, 1)
		wantStatus(t, "at Open, no room in the share", "Merged", st.Merged, false)
	})
	t.Run("a refresh and a plan whose reading of keys/ fails", func(t *testing.T) {
		lv := newListingVault(t, "status merged keys fail")
		f, o, clock := statusVault(t, lv, seen, "status merged keys fail", lv.tv.segmentOf(lv.k1, 1, 1, [32]byte{}, folderPut(1, 1, 1)))
		s := newRecordingFolder(f)
		var mu sync.Mutex
		fail := false
		s.failCalls(func(c storeCall) error {
			mu.Lock()
			defer mu.Unlock()
			if fail && c.Kind == store.KindKey {
				return errInjected
			}
			return nil
		})
		setFail := func(b bool) {
			mu.Lock()
			fail = b
			mu.Unlock()
		}
		v := openFor(t, s, lv.u, o)
		wantStatus(t, "at Open", "Merged", seen.take(v).Merged, true)
		setFail(true)
		clock.Advance(o.Limits.FullListing)
		if _, err := v.Refresh(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the refresh whose reading of keys/ fails gives %v", err)
		}
		wantStatus(t, "after a refresh whose reading of keys/ failed", "Merged", seen.take(v).Merged, false)
		setFail(false)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		wantStatus(t, "after a refresh that succeeded", "Merged", seen.take(v).Merged, true)
		setFail(true)
		clock.Advance(time.Minute)
		if _, err := v.PlanAcceptFolder(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("the plan whose reading of keys/ fails gives %v", err)
		}
		wantStatus(t, "after a plan whose reading of keys/ failed", "Merged", seen.take(v).Merged, false)
		setFail(false)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		wantStatus(t, "after a refresh that succeeded again", "Merged", seen.take(v).Merged, true)
	})
	t.Run("a segment held for a newer format", func(t *testing.T) {
		tv := newTestVault(t, "status merged held")
		k1 := tv.newKey(0)
		const p1 = "the first password"
		o, _ := testOptions(t, "status merged held")
		f := newVaultFolder(t)
		seen.planted("keys/" + putKeyFile(t, f, 0, tv.keyFile(k1, 0, p1)))
		held := tv.held(k1, 7, 1, [32]byte{}, folderPut(7, 1, 1))
		plantFile(t, f.Root(), "log/"+segName(held), held)
		seen.planted("log/" + segName(held))
		st := seen.take(openFor(t, f, Unlocker{Password: []byte(p1), VaultID: tv.ID}, o))
		wantStatus(t, "at Open, a segment held under the current key", "NeedsNewer", st.NeedsNewer, NeedsNewerFact{NewerFormat: 1})
		wantStatus(t, "at Open, a segment held under the current key", "Merged", st.Merged, false)
	})
	t.Run("a delivered segment that S4-7 keeps out of the merge", func(t *testing.T) {
		lv := newListingVault(t, "status merged kept out")
		a := lv.tv.segmentOf(lv.k1, 0x0A, 1, [32]byte{}, folderPut(0x0A, 1, 1))
		f, o, clock := statusVault(t, lv, seen, "status merged kept out", a)
		var e []byte
		var tagE byte
		for tag := byte(0x0E); ; tag++ {
			e = lv.tv.segmentOf(lv.k1, tag, 1, [32]byte{}, folderPut(tag, 1, 1))
			if wire.ObjectIDOf(e).Shard() != wire.ObjectIDOf(a).Shard() {
				tagE = tag
				break
			}
		}
		rel := "log/" + segName(e)
		seen.planted(rel)
		v := openFor(t, f, lv.u, o)
		wantStatus(t, "at Open", "Merged", seen.take(v).Merged, true)
		// Both copies of the seen/xx file E's row would go in are damaged,
		// so the refresh that admits E finds S4-7 and keeps E out.
		damageShard(t, o.StateRoot, lv.tv.ID, wire.ObjectIDOf(e).Shard())
		plantFile(t, f.Root(), rel, e)
		clock.Advance(time.Minute)
		mustRefresh(t, v)
		st := seen.take(v)
		if !hasStop(st, StopStateDamaged) || inView(v, format.NodeID{tagE, 1}) {
			t.Fatalf("setup: S4-7 holds %v; want it to hold and keep E out", hasStop(st, StopStateDamaged))
		}
		wantStatus(t, "E delivered and kept out by S4-7", "Merged", st.Merged, false)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		wantStatus(t, "a full listing later, E still kept out", "Merged", seen.take(v).Merged, false)
		// With E gone from log/, a session under S4-7 keeps nothing out.
		v.Close()
		removeFile(t, f.Root(), rel)
		v = openFor(t, f, lv.u, o)
		st = seen.take(v)
		if !hasStop(st, StopStateDamaged) {
			t.Fatal("setup: S4-7 does not hold after the reopen")
		}
		wantStatus(t, "reopened under S4-7, nothing kept out", "Merged", st.Merged, true)
		plantFile(t, f.Root(), rel, e)
		clock.Advance(o.Limits.FullListing)
		mustRefresh(t, v)
		wantStatus(t, "E delivered again and kept out", "Merged", seen.take(v).Merged, false)
	})
	t.Run("a file not delivered past S4-10's share", func(t *testing.T) {
		lv := newListingVault(t, "status merged past share")
		f, o, _ := statusVault(t, lv, seen, "status merged past share")
		o.shares = lowShares(&o, func(sh *timerShares) { sh.names = 0 })
		seen.planted(plantJunk(t, f.Root(), "", "status merged past share", false, 1)...)
		st := seen.take(openFor(t, f, lv.u, o))
		wantStatus(t, "at Open, no room in the share", "Waiting.NotDelivered", st.Waiting.NotDelivered, WaitCount{})
		wantStatus(t, "at Open, no room in the share", "Overflow.Timers", st.Overflow.Timers, 1)
		wantStatus(t, "at Open, no room in the share", "Merged", st.Merged, false)
	})
	t.Run("a listing that fails", func(t *testing.T) {
		x := newSentFix(t, "status merged listing fails", nil)
		wantStatus(t, "at Open", "Merged", seen.take(x.v).Merged, true)
		x.mu.Lock()
		x.packsOut = true
		x.mu.Unlock()
		x.clock.Advance(time.Minute)
		if _, err := x.v.Refresh(t.Context()); !errors.Is(err, errPacksOut) {
			t.Fatalf("the refresh whose listing of packs/ fails gives %v", err)
		}
		wantStatus(t, "after a listing that failed", "Merged", seen.take(x.v).Merged, false)
		x.mu.Lock()
		x.packsOut = false
		x.mu.Unlock()
		x.clock.Advance(time.Minute)
		mustRefresh(t, x.v)
		wantStatus(t, "after a listing that succeeded", "Merged", seen.take(x.v).Merged, true)
	})
	t.Run("a shard folder past the budget of folders that cannot be listed", func(t *testing.T) {
		x := newOrphanFix(t, "status merged far folder", func(o *Options) {
			o.caps = &tableCaps{keyRows: 4096, segBytes: 2 << 20, folderBytes: 0}
		})
		folder := wire.ObjectIDOf(x.parent).Shard() + " (1)"
		x.mu.Lock()
		x.closed[folder] = true
		x.mu.Unlock()
		rel := "log/" + folder + "/" + wire.ObjectIDOf(x.parent).String() + ".ccj"
		plantFile(t, x.root, rel, x.parent)
		seen.planted(rel)
		x.at(x.o.Limits.FullListing)
		st := seen.take(x.v)
		wantStatus(t, "at a full listing that cannot list it", "Overflow.ShardFolders", st.Overflow.ShardFolders, 1)
		wantStatus(t, "at a full listing that cannot list it", "Merged", st.Merged, false)
		x.mu.Lock()
		x.closed[folder] = false
		x.mu.Unlock()
		x.at(2 * x.o.Limits.FullListing)
		wantStatus(t, "at a full listing that lists it", "Merged", seen.take(x.v).Merged, true)
	})
}

// statusOwnWaits is the case of Waiting.Own, this device's own segments
// that Commit waits for (the slice 5 plan's S5-33), each a session that
// commits at sequence 1 and then the batch of the node {0x0c, 2} at 2, its
// line's shard folder of log/ then unlistable, so that no listing settles
// it: with that commit's PutNew failing before it wrote, its pending line,
// which the next commit's step 6 cannot resolve (S5-5), is counted from
// that commit, at 23 and at 24 hours too, past the grace, since it waits
// with no time limit; and with that commit's seen save failing after its
// PutNew, its segment, in the vault folder and not in the view (S5-24), is
// counted from that commit until 24 hours, when its wait ends.
func statusOwnWaits(t *testing.T, seen *statusSeen) {
	for _, written := range []bool{false, true} {
		x := newCrashFixture(t, fmt.Sprintf("status own waits, written %v", written))
		seen.planted("keys/"+x.n1, format.SegmentPath(x.r1.Segment))
		var since time.Time
		if written {
			x.failAfterPut("SaveSeenShard")
			if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}}); !errors.Is(err, errInjected) {
				t.Fatalf("setup: the commit whose seen save fails gives %v", err)
			}
			since = x.clock.Now()
			x.fd.failCalls(nil)
			x.s.failAfterCalls(nil)
		} else {
			x.s.failCalls(func(c storeCall) error {
				if c.Method == "PutNew" && c.Kind == store.KindSegment {
					return errInjected
				}
				return nil
			})
			if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(2)}}); !errors.Is(err, errInjected) {
				t.Fatalf("setup: the commit whose PutNew fails gives %v", err)
			}
		}
		line := ownLineRead(t, x.o.StateRoot, x.tv.ID, x.r1.Tag, 2)
		id := wire.ObjectID(line.ObjectID())
		seen.planted(format.SegmentPath(id))
		x.unlistable(id.Shard())
		if _, err := commitNow(t, x.v, x.clock, &Batch{Ops: []Op{crashOp(3)}}); !errors.Is(err, wire.Waiting) {
			t.Fatalf("setup: the commit with the shard folder unlistable gives %v; want an error of class wire.Waiting", err)
		}
		if !written {
			since = x.clock.Now()
		}
		kind := map[bool]string{false: "a pending line", true: "a segment of the session"}[written]
		wantStatus(t, kind+", at once", "Waiting.Own", seen.take(x.v).Waiting.Own, WaitCount{Count: 1, Oldest: since.UTC()})
		x.clock.Set(since.Add(23 * time.Hour))
		wantStatus(t, kind+", 23 hours on", "Waiting.Own", seen.take(x.v).Waiting.Own, WaitCount{Count: 1, Oldest: since.UTC()})
		x.clock.Set(since.Add(24 * time.Hour))
		want := WaitCount{Count: 1, Oldest: since.UTC(), PastGrace: 1}
		if written {
			want = WaitCount{}
		}
		wantStatus(t, kind+", 24 hours on", "Waiting.Own", seen.take(x.v).Waiting.Own, want)
		x.s.failCalls(nil)
	}
}
