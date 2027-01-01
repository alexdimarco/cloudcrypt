// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

// The fixtures of the engine's tests (the slice 4 plan's 2.1): a vault
// folder through store.Folder, key files at the test floor, a fake clock,
// a store that records its calls and fails chosen ones, and a state folder
// that fails the n-th write or a chosen call. The slice 5 plan's 2.1 adds
// a store that fails a PutNew after the wrapped call, or hides one file
// from its listings, the errors a store's PutNew gives, a store whose shard
// folders' times stay still, a file whose bytes change while it is read,
// and the helpers that commit.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/state"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// testArgon and testFloor are the Argon2id numbers of every test key file
// and the floor they meet: the test floor of the vectors, 64 KiB, 1 pass
// and 1 lane (F-150), so a password key takes milliseconds. Production code
// never uses them (design D2).
var (
	testArgon = seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	testFloor = seal.TestOnlyFloor(64, 1)
)

// errInjected is the error the fixtures fail a call with.
var errInjected = errors.New("engine test: an injected failure")

// testOptions returns the Options of a test session: a state root in a
// temporary folder, which the test removes when it ends, so no test reaches
// real app data (M2-D49); the test floor; the deterministic source of name
// (F-151), so what the session draws is the same on every run; a fake
// clock, which it also returns; and the design's limits and chunk sizes.
func testOptions(tb testing.TB, name string) (Options, *fakeClock) {
	tb.Helper()
	clock := newFakeClock()
	return Options{
		StateRoot: tb.TempDir(),
		Floor:     testFloor,
		Source:    seal.TestOnlySource("engine " + name),
		Clock:     clock,
		Label:     "engine test",
		Chunking:  DefaultChunkParams(),
		Limits:    DefaultLimits(),
	}, clock
}

// confirmTwoGroups confirms groups 1 and 2 of d's recovery key as shown, as
// setup does once the person typed them back, so that Create may write.
func confirmTwoGroups(tb testing.TB, d *VaultDraft) {
	tb.Helper()
	groups := strings.Split(d.RecoveryKeyText(), "-")
	for _, g := range []int{1, 2} {
		if g >= len(groups) || !d.ConfirmGroup(g, groups[g]) {
			tb.Fatalf("ConfirmGroup(%d) refused the group as RecoveryKeyText shows it", g)
		}
	}
}

// plantFile writes b at rel under root, "/" separating its parts, making
// the folders it needs, as a sync client or a person would put a file
// there: no store, no name check and no temporary name.
func plantFile(tb testing.TB, root, rel string, b []byte) {
	tb.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		tb.Fatal(err)
	}
}

// plantFolder makes the folder rel under root, and the folders it needs.
func plantFolder(tb testing.TB, root, rel string) {
	tb.Helper()
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(rel)), 0o755); err != nil {
		tb.Fatal(err)
	}
}

// readFile returns the bytes of the file at rel under root.
func readFile(tb testing.TB, root, rel string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// filesUnder returns every file and folder below root, relative to it with
// "/" separators, in lexical order, so a test can see that nothing was
// written there; a root that does not exist holds nothing.
func filesUnder(tb testing.TB, root string) []string {
	tb.Helper()
	var found []string
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != root {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		tb.Fatal(err)
	}
	return found
}

// newVaultFolder returns the store of a new, empty vault folder in a
// temporary folder, which the test removes when it ends.
func newVaultFolder(tb testing.TB) *store.Folder {
	tb.Helper()
	f, err := store.OpenFolder(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	return f
}

// testVault is a vault whose ids and keys are drawn from the deterministic
// source of a test vector name (F-151), so the bytes and names of its key
// files are the same on every run.
type testVault struct {
	tb  testing.TB
	src *seal.Source
	// ID is the vault id.
	ID [16]byte
	// Recovery is the recovery key that each key file's new recovery slot
	// wraps.
	Recovery seal.Key
}

// testKey is one vault key of a testVault: its key id, key generation and
// bytes.
type testKey struct {
	ID  [16]byte
	Gen uint32
	Key seal.Key
}

// newTestVault returns a vault drawn from seal.TestOnlySource of name.
func newTestVault(tb testing.TB, name string) *testVault {
	tb.Helper()
	v := &testVault{tb: tb, src: seal.TestOnlySource("engine " + name)}
	var err error
	if v.ID, err = v.src.ID(); err != nil {
		tb.Fatal(err)
	}
	if v.Recovery, err = v.src.Key(); err != nil {
		tb.Fatal(err)
	}
	return v
}

// newKey draws a new vault key of key generation gen.
func (v *testVault) newKey(gen uint32) testKey {
	v.tb.Helper()
	id, err := v.src.ID()
	if err != nil {
		v.tb.Fatal(err)
	}
	k, err := v.src.Key()
	if err != nil {
		v.tb.Fatal(err)
	}
	return testKey{ID: id, Gen: gen, Key: k}
}

// keyFile encodes a key file of key k with fileGen and password, at the
// test floor, with a new recovery slot wrapping v.Recovery. Each edit may
// change the spec before it is encoded: add history entries or cutoff
// blocks, set other Argon2id numbers, or copy a recovery slot
// (RecoveryFrom, which needs RecoveryKey set to nil).
func (v *testVault) keyFile(k testKey, fileGen uint64, password string, edits ...func(*format.KeyFileSpec)) []byte {
	v.tb.Helper()
	vk, rk := k.Key, v.Recovery
	spec := &format.KeyFileSpec{
		VaultID: v.ID, KeyID: k.ID, KeyGen: k.Gen, FileGen: fileGen, Argon: testArgon,
		VaultKey: &vk, Password: []byte(password), RecoveryKey: &rk,
	}
	for _, edit := range edits {
		edit(spec)
	}
	b, err := format.EncodeKeyFile(v.src, testFloor, spec)
	if err != nil {
		v.tb.Fatalf("EncodeKeyFile: %v", err)
	}
	return b
}

// recoveryKey returns the vault's recovery key as an unlocker reads it from
// its typed form (F-138, F-139).
func (v *testVault) recoveryKey() *format.RecoveryKey {
	v.tb.Helper()
	return recoveryKeyOf(v.tb, &v.Recovery, v.ID)
}

// recoveryKeyOf returns the recovery key rk of the vault vault as an
// unlocker reads it from its typed form (F-138, F-139).
func recoveryKeyOf(tb testing.TB, rk *seal.Key, vault [16]byte) *format.RecoveryKey {
	tb.Helper()
	r, err := format.ParseRecoveryKey(format.FormatRecoveryKey(rk, vault))
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

// withRecovery makes a key file's new recovery slot wrap rk rather than the
// test vault's recovery key, as a key replacement draws a recovery key of
// its own (F-070).
func withRecovery(rk *seal.Key) func(*format.KeyFileSpec) {
	return func(spec *format.KeyFileSpec) {
		k := *rk
		spec.RecoveryKey = &k
	}
}

// withCutoff adds to a key file a cutoff block sealed under sealing that
// retires the keys retired and lists no run (F-066, F-068); F-168 allows
// only a key that the file's history block lists, of a key generation at
// most the sealing key's.
func withCutoff(sealing testKey, retired ...testKey) func(*format.KeyFileSpec) {
	return func(spec *format.KeyFileSpec) {
		c := format.Cutoff{SealingKeyID: sealing.ID}
		for _, k := range retired {
			c.Retired = append(c.Retired, k.ID)
		}
		spec.Cutoffs = append(spec.Cutoffs, c)
	}
}

// segment returns a segment of the vault sealed under k (F-099): one put of
// a folder, by the device of tag {tag, 0, ...} at sequence number 1. Its
// salt comes from the vault's deterministic source, so each call gives
// other bytes, and another object id, that are the same on every run.
func (v *testVault) segment(k testKey, tag byte) []byte {
	v.tb.Helper()
	rec := format.Record{
		Kind: format.KindPut, NodeID: format.NodeID{tag, 1}, Name: fmt.Sprintf("folder %d", tag),
		NodeKind: format.NodeFolder, Modified: 1, Written: 1,
	}
	s := &format.Segment{DeviceTag: [16]byte{tag}, Seq: 1, Time: 1, Label: "engine test"}
	b, err := format.EncodeSegment(v.src, &k.Key, k.ID, s, []format.Record{rec})
	if err != nil {
		v.tb.Fatalf("EncodeSegment: %v", err)
	}
	return b
}

// segName returns the correct name (F-014) of the segment b, relative to
// log/ as the store names it: "<xx>/<hash32>.ccj".
func segName(b []byte) string {
	return strings.TrimPrefix(format.SegmentPath(wire.ObjectIDOf(b)), "log/")
}

// setModTime sets the modification time of the file or folder at rel under
// root, "/" separating its parts. Tests set whole even seconds, which every
// file system they run on can hold.
func setModTime(tb testing.TB, root, rel string, at time.Time) {
	tb.Helper()
	if err := os.Chtimes(filepath.Join(root, filepath.FromSlash(rel)), at, at); err != nil {
		tb.Fatal(err)
	}
}

// putKeyFile writes key file b, of fileGen, into s at its correct name
// (F-015) through PutNew, and returns the name, relative to keys/.
func putKeyFile(tb testing.TB, s store.Store, fileGen uint64, b []byte) string {
	tb.Helper()
	name := strings.TrimPrefix(format.KeyFilePath(fileGen, wire.ObjectIDOf(b)), "keys/")
	if err := s.PutNew(tb.Context(), store.KindKey, name, bytes.NewReader(b)); err != nil {
		tb.Fatalf("PutNew %s: %v", name, err)
	}
	return name
}

// fakeEpoch is the time every fakeClock starts at, so that what a test
// records is the same on every run.
var fakeEpoch = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

// fakeClock is a Clock that moves only when the test moves it (design 9,
// "injectable clock"). It is safe for concurrent use.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
}

// fakeTimer is one channel After returned, and when it fires.
type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: fakeEpoch} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After returns a channel that receives the clock's time once Advance or
// Set has brought it to d past now; for d of 0 or less, at once.
func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.timers = append(c.timers, fakeTimer{at: c.now.Add(d), ch: ch})
	return ch
}

// Advance moves the clock forward by d and fires the timers that are due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setLocked(c.now.Add(d))
}

// Set moves the clock to t, forward or back, as a clock that goes back does
// (6.4), and fires the timers due at t.
func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setLocked(t)
}

func (c *fakeClock) setLocked(t time.Time) {
	c.now = t
	kept := c.timers[:0]
	for _, tm := range c.timers {
		if tm.at.After(t) {
			kept = append(kept, tm)
			continue
		}
		tm.ch <- t
	}
	clear(c.timers[len(kept):])
	c.timers = kept
}

// Waiting returns how many timers have not fired yet, so a test can wait
// until the engine waits on the clock before it moves it.
func (c *fakeClock) Waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// storeCall is one call a recordingStore saw.
type storeCall struct {
	// Method is "List", "Get", "GetRange", "PutNew", or for a
	// recordingFolder also "CheckLayout", "ShardTimes" or "ListEach";
	// "ShardTimes" is either form of the shard times, ShardTimes or
	// ShardTimesEach (store.ShardTimer).
	Method string
	// Kind is the kind the call names; 0 for CheckLayout.
	Kind store.Kind
	// Name is the shard for List and ListEach, and the file's name for
	// Get, GetRange and PutNew.
	Name string
	// Off and N are GetRange's range.
	Off, N int64
}

// recordingStore wraps a store.Store for tests: it records every call in
// order, and fails each call for which the function failCalls set returns
// an error, with that error and before the call reaches the wrapped store,
// so a failed PutNew writes nothing. It has none of the optional interfaces
// of the store it wraps, as a store without them would be;
// recordingFolder adds them. It is safe for concurrent use.
//
// Two modes that the slice 5 plan's 2.1 adds stay off until a test sets
// them, so a test that sets neither sees the store as before:
// failAfterCalls fails a PutNew once the wrapped call has returned without
// error, as the folder's flush after the rename fails, the file at its
// name; and hide leaves one file out of every listing of its kind, by List
// and by ListEach.
type recordingStore struct {
	inner store.Store
	mu    sync.Mutex
	calls []storeCall
	fail  func(storeCall) error
	// failAfter chooses the calls of PutNew that fail once the wrapped call
	// has returned without error (failAfterCalls).
	failAfter func(storeCall) error
	// hidden is the file of kind hiddenKind, named as store.Item names it,
	// that the listings leave out while it is not "" (hide).
	hidden     string
	hiddenKind store.Kind
}

var _ store.Store = (*recordingStore)(nil)

func newRecordingStore(s store.Store) *recordingStore { return &recordingStore{inner: s} }

// failCalls sets the function that chooses the calls to fail; nil fails
// none.
func (r *recordingStore) failCalls(fail func(storeCall) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = fail
}

// failAfterCalls sets the function that chooses the calls of PutNew to
// fail once the wrapped PutNew has returned without error, with the error
// it gives, as store.Folder's PutNew fails when only the folder's flush
// after the rename failed (F-182): the file is at its final name, whole,
// and the call fails (the slice 5 plan's 2.1); nil fails none.
func (r *recordingStore) failAfterCalls(fail func(storeCall) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failAfter = fail
}

// hide makes the store's listings of kind, by List and by ListEach, leave
// out the file rel, named relative to the kind's folder as store.Item names
// it, as a provider whose listing does not show a file yet gives, until
// hide is called again; rel "" hides nothing. The slice 5 plan's 2.1 gives
// partialFolder this filter; every recording store has it, partialFolder
// among them, so that a test can hide a file from a store without
// store.BatchLister too.
func (r *recordingStore) hide(kind store.Kind, rel string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hidden, r.hiddenKind = rel, kind
}

// hiding returns the file the listings of kind leave out, "" for none.
func (r *recordingStore) hiding(kind store.Kind) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hiddenKind != kind {
		return ""
	}
	return r.hidden
}

// shown returns fn as ListEach gives it each batch of a listing of kind:
// fn itself while no file of kind is hidden (hide), and otherwise fn given
// each batch without the hidden file, a batch that held that file alone
// not given at all, since a batch holds at least one item
// (store.BatchLister).
func (r *recordingStore) shown(kind store.Kind, fn func([]store.Item) error) func([]store.Item) error {
	h := r.hiding(kind)
	if h == "" {
		return fn
	}
	is := func(it store.Item) bool { return it.Name == h }
	return func(items []store.Item) error {
		if !slices.ContainsFunc(items, is) {
			return fn(items)
		}
		if kept := slices.DeleteFunc(slices.Clone(items), is); len(kept) > 0 {
			return fn(kept)
		}
		return nil
	}
}

// record records c and returns the error its call fails with, if any.
func (r *recordingStore) record(c storeCall) error {
	r.mu.Lock()
	r.calls = append(r.calls, c)
	fail := r.fail
	r.mu.Unlock()
	if fail == nil {
		return nil
	}
	return fail(c)
}

// Calls returns the calls recorded so far, in order.
func (r *recordingStore) Calls() []storeCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]storeCall(nil), r.calls...)
}

// Count returns how many recorded calls are of method on kind.
func (r *recordingStore) Count(method string, kind store.Kind) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if c.Method == method && c.Kind == kind {
			n++
		}
	}
	return n
}

func (r *recordingStore) List(ctx context.Context, kind store.Kind, shard string) ([]store.Item, error) {
	if err := r.record(storeCall{Method: "List", Kind: kind, Name: shard}); err != nil {
		return nil, err
	}
	items, err := r.inner.List(ctx, kind, shard)
	if h := r.hiding(kind); h != "" {
		items = slices.DeleteFunc(items, func(it store.Item) bool { return it.Name == h })
	}
	return items, err
}

func (r *recordingStore) Get(ctx context.Context, kind store.Kind, name string) (io.ReadCloser, error) {
	if err := r.record(storeCall{Method: "Get", Kind: kind, Name: name}); err != nil {
		return nil, err
	}
	return r.inner.Get(ctx, kind, name)
}

func (r *recordingStore) GetRange(ctx context.Context, kind store.Kind, name string, off, n int64) (io.ReadCloser, error) {
	if err := r.record(storeCall{Method: "GetRange", Kind: kind, Name: name, Off: off, N: n}); err != nil {
		return nil, err
	}
	return r.inner.GetRange(ctx, kind, name, off, n)
}

func (r *recordingStore) PutNew(ctx context.Context, kind store.Kind, name string, rd io.Reader) error {
	c := storeCall{Method: "PutNew", Kind: kind, Name: name}
	if err := r.record(c); err != nil {
		return err
	}
	if err := r.inner.PutNew(ctx, kind, name, rd); err != nil {
		return err
	}
	r.mu.Lock()
	after := r.failAfter
	r.mu.Unlock()
	if after == nil {
		return nil
	}
	return after(c)
}

// recordingFolder is a recordingStore over a *store.Folder that also has
// the Folder's optional interfaces, each call recorded and failed as the
// others are.
type recordingFolder struct {
	*recordingStore
	folder *store.Folder
}

var _ interface {
	store.Store
	store.LayoutChecker
	store.ShardTimer
	store.BatchLister
} = (*recordingFolder)(nil)

func newRecordingFolder(f *store.Folder) *recordingFolder {
	return &recordingFolder{recordingStore: newRecordingStore(f), folder: f}
}

func (r *recordingFolder) CheckLayout(ctx context.Context) error {
	if err := r.record(storeCall{Method: "CheckLayout"}); err != nil {
		return err
	}
	return r.folder.CheckLayout(ctx)
}

func (r *recordingFolder) ShardTimes(ctx context.Context, kind store.Kind) (map[string]time.Time, error) {
	if err := r.record(storeCall{Method: "ShardTimes", Kind: kind}); err != nil {
		return nil, err
	}
	return r.folder.ShardTimes(ctx, kind)
}

func (r *recordingFolder) ShardTimesEach(ctx context.Context, kind store.Kind, fn func(string, time.Time) error) error {
	if err := r.record(storeCall{Method: "ShardTimes", Kind: kind}); err != nil {
		return err
	}
	return r.folder.ShardTimesEach(ctx, kind, fn)
}

func (r *recordingFolder) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	return r.ListEachHidden(ctx, kind, shard, fn, nil)
}

// ListEachHidden is ListEach that also names the folder's hidden files to
// hidden, as store.HiddenLister gives it. It is recorded and failed under
// the method name "ListEach", so that a test's failures of ListEach, and
// its counts of them, still apply to a listing that names hidden files too
// (the main Claude session's decision J99 of 2026-12-31, point 4, on
// finding H-2 of the adversarial check of the owner's answer to the slice
// 5 plan's question P-35, its addition).
func (r *recordingFolder) ListEachHidden(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	if err := r.record(storeCall{Method: "ListEach", Kind: kind, Name: shard}); err != nil {
		return err
	}
	return innerListEach(ctx, r.folder, kind, shard, r.shown(kind, fn), hidden)
}

// innerListEach lists the shard folder shard of kind of s, the store that
// a test store wraps, handing fn its files a batch at a time: through s's
// ListEachHidden when hidden is set and s has that method
// (store.HiddenLister), which also hands hidden the name of each hidden
// file, and otherwise through s's ListEach, hidden handed nothing. Each
// test store that changes what ListEach gives lists through it in both
// methods, its ListEach being its ListEachHidden with no hidden, so that a
// listing that names hidden files too never goes past what the test store
// does (decision J99, point 4; finding H-2).
func innerListEach(ctx context.Context, s store.BatchLister, kind store.Kind, shard string, fn func([]store.Item) error, hidden func(string) error) error {
	if h, ok := s.(interface {
		ListEachHidden(context.Context, store.Kind, string, func([]store.Item) error, func(string) error) error
	}); ok && hidden != nil {
		return h.ListEachHidden(ctx, kind, shard, fn, hidden)
	}
	return s.ListEach(ctx, kind, shard, fn)
}

// shardStore is a recordingStore over a *store.Folder that also has the
// folder's ShardTimer, and no other optional interface: a store that names
// its shards but lists each with List.
type shardStore struct {
	*recordingStore
	folder *store.Folder
}

var _ store.ShardTimer = (*shardStore)(nil)

func newShardStore(f *store.Folder) *shardStore {
	return &shardStore{recordingStore: newRecordingStore(f), folder: f}
}

func (r *shardStore) ShardTimes(ctx context.Context, kind store.Kind) (map[string]time.Time, error) {
	if err := r.record(storeCall{Method: "ShardTimes", Kind: kind}); err != nil {
		return nil, err
	}
	return r.folder.ShardTimes(ctx, kind)
}

func (r *shardStore) ShardTimesEach(ctx context.Context, kind store.Kind, fn func(string, time.Time) error) error {
	if err := r.record(storeCall{Method: "ShardTimes", Kind: kind}); err != nil {
		return err
	}
	return r.folder.ShardTimesEach(ctx, kind, fn)
}

// batchStore is a recordingStore over a *store.Folder that also has the
// folder's BatchLister, and no other optional interface: a store that lists
// in batches but cannot name its shards.
type batchStore struct {
	*recordingStore
	folder *store.Folder
}

var _ store.BatchLister = (*batchStore)(nil)

func newBatchStore(f *store.Folder) *batchStore {
	return &batchStore{recordingStore: newRecordingStore(f), folder: f}
}

func (r *batchStore) ListEach(ctx context.Context, kind store.Kind, shard string, fn func([]store.Item) error) error {
	if err := r.record(storeCall{Method: "ListEach", Kind: kind, Name: shard}); err != nil {
		return err
	}
	return r.folder.ListEach(ctx, kind, shard, r.shown(kind, fn))
}

// storePutErr returns err as store.Folder's PutNew gives it for the call c
// (the slice 5 plan's 2.1): wrapped with the call's kind and name, and, for
// store.ErrNoSpace, with errInjected beside it, standing for the system's
// error that the folder's error wraps too, so that a test fails a call of
// a recordingStore (failCalls, failAfterCalls) with the error the folder
// would give: store.ErrNoSpace, store.ErrNameTaken,
// store.ErrCreateOnlyUnsupported or store.ErrLayout.
func storePutErr(c storeCall, err error) error {
	if errors.Is(err, store.ErrNoSpace) {
		err = fmt.Errorf("%w: %w", err, errInjected)
	}
	return fmt.Errorf("store: put %v %s: %w", c.Kind, c.Name, err)
}

// stillFolder is a recordingFolder whose shard folders' times, once still
// has been called, stay as they were then (ShardTimes, ShardTimesEach), as
// a provider whose folder times lag behind its writes gives, so that a
// refresh lists a shard folder written since only when something else asks
// for it, no full listing being due (the slice 5 plan's 2.1 and S5-23). A
// shard folder made since shows its own time. Its calls are recorded as a
// recordingFolder's.
type stillFolder struct {
	*recordingFolder
	mu    sync.Mutex
	times map[store.Kind]map[string]time.Time
}

var _ store.ShardTimer = (*stillFolder)(nil)

func newStillFolder(f *store.Folder) *stillFolder {
	return &stillFolder{recordingFolder: newRecordingFolder(f)}
}

// still keeps the times that the shard folders of log/ and packs/ have now,
// which the store gives from then on for each folder that existed now.
func (s *stillFolder) still(ctx context.Context) error {
	times := map[store.Kind]map[string]time.Time{}
	for _, kind := range []store.Kind{store.KindSegment, store.KindPack} {
		m, err := s.folder.ShardTimes(ctx, kind)
		if err != nil {
			return err
		}
		times[kind] = m
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.times = times
	return nil
}

// kept returns the time the store gives the shard folder shard of kind,
// whose time is t now.
func (s *stillFolder) kept(kind store.Kind, shard string, t time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.times[kind][shard]; ok {
		return old
	}
	return t
}

func (s *stillFolder) ShardTimes(ctx context.Context, kind store.Kind) (map[string]time.Time, error) {
	m, err := s.recordingFolder.ShardTimes(ctx, kind)
	for shard, t := range m {
		m[shard] = s.kept(kind, shard, t)
	}
	return m, err
}

func (s *stillFolder) ShardTimesEach(ctx context.Context, kind store.Kind, fn func(string, time.Time) error) error {
	return s.recordingFolder.ShardTimesEach(ctx, kind, func(shard string, t time.Time) error {
		return fn(shard, s.kept(kind, shard, t))
	})
}

// faultDir wraps a stateDir (the slice 4 plan's 2.5) for tests: it records
// every call in order by its method's name, and fails with errInjected the
// n-th write that failNthWrite arms, and with its own error each call that
// the function failCalls sets chooses, before the call reaches the wrapped
// Dir, so a failed write changes nothing. A write is a call that can change
// a file of the state folder: each Save, RebuildManifest, RemoveFacts,
// CreateLog, OpenLog (which cuts the log back) and RemoveLogs. It is safe
// for concurrent use.
type faultDir struct {
	inner     stateDir
	mu        sync.Mutex
	calls     []string
	writes    int // the writes since failNthWrite was last called
	failWrite int
	fail      func(call string) error
}

var _ stateDir = (*faultDir)(nil)

func newFaultDir(inner stateDir) *faultDir { return &faultDir{inner: inner} }

// failNthWrite arms d to fail the n-th write from now on, counting from 1;
// 0 fails none.
func (d *faultDir) failNthWrite(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writes, d.failWrite = 0, n
}

// failCalls sets the function that chooses, by method name, the calls to
// fail; nil fails none.
func (d *faultDir) failCalls(fail func(call string) error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fail = fail
}

// Calls returns the names of the calls recorded so far, in order.
func (d *faultDir) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// enter records call and returns the error it fails with, if any.
func (d *faultDir) enter(call string, write bool) error {
	d.mu.Lock()
	d.calls = append(d.calls, call)
	if write {
		d.writes++
		if d.writes == d.failWrite {
			n := d.writes
			d.mu.Unlock()
			return fmt.Errorf("%w: state write %d, %s", errInjected, n, call)
		}
	}
	fail := d.fail
	d.mu.Unlock()
	if fail == nil {
		return nil
	}
	return fail(call)
}

func (d *faultDir) LoadManifest() ([]string, error) {
	if err := d.enter("LoadManifest", false); err != nil {
		return nil, err
	}
	return d.inner.LoadManifest()
}

func (d *faultDir) LoadAnchors() (*state.Anchors, error) {
	if err := d.enter("LoadAnchors", false); err != nil {
		return nil, err
	}
	return d.inner.LoadAnchors()
}

func (d *faultDir) SaveAnchors(a *state.Anchors) error {
	if err := d.enter("SaveAnchors", true); err != nil {
		return err
	}
	return d.inner.SaveAnchors(a)
}

func (d *faultDir) LoadKeyFiles() (*state.KeyFiles, error) {
	if err := d.enter("LoadKeyFiles", false); err != nil {
		return nil, err
	}
	return d.inner.LoadKeyFiles()
}

func (d *faultDir) SaveKeyFiles(k *state.KeyFiles) error {
	if err := d.enter("SaveKeyFiles", true); err != nil {
		return err
	}
	return d.inner.SaveKeyFiles(k)
}

func (d *faultDir) LoadSeenShard(b byte) (*state.SeenShard, error) {
	if err := d.enter("LoadSeenShard", false); err != nil {
		return nil, err
	}
	return d.inner.LoadSeenShard(b)
}

func (d *faultDir) SaveSeenShard(b byte, s *state.SeenShard) error {
	if err := d.enter("SaveSeenShard", true); err != nil {
		return err
	}
	return d.inner.SaveSeenShard(b, s)
}

func (d *faultDir) LoadSeenTags() (*state.SeenTags, error) {
	if err := d.enter("LoadSeenTags", false); err != nil {
		return nil, err
	}
	return d.inner.LoadSeenTags()
}

func (d *faultDir) SaveSeenTags(s *state.SeenTags) error {
	if err := d.enter("SaveSeenTags", true); err != nil {
		return err
	}
	return d.inner.SaveSeenTags(s)
}

func (d *faultDir) LoadOwnChain() (*state.OwnChain, error) {
	if err := d.enter("LoadOwnChain", false); err != nil {
		return nil, err
	}
	return d.inner.LoadOwnChain()
}

func (d *faultDir) SaveOwnChain(c *state.OwnChain) error {
	if err := d.enter("SaveOwnChain", true); err != nil {
		return err
	}
	return d.inner.SaveOwnChain(c)
}

func (d *faultDir) LoadOwnTag(tag [16]byte, n uint32) (*state.OwnShard, error) {
	if err := d.enter("LoadOwnTag", false); err != nil {
		return nil, err
	}
	return d.inner.LoadOwnTag(tag, n)
}

func (d *faultDir) SaveOwnTag(tag [16]byte, n uint32, s *state.OwnShard) error {
	if err := d.enter("SaveOwnTag", true); err != nil {
		return err
	}
	return d.inner.SaveOwnTag(tag, n, s)
}

func (d *faultDir) SaveRefused(f *state.Refused) error {
	if err := d.enter("SaveRefused", true); err != nil {
		return err
	}
	return d.inner.SaveRefused(f)
}

func (d *faultDir) DurablePresent() ([]string, error) {
	if err := d.enter("DurablePresent", false); err != nil {
		return nil, err
	}
	return d.inner.DurablePresent()
}

func (d *faultDir) LoadRefused() (*state.Refused, error) {
	if err := d.enter("LoadRefused", false); err != nil {
		return nil, err
	}
	return d.inner.LoadRefused()
}

func (d *faultDir) LoadTimers() (*state.Timers, error) {
	if err := d.enter("LoadTimers", false); err != nil {
		return nil, err
	}
	return d.inner.LoadTimers()
}

func (d *faultDir) SaveTimers(t *state.Timers) error {
	if err := d.enter("SaveTimers", true); err != nil {
		return err
	}
	return d.inner.SaveTimers(t)
}

func (d *faultDir) LoadSentinelShard(b byte) (*state.SentinelShard, error) {
	if err := d.enter("LoadSentinelShard", false); err != nil {
		return nil, err
	}
	return d.inner.LoadSentinelShard(b)
}

func (d *faultDir) SaveSentinelShard(b byte, s *state.SentinelShard) error {
	if err := d.enter("SaveSentinelShard", true); err != nil {
		return err
	}
	return d.inner.SaveSentinelShard(b, s)
}

func (d *faultDir) LoadAccepted() (*state.Accepted, error) {
	if err := d.enter("LoadAccepted", false); err != nil {
		return nil, err
	}
	return d.inner.LoadAccepted()
}

func (d *faultDir) SaveAccepted(a *state.Accepted) error {
	if err := d.enter("SaveAccepted", true); err != nil {
		return err
	}
	return d.inner.SaveAccepted(a)
}

func (d *faultDir) LoadFacts(id [16]byte) (*state.Facts, error) {
	if err := d.enter("LoadFacts", false); err != nil {
		return nil, err
	}
	return d.inner.LoadFacts(id)
}

func (d *faultDir) SaveFacts(id [16]byte, f *state.Facts) error {
	if err := d.enter("SaveFacts", true); err != nil {
		return err
	}
	return d.inner.SaveFacts(id, f)
}

func (d *faultDir) FactsIDs(fn func(id [16]byte, own bool) error) error {
	if err := d.enter("FactsIDs", false); err != nil {
		return err
	}
	return d.inner.FactsIDs(fn)
}

func (d *faultDir) RemoveFacts(id [16]byte) error {
	if err := d.enter("RemoveFacts", true); err != nil {
		return err
	}
	return d.inner.RemoveFacts(id)
}

func (d *faultDir) LoadCache(read func(io.Reader) error) error {
	if err := d.enter("LoadCache", false); err != nil {
		return err
	}
	return d.inner.LoadCache(read)
}

func (d *faultDir) SaveCache(write func(io.Writer) error) error {
	if err := d.enter("SaveCache", true); err != nil {
		return err
	}
	return d.inner.SaveCache(write)
}

func (d *faultDir) CreateLog(name string, gen [16]byte) (*state.Log, error) {
	if err := d.enter("CreateLog", true); err != nil {
		return nil, err
	}
	return d.inner.CreateLog(name, gen)
}

func (d *faultDir) OpenLog(name string, gen [16]byte, n int64) (*state.Log, error) {
	if err := d.enter("OpenLog", true); err != nil {
		return nil, err
	}
	return d.inner.OpenLog(name, gen, n)
}

func (d *faultDir) RemoveLogs(name string, keep [16]byte) error {
	if err := d.enter("RemoveLogs", true); err != nil {
		return err
	}
	return d.inner.RemoveLogs(name, keep)
}

func (d *faultDir) RemoveLog(name string, gen [16]byte) error {
	if err := d.enter("RemoveLog", true); err != nil {
		return err
	}
	return d.inner.RemoveLog(name, gen)
}

func (d *faultDir) RebuildManifest() error {
	if err := d.enter("RebuildManifest", true); err != nil {
		return err
	}
	return d.inner.RebuildManifest()
}

func (d *faultDir) Close() error {
	if err := d.enter("Close", false); err != nil {
		return err
	}
	return d.inner.Close()
}

// folderPut returns a put of a folder node of its own, {tag, n} under the
// root, written at written (F-128): each such record is a version of its
// node (F-199).
func folderPut(tag, n byte, written int64) format.Record {
	return format.Record{
		Kind: format.KindPut, NodeID: format.NodeID{tag, n}, Name: fmt.Sprintf("folder %d-%d", tag, n),
		NodeKind: format.NodeFolder, Modified: written, Written: written,
	}
}

// segmentOf returns a segment of the vault sealed under k (F-099) that
// holds recs, by the device of tag {tag, 0, ...} at sequence number seq,
// whose previous-segment hash is prev (F-103, F-104). Its salt comes from
// the vault's deterministic source.
func (v *testVault) segmentOf(k testKey, tag byte, seq uint64, prev [32]byte, recs ...format.Record) []byte {
	v.tb.Helper()
	s := &format.Segment{DeviceTag: [16]byte{tag}, Seq: seq, Prev: prev, Time: int64(seq), Label: "engine test"}
	b, err := format.EncodeSegment(v.src, &k.Key, k.ID, s, recs)
	if err != nil {
		v.tb.Fatalf("EncodeSegment: %v", err)
	}
	return b
}

// held returns a segment of the vault sealed under k, as segmentOf gives
// it, with an intent record after recs: a kind that format 0 reserves, with
// the must-understand bit set (F-123), so that format.OpenSegmentChain holds
// the segment (F-036) though its body is otherwise whole. format.EncodeSegment
// refuses to write it (F-177), so format's test-only writer
// format.TestOnlyEncodeSegmentWithIntent seals it, and the engine's tests
// parse no vault bytes themselves (CONTRIBUTING.md: only internal/wire and
// internal/format parse bytes from the vault folder; finding
// held-fixture-seals-segment-in-engine-tests of the review of slice 4's part
// B1). The fixture checks that OpenSegmentChain holds it.
func (v *testVault) held(k testKey, tag byte, seq uint64, prev [32]byte, recs ...format.Record) []byte {
	v.tb.Helper()
	s := &format.Segment{DeviceTag: [16]byte{tag}, Seq: seq, Prev: prev, Time: int64(seq), Label: "engine test"}
	out, err := format.TestOnlyEncodeSegmentWithIntent(v.src, &k.Key, k.ID, s, recs)
	if err != nil {
		v.tb.Fatalf("TestOnlyEncodeSegmentWithIntent: %v", err)
	}
	if s, held, err := format.OpenSegmentChain(out, &k.Key); err != nil || !held || s == nil {
		v.tb.Fatalf("the fixture's segment is not held: %v, held %v, %v", s, held, err)
	}
	return out
}

// changingContent is an Op.Content whose bytes change as a read reaches a
// chosen offset, as a file written while it is read (the slice 5 plan's
// 2.1): it reads as b until a read reaches at, and as then from there on,
// in that pass and in every later one, its length then then's (S5-1's
// counting pass reads a file twice); then nil changes no byte, for a
// reader that only calls hook. hook, when set, is called once, as the
// first read reaches at, so that a test can change keys/ during a read
// (S5-9). stable is its Op.Stable, which reports a change once the bytes
// changed, as a check of a file's size and time would (M2R-10). Commit
// reads an op from one goroutine, so it is not safe for concurrent use.
type changingContent struct {
	b, then []byte
	at      int64
	hook    func()
	pos     int64
	reached bool
}

var _ io.ReadSeeker = (*changingContent)(nil)

// errChanged is what changingContent's stable gives once its bytes have
// changed.
var errChanged = errors.New("engine test: the file changed while it was read")

// bytesNow returns the bytes c reads as now.
func (c *changingContent) bytesNow() []byte {
	if c.reached && c.then != nil {
		return c.then
	}
	return c.b
}

func (c *changingContent) Read(p []byte) (int, error) {
	if !c.reached && c.pos >= c.at {
		c.reached = true
		if c.hook != nil {
			c.hook()
		}
	}
	b := c.bytesNow()
	if c.pos >= int64(len(b)) {
		return 0, io.EOF
	}
	end := int64(len(b))
	if !c.reached && c.at < end {
		end = c.at
	}
	n := copy(p, b[c.pos:end])
	c.pos += int64(n)
	return n, nil
}

func (c *changingContent) Seek(off int64, whence int) (int64, error) {
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = c.pos
	case io.SeekEnd:
		base = int64(len(c.bytesNow()))
	default:
		return c.pos, fmt.Errorf("engine test: seek whence %d", whence)
	}
	if base+off < 0 {
		return c.pos, errors.New("engine test: seek before the start")
	}
	c.pos = base + off
	return c.pos, nil
}

// stable is c's Op.Stable: errChanged once its bytes have changed.
func (c *changingContent) stable() error {
	if c.reached && c.then != nil {
		return errChanged
	}
	return nil
}

// commitWait bounds a test's Commit, so that a commit that waits on the
// fake clock, or on a hold that a failed test never releases, fails that
// test, not the whole test binary at its time limit (the slice 5 plan's
// section 6) [judgement: far below the binary's 30 minutes].
const commitWait = 2 * time.Minute

// commitNow commits b through v on the view v published last
// (Vault.Snapshot), within commitWait, the fake clock moved past the
// batching floor first (Limits.Floor), so that a test that never moves the
// clock itself never waits on the floor once it is built (the slice 5
// plan's section 6: TestCommitFloor alone drives the clock by hand).
func commitNow(tb testing.TB, v *Vault, clock *fakeClock, b *Batch) (Receipt, error) {
	tb.Helper()
	clock.Advance(v.o.Limits.Floor + time.Second)
	ctx, cancel := context.WithTimeout(tb.Context(), commitWait)
	defer cancel()
	return v.Commit(ctx, b, v.Snapshot())
}

// mustCommit is commitNow, failing tb on an error.
func mustCommit(tb testing.TB, v *Vault, clock *fakeClock, b *Batch) Receipt {
	tb.Helper()
	r, err := commitNow(tb, v, clock, b)
	if err != nil {
		tb.Fatalf("Commit: %v", err)
	}
	return r
}
